"""Per-session HTTPS-interception CA for the lab feature.

Each session mints a fresh, short-lived root CA. The certificate is a CA with
pathlen 0 and a critical NameConstraints extension limited to the scope
domains, so compliant TLS clients refuse leaves for any other name even if the
key were misused.

The private key never leaves the orchestrator host. Key material is written only
to ``<session_dir>/ca.key`` and ``<session_dir>/confdir/mitmproxy-ca.pem``, both
ACL/mode restricted. ``ca.cer`` and ``ca.pem`` are public and are the only files
meant to be uploaded to a target.
"""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

__all__ = [
    "CaBundle",
    "destroy_session_dir",
    "generate_ca",
    "normalize_scope_domains",
    "thumbprint_der",
    "verify_ca",
]

_SUBJECT_PREFIX = "PRY-MITM-"
_ORG = "pry lab"
_BACKDATE = timedelta(minutes=5)
_TAIL = timedelta(minutes=5)
_RSA_BITS = 2048
_PUBLIC_EXPONENT = 65537
_WINDOW_EXTRA_S = 600

_LDH_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_SESSION8 = re.compile(r"[A-Za-z0-9_-]{8}")
_FORBIDDEN_SCOPE_CHARS = re.compile(r"[\s/:@]")
# Multi-label public suffixes: scoping to one of these would cover every
# registrant beneath it, so they are refused outright.
_PUBLIC_SUFFIXES = frozenset(
    {"co.uk", "com.au", "co.jp", "com.br", "co.in", "co.nz", "com.mx", "com.cn", "org.uk"}
)


@dataclass(frozen=True)
class CaBundle:
    session_id: str
    session_dir: Path
    subject: str  # "CN=PRY-MITM-<session8>, O=pry lab"
    thumbprint: str  # SHA-1 of the DER cert, uppercase hex, no colons
    not_before: datetime  # tz-aware UTC
    not_after: datetime  # tz-aware UTC
    scope_domains: tuple[str, ...]
    cert_der_path: Path  # public only, uploaded to the target
    cert_pem_path: Path  # public only
    key_path: Path  # PEM, unencrypted private key
    confdir: Path  # mitmproxy confdir


def normalize_scope_domains(domains: Iterable[str]) -> tuple[str, ...]:
    """Return the scope as lowercase registrable domains, first occurrence order.

    Strips whitespace, lowercases, and drops one leading ``*.``. Raises
    ValueError for empty input, wildcard-all forms, bare TLDs or single labels,
    IP addresses, non-LDH labels, over-long names and known public suffixes.
    Internationalised names must be given in punycode.
    """
    if isinstance(domains, (str, bytes)):
        raise ValueError("scope_domains must be a list of domain names, not a single string")
    items = list(domains)
    if not items:
        raise ValueError("scope_domains must not be empty")
    normalized: dict[str, None] = {}
    for raw in items:
        normalized[_normalize_one(raw)] = None
    return tuple(normalized)


def _normalize_one(raw: object) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"scope domain must be a string, got {type(raw).__name__}")
    name = raw.strip().lower()
    if name.startswith("*."):
        name = name[2:]
    if not name:
        raise ValueError(f"empty scope domain {raw!r}")
    if "*" in name:
        raise ValueError(f"wildcard scope {raw!r} is not allowed; use a single leading '*.' only")
    if _FORBIDDEN_SCOPE_CHARS.search(name):
        raise ValueError(f"scope domain {raw!r} contains whitespace, '/', ':' or '@'")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise ValueError(f"scope {raw!r} is an IP address, not a domain name")
    if len(name) > 253:
        raise ValueError(f"scope domain {raw!r} is longer than 253 characters")
    if "." not in name:
        raise ValueError(f"scope {raw!r} is a single label (bare TLD or host); use a registrable domain")
    labels = name.split(".")
    for label in labels:
        if not _LDH_LABEL.fullmatch(label):
            raise ValueError(f"scope {raw!r} has an invalid DNS label {label!r}")
    if labels[-1].isdigit():
        raise ValueError(f"scope {raw!r} has a numeric top-level label")
    if name in _PUBLIC_SUFFIXES:
        raise ValueError(f"scope {raw!r} is a public suffix and would cover every registrant beneath it")
    return name


def thumbprint_der(der: bytes) -> str:
    """Windows-style thumbprint: SHA-1 of the DER certificate, uppercase hex."""
    return hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()


def generate_ca(
    session_dir: Path,
    session_id: str,
    scope_domains: Iterable[str],
    ttl_s: int,
    *,
    max_ttl_s: int = 14400,
    now: datetime | None = None,
) -> CaBundle:
    """Mint a fresh per-session CA and write its files under ``session_dir``.

    Validity is ``now - 5min`` to ``now + ttl_s + 5min``. On any failure, including
    an ACL restriction failure, key material already written is scrubbed and
    removed before the exception propagates.
    """
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int):
        raise ValueError(f"ttl_s must be an int, got {type(ttl_s).__name__}")
    if not 1 <= ttl_s <= max_ttl_s:
        raise ValueError(f"ttl_s must be in [1, {max_ttl_s}] seconds, got {ttl_s}")
    session8 = _session8(session_id)
    scope = normalize_scope_domains(scope_domains)
    now = _utc_now(now)

    session_dir = Path(session_dir)
    confdir = session_dir / "confdir"
    cert_der_path = session_dir / "ca.cer"
    cert_pem_path = session_dir / "ca.pem"
    key_path = session_dir / "ca.key"
    confdir_cert_path = confdir / "mitmproxy-ca-cert.pem"
    confdir_bundle_path = confdir / "mitmproxy-ca.pem"

    not_before = now - _BACKDATE
    not_after = now + timedelta(seconds=ttl_s) + _TAIL

    key = rsa.generate_private_key(public_exponent=_PUBLIC_EXPONENT, key_size=_RSA_BITS)
    cert = _build_cert(key, session8, scope, not_before, not_after)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    created_session_dir = not session_dir.exists()
    written: list[Path] = []
    try:
        session_dir.mkdir(parents=True, exist_ok=True)
        _restrict_acl(session_dir, is_dir=True)
        confdir.mkdir(exist_ok=True)
        _restrict_acl(confdir, is_dir=True)

        written.append(key_path)
        _write_file(key_path, key_pem, mode=0o600)
        _restrict_acl(key_path, is_dir=False)

        for path, data in (
            (cert_der_path, cert_der),
            (cert_pem_path, cert_pem),
            (confdir_cert_path, cert_pem),
        ):
            written.append(path)
            _write_file(path, data, mode=0o644)

        written.append(confdir_bundle_path)
        _write_file(confdir_bundle_path, key_pem + cert_pem, mode=0o600)
        _restrict_acl(confdir_bundle_path, is_dir=False)
    except BaseException:
        _discard(written, session_dir if created_session_dir else None)
        raise

    return CaBundle(
        session_id=session_id,
        session_dir=session_dir,
        subject=f"CN={_SUBJECT_PREFIX}{session8}, O={_ORG}",
        thumbprint=thumbprint_der(cert_der),
        not_before=not_before,
        not_after=not_after,
        scope_domains=scope,
        cert_der_path=cert_der_path,
        cert_pem_path=cert_pem_path,
        key_path=key_path,
        confdir=confdir,
    )


def verify_ca(
    cert: bytes | Path,
    *,
    max_ttl_s: int = 14400,
    slack_s: int = 600,
    now: datetime | None = None,
) -> list[str]:
    """Check a CA certificate against the session-CA policy.

    ``cert`` is DER or PEM bytes, or a path to either. Returns a list of problem
    strings; an empty list means acceptable. Each problem starts with a stable
    prefix: subject_prefix, not_ca, pathlen, keyusage, name_constraints_missing,
    name_constraints_not_critical, name_constraints_empty, lifetime_too_long or
    parse_error.
    """
    now = _utc_now(now)
    try:
        parsed = _load_cert(cert)
    except (ValueError, TypeError) as exc:
        return [f"parse_error: {exc}"]

    problems: list[str] = []

    cns = parsed.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cns[0].value if cns else ""
    if not isinstance(cn, str) or not cn.startswith(_SUBJECT_PREFIX):
        problems.append(f"subject_prefix: CN {cn!r} does not start with {_SUBJECT_PREFIX!r}")

    try:
        bc = parsed.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        problems.append("not_ca: BasicConstraints extension missing")
    else:
        if not bc.ca:
            problems.append("not_ca: BasicConstraints ca is not TRUE")
        elif bc.path_length != 0:
            problems.append(f"pathlen: path_length is {bc.path_length!r}, expected 0")

    try:
        ku = parsed.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        problems.append("keyusage: KeyUsage extension missing")
    else:
        if not ku.key_cert_sign:
            problems.append("keyusage: key_cert_sign is not set")

    try:
        nc_ext = parsed.extensions.get_extension_for_class(x509.NameConstraints)
    except x509.ExtensionNotFound:
        problems.append("name_constraints_missing: NameConstraints extension missing")
    else:
        if not nc_ext.critical:
            problems.append("name_constraints_not_critical: NameConstraints must be critical")
        permitted = nc_ext.value.permitted_subtrees or []
        dns_permitted = [s for s in permitted if isinstance(s, x509.DNSName)]
        if not dns_permitted:
            problems.append("name_constraints_empty: no permitted DNS subtree")
        for subtree in dns_permitted:
            value = subtree.value.strip().lstrip(".")
            if not value or "." not in value:
                problems.append(
                    f"name_constraints_empty: permitted subtree {subtree.value!r} is empty or a bare TLD"
                )

    not_before = parsed.not_valid_before_utc
    not_after = parsed.not_valid_after_utc
    if not_after > now + timedelta(seconds=max_ttl_s + slack_s):
        problems.append(
            f"lifetime_too_long: not_after {not_after.isoformat()} is more than "
            f"{max_ttl_s + slack_s}s after now"
        )
    window = (not_after - not_before).total_seconds()
    window_limit = max_ttl_s + slack_s + _WINDOW_EXTRA_S
    if window > window_limit:
        problems.append(f"lifetime_too_long: validity window {window:.0f}s exceeds {window_limit}s")

    return problems


def destroy_session_dir(session_dir: Path) -> None:
    """Scrub the private key files, then remove the session directory.

    Overwrites ``ca.key`` and ``confdir/mitmproxy-ca.pem`` with zeros of the same
    length (best effort), then deletes the tree. A missing directory is a no-op.
    A deletion failure raises.
    """
    session_dir = Path(session_dir)
    if not os.path.lexists(session_dir):
        return
    for key_file in (session_dir / "ca.key", session_dir / "confdir" / "mitmproxy-ca.pem"):
        if key_file.is_file() and not key_file.is_symlink():
            with contextlib.suppress(OSError):
                _scrub_file(key_file)
    shutil.rmtree(session_dir)


# --- internals -----------------------------------------------------------------


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(timezone.utc).replace(microsecond=0)


def _session8(session_id: str) -> str:
    if not isinstance(session_id, str) or len(session_id) < 8:
        raise ValueError("session_id must be a string of at least 8 characters")
    session8 = session_id[:8]
    if not _SESSION8.fullmatch(session8):
        raise ValueError("the first 8 characters of session_id must be letters, digits, '_' or '-'")
    return session8


def _build_cert(
    key: rsa.RSAPrivateKey,
    session8: str,
    scope: tuple[str, ...],
    not_before: datetime,
    not_after: datetime,
) -> x509.Certificate:
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"{_SUBJECT_PREFIX}{session8}"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, _ORG),
        ]
    )
    public_key = key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(int.from_bytes(secrets.token_bytes(16), "big") or 1)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(d) for d in scope],
                excluded_subtrees=None,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )
    return builder.sign(key, hashes.SHA256())


def _load_cert(cert: bytes | Path) -> x509.Certificate:
    if isinstance(cert, os.PathLike):
        data = Path(cert).read_bytes()
    else:
        data = bytes(cert)
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def _write_file(path: Path, data: bytes, *, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _scrub_file(path: Path) -> None:
    size = path.stat().st_size
    with open(path, "r+b") as fh:
        fh.write(b"\x00" * size)
        fh.flush()
        os.fsync(fh.fileno())


def _discard(paths: list[Path], remove_dir: Path | None) -> None:
    """Best-effort removal of files written by a failed generate_ca call."""
    for path in paths:
        with contextlib.suppress(OSError):
            if path.is_file() and not path.is_symlink():
                _scrub_file(path)
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)
    if remove_dir is not None:
        shutil.rmtree(remove_dir, ignore_errors=True)


def _restrict_acl(path: Path, *, is_dir: bool) -> None:
    """Limit ``path`` to its owner: SYSTEM, Administrators and the current user on Windows."""
    if sys.platform == "win32":
        _restrict_windows(path, is_dir=is_dir)
    else:
        os.chmod(path, 0o700 if is_dir else 0o600)


def _restrict_windows(path: Path, *, is_dir: bool) -> None:
    grant = "(OI)(CI)(F)" if is_dir else "(F)"
    cmd = [
        _icacls_exe(),
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"*S-1-5-18:{grant}",      # SYSTEM (SIDs: group names are localized)
        f"*S-1-5-32-544:{grant}",  # BUILTIN\Administrators
        f"{_current_principal()}:{grant}",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError(f"could not run icacls on {path}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise OSError(f"icacls failed on {path} (exit {proc.returncode}): {detail}")


def _icacls_exe() -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if root:
        candidate = os.path.join(root, "System32", "icacls.exe")
        if os.path.exists(candidate):
            return candidate
    return "icacls"


def _current_principal() -> str:
    user = getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    return f"{domain}\\{user}" if domain else user
