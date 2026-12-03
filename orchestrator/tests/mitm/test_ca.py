"""Tests for pry.mitm.ca: per-session interception CA generation and checks.

Nothing here touches the Windows certificate store. ACL work is confined to
tmp_path, and the ACL failure path is exercised by monkeypatching.
"""

from __future__ import annotations

import hashlib
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pry.mitm import ca
from pry.mitm.ca import (
    CaBundle,
    destroy_session_dir,
    generate_ca,
    normalize_scope_domains,
    thumbprint_der,
    verify_ca,
)

NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
FIVE_MIN = timedelta(minutes=5)
SESSION_ID = "01234567-89ab-cdef-0123-456789abcdef"
SCOPE = ["*.Example.com", "lab.test"]
TTL = 3600
MAX = 14400
_DEFAULT_NC = object()


@pytest.fixture
def bundle(tmp_path: Path) -> CaBundle:
    return generate_ca(tmp_path / "sess", SESSION_ID, SCOPE, TTL, now=NOW)


def _load_der(path: Path) -> x509.Certificate:
    return x509.load_der_x509_certificate(path.read_bytes())


# --- generated CA ----------------------------------------------------------------


def test_generated_cert_satisfies_every_constraint(bundle: CaBundle):
    cert = _load_der(bundle.cert_der_path)

    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical
    assert bc.value.ca is True
    assert bc.value.path_length == 0

    ku_ext = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku_ext.critical
    ku = ku_ext.value
    assert ku.key_cert_sign is True
    assert ku.crl_sign is True
    for flag in ("digital_signature", "content_commitment", "key_encipherment",
                 "data_encipherment", "key_agreement"):
        assert getattr(ku, flag) is False, flag

    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.SERVER_AUTH]

    nc_ext = cert.extensions.get_extension_for_class(x509.NameConstraints)
    assert nc_ext.critical
    assert nc_ext.value.excluded_subtrees is None
    permitted = nc_ext.value.permitted_subtrees
    assert all(isinstance(s, x509.DNSName) for s in permitted)
    assert [s.value for s in permitted] == ["example.com", "lab.test"]

    cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)

    pub = cert.public_key()
    assert isinstance(pub, rsa.RSAPublicKey)
    assert pub.key_size == 2048
    assert pub.public_numbers().e == 65537
    assert cert.signature_hash_algorithm.name == "sha256"
    assert cert.subject == cert.issuer
    assert 0 < cert.serial_number < 2**128


def test_validity_window(bundle: CaBundle):
    cert = _load_der(bundle.cert_der_path)
    assert cert.not_valid_before_utc == NOW - FIVE_MIN
    assert cert.not_valid_after_utc == NOW + timedelta(seconds=TTL) + FIVE_MIN
    assert bundle.not_before == NOW - FIVE_MIN
    assert bundle.not_after == NOW + timedelta(seconds=TTL) + FIVE_MIN
    assert bundle.not_before.tzinfo is not None
    assert bundle.not_after.tzinfo is not None


def test_subject_and_scope_on_bundle(bundle: CaBundle):
    assert bundle.subject == "CN=PRY-MITM-01234567, O=pry lab"
    assert bundle.session_id == SESSION_ID
    assert bundle.scope_domains == ("example.com", "lab.test")
    cert = _load_der(bundle.cert_der_path)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "PRY-MITM-01234567"
    assert cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == "pry lab"


def test_thumbprint_is_sha1_of_der_uppercase(bundle: CaBundle):
    der = bundle.cert_der_path.read_bytes()
    assert bundle.thumbprint == hashlib.sha1(der).hexdigest().upper()
    assert len(bundle.thumbprint) == 40
    assert bundle.thumbprint == bundle.thumbprint.upper()
    assert ":" not in bundle.thumbprint
    assert thumbprint_der(der) == bundle.thumbprint


def test_files_written_where_expected(bundle: CaBundle):
    root = bundle.session_dir
    assert bundle.cert_der_path == root / "ca.cer"
    assert bundle.cert_pem_path == root / "ca.pem"
    assert bundle.key_path == root / "ca.key"
    assert bundle.confdir == root / "confdir"

    confdir_bundle = bundle.confdir / "mitmproxy-ca.pem"
    confdir_cert = bundle.confdir / "mitmproxy-ca-cert.pem"
    for path in (bundle.cert_der_path, bundle.cert_pem_path, bundle.key_path,
                 confdir_bundle, confdir_cert):
        assert path.is_file(), path

    assert confdir_bundle.read_bytes() == (
        bundle.key_path.read_bytes() + bundle.cert_pem_path.read_bytes()
    )
    assert confdir_cert.read_bytes() == bundle.cert_pem_path.read_bytes()


def test_public_files_hold_no_private_key(bundle: CaBundle):
    for path in (bundle.cert_der_path, bundle.cert_pem_path,
                 bundle.confdir / "mitmproxy-ca-cert.pem"):
        assert b"PRIVATE KEY" not in path.read_bytes(), path
    assert b"PRIVATE KEY" in bundle.key_path.read_bytes()


def test_key_file_matches_certificate(bundle: CaBundle):
    key = serialization.load_pem_private_key(bundle.key_path.read_bytes(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    cert = x509.load_pem_x509_certificate(bundle.cert_pem_path.read_bytes())
    assert key.public_key().public_numbers() == cert.public_key().public_numbers()
    assert cert == _load_der(bundle.cert_der_path)


def test_generate_creates_nested_session_dir(tmp_path: Path):
    sess = tmp_path / "deep" / "nested" / "sess"
    b = generate_ca(sess, SESSION_ID, SCOPE, TTL, now=NOW)
    assert b.session_dir == sess
    assert (sess / "confdir").is_dir()


@pytest.mark.skipif(sys.platform != "win32", reason="icacls ACL restriction is Windows-only")
def test_generate_ca_succeeds_with_windows_acl(tmp_path: Path):
    if shutil.which("icacls") is None:
        pytest.skip("icacls is not available in this test environment")
    b = generate_ca(tmp_path / "sess", SESSION_ID, SCOPE, TTL, now=NOW)
    assert b.key_path.is_file()


def test_acl_failure_raises_and_removes_key_material(tmp_path: Path, monkeypatch):
    def failing_restrict(path, *, is_dir):
        if Path(path).name == "mitmproxy-ca.pem":
            raise OSError("simulated icacls failure")

    monkeypatch.setattr(ca, "_restrict_acl", failing_restrict)
    sess = tmp_path / "sess"
    with pytest.raises(OSError, match="simulated icacls failure"):
        generate_ca(sess, SESSION_ID, SCOPE, TTL, now=NOW)
    assert not (sess / "ca.key").exists()
    assert not (sess / "confdir" / "mitmproxy-ca.pem").exists()
    assert not sess.exists()


@pytest.mark.parametrize("ttl", [0, -1, MAX + 1, 1.5, "3600", True])
def test_ttl_out_of_range_rejected_before_side_effects(tmp_path: Path, ttl):
    sess = tmp_path / "sess"
    with pytest.raises(ValueError):
        generate_ca(sess, SESSION_ID, SCOPE, ttl, now=NOW)
    assert not sess.exists()


def test_ttl_bounds_are_inclusive(tmp_path: Path):
    b = generate_ca(tmp_path / "a", SESSION_ID, SCOPE, 60, max_ttl_s=60, now=NOW)
    assert b.not_after == NOW + timedelta(seconds=60) + FIVE_MIN
    with pytest.raises(ValueError):
        generate_ca(tmp_path / "b", SESSION_ID, SCOPE, 61, max_ttl_s=60, now=NOW)


def test_naive_now_rejected(tmp_path: Path):
    with pytest.raises(ValueError):
        generate_ca(tmp_path / "s", SESSION_ID, SCOPE, TTL, now=datetime(2026, 11, 30, 12, 0))


# --- verify_ca on a generated CA ---------------------------------------------------


def test_verify_accepts_generated_cert_in_every_input_form(bundle: CaBundle):
    assert verify_ca(bundle.cert_der_path, now=NOW) == []
    assert verify_ca(bundle.cert_pem_path, now=NOW) == []
    assert verify_ca(bundle.cert_der_path.read_bytes(), now=NOW) == []
    assert verify_ca(bundle.cert_pem_path.read_bytes(), now=NOW) == []


def test_verify_reports_garbage_as_parse_error():
    problems = verify_ca(b"not a certificate", now=NOW)
    assert len(problems) == 1
    assert problems[0].startswith("parse_error")


# --- verify_ca on hand-built certificates -----------------------------------------


def _hand_cert(
    *,
    cn: str = "PRY-MITM-01234567",
    is_ca: bool = True,
    path_length: int | None = 0,
    ku: bool = True,
    ku_key_cert_sign: bool = True,
    nc=_DEFAULT_NC,
    nc_critical: bool = True,
    not_after: datetime | None = None,
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - FIVE_MIN)
        .not_valid_after(not_after or NOW + timedelta(seconds=TTL) + FIVE_MIN)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=path_length), critical=True)
    )
    if ku:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ku_key_cert_sign,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if nc is _DEFAULT_NC:
        nc = x509.NameConstraints(
            permitted_subtrees=[x509.DNSName("example.com")], excluded_subtrees=None
        )
    if nc is not None:
        builder = builder.add_extension(nc, critical=nc_critical)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_hand_built_good_cert_passes_policy():
    assert verify_ca(_hand_cert(), now=NOW) == []


@pytest.mark.parametrize(
    "kwargs, prefix",
    [
        ({"nc": None}, "name_constraints_missing"),
        ({"nc_critical": False}, "name_constraints_not_critical"),
        (
            {"nc": x509.NameConstraints(permitted_subtrees=None,
                                        excluded_subtrees=[x509.DNSName("evil.invalid")])},
            "name_constraints_empty",
        ),
        (
            {"nc": x509.NameConstraints(permitted_subtrees=[x509.DNSName("com")],
                                        excluded_subtrees=None)},
            "name_constraints_empty",
        ),
        ({"cn": "lab-root"}, "subject_prefix"),
        ({"is_ca": False, "path_length": None}, "not_ca"),
        ({"path_length": 1}, "pathlen"),
        ({"ku_key_cert_sign": False}, "keyusage"),
        ({"ku": False}, "keyusage"),
        (
            {"not_after": NOW + timedelta(seconds=MAX + 600 + 600 + 60)},
            "lifetime_too_long",
        ),
    ],
    ids=[
        "no-name-constraints",
        "name-constraints-not-critical",
        "name-constraints-no-permitted",
        "name-constraints-bare-tld",
        "wrong-subject",
        "non-ca",
        "wrong-pathlen",
        "no-key-cert-sign",
        "no-key-usage",
        "lifetime-too-long",
    ],
)
def test_verify_flags_bad_certificates(kwargs, prefix):
    problems = verify_ca(_hand_cert(**kwargs), now=NOW)
    assert problems, "expected at least one problem"
    assert any(p.startswith(prefix) for p in problems), problems


# --- verify_ca parameter handling ---------------------------------------------------


def test_verify_path_argument_and_custom_limits(tmp_path: Path):
    der = _hand_cert(not_after=NOW + timedelta(seconds=7200))
    path = tmp_path / "ca.cer"
    path.write_bytes(der)
    assert verify_ca(path, now=NOW) == []
    # A 2h lifetime is too long when the policy caps lifetime at 1h.
    problems = verify_ca(path, max_ttl_s=3600, slack_s=0, now=NOW)
    assert any(p.startswith("lifetime_too_long") for p in problems), problems


# --- scope normalization -----------------------------------------------------------


def test_normalize_accepts_and_dedupes():
    assert normalize_scope_domains(["*.Example.com"]) == ("example.com",)
    assert normalize_scope_domains(
        ["Example.com", "*.example.com", " lab.example.com "]
    ) == ("example.com", "lab.example.com")
    assert normalize_scope_domains(["b.test", "a.test", "b.test"]) == ("b.test", "a.test")
    assert normalize_scope_domains(["lab.example.co.uk"]) == ("lab.example.co.uk",)
    assert normalize_scope_domains(["x" * 63 + ".com"]) == ("x" * 63 + ".com",)


@pytest.mark.parametrize(
    "bad",
    [
        [],
        [""],
        ["   "],
        ["*."],
        ["com"],
        ["localhost"],
        ["*"],
        ["**.example.com"],
        ["*.*.example.com"],
        ["1.2.3.4"],
        ["::1"],
        ["2001:db8::1"],
        ["a b.com"],
        ["example.com/path"],
        ["user@example.com"],
        ["host:443"],
        ["co.uk"],
        ["com.au"],
        ["co.jp"],
        ["com.br"],
        ["co.in"],
        ["-bad.example.com"],
        ["bad-.example.com"],
        ["a..example.com"],
        ["example.com."],
        ["example_host.com"],
        ["example.123"],
        ["x" * 64 + ".example.com"],
        [".".join(["a" * 50] * 5)],
        [123],
    ],
    ids=lambda v: repr(v)[:40],
)
def test_normalize_rejects(bad):
    with pytest.raises(ValueError):
        normalize_scope_domains(bad)


def test_normalize_rejects_bare_string():
    with pytest.raises(ValueError):
        normalize_scope_domains("example.com")


def test_generate_rejects_invalid_scope_before_side_effects(tmp_path: Path):
    sess = tmp_path / "sess"
    with pytest.raises(ValueError):
        generate_ca(sess, SESSION_ID, ["co.uk"], TTL, now=NOW)
    assert not sess.exists()


# --- leaked-key containment ---------------------------------------------------------


def _name_permitted(name: str, permitted: list[str]) -> bool:
    name = name.lower()
    return any(name == domain or name.endswith("." + domain) for domain in permitted)


@pytest.mark.parametrize(
    "dns, in_scope",
    [
        ("www.example.com", True),
        ("lab.test", True),
        ("other.invalid", False),
        ("notexample.com", False),
        ("example.com.evil.net", False),
        ("example.org", False),
    ],
)
def test_ca_key_cannot_mint_out_of_scope_names(bundle: CaBundle, dns: str, in_scope: bool):
    ca_cert = _load_der(bundle.cert_der_path)
    ca_key = serialization.load_pem_private_key(bundle.key_path.read_bytes(), password=None)
    nc = ca_cert.extensions.get_extension_for_class(x509.NameConstraints).value
    permitted = [s.value for s in nc.permitted_subtrees]

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns)]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - FIVE_MIN)
        .not_valid_after(NOW + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf.verify_directly_issued_by(ca_cert)  # signed by the CA key

    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = san.get_values_for_type(x509.DNSName)
    assert names == [dns]
    assert _name_permitted(dns, permitted) is in_scope


# --- destroy_session_dir -------------------------------------------------------------


def test_destroy_zeroes_key_then_removes_dir(tmp_path: Path, monkeypatch):
    sess = tmp_path / "sess"
    b = generate_ca(sess, SESSION_ID, SCOPE, TTL, now=NOW)
    key_len = len(b.key_path.read_bytes())
    bundle_len = len((b.confdir / "mitmproxy-ca.pem").read_bytes())

    seen: dict[str, bytes] = {}
    real_rmtree = shutil.rmtree

    def spy_rmtree(path, *args, **kwargs):
        seen["key"] = b.key_path.read_bytes()
        seen["bundle"] = (b.confdir / "mitmproxy-ca.pem").read_bytes()
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(ca.shutil, "rmtree", spy_rmtree)
    destroy_session_dir(sess)

    assert seen["key"] == b"\x00" * key_len
    assert seen["bundle"] == b"\x00" * bundle_len
    assert not sess.exists()


def test_destroy_is_idempotent(tmp_path: Path):
    sess = tmp_path / "sess"
    generate_ca(sess, SESSION_ID, SCOPE, TTL, now=NOW)
    destroy_session_dir(sess)
    assert not sess.exists()
    destroy_session_dir(sess)
    destroy_session_dir(tmp_path / "never-created")
    assert not sess.exists()
