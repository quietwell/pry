"""Driver for ``mitm_target.ps1``: runs the target-side MITM script on a lab VM.

:class:`TargetDriver` drives the script through an agent client that offers
``file_upload``, ``run_exe`` and ``file_delete`` (the kernel view's
``pry.agent_client`` client). Each call uploads the script, and the CA
certificate for ``begin``, under a random ``pry_mitm_<8 hex>`` name in
``remote_dir``; runs it with ``powershell.exe``; parses the JSON object the
script prints last; and deletes the uploaded files again. Remote and argument
problems come back as ``TargetResult(ok=False, kind=...)``, never as
exceptions.
"""

from __future__ import annotations

import asyncio
import json
import ntpath
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# The script's own validation patterns, matched with fullmatch (same as ^...$).
_SESSION_RE = re.compile(r"[A-Za-z0-9-]{8,64}")
_THUMBPRINT_RE = re.compile(r"[0-9A-Fa-f]{40}")
_HOST_RE = re.compile(r"[A-Za-z0-9.\-:\[\]]{1,253}")
# Characters that would break the command line (the script rejects them in -Root too).
_ROOT_FORBIDDEN = frozenset('"`$;&|<>\r\n')
_INT32_MAX = 2**31 - 1  # the script declares its numeric parameters as [int]

# Residue prefixes that keep a machine from being clean. Anything else
# (proxy_drift:*, proxy_applied:*, user_root_cert:*, ...) is informational.
_BLOCKING_PREFIXES = (
    "cert:",
    "firewall:",
    "proxy_not_restored:",
    "proxy_ours_present",
    "proxy_restore_error",
    "verify_error",
    "rollback_failed",
    "task:",
    "journal:",
    "file:",
)

_PS_HEAD = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File")
_POWERSHELL = "powershell.exe"
_TAIL_CHARS = 2048
# begin can wait up to 60 s for the script's lock before it does any work,
# so it never gets more than this, whatever the default timeout is.
_BEGIN_TIMEOUT_CAP_S = 180.0
_CLEANUP_TIMEOUT_S = 30.0


@dataclass
class TargetResult:
    """Outcome of one script call. ``ok`` is the script's verdict when it ran."""

    ok: bool
    action: str
    session_id: str
    state: str  # script state, or "unreachable" / "error" when the script did not run
    steps: list[dict]
    residue: list[str]
    data: dict  # full parsed script JSON, {} when there is none
    error: str = ""  # human text when ok is False
    # "" | bad_arg | upload_failed | transport | timeout | bad_output | script_crash
    kind: str = ""
    stdout_tail: str = ""  # last ~2 KB, only for failures
    stderr_tail: str = ""

    @property
    def blocking_residue(self) -> list[str]:
        """Residue entries that mean the target is not clean."""
        return [entry for entry in self.residue if entry.startswith(_BLOCKING_PREFIXES)]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "session_id": self.session_id,
            "state": self.state,
            "steps": list(self.steps),
            "residue": list(self.residue),
            "blocking_residue": self.blocking_residue,
            "data": dict(self.data),
            "error": self.error,
            "kind": self.kind,
            "stdout_tail": self.stdout_tail,
            "stderr_tail": self.stderr_tail,
        }


def parse_script_output(stdout: str) -> dict | None:
    """Return the script's JSON object: the last stdout line that starts with '{' and parses.

    Progress text, CRLF line endings and trailing blank lines are tolerated.
    Lines that look like JSON but do not parse are skipped.
    """
    if not stdout:
        return None
    for line in reversed(stdout.splitlines()):
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            obj = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


# ------------------------------------------------------------- validation --


def _int_between(value: object, lo: int, hi: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and lo <= value <= hi


def _session_problem(session_id: object, *, required: bool) -> str | None:
    if session_id in (None, ""):
        return "session_id is required" if required else None
    if not isinstance(session_id, str) or _SESSION_RE.fullmatch(session_id) is None:
        return "session_id must be 8-64 characters of letters, digits and '-'"
    return None


def _thumbprint_problem(thumbprint: object) -> str | None:
    if thumbprint in (None, ""):
        return None
    if not isinstance(thumbprint, str) or _THUMBPRINT_RE.fullmatch(thumbprint) is None:
        return "thumbprint must be 40 hex characters"
    return None


def _host_problem(proxy_host: object, *, required: bool) -> str | None:
    if proxy_host in (None, ""):
        return "proxy_host is required" if required else None
    if not isinstance(proxy_host, str) or _HOST_RE.fullmatch(proxy_host) is None:
        return "proxy_host must be a host name or address"
    return None


def _port_problem(proxy_port: object, *, lowest: int) -> str | None:
    if _int_between(proxy_port, lowest, 65535):
        return None
    return f"proxy_port must be an integer {lowest}..65535"


def _cert_problem(cert_path: object) -> str | None:
    if not isinstance(cert_path, (str, Path)):
        return "cert_path must be a path to the CA certificate"
    try:
        present = Path(cert_path).is_file()
    except (OSError, ValueError):
        present = False
    return None if present else "cert_path must name an existing file"


def _ttl_problem(ttl_s: object, max_ttl_s: int) -> str | None:
    if not _int_between(max_ttl_s, 1, _INT32_MAX):
        return "max_ttl_s must be a positive integer"
    if not _int_between(ttl_s, 1, max_ttl_s):
        return f"ttl_s must be an integer 1..{max_ttl_s}"
    return None


def _grace_problem(grace_s: object) -> str | None:
    if _int_between(grace_s, 0, _INT32_MAX):
        return None
    return "grace_s must be a non-negative integer"


def _root_problem(root: object) -> str | None:
    if not isinstance(root, str) or any(ch in _ROOT_FORBIDDEN for ch in root):
        return "root must not contain quotes, shell metacharacters or line breaks"
    return None


def _identity_problem(session_id: object, thumbprint: object, proxy_host: object,
                      proxy_port: object) -> str | None:
    return (_session_problem(session_id, required=False)
            or _thumbprint_problem(thumbprint)
            or _host_problem(proxy_host, required=False)
            or _port_problem(proxy_port, lowest=0))


def _identity_args(session_id: str, thumbprint: str, proxy_host: str,
                   proxy_port: int) -> list[str]:
    args: list[str] = []
    if session_id:
        args += ["-SessionId", session_id]
    if thumbprint:
        args += ["-Thumbprint", thumbprint]
    if proxy_host:
        args += ["-ProxyHost", proxy_host]
    if proxy_port:
        args += ["-ProxyPort", str(proxy_port)]
    return args


# ---------------------------------------------------------------- results --


def _make_result(action: str, session_id: str, *, ok: bool, kind: str = "", error: str = "",
                 data: dict[str, Any] | None = None, fallback_state: str = "error",
                 stdout: str = "", stderr: str = "") -> TargetResult:
    body: dict[str, Any] = data or {}
    raw_steps = body.get("steps")
    steps = [s for s in raw_steps if isinstance(s, dict)] if isinstance(raw_steps, list) else []
    raw_residue = body.get("residue")
    residue = [str(r) for r in raw_residue] if isinstance(raw_residue, list) else []
    return TargetResult(
        ok=ok,
        action=action,
        session_id=str(body.get("session_id") or session_id or ""),
        state=str(body.get("state") or fallback_state),
        steps=steps,
        residue=residue,
        data=dict(body),
        error=error,
        kind=kind,
        stdout_tail="" if ok else stdout[-_TAIL_CHARS:],
        stderr_tail="" if ok else stderr[-_TAIL_CHARS:],
    )


def _bad_arg(action: str, session_id: object, problem: str) -> TargetResult:
    sid = session_id if isinstance(session_id, str) else ""
    return _make_result(action, sid, ok=False, kind="bad_arg", error=problem)


def _from_run(action: str, session_id: str, raw: object, timeout_s: float) -> TargetResult:
    """Map a run_exe() result dict onto a TargetResult."""
    if not isinstance(raw, dict):
        return _make_result(action, session_id, ok=False, kind="transport",
                            fallback_state="unreachable",
                            error="agent returned an unexpected run result")
    stdout = str(raw.get("stdout") or "")
    stderr = str(raw.get("stderr") or "")
    parsed = parse_script_output(stdout)
    data: dict[str, Any] = parsed if parsed is not None else {}

    if raw.get("timed_out"):
        return _make_result(action, session_id, ok=False, kind="timeout", data=data,
                            error=f"mitm_target.ps1 timed out after {timeout_s:g}s",
                            stdout=stdout, stderr=stderr)

    exit_code = raw.get("exit_code")
    if exit_code != 0:
        error = f"mitm_target.ps1 exited with code {exit_code}"
        if data.get("error"):
            error += f": {data['error']}"
        return _make_result(action, session_id, ok=False, kind="script_crash", data=data,
                            error=error, stdout=stdout, stderr=stderr)

    if parsed is None:
        return _make_result(action, session_id, ok=False, kind="bad_output",
                            error="mitm_target.ps1 printed no JSON result",
                            stdout=stdout, stderr=stderr)

    ok = data.get("ok") is True
    error = "" if ok else str(
        data.get("error") or data.get("reason") or f"{action} reported ok=false")
    return _make_result(action, session_id, ok=ok, data=data, error=error,
                        stdout=stdout, stderr=stderr)


def _new_token() -> str:
    return secrets.token_hex(4)


class TargetDriver:
    """Runs ``mitm_target.ps1`` on one target through ``client``.

    ``root``, when non-empty, is passed to the script as ``-Root``.
    """

    def __init__(self, client: Any, *, script_path: Path | None = None,
                 remote_dir: str = r"C:\Windows\Temp", default_timeout_s: float = 120.0,
                 root: str = "") -> None:
        self._client = client
        self._script_path = (Path(script_path) if script_path is not None
                             else Path(__file__).parent / "target" / "mitm_target.ps1")
        self._remote_dir = remote_dir
        self._default_timeout_s = float(default_timeout_s)
        self._root = root

    # --------------------------------------------------------- public API --

    async def begin(self, *, session_id: str, cert_path: Path, proxy_host: str,
                    proxy_port: int, ttl_s: int, grace_s: int = 120,
                    max_ttl_s: int = 14400, block_quic: bool = True) -> TargetResult:
        problem = (_session_problem(session_id, required=True)
                   or _cert_problem(cert_path)
                   or _host_problem(proxy_host, required=True)
                   or _port_problem(proxy_port, lowest=1)
                   or _ttl_problem(ttl_s, max_ttl_s)
                   or _grace_problem(grace_s)
                   or _root_problem(self._root))
        if problem:
            return _bad_arg("begin", session_id, problem)
        token = _new_token()
        remote_cer = self._remote_path(token, ".cer")
        args = ["-SessionId", session_id, "-CertPath", remote_cer,
                "-ProxyHost", proxy_host, "-ProxyPort", str(proxy_port),
                "-TtlSeconds", str(ttl_s), "-GraceSeconds", str(grace_s),
                "-MaxTtlSeconds", str(max_ttl_s),
                "-BlockQuic", "1" if block_quic else "0"]
        return await self._invoke("begin", args, session_id=session_id,
                                  cert_path=Path(cert_path), token=token)

    async def end(self, *, session_id: str = "", thumbprint: str = "", proxy_host: str = "",
                  proxy_port: int = 0) -> TargetResult:
        problem = (_identity_problem(session_id, thumbprint, proxy_host, proxy_port)
                   or _root_problem(self._root))
        if problem:
            return _bad_arg("end", session_id, problem)
        args = _identity_args(session_id, thumbprint, proxy_host, proxy_port)
        return await self._invoke("end", args, session_id=session_id)

    async def tick(self, *, session_id: str = "", thumbprint: str = "", proxy_host: str = "",
                   proxy_port: int = 0) -> TargetResult:
        problem = (_identity_problem(session_id, thumbprint, proxy_host, proxy_port)
                   or _root_problem(self._root))
        if problem:
            return _bad_arg("tick", session_id, problem)
        args = _identity_args(session_id, thumbprint, proxy_host, proxy_port)
        return await self._invoke("tick", args, session_id=session_id)

    async def renew(self, *, session_id: str, ttl_s: int,
                    max_ttl_s: int = 14400) -> TargetResult:
        problem = (_session_problem(session_id, required=True)
                   or _ttl_problem(ttl_s, max_ttl_s)
                   or _root_problem(self._root))
        if problem:
            return _bad_arg("renew", session_id, problem)
        args = ["-SessionId", session_id, "-TtlSeconds", str(ttl_s),
                "-MaxTtlSeconds", str(max_ttl_s)]
        return await self._invoke("renew", args, session_id=session_id)

    async def audit(self) -> TargetResult:
        problem = _root_problem(self._root)
        if problem:
            return _bad_arg("audit", "", problem)
        return await self._invoke("audit", [])

    async def sweep(self) -> TargetResult:
        problem = _root_problem(self._root)
        if problem:
            return _bad_arg("sweep", "", problem)
        return await self._invoke("sweep", [])

    # ------------------------------------------------------------ internals --

    def _remote_path(self, token: str, ext: str) -> str:
        return ntpath.join(self._remote_dir, f"pry_mitm_{token}{ext}")

    def _timeout_for(self, action: str) -> float:
        if action == "begin":
            return min(self._default_timeout_s, _BEGIN_TIMEOUT_CAP_S)
        return self._default_timeout_s

    async def _invoke(self, action: str, script_args: Sequence[str], *,
                      session_id: str = "", cert_path: Path | None = None,
                      token: str = "") -> TargetResult:
        token = token or _new_token()
        remote_ps1 = self._remote_path(token, ".ps1")
        remote_cer = self._remote_path(token, ".cer")
        timeout_s = self._timeout_for(action)
        attempted: list[str] = []  # every remote path we tried to create, for cleanup
        try:
            attempted.append(remote_ps1)
            problem = await self._upload(self._script_path, remote_ps1, timeout_s)
            if problem is None and cert_path is not None:
                attempted.append(remote_cer)
                problem = await self._upload(cert_path, remote_cer, timeout_s)
            if problem is not None:
                return _make_result(action, session_id, ok=False, kind="upload_failed",
                                    error=problem)
            args = [*_PS_HEAD, remote_ps1, "-Action", action, *script_args]
            if self._root:
                args += ["-Root", self._root]
            return await self._run(action, session_id, args, timeout_s)
        finally:
            for path in attempted:
                await self._delete_quietly(path)

    async def _upload(self, local: Path, remote: str, timeout_s: float) -> str | None:
        """Upload one file. Returns None on success, otherwise a human-readable problem."""
        name = ntpath.basename(remote)
        try:
            res = await self._client.file_upload(str(local), remote, timeout_s=timeout_s)
        except Exception as exc:
            return f"upload of {name} failed: {str(exc) or type(exc).__name__}"
        if isinstance(res, dict) and res.get("ok"):
            return None
        detail = res.get("error") if isinstance(res, dict) else None
        return f"upload of {name} failed: {detail or 'agent reported ok=false'}"

    async def _run(self, action: str, session_id: str, args: list[str],
                   timeout_s: float) -> TargetResult:
        try:
            raw = await self._client.run_exe(_POWERSHELL, args,
                                             timeout_ms=int(timeout_s * 1000))
        except TimeoutError:
            return _make_result(action, session_id, ok=False, kind="timeout",
                                error=f"mitm_target.ps1 did not finish within {timeout_s:g}s")
        except Exception as exc:
            return _make_result(action, session_id, ok=False, kind="transport",
                                fallback_state="unreachable",
                                error=f"agent call failed: {str(exc) or type(exc).__name__}")
        return _from_run(action, session_id, raw, timeout_s)

    async def _delete_quietly(self, path: str) -> None:
        """Best-effort delete. Retries without no_trash when the agent refuses it.

        Cleanup never raises and never changes the result of the script call.
        """
        try:
            res = await asyncio.wait_for(
                self._client.file_delete(path, no_trash=True), _CLEANUP_TIMEOUT_S)
            if isinstance(res, dict) and res.get("ok"):
                return
            await asyncio.wait_for(
                self._client.file_delete(path, no_trash=False), _CLEANUP_TIMEOUT_S)
        except Exception:
            return
