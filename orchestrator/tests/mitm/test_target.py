"""pry.mitm.target: TargetDriver against a FAKE agent client.

FakeClient records every call and returns canned outcomes (a dict is returned,
an exception instance is raised). Nothing here connects to a machine.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from pry.mitm import target as target_mod
from pry.mitm.target import TargetDriver, TargetResult, parse_script_output

REMOTE_DIR = r"C:\Windows\Temp"
SID = "sess-0001"
THUMB = "AB" * 20
PROXY = "10.0.0.5"
PROXY_PORT = 8080
PS_HEAD = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
SCRIPT_DEFAULT = Path(target_mod.__file__).parent / "target" / "mitm_target.ps1"


def _resolve(outcome: Any) -> Any:
    if isinstance(outcome, BaseException):
        raise outcome
    return outcome


def _script_json(**overrides: Any) -> str:
    body: dict[str, Any] = {
        "ok": True,
        "action": "begin",
        "session_id": SID,
        "steps": [{"name": "ca_guard", "ok": True, "detail": THUMB}],
        "residue": [],
        "state": "active",
        "version": "1",
    }
    body.update(overrides)
    return json.dumps(body)


def _run_outcome(stdout: str, exit_code: int = 0, stderr: str = "",
                 timed_out: bool = False) -> dict[str, Any]:
    return {"exit_code": exit_code, "stdout": stdout, "stderr": stderr, "timed_out": timed_out}


class FakeClient:
    """Records calls as (name, positional args, keyword args)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.upload_default: Any = {"ok": True, "error": ""}
        self.upload_by_suffix: dict[str, Any] = {}
        self.run_outcome: Any = _run_outcome(_script_json())
        self.delete_outcome: Any = {"ok": True, "error": ""}  # no_trash=True
        self.delete_retry_outcome: Any = {"ok": True, "error": ""}  # no_trash=False

    async def file_upload(self, local_path: str, remote_path: str, *,
                          timeout_s: float | None = None) -> Any:
        self.calls.append(("file_upload", (str(local_path), remote_path),
                           {"timeout_s": timeout_s}))
        outcome = self.upload_default
        for suffix, value in self.upload_by_suffix.items():
            if remote_path.endswith(suffix):
                outcome = value
        return _resolve(outcome)

    async def run_exe(self, exe: str, args: list[str] | None = None, workdir: str = "",
                      timeout_ms: int = 30000) -> Any:
        self.calls.append(("run_exe", (exe, list(args or [])),
                           {"workdir": workdir, "timeout_ms": timeout_ms}))
        return _resolve(self.run_outcome)

    async def file_delete(self, path: str, no_trash: bool = False) -> Any:
        self.calls.append(("file_delete", (path,), {"no_trash": no_trash}))
        return _resolve(self.delete_outcome if no_trash else self.delete_retry_outcome)

    def named(self, name: str) -> list[tuple[str, tuple[Any, ...], dict[str, Any]]]:
        return [c for c in self.calls if c[0] == name]


def _uploads(client: FakeClient) -> list[tuple[str, str]]:
    return [args for _, args, _ in client.named("file_upload")]


def _remote_paths(client: FakeClient) -> list[str]:
    return [remote for _, remote in _uploads(client)]


def _runs(client: FakeClient) -> list[tuple[str, list[str], int]]:
    return [(args[0], args[1], kwargs["timeout_ms"])
            for _, args, kwargs in client.named("run_exe")]


def _run_args(client: FakeClient) -> list[str]:
    runs = _runs(client)
    assert len(runs) == 1
    return runs[0][1]


def _deletes(client: FakeClient) -> list[tuple[str, bool]]:
    return [(args[0], kwargs["no_trash"]) for _, args, kwargs in client.named("file_delete")]


def _cert(tmp_path: Path) -> Path:
    cert = tmp_path / "ca.cer"
    cert.write_bytes(b"\x30\x82\x01\x00")
    return cert


# ------------------------------------------------------ argument vectors --


async def test_begin_argument_vector_and_temp_names(tmp_path: Path) -> None:
    client = FakeClient()
    res = await TargetDriver(client, remote_dir=REMOTE_DIR).begin(
        session_id=SID, cert_path=_cert(tmp_path), proxy_host=PROXY,
        proxy_port=PROXY_PORT, ttl_s=1800)

    assert res.ok is True
    ps1, cer = _remote_paths(client)
    assert re.fullmatch(r"C:\\Windows\\Temp\\pry_mitm_[0-9a-f]{8}\.ps1", ps1)
    assert cer == ps1[:-len(".ps1")] + ".cer"
    assert _runs(client) == [(
        "powershell.exe",
        [*PS_HEAD, ps1, "-Action", "begin", "-SessionId", SID, "-CertPath", cer,
         "-ProxyHost", PROXY, "-ProxyPort", "8080", "-TtlSeconds", "1800",
         "-GraceSeconds", "120", "-MaxTtlSeconds", "14400", "-BlockQuic", "1"],
        120000,
    )]


async def test_begin_block_quic_off_and_root_and_custom_grace(tmp_path: Path) -> None:
    client = FakeClient()
    driver = TargetDriver(client, remote_dir=REMOTE_DIR, root=r"C:\ProgramData\pry\mitm")
    await driver.begin(session_id=SID, cert_path=_cert(tmp_path), proxy_host=PROXY,
                       proxy_port=PROXY_PORT, ttl_s=60, grace_s=30, max_ttl_s=3600,
                       block_quic=False)
    ps1, cer = _remote_paths(client)
    assert _run_args(client) == [
        *PS_HEAD, ps1, "-Action", "begin", "-SessionId", SID, "-CertPath", cer,
        "-ProxyHost", PROXY, "-ProxyPort", "8080", "-TtlSeconds", "60",
        "-GraceSeconds", "30", "-MaxTtlSeconds", "3600", "-BlockQuic", "0",
        "-Root", r"C:\ProgramData\pry\mitm",
    ]


async def test_end_minimal_argument_vector() -> None:
    client = FakeClient()
    res = await TargetDriver(client, remote_dir=REMOTE_DIR).end()

    assert res.ok is True
    (ps1,) = _remote_paths(client)
    assert _run_args(client) == [*PS_HEAD, ps1, "-Action", "end"]


@pytest.mark.parametrize("method", ["end", "tick"])
async def test_end_and_tick_identity_flags(method: str) -> None:
    client = FakeClient()
    await getattr(TargetDriver(client, remote_dir=REMOTE_DIR), method)(
        session_id=SID, thumbprint=THUMB, proxy_host=PROXY, proxy_port=PROXY_PORT)

    (ps1,) = _remote_paths(client)
    assert _run_args(client) == [
        *PS_HEAD, ps1, "-Action", method, "-SessionId", SID, "-Thumbprint", THUMB,
        "-ProxyHost", PROXY, "-ProxyPort", "8080",
    ]


@pytest.mark.parametrize("method", ["end", "tick"])
async def test_end_and_tick_minimal_argument_vector(method: str) -> None:
    client = FakeClient()
    await getattr(TargetDriver(client, remote_dir=REMOTE_DIR), method)()

    (ps1,) = _remote_paths(client)
    assert _run_args(client) == [*PS_HEAD, ps1, "-Action", method]


async def test_renew_argument_vector() -> None:
    client = FakeClient()
    await TargetDriver(client, remote_dir=REMOTE_DIR).renew(
        session_id=SID, ttl_s=600, max_ttl_s=3600)

    (ps1,) = _remote_paths(client)
    assert _run_args(client) == [
        *PS_HEAD, ps1, "-Action", "renew", "-SessionId", SID, "-TtlSeconds", "600",
        "-MaxTtlSeconds", "3600",
    ]


@pytest.mark.parametrize("method", ["audit", "sweep"])
async def test_audit_and_sweep_argument_vector(method: str) -> None:
    client = FakeClient()
    await getattr(TargetDriver(client, remote_dir=REMOTE_DIR), method)()

    (ps1,) = _remote_paths(client)
    assert _run_args(client) == [*PS_HEAD, ps1, "-Action", method]


async def test_root_is_passed_as_dash_root_on_every_action() -> None:
    client = FakeClient()
    await TargetDriver(client, remote_dir=REMOTE_DIR, root=r"D:\pry root").audit()

    (ps1,) = _remote_paths(client)
    assert _run_args(client) == [*PS_HEAD, ps1, "-Action", "audit", "-Root", r"D:\pry root"]


async def test_default_script_is_uploaded_from_next_to_the_module() -> None:
    assert SCRIPT_DEFAULT.is_file()
    client = FakeClient()
    await TargetDriver(client).end()

    ((local, _remote),) = _uploads(client)
    assert local == str(SCRIPT_DEFAULT)


async def test_custom_script_path_is_uploaded(tmp_path: Path) -> None:
    script = tmp_path / "other.ps1"
    script.write_text("# test", encoding="utf-8")
    client = FakeClient()
    await TargetDriver(client, script_path=script).sweep()

    ((local, _remote),) = _uploads(client)
    assert local == str(script)


async def test_timeouts_default_and_begin_cap(tmp_path: Path) -> None:
    client = FakeClient()
    driver = TargetDriver(client, default_timeout_s=600)
    await driver.end()
    assert _runs(client)[-1][2] == 600000

    client.calls.clear()
    await driver.begin(session_id=SID, cert_path=_cert(tmp_path), proxy_host=PROXY,
                       proxy_port=PROXY_PORT, ttl_s=60)
    assert _runs(client)[-1][2] == 180000


# ------------------------------------------------------- temp file cleanup --


def _apply_scenario(client: FakeClient, scenario: str) -> None:
    if scenario == "ok":
        return
    if scenario == "timeout":
        client.run_outcome = _run_outcome("", timed_out=True)
    elif scenario == "transport":
        client.run_outcome = RuntimeError("agent gone")
    elif scenario == "script_crash":
        client.run_outcome = _run_outcome("", exit_code=3, stderr="boom")
    elif scenario == "bad_output":
        client.run_outcome = _run_outcome("no json here\n")
    elif scenario == "upload_ps1_false":
        client.upload_by_suffix[".ps1"] = {"ok": False, "error": "disk full"}
    elif scenario == "upload_ps1_raises":
        client.upload_by_suffix[".ps1"] = OSError("network down")
    elif scenario == "upload_cer_false":
        client.upload_by_suffix[".cer"] = {"ok": False, "error": "refused"}
    else:  # pragma: no cover - guard against a typo in the parametrize list
        raise AssertionError(scenario)


@pytest.mark.parametrize("scenario", [
    "ok", "timeout", "transport", "script_crash", "bad_output",
    "upload_ps1_false", "upload_ps1_raises", "upload_cer_false",
])
async def test_begin_temp_files_are_always_deleted(scenario: str, tmp_path: Path) -> None:
    client = FakeClient()
    _apply_scenario(client, scenario)
    await TargetDriver(client, remote_dir=REMOTE_DIR).begin(
        session_id=SID, cert_path=_cert(tmp_path), proxy_host=PROXY,
        proxy_port=PROXY_PORT, ttl_s=1800)

    uploaded = _remote_paths(client)
    assert uploaded, "at least the script upload must be attempted"
    deleted = _deletes(client)
    for remote in uploaded:
        assert (remote, True) in deleted
    assert [p for p, _ in deleted] == uploaded  # no retries: every delete succeeded
    if scenario.startswith("upload_"):
        assert _runs(client) == [], "a failed upload must not run the script"
    else:
        assert client.calls[-1][0] == "file_delete", "cleanup runs after the script call"


async def test_end_temp_file_deleted_when_run_times_out() -> None:
    client = FakeClient()
    _apply_scenario(client, "timeout")
    await TargetDriver(client, remote_dir=REMOTE_DIR).end()

    (ps1,) = _remote_paths(client)
    assert _deletes(client) == [(ps1, True)]


async def test_delete_retries_without_no_trash_when_refused() -> None:
    client = FakeClient()
    client.delete_outcome = {"ok": False, "error": "no_trash refused"}
    res = await TargetDriver(client, remote_dir=REMOTE_DIR).end()

    (ps1,) = _remote_paths(client)
    assert res.ok is True
    assert _deletes(client) == [(ps1, True), (ps1, False)]


async def test_delete_is_not_retried_when_first_delete_succeeds() -> None:
    client = FakeClient()
    await TargetDriver(client, remote_dir=REMOTE_DIR).end()

    (ps1,) = _remote_paths(client)
    assert _deletes(client) == [(ps1, True)]


async def test_cleanup_errors_never_mask_the_result() -> None:
    client = FakeClient()
    client.delete_outcome = RuntimeError("agent wedged")
    res = await TargetDriver(client, remote_dir=REMOTE_DIR).end()

    assert res.ok is True
    assert res.kind == ""
    (ps1,) = _remote_paths(client)
    assert _deletes(client) == [(ps1, True)]  # a raised error does not trigger a retry


async def test_retry_delete_error_is_swallowed() -> None:
    client = FakeClient()
    client.delete_outcome = {"ok": False, "error": "refused"}
    client.delete_retry_outcome = RuntimeError("gone")
    res = await TargetDriver(client, remote_dir=REMOTE_DIR).end()

    assert res.ok is True
    assert len(_deletes(client)) == 2


# ----------------------------------------------------------- error mapping --


async def test_upload_ok_false_is_upload_failed_and_script_not_run() -> None:
    client = FakeClient()
    client.upload_default = {"ok": False, "error": "boom"}
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == "upload_failed"
    assert res.state == "error"
    assert "boom" in res.error
    assert _runs(client) == []


async def test_upload_exception_is_upload_failed() -> None:
    client = FakeClient()
    client.upload_default = OSError("link down")
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == "upload_failed"
    assert "link down" in res.error
    assert _runs(client) == []


async def test_run_exception_is_transport_unreachable() -> None:
    client = FakeClient()
    client.run_outcome = RuntimeError("agent gone")
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == "transport"
    assert res.state == "unreachable"
    assert "agent gone" in res.error
    assert res.data == {}


async def test_run_timeout_exception_is_timeout() -> None:
    client = FakeClient()
    client.run_outcome = TimeoutError()
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == "timeout"
    assert res.state == "error"


async def test_timed_out_run_is_timeout() -> None:
    client = FakeClient()
    client.run_outcome = _run_outcome("partial", timed_out=True)
    res = await TargetDriver(client, default_timeout_s=5).end()

    assert res.ok is False
    assert res.kind == "timeout"
    assert res.state == "error"
    assert "5s" in res.error


async def test_no_json_on_exit_zero_is_bad_output_with_tails() -> None:
    client = FakeClient()
    client.run_outcome = _run_outcome("progress line\nno json\n", stderr="warning: x")
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == "bad_output"
    assert res.state == "error"
    assert res.data == {}
    assert res.stdout_tail == "progress line\nno json\n"
    assert res.stderr_tail == "warning: x"


async def test_broken_json_only_is_bad_output() -> None:
    client = FakeClient()
    client.run_outcome = _run_outcome("{not json}\n")
    res = await TargetDriver(client).end()

    assert res.kind == "bad_output"


async def test_failure_tails_are_the_last_two_kilobytes() -> None:
    client = FakeClient()
    stdout = "x" * 5000 + "END\n"
    client.run_outcome = _run_outcome(stdout)
    res = await TargetDriver(client).end()

    assert res.kind == "bad_output"
    assert len(res.stdout_tail) == 2048
    assert res.stdout_tail == stdout[-2048:]


async def test_crash_with_json_keeps_script_data_and_ok_false(tmp_path: Path) -> None:
    client = FakeClient()
    stdout = _script_json(
        ok=False, state="error", error="injected",
        steps=[{"name": "journal_arming", "ok": False, "detail": "x"}],
        residue=["cert:AB"],
    )
    client.run_outcome = _run_outcome(stdout, exit_code=3)
    res = await TargetDriver(client).begin(
        session_id=SID, cert_path=_cert(tmp_path), proxy_host=PROXY,
        proxy_port=PROXY_PORT, ttl_s=60)

    assert res.ok is False
    assert res.kind == "script_crash"
    assert res.state == "error"
    assert "exited with code 3" in res.error
    assert res.data["error"] == "injected"
    assert res.steps == [{"name": "journal_arming", "ok": False, "detail": "x"}]
    assert res.residue == ["cert:AB"]


async def test_crash_without_json_has_empty_data() -> None:
    client = FakeClient()
    client.run_outcome = _run_outcome("", exit_code=1, stderr="fatal")
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == "script_crash"
    assert res.data == {}
    assert res.stderr_tail == "fatal"


async def test_handled_ok_false_takes_script_verdict() -> None:
    client = FakeClient()
    client.run_outcome = _run_outcome(_script_json(
        ok=False, state="rolled_back", error="ca_guard: subject", residue=["cert:X"]))
    res = await TargetDriver(client).end()

    assert res.ok is False
    assert res.kind == ""
    assert res.state == "rolled_back"
    assert res.error == "ca_guard: subject"
    assert res.residue == ["cert:X"]
    assert res.stdout_tail != ""


async def test_handled_ok_true_is_clean_success(tmp_path: Path) -> None:
    client = FakeClient()
    client.run_outcome = _run_outcome(_script_json(
        ok=True, state="active", expires_utc="2026-11-30T12:30:00Z"))
    res = await TargetDriver(client).begin(
        session_id=SID, cert_path=_cert(tmp_path), proxy_host=PROXY,
        proxy_port=PROXY_PORT, ttl_s=60)

    assert res.ok is True
    assert res.kind == ""
    assert res.error == ""
    assert res.state == "active"
    assert res.session_id == SID
    assert res.data["expires_utc"] == "2026-11-30T12:30:00Z"
    assert res.stdout_tail == ""
    assert res.stderr_tail == ""


# ---------------------------------------------------------- JSON parsing --


def test_parse_tolerates_progress_crlf_and_trailing_blank_lines() -> None:
    out = "Preparing module...\r\n" + _script_json(action="tick") + "\r\n\r\n\n"
    parsed = parse_script_output(out)

    assert parsed is not None
    assert parsed["action"] == "tick"


def test_parse_last_json_line_wins() -> None:
    out = _script_json(action="first") + "\n" + _script_json(action="second") + "\n"
    parsed = parse_script_output(out)

    assert parsed is not None
    assert parsed["action"] == "second"


def test_parse_falls_back_to_last_valid_object_past_a_broken_line() -> None:
    out = _script_json(action="good") + "\n{broken\n"
    parsed = parse_script_output(out)

    assert parsed is not None
    assert parsed["action"] == "good"


@pytest.mark.parametrize("out", ["", "plain text\n", "[1, 2]\n", "{not json}\n"])
def test_parse_returns_none_without_an_object(out: str) -> None:
    assert parse_script_output(out) is None


def test_parse_empty_object_is_a_parsed_result() -> None:
    assert parse_script_output("{}\n") == {}


# ----------------------------------------------------- blocking residue --


@pytest.mark.parametrize(("entry", "blocking"), [
    ("cert:ABCDEF", True),
    ("firewall:PRY-MITM-abcdef12-quic", True),
    ("proxy_not_restored:ProxyServer", True),
    ("proxy_restore_error", True),
    ("verify_error", True),
    ("task:PRY-MITM-abcdef12", True),
    ("journal:teardown", True),
    ("file:session.json", True),
    ("proxy_drift:ProxyServer", False),
    ("proxy_drift:winhttp", False),
    ("proxy_unknown_owner", False),
    ("proxy_prior_unknown_disabled", False),
    ("proxy_applied:ProxyServer", False),
    ("user_root_cert:S-1-5-21-1", False),
    ("already_active", False),
    ("no_session", False),
])
def test_blocking_residue_classification(entry: str, blocking: bool) -> None:
    result = TargetResult(ok=False, action="audit", session_id="", state="teardown",
                          steps=[], residue=[entry], data={})

    assert result.blocking_residue == ([entry] if blocking else [])


def test_blocking_residue_keeps_order_and_drops_informational_entries() -> None:
    result = TargetResult(
        ok=False, action="audit", session_id="", state="teardown", steps=[],
        residue=["proxy_drift:ProxyServer", "cert:AA", "user_root_cert:S-1", "file:a.cer",
                 "task:PRY-MITM-x"],
        data={},
    )

    assert result.blocking_residue == ["cert:AA", "file:a.cer", "task:PRY-MITM-x"]


def test_to_dict_is_serialisable_and_carries_blocking_residue() -> None:
    result = TargetResult(
        ok=False, action="end", session_id=SID, state="teardown",
        steps=[{"name": "verify", "ok": False, "detail": "blocking=1"}],
        residue=["cert:AB", "proxy_drift:ProxyServer"], data={"state": "teardown"},
        error="still present", kind="script_crash", stdout_tail="o", stderr_tail="e",
    )
    as_dict = result.to_dict()

    assert as_dict["blocking_residue"] == ["cert:AB"]
    assert as_dict["residue"] == ["cert:AB", "proxy_drift:ProxyServer"]
    assert as_dict["kind"] == "script_crash"
    assert as_dict["stdout_tail"] == "o"
    assert as_dict["stderr_tail"] == "e"
    json.dumps(as_dict)


# ------------------------------------------------------ bad arguments --

BEGIN_OK = {"session_id": SID, "proxy_host": PROXY, "proxy_port": PROXY_PORT, "ttl_s": 1800}
RENEW_OK = {"session_id": SID, "ttl_s": 600}

BAD_CASES = [
    pytest.param("begin", {"session_id": "short"}, id="begin-short-session"),
    pytest.param("begin", {"session_id": "has space in it"}, id="begin-session-space"),
    pytest.param("begin", {"session_id": "x" * 65}, id="begin-session-too-long"),
    pytest.param("begin", {"session_id": None}, id="begin-session-missing"),
    pytest.param("begin", {"proxy_host": "bad host!"}, id="begin-host-chars"),
    pytest.param("begin", {"proxy_host": ""}, id="begin-host-missing"),
    pytest.param("begin", {"proxy_port": 0}, id="begin-port-zero"),
    pytest.param("begin", {"proxy_port": 65536}, id="begin-port-high"),
    pytest.param("begin", {"proxy_port": True}, id="begin-port-bool"),
    pytest.param("begin", {"ttl_s": 0}, id="begin-ttl-zero"),
    pytest.param("begin", {"ttl_s": 14401}, id="begin-ttl-over-max"),
    pytest.param("begin", {"grace_s": -1}, id="begin-grace-negative"),
    pytest.param("begin", {"max_ttl_s": 0}, id="begin-max-ttl-zero"),
    pytest.param("end", {"session_id": "short"}, id="end-short-session"),
    pytest.param("end", {"thumbprint": "XYZ"}, id="end-bad-thumbprint"),
    pytest.param("end", {"thumbprint": "A" * 39}, id="end-short-thumbprint"),
    pytest.param("end", {"proxy_host": "a b"}, id="end-host-space"),
    pytest.param("end", {"proxy_port": -1}, id="end-port-negative"),
    pytest.param("end", {"proxy_port": 65536}, id="end-port-high"),
    pytest.param("tick", {"session_id": "short"}, id="tick-short-session"),
    pytest.param("tick", {"thumbprint": "G" * 40}, id="tick-bad-thumbprint"),
    pytest.param("tick", {"proxy_port": 70000}, id="tick-port-high"),
    pytest.param("renew", {"session_id": ""}, id="renew-session-missing"),
    pytest.param("renew", {"session_id": "short"}, id="renew-short-session"),
    pytest.param("renew", {"ttl_s": 0}, id="renew-ttl-zero"),
    pytest.param("renew", {"ttl_s": 14401}, id="renew-ttl-over-max"),
]


def _kwargs_for(method: str, cert: Path) -> dict[str, Any]:
    if method == "begin":
        return {**BEGIN_OK, "cert_path": cert}
    if method == "renew":
        return dict(RENEW_OK)
    return {}


@pytest.mark.parametrize(("method", "override"), BAD_CASES)
async def test_bad_arguments_are_bad_arg_and_never_touch_the_client(
        method: str, override: dict[str, Any], tmp_path: Path) -> None:
    client = FakeClient()
    driver = TargetDriver(client, remote_dir=REMOTE_DIR)
    kwargs = {**_kwargs_for(method, _cert(tmp_path)), **override}

    res = await getattr(driver, method)(**kwargs)

    assert res.ok is False
    assert res.kind == "bad_arg"
    assert res.error
    assert client.calls == []


async def test_begin_missing_cert_is_bad_arg_before_any_io(tmp_path: Path) -> None:
    client = FakeClient()
    res = await TargetDriver(client).begin(**{**BEGIN_OK, "cert_path": tmp_path / "nope.cer"})

    assert res.kind == "bad_arg"
    assert client.calls == []


@pytest.mark.parametrize("method", ["end", "audit", "sweep"])
async def test_root_with_shell_metacharacters_is_bad_arg(method: str) -> None:
    client = FakeClient()
    driver = TargetDriver(client, root='C:\\ProgramData"; calc')

    res = await getattr(driver, method)()

    assert res.kind == "bad_arg"
    assert client.calls == []


async def test_valid_arguments_do_reach_the_client() -> None:
    client = FakeClient()
    res = await TargetDriver(client).renew(**RENEW_OK)

    assert res.ok is True
    assert len(client.named("run_exe")) == 1


def test_rollback_failed_residue_is_blocking():
    r = TargetResult(ok=False, action="begin", session_id="s" * 8, state="rollback_failed",
                     steps=[], residue=["rollback_failed"], data={})
    assert r.blocking_residue == ["rollback_failed"]
