"""Item 10 — ``file_manage(action='yara')`` was unusable and misreported.

The session got::

    {"error": "yara-python not installed (pip install pry[yara])",
     "kind": "unknown", "class": "internal", "retryable": false}

Two defects, both covered here.

**(a) Taxonomy.** A missing optional dependency is a setup fact, not an
orchestrator bug: ``class='unavailable'`` with its own kind
(``yara_absent``, following ``driver_absent``), non-retryable, and a
hint that says what to install.

**(b) Reachability.** The ``[yara]`` extra is correctly declared (also
asserted here, since the error text promises it), but a stock install
still could not run a single rule. A pure-Python fallback now serves the
common case — rules whose strings are hex byte patterns — through the
same pattern engine as ``memory_manage(action='pattern_scan')``. It is
never silent: the response names the engine, and a rule outside the
fallback's grammar is refused with the reason rather than
under-reported.
"""
from __future__ import annotations

import asyncio
import hashlib
import json as _json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from pry import yara as ymod
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp._error_class import classify
from pry.mcp.error_maps import KNOWN_KINDS
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session

# 0x55 0x8B 0xEC 0x83 0xEC 0x28 0x53 0x56 = the x86 prologue the session
# was hunting; the E8/85C0 pair is a call-then-test.
BLOB = (b"\x90\x90"
        b"\x55\x8b\xec\x83\xec\x28\x53\x56"
        b"filler"
        b"\xe8\x11\x22\x33\x44\x85\xc0")

RULE_HEX = """
rule prologue : windows x86
{
    meta:
        author = "pry"
        score = 7
        verified = true
    strings:
        $a = { 55 8B EC 83 EC ?? 53 56 }
        $b = { E8 ?? ?? ?? ?? 85 C0 }
    condition:
        all of them
}
"""


# ------------------------------------------------------- (a) taxonomy ----


def test_yara_absent_is_a_registered_unavailable_kind():
    assert "yara_absent" in KNOWN_KINDS
    cls, retryable = classify("yara_absent")
    assert cls == "unavailable"
    assert retryable is False


def test_yara_unavailable_carries_the_kind_and_a_hint():
    exc = ymod.YaraUnavailable("rule uses a text string")
    assert exc.kind == "yara_absent"
    # The message still names the package (the SDK's graceful-degradation
    # test matches on it) and the hint says how to fix it.
    assert "yara-python" in str(exc)
    assert "pry[yara]" in exc.hint


def test_yara_extra_is_declared_and_names_yara_python():
    """The error text promises ``pip install pry[yara]`` — make the
    packaging actually honour it."""
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    extras = data["project"]["optional-dependencies"]
    assert "yara" in extras, "the [yara] extra the error text names is gone"
    assert any(req.replace("-", "_").startswith("yara_python")
               for req in extras["yara"]), extras["yara"]


# ------------------------------------------------------- (b) fallback ----


def test_fallback_matches_a_hex_rule_with_wildcards():
    rows = ymod.fallback_scan(BLOB, RULE_HEX)
    assert len(rows) == 1
    m = rows[0]
    assert m["rule"] == "prologue"
    assert m["tags"] == ["windows", "x86"]
    assert m["meta"] == {"author": "pry", "score": 7, "verified": True}
    offs = {s["identifier"]: s["offset"] for s in m["strings"]}
    assert offs == {"$a": 2, "$b": 16}


def test_fallback_wildcard_is_what_matches():
    """`83 EC ??` matches; pinning the wrong byte must not."""
    assert ymod.fallback_scan(BLOB, RULE_HEX)
    pinned = RULE_HEX.replace("83 EC ?? 53 56", "83 EC 30 53 56")
    assert ymod.fallback_scan(BLOB, pinned) == []


def test_fallback_conditions():
    miss = RULE_HEX.replace("$b = { E8 ?? ?? ?? ?? 85 C0 }",
                            "$b = { DE AD BE EF }")
    assert ymod.fallback_scan(BLOB, miss) == [], "all of them: one missing"
    assert ymod.fallback_scan(
        BLOB, miss.replace("all of them", "any of them"))
    assert ymod.fallback_scan(
        BLOB, miss.replace("all of them", "1 of them"))
    assert ymod.fallback_scan(
        BLOB, miss.replace("all of them", "2 of them")) == []
    assert ymod.fallback_scan(
        BLOB, miss.replace("all of them", "$a and not $b"))
    assert ymod.fallback_scan(
        BLOB, miss.replace("all of them", "$a and $b")) == []


def test_fallback_counts_instances_without_materializing_them():
    """A string's hit count is reported; the matcher is lazy so a short
    pattern over a huge image cannot build a million-element list."""
    rows = ymod.fallback_scan(
        b"\x90" * 8, "rule t { strings: $a = { 90 90 } condition: $a }")
    assert rows[0]["strings"][0]["instances"] == 7   # overlapping, as live
    assert rows[0]["strings"][0]["offset"] == 0


def test_fallback_ignores_comments():
    src = RULE_HEX.replace("strings:",
                           "/* a block comment with } braces */\n    strings:")
    src = src.replace("condition:", "// trailing note\n    condition:")
    assert len(ymod.fallback_scan(BLOB, src)) == 1


@pytest.mark.parametrize("rule, needle", [
    ('rule t { strings: $s = "text" condition: $s }', "hex-byte strings"),
    ('rule t { strings: $s = /ab+c/ condition: $s }', "hex-byte strings"),
    ('rule t { strings: $s = { 55 [4-8] 8B } condition: $s }', "jumps"),
    ('rule t { strings: $s = { ( 55 | 56 ) } condition: $s }', "jumps"),
    ('rule t { condition: uint16(0) == 0x5A4D }', "no strings"),
    ('rule t { strings: $s = { 55 8B } condition: filesize > 10 }',
     "outside the fallback grammar"),
    # An undeclared $id is a rule error in YARA; evaluating it as
    # "absent" would turn a broken rule into a clean scan.
    ('rule t { strings: $s = { 55 8B } condition: $s and $nope }',
     "outside the fallback grammar"),
    ('rule t { strings: $s = { 55 8B } condition: any of ($s*) }',
     "outside the fallback grammar"),
])
def test_rules_outside_the_fallback_are_named_not_guessed(rule, needle):
    """Each refusal must say WHY — an under-report would read as a clean
    scan."""
    if ymod.yara_available():
        pytest.skip("yara-python installed: the real engine runs these")
    engine, why, kind = ymod.resolve_engine(rule)
    assert engine == "", f"fallback claimed {rule!r}"
    assert needle in why, why
    # Valid YARA that this fallback cannot run -> availability, not a
    # bad rule. (A rule that is itself broken is covered separately.)
    assert kind == "yara_absent", rule


def test_resolve_engine_picks_the_available_engine():
    engine, why, kind = ymod.resolve_engine(RULE_HEX)
    assert (why, kind) == ("", "")
    assert engine == (ymod.ENGINE_YARA if ymod.yara_available()
                      else ymod.ENGINE_FALLBACK)


def test_a_broken_rule_is_bad_rule_not_unavailable():
    """"Unavailable" would tell the caller to install something; the
    rule is just wrong, and no install fixes it."""
    engine, why, kind = ymod.resolve_engine(
        "rule t { strings: $a = { 55 ZZ EC } condition: $a }")
    assert engine == ""
    assert kind == "bad_rule"
    assert "bad pattern token" in why
    assert "bad_rule" in KNOWN_KINDS
    assert classify("bad_rule") == ("bad_arg", False)


def test_a_rule_that_does_not_compile_is_bad_rule(monkeypatch):
    """Same verdict on the yara-python path: validate before pulling the
    target file, and call a syntax error a syntax error."""
    import types

    def _boom(**kw):
        raise SyntaxError("line 1: unexpected }")

    monkeypatch.setattr(ymod, "_yara",
                        types.SimpleNamespace(compile=_boom))
    engine, why, kind = ymod.resolve_engine("rule t { condition: }")
    assert engine == ""
    assert kind == "bad_rule"
    assert "does not compile" in why


def test_scan_blob_raises_the_typed_error_when_nothing_can_run_it():
    if ymod.yara_available():
        pytest.skip("yara-python installed")
    with pytest.raises(ymod.YaraUnavailable) as exc:
        ymod.yara_scan_blob(BLOB, 'rule t { strings: $s = "x" condition: $s }')
    assert exc.value.kind == "yara_absent"


# ---------------------------------------------------- through the tool ----
# (asyncio_mode='auto' in pyproject runs the async tests below; no
# module-level pytestmark, which would also hit the sync tests above.)


class _YFake:
    def __init__(self, host: str, port: int, token: str, timeout_ms: int,
                 max_inflight: int = 16) -> None:
        self.host, self.port, self.token = host, port, token
        self.last_op_ts: float = 0.0

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}",
                "driver_state": "DRIVER_SERVICE", "boot_epoch_ms": 1}

    async def file_download(self, remote_path: str, local_path: str,
                            offset: int = 0, length: int = 0) -> dict:
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(BLOB)
        return {"path": local_path, "bytes": len(BLOB),
                "sha256": hashlib.sha256(BLOB).hexdigest()}


async def _call(server, tool: str, args: dict) -> dict:
    token = CLIENT_ID.set("peer-yara")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = _json.loads(text) if text else {}
    merged: dict = {}
    if isinstance(body.get("data"), dict):
        merged.update(body["data"])
    if isinstance(body.get("error"), dict):
        merged.update(body["error"])
    merged.setdefault("ok", body.get("ok"))
    return merged


async def _server(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _YFake)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _YFake)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0):
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    art = tmp_path / "artifacts"
    (art / "spill").mkdir(parents=True, exist_ok=True)
    cfg.artifacts.dir = str(art)
    session = Session(cfg)
    ledger = FindingsLedger(art / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), art)
    clients_reg = ClientRegistry()
    leases_mgr = LeaseManager(
        publish_event=lambda ev: asyncio.create_task(clients_reg.publish(ev)))
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg, leases=leases_mgr,
                  ownership=OwnershipRegistry())
    server = build_server(ctx)
    await _call(server, "target_manage", {"action": "connect"})
    return server


async def test_tool_runs_a_hex_rule_and_names_the_engine(tmp_path,
                                                         monkeypatch):
    server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys", "rule": RULE_HEX})
    assert body["ok"] is True, body
    assert body["count"] == 1
    assert body["engine"] in ("yara-python", "hex-fallback")
    if body["engine"] == "hex-fallback":
        assert "not yara-python" in body["note"]


async def test_tool_refusal_is_unavailable_not_internal(tmp_path,
                                                        monkeypatch):
    """The reported defect, end to end."""
    if ymod.yara_available():
        pytest.skip("yara-python installed: nothing to refuse")
    server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys",
        "rule": 'rule t { strings: $s = "text" condition: $s }'})
    assert body["ok"] is False
    assert body["kind"] == "yara_absent"
    assert body["class"] == "unavailable"
    assert body["retryable"] is False
    assert "pry[yara]" in body["hint"]
    # and it says which part of the rule it could not run
    assert "hex-byte strings" in body["error"]


async def test_tool_broken_rule_is_bad_arg_not_unavailable(tmp_path,
                                                           monkeypatch):
    server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys",
        "rule": "rule t { strings: $a = { 55 ZZ } condition: $a }"})
    assert body["ok"] is False
    assert body["kind"] == "bad_rule"
    assert body["class"] == "bad_arg"
    assert body["retryable"] is False


async def test_tool_missing_rule_is_bad_arg(tmp_path, monkeypatch):
    """No rule is the caller's mistake, not an availability verdict."""
    server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys"})
    assert body["ok"] is False
    assert body["kind"] == "bad_arg"
    assert body["class"] == "bad_arg"


async def test_tool_clean_scan_still_names_the_engine(tmp_path, monkeypatch):
    server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys",
        "rule": "rule t { strings: $a = { DE AD BE EF } condition: $a }"})
    assert body["ok"] is True, body
    assert body["count"] == 0
    assert body["engine"]
