"""Unit tests for tls_manage (observe-only TLS plaintext capture).

Covers the orchestrator layer: the install / remove actuator gate, target
routing (VA vs module!export), list / stream projection, HTTP reassembly
across records, HAR skeleton shape, and the TlsMixin client facade
(base64 capture encoding and the absent-service degrade). The umagent C++
engine is exercised separately.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from pry.agent_client.tls import TlsMixin
from pry.config import PryConfig
from pry.findings import FindingsLedger
from pry.generated import pry_pb2 as pb
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.mcp.tools import Context
from pry.mcp.tools import tls as tls_tool
from pry.mcp.tools.tls import (
    TLS_ACTIONS,
    _tls_http_reassemble,
    _tls_parse_va,
    _tls_pair_http,
    _tls_to_har,
)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class _FakeTlsClient:
    """Satisfies the TlsMixin surface the tls_manage tool consumes."""

    def __init__(self, *, install_id=7, records=None, hooks=None,
                 dropped=0, last_seq=0):
        self.tls = object()  # sentinel: TlsInspect stub is "present"
        self._install_id = install_id
        self._records = list(records or [])
        self._hooks = list(hooks or [])
        self._dropped = dropped
        self._last_seq = last_seq
        self.last_install_kw: dict[str, Any] | None = None
        self.last_remove_kw: dict[str, Any] | None = None
        self.last_list_kw: dict[str, Any] | None = None
        self.last_poll_kw: dict[str, Any] | None = None

    async def tls_install(self, **kw):
        self.last_install_kw = kw
        return {"ok": True, "error": "", "hook_id": self._install_id,
                "resolved_va": int(kw.get("target_va") or 0),
                "resolved_symbol": kw.get("target_symbol") or ""}

    async def tls_remove(self, **kw):
        self.last_remove_kw = kw
        return {"ok": True, "error": ""}

    async def tls_list(self, **kw):
        self.last_list_kw = kw
        return {"ok": True, "hooks": list(self._hooks)}

    async def tls_poll(self, **kw):
        self.last_poll_kw = kw
        return {"ok": True, "records": list(self._records),
                "last_seq": self._last_seq, "dropped": self._dropped}


class _FakeSession:
    """Minimal Session shim: single umagent view, same as test_net."""

    def __init__(self, client: _FakeTlsClient) -> None:
        self._client = client
        self.clients = {"lab.user": client}
        self.primary = "lab.user"

    def resolve_view_name(self, name: str = "", client_id: str = "") -> str:
        n = (name or "").strip().lower()
        if n.endswith(".kernel"):
            return n
        if n and n != "lab.user":
            return n
        return "lab.user"

    def require_client(self, name: str = ""):
        n = (name or "").strip().lower()
        if n.endswith(".kernel"):
            raise RuntimeError(f"not connected: {n}")
        return self._client

    def assert_allowed(self, tool, action, args):
        return None

    def stamp_needed(self, view: str) -> bool:
        return False

    def target_stamp(self, name: str = ""):
        return None

    def record_tool_call(self, *args, **kwargs) -> None:
        return None


def _mk_ctx(tmp_path: Path, client: _FakeTlsClient, *,
            allow_tls: bool = False) -> Context:
    cfg = PryConfig()
    cfg.security.allow_tls_capture = allow_tls
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    session = _FakeSession(client)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida),
                        tmp_path / "artifacts")
    return Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge)


async def _call_tool(server, name: str, args: dict) -> dict:
    result = await server.call_tool(name, args)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = json.loads(text) if text else {}
    return body


def _build(ctx: Context) -> FastMCP:
    mcp = FastMCP("pry-tls-test")
    tls_tool.register(mcp, ctx)
    return mcp


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def test_tls_actions_enumerate_every_verb() -> None:
    assert TLS_ACTIONS == ["install", "remove", "list", "stream", "http",
                           "actions"]


def test_parse_va_hex_and_decimal_only() -> None:
    assert _tls_parse_va("0x7ff600001000") == 0x7FF600001000
    assert _tls_parse_va("0X1F") == 0x1F
    assert _tls_parse_va("4096") == 4096
    assert _tls_parse_va("libssl!SSL_read") is None
    assert _tls_parse_va("") is None
    assert _tls_parse_va("0xZZ") is None


def test_reassemble_joins_get_split_across_two_records() -> None:
    records = [
        {"seq": 1, "hook_id": 3, "tid": 9, "direction": "write",
         "captured_b64": _b64(b"GET /index.html HTTP/1.1\r\nHost: exa"),
         "truncated": False},
        {"seq": 2, "hook_id": 3, "tid": 9, "direction": "write",
         "captured_b64": _b64(b"mple.com\r\nUser-Agent: t\r\n\r\n"),
         "truncated": False},
    ]
    msgs = _tls_http_reassemble(records)
    assert len(msgs) == 1
    m = msgs[0]
    assert m["direction"] == "write"
    assert m["start_line"] == "GET /index.html HTTP/1.1"
    assert m["headers"]["Host"] == "example.com"
    assert m["headers"]["User-Agent"] == "t"
    assert m["body"] == ""
    assert m["bytes_len"] == len(b"GET /index.html HTTP/1.1\r\nHost: "
                                 b"example.com\r\nUser-Agent: t\r\n\r\n")
    assert m["truncated"] is False


def test_reassemble_frames_body_by_content_length() -> None:
    records = [
        {"seq": 1, "hook_id": 1, "tid": 2, "direction": "read",
         "captured_b64": _b64(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"),
         "truncated": False},
        {"seq": 2, "hook_id": 1, "tid": 2, "direction": "read",
         "captured_b64": _b64(b"lo"), "truncated": False},
    ]
    msgs = _tls_http_reassemble(records)
    assert len(msgs) == 1
    assert msgs[0]["start_line"] == "HTTP/1.1 200 OK"
    assert msgs[0]["body"] == "hello"


def test_reassemble_marks_cut_message_truncated() -> None:
    records = [
        {"seq": 1, "hook_id": 1, "tid": 2, "direction": "read",
         "captured_b64": _b64(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nab"),
         "truncated": True},
    ]
    msgs = _tls_http_reassemble(records)
    assert len(msgs) == 1
    assert msgs[0]["body"] == "ab"
    assert msgs[0]["truncated"] is True


def test_reassemble_never_raises_on_garbage() -> None:
    assert _tls_http_reassemble([]) == []
    assert _tls_http_reassemble(None) == []  # type: ignore[arg-type]
    junk = [None, 5, "x", {}, {"captured_b64": "!!!not base64"},
            {"seq": "bogus", "captured_b64": _b64(b"\x00\x01binary")}]
    assert _tls_http_reassemble(junk) == []  # type: ignore[arg-type]


def test_pair_http_matches_request_to_response() -> None:
    records = [
        {"seq": 1, "hook_id": 1, "tid": 2, "direction": "write",
         "captured_b64": _b64(b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n")},
        {"seq": 2, "hook_id": 1, "tid": 2, "direction": "read",
         "captured_b64": _b64(b"HTTP/1.1 204 No Content\r\n\r\n")},
    ]
    pairs = _tls_pair_http(_tls_http_reassemble(records))
    assert len(pairs) == 1
    assert pairs[0]["request"]["start_line"] == "GET /a HTTP/1.1"
    assert pairs[0]["response"]["start_line"] == "HTTP/1.1 204 No Content"


def test_to_har_builds_valid_skeleton() -> None:
    records = [
        {"seq": 1, "hook_id": 1, "tid": 2, "direction": "write",
         "captured_b64": _b64(b"POST /v1 HTTP/1.1\r\nHost: h.test\r\n"
                              b"Content-Type: text/plain\r\n"
                              b"Content-Length: 2\r\n\r\nhi")},
        {"seq": 2, "hook_id": 1, "tid": 2, "direction": "read",
         "captured_b64": _b64(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                              b"Content-Length: 3\r\n\r\nyes")},
    ]
    har = _tls_to_har(_tls_pair_http(_tls_http_reassemble(records)))
    log = har["log"]
    assert log["version"] == "1.2"
    assert log["creator"]["name"] == "pry"
    assert len(log["entries"]) == 1
    e = log["entries"][0]
    assert e["request"]["method"] == "POST"
    assert e["request"]["url"] == "https://h.test/v1"
    assert e["request"]["postData"]["text"] == "hi"
    assert e["response"]["status"] == 200
    assert e["response"]["statusText"] == "OK"
    assert e["response"]["content"]["text"] == "yes"
    assert {"name": "Host", "value": "h.test"} in e["request"]["headers"]


def test_to_har_never_raises_on_empty_input() -> None:
    for pairs in ([], None, [None, "x"], [{}]):
        har = _tls_to_har(pairs)  # type: ignore[arg-type]
        assert har["log"]["version"] == "1.2"
        assert isinstance(har["log"]["entries"], list)


# ---------------------------------------------------------------------------
# Actuator gate + routing
# ---------------------------------------------------------------------------


async def test_install_refused_when_gate_off(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=False))
    body = await _call_tool(server, "tls_manage", {
        "action": "install", "pid": 4312, "pack": "openssl"})
    assert body.get("ok") is False
    assert (body.get("error") or {}).get("kind") == "not_allowed"
    assert client.last_install_kw is None


async def test_remove_refused_when_gate_off(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=False))
    body = await _call_tool(server, "tls_manage", {
        "action": "remove", "hook_id": 3})
    assert body.get("ok") is False
    assert (body.get("error") or {}).get("kind") == "not_allowed"
    assert client.last_remove_kw is None


async def test_install_allowed_when_gate_on(tmp_path) -> None:
    client = _FakeTlsClient(install_id=11)
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    body = await _call_tool(server, "tls_manage", {
        "action": "install", "pid": 4312, "pack": "openssl",
        "max_capture_bytes": 2048})
    assert body.get("ok") is True
    assert (body.get("data") or {}).get("hook_id") == 11
    assert client.last_install_kw == {
        "pid": 4312, "pack": "openssl", "target_symbol": "",
        "target_va": 0, "max_capture_bytes": 2048,
    }


async def test_install_routes_va_target_to_target_va(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    await _call_tool(server, "tls_manage", {
        "action": "install", "pid": 99, "pack": "",
        "target": "0x7ff600001000"})
    kw = client.last_install_kw
    assert kw["target_va"] == 0x7FF600001000
    assert kw["target_symbol"] == ""


async def test_install_routes_numeric_target_to_target_va(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    await _call_tool(server, "tls_manage", {
        "action": "install", "pid": 99, "pack": "", "target": "4096"})
    assert client.last_install_kw["target_va"] == 4096
    assert client.last_install_kw["target_symbol"] == ""


async def test_install_routes_module_export_to_target_symbol(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    await _call_tool(server, "tls_manage", {
        "action": "install", "pid": 99, "pack": "",
        "target": "schannel!EncryptMessage"})
    kw = client.last_install_kw
    assert kw["target_symbol"] == "schannel!EncryptMessage"
    assert kw["target_va"] == 0


async def test_install_bad_pack_refused(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    body = await _call_tool(server, "tls_manage", {
        "action": "install", "pid": 99, "pack": "gnutls"})
    assert (body.get("error") or {}).get("kind") == "bad_arg"
    assert client.last_install_kw is None


async def test_remove_allowed_when_gate_on(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    body = await _call_tool(server, "tls_manage", {
        "action": "remove", "hook_id": 3})
    assert body.get("ok") is True
    assert client.last_remove_kw == {"hook_id": 3}


async def test_kernel_name_rejected_before_client(tmp_path) -> None:
    client = _FakeTlsClient()
    server = _build(_mk_ctx(tmp_path, client, allow_tls=True))
    body = await _call_tool(server, "tls_manage", {
        "action": "list", "name": "lab2.kernel"})
    assert body.get("ok") is False
    assert (body.get("error") or {}).get("kind") == "bad_arg"
    assert client.last_list_kw is None


async def test_actions_lists_every_verb(tmp_path) -> None:
    server = _build(_mk_ctx(tmp_path, _FakeTlsClient()))
    body = await _call_tool(server, "tls_manage", {"action": "actions"})
    verbs = set(((body.get("data") or {}).get("actions") or {}).keys())
    for v in ("install", "remove", "list", "stream", "http", "actions"):
        assert v in verbs, f"missing verb {v!r} in {verbs}"


# ---------------------------------------------------------------------------
# Read verbs: list / stream / http
# ---------------------------------------------------------------------------


async def test_list_projects_hook_rows(tmp_path) -> None:
    hooks = [{"hook_id": 3, "pid": 4312, "va": 0x1000, "symbol": "x!y",
              "pack": "openssl", "mode": "observe", "captures": 12,
              "active": True}]
    client = _FakeTlsClient(hooks=hooks)
    server = _build(_mk_ctx(tmp_path, client))
    body = await _call_tool(server, "tls_manage", {"action": "list",
                                                   "pid": 4312})
    assert body.get("ok") is True
    assert client.last_list_kw == {"pid": 4312}
    items = (body.get("data") or {}).get("items") or []
    assert len(items) == 1
    assert items[0]["hook_id"] == 3
    assert items[0]["captures"] == 12
    assert items[0]["active"] is True


async def test_stream_projects_preview_and_keeps_b64(tmp_path) -> None:
    raw = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
    records = [{"seq": 5, "hook_id": 3, "pid": 4312, "tid": 8,
                "direction": "write", "byte_len": len(raw),
                "captured_b64": _b64(raw), "truncated": False}]
    client = _FakeTlsClient(records=records, last_seq=5, dropped=2)
    server = _build(_mk_ctx(tmp_path, client))
    body = await _call_tool(server, "tls_manage", {
        "action": "stream", "hook_id": 3, "since_seq": 0, "limit": 10})
    assert body.get("ok") is True
    assert client.last_poll_kw == {"hook_id": 3, "since_seq": 0, "limit": 10}
    data = body.get("data") or {}
    assert data.get("last_seq") == 5
    assert data.get("dropped") == 2
    items = data.get("items") or []
    assert len(items) == 1
    assert items[0]["preview"].startswith("GET / HTTP/1.1")
    assert items[0]["captured_b64"] == _b64(raw)
    assert items[0]["seq"] == 5


async def test_http_verb_returns_pairs_and_har(tmp_path) -> None:
    records = [
        {"seq": 1, "hook_id": 3, "tid": 8, "direction": "write",
         "captured_b64": _b64(b"GET /x HTTP/1.1\r\nHost: h.test\r\n\r\n")},
        {"seq": 2, "hook_id": 3, "tid": 8, "direction": "read",
         "captured_b64": _b64(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")},
    ]
    client = _FakeTlsClient(records=records, last_seq=2)
    server = _build(_mk_ctx(tmp_path, client))
    body = await _call_tool(server, "tls_manage", {"action": "http",
                                                   "hook_id": 3})
    items = (body.get("data") or {}).get("items") or []
    assert len(items) == 1
    assert items[0]["request"]["start_line"] == "GET /x HTTP/1.1"
    assert items[0]["response"]["body"] == "ok"

    har_body = await _call_tool(server, "tls_manage", {
        "action": "http", "hook_id": 3, "as_har": True})
    har = har_body.get("data") or har_body
    assert har["log"]["version"] == "1.2"
    assert har["log"]["entries"][0]["request"]["url"] == "https://h.test/x"


# ---------------------------------------------------------------------------
# Client facade (TlsMixin)
# ---------------------------------------------------------------------------


class _StubPoll:
    def __init__(self, resp):
        self._resp = resp
        self.seen = None

    async def Poll(self, req, metadata=None, timeout=None):  # noqa: N802
        self.seen = req
        return self._resp


class _Facade(TlsMixin):
    def __init__(self, tls):
        self.tls = tls

    async def _call(self, fn, request, timeout=None, **kw):
        return await fn(request)


async def test_facade_poll_base64_encodes_captured_bytes() -> None:
    raw = b"\x00\xffAB"
    resp = pb.TlsCapturePollResponse(
        status=pb.OpStatus(ok=True),
        records=[pb.TlsCaptureRecord(seq=7, hook_id=3, pid=1, tid=2,
                                     direction="read", byte_len=len(raw),
                                     captured=raw, truncated=True)],
        last_seq=7, dropped=4,
    )
    stub = _StubPoll(resp)
    out = await _Facade(stub).tls_poll(hook_id=3, since_seq=6, limit=10)
    assert out["ok"] is True
    rec = out["records"][0]
    assert rec["captured_b64"] == base64.b64encode(raw).decode("ascii")
    assert base64.b64decode(rec["captured_b64"]) == raw
    assert rec["truncated"] is True and rec["seq"] == 7
    assert out["last_seq"] == 7 and out["dropped"] == 4
    assert stub.seen.hook_id == 3 and stub.seen.since_seq == 6
    json.dumps(out)  # the dict must be JSON-safe


async def test_facade_install_sends_observe_mode() -> None:
    class _StubInstall:
        seen = None

        async def Install(self, req, metadata=None, timeout=None):  # noqa: N802
            _StubInstall.seen = req
            return pb.TlsHookInstallResponse(status=pb.OpStatus(ok=True),
                                             hook_id=5, resolved_va=0x40,
                                             resolved_symbol="a!b")

    out = await _Facade(_StubInstall()).tls_install(pid=1, pack="nss")
    assert out == {"ok": True, "error": "", "hook_id": 5,
                   "resolved_va": 0x40, "resolved_symbol": "a!b"}
    assert _StubInstall.seen.mode == pb.TLS_HOOK_OBSERVE


async def test_facade_degrades_when_service_absent() -> None:
    facade = _Facade(None)
    for out in (await facade.tls_install(pid=1, pack="openssl"),
                await facade.tls_remove(hook_id=1),
                await facade.tls_list(),
                await facade.tls_poll()):
        assert out["ok"] is False
        assert out["kind"] == "agent_version"
        assert out["hint"] == "rebuild+redeploy the agent (TlsInspect service)"
