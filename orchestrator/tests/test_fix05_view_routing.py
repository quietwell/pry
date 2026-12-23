"""Fix-05 — user-view routing.

(a) ``connect(views='both')`` leaves the caller focused on
    ``'<machine>.kernel'`` (the full-service view), not on the
    last-connected ``'<machine>.user'``.
(b) The RPC wrapper transparently reroutes an UNIMPLEMENTED call to the
    linked sibling view of the same machine (single retry — never
    ping-ponged), records the detour for the response envelope, and
    leaves every other error alone. The guard surfaces the detour as
    ``env["routed_via"]`` + a warning line.

Fakes only: no gRPC channel, no network, no lab machine.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import grpc
import pytest
from fastmcp import FastMCP

from pry.agent_client import AgentClient
from pry.agent_client._errors import AgentRpcError
from pry.agent_client.client import ROUTED_VIA, _record_routed
from pry.config import PryConfig, load_config
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.mcp import tools as tools_mod
from pry.mcp.tools import Context
from pry.mcp.tools import net as net_tool
from pry.mcp.tools import svc as svc_tool
from pry.mcp.tools import tls as tls_tool
from pry.mcp.tools.net import _kernel_pin_can_route
from pry.mcp.tools.target.connect import do_connect
from pry.session import Session

# --------------------------------------------------------------------------- #
# fakes
# --------------------------------------------------------------------------- #


class _FakeRpcError(grpc.RpcError):
    """Minimal gRPC transport error: code() + details() is all the
    error normalization reads."""

    def __init__(self, code: grpc.StatusCode, details: str) -> None:
        super().__init__(details)
        self._code = code
        self._details = details

    def code(self) -> grpc.StatusCode:  # type: ignore[override]
        return self._code

    def details(self) -> str:  # type: ignore[override]
        return self._details


class _Stub:
    """Fake service stub: instance attributes, like real grpc stubs, so
    getattr(stub, 'RunShell') is a plain callable (not a bound method)."""

    def __init__(self, **methods) -> None:
        for name, fn in methods.items():
            setattr(self, name, fn)


class _StreamCall:
    """Fake server-streaming call object: yields ``msgs`` then, if set,
    raises ``err``."""

    def __init__(self, msgs, err=None) -> None:
        self._msgs = list(msgs)
        self._err = err
        self.cancelled = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self._msgs:
            return self._msgs.pop(0)
        if self._err is not None:
            raise self._err
        raise StopAsyncIteration

    def cancel(self) -> None:
        self.cancelled = True


def _linked_clients() -> tuple[AgentClient, AgentClient]:
    """A kernel/user pair of the same machine, linked like the session
    links them after connect(views='both')."""
    user = AgentClient("127.0.0.1", 1, "t")
    kern = AgentClient("127.0.0.1", 1, "t")
    user.view_name, kern.view_name = "m.user", "m.kernel"
    user.fallback, kern.fallback = kern, user
    return user, kern


def _unimpl_rpc(method: str, details: str):
    async def rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        raise _FakeRpcError(grpc.StatusCode.UNIMPLEMENTED, details)

    rpc._method = method
    return rpc


# --------------------------------------------------------------------------- #
# (a) focus after connect(views='both')
# --------------------------------------------------------------------------- #


class _ViewClient:
    endpoint = "10.0.0.9:50099"


class _Ctx:
    """Minimal do_connect() context: a real Session (so the focus
    machinery under test is real) with the transport plumbing faked."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.cfg = session.cfg
        self.clients = None
        self._machine_info_seen: dict = {}

    def start_event_pump(self, view: str) -> None:  # noqa: ARG002
        pass

    def get_current_session_id(self, cid):  # noqa: ARG001
        return "sid"


def _fake_connect(s: Session):
    """Stand-in for Session.connect that mimics its focus behaviour
    (each connected view auto-focuses its caller on its own kind — the
    last kind connected wins, which is the bug under test)."""

    async def connect(host=None, port=None, token=None, *,  # noqa: ARG001
                      name="kernel", machine=None,  # noqa: ARG001
                      owner=None, force=False, focus=True):  # noqa: ARG001
        label, _, kind = name.partition(".")
        key = f"{label}.{kind}"
        s.clients[key] = _ViewClient()
        if owner and (focus or owner not in s._focus):
            s._set_focus_entry(owner, label, kind)
        return {"ok": True, "view": key, "machine": label}

    return connect


def _connect_both(*, focus: bool = True) -> tuple[Session, dict]:
    s = Session(PryConfig())
    s.connect = _fake_connect(s)
    ctx = _Ctx(s)
    out = json.loads(_run_do_connect(ctx, focus=focus))
    return s, out


def _run_do_connect(ctx, *, focus: bool) -> str:
    return asyncio.new_event_loop().run_until_complete(do_connect(
        ctx, machine="lab2", name="", views="both", host="", port=0,
        token="", method="", force=False, focus=focus, verbose=False,
        auto_prepare=False))


def test_both_connects_focus_kernel_not_user(monkeypatch):
    monkeypatch.setattr(Session, "start_boot_monitor",
                        lambda self, *a, **k: None)
    s, out = _connect_both()
    assert out["ok"] is True
    assert out["views"]["kernel"]["ok"] is True
    assert out["views"]["user"]["ok"] is True
    # the fix: focus is re-asserted on the kernel view even though the
    # user view connected last
    assert out["focus"] == "lab2.kernel"
    assert s.resolve_view_name("") == "lab2.kernel"
    assert s.focus_of("anonymous") == {
        "machine": "lab2", "kind": "kernel"}


def test_focus_false_callers_stay_untouched(monkeypatch):
    monkeypatch.setattr(Session, "start_boot_monitor",
                        lambda self, *a, **k: None)
    s, out = _connect_both(focus=False)
    # no re-assert, no focus stamp in the response
    assert "focus" not in out
    assert s.focus_of("anonymous")["kind"] == "kernel"  # untouched


# --------------------------------------------------------------------------- #
# (b) transparent fallback in the RPC wrapper
# --------------------------------------------------------------------------- #


async def test_unimplemented_call_reroutes_to_linked_sibling():
    user, kern = _linked_clients()
    user_rpc = _unimpl_rpc("/pry.Exec/RunShell", "Exec absent on umagent")
    kern_calls: list = []

    async def kern_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(request)
        return "kernel-result"

    kern_rpc._method = "/pry.Exec/RunShell"
    kern._stub_by_service = {"Exec": _Stub(RunShell=kern_rpc)}

    ROUTED_VIA.set(None)
    assert await user._call(user_rpc, object()) == "kernel-result"
    assert kern_calls, "the fallback view must have run the RPC"
    assert ROUTED_VIA.get() == [
        {"rpc": "/pry.Exec/RunShell", "from": "m.user", "to": "m.kernel"}]
    ops = user.recent_ops()
    assert ops[-1]["status"] == "ok"
    assert ops[-1]["routed_to"] == "m.kernel"


async def test_non_unimplemented_error_does_not_fall_back():
    user, kern = _linked_clients()
    kern_calls: list = []

    async def user_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        raise _FakeRpcError(grpc.StatusCode.UNAVAILABLE, "channel down")

    user_rpc._method = "/pry.Exec/RunShell"

    async def kern_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(request)
        return "kernel-result"

    kern_rpc._method = "/pry.Exec/RunShell"
    kern._stub_by_service = {"Exec": _Stub(RunShell=kern_rpc)}

    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError) as ei:
        await user._call(user_rpc, object())
    assert ei.value.kind == "unavailable"
    assert ei.value.code == grpc.StatusCode.UNAVAILABLE
    assert kern_calls == []
    assert ROUTED_VIA.get() is None


async def test_both_sides_unimplemented_single_retry_original_error():
    user, kern = _linked_clients()
    user_rpc = _unimpl_rpc("/pry.Exec/RunShell", "user-side refusal")
    kern_calls: list = []

    async def kern_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(1)
        raise _FakeRpcError(grpc.StatusCode.UNIMPLEMENTED,
                            "kernel-side refusal")

    kern_rpc._method = "/pry.Exec/RunShell"
    kern._stub_by_service = {"Exec": _Stub(RunShell=kern_rpc)}

    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError) as ei:
        await user._call(user_rpc, object())
    # a single retry, no ping-pong...
    assert kern_calls == [1]
    # ...then the ORIGINAL error (the view the caller asked for)
    assert ei.value.code == grpc.StatusCode.UNIMPLEMENTED
    assert "user-side refusal" in str(ei.value)
    assert "kernel-side refusal" not in str(ei.value)
    # the hint names the service/RPC and the failed fallback
    assert "Exec.RunShell" in ei.value.hint
    assert "fallback" in ei.value.hint


async def test_unimplemented_without_fallback_gets_rich_hint():
    user = AgentClient("127.0.0.1", 1, "t")
    user.view_name = "m.user"
    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError) as ei:
        await user._call(_unimpl_rpc("/pry.Exec/RunShell", "nope"),
                         object())
    assert ei.value.code == grpc.StatusCode.UNIMPLEMENTED
    assert "Exec.RunShell" in ei.value.hint
    assert "no fallback view is connected" in ei.value.hint
    assert ROUTED_VIA.get() is None


async def test_auto_fallback_off_keeps_error_plus_hint():
    user, kern = _linked_clients()
    user.auto_fallback = False
    kern_calls: list = []

    async def kern_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(1)
        return "kernel-result"

    kern_rpc._method = "/pry.Exec/RunShell"
    kern._stub_by_service = {"Exec": _Stub(RunShell=kern_rpc)}

    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError) as ei:
        await user._call(
            _unimpl_rpc("/pry.Exec/RunShell", "nope"), object())
    assert ei.value.code == grpc.StatusCode.UNIMPLEMENTED
    assert kern_calls == []
    assert ROUTED_VIA.get() is None
    assert "routing.auto_fallback" in ei.value.hint


async def test_fallback_call_never_falls_back_again():
    """Even when routing is on, the retry itself never reroutes — both
    sides of a pair are linked to each other, and a ping-pong would loop
    forever. Also covers the auth=False (identity probe) exclusion."""
    user, kern = _linked_clients()
    kern_calls: list = []
    user_calls: list = []

    async def kern_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(1)
        raise _FakeRpcError(grpc.StatusCode.UNIMPLEMENTED, "nope")

    kern_rpc._method = "/pry.Exec/RunShell"

    async def user_rpc(request, metadata=None, timeout=None):  # noqa: ARG001
        user_calls.append(1)
        raise _FakeRpcError(grpc.StatusCode.UNIMPLEMENTED, "nope")

    user_rpc._method = "/pry.Exec/RunShell"
    kern._stub_by_service = {"Exec": _Stub(RunShell=kern_rpc)}
    user._stub_by_service = {"Exec": _Stub(RunShell=user_rpc)}

    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError):
        await kern._call(kern_rpc, object(), _is_fallback=True)
    assert kern_calls == [1]  # exactly one dispatch...
    assert user_calls == []   # ...and no bounce back to the sibling

    # identity probes (auth=False) must hit exactly the endpoint asked
    # about — they never reroute to the sibling view.
    async def kern_identify(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(2)
        return "ident"

    kern_identify._method = "/pry.Agent/Identify"
    kern._stub_by_service["Agent"] = _Stub(Identify=kern_identify)
    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError):
        await user._call(
            _unimpl_rpc("/pry.Agent/Identify", "no identify"), object(),
            auth=False)
    assert ROUTED_VIA.get() is None
    assert kern_calls == [1]  # Identify never reached the sibling view


# --------------------------------------------------------------------------- #
# (b) streams: reroute only before the first message
# --------------------------------------------------------------------------- #


async def test_stream_reroutes_before_first_message():
    user, kern = _linked_clients()

    def user_stream(request, metadata=None, timeout=None):  # noqa: ARG001
        return _StreamCall([], err=_FakeRpcError(
            grpc.StatusCode.UNIMPLEMENTED, "Events absent on umagent"))

    user_stream._method = "/pry.Events/Poll"
    kern_calls: list = []

    def kern_stream(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(request)
        return _StreamCall(["m1", "m2"])

    kern_stream._method = "/pry.Events/Poll"
    kern._stub_by_service = {"Events": _Stub(Poll=kern_stream)}

    ROUTED_VIA.set(None)
    got = [m async for m in user._stream(user_stream, object())]
    assert got == ["m1", "m2"]
    assert kern_calls, "the fallback view must have served the stream"
    assert ROUTED_VIA.get() == [
        {"rpc": "/pry.Events/Poll", "from": "m.user", "to": "m.kernel"}]


async def test_stream_no_reroute_after_first_message():
    user, kern = _linked_clients()

    def user_stream(request, metadata=None, timeout=None):  # noqa: ARG001
        return _StreamCall(
            ["a"], err=_FakeRpcError(grpc.StatusCode.UNIMPLEMENTED,
                                     "late unimplemented"))

    user_stream._method = "/pry.Events/Poll"
    kern_calls: list = []

    def kern_stream(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(request)
        return _StreamCall(["m1"])

    kern_stream._method = "/pry.Events/Poll"
    kern._stub_by_service = {"Events": _Stub(Poll=kern_stream)}

    ROUTED_VIA.set(None)
    got = []
    with pytest.raises(AgentRpcError) as ei:
        async for m in user._stream(user_stream, object()):
            got.append(m)
    assert got == ["a"]            # the one yielded message
    assert kern_calls == []        # nothing was replayed elsewhere
    assert ei.value.code == grpc.StatusCode.UNIMPLEMENTED
    assert ROUTED_VIA.get() is None
    assert "fallback" in ei.value.hint


async def test_stream_both_sides_unimplemented_single_retry():
    user, kern = _linked_clients()

    def user_stream(request, metadata=None, timeout=None):  # noqa: ARG001
        return _StreamCall([], err=_FakeRpcError(
            grpc.StatusCode.UNIMPLEMENTED, "user-side refusal"))

    user_stream._method = "/pry.Events/Poll"
    kern_calls: list = []

    def kern_stream(request, metadata=None, timeout=None):  # noqa: ARG001
        kern_calls.append(1)
        return _StreamCall([], err=_FakeRpcError(
            grpc.StatusCode.UNIMPLEMENTED, "kernel-side refusal"))

    kern_stream._method = "/pry.Events/Poll"
    kern._stub_by_service = {"Events": _Stub(Poll=kern_stream)}

    ROUTED_VIA.set(None)
    with pytest.raises(AgentRpcError) as ei:
        async for _m in user._stream(user_stream, object()):
            pass
    assert kern_calls == [1]
    assert "user-side refusal" in str(ei.value)


# --------------------------------------------------------------------------- #
# (3) guard surfacing: env["routed_via"] + warnings
# --------------------------------------------------------------------------- #


class _FakeSession:
    def __init__(self) -> None:
        self.tool_calls: list = []

    def assert_allowed(self, tool, action, args):  # noqa: ARG001
        return

    def record_tool_call(self, tool, action, *, args=None,  # noqa: ARG001
                         ok=True, error=""):  # noqa: ARG001
        self.tool_calls.append((tool, action, ok))


class _FakeCfg:
    def spill_dir(self):
        import pathlib
        return pathlib.Path(".")

    def mcp_max_bytes(self):
        return -1  # disables spill

    def mcp_preview_bytes(self):
        return 512


def _make_ctx():
    return SimpleNamespace(session=_FakeSession(), cfg=_FakeCfg())


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def _out_env(out):
    if isinstance(out, str):
        return json.loads(out)
    sc = getattr(out, "structured_content", None)
    if sc is not None:
        return sc
    raise AssertionError(f"cannot extract envelope from {out!r}")


def test_guard_surfaces_routed_via_and_warning():
    ctx = _make_ctx()

    async def fn():
        _record_routed("/pry.Exec/RunShell", "m.user", "m.kernel")
        return {"ok": True, "output": "hi"}

    env = _out_env(_run(tools_mod._guard(
        ctx, "exec_manage", "run_cmd", {}, fn)))
    assert env["ok"] is True
    assert env["routed_via"] == [
        {"rpc": "/pry.Exec/RunShell", "from": "m.user", "to": "m.kernel"}]
    assert ("ran on m.kernel: m.user does not implement Exec.RunShell"
            in env["warnings"])


def test_guard_resets_routing_log_per_call():
    # a stale log from an earlier call must not leak into the next one
    ROUTED_VIA.set([{"rpc": "/pry.X/Y", "from": "a", "to": "b"}])
    ctx = _make_ctx()

    async def fn():
        return {"ok": True, "output": "hi"}

    env = _out_env(_run(tools_mod._guard(
        ctx, "exec_manage", "run_cmd", {}, fn)))
    assert env["ok"] is True
    assert "routed_via" not in env
    assert "warnings" not in env or not any(
        "does not implement" in w for w in env.get("warnings", []))


# --------------------------------------------------------------------------- #
# (4) config switch + session-side linking
# --------------------------------------------------------------------------- #


def test_routing_config_default_and_yaml(tmp_path):
    assert PryConfig().routing.auto_fallback is True
    p = tmp_path / "c.yaml"
    p.write_text("routing:\n  auto_fallback: false\n")
    cfg = load_config(p, log_warnings=False)
    assert cfg.routing.auto_fallback is False
    # policy propagation onto stored clients (like allow_softfault)
    s = Session(cfg)
    c = AgentClient("127.0.0.1", 1, "t")
    s._apply_client_policy(c)
    assert c.auto_fallback is False


def test_session_links_and_unlinks_view_pair():
    s = Session(PryConfig())
    k = AgentClient("127.0.0.1", 1, "t")
    u = AgentClient("127.0.0.1", 1, "t")
    s.clients["m.kernel"] = k
    s.clients["m.user"] = u
    s._link_view_fallbacks()
    assert (k.fallback, u.fallback) == (u, k)
    assert (k.view_name, u.view_name) == ("m.kernel", "m.user")

    async def go() -> None:
        await s.disconnect("m.kernel")

    _run(go())
    # disconnect of either side clears the pair — both directions
    assert "m.kernel" not in s.clients
    assert u.fallback is None
    assert k.fallback is None


# --------------------------------------------------------------------------- #
# umagent-only tool guards (net / tls / svc): an explicit `.kernel` pin is
# dispatched when the same-machine `.user` fallback is connected and
# routing.auto_fallback is on, so the client-level UNIMPLEMENTED fallback
# can reroute it. Bare / `.user` names behave as before.
# --------------------------------------------------------------------------- #


class _ToolSession:
    """Minimal session for the umagent-only tool guards: explicit view
    keys resolve to themselves and require_client returns the named
    client."""

    def __init__(self, clients: dict) -> None:
        self.clients = dict(clients)
        self.primary = next(iter(clients), "")

    def resolve_view_name(self, name: str = "", client_id: str = "") -> str:
        n = (name or "").strip()
        if n == "user":        # a view kind: that view on the one machine
            return "lab.user"
        return n or self.primary

    def require_client(self, name: str = ""):
        key = self.resolve_view_name(name)
        c = self.clients.get(key)
        if c is None:
            raise RuntimeError(f"not connected: {key}")
        return c

    def assert_allowed(self, tool, action, args):  # noqa: ARG002
        return None

    def stamp_needed(self, view) -> bool:  # noqa: ARG002
        return False

    def target_stamp(self, name: str = ""):  # noqa: ARG002
        return None

    def record_tool_call(self, *args, **kwargs) -> None:
        return None


class _DispatchClient:
    """Fake tool client for the tls/svc guard checks: records the
    dispatch and answers ok:false so the tool returns its dict verbatim."""

    def __init__(self) -> None:
        self.fallback = None
        self.auto_fallback = True
        self.calls: list = []

    async def tls_list(self, **kw):
        self.calls.append(("tls_list", kw))
        return {"ok": False, "error": "dispatched"}

    async def svc_list(self, **kw):
        self.calls.append(("svc_list", kw))
        return {"ok": False, "error": "dispatched"}


def _tool_ctx(tmp_path, session) -> Context:
    cfg = PryConfig()
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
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


def _net_resp(rows: list[dict]):
    """NetListResponse-shaped fake for the NetMixin.net_list parser."""
    items = [SimpleNamespace(
        proto="tcp", family="v4", pid=r["pid"], process=r["process"],
        state="ESTABLISHED", local="10.0.0.5:1234", remote="1.2.3.4:443",
        create_time_ms=1, offload="", scope_id_local=0, scope_id_remote=0,
        service_tag="", remote_host="", owning_module_names=[])
        for r in rows]
    return SimpleNamespace(
        status=SimpleNamespace(ok=True, error=""), items=items,
        total=len(items), truncated=False, dns_cache_hits=0,
        dns_cache_misses=0, dns_cache_size=0)


async def test_net_kernel_pin_routes_via_connected_fallback(tmp_path):
    """Plan §5 acceptance #4: net_manage on an explicit .kernel pin runs,
    routed to the .user view, with routed_via + a warning on the envelope.
    Real AgentClients: the reroute happens in AgentClient._call."""
    kern = AgentClient("127.0.0.1", 1, "t")
    user = AgentClient("127.0.0.1", 1, "t")
    kern.view_name, user.view_name = "lab.kernel", "lab.user"
    kern.fallback, user.fallback = user, kern

    async def kernel_list(request, metadata=None, timeout=None):  # noqa: ARG001
        raise _FakeRpcError(grpc.StatusCode.UNIMPLEMENTED,
                            "Network absent on the kernel agent")

    kernel_list._method = "/pry.Network/List"

    async def user_list(request, metadata=None, timeout=None):  # noqa: ARG001
        return _net_resp([{"pid": 1234, "process": "chrome.exe"}])

    user_list._method = "/pry.Network/List"
    kern.network = _Stub(List=kernel_list)  # NetMixin "stub present" guard
    kern._stub_by_service = {"Network": _Stub(List=kernel_list)}
    user._stub_by_service = {"Network": _Stub(List=user_list)}

    ctx = _tool_ctx(tmp_path, _ToolSession(
        {"lab.kernel": kern, "lab.user": user}))
    mcp = FastMCP("pry-fix05-net")
    net_tool.register(mcp, ctx)

    ROUTED_VIA.set(None)
    body = await _call_tool(mcp, "net_manage",
                            {"action": "list", "name": "lab.kernel",
                             "limit": 10})
    assert body.get("ok") is True
    data = body.get("data") or {}
    assert data["items"][0]["process"] == "chrome.exe"
    assert body["routed_via"] == [
        {"rpc": "/pry.Network/List", "from": "lab.kernel", "to": "lab.user"}]
    assert any("does not implement Network.List" in w
               for w in body.get("warnings", []))


async def test_net_kernel_pin_refused_without_fallback(tmp_path):
    kern = AgentClient("127.0.0.1", 1, "t")
    kern.view_name = "lab.kernel"
    dispatched: list = []

    async def kernel_list(request, metadata=None, timeout=None):  # noqa: ARG001
        dispatched.append(1)
        return _net_resp([])

    kernel_list._method = "/pry.Network/List"
    kern.network = _Stub(List=kernel_list)
    kern._stub_by_service = {"Network": _Stub(List=kernel_list)}

    ctx = _tool_ctx(tmp_path, _ToolSession({"lab.kernel": kern}))
    mcp = FastMCP("pry-fix05-net")
    net_tool.register(mcp, ctx)
    body = await _call_tool(mcp, "net_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert body.get("ok") is False
    err = body.get("error") or {}
    assert err.get("kind") == "bad_arg"
    assert "umagent-only" in err.get("error", "")
    assert dispatched == []
    assert "routed_via" not in body


async def test_net_kernel_pin_refused_when_auto_fallback_off(tmp_path):
    kern = AgentClient("127.0.0.1", 1, "t")
    user = AgentClient("127.0.0.1", 1, "t")
    kern.view_name, user.view_name = "lab.kernel", "lab.user"
    kern.fallback, user.fallback = user, kern
    dispatched: list = []

    async def kernel_list(request, metadata=None, timeout=None):  # noqa: ARG001
        dispatched.append(1)
        return _net_resp([])

    kernel_list._method = "/pry.Network/List"
    kern.network = _Stub(List=kernel_list)
    kern._stub_by_service = {"Network": _Stub(List=kernel_list)}

    ctx = _tool_ctx(tmp_path, _ToolSession(
        {"lab.kernel": kern, "lab.user": user}))
    ctx.cfg.routing.auto_fallback = False
    mcp = FastMCP("pry-fix05-net")
    net_tool.register(mcp, ctx)
    body = await _call_tool(mcp, "net_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert body.get("ok") is False
    err = body.get("error") or {}
    assert err.get("kind") == "bad_arg"
    assert "umagent-only" in err.get("error", "")
    assert dispatched == []


@pytest.mark.parametrize("both", [True, False])
async def test_net_omitted_name_means_the_user_view(tmp_path, both):
    """With no name= the .user view is called directly (the fix-05 escape
    stays scoped to explicit .kernel pins); without one, no_target."""
    kern = AgentClient("127.0.0.1", 1, "t")
    user = AgentClient("127.0.0.1", 1, "t")
    kern.view_name, user.view_name = "lab.kernel", "lab.user"
    kern.fallback, user.fallback = (user, kern) if both else (None, None)
    dispatched: list = []

    for who, client in (("kernel", kern), ("user", user)):
        async def lister(request, metadata=None, timeout=None,  # noqa: ARG001
                         _who=who):
            dispatched.append(_who)
            return _net_resp([])

        lister._method = "/pry.Network/List"
        client.network = _Stub(List=lister)
        client._stub_by_service = {"Network": _Stub(List=lister)}

    views = {"lab.kernel": kern}
    if both:
        views["lab.user"] = user
    ctx = _tool_ctx(tmp_path, _ToolSession(views))
    mcp = FastMCP("pry-fix05-net")
    net_tool.register(mcp, ctx)
    body = await _call_tool(mcp, "net_manage", {"action": "list"})
    if both:
        assert body.get("ok") is True, body
        assert dispatched == ["user"]
    else:
        assert (body.get("error") or {}).get("kind") == "no_target", body
        assert dispatched == []


def test_kernel_pin_can_route_matrix():
    kern = AgentClient("127.0.0.1", 1, "t")
    user = AgentClient("127.0.0.1", 1, "t")
    ctx = SimpleNamespace(
        session=_ToolSession({"lab.kernel": kern, "lab.user": user}),
        cfg=PryConfig())
    # pair not linked (e.g. .user disconnected): refuse
    assert _kernel_pin_can_route(ctx, "lab.kernel") is False
    kern.view_name, user.view_name = "lab.kernel", "lab.user"
    kern.fallback, user.fallback = user, kern
    assert _kernel_pin_can_route(ctx, "lab.kernel") is True
    # routing.auto_fallback off (client-stamped or config) refuses
    kern.auto_fallback = False
    assert _kernel_pin_can_route(ctx, "lab.kernel") is False
    kern.auto_fallback = True
    ctx.cfg.routing.auto_fallback = False
    assert _kernel_pin_can_route(ctx, "lab.kernel") is False
    ctx.cfg.routing.auto_fallback = True
    assert _kernel_pin_can_route(ctx, "lab.kernel") is True
    # an unknown view refuses (resolution failure path)
    assert _kernel_pin_can_route(ctx, "nobox.kernel") is False


async def test_tls_kernel_pin_guard_matrix(tmp_path):
    kern = _DispatchClient()
    user = _DispatchClient()
    ctx = _tool_ctx(tmp_path, _ToolSession(
        {"lab.kernel": kern, "lab.user": user}))
    mcp = FastMCP("pry-fix05-tls")
    tls_tool.register(mcp, ctx)

    # no linked fallback -> today's refusal
    body = await _call_tool(mcp, "tls_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert body.get("ok") is False
    assert (body.get("error") or {}).get("kind") == "bad_arg"
    assert kern.calls == []

    # linked + routing on -> dispatched (client-level fallback routes)
    kern.fallback, user.fallback = user, kern
    body = await _call_tool(mcp, "tls_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert [c[0] for c in kern.calls] == ["tls_list"]
    assert "umagent-only" not in json.dumps(body)
    assert "dispatched" in json.dumps(body)

    # routing.auto_fallback off -> refusal again
    ctx.cfg.routing.auto_fallback = False
    kern.calls.clear()
    body = await _call_tool(mcp, "tls_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert (body.get("error") or {}).get("kind") == "bad_arg"
    assert kern.calls == []


async def test_svc_kernel_pin_guard_matrix(tmp_path):
    kern = _DispatchClient()
    user = _DispatchClient()
    ctx = _tool_ctx(tmp_path, _ToolSession(
        {"lab.kernel": kern, "lab.user": user}))
    mcp = FastMCP("pry-fix05-svc")
    svc_tool.register(mcp, ctx)

    body = await _call_tool(mcp, "svc_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert body.get("ok") is False
    assert (body.get("error") or {}).get("kind") == "bad_arg"
    assert kern.calls == []

    kern.fallback, user.fallback = user, kern
    body = await _call_tool(mcp, "svc_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert [c[0] for c in kern.calls] == ["svc_list"]
    assert "umagent-only" not in json.dumps(body)
    assert "dispatched" in json.dumps(body)

    ctx.cfg.routing.auto_fallback = False
    kern.calls.clear()
    body = await _call_tool(mcp, "svc_manage",
                            {"action": "list", "name": "lab.kernel"})
    assert (body.get("error") or {}).get("kind") == "bad_arg"
    assert kern.calls == []


async def test_rerouted_debug_events_reach_both_views():
    """The agent hands each event to one reader. A '.user' reader that was
    rerouted to the kernel agent took a third of a trace's hits with it."""
    from pry.generated import pry_pb2 as pb
    user, kern = _linked_clients()
    pending = [pb.DebugEvent(seq=i, kind=pb.DebugEvent.BREAKPOINT_HW)
               for i in range(1, 7)]

    def absent(request, metadata=None, timeout=None):  # noqa: ARG001
        return _StreamCall([], err=_FakeRpcError(
            grpc.StatusCode.UNIMPLEMENTED, "no debugger"))

    def take_two(request, metadata=None, timeout=None):  # noqa: ARG001
        got, pending[:] = pending[:2], pending[2:]
        return _StreamCall(got)

    absent._method = take_two._method = "/pry.Debug/StreamEvents"
    user.debug = _Stub(StreamEvents=absent)
    kern.debug = _Stub(StreamEvents=take_two)
    kern._stub_by_service = {"Debug": kern.debug}
    _sub, queue = kern.bus.subscribe()
    for reader in (kern, user, kern):
        async for _ev in reader.debug_events():
            pass
    seen = [queue.get_nowait().data["seq"] for _ in range(queue.qsize())]
    assert seen == [1, 2, 3, 4, 5, 6]
    assert [e.data["seq"] for e in user.bus.recent] == [3, 4]
    assert user.routed_services == {"Debug"} and not kern.routed_services
