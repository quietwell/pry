"""Clients that send no ``Mcp-Session-Id`` are told apart by their process.

Claude Code speaks MCP 2026-07-28, which has no sessions, so every chat used
to share ``anon-127.0.0.1-claude-code/<version>``: one focus machine, one set
of leases, breakpoints and scans. Each chat is its own process, and Windows
knows which process owns the client end of a loopback connection.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import threading
import time
from contextvars import ContextVar
from types import SimpleNamespace

import pytest

from pry import caller
from pry.clients import ClientRegistry
from pry.leases import BusyInfo, LeaseManager
from pry.ownership import OwnershipRegistry

windows_only = pytest.mark.skipif(sys.platform != "win32",
                                  reason="asks Windows for the socket owner")

#: Asks the server who it is over two separate connections, then stays alive
#: until its stdin closes.
_CHAT = """
import http.client, sys
for _ in range(2):
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=10)
    c.request("GET", "/", headers={"User-Agent": sys.argv[2]})
    print(c.getresponse().read().decode(), flush=True)
    c.close()
sys.stdin.read()
"""


@pytest.fixture
def whoami_port(monkeypatch):
    """A real uvicorn server that answers with the identity a tool call
    would run under."""
    import uvicorn
    from starlette.requests import Request
    from starlette.responses import PlainTextResponse

    monkeypatch.delenv("MCP_ANON_IDENTITY", raising=False)

    request: ContextVar[Request] = ContextVar("request")
    monkeypatch.setattr(caller, "get_http_request", request.get)

    async def tool(_context):
        return caller.current_client_id()

    async def app(scope, receive, send):
        request.set(Request(scope))
        cid = await caller.CallerAttributionMiddleware().on_call_tool(
            None, tool)
        await PlainTextResponse(cid)(scope, receive, send)

    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=0, lifespan="off", log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.02)
    yield server.servers[0].sockets[0].getsockname()[1]
    server.should_exit = True
    thread.join(5)


class _Chat:
    def __init__(self, port: int, ua: str = "claude-code/2.1.354 (cli)"):
        self.proc = subprocess.Popen(
            [getattr(sys, "_base_executable", sys.executable), "-c", _CHAT,
             str(port), ua],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.proc.stdout is not None
        self.ids = [self.proc.stdout.readline().strip() for _ in range(2)]

    def close(self) -> None:
        self.proc.communicate("", timeout=10)


@pytest.fixture
def chats(whoami_port):
    live: list[_Chat] = []

    def start(**kw) -> _Chat:
        live.append(_Chat(whoami_port, **kw))
        return live[-1]

    yield start
    for c in live:
        if c.proc.poll() is None:
            c.close()


@windows_only
def test_two_chats_of_one_app_are_two_callers(chats) -> None:
    a, b = chats(), chats()
    # one chat keeps its identity on every connection it opens ...
    assert a.ids[0] == a.ids[1] and b.ids[0] == b.ids[1]
    # ... and never shares it with another chat of the same app
    assert a.ids[0] != b.ids[0]
    assert a.ids[0].startswith(f"claude-code@{a.proc.pid}.")
    assert not caller.is_anonymous_id(a.ids[0])


@windows_only
def test_a_chat_counts_as_ended_only_when_its_process_is_gone(chats) -> None:
    a, b = chats(), chats()
    assert not caller.chat_ended(a.ids[0])
    a.close()
    assert caller.chat_ended(a.ids[0])
    assert not caller.chat_ended(b.ids[0])
    # Windows reuses pids: same pid, other start time = the old chat is gone
    pid = b.proc.pid
    assert caller.chat_ended(f"claude-code@{pid}.zzzzz")
    assert a.ids[0] in caller.ended_chats()
    assert a.ids[0] not in caller.ended_chats(), "reported once"


@pytest.mark.parametrize("cid", [
    "anonymous", "anon-127.0.0.1-claude-code/2.1", "", None,
    "9c1185a5c5e9fc54612808977ee8f548", "peer-12-ab", "orchestrator:monitor",
    "someone@example.com", "claude-code@4.0"])
def test_other_identities_never_count_as_ended(cid) -> None:
    assert not caller.chat_ended(cid)


@windows_only
def test_the_old_shared_identity_is_still_available(chats, monkeypatch) -> None:
    monkeypatch.setenv("MCP_ANON_IDENTITY", "client")
    assert chats().ids[0] == "anon-127.0.0.1-claude-code/2.1.354"


def test_a_client_on_another_machine_keeps_the_app_identity(
        monkeypatch) -> None:
    monkeypatch.delenv("MCP_ANON_IDENTITY", raising=False)
    req = SimpleNamespace(
        headers={"user-agent": "claude-code/2.1.354 (cli)"},
        client=SimpleNamespace(host="203.0.113.9", port=50123),
        scope={"server": ("192.0.2.1", 8765)})
    assert caller._resolve_client_id(req, None) == \
        "anon-203.0.113.9-claude-code/2.1.354"


def test_a_session_id_still_wins(monkeypatch) -> None:
    monkeypatch.delenv("MCP_ANON_IDENTITY", raising=False)
    req = SimpleNamespace(
        headers={"mcp-session-id": "abc", "user-agent": "x/1"},
        client=SimpleNamespace(host="127.0.0.1", port=1),
        scope={"server": ("127.0.0.1", 8765)})
    assert caller._resolve_client_id(req, None) == "abc"


# --- what a closed chat leaves behind ---------------------------------------

DEAD, ALIVE = "claude-code@111.aaaaa", "claude-code@222.bbbbb"


@pytest.fixture
def one_ended(monkeypatch):
    monkeypatch.setattr(caller, "chat_ended", lambda cid: cid == DEAD)


def _ctx():
    from pry.config import PryConfig
    from pry.mcp.tools import Context
    from pry.session import Session

    cfg = PryConfig()
    clients = ClientRegistry()
    ctx = Context(cfg=cfg, session=Session(cfg), ledger=None, bridge=None,
                  clients=clients, leases=LeaseManager(lambda ev: None),
                  ownership=OwnershipRegistry())
    ctx.session.clients["lab1.kernel"] = SimpleNamespace(fallback=None)
    ctx.session.primary = "lab1.kernel"
    return ctx


async def _hold(ctx, cid: str, pid: int) -> None:
    """Everything a working chat ends up owning."""
    view = "lab1.kernel"
    await ctx.clients.register(cid)
    await ctx.clients.refcount_add(cid, view)
    await ctx.clients.held_attach_add(cid, view, pid)
    ctx.session.refs.setdefault(view, {})[cid] = 1
    ctx.session.owners.setdefault(view, cid)
    ctx.session.set_focus(cid, "lab1")
    ctx._attach_leases[(view, pid)] = await ctx.leases.acquire(
        f"debug_attach:{view}:{pid}", cid, 0)
    await ctx.ownership.claim(f"bp:{view}", str(pid), cid)


async def test_a_closed_chat_lets_go_of_what_it_held() -> None:
    ctx = _ctx()
    await _hold(ctx, DEAD, 10)
    await _hold(ctx, ALIVE, 20)
    await ctx.leases.acquire("driver", DEAD, 0)

    await ctx.forget_chat(DEAD)

    assert not isinstance(await ctx.leases.acquire("driver", ALIVE, 0),
                          BusyInfo)
    assert set(ctx._attach_leases) == {("lab1.kernel", 20)}
    assert await ctx.ownership.owner_of("bp:lab1.kernel", "10") is None
    assert [p["client_id"] for p in await ctx.clients.list_peers()] == [ALIVE]
    assert ctx.session.focus_of(DEAD) is None
    # the other chat keeps everything, and inherits the view
    assert await ctx.ownership.owner_of("bp:lab1.kernel", "20") == ALIVE
    assert ctx.session.focus_of(ALIVE)
    assert ctx.session.refs["lab1.kernel"] == {ALIVE: 1}
    assert ctx.session.owners["lab1.kernel"] == ALIVE


async def test_a_view_stays_connected_when_its_last_chat_closes() -> None:
    ctx = _ctx()
    await _hold(ctx, DEAD, 10)
    await ctx.forget_chat(DEAD)
    assert "lab1.kernel" in ctx.session.clients
    assert not ctx.session.refs["lab1.kernel"]
    assert "lab1.kernel" not in ctx.session.owners


async def test_the_watch_finds_closed_chats(monkeypatch) -> None:
    ctx = _ctx()
    await _hold(ctx, DEAD, 10)
    ended = [[DEAD], [], []]
    monkeypatch.setattr(caller, "ended_chats",
                        lambda: ended.pop(0) if ended else [])
    task = asyncio.create_task(ctx.watch_chats(interval_s=0.01))
    try:
        for _ in range(200):
            if not ctx._attach_leases:
                break
            await asyncio.sleep(0.01)
        assert not ctx._attach_leases and not task.done()
    finally:
        task.cancel()


async def test_ida_sessions_of_a_closed_chat_can_be_claimed() -> None:
    from pry.ida_bridge import IdaBridge, IdaConfigLite

    bridge = IdaBridge.__new__(IdaBridge)
    bridge._sessions_owner = {"a": DEAD, "b": DEAD, "c": ALIVE}
    bridge._co_owners = {"b": {ALIVE}, "c": {DEAD}}
    bridge.forget_owner(DEAD)
    assert bridge._sessions_owner == {"a": None, "b": ALIVE, "c": ALIVE}
    assert bridge._co_owners == {"b": set(), "c": set()}
    assert IdaConfigLite


async def test_only_a_closed_chats_scan_may_be_taken_over(one_ended) -> None:
    from pry.mcp.tools.mem import scan

    def entry(owner):
        return {"scan_id": "x", "owner": owner, "status": "running",
                "cancel": asyncio.Event(), "hits": [], "progress": {},
                "args": {}, "started_ts": 0.0}

    token = caller.CLIENT_ID.set("claude-code@333.ccccc")
    scan._SCANS.update(s_live=entry(ALIVE), s_dead=entry(DEAD))
    try:
        refused = await scan._scan_cancel("s_live")
        assert refused["kind"] == "foreign_owned"
        assert not scan._SCANS["s_live"]["cancel"].is_set()
        assert (await scan._scan_cancel("s_dead"))["ok"]
        assert scan._SCANS["s_dead"]["cancel"].is_set()
        assert scan._scan_status("s_live")["foreign"] is True
        assert scan._scan_status("s_dead")["foreign"] is False
    finally:
        caller.CLIENT_ID.reset(token)
        scan._SCANS.pop("s_live"), scan._SCANS.pop("s_dead")


@pytest.mark.parametrize("tool, args", [
    ("debug_manage", {"action": "detach"}),
    ("bp_manage", {"action": "remove", "bp_id": 7}),
    ("exec_manage", {"action": "detached_kill", "handle_id": "7"}),
    ("exec_manage", {"action": "stop_shell", "session_id": 7}),
])
async def test_a_refusal_says_which_chat_owns_it(
        tmp_path, monkeypatch, tool, args) -> None:
    from _multi_fakes import (
        _build_ctx_and_server,
        _call_as,
        _RichFakeAgentClient,
    )

    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    view = "lab1.kernel"
    client = _RichFakeAgentClient("127.0.0.1", 1, "", 1000)
    for rpc in ("detached_status", "detached_kill", "shell_start"):
        setattr(client, rpc, client.status)
    ctx.session.clients[view] = client
    ctx.session.primary = view
    await ctx.leases.acquire(f"debug:{view}:pid=7", ALIVE, 0)
    for category in ("bp", "exec_detached", "exec_shell"):
        await ctx.ownership.claim(f"{category}:{view}", "7", ALIVE)
    body = await _call_as("claude-code@333.ccccc", server, tool, args)
    assert body["kind"] == "foreign_owned"
    assert ALIVE in body["error"]
