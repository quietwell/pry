"""Fix 13 — crash/health watch + parked boot notices on every response.

Covers (plan pry-mcp-fixes §13):

* a boot-epoch change recorded by the watch's ``note_boot_identity``
  detector gives a ``new_boot`` event (and parks the notice for the
  alerts surface);
* 3 consecutive ``status()`` failures give exactly one ``unreachable``
  event, then ``reachable`` when the view answers again;
* a new minidump name (and a freshly written MEMORY.DMP) gives
  ``new_dump``;
* a ``wevtutil`` text fixture parses into ``eventlog`` events with no
  duplicates across polls;
* parked boot notices ride along as ``alerts`` once per client — the
  second call from the same client carries no repeat, a different
  client sees it, and the notice is NOT popped;
* ``health_wait`` returns early on an event and returns
  ``changed: false`` at the timeout;
* ``health_watch_start``/``poll``/``stop`` lifecycle plus the
  disconnect hook (a released view stops its watches).

Everything runs on fake clients and a fake clock — the watch pump's
``_now``/``_sleep`` seam is monkey-patched so polls and waits are
deterministic and instant (watches driven through
``do_health_watch_start`` park their pump in a real long sleep; tests
that patch ``_sleep`` register the watch without a task so the pump can
never spin on the fake clock).
"""
from __future__ import annotations

import asyncio
import json as _json

from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.mcp.tools.target import health
from pry.ownership import OwnershipRegistry
from pry.session import Session


# --------------------------------------------------------------------------- #
# fakes: a scripted client + a fake clock (the health module's time seam)
# --------------------------------------------------------------------------- #

def _status(boot: int, inst: str = "inst-1") -> dict:
    return {"ok": True, "boot_epoch_ms": boot, "agent_instance_id": inst,
            "driver_state": "DRIVER_SERVICE"}


class _FakeClock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def now(self) -> float:
        return self.t

    async def sleep(self, delay: float) -> None:
        self.t += delay


class _FakeClient:
    """Scripted answers; each script repeats its last row when exhausted."""

    def __init__(self, *, statuses=None, dumps=None,
                 shell_outputs=None) -> None:
        self._statuses = list(statuses or [_status(1111)])
        # per-dir listing scripts: {dir: [rows_for_poll1, rows_for_poll2, ...]}
        self._dump_scripts = {p: list(rows) for p, rows in (dumps or {}).items()}
        self._shell_outputs = list(shell_outputs or [""])
        self.status_calls = 0
        self.shell_commands: list[str] = []
        self.listed_paths: list[str] = []
        self.closed = False
        # client-metadata attrs read by session.all_views()/machine_label()
        self.endpoint = "127.0.0.1:50051"
        self.last_op_ts = 1.0
        self.last_seen_ts = 0.0
        self.connected_ts = 0.0

    def _next(self, script):
        if len(script) > 1:
            return script.pop(0)
        return script[0] if script else None

    async def status(self) -> dict:
        self.status_calls += 1
        row = self._next(self._statuses)
        if isinstance(row, Exception):
            raise row
        return dict(row)

    async def file_list_dir(self, path: str, recursive: bool = False,
                            max_entries: int = 2000) -> list[dict]:
        self.listed_paths.append(path)
        rows = self._next(self._dump_scripts.get(path, [])) or []
        return [dict(r) for r in rows]

    async def run_shell(self, command: str, shell: str = "cmd",
                        workdir: str = "", timeout_ms: int = 30000,
                        preserve_clixml: bool = False) -> dict:
        self.shell_commands.append(command)
        out = self._next(self._shell_outputs) or ""
        return {"exit_code": 0, "output": out}

    async def close(self) -> None:
        self.closed = True


async def _build_ctx(tmp_path, monkeypatch):
    async def _noop_probe(host, p, timeout_s: float = 3.0) -> None:
        return None
    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=50051)
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    session = Session(cfg)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida),
                       tmp_path / "artifacts")
    clients_reg = ClientRegistry()
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg,
                  leases=LeaseManager(
                      publish_event=lambda ev: asyncio.create_task(
                          clients_reg.publish(ev))),
                  ownership=OwnershipRegistry())
    return ctx, build_server(ctx)


async def _call_env(server, tool: str, args: dict,
                    client_id: str = "peer-a") -> dict:
    """One MCP tool call — the FULL envelope (alerts/next live at the
    top level, outside data)."""
    token = CLIENT_ID.set(client_id)
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = _json.loads(text) if text else {}
    return body


def _new_watch(ctx, *, statuses=None, dumps=None,
               shell_outputs=None, check_event_log=False, check_dumps=False,
               clock=None, monkeypatch=None):
    """Register a watch WITHOUT a pump task and swap in the fake clock."""
    ctx.session.clients["kernel"] = _FakeClient(
        statuses=statuses, dumps=dumps,
        shell_outputs=shell_outputs)
    state = health._new_watch(
        ctx, "kernel", interval_s=30.0,
        check_event_log=check_event_log, check_dumps=check_dumps)
    ctx._health_watches[state["watch_id"]] = state
    if clock is not None and monkeypatch is not None:
        monkeypatch.setattr(health, "_now", clock.now)
        monkeypatch.setattr(health, "_sleep", clock.sleep)
    return state


def _events(state) -> list[dict]:
    return list(state["ring"])


def _kinds(state) -> list[str]:
    return [e["kind"] for e in state["ring"]]


# --------------------------------------------------------------------------- #
# boot-epoch change -> new_boot
# --------------------------------------------------------------------------- #

async def test_boot_epoch_change_gives_new_boot_event(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    # PR#2 T1.3: separate the boots by more than the 2000ms jitter window
    # so the classifier emits new_boot, not unchanged.
    state = _new_watch(ctx, statuses=[_status(1111), _status(99999)],
                       clock=clock, monkeypatch=monkeypatch)
    await health._poll_once(ctx, state)   # baseline — first_connect only
    assert _kinds(state) == []
    await health._poll_once(ctx, state)
    assert _kinds(state) == ["new_boot"]
    ev = _events(state)[0]
    assert ev["prev_boot_epoch_ms"] == 1111
    assert ev["boot_epoch_ms"] == 99999
    assert ev["view"] == "kernel"
    # the notice is parked for the alerts surface (never popped here)
    parked = ctx.session.pending_boot_notices.get("kernel")
    assert parked is not None and parked["kind"] == "new_boot"
    body = _json.loads(await health.do_health_watch_poll(
        ctx, watch_id=state["watch_id"]))
    assert body["ok"] is True
    assert [e["kind"] for e in body["events"]] == ["new_boot"]
    assert body["polls"] == 2
    assert body["last_error"] == ""


async def test_agent_restart_recorded(tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx,
                       statuses=[_status(1111, "inst-1"),
                                 _status(1111, "inst-2")],
                       clock=clock, monkeypatch=monkeypatch)
    await health._poll_once(ctx, state)
    await health._poll_once(ctx, state)
    assert _kinds(state) == ["agent_restart"]


# --------------------------------------------------------------------------- #
# reachability — 3 failures give one unreachable, then reachable
# --------------------------------------------------------------------------- #

async def test_three_failures_give_one_unreachable_then_reachable(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx,
                       statuses=[RuntimeError("channel closed"),
                                 RuntimeError("channel closed"),
                                 RuntimeError("channel closed"),
                                 _status(1111)],
                       clock=clock, monkeypatch=monkeypatch)
    for _ in range(3):
        await health._poll_once(ctx, state)
    assert _kinds(state) == ["unreachable"]          # one, not one per failure
    ev = _events(state)[0]
    assert ev["view"] == "kernel"
    assert "channel closed" in ev["error"]
    await health._poll_once(ctx, state)              # view answers again
    assert _kinds(state) == ["unreachable", "reachable"]
    body = _json.loads(await health.do_health_watch_poll(
        ctx, watch_id=state["watch_id"], since_seq=1))
    assert [e["kind"] for e in body["events"]] == ["reachable"]
    assert body["last_error"] == ""


async def test_no_unreachable_before_three_failures(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx,
                       statuses=[RuntimeError("boom"), RuntimeError("boom"),
                                 _status(1111)],
                       clock=clock, monkeypatch=monkeypatch)
    await health._poll_once(ctx, state)
    await health._poll_once(ctx, state)
    assert _kinds(state) == []                        # 2 failures: nothing yet
    await health._poll_once(ctx, state)
    assert _kinds(state) == []                        # recovered before 3


# --------------------------------------------------------------------------- #
# crash dumps
# --------------------------------------------------------------------------- #

_MINI_DIR = r"C:\Windows\Minidump"
_WIN_DIR = r"C:\Windows"


async def test_new_minidump_name_gives_new_dump(tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(
        ctx,
        statuses=[_status(1111)],
        dumps={
            _MINI_DIR: [
                [{"name": "Mini010126-01.dmp", "dir": False,
                  "mtime_unix": 200, "size": 10}],
                [{"name": "Mini010126-01.dmp", "dir": False,
                  "mtime_unix": 200, "size": 10},
                 {"name": "Mini020226-01.dmp", "dir": False,
                  "mtime_unix": 300, "size": 20}]],
            _WIN_DIR: [
                [],
                [{"name": "MEMORY.DMP", "dir": False,
                  "mtime_unix": 400, "size": 30},
                 {"name": "notes.txt", "dir": False,
                  "mtime_unix": 500, "size": 1}]],
        },
        check_dumps=True, clock=clock, monkeypatch=monkeypatch)
    await health._poll_once(ctx, state)   # seed — existing dumps are history
    assert _kinds(state) == []
    await health._poll_once(ctx, state)
    assert _kinds(state) == ["new_dump", "new_dump"]
    evs = _events(state)
    assert evs[0]["path"] == _MINI_DIR + r"\Mini020226-01.dmp"
    assert evs[0]["mtime"] == 300
    assert evs[1]["path"] == _WIN_DIR + r"\MEMORY.DMP"
    assert evs[1]["mtime"] == 400
    # an unchanged listing adds nothing
    await health._poll_once(ctx, state)
    assert _kinds(state) == ["new_dump", "new_dump"]


async def test_dump_check_skipped_without_files(tmp_path, monkeypatch) -> None:
    """fix-05: the dump listing only runs on a view (or fallback) that
    serves Files."""
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx, statuses=[_status(1111)],
                       dumps={_MINI_DIR: [[{"name": "Mini010126-01.dmp",
                                            "dir": False,
                                            "mtime_unix": 200}]],
                              _WIN_DIR: [[]]},
                       check_dumps=True, clock=clock, monkeypatch=monkeypatch)

    # a view that serves no Files (and no Files fallback) is never listed
    client = ctx.session.clients["kernel"]
    client._stub_by_service = {"Exec": object()}
    await health._poll_once(ctx, state)
    await health._poll_once(ctx, state)
    assert _kinds(state) == []            # nothing listed, nothing recorded
    assert state["polls"] == 2            # the poll itself still ran
    assert client.listed_paths == []


# --------------------------------------------------------------------------- #
# event log
# --------------------------------------------------------------------------- #

WEVTUTIL_TEXT = """\
Event[0]:
   Log Name: System
   Source: Microsoft-Windows-Kernel-Power
   Date: 2026-12-01T10:04:11.1234567Z
   Event ID: 41
   Task: 63
   Level: Critical
   Description:
The system has rebooted without cleanly shutting down first.
Event[1]:
   Log Name: System
   Source: BugCheck
   Date: 2026-12-01T10:04:12.0000000Z
   Event ID: 1001
   Description:
The computer has rebooted from a bugcheck.
"""


async def test_wevtutil_events_parsed_and_deduped(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx, statuses=[_status(1111)],
                       shell_outputs=[WEVTUTIL_TEXT],
                       check_event_log=True, clock=clock,
                       monkeypatch=monkeypatch)
    await health._poll_once(ctx, state)
    evs = _events(state)
    assert [(e["id"], e["time"]) for e in evs] == [
        (41, "2026-12-01T10:04:11.1234567Z"),
        (1001, "2026-12-01T10:04:12.0000000Z")]
    assert all(e["kind"] == "eventlog" for e in evs)
    # same records on the next poll — deduped by (id, time)
    await health._poll_once(ctx, state)
    assert len(_events(state)) == 2
    # the command matches the plan's wevtutil query (2x-interval window)
    client = ctx.session.clients["kernel"]
    cmd = client.shell_commands[0]
    assert cmd.startswith("wevtutil qe System ")
    assert "EventID=41 or EventID=1001 or EventID=6008" in cmd
    assert "timediff(@SystemTime) <= 60000" in cmd   # interval_s=30 -> 2x30s
    assert "/f:text /c:5" in cmd
    body = _json.loads(await health.do_health_watch_poll(
        ctx, watch_id=state["watch_id"]))
    assert [e["kind"] for e in body["events"]] == ["eventlog", "eventlog"]


async def test_wevtutil_parse_pairs_date_and_id() -> None:
    assert health._parse_wevtutil(WEVTUTIL_TEXT) == [
        (41, "2026-12-01T10:04:11.1234567Z"),
        (1001, "2026-12-01T10:04:12.0000000Z")]
    assert health._parse_wevtutil("") == []


# --------------------------------------------------------------------------- #
# alerts — parked boot notices on every response, once per client
# --------------------------------------------------------------------------- #

def _park_notice(ctx) -> dict:
    notice = {"kind": "new_boot", "view": "kernel",
              "prev_boot_epoch_ms": 1111, "boot_epoch_ms": 99999,
              "agent_instance_id": "inst-1", "source": "boot_monitor",
              "minidump": {"ok": True,
                           "bugcheck": {"code": 0x109,
                                        "name": "CRITICAL_STRUCTURE_CORRUPTION"},
                           "source": {"remote_path":
                                      _MINI_DIR + r"\Mini120126-01.dmp"}}}
    ctx.session.pending_boot_notices["kernel"] = notice
    return notice


async def test_alerts_appear_once_per_client(tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _FakeClient()
    _park_notice(ctx)
    # first call from peer-a: the alert rides along on an unrelated response
    body = await _call_env(server, "target_manage", {"action": "targets"},
                           client_id="peer-a")
    alerts = body.get("alerts")
    assert alerts, body
    assert alerts[0]["kind"] == "new_boot"
    assert alerts[0]["view"] == "kernel"
    md = alerts[0]["minidump"]
    assert md["bugcheck"] == "0x109"
    assert md["bugcheck_name"] == "CRITICAL_STRUCTURE_CORRUPTION"
    assert md["path"] == _MINI_DIR + r"\Mini120126-01.dmp"
    # second call from the same client: no repeat
    body = await _call_env(server, "target_manage", {"action": "targets"},
                           client_id="peer-a")
    assert not body.get("alerts"), body
    # a different client sees it once
    body = await _call_env(server, "target_manage", {"action": "targets"},
                           client_id="peer-b")
    assert body.get("alerts"), body
    assert body["alerts"][0]["kind"] == "new_boot"
    body = await _call_env(server, "target_manage", {"action": "targets"},
                           client_id="peer-b")
    assert not body.get("alerts"), body
    # the notice was NOT popped — status/wait_boot_change still drain it
    pending = ctx.session.pending_boot_notices.get("kernel")
    assert pending is not None and pending["kind"] == "new_boot"


async def test_alerts_absent_without_parked_notice(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _FakeClient()
    body = await _call_env(server, "target_manage", {"action": "targets"})
    assert not body.get("alerts"), body


# --------------------------------------------------------------------------- #
# health_wait — early return + timeout
# --------------------------------------------------------------------------- #

async def test_health_wait_returns_early_on_event(tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx, clock=clock, monkeypatch=monkeypatch)
    injected = []

    async def fake_sleep(delay: float) -> None:
        # "while health_wait blocks, the watch's next poll finds something"
        if not injected:
            injected.append(True)
            health._append_event(state, {"kind": "unreachable",
                                         "view": "kernel",
                                         "since": "2026-12-01T00:00:00Z"})
        clock.t += delay

    monkeypatch.setattr(health, "_sleep", fake_sleep)
    out = _json.loads(await health.do_health_wait(ctx, name="",
                                                  timeout_s=55.0))
    assert out["ok"] is True
    assert out["changed"] is True
    assert [e["kind"] for e in out["events"]] == ["unreachable"]
    assert out["watch_id"] == state["watch_id"]


async def test_health_wait_times_out_with_changed_false(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    state = _new_watch(ctx, clock=clock, monkeypatch=monkeypatch)
    out = _json.loads(await health.do_health_wait(ctx, name="",
                                                  timeout_s=5.0))
    assert out["ok"] is True
    assert out["changed"] is False
    assert out["events"] == []
    assert out["elapsed_s"] == 5.0


async def test_health_wait_clamps_to_mcp_deadline(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    clock = _FakeClock()
    _new_watch(ctx, clock=clock, monkeypatch=monkeypatch)
    out = _json.loads(await health.do_health_wait(ctx, name="",
                                                  timeout_s=120.0))
    assert out["changed"] is False
    assert out["timeout_s"] == health.HEALTH_WAIT_MAX_S
    assert "clamped" in out["note"]


async def test_health_wait_without_watch_is_no_watch(
        tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _FakeClient()
    out = _json.loads(await health.do_health_wait(ctx, name="", timeout_s=1))
    assert out["ok"] is False
    assert out["kind"] == "no_watch"


# --------------------------------------------------------------------------- #
# action lifecycle + clean stop on disconnect / shutdown
# --------------------------------------------------------------------------- #

async def test_start_poll_stop_actions(tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _FakeClient()
    start = _json.loads(await health.do_health_watch_start(
        ctx, name="", interval_s=0))
    assert start["ok"] is True
    wid = start["watch_id"]
    assert wid in ctx._health_watches
    # 0 = per-action default (plan §13.2: interval_s=30)
    assert start["interval_s"] == 30.0
    assert start["check_event_log"] is True and start["check_dumps"] is True
    nxt = start["next"]
    assert nxt["poll"]["action"] == "health_watch_poll"
    assert nxt["poll"]["args"]["watch_id"] == wid
    assert nxt["stop"]["action"] == "health_watch_stop"
    assert nxt["stop"]["args"]["watch_id"] == wid
    poll = _json.loads(await health.do_health_watch_poll(ctx, watch_id=wid))
    assert poll["ok"] is True and poll["events"] == []
    stop = _json.loads(await health.do_health_watch_stop(ctx, watch_id=wid))
    assert stop["ok"] is True
    assert ctx._health_watches == {}
    again = _json.loads(await health.do_health_watch_stop(ctx, watch_id=wid))
    assert again["ok"] is False and again["kind"] == "no_watch"


async def test_disconnect_stops_watches(tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    client = _FakeClient()
    ctx.session.clients["kernel"] = client
    start = _json.loads(await health.do_health_watch_start(
        ctx, name="", interval_s=3600))
    wid = start["watch_id"]
    assert wid in ctx._health_watches
    task = ctx._health_watches[wid]["task"]
    res = await ctx.session.disconnect()          # release every view
    assert res["disconnected"] == ["kernel"]
    assert ctx._health_watches == {}              # watches stop with the view
    await asyncio.wait({task}, timeout=2.0)       # let the cancellation land
    assert task.cancelled() or task.done()
    assert client.closed is True


async def test_shutdown_sweep_cancels_all_watches(tmp_path, monkeypatch) -> None:
    ctx, _server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _FakeClient()
    start = _json.loads(await health.do_health_watch_start(
        ctx, name="", interval_s=3600))
    task = ctx._health_watches[start["watch_id"]]["task"]
    assert ctx.stop_health_watches() == [start["watch_id"]]
    assert ctx._health_watches == {}
    await asyncio.wait({task}, timeout=2.0)       # let the cancellation land
    assert task.cancelled() or task.done()


async def test_actions_dispatched_through_target_manage(
        tmp_path, monkeypatch) -> None:
    """The four verbs wired into target_manage's run() dispatcher, end
    to end through the MCP guard."""
    ctx, server = await _build_ctx(tmp_path, monkeypatch)
    ctx.session.clients["kernel"] = _FakeClient()
    body = await _call_env(server, "target_manage",
                           {"action": "health_wait", "timeout_s": 5.0})
    assert body["ok"] is False
    assert body["error"]["kind"] == "no_watch"
    body = await _call_env(server, "target_manage",
                           {"action": "health_watch_start",
                            "interval_s": 3600})
    assert body["ok"] is True, body
    start = body["data"]
    wid = start["watch_id"]
    assert start["next"]["poll"]["tool"] == "target_manage"
    body = await _call_env(server, "target_manage",
                           {"action": "health_watch_poll", "watch_id": wid})
    assert body["ok"] is True, body
    assert body["data"]["events"] == []
    body = await _call_env(server, "target_manage",
                           {"action": "health_watch_stop", "watch_id": wid})
    assert body["ok"] is True, body
    assert ctx._health_watches == {}
