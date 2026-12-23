"""AccessTrace dbgeng driver (fallback path).

Composes the following agent RPCs, per plan §4:

    Debug.Status                        # is a session already attached?
    debug_manage(action='attach', pid, monitor=True)     # only if none is
    bp_manage(action='add', hw=True, access=...)         # bp_id
    Debug.StreamEvents(filter kind=BREAKPOINT_HW
                       && bp_id == our_id)
    GetRegs                                              # per-hit
    Memory.Read(16 bytes at RIP)                         # per-hit
    Stackwalk.Walk(pid, tid, max_frames=8)               # per-hit

and takes it all back on every exit path: Breakpoints.Remove, Debug.Detach
when the attach was ours, then the per-pid debug lease that
``debug_manage(action='attach')`` also takes. A session that was attached
before the trace started is left attached.

None of that runs when the orchestrator dies: the agent then ends the session
itself once the renewals stop (``keepalive.py``). An agent older than that
stays attached, breakpoint set, until ``debug_manage(action='detach')``.

No new security flag — the existing ``bp_manage.add(hw=True)`` gate
is unchanged, so AccessTrace with ``driver='dbgeng'`` inherits
whatever controls shipped with dbgeng's hw-bp surface.

The driver share hit decoration with ``_watchhw_driver`` — same
Capstone memop decoder, same batched-symbolize contract, same ring
trim.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any, Awaitable, Callable

from ....leases import BusyInfo
from ._watchhw_driver import _CLASS_BP, WatchhwJobCtx, _consume_events
from .keepalive import detach_if_on, lease_version, sessions_of

# ``DebugEvent.kind`` as ``AgentClient.debug_events`` renders it.
_HW_BP_KIND = "BREAKPOINT_HW"

_IDLE_TICK_S = 0.2       # longest one wait for an event before re-checking
_LEASE_TOUCH_S = 30.0    # keeps a long trace clear of the idle reaper


class _PidLease:
    """The ``debug:<view>:pid=<pid>`` lease for one trace: taken the way
    ``debug_manage(action='attach')`` takes it, or left alone when the
    caller already holds it."""

    def __init__(self, ctx, *, view: str, owner: str, pid: int) -> None:
        self.ctx = ctx
        self.owner = owner
        self.view = view
        self.pid = int(pid)
        self.leases = getattr(ctx, "leases", None)
        self.resource = f"debug:{view}:pid={self.pid}"
        self.handle = None      # the registered handle, ours or the caller's
        self.taken = False

    async def take(self, wait_s: float) -> dict[str, Any] | None:
        """Return a refusal, or ``None`` to go ahead."""
        if self.leases is None:
            return None
        if self.leases.who_holds(self.resource) == self.owner:
            self.handle = self.ctx._attach_leases.get((self.view, self.pid))
            return None
        acq = await self.leases.acquire(
            self.resource, self.owner,
            wait_s=wait_s if wait_s > 0 else self.ctx.cfg.leases.attach_timeout_s)
        if isinstance(acq, BusyInfo):
            return {"ok": False, "kind": "busy",
                    "error": (f"pid {self.pid} is being debugged by "
                              f"{acq.held_by}"),
                    "held_by": acq.held_by, "since_iso": acq.since_iso,
                    "waited_s": acq.waited_s, "pid": self.pid,
                    "resource": self.resource}
        self.handle, self.taken = acq, True
        self.ctx._attach_leases[(self.view, self.pid)] = acq
        if self.ctx.clients is not None:
            await self.ctx.clients.held_attach_add(
                self.owner, self.view, self.pid)
        return None

    def still_ours(self) -> bool:
        """False once the caller detached (and perhaps re-attached) or
        somebody else took the pid: the session is then not ours to end."""
        if self.leases is None:
            return True
        return (self.leases.who_holds(self.resource) in (None, self.owner)
                and self.ctx._attach_leases.get((self.view, self.pid))
                is self.handle)

    def revoked(self) -> bool:
        """The lease was released from outside (release_peer, expiry) with
        no detach: the trace ends, and the session is still its to clean up."""
        return (self.leases is not None and self.handle is not None
                and self.leases.who_holds(self.resource) is None
                and self.still_ours())

    async def touch(self) -> None:
        if self.leases is not None and self.handle is not None:
            await self.leases.touch(self.handle)

    async def release(self) -> None:
        if (not self.taken
                or self.ctx._attach_leases.get((self.view, self.pid))
                is not self.handle):
            return              # not ours, or a detach already released it
        self.ctx._attach_leases.pop((self.view, self.pid), None)
        await self.leases.release(self.handle)
        if self.ctx.clients is not None:
            await self.ctx.clients.held_attach_remove(
                self.owner, self.view, self.pid)


class _HitFeed:
    """This trace's hits, in the ``.events[]``/``.dropped`` chunk shape
    ``_consume_events`` expects.

    Events are taken from ``client.bus``: the agent hands each debug event
    to exactly one ``StreamEvents`` reader, so the orchestrator's event pump
    may receive a hit instead of our own stream, and every reader publishes
    to the bus. Subscribe before the breakpoint is set.
    """

    def __init__(self, client, *, job: dict[str, Any], lease: _PidLease,
                 baseline_seq: int, deadline_ts: float) -> None:
        self._client = client
        self._job = job
        self._lease = lease
        self._baseline = int(baseline_seq)
        self._deadline = deadline_ts
        self._touched = time.monotonic()
        self.bp_id: int | None = None
        self.error = ""
        self._sub, self._queue = client.bus.subscribe()
        self._reader = asyncio.create_task(self._read())

    async def _read(self) -> None:
        try:
            async for _ in self._client.debug_events():
                pass                  # each event also lands on the bus
        except Exception as exc:  # noqa: BLE001 — reported by the driver
            self.error = f"{type(exc).__name__}: {exc}"

    async def close(self) -> None:
        self._client.bus.unsubscribe(self._sub)
        self._reader.cancel()
        await asyncio.wait({self._reader})

    def __aiter__(self):
        return self

    async def __anext__(self):
        while True:
            now = time.monotonic()
            if now - self._touched >= _LEASE_TOUCH_S:
                self._touched = now
                await self._lease.touch()
            if not self._lease.still_ours():
                self._job["warning"] = ("the debug session was detached or "
                                        "taken over; the trace ended")
                raise StopAsyncIteration
            if self._lease.revoked():
                self._job["warning"] = ("the debug lease was released "
                                        "(release_peer or expiry); the "
                                        "trace ended")
                raise StopAsyncIteration
            if now >= self._deadline or (self._queue.empty()
                                         and self._reader.done()):
                raise StopAsyncIteration
            if self._queue.full():
                self._job["events_lost"] = True
            try:
                ev = await asyncio.wait_for(self._queue.get(), _IDLE_TICK_S)
            except asyncio.TimeoutError:
                continue
            data = ev.data if ev.kind == "debug" else {}
            pid = int(data.get("pid") or 0)
            if pid and pid != self._lease.pid:
                continue
            if data.get("kind") == "PROCESS_EXIT":
                raise StopAsyncIteration
            seq = int(data.get("seq") or 0)
            if (data.get("kind") != _HW_BP_KIND
                    or data.get("bp_id") != self.bp_id
                    # bp ids are recycled: skip an older breakpoint's events.
                    or seq <= self._baseline):
                continue
            # A HW-bp event's `address` is the WATCHED address, not RIP.
            hit = SimpleNamespace(
                kind=_CLASS_BP, seq=seq, pid=self._lease.pid,
                tid=int(data.get("tid") or 0), address=await self._rip(seq),
                dropped=False, dr6=0, bp_id=self.bp_id, slot=0, access=0)
            return SimpleNamespace(events=[hit], dropped=0)

    async def _rip(self, seq: int) -> int:
        """RIP of the stop that raised event *seq*, or 0 once the target has
        stopped again."""
        try:
            state = (await self._client.debug_status()).get("state") or {}
            if int(state.get("seq") or 0) == seq:
                return int(str(state.get("rip") or "0"), 0)
        except Exception:  # noqa: BLE001 — per-hit isolation
            pass
        return 0


async def _attach_monitor(client, *, pid: int) -> dict[str, Any]:
    """Call ``debug_attach(..., monitor=True)`` with graceful fallback
    for older agents that don't know the kwarg. Returns a status
    dict; the caller gives up on ``ok=False``."""
    try:
        r = await client.debug_attach(int(pid), monitor=True)
    except TypeError:
        # Older wrapper lacks the monitor kwarg.
        r = await client.debug_attach(int(pid))
    return dict(r or {})


async def _bp_add_hw(client, *, address: int, size: int, access: str,
                     pid: int, tid: int) -> dict[str, Any]:
    """Thin ``bp_manage.add(hw=True)`` call. Returns ``{ok, bp_id}``;
    ``bp_id=0`` on failure."""
    try:
        r = await client.bp_add(
            kind="hw", address=int(address), size=int(size),
            access=str(access), pid=int(pid), tid=int(tid),
            via_debugger=True,
            # the dbgeng path filters by thread on match_tid, not tid.
            **({"match_tid": int(tid)} if tid else {}),
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                "bp_id": 0}
    return {"ok": True, "bp_id": int((r or {}).get("bp_id") or 0)}


def _fail(kind: str, error: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "driver": "dbgeng", "kind": kind, "error": error,
            **extra}


async def _take_back(client, job: dict[str, Any], lease: _PidLease,
                     feed: _HitFeed | None, bp_id: int | None,
                     attached: bool) -> None:
    """Undo what this trace set up. A failure is recorded on the job, so
    status can say what was left behind."""
    try:
        if feed is not None:
            await feed.close()
        if job.get("no_rpc"):
            return              # the agent holding the session is gone
        if bp_id is not None:
            try:
                r = await client.bp_remove(bp_id)
                if not r.get("ok", True):
                    job["disarm_error"] = str(r.get("error") or "refused")
            except Exception as exc:  # noqa: BLE001
                job["disarm_error"] = f"{type(exc).__name__}: {exc}"
        if attached and lease.still_ours():
            err = await detach_if_on(client, lease.pid)
            if err:
                job["detach_error"] = err
    finally:
        await lease.release()


async def run_dbgeng_driver(
    *, ctx, client, job: dict[str, Any], job_ctx: WatchhwJobCtx,
    symbolize_batch: Callable[[list[int]], Awaitable[dict[int, dict | None]]] | None = None,
) -> dict[str, Any]:
    """Arm a hw bp through dbgeng, drain its event stream, release
    on exit. Top-level entry point mirroring ``run_watchhw_driver``.
    """
    lease = _PidLease(ctx, view=job.get("view", ""),
                      owner=job.get("owner", ""), pid=job_ctx.pid)
    refusal = await lease.take(float(job.get("wait_s") or 0.0))
    if refusal is not None:
        return {**refusal, "driver": "dbgeng"}
    job["own_lease"] = lease.taken
    attached = False
    feed: _HitFeed | None = None
    bp_id: int | None = None
    try:
        status = await client.debug_status()
        if not status.get("ok", True):
            return _fail("dbgeng_attach_failed",
                         "cannot tell whether a debug session is already "
                         f"attached: {status.get('error')}")
        state = status.get("state") or {}
        if state.get("active"):
            if int(state.get("pid") or 0) != job_ctx.pid:
                return _fail(
                    "busy",
                    f"dbgeng on this view is debugging pid "
                    f"{state.get('pid')}, not {job_ctx.pid}",
                    hint=("debug_manage(action='detach') that session "
                          "first, or use driver='watchhw'"))
            job["warning"] = (
                "a debug session on this pid was already attached and is "
                "left attached; unless it is in monitor mode each hit stops "
                "the target until debug_manage(action='run')")
            if (lease.view not in sessions_of(ctx).sessions
                    and await lease_version(client)):
                job["warning"] += (
                    ". No chat here holds it: if an earlier orchestrator "
                    "did, the agent ends it within 45 s and this trace goes "
                    "quiet - then start it again")
        else:
            attached = True     # before the call: a lost reply may still attach
            sessions_of(ctx).ensure(lease.view)
            att = await _attach_monitor(client, pid=job_ctx.pid)
            if not att.get("ok", True):
                attached = False
                return _fail(att.get("kind") or "dbgeng_attach_failed",
                             att.get("error") or "debug_attach failed")
            state = att.get("state") or {}
        deadline_ts = time.monotonic() + max(1, int(job_ctx.timeout_s or 300))
        feed = _HitFeed(client, job=job, lease=lease,
                        baseline_seq=int(state.get("seq") or 0),
                        deadline_ts=deadline_ts)
        bp = await _bp_add_hw(
            client, address=job_ctx.address, size=job_ctx.size,
            access=job_ctx.access, pid=job_ctx.pid, tid=job_ctx.tid,
        )
        if not bp.get("ok"):
            return _fail("dbgeng_bp_add_failed",
                         bp.get("error") or "bp_add(hw=True) failed")
        bp_id = feed.bp_id = int(bp["bp_id"])
        job["arm"] = {"bp_id": bp_id}

        def _on_hit(h: dict[str, Any]) -> None:
            h["bp_id"] = bp_id
            h["watch_address"] = job_ctx.address
            h["rip"] = h["rip"] or None     # unknown, not address 0
            job["hits"].append(h)
            cap = int(job.get("ring_cap") or 4096)
            if len(job["hits"]) > cap:
                dropped_here = len(job["hits"]) - cap
                del job["hits"][:dropped_here]
                job["ring_truncated"] = True
            job["hits_so_far"] = int(job.get("hits_so_far", 0)) + 1
            job["last_hit_ts"] = h.get("ts", 0.0)

        def _on_drop(n: int) -> None:
            job["kernel_dropped"] = max(int(job.get("kernel_dropped") or 0), n)

        summary = await _consume_events(
            stream=feed,
            job_ctx=WatchhwJobCtx(**{**job_ctx.__dict__,
                                     "symbolize_batch": symbolize_batch}),
            client=client, on_hit=_on_hit, drop_sink=_on_drop,
            watch_cookie=bp_id, deadline_ts=deadline_ts,
        )
        syms = summary.get("symbols") or {}
        if syms:
            for h in job["hits"]:
                rec = syms.get(int(h.get("rip") or 0))
                if rec is not None:
                    h["symbol"] = {
                        "module": rec.get("module"),
                        "name": rec.get("symbol"),
                        "displacement": rec.get("displacement"),
                        "confidence": rec.get("confidence"),
                    }
        job["kernel_missed"] = int(summary.get("kernel_missed", 0))
        if feed.error:
            return _fail("dbgeng_stream_open_failed",
                         f"Debug.StreamEvents failed: {feed.error}",
                         bp_id=bp_id)
        return {"ok": True, "driver": "dbgeng",
                "bp_id": bp_id,
                "total": summary.get("total", 0),
                "last_seq": summary.get("last_seq", 0)}
    finally:
        job["stopping"] = True      # a stop now must not cancel the cleanup
        await _take_back(client, job, lease, feed, bp_id, attached)
