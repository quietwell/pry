"""The debugger sessions this process made, and the lease the agent holds on
them.

While a view has a debugger session from here, or a running access trace,
``Debug.KeepAlive`` is renewed every :data:`RENEW_S` (and goes on for a
``memory_manage`` hw watch armed there meanwhile, which a lapse would remove). When renewals stop, an
agent with ``debug_lease_version`` >= 1 detaches the debugger (the target
keeps running) and removes the traces' watchpoints: the only clean-up there
is once this process is killed or the link is gone.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from ....caller import spawn_background

RENEW_S = 10.0
LEASE_MS = 45_000
_RENEW_TIMEOUT_S = 8.0      # below RENEW_S: renewals never pile up

_log = logging.getLogger(__name__)


@dataclass(eq=False)
class DebugSession:
    pid: int
    owner: str      # the chat that attached; outlives its (expiring) lease


def _call_was_cancelled() -> None:
    """Inside ``except CancelledError``: re-raise when it is our task that is
    being cancelled. Otherwise a closing channel (link heal, reconnect)
    cancelled the call under us, which is only a failed call."""
    if asyncio.current_task().cancelling():
        raise


async def lease_version(client) -> int:
    """``debug_lease_version`` of the agent behind *client*; 0 = no lease."""
    ask = getattr(client, "feature_version", None)
    return await ask("debug_lease_version") if ask is not None else 0


async def detach_if_on(client, pid: int) -> str | None:
    """Detach, leaving the target running, if the agent's debugger is on
    *pid* or cannot say what it is on. ``None`` when the session is not that
    pid's, ``""`` when detached, else why it failed."""
    try:
        status = await client.debug_status()
        state = status.get("state") or {}
        if status.get("ok", True) and not (
                state.get("active") and int(state.get("pid") or 0) == pid):
            return None
    except Exception:  # noqa: BLE001 — cannot tell: try anyway
        pass
    try:
        r = await client.debug_detach(kill=False)
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"
    return "" if r.get("ok", True) else str(r.get("error") or "refused")


class DebugSessions:
    """Per Context: the debugger session made on each view (an agent has one)
    and the task that renews that view's lease."""

    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.sessions: dict[str, DebugSession] = {}
        self._renewals: dict[str, tuple[asyncio.Task, asyncio.Event]] = {}
        # views where something could not be cleaned up
        self._let_lapse: set[str] = set()

    def started(self, view: str, pid: int, owner: str) -> None:
        self.sessions[view] = DebugSession(int(pid), owner)
        self.ensure(view)

    def ended(self, view: str) -> None:
        self.sessions.pop(view, None)
        self.poke(view)

    def renewing(self, view: str) -> bool:
        running = self._renewals.get(view)
        return running is not None and not running[0].done()

    def ensure(self, view: str) -> None:
        """Renew now, and go on while there is something to protect."""
        if self.renewing(view):
            self.poke(view)
            return
        wake = asyncio.Event()
        self._renewals[view] = (spawn_background(
            self._renew_while_used(view, wake),
            name=f"pry-debuglease-{view}",
            owner="orchestrator:debug_lease"), wake)

    def poke(self, view: str) -> None:
        """Something started or ended: look again now."""
        running = self._renewals.get(view)
        if running is not None:
            running[1].set()

    def let_lapse(self, view: str) -> None:
        """Something on *view* could not be cleaned up: never drop the lease,
        so that the agent does it."""
        if self.renewing(view):
            self._let_lapse.add(view)

    def abandon(self, view: str | None = None) -> None:
        """The view is going away (``None``: all of them): forget its session
        and stop renewing without dropping the lease, so that the agent ends
        what is left there."""
        for v in [view] if view else list({*self.sessions, *self._renewals}):
            self.sessions.pop(v, None)
            self._let_lapse.discard(v)
            running = self._renewals.pop(v, None)
            if running is not None:
                running[0].cancel()

    async def detach_owned(self, owner: str, *, view: str | None,
                           budget_s: float) -> tuple[list[str], list[str]]:
        """*owner*'s chat is gone (or kicked): end its debugger sessions, the
        targets left running. Call while its leases are still held. Returns
        ``(detached, failed)``."""
        leases = getattr(self.ctx, "leases", None)
        detached: list[str] = []
        failed: list[str] = []

        async def end(v: str, session: DebugSession) -> None:
            name = f"{v}:{session.pid}"
            holder = (leases.who_holds(f"debug:{v}:pid={session.pid}")
                      if leases is not None else None)
            client = self.ctx.session.clients.get(v)
            if holder in (None, owner) and client is not None:
                try:
                    err = await asyncio.wait_for(
                        detach_if_on(client, session.pid), budget_s)
                except TimeoutError:
                    err = f"no answer within {budget_s:g} s"
                except asyncio.CancelledError:
                    _call_was_cancelled()
                    err = "the connection closed during the call"
                if err == "":
                    detached.append(name)
                elif err:
                    failed.append(f"{name}: {err}")
                    _log.warning("could not detach %s for %s: %s",
                                 name, owner, err)
                    self.let_lapse(v)
            if self.sessions.get(v) is session:
                self.ended(v)

        await asyncio.gather(*(
            end(v, s) for v, s in list(self.sessions.items())
            if s.owner == owner and view in (None, v)))
        return detached, failed

    # ------------------------------------------------------------ renewal --

    def _wanted(self, view: str) -> bool:
        from .access_trace import running_jobs
        return view in self.sessions or bool(running_jobs(self.ctx, view))

    def _memory_watch(self, view: str) -> bool:
        """A ``memory_manage`` hw watch armed on *view*: the agent's lapse
        would remove it too."""
        from ..mem.watch import _WATCHES
        return any(w["spec"].get("mode") == "hw"
                   and self.ctx.debug_host_view(w["view"]) == view
                   for w in _WATCHES.values())

    async def _renew(self, view: str, lease_ms: int) -> dict | None:
        """One ``KeepAlive``. ``None``: this agent has no lease; ``ok`` false:
        not answered, the next one may be."""
        # looked up every time: a view can be re-pointed or reconnected
        client = getattr(self.ctx.session, "clients", {}).get(view)
        if client is None:
            return {"ok": False}
        renew = getattr(client, "debug_keep_alive", None)
        if renew is None:
            return None
        try:
            return await renew(lease_ms, timeout_s=_RENEW_TIMEOUT_S)
        except asyncio.CancelledError:
            _call_was_cancelled()
        except Exception as exc:  # noqa: BLE001
            _log.info("debug lease renewal on %s failed: %s", view, exc)
        return {"ok": False}

    def _warn_traces(self, view: str, silent_s: float) -> None:
        from .access_trace import running_jobs
        for job in running_jobs(self.ctx, view):
            job["warning"] = (
                f"the agent was not reached for {silent_s:.0f} s and has "
                "probably removed this watchpoint: stop it and start again")

    async def _renew_while_used(self, view: str, wake: asyncio.Event) -> None:
        heard = 0.0             # the last renewal the agent answered
        try:
            while True:
                wake.clear()
                last = not self._wanted(view)
                session = self.sessions.get(view)
                reply = await self._renew(view, LEASE_MS)
                if reply is None:
                    return
                if reply.get("ok"):
                    now = time.monotonic()
                    if heard and now - heard > LEASE_MS / 1000:
                        self._warn_traces(view, now - heard)
                    heard = now
                    if (not reply["attached"]
                            and self.sessions.get(view) is session):
                        # ended without us: target exit, `q`, a lapse
                        self.sessions.pop(view, None)
                # a failed clean-up outranks a memory watch: renewing for the
                # watch would keep a possibly frozen target that way
                kept = (view not in self._let_lapse and self._memory_watch(view)
                        and (not reply.get("ok") or reply["watchpoints"] > 0))
                if not self._wanted(view) and not kept:
                    if not last:
                        continue        # ask once more what is left there
                    # Drop the lease only when the agent holds nothing: what
                    # an earlier orchestrator or a failed clean-up left there
                    # must still be ended by it.
                    if (reply.get("ok") and not reply["attached"]
                            and not reply["watchpoints"]
                            and view not in self._let_lapse):
                        await self._renew(view, 0)
                        if self._wanted(view):
                            continue
                    return
                try:
                    await asyncio.wait_for(wake.wait(), RENEW_S)
                except TimeoutError:
                    pass
        finally:
            if self._renewals.get(view, (None,))[0] is asyncio.current_task():
                del self._renewals[view]
                self._let_lapse.discard(view)


def sessions_of(ctx) -> DebugSessions:
    """*ctx*'s :class:`DebugSessions`, made on first use."""
    found = getattr(ctx, "debug_sessions", None)
    if found is None:
        found = ctx.debug_sessions = DebugSessions(ctx)
    return found
