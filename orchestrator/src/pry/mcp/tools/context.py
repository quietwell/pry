"""``Context`` container shared by every ``@mcp.tool`` closure.

Bundles the config, session, findings ledger, IDA bridge, multi-agent
registries (clients / leases / ownership), and per-caller state
(``current_session_id`` map, follow / auto-kick tables, per-pid attach
leases). The class body is unchanged from the pre-split ``tools.py`` —
only its home has moved.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

    from ...clr import ClrSessions

_log = logging.getLogger(__name__)

from ...findings import FindingsLedger
from ...ghidra_bridge import GhidraBridge
from ...ida_bridge import IdaBridge
from ...leases import LeaseHandle
from ...session import Session


def _close_after(client, task: asyncio.Task) -> None:
    """Make ``client.close()`` wait, briefly, for *task*."""
    close = getattr(client, "close", None)
    if close is None:
        return

    # the session cuts the kernel/user pairing before it closes; a disarm the
    # sibling view serves still needs it.
    fallback = getattr(client, "fallback", None)

    async def close_after_task() -> None:
        client.fallback = fallback
        await asyncio.wait({task}, timeout=6.0)
        client.fallback = None
        await close()

    client.close = close_after_task


class Context:
    def __init__(self, cfg, session: Session, ledger: FindingsLedger, bridge: IdaBridge,
                 *, gbridge: "GhidraBridge | None" = None,
                 clients=None, leases=None, ownership=None) -> None:
        self.cfg = cfg
        self.session = session
        self.ledger = ledger
        self.bridge = bridge
        # Optional — present only when cfg.ghidra.enabled. tools/ghidra.py
        # raises a typed error when a caller hits ghidra_manage with no
        # bridge wired, mirroring the disabled-config path.
        self.gbridge = gbridge
        # per-caller registries. Keyword-only + optional so tests that
        # build a Context with just (cfg, session, ledger, bridge) still work.
        # - clients   : ClientRegistry — MCP client_id -> metadata / heartbeat.
        # - leases    : LeaseManager — exclusive-target locks (attach-pid, driver).
        # - ownership : OwnershipRegistry — creator (client_id) of long-lived ids
        #               (bp_id, shell session_id, IDA session, follow_id, ...).
        self.clients = clients
        self.leases = leases
        self.ownership = ownership
        # current ledger session-id is now per-caller. Old readers used
        # it as a bare str; every touch migrates to get_current_session_id() /
        # set_current_session_id(), both keyed by current_client_id().
        self.current_session_id: dict[str, str] = {}
        # one debug-event pump PER VIEW (it used to follow only the
        # primary view, so debug_manage(events) / bp hits on a second
        # machine never filled). Keyed by view name.
        self._event_pumps: dict[str, asyncio.Task] = {}
        # log-follow state — one entry per active file_manage(follow_start).
        # ids are globally unique so the map stays flat; each entry now carries
        # an 'owner' (client_id) field, and list-shaped responses filter by it.
        # {follow_id: {"path": str, "task": Task, "buffer": deque of chunks,
        #              "seq": int, "started_ts": float, "last_poll_ts": float,
        #              "eof": bool, "reason": str, "owner": str}}
        self._follows: dict[str, dict[str, Any]] = {}
        self._follow_next: int = 1
        # deferred run_script cleanup — a background run_script uploads
        # its script and detaches it; the file must outlive the spawn
        # (deleting it right after run_detached raced cmd/powershell,
        # which hadn't opened it yet). Deleted at the first
        # detached_status/tail/kill that observes the job finished, and
        # swept per view / at session end otherwise.
        # {(view, handle_id): remote script path}
        self._script_cleanup: dict[tuple[str, str], str] = {}
        # pid filter an ETW session was started with, so etw_tail /
        # etw_events apply it without the caller repeating it on every
        # poll. Client-side only (rows are dropped after the ring); the
        # responses say so via pid_filter_applied.
        # {(view, etw_session_name): [pid, ...]}
        self._etw_pid_filter: dict[tuple[str, str], list[int]] = {}
        # WER LocalDumps armed by dump_manage(action='arm_crash_dumps'),
        # with the registry state found BEFORE the write so disarm can
        # restore it. Armed state is a machine-wide HKLM change, so it is
        # swept per view / at session end like the run_script temp files.
        # {(view, image_lower): {"image", "prior", "dump_dir",
        #                        "armed_at_ms"}}
        self._crash_arm: dict[tuple[str, str], dict] = {}
        # fix-13 crash/health watch state — one entry per
        # target_manage(action='health_watch_start'). Same shape rule as
        # the follows above: ids are globally unique so the map stays
        # flat. {watch_id: {"watch_id", "view", "interval_s", "task",
        #                   "ring" (bounded deque of event rows), "seq",
        #                   "polls", "last_error", ...}}
        self._health_watches: dict[str, dict[str, Any]] = {}
        self._health_next: int = 1
        # watchdog auto-kick state — one entry per file_manage(auto_kick).
        # Same shape rule: ids are globally unique, each entry gains 'owner'.
        # {wdg_id (as str): {"task": Task, "id": int, "deadline_ms": int,
        #                    "interval_ms": int, "started_ts": float, "kicks": int,
        #                    "last_kick_ts": float, "last_result": dict,
        #                    "last_error": str, "owner": str}}
        self._auto_kicks: dict[str, dict[str, Any]] = {}
        # per-pid debug attach leases. Keyed by (view, pid); the value
        # is the LeaseHandle returned by ctx.leases.acquire() at launch/attach
        # time. debug_manage(detach) releases every handle whose owner matches
        # the current client for the active view; drop_debug_state does it
        # when a view reboots, restarts or is released. A peer reap goes
        # through ctx.leases.release_by_owner(...) and never touches this
        # dict — the stale entry stays here until one of the above or the
        # process restarts. Empty when the multi-agent lease layer is disabled
        # (ctx.leases is None) — every debug branch checks that first.
        self._attach_leases: dict[tuple[str, int], LeaseHandle] = {}
        # machine registry (artifacts/targets.json) — lazy so test
        # fixtures that build a Context with the bare 4-arg constructor
        # keep working; nothing touches it until machines_* / trust gate /
        # connect-banner code paths run.
        self._registry = None
        # machine_info banner dedup — {client_id: {machine labels
        # already introduced to that client}}. The trust/purpose block is
        # delivered once per machine per client (first connect), then only
        # on demand via target_manage(action='machines').
        self._machine_info_seen: dict[str, set[str]] = {}
        # PR#2 T2.7: dedupe the watchdog.auto_arm UNCONFIGURED hint —
        # the first driver_load on a machine shows it, subsequent loads
        # on the same machine omit unless verbose=True. Session-scoped
        # (orchestrator-process lifetime).
        self._watchdog_unconf_seen: set[str] = set()
        # clr_manage's helper processes, one per inspected process or dump;
        # made on first use, see the ``clr`` property and close_clr().
        self._clr: ClrSessions | None = None
        # DHCP self-heal (session/endpoint_heal.py). The session reads fresh
        # phone-home beacons / learned identities through a provider that
        # returns None until the lazy registry is loaded (so building a
        # Context never touches the registry file), and reports a view that
        # was re-pointed to a new address back through the heal hook.
        for _setter, _fn in (
                ("set_registry_provider", lambda: self._registry),
                ("set_link_heal_hook", self._on_link_healed),
                ("set_view_released_hook", self._on_view_released)):
            _set = getattr(session, _setter, None)
            if callable(_set):
                try:
                    _set(_fn)
                except Exception:  # noqa: BLE001 — wiring is best-effort
                    pass

    @property
    def registry(self):
        """Lazy MachineRegistry (persists machine metadata + credentials
        in artifacts/targets.json; see pry.registry)."""
        if self._registry is None:
            from ...registry import MachineRegistry
            self._registry = MachineRegistry.load(self.cfg)
            # feed observed endpoints back into Session's
            # connect-candidate list so a boxed-up endpoint flap self-heals
            # (DHCP changed the IP; the registry remembered the IP the box
            # actually answered on, and connect probes that first).
            try:
                reg = self._registry
                # NOTE: hosts only — Session.connect pairs each entry with
                # the view's port itself. Earlier revisions emitted
                # "host:port" strings here, which connect() then probed as
                # literal hostnames: every observed endpoint was dead on
                # arrival and the DHCP self-heal never fired.
                self.session.set_observed_endpoint_source(
                    lambda label: [
                        str(o.get("host"))
                        for o in reg.observed_endpoints(label)
                        if o.get("host")])
            except Exception:  # noqa: BLE001 — hook install is best-effort
                pass
        return self._registry

    @property
    def clr(self) -> ClrSessions:
        """The .NET helpers of this orchestrator (see pry.clr)."""
        if self._clr is None:
            from ...clr import ClrSessions
            self._clr = ClrSessions(self.cfg, self.cfg.artifacts_dir())
        return self._clr

    async def close_clr(self, view: str = "", *, pid: int = 0,
                        path: Path | None = None) -> int:
        """End the .NET helpers of a view, of one process in it, or of the
        dump at *path*; without arguments all of them. How many that were."""
        if self._clr is None:
            return 0
        if path is not None:
            return await self._clr.close(path=path)
        if view or pid:
            return await self._clr.close(view=view, pid=pid)
        closed = await self._clr.close()
        await self._clr.close_all()        # also waits for those on their way out
        return closed

    async def _on_link_healed(self, name: str, notice: dict[str, Any],
                              change: dict[str, Any] | None) -> None:
        """The session re-pointed view *name* to a new endpoint (DHCP move).

        Records the new address as an observed endpoint, and — when the
        machine also rebooted on the way (it usually did: every boot is a
        new lease) — does what the boot monitor would have: sweeps the
        orphaned shells/follows/watchdog arms, re-arms ``watchdog.auto_arm``
        after a new boot, and parks the newest crash dump for the next
        status() call. All best-effort; none of it may fail the heal.
        """
        from .target._runtime import (
            _auto_arm_after_load,
            _monitor_pull_minidump,
            _park_minidump_notice,
        )
        try:
            host, _, port_s = str(notice.get("to") or "").rpartition(":")
            if host and port_s.isdigit():
                self.registry.record_observed_endpoint(
                    self.session.machine_of(name), host=host,
                    port=int(port_s),
                    boot_epoch_ms=int((change or {}).get("boot_epoch_ms") or 0))
        except Exception:  # noqa: BLE001
            pass
        # The rebind closed the old channel under every stream consumer;
        # restart this view's debug-event pump on the new one.
        try:
            self.restart_event_pump(name)
        except Exception:  # noqa: BLE001
            pass
        if not change:
            return
        try:
            await self.sweep_view_state(name)
        except Exception:  # noqa: BLE001
            pass
        if change.get("kind") == "new_boot":
            await _auto_arm_after_load(
                self, self.session.clients.get(name), name)

        async def _pull() -> None:
            res = await _monitor_pull_minidump(
                self, name,
                boot_epoch_ms=int(change.get("boot_epoch_ms") or 0))
            if res is not None:
                _park_minidump_notice(self, name, res, source="link_watch")

        try:
            from ...caller import spawn_background
            spawn_background(_pull(), name=f"pry-dumppull-{name}",
                             owner="orchestrator:minidump")
        except Exception:  # noqa: BLE001
            pass

    def _on_view_released(self, name: str) -> None:
        """The session is tearing down view *name*'s client (disconnect /
        owner release / shutdown). The fix-13 health watches polling it
        stop with it (plan §13.4), and so does its debug state."""
        self.stop_health_watches(name)
        try:
            asyncio.get_running_loop()
        except RuntimeError:  # sync test harness
            return
        from ...caller import spawn_background
        from .debug.access_trace import running_clients
        clients = running_clients(self, name)
        spawn_background(self.close_clr(name), name=f"pry-closeclr-{name}",
                         owner="orchestrator:teardown")
        dropping = spawn_background(
            self.drop_debug_state(view=name, reason="view released"),
            name=f"pry-dropdebug-{name}", owner="orchestrator:teardown")
        # The session calls this just before client.close() and has nothing
        # else to await, so the close waits for the traces to disarm.
        for client in clients:
            _close_after(client, dropping)

    async def drop_debug_state(self, *, view: str | None = None,
                               owner: str | None = None, reason: str = "",
                               rpc: bool = True,
                               budget_s: float = 5.0) -> dict[str, list[str]]:
        """End the access traces and release the debug attach leases of a
        view (reboot, restart, release) and/or of a peer. ``rpc=False`` when
        the agent that held the debug session is gone.

        A peer's debugger sessions (ended chat, ``release_peer``) are detached
        before its leases go, so that nobody can attach in between and be
        detached by us. An expired lease is not that: its chat lives."""
        from .debug.access_trace import running_jobs, stop_traces
        from .debug.keepalive import sessions_of
        if owner is None:
            # the view goes away, or we do: the agent's lease ends what is left
            sessions_of(self).abandon(view)
        traces = await stop_traces(self, view=view, owner=owner,
                                   reason=reason, rpc=rpc, budget_s=budget_s)
        detached: list[str] = []
        failed: list[str] = []
        if owner is not None and rpc:
            detached, failed = await sessions_of(self).detach_owned(
                owner, view=view, budget_s=budget_s)
        # a trace still taking its session back releases its own lease after
        busy = ({(j["view"], j["params"]["pid"]) for j in running_jobs(self)
                 if j.get("own_lease")} if rpc else set())
        released: list[str] = []
        for key, handle in list(self._attach_leases.items()):
            if ((view is not None and key[0] != view)
                    or (owner is not None and handle.owner != owner)
                    or key in busy
                    or self._attach_leases.get(key) is not handle):
                continue
            self._attach_leases.pop(key)
            if self.leases is not None:
                await self.leases.release(handle)
            if self.clients is not None:
                await self.clients.held_attach_remove(handle.owner, *key)
            released.append(f"{key[0]}:{key[1]}")
        out = {"access_traces": traces, "attach_leases": released}
        if detached:
            out["detached"] = detached
        if failed:
            out["detach_failed"] = failed
        return out

    async def forget_chat(self, client_id: str) -> None:
        """A chat's process is gone: release everything it held so that no
        other chat needs ``force``. What runs on the target stays (views,
        breakpoints, watchdog kickers, jobs), except its access traces and its
        debugger sessions, which are detached with the target left running."""
        steps = [lambda: self.drop_debug_state(owner=client_id,
                                               reason="chat ended")]
        if self.leases is not None:
            steps.append(lambda: self.leases.release_by_owner(client_id))
        if self.ownership is not None:
            steps.append(lambda: self.ownership.release_by_owner(client_id))
        if self.clients is not None:
            steps.append(lambda: self.clients.remove(client_id, "ended"))
        for step in steps:
            try:
                await step()
            except Exception:  # noqa: BLE001 — the other steps still count
                _log.warning("forget_chat %s", client_id, exc_info=True)
        self.session.forget_owner(client_id)
        for bridge in (self.bridge, self.gbridge):
            if bridge is not None:
                bridge.forget_owner(client_id)

    async def watch_chats(self, interval_s: float = 5.0) -> None:
        """Run :meth:`forget_chat` for every local chat that ends."""
        from ... import caller
        while True:
            await asyncio.sleep(interval_s)
            # side by side: one dead chat's silent debugger must not hold up
            # the clean-up of the others
            await asyncio.gather(*map(self._forget_ended,
                                      caller.ended_chats()))

    async def _forget_ended(self, client_id: str) -> None:
        _log.info("chat ended: %s", client_id)
        try:
            await self.forget_chat(client_id)
        except Exception:  # noqa: BLE001 — keep watching
            _log.exception("forget_chat %s", client_id)

    def stop_health_watches(self, view: str | None = None) -> list[str]:
        """Cancel the fix-13 health-watch task(s); ``view=None`` stops
        every watch (the orchestrator-shutdown sweep). Returns the watch
        ids stopped; never raises."""
        stopped: list[str] = []
        for wid, st in list(self._health_watches.items()):
            if view is not None and st.get("view") != view:
                continue
            task = st.get("task")
            if task is not None and not task.done():
                task.cancel()
            st["stopped"] = True
            st["stopped_reason"] = st.get("stopped_reason") or (
                "view_released" if view else "shutdown")
            self._health_watches.pop(wid, None)
            stopped.append(wid)
        return stopped

    def get_current_session_id(self, client_id: str) -> str:
        """Return the ledger session-id bound to ``client_id`` (``""`` if none).

        Never raises. Callers pass ``current_client_id()`` from
        :mod:`pry.caller`; unattributed transports land in the
        ``"anonymous"`` bucket, matching the ledger's own fallback.
        """
        return self.current_session_id.get(client_id, "")

    def set_current_session_id(self, client_id: str, sid: str) -> None:
        """Bind ``sid`` as the current ledger session-id for ``client_id``."""
        self.current_session_id[client_id] = sid

    async def sweep_view_state(self, view: str) -> dict[str, Any]:
        """Invalidate orchestrator-side state orphaned by a view's
        reboot/agent-restart: log follows streaming from the old lifetime,
        watchdog auto-kicks (watchdog state lives in the driver — gone on a
        new boot, for every view of the machine; kept across a mere agent
        restart), access traces and debug attach leases, the .NET helpers of
        clr_manage, deferred run_script temp files (their detached jobs died
        with the old lifetime), and view-scoped ownership tags.
        Agent-side artifacts (resX spill files) are reported by the caller,
        never deleted. Returns a summary dict."""
        swept: dict[str, Any] = {"view": view, "follows": [],
                                 "auto_kicks": [], "auto_kicks_kept": [],
                                 "access_traces": [], "attach_leases": [],
                                 "ownership_tags": 0}
        # Follows stream from the primary client only — a secondary view
        # reboot leaves them untouched.
        if view == self.session.primary:
            for fid, st in list(self._follows.items()):
                task = st.get("task")
                if task is not None and not task.done():
                    task.cancel()
                st["eof"] = True
                st["reason"] = "invalidated: view rebooted/restarted"
                swept["follows"].append(fid)
            self._follows.clear()
        from .follow import _noted_boot, _rebooted_since
        boot_known = bool(_noted_boot(self, view).get("boot_epoch_ms"))
        for key, st in list(self._auto_kicks.items()):
            kicked_view = str(key).rpartition(":")[0]
            # a reboot seen through one view ('<m>.user') takes the machine's
            # other views' watchdogs (on '<m>.kernel') with it.
            if (kicked_view != view and self.session.machine_of(kicked_view)
                    != self.session.machine_of(view)):
                continue
            if boot_known and st.get("boot_epoch_ms"):
                if not _rebooted_since(self, st, view):
                    # the driver and its watchdog outlived the agent: with
                    # no more kicks the target would bugcheck.
                    swept["auto_kicks_kept"].append(str(key))
                    continue
            elif kicked_view != view:
                continue
            task = st.get("task")
            if task is not None and not task.done():
                task.cancel()
            self._auto_kicks.pop(key, None)
            swept["auto_kicks"].append(str(key))
        try:
            swept.update(await self.drop_debug_state(
                view=view, reason="view rebooted/restarted", rpc=False))
        except Exception:  # noqa: BLE001 — sweep is best-effort
            _log.warning("dropping %s debug state failed", view,
                         exc_info=True)
        try:
            closed = await self.close_clr(view)
            if closed:
                swept["clr_helpers"] = closed
        except Exception:  # noqa: BLE001 — sweep is best-effort
            _log.warning("closing the .NET helpers of %s failed", view,
                         exc_info=True)
        try:
            swept["script_cleanup"] = await self.sweep_script_cleanup(view)
        except Exception:  # noqa: BLE001 — sweep is best-effort
            pass
        if self.ownership is not None:
            try:
                for cat in await self.ownership.categories():
                    if cat.endswith(f":{view}") or cat == view:
                        swept["ownership_tags"] += \
                            await self.ownership.release_category(cat)
            except Exception:  # noqa: BLE001 — sweep is best-effort
                pass
        return swept

    async def sweep_script_cleanup(self, view: str | None = None) -> list[str]:
        """Best-effort deletion of uploaded ``run_script`` temp files whose
        detached job never got a finishing ``detached_status``/
        ``detached_tail``/``detached_kill``.

        With *view*, only that view's entries (its detached jobs died with
        the reboot/agent-restart that triggered the sweep). Without, every
        remaining entry — the session-shutdown path, which also disarms the
        running access traces while the views are still up. Never raises;
        returns the deleted remote paths."""
        from .exec_ import _cleanup_script
        if view is None:
            try:
                await self.drop_debug_state(reason="orchestrator shutdown")
            except Exception:  # noqa: BLE001 — shutdown must go on
                _log.warning("stopping access traces failed", exc_info=True)
        removed: list[str] = []
        for key in [k for k in self._script_cleanup
                    if view is None or k[0] == view]:
            path = self._script_cleanup.pop(key, None)
            if not path:
                continue
            c = self.session.clients.get(key[0])
            if c is None:  # view gone — nothing can delete the file
                continue
            try:
                await _cleanup_script(c, path)
                removed.append(path)
            except Exception:  # noqa: BLE001 — sweep is best-effort
                pass
        return removed

    def _pump_view(self, view: str | None) -> str:
        return view or self.session.primary

    @property
    def _event_pump(self) -> asyncio.Task | None:
        """Back-compat: the primary view's pump task."""
        return self._event_pumps.get(self.session.primary)

    def debug_host_view(self, view: str) -> str:
        """The view whose agent runs the debug sessions of *view*: the
        linked sibling for a ``.user`` view (the usermode agent leaves the
        Debug service unimplemented and the RPC layer reroutes it), else
        *view* itself."""
        client = self.session.clients.get(view)
        sibling = getattr(client, "fallback", None)
        if (sibling is None or not getattr(client, "auto_fallback", False)
                or self.session.view_kind_of(view) != "user"):
            return view
        for name, other in self.session.clients.items():
            if other is sibling:
                return name
        return view

    def start_event_pump(self, view: str | None = None) -> None:
        """Start (idempotently) the debug-event pump for *view* (default:
        the primary view). The pump drains ``Debug.StreamEvents`` into the
        view client's bus; it runs in a fresh context (not as the chat that
        triggered it) and exits with the stream — callers restart it."""
        name = self._pump_view(view)
        task = self._event_pumps.get(name)
        if task is not None and not task.done():
            return
        client = self.session.clients.get(name)
        if client is None or not hasattr(client, "debug_events"):
            return

        async def pump() -> None:
            try:
                async for _ev in client.debug_events():
                    pass  # debug_events() publishes into the bus itself
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # the stream ending is normal on disconnect/restart —
                # but a silent dead pump is how "debug events never
                # arrive" bugs hide; keep a breadcrumb.
                _log.info("event pump for %s ended: %r", name, exc)

        from ...caller import spawn_background
        try:
            self._event_pumps[name] = spawn_background(
                pump(), name=f"pry-eventpump-{name}",
                owner="orchestrator:event_pump")
        except RuntimeError:  # no running loop (sync test harness)
            return

    def restart_event_pump(self, view: str | None = None) -> None:
        """Cancel and restart *view*'s pump — after a link heal re-pointed
        the client, the old stream is bound to a closed channel."""
        name = self._pump_view(view)
        task = self._event_pumps.pop(name, None)
        if task is not None and not task.done():
            task.cancel()
        self.start_event_pump(name)

    def stop_event_pump(self, view: str | None = None) -> None:
        name = self._pump_view(view)
        task = self._event_pumps.pop(name, None)
        if task is not None and not task.done():
            task.cancel()

    def event_pump_alive(self, view: str | None = None) -> bool:
        task = self._event_pumps.get(self._pump_view(view))
        return task is not None and not task.done()
