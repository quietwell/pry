"""MITM session manager: one system-root-trust interception session per machine.

State machine (per machine)::

    IDLE -> ARMING -> ACTIVE -> TEARDOWN -> CLEAN
              \\--(any arming failure)--> rollback -> IDLE (or TEARDOWN if the
                                                          target could not be verified clean)

Fail-closed rules enforced here (the target-side script enforces its own):

* the proxy is started BEFORE the target is armed (the target preflights it),
  and the proxy is the lease: if it dies the target is torn down at once;
* every arming failure rolls the target back via ``end`` and destroys the CA
  key; the private key never leaves this host and never outlives the session;
* teardown order is ``end`` on the target FIRST (restores the proxy setting
  while the proxy still answers), then the proxy is stopped, then the key is
  destroyed - and a target that could not be verified clean stays in
  TEARDOWN (retried by ``stop``/``reconcile``; the target janitor also keeps
  retrying on its own);
* sessions never survive an orchestrator restart: a session found on a
  target that this process does not know is swept on connect (``reconcile``).

Everything external (CA minting, the mitmdump supervisor, the target driver,
the flow store, the clock, sleeping) is injectable so the state machine is
unit-testable with fakes.
"""

from __future__ import annotations

import asyncio
import contextlib
import enum
import inspect
import logging
import shutil
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ca as _ca
from .store import FlowStore

log = logging.getLogger("pry.mitm.session")

__all__ = ["MitmError", "MitmSession", "MitmSessionManager", "SessionState"]


class SessionState(str, enum.Enum):
    IDLE = "idle"
    ARMING = "arming"
    ACTIVE = "active"
    TEARDOWN = "teardown"
    CLEAN = "clean"


class MitmError(Exception):
    """Refusal with a machine-readable ``kind`` (maps to the tool envelope)."""

    def __init__(self, kind: str, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.extra = extra

    def to_dict(self) -> dict[str, Any]:
        return {"ok": False, "kind": self.kind, "error": self.message, **self.extra}


@dataclass
class MitmSession:
    session_id: str
    machine: str
    target_ip: str
    scope_domains: tuple[str, ...]
    ttl_s: int
    created_epoch: float
    expires_epoch: float
    proxy_host: str
    proxy_port: int
    grace_s: int
    base_dir: Path
    state: SessionState = SessionState.ARMING
    name: str = ""
    thumbprint: str = ""
    subject: str = ""
    ca_not_after: str = ""
    driver: Any = None
    supervisor: Any = None
    layers: list[str] = field(default_factory=list)
    residue: list[str] = field(default_factory=list)
    end_reason: str = ""
    # internal
    begin_attempted: bool = False
    client_ips: list[str] = field(default_factory=list)   # addresses the proxy accepts
    watcher: asyncio.Task | None = None
    expiry_file: Path | None = None

    @property
    def flows_db(self) -> Path:
        return self.base_dir / "flows.db"

    @property
    def ca_dir(self) -> Path:
        return self.base_dir / "ca"

    def summary(self, now: float) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "machine": self.machine,
            "state": self.state.value,
            "name": self.name,
            "scope_domains": list(self.scope_domains),
            "proxy": {"host": self.proxy_host, "port": self.proxy_port},
            "started_utc": _iso(self.created_epoch),
            "expires_utc": _iso(self.expires_epoch),
            "remaining_s": max(0, int(self.expires_epoch - now)),
            "ca": {"thumbprint": self.thumbprint, "subject": self.subject,
                   "not_after": self.ca_not_after},
            "layers_armed": list(self.layers),
        }


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


async def _maybe_await(v: Any) -> Any:
    if inspect.isawaitable(v):
        return await v
    return v


def _res_clean(res: Any) -> bool:
    return bool(res.ok) and not getattr(res, "kind", "") and not res.blocking_residue


class MitmSessionManager:
    def __init__(
        self,
        *,
        mitm_cfg: Any,
        base_dir: Path,
        supervisor_factory: Callable[..., Any] | None = None,
        store_factory: Callable[[Path], Any] = FlowStore,
        ca_generate: Callable[..., Any] = _ca.generate_ca,
        ca_destroy: Callable[[Path], None] = _ca.destroy_session_dir,
        resolve_host: Callable[[str], str] | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        on_event: Callable[[str, dict[str, Any]], Any] | None = None,
        end_retries: int = 3,
        end_retry_delay_s: float = 2.0,
    ) -> None:
        self.cfg = mitm_cfg
        self.base_dir = Path(base_dir)
        self._supervisor_factory = supervisor_factory
        self._store_factory = store_factory
        self._ca_generate = ca_generate
        self._ca_destroy = ca_destroy
        self._resolve_host = resolve_host
        self._clock = clock
        self._sleep = sleep
        self._on_event = on_event
        self._end_retries = max(1, end_retries)
        self._end_retry_delay_s = end_retry_delay_s
        self._sessions: dict[str, MitmSession] = {}      # machine -> current (non-CLEAN) session
        self._last: dict[str, dict[str, Any]] = {}       # machine -> summary of last finished session
        self._locks: dict[str, asyncio.Lock] = {}
        self._stores: dict[str, Any] = {}

    # ------------------------------------------------------------ plumbing --

    def _lock(self, machine: str) -> asyncio.Lock:
        return self._locks.setdefault(machine, asyncio.Lock())

    def _event(self, event: str, /, **payload: Any) -> None:
        """Op-log / ledger hook. Payloads never contain secret values."""
        if self._on_event is None:
            return
        try:
            self._on_event(event, payload)
        except Exception:  # noqa: BLE001 - auditing must not break the state machine
            log.exception("mitm on_event hook failed")

    def current(self, machine: str) -> MitmSession | None:
        return self._sessions.get(machine)

    def any_active(self) -> bool:
        return any(s.state in (SessionState.ACTIVE, SessionState.ARMING, SessionState.TEARDOWN)
                   for s in self._sessions.values())

    def _make_supervisor(self, **kw: Any) -> Any:
        if self._supervisor_factory is not None:
            return self._supervisor_factory(**kw)
        from .proxy import ProxySupervisor  # lazy: needs nothing optional, but keeps import light

        return ProxySupervisor(**kw)

    # --------------------------------------------------------------- start --

    async def start(
        self,
        *,
        machine: str,
        driver: Any,
        target_ip: str,
        scope_domains: list[str],
        ttl_s: int = 1800,
        block_quic: bool = True,
        proxy_host: str = "",
        proxy_port: int = 0,
        name: str = "",
    ) -> dict[str, Any]:
        async with self._lock(machine):
            try:
                return await self._start_locked(
                    machine=machine, driver=driver, target_ip=target_ip,
                    scope_domains=scope_domains, ttl_s=ttl_s, block_quic=block_quic,
                    proxy_host=proxy_host, proxy_port=proxy_port, name=name)
            except MitmError as e:
                return e.to_dict()

    async def _start_locked(self, *, machine: str, driver: Any, target_ip: str,
                            scope_domains: list[str], ttl_s: int, block_quic: bool,
                            proxy_host: str, proxy_port: int, name: str) -> dict[str, Any]:
        cfg = self.cfg
        cur = self._sessions.get(machine)
        if cur is not None:
            raise MitmError("already_active",
                            f"machine {machine!r} already has a mitm session "
                            f"({cur.session_id[:8]}, state={cur.state.value}); stop it first",
                            session_id=cur.session_id, state=cur.state.value)
        other = next((s for m, s in self._sessions.items() if m != machine), None)
        if other is not None:
            raise MitmError("already_active",
                            f"another machine ({other.machine!r}) has a mitm session; "
                            "only one session at a time is supported",
                            session_id=other.session_id)
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or not 1 <= ttl_s <= cfg.max_ttl_s:
            raise MitmError("bad_arg", f"ttl_s must be an integer in 1..{cfg.max_ttl_s}")
        try:
            scope = _ca.normalize_scope_domains(scope_domains)
        except ValueError as e:
            raise MitmError("bad_arg", f"scope_domains: {e}") from e
        if not target_ip:
            raise MitmError("bad_arg", "target address unknown (machine not connected?)")

        host = proxy_host or cfg.proxy_host
        if not host:
            try:
                host = (self._resolve_host or _default_resolve)(target_ip)
            except ValueError as e:
                raise MitmError("bad_arg", f"cannot determine a lab-facing proxy address: {e}") from e
        port = int(proxy_port or cfg.proxy_port)
        if not 1 <= port <= 65535:
            raise MitmError("bad_arg", "proxy_port out of range")

        sid = str(uuid.uuid4())
        now = self._clock()
        sess = MitmSession(
            session_id=sid, machine=machine, target_ip=target_ip, scope_domains=scope,
            ttl_s=ttl_s, created_epoch=now, expires_epoch=now + ttl_s, proxy_host=host,
            proxy_port=port, grace_s=int(cfg.grace_s), base_dir=self.base_dir / sid,
            name=name, driver=driver)
        self._sessions[machine] = sess
        self._event("mitm_start_requested", session_id=sid, machine=machine,
                    scope_domains=list(scope), ttl_s=ttl_s, proxy=f"{host}:{port}")
        try:
            return await self._arm(sess, block_quic=block_quic)
        except BaseException as exc:
            # Anything unexpected during arming: undo everything, then re-raise.
            await self._rollback(sess, reason=f"arming_exception:{type(exc).__name__}")
            if isinstance(exc, MitmError):
                raise
            if isinstance(exc, asyncio.CancelledError):
                raise
            return {"ok": False, "kind": "arming_failed", "error": f"{type(exc).__name__}: {exc}",
                    "session_id": sid, "residue": list(sess.residue)}

    async def _client_ips(self, driver: Any, target_ip: str) -> list[str]:
        """Addresses the proxy accepts: the view's address plus every IPv4 the
        machine reports. A multi-homed rig reaches the proxy from a different
        adapter than the agent's (found live 2026-11-30: agent on .196, proxy
        traffic from .167), so allowing only the view address drops everything."""
        ips = [target_ip]
        try:
            res = await self._safe(driver.audit())
            info = (getattr(res, "data", None) or {}).get("info") or {}
            for ip in info.get("ipv4") or []:
                ip = str(ip).strip()
                if ip and ip not in ips:
                    ips.append(ip)
        except Exception:  # noqa: BLE001 - the view address alone is still valid
            pass
        return ips

    async def _arm(self, s: MitmSession, *, block_quic: bool) -> dict[str, Any]:
        cfg = self.cfg
        # 1. CA (private key stays here)
        s.base_dir.mkdir(parents=True, exist_ok=True)
        bundle = self._ca_generate(s.ca_dir, s.session_id, list(s.scope_domains), s.ttl_s,
                                   max_ttl_s=int(cfg.max_ttl_s))
        s.thumbprint, s.subject = bundle.thumbprint, bundle.subject
        s.ca_not_after = bundle.not_after.strftime("%Y-%m-%dT%H:%M:%SZ")
        s.layers += ["name_constraints", "ca_expiry"]
        # read-only target lookup, deliberately after CA generation so a CA
        # failure still leaves the target untouched
        s.client_ips = await self._client_ips(s.driver, s.target_ip)

        # 2. flow store + proxy (the target preflights this endpoint)
        store = self._store_factory(s.flows_db)
        self._stores[s.session_id] = store
        s.expiry_file = s.base_dir / "expires.txt"
        s.expiry_file.write_text(f"{s.expires_epoch:.0f}", encoding="utf-8")
        s.supervisor = self._make_supervisor(
            session_id=s.session_id, session_dir=s.base_dir, confdir=bundle.confdir,
            db_path=s.flows_db, listen_host=s.proxy_host, listen_port=s.proxy_port,
            allowed_client_ips=list(s.client_ips or [s.target_ip]),
            scope_domains=list(s.scope_domains),
            expires_epoch=s.expires_epoch, body_cap_bytes=int(cfg.body_cap_bytes),
            on_death=lambda rc, _s=s: self._on_proxy_death(_s, rc))
        try:
            await s.supervisor.start()
        except Exception as e:  # ProxyStartError or anything else
            raise MitmError("proxy_start_failed", str(e), session_id=s.session_id) from e
        s.layers.append("proxy_ttl_exit")
        if getattr(s.supervisor, "job_attached", False):
            s.layers.append("proxy_deadman_job")

        # 3. arm the target (script journals, registers janitor, imports CA, sets proxy)
        s.begin_attempted = True
        res = await self._safe(s.driver.begin(
            session_id=s.session_id, cert_path=bundle.cert_der_path, proxy_host=s.proxy_host,
            proxy_port=s.proxy_port, ttl_s=s.ttl_s, grace_s=s.grace_s,
            max_ttl_s=int(cfg.max_ttl_s), block_quic=bool(block_quic)))
        if not (res.ok and not getattr(res, "kind", "")):
            steps = list(getattr(res, "steps", []) or [])
            await self._rollback(s, reason="target_begin_failed")
            return {"ok": False, "kind": getattr(res, "kind", "") or "target_begin_failed",
                    "error": res.error or "target refused to arm the session",
                    "steps": steps, "residue": list(s.residue), "session_id": s.session_id,
                    "target_state": res.state}
        ok_steps = {st.get("name") for st in (res.steps or []) if st.get("ok")}
        for step, layer in (("journal_arming", "journal"), ("janitor_task", "janitor_task"),
                            ("import_ca", "root_ca"), ("apply_proxy", "system_proxy"),
                            ("block_quic", "quic_block")):
            if step in ok_steps:
                s.layers.append(layer)

        # 4. active
        s.state = SessionState.ACTIVE
        s.watcher = asyncio.ensure_future(self._expiry_watch(s))
        self._event("mitm_started", session_id=s.session_id, machine=s.machine,
                    thumbprint=s.thumbprint, scope_domains=list(s.scope_domains),
                    expires_utc=_iso(s.expires_epoch))
        return {
            "ok": True,
            "session_id": s.session_id,
            "lease": {"expires_utc": _iso(s.expires_epoch), "grace_s": s.grace_s},
            "ca": {"thumbprint": s.thumbprint, "subject": s.subject, "not_after": s.ca_not_after},
            "proxy": {"host": s.proxy_host, "port": s.proxy_port},
            "layers_armed": list(s.layers),
            "target_state": res.state,
            "scope_domains": list(s.scope_domains),
            "trust_store_modified": True,
            "clean": False,
        }

    async def _rollback(self, s: MitmSession, *, reason: str) -> None:
        """Undo a failed arming. Always attempts target ``end`` (idempotent),
        stops the proxy and destroys the key."""
        s.end_reason = reason
        res = None
        if s.driver is not None and s.begin_attempted:
            res = await self._end_target(s)      # idempotent; covers a half-applied begin
        # else: failed before the target was ever contacted - nothing to undo there
        await self._stop_proxy(s)
        self._destroy_ca(s)
        s.residue = list(res.residue) if res is not None else []
        if res is None or _res_clean(res):
            self._finish(s, SessionState.CLEAN)
        else:
            s.state = SessionState.TEARDOWN     # keep it: reconcile/stop retry, janitor too
            self._event("mitm_rollback_incomplete", session_id=s.session_id,
                        machine=s.machine, residue=list(s.residue))

    # ----------------------------------------------------------- teardown --

    async def _end_target(self, s: MitmSession) -> Any:
        res = None
        for i in range(self._end_retries):
            res = await self._safe(s.driver.end(
                session_id=s.session_id, thumbprint=s.thumbprint,
                proxy_host=s.proxy_host, proxy_port=s.proxy_port))
            if _res_clean(res):
                return res
            log.warning("mitm end attempt %d/%d on %s not clean: ok=%s kind=%r state=%r residue=%r "
                        "error=%r stdout=%r stderr=%r", i + 1, self._end_retries, s.machine,
                        getattr(res, "ok", None), getattr(res, "kind", ""), getattr(res, "state", ""),
                        list(getattr(res, "residue", []) or []), getattr(res, "error", ""),
                        (getattr(res, "stdout_tail", "") or "")[-300:],
                        (getattr(res, "stderr_tail", "") or "")[-300:])
            if i + 1 < self._end_retries:
                await self._sleep(self._end_retry_delay_s)
        return res

    async def _safe(self, coro: Awaitable[Any]) -> Any:
        """Driver calls must not raise; if one does anyway, make it a failed result."""
        try:
            return await coro
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            return _FailedResult(f"{type(e).__name__}: {e}")

    async def _stop_proxy(self, s: MitmSession) -> None:
        if s.supervisor is not None:
            with contextlib.suppress(Exception):
                await s.supervisor.stop()

    def _destroy_ca(self, s: MitmSession) -> None:
        try:
            self._ca_destroy(s.ca_dir)
        except Exception:  # noqa: BLE001
            log.exception("could not destroy CA dir %s", s.ca_dir)
            self._event("mitm_key_destroy_failed", session_id=s.session_id)

    def _finish(self, s: MitmSession, state: SessionState) -> None:
        s.state = state
        if s.watcher is not None and s.watcher is not asyncio.current_task():
            s.watcher.cancel()
        st = self._stores.pop(s.session_id, None)
        if st is not None:
            with contextlib.suppress(Exception):
                st.close()
        if state == SessionState.CLEAN:
            self._last[s.machine] = {**s.summary(self._clock()), "ended_utc": _iso(self._clock()),
                                     "end_reason": s.end_reason}
            self._sessions.pop(s.machine, None)
            self._event("mitm_clean", session_id=s.session_id, machine=s.machine,
                        reason=s.end_reason)

    async def _teardown(self, s: MitmSession, *, reason: str) -> dict[str, Any]:
        if s.state == SessionState.CLEAN:
            return {"ok": True, "state": "clean", "residue": [], "session_id": s.session_id}
        if s.state != SessionState.TEARDOWN:
            s.end_reason = reason
        s.state = SessionState.TEARDOWN
        self._event("mitm_stop", session_id=s.session_id, machine=s.machine, reason=reason)
        res = await self._end_target(s)           # target first: restore proxy while we still answer
        await self._stop_proxy(s)
        self._destroy_ca(s)
        s.residue = list(res.residue)
        if _res_clean(res):
            self._finish(s, SessionState.CLEAN)
            return {"ok": True, "state": "clean", "residue": list(res.residue),
                    "session_id": s.session_id, "reason": reason, "clean": not res.residue,
                    "steps": list(res.steps or [])}
        # Not verified clean: stay in TEARDOWN. The target janitor keeps retrying
        # on its own; stop()/reconcile() retry from here.
        self._event("mitm_teardown_incomplete", session_id=s.session_id, machine=s.machine,
                    residue=list(res.residue), failure_kind=getattr(res, "kind", ""))
        residue = list(res.residue) or [f"unverified:{getattr(res, 'kind', '') or 'unknown'}"]
        return {"ok": False, "state": "teardown", "residue": residue,
                "session_id": s.session_id, "reason": reason, "clean": False,
                "kind": getattr(res, "kind", "") or "teardown_incomplete",
                "error": res.error or "target could not be verified clean",
                "steps": list(res.steps or []),
                "hint": "the target janitor keeps retrying every minute; call mitm_manage "
                        "stop/audit again once the machine is reachable"}

    async def stop(self, *, machine: str, driver: Any | None = None) -> dict[str, Any]:
        async with self._lock(machine):
            s = self._sessions.get(machine)
            if s is None:
                last = self._last.get(machine)
                return {"ok": True, "state": "idle", "residue": [], "clean": True,
                        "note": "no active session", **({"last": last} if last else {})}
            if driver is not None:
                s.driver = driver
            return await self._teardown(s, reason="stop")

    async def _expiry_watch(self, s: MitmSession) -> None:
        try:
            while s.state == SessionState.ACTIVE:
                remaining = s.expires_epoch - self._clock()
                if remaining <= 0:
                    break
                await self._sleep(min(remaining, 5.0))
            if s.state != SessionState.ACTIVE:
                return
        except asyncio.CancelledError:
            return
        async with self._lock(s.machine):
            if s.state == SessionState.ACTIVE:
                await self._teardown(s, reason="ttl_expired")

    def _on_proxy_death(self, s: MitmSession, returncode: int | None) -> Awaitable[None] | None:
        """The proxy died under an ACTIVE session: fail open immediately."""
        if s.state != SessionState.ACTIVE:
            return None
        log.warning("mitm proxy for %s died (rc=%s); tearing the target down", s.machine, returncode)
        self._event("mitm_proxy_died", session_id=s.session_id, machine=s.machine,
                    returncode=returncode)

        async def go() -> None:
            try:
                async with self._lock(s.machine):
                    if s.state == SessionState.ACTIVE:
                        await self._teardown(s, reason=f"proxy_died:{returncode}")
            except asyncio.CancelledError:
                raise
            except BaseException:
                log.exception("mitm teardown after proxy death failed for %s", s.machine)
                raise

        return asyncio.ensure_future(go())      # type: ignore[return-value]

    # -------------------------------------------------------------- renew --

    async def renew(self, *, machine: str, ttl_s: int, driver: Any | None = None) -> dict[str, Any]:
        async with self._lock(machine):
            s = self._sessions.get(machine)
            if s is None or s.state != SessionState.ACTIVE:
                return MitmError("no_session", "no active mitm session on this machine").to_dict()
            if driver is not None:
                s.driver = driver
            cfg = self.cfg
            if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or not 1 <= ttl_s <= cfg.max_ttl_s:
                return MitmError("bad_arg", f"ttl_s must be an integer in 1..{cfg.max_ttl_s}").to_dict()
            res = await self._safe(s.driver.renew(session_id=s.session_id, ttl_s=ttl_s,
                                                  max_ttl_s=int(cfg.max_ttl_s)))
            if not res.ok:
                detail = next((st.get("detail", "") for st in (res.steps or [])
                               if st.get("name") == "renew" and not st.get("ok")), "")
                return {"ok": False, "kind": res.kind or "renew_refused",
                        "error": detail or res.error or "target refused to renew",
                        "session_id": s.session_id,
                        "hint": "a renew cannot outlive the CA certificate; start a new session",
                        "ca_not_after": s.ca_not_after}
            s.ttl_s = ttl_s
            s.expires_epoch = self._clock() + ttl_s
            if s.expiry_file is not None:
                with contextlib.suppress(OSError):
                    s.expiry_file.write_text(f"{s.expires_epoch:.0f}", encoding="utf-8")
            self._event("mitm_renew", session_id=s.session_id, machine=machine, ttl_s=ttl_s)
            return {"ok": True, "session_id": s.session_id,
                    "lease": {"expires_utc": _iso(s.expires_epoch), "grace_s": s.grace_s},
                    "ca": {"not_after": s.ca_not_after}}

    # ------------------------------------------------------------- status --

    async def status(self, *, machine: str, driver: Any | None = None,
                     verify_target: bool = True) -> dict[str, Any]:
        s = self._sessions.get(machine)
        now = self._clock()
        if s is None:
            out: dict[str, Any] = {"ok": True, "state": "idle", "clean": True,
                                   "trust_store_modified": False}
            if machine in self._last:
                out["last"] = self._last[machine]
            return out
        out = {"ok": True, **s.summary(now), "clean": False,
               "trust_store_modified": s.state in (SessionState.ACTIVE, SessionState.ARMING,
                                                    SessionState.TEARDOWN),
               "residue": list(s.residue)}
        if s.supervisor is not None:
            with contextlib.suppress(Exception):
                out["proxy"]["running"] = bool(s.supervisor.running)
                out["proxy"]["healthy"] = bool(await s.supervisor.health())
        st = self._stores.get(s.session_id)
        if st is not None:
            with contextlib.suppress(Exception):
                out["flows"] = {"count": st.count(s.session_id), "last_seq": st.last_seq()}
        d = driver or s.driver
        if verify_target and d is not None:
            res = await self._safe(d.audit())
            info = (res.data or {}).get("info") or {}
            out["target"] = {
                "reachable": not res.kind,
                "cert_present": any(c.get("thumbprint", "").upper() == s.thumbprint.upper()
                                    for c in info.get("certs", [])) if not res.kind else None,
                "journal": info.get("journal"),
                "proxy": info.get("proxy"),
                "residue": list(res.residue),
                **({"error": res.error} if res.kind else {}),
            }
        return out

    # ------------------------------------------------- audit / reconcile ---

    async def audit(self, *, machine: str, driver: Any, purge: bool = False) -> dict[str, Any]:
        async with self._lock(machine):
            s = self._sessions.get(machine)
            if purge and s is not None and s.state == SessionState.ACTIVE:
                return MitmError("active_session",
                                 "a session is active on this machine; stop it before purge",
                                 session_id=s.session_id).to_dict()
            res = await self._safe(driver.audit())
            out: dict[str, Any] = {"ok": not res.kind, "residue": list(res.residue),
                                   "clean": bool(res.ok) and not res.residue and not res.kind,
                                   "target": res.data.get("info") if res.data else None,
                                   "purged": False}
            if res.kind:
                out.update(kind=res.kind, error=res.error)
                return out
            if purge and res.blocking_residue:
                sw = await self._safe(driver.sweep())
                after = await self._safe(driver.audit())
                out.update(purged=True, swept_residue=list(sw.residue),
                           residue=list(after.residue), clean=bool(after.ok) and not after.residue,
                           ok=not sw.kind and not after.kind)
                self._event("mitm_purge", machine=machine, residue_before=list(res.residue),
                            residue_after=list(after.residue))
                if s is not None and s.state == SessionState.TEARDOWN and not after.blocking_residue:
                    s.residue = list(after.residue)
                    self._finish(s, SessionState.CLEAN)
            return out

    async def reconcile(self, *, machine: str, driver: Any) -> dict[str, Any]:
        """Run on view connect and at startup: a target session this process does
        not own is torn down (sessions never survive an orchestrator restart)."""
        async with self._lock(machine):
            s = self._sessions.get(machine)
            if s is not None and s.state == SessionState.TEARDOWN:
                s.driver = driver
                return {"action": "retry_teardown", **await self._teardown(s, reason="reconcile")}
            if s is not None:
                return {"action": "none", "ok": True, "state": s.state.value}
            res = await self._safe(driver.audit())
            if res.kind:
                return {"action": "audit_failed", "ok": False, "kind": res.kind, "error": res.error}
            if not res.blocking_residue:
                return {"action": "none", "ok": True, "state": "clean", "residue": list(res.residue)}
            self._event("mitm_orphan_found", machine=machine, residue=list(res.residue))
            sw = await self._safe(driver.sweep())
            after = await self._safe(driver.audit())
            self._event("mitm_orphan_swept", machine=machine, residue=list(after.residue))
            return {"action": "swept_orphan", "ok": bool(after.ok) and not after.blocking_residue,
                    "before": list(res.residue), "after": list(after.residue),
                    "swept_residue": list(sw.residue)}

    # ------------------------------------------------- local files / flows --

    def store_for(self, session_id: str = "", *, machine: str = "") -> tuple[str, Any] | None:
        """(session_id, FlowStore) for a session id, or the machine's current /
        most recent session. The store is opened read-only-ish per call."""
        sid = session_id
        if not sid and machine:
            cur = self._sessions.get(machine)
            sid = cur.session_id if cur else str(self._last.get(machine, {}).get("session_id", ""))
        if not sid:
            sid = self.latest_session_id()
        if not sid or "/" in sid or "\\" in sid or ".." in sid:
            return None
        if sid in self._stores:
            return sid, self._stores[sid]
        db = self.base_dir / sid / "flows.db"
        if not db.exists():
            return None
        return sid, self._store_factory(db)

    def latest_session_id(self) -> str:
        if not self.base_dir.exists():
            return ""
        dirs = [d for d in self.base_dir.iterdir() if d.is_dir() and (d / "flows.db").exists()]
        if not dirs:
            return ""
        return max(dirs, key=lambda d: (d / "flows.db").stat().st_mtime).name

    def sweep_local(self, *, retention_days: float | None = None) -> dict[str, Any]:
        """Startup/purge hygiene: destroy any CA key dir not owned by a live session
        and delete session dirs older than retention."""
        removed_keys: list[str] = []
        removed_dirs: list[str] = []
        if not self.base_dir.exists():
            return {"removed_keys": removed_keys, "removed_dirs": removed_dirs}
        live = {s.session_id for s in self._sessions.values()}
        cutoff = self._clock() - 86400.0 * float(
            retention_days if retention_days is not None else self.cfg.retention_days)
        for d in self.base_dir.iterdir():
            if not d.is_dir() or d.name in live:
                continue
            ca_dir = d / "ca"
            if ca_dir.exists():
                try:
                    self._ca_destroy(ca_dir)
                    removed_keys.append(d.name)
                except Exception:  # noqa: BLE001
                    log.exception("could not destroy orphan CA dir %s", ca_dir)
            with contextlib.suppress(OSError):
                if d.stat().st_mtime < cutoff:
                    shutil.rmtree(d)
                    removed_dirs.append(d.name)
        return {"removed_keys": removed_keys, "removed_dirs": removed_dirs}

    async def shutdown(self) -> None:
        """Orchestrator exit: best-effort fail-open of every live session."""
        for machine, s in list(self._sessions.items()):
            if s.driver is not None and s.state in (SessionState.ACTIVE, SessionState.TEARDOWN):
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(self.stop(machine=machine), timeout=60)


@dataclass
class _FailedResult:
    """Stand-in for a TargetResult when a driver call raised."""

    error: str
    ok: bool = False
    kind: str = "driver_exception"
    state: str = "error"
    steps: list = field(default_factory=list)
    residue: list = field(default_factory=list)
    data: dict = field(default_factory=dict)

    @property
    def blocking_residue(self) -> list[str]:
        return ["unverified:driver_exception"]


def _default_resolve(target_ip: str) -> str:
    from .proxy import resolve_proxy_host

    return resolve_proxy_host(target_ip)
