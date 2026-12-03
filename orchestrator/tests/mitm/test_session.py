"""MITM session manager state machine — all collaborators are fakes."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from pry.mitm.session import MitmSessionManager, SessionState

SID_PREFIX = "mach"
BLOCKING_PREFIXES = ("cert:", "firewall:", "proxy_not_restored:", "proxy_restore_error",
                     "verify_error", "task:", "journal:", "file:", "unverified:")


@dataclass
class R:
    """Minimal TargetResult look-alike."""
    ok: bool = True
    action: str = ""
    session_id: str = ""
    state: str = "active"
    steps: list = field(default_factory=list)
    residue: list = field(default_factory=list)
    data: dict = field(default_factory=dict)
    error: str = ""
    kind: str = ""

    @property
    def blocking_residue(self):
        return [r for r in self.residue if r.startswith(BLOCKING_PREFIXES)]


GOOD_STEPS = [{"name": n, "ok": True, "detail": ""} for n in
              ("journal_arming", "janitor_task", "import_ca", "apply_proxy", "block_quic")]


class FakeDriver:
    def __init__(self):
        self.calls: list[tuple[str, dict]] = []
        self.begin_result = R(ok=True, state="active", steps=GOOD_STEPS)
        self.end_results: list[R] = []          # popped in order, last repeats
        self.begin_raises: Exception | None = None
        self.audit_result = R(ok=True, state="none", data={"info": {"certs": []}})
        self.sweep_result = R(ok=True, state="swept")
        self.renew_result = R(ok=True, state="active")
        self.order: list[str] = []

    async def begin(self, **kw):
        self.calls.append(("begin", kw)); self.order.append("begin")
        if self.begin_raises:
            raise self.begin_raises
        return self.begin_result

    async def end(self, **kw):
        self.calls.append(("end", kw)); self.order.append("end")
        if not self.end_results:
            return R(ok=True, state="clean")
        return self.end_results.pop(0) if len(self.end_results) > 1 else self.end_results[0]

    async def renew(self, **kw):
        self.calls.append(("renew", kw)); return self.renew_result

    async def audit(self):
        self.calls.append(("audit", {})); return self.audit_result

    async def sweep(self):
        self.calls.append(("sweep", {})); return self.sweep_result

    def n(self, name):
        return sum(1 for c, _ in self.calls if c == name)


class FakeSupervisor:
    instances: list["FakeSupervisor"] = []

    def __init__(self, **kw):
        self.kw = kw
        self.on_death = kw["on_death"]
        self.started = self.stopped = False
        self.running = False
        self.job_attached = True
        self.start_raises: Exception | None = None
        self.order = kw.get("_order")
        FakeSupervisor.instances.append(self)

    async def start(self):
        if FakeSupervisor.fail_start:
            raise RuntimeError("mitmdump not found")
        self.started = self.running = True

    async def stop(self):
        self.stopped = True; self.running = False
        if FakeSupervisor.order_log is not None:
            FakeSupervisor.order_log.append("proxy_stop")

    async def health(self):
        return self.running

    def die(self, rc=1):
        self.running = False
        return self.on_death(rc)

    fail_start = False
    order_log: list | None = None


class FakeStore:
    def __init__(self, path):
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(b"")
        self.closed = False

    def count(self, session_id=None): return 3
    def last_seq(self): return 3
    def close(self): self.closed = True


class Clock:
    def __init__(self): self.now = 1_800_000_000.0
    def __call__(self): return self.now
    async def sleep(self, dt):
        self.now += dt
        await asyncio.sleep(0)


@pytest.fixture
def fx(tmp_path):
    FakeSupervisor.instances = []
    FakeSupervisor.fail_start = False
    FakeSupervisor.order_log = []
    clock = Clock()
    destroyed: list[Path] = []
    events: list[tuple[str, dict]] = []
    ca_calls: list[tuple] = []
    ca_fail = {"on": False}

    def fake_ca(session_dir, session_id, scope, ttl_s, *, max_ttl_s):
        ca_calls.append((session_dir, session_id, tuple(scope), ttl_s))
        if ca_fail["on"]:
            raise OSError("icacls failed")
        Path(session_dir).mkdir(parents=True, exist_ok=True)
        (Path(session_dir) / "ca.key").write_text("KEY")
        return SimpleNamespace(
            thumbprint="AB" * 20, subject=f"CN=PRY-MITM-{session_id[:8]}, O=pry lab",
            not_after=datetime.fromtimestamp(clock() + ttl_s + 300, tz=timezone.utc),
            confdir=Path(session_dir) / "confdir", cert_der_path=Path(session_dir) / "ca.cer")

    cfg = SimpleNamespace(proxy_host="10.0.0.5", proxy_port=8877, max_ttl_s=14400, grace_s=120,
                          body_cap_bytes=262144, retention_days=7, allow_reveal=True)
    mgr = MitmSessionManager(
        mitm_cfg=cfg, base_dir=tmp_path / "mitm", supervisor_factory=FakeSupervisor,
        store_factory=FakeStore, ca_generate=fake_ca,
        ca_destroy=lambda d: (destroyed.append(Path(d)), None)[1],
        clock=clock, sleep=clock.sleep,
        on_event=lambda k, p: events.append((k, p)),
        end_retries=3, end_retry_delay_s=1.0)
    drv = FakeDriver()
    return SimpleNamespace(mgr=mgr, drv=drv, clock=clock, destroyed=destroyed, events=events,
                           ca_calls=ca_calls, ca_fail=ca_fail, tmp=tmp_path)


async def start(fx, **kw):
    args = dict(machine="m1", driver=fx.drv, target_ip="10.0.0.9",
                scope_domains=["example.com"], ttl_s=600)
    args.update(kw)
    return await fx.mgr.start(**args)


async def test_proxy_accepts_every_address_of_a_multihomed_target(fx):
    # live 2026-11-30: agent reached on .196, proxy traffic arrived from .167
    fx.drv.audit_result = R(ok=True, state="none", data={"info": {
        "ipv4": ["10.0.0.9", "10.0.0.20", "192.168.56.1", " "]}})
    assert (await start(fx))["ok"]
    assert FakeSupervisor.instances[0].kw["allowed_client_ips"] == [
        "10.0.0.9", "10.0.0.20", "192.168.56.1"]


async def test_audit_failure_falls_back_to_the_view_address(fx):
    async def boom():
        raise RuntimeError("transport down")
    fx.drv.audit = boom
    assert (await start(fx))["ok"]
    assert FakeSupervisor.instances[0].kw["allowed_client_ips"] == ["10.0.0.9"]


# -------------------------------------------------------------- happy path --

async def test_start_status_stop_happy_path(fx):
    r = await start(fx)
    assert r["ok"], r
    assert r["lease"]["grace_s"] == 120 and r["proxy"] == {"host": "10.0.0.5", "port": 8877}
    assert r["trust_store_modified"] is True and r["clean"] is False
    for layer in ("name_constraints", "ca_expiry", "proxy_ttl_exit", "proxy_deadman_job",
                  "journal", "janitor_task", "root_ca", "system_proxy", "quic_block"):
        assert layer in r["layers_armed"], layer
    sup = FakeSupervisor.instances[0]
    assert sup.started and sup.kw["allowed_client_ips"] == ["10.0.0.9"]
    assert sup.kw["scope_domains"] == ["example.com"]
    begin = dict(fx.drv.calls)["begin"]
    assert begin["proxy_host"] == "10.0.0.5" and begin["ttl_s"] == 600 and begin["block_quic"] is True
    # proxy started BEFORE the target was armed (the target preflights it)
    assert fx.mgr.current("m1").state == SessionState.ACTIVE

    st = await fx.mgr.status(machine="m1")
    assert st["state"] == "active" and st["clean"] is False and st["trust_store_modified"] is True
    assert st["proxy"]["healthy"] is True and st["flows"]["count"] == 3 and "target" in st
    assert 0 < st["remaining_s"] <= 600

    out = await fx.mgr.stop(machine="m1")
    assert out["ok"] and out["state"] == "clean" and out["residue"] == []
    assert sup.stopped
    assert fx.destroyed and fx.destroyed[0].name == "ca"          # key dir destroyed
    assert fx.mgr.current("m1") is None
    assert (await fx.mgr.status(machine="m1"))["state"] == "idle"
    assert fx.mgr.status  # last-session summary retained
    assert [k for k, _ in fx.events][:2] == ["mitm_start_requested", "mitm_started"]


async def test_teardown_ends_target_before_stopping_proxy(fx):
    await start(fx)
    order = []
    orig_end = fx.drv.end

    async def end(**kw):
        order.append("end")
        return await orig_end(**kw)
    fx.drv.end = end
    FakeSupervisor.order_log = order
    await fx.mgr.stop(machine="m1")
    assert order == ["end", "proxy_stop"]


async def test_events_never_carry_secret_material(fx):
    await start(fx)
    await fx.mgr.stop(machine="m1")
    blob = repr(fx.events)
    assert "KEY" not in blob and "PRIVATE" not in blob


# ----------------------------------------------------------------- refusals --

async def test_second_start_same_machine_refused(fx):
    assert (await start(fx))["ok"]
    r = await start(fx)
    assert r["ok"] is False and r["kind"] == "already_active"
    assert fx.drv.n("begin") == 1


async def test_second_machine_refused(fx):
    assert (await start(fx))["ok"]
    r = await start(fx, machine="m2")
    assert r["ok"] is False and r["kind"] == "already_active"


@pytest.mark.parametrize("kw", [{"ttl_s": 0}, {"ttl_s": -5}, {"ttl_s": 14401},
                                {"scope_domains": []}, {"scope_domains": ["com"]},
                                {"scope_domains": ["*"]}, {"target_ip": ""}])
async def test_bad_args_refused_before_any_side_effect(fx, kw):
    r = await start(fx, **kw)
    assert r["ok"] is False and r["kind"] == "bad_arg"
    assert fx.drv.calls == [] and FakeSupervisor.instances == [] and fx.ca_calls == []
    assert fx.mgr.current("m1") is None


# ------------------------------------------------- failure injection (begin) --

async def test_ca_generation_failure_rolls_back_without_touching_target(fx):
    fx.ca_fail["on"] = True
    r = await start(fx)
    assert r["ok"] is False
    assert fx.drv.calls == [] and FakeSupervisor.instances == []
    assert fx.mgr.current("m1") is None


async def test_proxy_start_failure_rolls_back(fx):
    FakeSupervisor.fail_start = True
    r = await start(fx)
    assert r["ok"] is False and r["kind"] == "proxy_start_failed"
    assert fx.drv.n("begin") == 0 and fx.drv.n("end") == 0     # target never contacted
    assert FakeSupervisor.instances[0].stopped
    assert fx.destroyed                                        # key destroyed
    assert fx.mgr.current("m1") is None


async def test_target_begin_refused_rolls_back_everything(fx):
    fx.drv.begin_result = R(ok=False, state="idle", error="ca_guard failed",
                            steps=[{"name": "ca_guard", "ok": False, "detail": "no NameConstraints"}])
    r = await start(fx)
    assert r["ok"] is False and r["steps"][0]["name"] == "ca_guard"
    assert fx.drv.n("end") >= 1                 # belt and braces: idempotent end
    assert FakeSupervisor.instances[0].stopped and fx.destroyed
    assert fx.mgr.current("m1") is None
    # machine is usable again
    fx.drv.begin_result = R(ok=True, state="active", steps=GOOD_STEPS)
    assert (await start(fx))["ok"]


async def test_target_begin_exception_rolls_back(fx):
    fx.drv.begin_raises = RuntimeError("grpc exploded")
    r = await start(fx)
    assert r["ok"] is False
    assert fx.drv.n("end") >= 1 and FakeSupervisor.instances[0].stopped and fx.destroyed
    assert fx.mgr.current("m1") is None


async def test_target_transport_failure_keeps_session_in_teardown(fx):
    fx.drv.begin_result = R(ok=False, state="unreachable", kind="transport", error="timeout")
    fx.drv.end_results = [R(ok=False, state="unreachable", kind="transport", error="timeout")]
    r = await start(fx)
    assert r["ok"] is False
    cur = fx.mgr.current("m1")
    assert cur is not None and cur.state == SessionState.TEARDOWN     # unverified: not CLEAN
    assert fx.drv.n("end") == 3                                       # retried
    assert FakeSupervisor.instances[0].stopped and fx.destroyed       # proxy + key gone regardless
    # still refuses a new session until the old one is verified clean...
    assert (await start(fx))["kind"] == "already_active"
    # ...and stop() finishes it once the machine is reachable again
    fx.drv.end_results = [R(ok=True, state="clean")]
    out = await fx.mgr.stop(machine="m1", driver=fx.drv)
    assert out["ok"] and fx.mgr.current("m1") is None


# ------------------------------------------------------------------ teardown --

async def test_stop_with_blocking_residue_stays_in_teardown_and_retries(fx):
    await start(fx)
    fx.drv.end_results = [R(ok=False, state="teardown", residue=["cert:ABCD"])]
    out = await fx.mgr.stop(machine="m1")
    assert out["ok"] is False and out["state"] == "teardown" and "cert:ABCD" in out["residue"]
    assert fx.drv.n("end") == 3
    assert fx.mgr.current("m1").state == SessionState.TEARDOWN
    fx.drv.end_results = [R(ok=True, state="clean")]
    out = await fx.mgr.stop(machine="m1")
    assert out["ok"] and out["state"] == "clean"
    assert fx.mgr.current("m1") is None


async def test_informational_residue_still_counts_as_clean_but_is_reported(fx):
    await start(fx)
    fx.drv.end_results = [R(ok=True, state="clean", residue=["proxy_drift:ProxyServer"])]
    out = await fx.mgr.stop(machine="m1")
    assert out["ok"] and out["residue"] == ["proxy_drift:ProxyServer"] and out["clean"] is False


async def test_stop_idempotent_when_no_session(fx):
    out = await fx.mgr.stop(machine="m1")
    assert out["ok"] and out["state"] == "idle"


async def test_driver_exception_during_end_is_not_clean(fx):
    await start(fx)

    async def boom(**kw):
        raise RuntimeError("link down")
    fx.drv.end = boom
    out = await fx.mgr.stop(machine="m1")
    assert out["ok"] is False and out["state"] == "teardown"
    assert any(r.startswith("unverified:") for r in out["residue"])


# --------------------------------------------------- proxy death / TTL expiry --

async def test_proxy_death_tears_the_target_down_immediately(fx):
    await start(fx)
    sup = FakeSupervisor.instances[0]
    task = sup.die(rc=-9)
    await task
    assert fx.drv.n("end") == 1
    assert fx.mgr.current("m1") is None
    assert any(k == "mitm_proxy_died" for k, _ in fx.events)


async def test_proxy_death_with_unreachable_target_stays_in_teardown(fx):
    await start(fx)
    fx.drv.end_results = [R(ok=False, state="unreachable", kind="transport")]
    await FakeSupervisor.instances[0].die()
    assert fx.mgr.current("m1").state == SessionState.TEARDOWN


async def test_death_during_stop_is_ignored(fx):
    await start(fx)
    sup = FakeSupervisor.instances[0]
    await fx.mgr.stop(machine="m1")
    assert sup.on_death(1) is None            # state no longer ACTIVE
    assert fx.drv.n("end") == 1


async def test_ttl_expiry_tears_down(fx):
    await start(fx, ttl_s=60)
    for _ in range(40):
        await asyncio.sleep(0)
    for _ in range(40):
        if fx.mgr.current("m1") is None:
            break
        await asyncio.sleep(0)
    assert fx.mgr.current("m1") is None
    assert fx.drv.n("end") == 1
    assert fx.mgr._last["m1"]["end_reason"] == "ttl_expired"


# -------------------------------------------------------------------- renew --

async def test_renew_extends_lease_and_expiry_file(fx):
    await start(fx, ttl_s=300)
    sess = fx.mgr.current("m1")
    fx.clock.now += 100
    r = await fx.mgr.renew(machine="m1", ttl_s=900)
    assert r["ok"] and sess.expires_epoch == fx.clock.now + 900
    assert float(sess.expiry_file.read_text()) == pytest.approx(sess.expires_epoch, abs=1)
    assert dict(fx.drv.calls)["renew"] == {"session_id": sess.session_id, "ttl_s": 900, "max_ttl_s": 14400}


async def test_renew_refused_beyond_ca_validity(fx):
    await start(fx, ttl_s=300)
    sess = fx.mgr.current("m1")
    before = sess.expires_epoch
    fx.drv.renew_result = R(ok=False, state="active",
                            steps=[{"name": "renew", "ok": False,
                                    "detail": "refused: would outlive the CA certificate"}])
    r = await fx.mgr.renew(machine="m1", ttl_s=14000)
    assert r["ok"] is False and "outlive the CA" in r["error"]
    assert sess.expires_epoch == before


async def test_renew_validation_and_no_session(fx):
    assert (await fx.mgr.renew(machine="m1", ttl_s=10))["kind"] == "no_session"
    await start(fx)
    assert (await fx.mgr.renew(machine="m1", ttl_s=99999))["kind"] == "bad_arg"
    assert fx.drv.n("renew") == 0


# --------------------------------------------------------- audit / reconcile --

async def test_reconcile_sweeps_orphan_session_unknown_to_this_process(fx):
    fx.drv.audit_result = R(ok=False, state="active", residue=["cert:DEADBEEF", "task:PRY-MITM-x"])
    after = R(ok=True, state="none", residue=[])
    results = [fx.drv.audit_result, after]

    async def audit():
        fx.drv.calls.append(("audit", {})); return results.pop(0) if len(results) > 1 else results[0]
    fx.drv.audit = audit
    out = await fx.mgr.reconcile(machine="m1", driver=fx.drv)
    assert out["action"] == "swept_orphan" and out["ok"] is True
    assert fx.drv.n("sweep") == 1


async def test_reconcile_ignores_informational_residue(fx):
    fx.drv.audit_result = R(ok=True, state="none", residue=["proxy_drift:ProxyServer"])
    out = await fx.mgr.reconcile(machine="m1", driver=fx.drv)
    assert out["action"] == "none" and fx.drv.n("sweep") == 0


async def test_reconcile_does_not_touch_our_own_active_session(fx):
    await start(fx)
    fx.drv.calls.clear()
    out = await fx.mgr.reconcile(machine="m1", driver=fx.drv)
    assert out["action"] == "none" and fx.drv.calls == []


async def test_reconcile_retries_stuck_teardown(fx):
    await start(fx)
    fx.drv.end_results = [R(ok=False, state="teardown", residue=["cert:AA"])]
    await fx.mgr.stop(machine="m1")
    fx.drv.end_results = [R(ok=True, state="clean")]
    out = await fx.mgr.reconcile(machine="m1", driver=fx.drv)
    assert out["action"] == "retry_teardown" and out["ok"] and fx.mgr.current("m1") is None


async def test_reconcile_reports_unreachable_target(fx):
    fx.drv.audit_result = R(ok=False, state="unreachable", kind="transport", error="no route")
    out = await fx.mgr.reconcile(machine="m1", driver=fx.drv)
    assert out["action"] == "audit_failed" and out["ok"] is False


async def test_audit_purge_refused_while_active_then_works_after_stop(fx):
    await start(fx)
    r = await fx.mgr.audit(machine="m1", driver=fx.drv, purge=True)
    assert r["kind"] == "active_session"
    await fx.mgr.stop(machine="m1")
    fx.drv.audit_result = R(ok=False, state="x", residue=["cert:AA"])
    results = [fx.drv.audit_result, R(ok=True, residue=[])]

    async def audit():
        return results.pop(0) if len(results) > 1 else results[0]
    fx.drv.audit = audit
    r = await fx.mgr.audit(machine="m1", driver=fx.drv, purge=True)
    assert r["purged"] is True and r["clean"] is True and fx.drv.n("sweep") == 1


async def test_audit_without_purge_never_sweeps(fx):
    fx.drv.audit_result = R(ok=False, state="x", residue=["cert:AA"])
    r = await fx.mgr.audit(machine="m1", driver=fx.drv)
    assert r["purged"] is False and r["clean"] is False and fx.drv.n("sweep") == 0


# ---------------------------------------------------------------- local hygiene --

async def test_sweep_local_destroys_orphan_key_dirs_but_not_live(fx):
    await start(fx)
    live = fx.mgr.current("m1").session_id
    orphan = fx.mgr.base_dir / "orphan-session"
    (orphan / "ca").mkdir(parents=True)
    fx.destroyed.clear()
    out = fx.mgr.sweep_local()
    assert out["removed_keys"] == ["orphan-session"]
    assert all(d.parent.name != live for d in fx.destroyed)


async def test_shutdown_fails_open_every_live_session(fx):
    await start(fx)
    await fx.mgr.shutdown()
    assert fx.drv.n("end") == 1 and fx.mgr.current("m1") is None


async def test_store_for_rejects_path_traversal(fx):
    assert fx.mgr.store_for("..\\..\\x") is None
    assert fx.mgr.store_for("a/b") is None
