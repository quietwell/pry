"""Item 8 — driver ergonomics.

``_require_driver`` already produced a clean ``driver_absent`` naming
``driver_load``, but it was called from 8 files, so most driver-backed
verbs failed deeper as a raw gRPC error. Three changes here:

* the gated list comes from the capability registry's ``needs_driver``
  flag instead of a hard-coded set, so adding a driver-backed verb
  cannot forget the preflight;
* **the preflight no longer refuses a call the transport layer would
  have satisfied.** ``routing.auto_fallback`` already reroutes an
  ``UNIMPLEMENTED`` to the linked user view and reports ``routed_via``,
  but the preflight refused before any RPC was issued, so the reroute
  never saw the call. That made the preflight worse than no preflight
  for any verb with a driver-free equivalent;
* opt-in auto-load (``routing.auto_driver_load`` or ``load_driver=true``)
  loads the driver and retries once — and on failure returns the
  ORIGINAL ``driver_absent`` with the load result nested, because the
  caller asked for the verb, not for the load.
"""
from __future__ import annotations

import pytest

from pry.mcp.tools._runtime import capabilities as C
from pry.mcp.tools._runtime import driver_gate as D


# ------------------------------------------------ registry-driven ----

def test_needs_driver_reads_the_registry():
    assert D.needs_driver("bp_manage", "add") is True
    assert D.needs_driver("kernel_manage", "idt") is True
    assert D.needs_driver("file_manage", "read") is False


def test_unknown_pair_does_not_invent_a_requirement():
    """The preflight must not refuse a verb nobody classified."""
    assert D.needs_driver("nope_manage", "whatever") is False
    assert D.needs_driver("bin_manage", "sections") is False


def test_every_kernel_manage_verb_is_gated():
    """kernel_manage is entirely driver-backed — the acceptance case."""
    for verb in ("pool_scan", "idt", "struct_read"):
        assert D.needs_driver("kernel_manage", verb) is True, verb


# ------------------------------------------------------ plumbing ----

class _Sess:
    def __init__(self, clients, statuses):
        self.clients = clients
        self._statuses = statuses

    @staticmethod
    def machine_of(v):
        return v.rsplit(".", 1)[0] if "." in v else v

    @staticmethod
    def view_kind_of(v):
        return v.rsplit(".", 1)[1] if "." in v else v

    def resolve_view_name(self, n):
        if n and n in self.clients:
            return n
        if not n:
            return next(iter(self.clients))
        raise RuntimeError(f"unknown view {n!r}")

    def require_client(self, n=""):
        return self.clients[self.resolve_view_name(n)]


class _Client:
    def __init__(self, status, *, fallback=None, auto_fallback=True):
        self._status = status
        self.fallback = fallback
        self.auto_fallback = auto_fallback

    async def status(self):
        return dict(self._status)


class _Routing:
    auto_fallback = True
    auto_driver_load = False


class _Cfg:
    routing = _Routing()

    class security:
        min_trust_actuator = "untrusted"


class _Ctx:
    def __init__(self, clients, *, cfg=None):
        self.session = _Sess(clients, {})
        self.cfg = cfg or _Cfg()


_ABSENT = {"driver_state": "DRIVER_ABSENT", "driver_present": False}
_LOADED = {"driver_state": "DRIVER_SERVICE", "driver_abi_ok": True}


@pytest.mark.asyncio
async def test_driver_present_proceeds():
    ctx = _Ctx({"lab.kernel": _Client(_LOADED)})
    assert await D._require_driver(ctx, "kernel_manage", "idt",
                                   "lab.kernel") is None


@pytest.mark.asyncio
async def test_driver_absent_returns_a_clean_envelope():
    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    env = await D._require_driver(ctx, "kernel_manage", "idt", "lab.kernel")
    assert env is not None
    assert env["ok"] is False
    assert env["kind"] == "driver_absent"
    assert "driver_load" in env["hint"]
    # kernel_manage.idt is kernel-only, so no sibling is offered.
    assert "sibling_view" not in env


@pytest.mark.asyncio
async def test_hint_points_at_the_capability_matrix():
    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    env = await D._require_driver(ctx, "kernel_manage", "idt", "lab.kernel")
    assert "capabilities" in env["hint"]


@pytest.mark.asyncio
async def test_no_target_is_distinct_from_driver_absent():
    ctx = _Ctx({})
    env = await D._require_driver(ctx, "kernel_manage", "idt")
    assert env["kind"] == "no_target"


@pytest.mark.asyncio
async def test_status_probe_failure_is_its_own_kind():
    class _Dead:
        fallback = None
        auto_fallback = True

        async def status(self):
            raise RuntimeError("channel closed")

    ctx = _Ctx({"lab.kernel": _Dead()})
    env = await D._require_driver(ctx, "kernel_manage", "idt", "lab.kernel")
    assert env["kind"] == "status_probe_failed"


# --------------------------------------------- sibling reroute ----

@pytest.mark.asyncio
async def test_a_reroutable_call_is_let_through_not_refused():
    """The inversion: a verb with a driver-free equivalent and a live
    fallback must reach the RPC so auto_fallback can satisfy it."""
    user = _Client(_ABSENT)
    kern = _Client(_ABSENT, fallback=user)
    ctx = _Ctx({"lab.kernel": kern, "lab.user": user})
    # A both-views capability that needs the driver on the kernel side.
    assert C.canonical("module_manage", "list") is not None
    env = await D._require_driver(ctx, "module_manage", "list", "lab.kernel")
    assert env is None, "the preflight refused a call auto_fallback would serve"


@pytest.mark.asyncio
async def test_no_reroute_when_auto_fallback_is_off():
    user = _Client(_ABSENT)
    kern = _Client(_ABSENT, fallback=user, auto_fallback=False)
    ctx = _Ctx({"lab.kernel": kern, "lab.user": user})
    assert D.can_route_to_sibling(ctx, "lab.kernel") is False


@pytest.mark.asyncio
async def test_no_reroute_when_the_sibling_is_not_connected():
    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    assert D.can_route_to_sibling(ctx, "lab.kernel") is False


@pytest.mark.asyncio
async def test_routing_config_off_blocks_the_reroute():
    class _Off(_Cfg):
        class routing:
            auto_fallback = False
            auto_driver_load = False

    user = _Client(_ABSENT)
    kern = _Client(_ABSENT, fallback=user)
    ctx = _Ctx({"lab.kernel": kern, "lab.user": user}, cfg=_Off())
    assert D.can_route_to_sibling(ctx, "lab.kernel") is False


def test_sibling_view_lookup():
    ctx = _Ctx({"lab.kernel": _Client(_ABSENT),
                "lab.user": _Client(_ABSENT),
                "other.user": _Client(_ABSENT)})
    assert D.sibling_view(ctx, "lab.kernel", kind="user") == "lab.user"
    # Must not cross machines.
    assert D.sibling_view(ctx, "other.user", kind="kernel") == ""


def test_kernel_pin_helper_is_a_single_implementation():
    """svc/tls/net each carried a copy; they now share one."""
    from pry.mcp.tools import net as _net
    from pry.mcp.tools import svc as _svc
    from pry.mcp.tools import tls as _tls
    user = _Client(_ABSENT)
    kern = _Client(_ABSENT, fallback=user)
    ctx = _Ctx({"lab.kernel": kern, "lab.user": user})
    got = {m._kernel_pin_can_route(ctx, "lab.kernel")
           for m in (_svc, _tls, _net)}
    assert got == {True}, "the three copies disagree"


# ------------------------------------------------- auto-load ----

@pytest.mark.asyncio
async def test_autoload_is_off_by_default():
    """driver_load is destructive and permission-gated: it must never
    fire because a read verb was called."""
    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    assert await D.try_autoload_driver(ctx, "kernel_manage", "idt",
                                        name="lab.kernel") is None


@pytest.mark.asyncio
async def test_autoload_runs_on_explicit_request(monkeypatch):
    called: list[dict] = []

    async def _fake_load(ctx, *, name, method, verbose):
        called.append({"name": name, "method": method})
        return {"ok": True, "driver_state": "DRIVER_SERVICE",
                "driver_present": True}

    from pry.mcp.tools.target import driver as _drv
    monkeypatch.setattr(_drv, "do_driver_load", _fake_load)

    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    got = await D.try_autoload_driver(ctx, "kernel_manage", "idt",
                                      name="lab.kernel", explicit=True)
    assert got["attempted"] is True
    assert got["ok"] is True
    assert got["driver_state"] == "DRIVER_SERVICE"
    assert "elapsed_ms" in got
    assert len(called) == 1, "auto-load must be attempted at most once"


@pytest.mark.asyncio
async def test_autoload_runs_from_the_config_key(monkeypatch):
    async def _fake_load(ctx, *, name, method, verbose):
        return {"ok": True, "driver_state": "DRIVER_SERVICE"}

    from pry.mcp.tools.target import driver as _drv
    monkeypatch.setattr(_drv, "do_driver_load", _fake_load)

    class _On(_Cfg):
        class routing:
            auto_fallback = True
            auto_driver_load = True

    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)}, cfg=_On())
    got = await D.try_autoload_driver(ctx, "kernel_manage", "idt",
                                      name="lab.kernel")
    assert got["ok"] is True


@pytest.mark.asyncio
async def test_successful_autoload_lets_the_verb_proceed(monkeypatch):
    async def _fake_load(ctx, *, name, method, verbose):
        return {"ok": True, "driver_state": "DRIVER_SERVICE"}

    from pry.mcp.tools.target import driver as _drv
    monkeypatch.setattr(_drv, "do_driver_load", _fake_load)

    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    env = await D._require_driver(ctx, "kernel_manage", "idt", "lab.kernel",
                                  load_driver=True)
    assert env is None, "a successful load should let the verb run"


@pytest.mark.asyncio
async def test_failed_autoload_returns_the_original_error(monkeypatch):
    """The caller asked for the verb, not for the load — so the
    top-level kind stays driver_absent and the load result is nested."""
    async def _fake_load(ctx, *, name, method, verbose):
        return {"ok": False, "kind": "denied",
                "error": "driver_load refused: testsigning off"}

    from pry.mcp.tools.target import driver as _drv
    monkeypatch.setattr(_drv, "do_driver_load", _fake_load)

    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    env = await D._require_driver(ctx, "kernel_manage", "idt", "lab.kernel",
                                  load_driver=True)
    assert env is not None
    assert env["kind"] == "driver_absent"
    assert env["driver_autoload"]["ok"] is False
    assert "testsigning" in env["driver_autoload"]["error"]


@pytest.mark.asyncio
async def test_autoload_exception_is_reported_not_raised(monkeypatch):
    async def _boom(ctx, *, name, method, verbose):
        raise RuntimeError("SCM unreachable")

    from pry.mcp.tools.target import driver as _drv
    monkeypatch.setattr(_drv, "do_driver_load", _boom)

    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    env = await D._require_driver(ctx, "kernel_manage", "idt", "lab.kernel",
                                  load_driver=True)
    assert env["kind"] == "driver_absent"
    assert env["driver_autoload"]["ok"] is False
    assert "SCM unreachable" in env["driver_autoload"]["error"]


@pytest.mark.asyncio
async def test_autoload_accepts_a_json_string_result(monkeypatch):
    """do_driver_load returns a JSON string in the real dispatcher."""
    async def _fake_load(ctx, *, name, method, verbose):
        return '{"ok": true, "driver_state": "DRIVER_SERVICE"}'

    from pry.mcp.tools.target import driver as _drv
    monkeypatch.setattr(_drv, "do_driver_load", _fake_load)

    ctx = _Ctx({"lab.kernel": _Client(_ABSENT)})
    got = await D.try_autoload_driver(ctx, "kernel_manage", "idt",
                                      name="lab.kernel", explicit=True)
    assert got["ok"] is True
    assert got["driver_state"] == "DRIVER_SERVICE"
