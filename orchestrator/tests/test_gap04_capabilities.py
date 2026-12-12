"""Item 4 — the view capability matrix.

The registry already carried a ``views`` field and ``tool_index``
already printed it, but it covered 14 of 38 registered tools and it is a
*static declaration*: it cannot know the connected agent's build,
whether the driver is loaded, or which optional services that agent
advertises. So a caller still discovered gaps by having calls fail.

``target_manage(action='capabilities')`` joins the declaration against
one cached ``status()`` per view and says, per verb, whether this view
can serve it and why not when it cannot — with ``sibling_view`` naming
the connected view that can.

The honesty rule under test: a verb with no registry entry is reported
as ``unclassified``, never counted as available. Claiming availability
we have not established is the exact failure this action exists to
prevent.
"""
from __future__ import annotations

import json

import pytest

from pry.mcp.tools._runtime import capabilities as C
from pry.mcp.tools.target import caps as K


# --------------------------------------------------- registry ----

def test_needs_driver_field_exists_and_is_populated():
    """The driver preflight reads its gated list off the registry
    instead of a hard-coded set, so this must not be empty."""
    caps = list(C.all_capabilities())
    gated = [c for c in caps if c.needs_driver]
    assert gated, "no capability declares needs_driver"
    assert all(c.views == frozenset({"kernel"}) for c in gated), \
        "a driver-backed verb cannot be served by the driver-free view"


def test_no_view_capabilities_are_declared():
    """Verbs that touch no target must say so, or a caller wastes a
    `use` on them and the driver preflight refuses them."""
    local = [c for c in C.all_capabilities() if not c.views]
    names = {f"{c.tool}.{c.action}" for c in local}
    # The three that cost the reported session a detour.
    assert "file_manage.read_artifact" in names
    assert "file_manage.grep_artifact" in names
    assert "file_manage.list_artifacts" in names


def test_exec_call_is_registered_with_its_gate():
    """`call` is the strongest actuator in the stack and the verb the
    reported session leaned on hardest; it was absent from the registry."""
    cap = C.canonical("exec_manage", "call")
    assert cap is not None
    assert cap.mutating is True
    assert cap.gate == "security.allow_function_call"
    # Served on both views: umagent implements CallFunction for user
    # space through the shared call_user.cpp.
    assert cap.views == frozenset({"kernel", "user"})
    assert cap.spaces == frozenset({"user", "kernel"})


def test_registry_covers_the_tools_that_matter():
    tools = {c.tool for c in C.all_capabilities()}
    for t in ("exec_manage", "file_manage", "dump_manage", "bin_manage",
              "bp_manage", "cpu_manage", "device_manage",
              "selfprot_manage", "watchdog_manage", "target_manage"):
        assert t in tools, t


def test_no_registry_entry_for_a_nonexistent_verb():
    """A registry entry for a verb no tool advertises is misinformation.

    The known exceptions are entries whose handler is not wired yet
    (`implemented=False` placeholders that predate this work) plus the
    gap-2 crash-capture verbs, which land with their own slice.
    """
    advertised = K._advertised_actions()
    registered = {(c.tool, c.action) for c in C.all_capabilities()}
    ghosts = registered - advertised
    allowed = {
        ("dump_manage", "arm_crash_dumps"),
        ("dump_manage", "disarm_crash_dumps"),
        ("dump_manage", "collect_crash"),
        ("kernel_manage", "scan_cancel"), ("kernel_manage", "scan_list"),
        ("kernel_manage", "scan_result"), ("kernel_manage", "scan_status"),
        ("net_manage", "connections"), ("net_manage", "dns"),
        ("net_manage", "get"),
    }
    assert ghosts <= allowed, sorted(ghosts - allowed)


#: Registry coverage ratchet. The registry described 131 of 470
#: advertised verbs when this work started; it must only improve.
#: Lower this number when you add entries — never raise it.
MAX_UNCLASSIFIED = 280


def test_registry_coverage_ratchet():
    advertised = K._advertised_actions()
    registered = {(c.tool, c.action) for c in C.all_capabilities()}
    unclassified = advertised - registered
    assert len(unclassified) <= MAX_UNCLASSIFIED, (
        f"{len(unclassified)} advertised verbs have no capability entry "
        f"(ratchet is {MAX_UNCLASSIFIED}). Add entries, or lower the "
        f"ratchet if you removed verbs. Worst offenders: "
        f"{sorted({t for t, _ in unclassified})[:8]}")


# ----------------------------------------------- classification ----

def _cap(**kw):
    base = dict(tool="t_manage", action="a", domain="d", object="o")
    base.update(kw)
    return C.Capability(**base)


class _Cfg:
    class security:
        min_trust_actuator = "untrusted"
        allow_function_call = False


_LOADED = {"driver_state": "DRIVER_SERVICE", "driver_abi_ok": True,
           "agent_version": "0.0.2+test"}
_ABSENT = {"driver_state": "DRIVER_ABSENT", "agent_version": "0.0.2+test"}


def _classify(cap, *, kind="user", status=None, trust="lab",
              siblings=None, cfg=None):
    return K._classify(cap, kind=kind, status=status or dict(_LOADED),
                       cfg=cfg or _Cfg(), trust=trust,
                       siblings=siblings or {}, features={})


def test_view_independent_verb_is_always_available():
    row = _classify(_cap(views=C._NO_VIEW))
    assert row["available"] is True
    assert row["view_independent"] is True
    assert row["reason"] is None


def test_kernel_only_verb_on_user_view_names_the_sibling():
    """The field that turns "view does not implement X" into a retarget."""
    row = _classify(_cap(views=frozenset({"kernel"})), kind="user",
                    siblings={"kernel": "lab2.kernel"})
    assert row["available"] is False
    assert row["reason"] == "kernel_view_only"
    assert row["sibling_view"] == "lab2.kernel"
    assert "this view is 'user'" in row["detail"]


def test_kernel_only_verb_without_a_connected_sibling():
    row = _classify(_cap(views=frozenset({"kernel"})), kind="user")
    assert row["reason"] == "kernel_view_only"
    assert "sibling_view" not in row


def test_user_only_verb_on_kernel_view():
    row = _classify(_cap(views=frozenset({"user"})), kind="kernel",
                    siblings={"user": "lab2.user"})
    assert row["reason"] == "user_view_only"
    assert row["sibling_view"] == "lab2.user"


def test_driver_absent():
    row = _classify(_cap(views=frozenset({"kernel"}), needs_driver=True),
                    kind="kernel", status=dict(_ABSENT))
    assert row["available"] is False
    assert row["reason"] == "driver_absent"
    assert "driver_load" in row["detail"]


def test_driver_abi_mismatch_is_distinct_from_absent():
    status = {"driver_state": "DRIVER_SERVICE", "driver_abi_ok": False,
              "driver_abi_version": 12, "agent_abi_version": 13}
    row = _classify(_cap(views=frozenset({"kernel"}), needs_driver=True),
                    kind="kernel", status=status)
    assert row["reason"] == "driver_abi_mismatch"
    assert "12" in row["detail"] and "13" in row["detail"]


def test_driver_present_flag_counts_as_loaded():
    status = {"driver_state": "something_odd", "driver_present": True,
              "driver_abi_ok": True}
    row = _classify(_cap(views=frozenset({"kernel"}), needs_driver=True),
                    kind="kernel", status=status)
    assert row["available"] is True


def test_feature_version_gate():
    cap = _cap(tool="memory_manage", action="heap_attrib")
    row = _classify(cap, status={"driver_state": "DRIVER_SERVICE",
                                 "driver_abi_ok": True,
                                 "memory_heap_attrib_version": 0})
    assert row["available"] is False
    assert row["reason"] == "feature_version"
    assert "memory_heap_attrib_version=0" in row["detail"]


def test_feature_version_satisfied():
    cap = _cap(tool="memory_manage", action="heap_attrib")
    row = _classify(cap, status={"driver_state": "DRIVER_SERVICE",
                                 "driver_abi_ok": True,
                                 "memory_heap_attrib_version": 1})
    assert row["available"] is True


def test_config_gate_disabled():
    cap = _cap(tool="exec_manage", action="call",
               gate="security.allow_function_call", mutating=True)
    row = _classify(cap)
    assert row["available"] is False
    assert row["reason"] == "gate_disabled"
    assert "allow_function_call" in row["detail"]
    assert row["gate_satisfied"] is False


def test_config_gate_enabled():
    class _On(_Cfg):
        class security:
            min_trust_actuator = "untrusted"
            allow_function_call = True

    cap = _cap(tool="exec_manage", action="call",
               gate="security.allow_function_call", mutating=True)
    row = _classify(cap, cfg=_On())
    assert row["available"] is True
    assert row["gate_satisfied"] is True


def test_trust_too_low():
    class _Strict(_Cfg):
        class security:
            min_trust_actuator = "lab"
            allow_function_call = True

    cap = _cap(gate="min_trust_actuator", mutating=True)
    row = _classify(cap, trust="untrusted", cfg=_Strict())
    assert row["available"] is False
    assert row["reason"] == "trust_too_low"
    assert "min_trust_actuator" in row["detail"]


def test_trust_sufficient():
    class _Strict(_Cfg):
        class security:
            min_trust_actuator = "lab"
            allow_function_call = True

    cap = _cap(gate="min_trust_actuator", mutating=True)
    row = _classify(cap, trust="lab", cfg=_Strict())
    assert row["available"] is True


def test_unknown_trust_fails_closed():
    class _Strict(_Cfg):
        class security:
            min_trust_actuator = "lab"
            allow_function_call = True

    cap = _cap(gate="min_trust_actuator", mutating=True)
    row = _classify(cap, trust="who-knows", cfg=_Strict())
    assert row["available"] is False


def test_unknown_gate_does_not_invent_a_refusal():
    """A gate name the config does not carry must not silently mark
    everything unavailable."""
    cap = _cap(gate="security.some_future_flag", mutating=True)
    row = _classify(cap)
    assert row["available"] is True


def test_deprecated_capability():
    row = _classify(_cap(deprecated="other_manage.thing"))
    assert row["available"] is False
    assert row["reason"] == "not_implemented"
    assert "other_manage.thing" in row["detail"]


def test_reason_vocabulary_is_closed():
    """Callers branch on `reason`, so it must come from a fixed set."""
    assert "unclassified" in K.REASONS
    assert len(set(K.REASONS)) == len(K.REASONS)


# ------------------------------------------------- end to end ----

class _FakeClient:
    def __init__(self, status):
        self._status = status
        self.view_name = ""

    async def status(self):
        return dict(self._status)


class _Sess:
    def __init__(self, clients):
        self.clients = clients

    @staticmethod
    def machine_of(v):
        return v.rsplit(".", 1)[0] if "." in v else v

    @staticmethod
    def view_kind_of(v):
        return v.rsplit(".", 1)[1] if "." in v else v

    def resolve_view_name(self, n):
        if n in self.clients:
            return n
        raise RuntimeError(f"unknown view {n!r}")


class _Ctx:
    def __init__(self, clients):
        self.session = _Sess(clients)
        self.cfg = _Cfg()

        class _Reg:
            @staticmethod
            def trust_for(_m):
                return "lab"
        self.registry = _Reg()


@pytest.mark.asyncio
async def test_matrix_end_to_end_both_views():
    ctx = _Ctx({
        "lab2.kernel": _FakeClient(_LOADED),
        "lab2.user": _FakeClient({"driver_state": "DRIVER_ABSENT",
                                  "agent_version": "0.0.2+u"}),
    })
    body = json.loads(await K.do_capabilities(ctx))
    assert body["ok"] is True
    assert set(body["views"]) == {"lab2.kernel", "lab2.user"}

    user = body["views"]["lab2.user"]
    rows = {(r["tool"], r["action"]): r for r in user["capabilities"]}
    # A kernel-only verb on the user view names the kernel sibling.
    kidt = rows[("kernel_manage", "idt")]
    assert kidt["available"] is False
    assert kidt["reason"] == "kernel_view_only"
    assert kidt["sibling_view"] == "lab2.kernel"
    # A local-only verb is available with no view at all.
    assert rows[("file_manage", "grep_artifact")]["available"] is True
    assert rows[("file_manage", "grep_artifact")]["view_independent"] is True
    # The gated actuator is refused while the config flag is off.
    assert rows[("exec_manage", "call")]["reason"] == "gate_disabled"
    assert user["sibling_views"] == {"kernel": "lab2.kernel"}


@pytest.mark.asyncio
async def test_driver_absent_rows_on_the_kernel_view():
    ctx = _Ctx({"lab2.kernel": _FakeClient(_ABSENT)})
    body = json.loads(await K.do_capabilities(ctx, tool="bp_manage"))
    rows = body["views"]["lab2.kernel"]["capabilities"]
    gated = [r for r in rows if r["action"] in ("add", "events")]
    assert gated and all(r["reason"] == "driver_absent" for r in gated)


@pytest.mark.asyncio
async def test_available_only_drops_rows_but_summary_still_counts_them():
    ctx = _Ctx({"lab2.user": _FakeClient(_ABSENT)})
    full = json.loads(await K.do_capabilities(ctx))
    only = json.loads(await K.do_capabilities(ctx, available_only=True))
    n_full = len(full["views"]["lab2.user"]["capabilities"])
    n_only = len(only["views"]["lab2.user"]["capabilities"])
    assert n_only < n_full
    # The summary is computed before filtering, so totals match.
    assert only["summary"]["total"] == full["summary"]["total"]
    assert only["summary"]["by_reason"]


@pytest.mark.asyncio
async def test_unclassified_verbs_are_reported_not_assumed():
    ctx = _Ctx({"lab2.user": _FakeClient(_LOADED)})
    body = json.loads(await K.do_capabilities(ctx))
    assert body["unclassified_count"] > 0
    assert "NOT counted as available" in body["unclassified_note"]
    # None of them appears as an available capability row.
    rows = {f"{r['tool']}.{r['action']}"
            for r in body["views"]["lab2.user"]["capabilities"]}
    assert not (set(body["unclassified"]) & rows)


@pytest.mark.asyncio
async def test_tool_filter():
    ctx = _Ctx({"lab2.user": _FakeClient(_LOADED)})
    body = json.loads(await K.do_capabilities(ctx, tool="file_manage"))
    tools = {r["tool"] for r in body["views"]["lab2.user"]["capabilities"]}
    assert tools == {"file_manage"}


@pytest.mark.asyncio
async def test_unknown_tool_filter_is_not_found():
    ctx = _Ctx({"lab2.user": _FakeClient(_LOADED)})
    body = json.loads(await K.do_capabilities(ctx, tool="nope_manage"))
    assert body["ok"] is False
    assert body["kind"] == "not_found"


@pytest.mark.asyncio
async def test_no_views_connected():
    body = json.loads(await K.do_capabilities(_Ctx({})))
    assert body["ok"] is False
    assert body["kind"] == "no_target"
    assert "tool_index" in body["hint"]


@pytest.mark.asyncio
async def test_unknown_view_name_is_bad_arg():
    ctx = _Ctx({"lab2.user": _FakeClient(_LOADED)})
    body = json.loads(await K.do_capabilities(ctx, name="nope.kernel"))
    assert body["ok"] is False
    assert body["kind"] == "bad_arg"


@pytest.mark.asyncio
async def test_a_dead_view_still_gets_a_row():
    class _Dead:
        async def status(self):
            raise RuntimeError("channel closed")

    ctx = _Ctx({"lab2.kernel": _Dead()})
    body = json.loads(await K.do_capabilities(ctx))
    entry = body["views"]["lab2.kernel"]
    assert entry["ok"] is False
    assert entry["kind"] == "status_probe_failed"


@pytest.mark.asyncio
async def test_feature_versions_echoed_per_view():
    ctx = _Ctx({"lab2.user": _FakeClient({
        "driver_state": "DRIVER_ABSENT", "scan_service_version": 1,
        "dissect_version": 2})})
    body = json.loads(await K.do_capabilities(ctx))
    fv = body["views"]["lab2.user"]["feature_versions"]
    assert fv["scan_service"] == 1
    assert fv["dissect"] == 2
    assert fv["memory_heap_attrib"] == 0
