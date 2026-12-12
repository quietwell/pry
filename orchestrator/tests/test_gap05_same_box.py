"""Item 5 — two registrations of one physical machine.

The reported case, reproduced from the real ``artifacts/targets.json``:

    desktop-0qqhnkh         computer_name DESKTOP-0QQHNKH  .233  50074/50075
    desktop-0qqhnkh-agent2  computer_name DESKTOP-0QQHNKH  .167  50084/50085

One box, two entries — the second one's own note says so. With both
connected and no focus set, every bare target call raised
``ambiguous_target``, asking the caller to choose between two names for
the same machine.

Covered here: ``same_box_groups`` detection, the explicit
``link`` / ``unlink`` verbs, ``_default_machine``'s collapse, and the
fail-closed guarantee that genuinely different boxes still raise.
"""
from __future__ import annotations

import pytest

from pry.config import PryConfig
from pry.registry import MachineRegistry
from pry.session import AmbiguousTargetError


def _registry(tmp_path) -> MachineRegistry:
    cfg = PryConfig()
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    return MachineRegistry(cfg, tmp_path / "artifacts" / "targets.json")


def _real_shape(tmp_path) -> MachineRegistry:
    """The registry as it actually is on the reported box."""
    reg = _registry(tmp_path)
    reg.register("desktop-0qqhnkh", host="192.168.2.233",
                 kernel_port=50074, user_port=50075, trust="lab",
                 purpose="primary win11 lab rig",
                 computer_name="DESKTOP-0QQHNKH")
    reg.register("desktop-0qqhnkh-agent2", host="192.168.2.167",
                 kernel_port=50084, user_port=50085, trust="lab",
                 purpose="second agent, same box",
                 computer_name="DESKTOP-0QQHNKH")
    return reg


# --------------------------------------------------- detection ----

class TestSameBoxGroups:
    def test_shared_computer_name_groups(self, tmp_path):
        reg = _real_shape(tmp_path)
        groups = reg.same_box_groups()
        assert len(groups) == 1, groups
        assert groups[0] == ["desktop-0qqhnkh", "desktop-0qqhnkh-agent2"]

    def test_distinct_machines_do_not_group(self, tmp_path):
        reg = _real_shape(tmp_path)
        reg.register("lab3", host="10.0.2.20", kernel_port=50074,
                     trust="lab", computer_name="LAB3-RIG")
        groups = reg.same_box_groups()
        assert len(groups) == 2
        assert ["lab3"] in groups

    def test_no_computer_name_does_not_group(self, tmp_path):
        """Absent identity must not be treated as matching identity."""
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.1", kernel_port=50074, trust="lab")
        reg.register("b", host="10.0.0.2", kernel_port=50074, trust="lab")
        groups = reg.same_box_groups()
        assert sorted(groups) == [["a"], ["b"]]

    def test_colliding_host_port_groups(self, tmp_path):
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.5", kernel_port=50074, trust="lab")
        reg.register("b", host="10.0.0.5", kernel_port=50074, trust="lab")
        assert reg.same_box_groups() == [["a", "b"]]

    def test_same_host_different_ports_does_not_group_on_endpoint(
            self, tmp_path):
        """Two agent services on one host are a real configuration; the
        endpoint rule must only fire on an actual collision."""
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.5", kernel_port=50074, trust="lab")
        reg.register("b", host="10.0.0.5", kernel_port=50084, trust="lab")
        assert sorted(reg.same_box_groups()) == [["a"], ["b"]]

    def test_shared_boot_epoch_triple_groups(self, tmp_path):
        """One boot cannot be two machines — the strong signal."""
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.1", kernel_port=50074, trust="lab")
        reg.register("b", host="10.0.0.2", kernel_port=50074, trust="lab")
        for alias in ("a", "b"):
            reg.record_observed_endpoint(
                alias, host="10.0.0.9", port=50074,
                boot_epoch_ms=1797007532500)
        assert reg.same_box_groups() == [["a", "b"]]

    def test_observed_endpoint_without_boot_epoch_does_not_group(
            self, tmp_path):
        """A shared host:port with no boot epoch could be a recycled DHCP
        lease — not enough to merge on."""
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.1", kernel_port=50074, trust="lab")
        reg.register("b", host="10.0.0.2", kernel_port=50074, trust="lab")
        for alias in ("a", "b"):
            reg.record_observed_endpoint(alias, host="10.0.0.9", port=50074)
        assert sorted(reg.same_box_groups()) == [["a"], ["b"]]

    def test_subset_query(self, tmp_path):
        reg = _real_shape(tmp_path)
        reg.register("lab3", host="10.0.2.20", kernel_port=50074,
                     trust="lab", computer_name="LAB3-RIG")
        got = reg.same_box_groups(["desktop-0qqhnkh", "lab3"])
        assert sorted(got) == [["desktop-0qqhnkh"], ["lab3"]]

    def test_single_alias_is_a_group_of_one(self, tmp_path):
        reg = _real_shape(tmp_path)
        assert reg.same_box_groups(["desktop-0qqhnkh"]) == [
            ["desktop-0qqhnkh"]]

    def test_transitive_grouping(self, tmp_path):
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.1", kernel_port=50074, trust="lab",
                     computer_name="BOX")
        reg.register("b", host="10.0.0.2", kernel_port=50074, trust="lab",
                     computer_name="BOX")
        reg.register("c", host="10.0.0.2", kernel_port=50074, trust="lab")
        # c collides with b's endpoint, b shares a's computer_name.
        assert reg.same_box_groups() == [["a", "b", "c"]]


# ------------------------------------------------- link / unlink ----

class TestLink:
    def test_link_round_trips_through_disk(self, tmp_path):
        reg = _real_shape(tmp_path)
        res = reg.link_same_box("desktop-0qqhnkh-agent2", "desktop-0qqhnkh")
        assert res["same_box_as"] == "desktop-0qqhnkh"
        # Reload from disk: the link must be persisted, not in-memory.
        # __init__ does not read the file — only load()/_read() do.
        reg2 = MachineRegistry(reg.cfg, reg.path)
        reg2._read()
        assert reg2.same_box_as("desktop-0qqhnkh-agent2") == "desktop-0qqhnkh"
        assert reg2.same_box_groups() == [["desktop-0qqhnkh",
                                           "desktop-0qqhnkh-agent2"]]

    def test_unlink(self, tmp_path):
        reg = _real_shape(tmp_path)
        reg.link_same_box("desktop-0qqhnkh-agent2", "desktop-0qqhnkh")
        assert reg.unlink_same_box("desktop-0qqhnkh-agent2") is True
        assert reg.same_box_as("desktop-0qqhnkh-agent2") == ""

    def test_unlink_without_a_link_is_false(self, tmp_path):
        reg = _real_shape(tmp_path)
        assert reg.unlink_same_box("desktop-0qqhnkh") is False

    def test_link_to_self_refused(self, tmp_path):
        reg = _real_shape(tmp_path)
        with pytest.raises(ValueError, match="same box as itself"):
            reg.link_same_box("desktop-0qqhnkh", "desktop-0qqhnkh")

    def test_link_unknown_machine_refused(self, tmp_path):
        reg = _real_shape(tmp_path)
        with pytest.raises(ValueError, match="not registered"):
            reg.link_same_box("desktop-0qqhnkh", "nope")

    def test_link_chain_refused(self, tmp_path):
        """A group has ONE primary — no chains."""
        reg = _registry(tmp_path)
        for a in ("a", "b", "c"):
            reg.register(a, host=f"10.0.0.{ord(a)}", kernel_port=50074,
                         trust="lab")
        reg.link_same_box("b", "a")
        with pytest.raises(ValueError, match="itself linked"):
            reg.link_same_box("c", "b")

    def test_link_cycle_refused(self, tmp_path):
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.1", kernel_port=50074, trust="lab")
        reg.register("b", host="10.0.0.2", kernel_port=50074, trust="lab")
        reg.link_same_box("b", "a")
        with pytest.raises(ValueError, match="cycle"):
            reg.link_same_box("a", "b")

    def test_explicit_link_groups_without_other_evidence(self, tmp_path):
        reg = _registry(tmp_path)
        reg.register("a", host="10.0.0.1", kernel_port=50074, trust="lab")
        reg.register("b", host="10.9.9.9", kernel_port=50084, trust="lab")
        assert sorted(reg.same_box_groups()) == [["a"], ["b"]]
        reg.link_same_box("b", "a")
        assert reg.same_box_groups() == [["a", "b"]]

    def test_primary_of_prefers_the_explicit_link(self, tmp_path):
        reg = _real_shape(tmp_path)
        reg.link_same_box("desktop-0qqhnkh-agent2", "desktop-0qqhnkh")
        group = reg.same_box_groups()[0]
        assert reg.primary_of(group) == "desktop-0qqhnkh"

    def test_primary_of_is_deterministic_without_a_link(self, tmp_path):
        reg = _real_shape(tmp_path)
        group = reg.same_box_groups()[0]
        # No link: both are unlinked, so the first alphabetically. The
        # value matters less than it being the same every call.
        assert reg.primary_of(group) == reg.primary_of(group)
        assert reg.primary_of(group) in group

    def test_describe_surfaces_the_group(self, tmp_path):
        reg = _real_shape(tmp_path)
        reg.link_same_box("desktop-0qqhnkh-agent2", "desktop-0qqhnkh")
        d = reg.describe("desktop-0qqhnkh-agent2")
        assert d["same_box_as"] == "desktop-0qqhnkh"
        assert len(d["same_box_group"]) == 2


class TestSameBoxCandidates:
    def test_matching_computer_name_is_a_candidate(self, tmp_path):
        reg = _real_shape(tmp_path)
        got = reg.same_box_candidates("newname",
                                      computer_name="DESKTOP-0QQHNKH")
        assert got == ["desktop-0qqhnkh", "desktop-0qqhnkh-agent2"]

    def test_self_is_never_a_candidate(self, tmp_path):
        reg = _real_shape(tmp_path)
        got = reg.same_box_candidates("desktop-0qqhnkh",
                                      computer_name="DESKTOP-0QQHNKH")
        assert "desktop-0qqhnkh" not in got

    def test_unrelated_identity_has_no_candidates(self, tmp_path):
        reg = _real_shape(tmp_path)
        assert reg.same_box_candidates("lab3", computer_name="LAB3") == []


# ------------------------------------------- focus resolution ----

class _FakeClient:
    def __init__(self, view: str) -> None:
        self.view_name = view
        self.endpoint = "127.0.0.1:1"


class _Focus:
    """Minimal host for SessionFocusMixin + SessionMachinesMixin."""

    def __init__(self, views: list[str], reg=None,
                 computer_names: dict[str, str] | None = None) -> None:
        from pry.session.focus import SessionFocusMixin
        from pry.session.machines import SessionMachinesMixin

        class _S(SessionFocusMixin, SessionMachinesMixin):
            pass

        self.s = _S()
        self.s.clients = {v: _FakeClient(v) for v in views}
        self.s._focus = {}
        self.s.cfg = PryConfig()
        self.s._machine_info = {
            v: {"computer_name": (computer_names or {}).get(v, "")}
            for v in views
        }
        self.s._reg = lambda: reg


def test_two_registrations_of_one_box_resolve(tmp_path):
    """The headline fix: a bare selector no longer fails."""
    reg = _real_shape(tmp_path)
    h = _Focus(["desktop-0qqhnkh.kernel", "desktop-0qqhnkh-agent2.kernel"],
               reg=reg)
    got = h.s._default_machine("client-1")
    assert got in ("desktop-0qqhnkh", "desktop-0qqhnkh-agent2")


def test_linked_registrations_resolve_to_the_primary(tmp_path):
    reg = _real_shape(tmp_path)
    reg.link_same_box("desktop-0qqhnkh-agent2", "desktop-0qqhnkh")
    h = _Focus(["desktop-0qqhnkh.kernel", "desktop-0qqhnkh-agent2.kernel"],
               reg=reg)
    assert h.s._default_machine("client-1") == "desktop-0qqhnkh"


def test_different_boxes_still_raise(tmp_path):
    """Fail-closed is the point of this module — do not weaken it."""
    reg = _real_shape(tmp_path)
    reg.register("lab3", host="10.0.2.20", kernel_port=50074, trust="lab",
                 computer_name="LAB3-RIG")
    h = _Focus(["desktop-0qqhnkh.kernel", "lab3.kernel"], reg=reg)
    with pytest.raises(AmbiguousTargetError):
        h.s._default_machine("client-1")


def test_three_machines_two_siblings_still_raises_and_names_them(tmp_path):
    reg = _real_shape(tmp_path)
    reg.register("lab3", host="10.0.2.20", kernel_port=50074, trust="lab",
                 computer_name="LAB3-RIG")
    h = _Focus(["desktop-0qqhnkh.kernel", "desktop-0qqhnkh-agent2.kernel",
                "lab3.kernel"], reg=reg)
    with pytest.raises(AmbiguousTargetError) as ei:
        h.s._default_machine("client-1")
    exc = ei.value
    assert "are the same box" in str(exc)
    sibs = [g for g in exc.groups if len(g) > 1]
    assert sibs == [["desktop-0qqhnkh", "desktop-0qqhnkh-agent2"]]
    assert "machines_manage(action='link'" in exc.hint


def test_live_computer_name_merges_without_a_registry():
    """A machine the registry never heard of still collapses on the
    identity its views reported."""
    h = _Focus(["a.kernel", "b.kernel"], reg=None,
               computer_names={"a.kernel": "SAME-BOX",
                               "b.kernel": "SAME-BOX"})
    assert h.s._default_machine("client-1") in ("a", "b")


def test_live_computer_names_differ_still_raises():
    h = _Focus(["a.kernel", "b.kernel"], reg=None,
               computer_names={"a.kernel": "BOX-A",
                               "b.kernel": "BOX-B"})
    with pytest.raises(AmbiguousTargetError):
        h.s._default_machine("client-1")


def test_focus_still_wins(tmp_path):
    reg = _real_shape(tmp_path)
    h = _Focus(["desktop-0qqhnkh.kernel", "desktop-0qqhnkh-agent2.kernel"],
               reg=reg)
    h.s._set_focus_entry("client-1", "desktop-0qqhnkh-agent2", "kernel")
    assert h.s._default_machine("client-1") == "desktop-0qqhnkh-agent2"


def test_single_machine_unchanged(tmp_path):
    h = _Focus(["only.kernel"], reg=_registry(tmp_path))
    assert h.s._default_machine("c") == "only"


def test_no_machines_returns_none(tmp_path):
    h = _Focus([], reg=_registry(tmp_path))
    assert h.s._default_machine("c") is None


def test_broken_registry_does_not_break_resolution():
    """Resolution must not depend on the registry being healthy."""
    class _Boom:
        def same_box_groups(self, *_a, **_k):
            raise RuntimeError("registry on fire")

        def primary_of(self, *_a, **_k):
            raise RuntimeError("registry on fire")

    h = _Focus(["a.kernel", "b.kernel"], reg=_Boom())
    with pytest.raises(AmbiguousTargetError):
        h.s._default_machine("c")
