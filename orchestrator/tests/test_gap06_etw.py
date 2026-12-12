"""Item 6 — ETW keyword presets and per-pid filtering.

``etw_keywords_any`` is a bare ``uint64`` on the wire, so starting a
useful trace meant knowing the provider's manifest; the agent's
friendly-name table has 13 entries and none of them is for window/UI.
The reported failure mode was "enable something broad, flood the ring,
cancel".

Covered here: preset expansion and per-field override, manifest-name
resolution against the target (so no GUID is baked into the repo),
client-side pid filtering, and the honesty rules — a preset must state
its volume, and a filtered row must never be counted as ring loss.
"""
from __future__ import annotations

import pytest

from pry.mcp.tools.events import _eff_pid_filter, _filter_rows
from pry.mcp.tools.events_presets import (ETW_PRESETS, LEVEL_INFORMATION,
                                           PresetError, apply_preset,
                                           describe_presets,
                                           has_classic_provider,
                                           needs_name_resolution)


# ------------------------------------------------------- presets ----

def test_every_preset_has_providers_and_a_volume_note():
    """The note is the thing that prevents a repeat of flood-then-cancel,
    so an empty one is a bug, not a style nit."""
    for name, p in ETW_PRESETS.items():
        assert p["providers"], name
        assert p["note"].strip(), name
        assert len(p["note"]) > 40, f"{name}: note is too thin to be useful"


def test_high_volume_presets_say_so_and_advise_a_pid_filter():
    for name in ("window", "file", "registry"):
        p = ETW_PRESETS[name]
        assert p["pid_filter_advised"] is True, name
        assert "VOLUME" in p["note"].upper(), name


def test_window_preset_is_not_verbose():
    """VERBOSE on Win32k is exactly the flood that was reported."""
    assert ETW_PRESETS["window"]["level"] == LEVEL_INFORMATION


def test_describe_presets_rows():
    rows = describe_presets()
    assert {r["preset"] for r in rows} == set(ETW_PRESETS)
    for r in rows:
        assert r["providers"] and r["note"]
        assert "level" in r and "keywords_any" in r


def test_apply_preset_expands():
    eff = apply_preset("proc_life", providers=None, keywords_any=0,
                       keywords_all=0, level=0)
    assert eff["providers"] == ["process", "thread", "image"]
    assert eff["level"] == LEVEL_INFORMATION
    assert eff["effective"]["from_preset"] == "proc_life"
    assert eff["effective"]["overridden"] == []


def test_explicit_level_overrides_the_preset_field_by_field():
    eff = apply_preset("window", providers=None, keywords_any=0,
                       keywords_all=0, level=5)
    assert eff["level"] == 5
    # providers still come from the preset
    assert eff["providers"] == ["Microsoft-Windows-Win32k"]
    assert eff["effective"]["overridden"] == ["level"]


def test_explicit_providers_override_the_preset():
    eff = apply_preset("window", providers=["process"], keywords_any=0,
                       keywords_all=0, level=0)
    assert eff["providers"] == ["process"]
    assert "providers" in eff["effective"]["overridden"]


def test_effective_block_reports_what_got_enabled():
    """A caller must be able to see what was actually enabled, not just
    what they asked for."""
    eff = apply_preset("net", providers=None, keywords_any=0x8,
                       keywords_all=0, level=0)
    e = eff["effective"]
    assert e["providers"] == ["kernel_network", "dns_client"]
    assert e["keywords_any"] == 0x8
    assert e["overridden"] == ["keywords_any"]
    assert e["note"]


def test_unknown_preset_lists_the_valid_ones():
    with pytest.raises(PresetError) as ei:
        apply_preset("nope", providers=None, keywords_any=0,
                     keywords_all=0, level=0)
    assert "window" in ei.value.valid
    assert "nope" in str(ei.value)


def test_preset_name_is_case_insensitive():
    eff = apply_preset("WINDOW", providers=None, keywords_any=0,
                       keywords_all=0, level=0)
    assert eff["effective"]["from_preset"] == "window"


# --------------------------------------------- name resolution ----

def test_agent_aliases_need_no_resolution():
    assert needs_name_resolution(["process", "thread", "image",
                                  "dns_client"]) == []


def test_guids_need_no_resolution():
    for g in ("15A2B423-635B-4B7F-B8CF-1BAB9F9AD5C7",
              "{15A2B423-635B-4B7F-B8CF-1BAB9F9AD5C7}"):
        assert needs_name_resolution([g]) == []


def test_manifest_names_need_resolution():
    """No GUID for Win32k is baked into the repo — it is resolved from
    the target, so it is always the one that box registered."""
    assert needs_name_resolution(
        ["Microsoft-Windows-Win32k"]) == ["Microsoft-Windows-Win32k"]


def test_window_preset_provider_is_resolved_not_hardcoded():
    provs = ETW_PRESETS["window"]["providers"]
    assert needs_name_resolution(provs) == provs
    # and it carries the hint saying so
    assert "etw_providers" in ETW_PRESETS["window"]["resolve_hint"]


def test_classic_providers_identified():
    """Classic kernel providers cannot take a session-level pid filter —
    the response must not imply kernel-side dropping for them."""
    assert has_classic_provider(["process", "fileio"]) == ["process",
                                                           "fileio"]
    assert has_classic_provider(["dns_client"]) == []
    assert has_classic_provider(["Microsoft-Windows-Win32k"]) == []


# ------------------------------------------------- pid filtering ----

def _rows(*pids):
    return {"ok": True, "events": [{"seq": i, "pid": p, "event_id": 1}
                                   for i, p in enumerate(pids)],
            "last_seq": len(pids), "dropped": 7}


def test_filter_keeps_only_matching_pids():
    res = _filter_rows(_rows(100, 200, 100, 300), [100])
    assert [e["pid"] for e in res["events"]] == [100, 100]
    assert res["filtered_out"] == 2
    assert res["pid_filter"] == [100]
    assert res["pid_filter_applied"] == "client"


def test_filtered_rows_are_not_counted_as_ring_loss():
    """Conflating a hidden row with a dropped one would corrupt the loss
    accounting the ETW surface exists to provide."""
    res = _filter_rows(_rows(1, 2, 3), [1])
    assert res["dropped"] == 7          # untouched
    assert res["filtered_out"] == 2
    assert "NOT ring loss" in res["filter_note"]


def test_filter_with_multiple_pids():
    res = _filter_rows(_rows(1, 2, 3, 4), [2, 4])
    assert [e["pid"] for e in res["events"]] == [2, 4]
    assert res["pid_filter"] == [2, 4]


def test_empty_filter_is_a_noop():
    before = _rows(1, 2, 3)
    res = _filter_rows(dict(before), [])
    assert len(res["events"]) == 3
    assert "filtered_out" not in res


def test_filter_matching_nothing_yields_no_rows_but_says_so():
    res = _filter_rows(_rows(1, 2), [999])
    assert res["events"] == []
    assert res["filtered_out"] == 2
    assert res["pid_filter"] == [999]


def test_filter_tolerates_non_dict_rows():
    res = _filter_rows({"events": ["junk", {"pid": 5}]}, [5])
    assert "junk" in res["events"]      # non-dict rows pass through
    assert {"pid": 5} in res["events"]


def test_filter_handles_alternate_row_fields():
    for field in ("events", "rows", "items"):
        res = _filter_rows({field: [{"pid": 1}, {"pid": 2}]}, [1])
        assert res[field] == [{"pid": 1}]


def test_filter_ignores_non_dict_response():
    assert _filter_rows("nope", [1]) == "nope"


# ---------------------------------------- start-time filter reuse ----

class _Ctx:
    def __init__(self) -> None:
        self._etw_pid_filter: dict[tuple[str, str], list[int]] = {}


def test_start_time_filter_is_reused_on_poll():
    """So a caller does not have to repeat pid_filter on every tail."""
    ctx = _Ctx()
    ctx._etw_pid_filter[("lab.user", "s1")] = [42]
    assert _eff_pid_filter(ctx, "lab.user", "s1", None) == [42]


def test_explicit_filter_wins_over_the_start_time_one():
    ctx = _Ctx()
    ctx._etw_pid_filter[("lab.user", "s1")] = [42]
    assert _eff_pid_filter(ctx, "lab.user", "s1", [7]) == [7]


def test_no_filter_anywhere_is_empty():
    assert _eff_pid_filter(_Ctx(), "lab.user", "s1", None) == []


def test_filter_is_per_session_and_per_view():
    ctx = _Ctx()
    ctx._etw_pid_filter[("lab.user", "s1")] = [42]
    assert _eff_pid_filter(ctx, "lab.kernel", "s1", None) == []
    assert _eff_pid_filter(ctx, "lab.user", "s2", None) == []


def test_missing_store_is_not_an_error():
    class _Bare:
        pass
    assert _eff_pid_filter(_Bare(), "v", "s", None) == []
