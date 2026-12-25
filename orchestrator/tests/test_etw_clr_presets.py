"""The ``clr_*`` ETW presets: .NET runtime events for desktop apps.

Covered here: each preset expands to the provider and keyword mask of the
plan's contract C10, with VERBOSE for the two presets that must name
methods; explicit arguments still win; the notes state the volume and
name the ring size a rundown needs; and through
``event_manage(action='etw_start')`` the runtime preset enables the
runtime provider, not ``...DotNETRuntimeRundown``, whose name merely
starts the same and which a live box lists first.
"""
from __future__ import annotations

from typing import Any

import pytest
from test_etw import _call, _connect, _FakeAgentClient, _server

from pry.mcp.tools.events_presets import (
    ETW_PRESETS,
    apply_preset,
    describe_presets,
    has_classic_provider,
    needs_name_resolution,
)

RUNTIME = "Microsoft-Windows-DotNETRuntime"
RUNDOWN = "Microsoft-Windows-DotNETRuntimeRundown"
RUNTIME_GUID = "{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}"
RUNDOWN_GUID = "{A669021C-C450-4609-A035-5AF59AF4DF18}"

#: Spelled out as numbers so a wrong constant shows up. Level 5 for
#: clr_jit and clr_rundown was measured, see events_presets.py: at level
#: 4 the runtime leaves out the names of ordinary methods.
CONTRACT = [
    ("clr_loader", RUNTIME, 0x8, 4),
    ("clr_jit", RUNTIME, 0x10, 5),
    ("clr_exceptions", RUNTIME, 0x8000, 4),
    ("clr_gc", RUNTIME, 0x1, 4),
    ("clr_rundown", RUNDOWN, 0x58, 5),
]
NAMES = [row[0] for row in CONTRACT]


# ----------------------------------------------------- expansion ----

def test_the_contract_covers_every_clr_preset():
    assert sorted(n for n in ETW_PRESETS if n.startswith("clr_")) \
        == sorted(NAMES)


@pytest.mark.parametrize(("name", "provider", "keywords", "level"),
                         CONTRACT)
def test_preset_expands_to_the_contract(name, provider, keywords, level):
    eff = apply_preset(name, providers=None, keywords_any=0,
                       keywords_all=0, level=0)
    assert eff["providers"] == [provider]
    assert eff["keywords_any"] == keywords
    assert eff["keywords_all"] == 0
    assert eff["level"] == level
    assert eff["effective"]["from_preset"] == name
    assert eff["effective"]["overridden"] == []


@pytest.mark.parametrize("name", NAMES)
def test_explicit_arguments_win_field_by_field(name):
    own = apply_preset(name, providers=None, keywords_any=0,
                       keywords_all=0, level=0)

    eff = apply_preset(name, providers=None, keywords_any=0,
                       keywords_all=0, level=3)
    assert eff["level"] == 3
    assert eff["providers"] == own["providers"]
    assert eff["keywords_any"] == own["keywords_any"]
    assert eff["effective"]["overridden"] == ["level"]

    eff = apply_preset(name, providers=None, keywords_any=0x30,
                       keywords_all=0x20, level=0)
    assert (eff["keywords_any"], eff["keywords_all"]) == (0x30, 0x20)
    assert eff["level"] == own["level"]
    assert eff["effective"]["overridden"] == ["keywords_any"]

    eff = apply_preset(name, providers=["process"], keywords_any=0,
                       keywords_all=0, level=0)
    assert eff["providers"] == ["process"]
    assert eff["effective"]["overridden"] == ["providers"]


# --------------------------------------------- notes and listing ----

@pytest.mark.parametrize("name", NAMES)
def test_note_states_the_volume_and_advises_a_pid_filter(name):
    p = ETW_PRESETS[name]
    assert p["pid_filter_advised"] is True
    assert "VOLUME" in p["note"].upper()
    assert "pid_filter" in p["note"]


def test_rundown_note_recommends_a_larger_ring():
    """A large application lists more than the default ring of 16384 rows
    holds, and the ring drops the oldest ones."""
    note = ETW_PRESETS["clr_rundown"]["note"]
    assert "etw_ring_capacity" in note
    assert "16384" in note
    assert "before" in note.lower()


@pytest.mark.parametrize("name", ["clr_jit", "clr_rundown"])
def test_note_says_why_level_5_matters(name):
    """Lowering the level still delivers rows, only without names, so the
    note has to warn before someone does it to save volume."""
    assert "level 4" in ETW_PRESETS[name]["note"]


def test_presets_are_listed_with_their_masks_and_levels():
    rows = {r["preset"]: r for r in describe_presets()}
    for name, provider, keywords, level in CONTRACT:
        assert rows[name]["providers"] == [provider]
        assert rows[name]["keywords_any"] == keywords
        assert rows[name]["level"] == level
        assert rows[name]["pid_filter_advised"] is True
        assert "etw_providers" in rows[name]["resolve_hint"]


@pytest.mark.parametrize("name", NAMES)
def test_provider_is_resolved_on_the_target_and_kernel_filterable(name):
    """Named by manifest name (no GUID in the repo), and not a classic
    provider, so the pid filter applies before the ring."""
    provs = ETW_PRESETS[name]["providers"]
    assert needs_name_resolution(provs) == provs
    assert has_classic_provider(provs) == []


# ------------------------------------------- through event_manage ----

class _ClrBox(_FakeAgentClient):
    """Both CLR providers registered, found by substring like the agent
    does it, in the order a Windows 11 box returned them."""

    last: _ClrBox | None = None

    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        type(self).last = self

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "etw_pid_filter_version": 1}

    async def etw_providers(self, name_filter: str = "") -> dict[str, Any]:
        rows = [{"guid": RUNDOWN_GUID, "name": RUNDOWN},
                {"guid": RUNTIME_GUID, "name": RUNTIME}]
        return {"ok": True, "error": "", "providers": [
            r for r in rows if name_filter.lower() in r["name"].lower()]}


async def _start(tmp_path, monkeypatch, **args: Any) -> tuple[dict, dict]:
    _ctx, server = await _server(tmp_path, monkeypatch, client_cls=_ClrBox)
    await _connect(server)
    body = await _call(server, "event_manage",
                       {"action": "etw_start",
                        "etw_session_name": "pry-clr", **args})
    assert _ClrBox.last is not None
    sent = [c for c in _ClrBox.last.calls if c["op"] == "etw_start"]
    assert len(sent) == 1, body
    return body, sent[0]


@pytest.mark.parametrize(("name", "provider", "keywords", "level"),
                         CONTRACT)
async def test_etw_start_enables_the_exact_provider(
        tmp_path, monkeypatch, name, provider, keywords, level):
    body, sent = await _start(tmp_path, monkeypatch, etw_preset=name,
                              pid_filter=[4321])
    guid = {RUNTIME: RUNTIME_GUID, RUNDOWN: RUNDOWN_GUID}[provider]
    assert body["ok"] is True, body
    assert sent["providers"] == [guid]
    assert sent["keywords_any"] == keywords
    assert sent["level"] == level
    assert sent["pid_filter"] == [4321]
    assert body["resolved_providers"] == {provider: guid}
    assert body["pid_filter_applied"] == "session"


async def test_etw_start_explicit_arguments_win(tmp_path, monkeypatch):
    body, sent = await _start(tmp_path, monkeypatch, etw_preset="clr_jit",
                              etw_keywords_any=0x30, etw_level=4,
                              etw_ring_capacity=65536)
    assert sent["providers"] == [RUNTIME_GUID]
    assert (sent["keywords_any"], sent["level"]) == (0x30, 4)
    assert sent["ring_capacity"] == 65536
    assert body["effective"]["overridden"] == ["keywords_any", "level"]
