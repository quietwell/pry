"""ETW keyword/provider presets for ``event_manage(action='etw_start')``.

``etw_keywords_any`` is a bare ``uint64`` on the wire, so getting a
useful trace out of a manifest provider means knowing its manifest. Guess
wrong and the session either sees nothing or floods the ring — the
reported failure mode was "enable something broad, flood, cancel".

A preset is a named ``(providers, keywords_any, level, note)`` bundle
expanded **orchestrator-side** before the RPC, so no agent change is
needed and it works against every deployed agent.

Two deliberate choices:

* **Providers may be named, not just aliased or GUID'd.** The agent's
  friendly-name table (``agent/src/etw/etw_registry.cpp``) holds 13
  entries, none of them for window/UI. Rather than baking a GUID into
  this file — which would be a GUID nobody verified, on a Windows
  version nobody checked — a preset may name a provider by its
  **manifest name** (``Microsoft-Windows-Win32k``). The orchestrator
  resolves it through ``event_manage(action='etw_providers')`` on the
  live box at start time, so the GUID is always the one that machine
  actually registered.

* **Every preset states its volume.** The ``note`` says what the trace
  will produce and whether a pid filter is effectively mandatory. The
  ``window`` preset's note is the one that prevents a repeat of the
  flood-then-cancel cycle, so it is specific rather than polite.

Keyword values below are only set where they are stable, documented bit
definitions. Where a provider's keywords are version-specific the preset
leaves ``keywords_any=0`` (provider default) and relies on ``level`` plus
a pid filter to bound the volume — an honest default beats a
confidently-wrong bitmask.
"""

from __future__ import annotations

from typing import Any

# TRACE_LEVEL_* from evntrace.h
LEVEL_CRITICAL = 1
LEVEL_ERROR = 2
LEVEL_WARNING = 3
LEVEL_INFORMATION = 4
LEVEL_VERBOSE = 5


#: name -> preset. ``providers`` entries are resolved in this order:
#: an agent friendly-name alias, a GUID string, then a manifest-name
#: lookup against the live box.
ETW_PRESETS: dict[str, dict[str, Any]] = {
    "window": {
        "providers": ["Microsoft-Windows-Win32k"],
        "keywords_any": 0,
        "level": LEVEL_INFORMATION,
        "pid_filter_advised": True,
        "note": (
            "window and UI lifecycle from Win32k. HIGH VOLUME: on an "
            "interactive desktop this provider emits continuously (focus, "
            "cursor, paint, input), so an unfiltered VERBOSE session fills "
            "a 16k ring in seconds. Keep level at INFORMATION and pass "
            "pid_filter=[<pid>]; start the session only once you are ready "
            "to drive the UI, and etw_stop it immediately after."),
        "resolve_hint": (
            "Win32k has no entry in the agent's friendly-name table, so "
            "its GUID is resolved from the target with "
            "event_manage(action='etw_providers', "
            "name_filter='Win32k') at start time"),
    },
    "ui_input": {
        "providers": ["Microsoft-Windows-Win32k"],
        "keywords_any": 0,
        "level": LEVEL_WARNING,
        "pid_filter_advised": True,
        "note": (
            "the same Win32k provider at WARNING, which drops the "
            "high-rate paint/cursor chatter and keeps the coarse input and "
            "focus transitions. Use this first; move to the 'window' "
            "preset only when WARNING proves too coarse."),
    },
    "proc_life": {
        "providers": ["process", "thread", "image"],
        "keywords_any": 0,
        "level": LEVEL_INFORMATION,
        "pid_filter_advised": False,
        "note": (
            "process/thread create-exit plus image loads, from the classic "
            "kernel providers. Moderate volume on an idle box, heavy "
            "during a build or a logon. NOTE: classic kernel providers are "
            "enabled through the NT Kernel Logger path, where per-pid scope "
            "filters do not apply — a pid_filter on this preset is applied "
            "client-side (rows are dropped after the ring, not before)."),
    },
    "file": {
        "providers": ["fileio"],
        "keywords_any": 0,
        "level": LEVEL_INFORMATION,
        "pid_filter_advised": True,
        "note": (
            "file create/read/write/delete from the classic kernel "
            "provider. VERY HIGH VOLUME system-wide — essentially every "
            "process touches the filesystem. Pid-filter it, and expect "
            "client-side filtering (classic provider, see 'proc_life')."),
    },
    "net": {
        "providers": ["kernel_network", "dns_client"],
        "keywords_any": 0,
        "level": LEVEL_INFORMATION,
        "pid_filter_advised": True,
        "note": (
            "TCP/UDP connect-send-receive plus DNS queries. Moderate "
            "volume; spikes with any sync or update activity. The DNS "
            "provider is manifest-based, so a session-level pid filter "
            "does apply to it."),
    },
    "registry": {
        "providers": ["Microsoft-Windows-Kernel-Registry"],
        "keywords_any": 0,
        "level": LEVEL_INFORMATION,
        "pid_filter_advised": True,
        "note": (
            "registry open/query/set/delete. HIGH VOLUME: Windows reads "
            "the registry constantly. Pid-filter it. Resolved by manifest "
            "name from the target."),
    },
}


class PresetError(ValueError):
    """Unknown preset name — carries the valid list for the envelope."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.valid = sorted(ETW_PRESETS)
        super().__init__(
            f"etw_preset {name!r} is not a known preset — valid: "
            + ", ".join(self.valid)
            + " (event_manage(action='etw_presets') lists them with their "
              "providers, level and volume notes)")


def describe_presets() -> list[dict[str, Any]]:
    """Rows for ``event_manage(action='etw_presets')``."""
    out: list[dict[str, Any]] = []
    for name, p in sorted(ETW_PRESETS.items()):
        row = {
            "preset": name,
            "providers": list(p["providers"]),
            "keywords_any": p.get("keywords_any", 0),
            "level": p.get("level", 0),
            "pid_filter_advised": bool(p.get("pid_filter_advised")),
            "note": p["note"],
        }
        if p.get("resolve_hint"):
            row["resolve_hint"] = p["resolve_hint"]
        out.append(row)
    return out


def apply_preset(preset: str, *, providers: list[str] | None,
                 keywords_any: int, keywords_all: int,
                 level: int) -> dict[str, Any]:
    """Expand *preset*, letting explicit arguments override field by field.

    Returns the effective settings plus an ``effective`` block naming
    which preset was used and what each value came from — a caller must
    be able to see what actually got enabled, not just what they asked
    for.
    """
    key = str(preset or "").strip().lower()
    if key not in ETW_PRESETS:
        raise PresetError(preset)
    p = ETW_PRESETS[key]
    eff_providers = list(providers) if providers else list(p["providers"])
    eff_kw_any = int(keywords_any) if keywords_any else int(
        p.get("keywords_any", 0))
    eff_level = int(level) if level else int(p.get("level", 0))
    overrides = [
        n for n, given in (("providers", bool(providers)),
                           ("keywords_any", bool(keywords_any)),
                           ("level", bool(level)))
        if given
    ]
    return {
        "providers": eff_providers,
        "keywords_any": eff_kw_any,
        "keywords_all": int(keywords_all),
        "level": eff_level,
        "effective": {
            "from_preset": key,
            "providers": eff_providers,
            "keywords_any": eff_kw_any,
            "keywords_all": int(keywords_all),
            "level": eff_level,
            "overridden": overrides,
            "pid_filter_advised": bool(p.get("pid_filter_advised")),
            "note": p["note"],
        },
    }


#: Provider tokens the agent resolves itself (its friendly-name table,
#: agent/src/etw/etw_registry.cpp). Anything else that is not a GUID is
#: resolved by manifest name against the target.
AGENT_ALIASES: frozenset[str] = frozenset({
    "image", "process", "thread", "diskio", "fileio", "tcpip", "udpip",
    "kernel_network", "dns_client", "wininet", "wininet_capture",
    "webio", "winhttp",
})

#: Classic (NT Kernel Logger) providers. ``EnableTraceEx2`` scope filters
#: do not apply to these, so a pid filter on them can only be honoured
#: client-side — and the response must say so rather than implying the
#: events were dropped in the kernel.
CLASSIC_PROVIDERS: frozenset[str] = frozenset({
    "image", "process", "thread", "diskio", "fileio", "tcpip", "udpip",
})


def _looks_like_guid(tok: str) -> bool:
    s = tok.strip().strip("{}")
    return (len(s) == 36 and s[8] == "-" and s[13] == "-"
            and s[18] == "-" and s[23] == "-")


def needs_name_resolution(providers: list[str]) -> list[str]:
    """Provider tokens that are neither an agent alias nor a GUID, and so
    must be resolved by manifest name against the target."""
    out: list[str] = []
    for tok in providers or []:
        t = str(tok).strip()
        if not t or t.lower() in AGENT_ALIASES or _looks_like_guid(t):
            continue
        out.append(t)
    return out


def has_classic_provider(providers: list[str]) -> list[str]:
    """Which of *providers* are classic kernel providers (no session-level
    pid filtering)."""
    return [str(t) for t in (providers or [])
            if str(t).strip().lower() in CLASSIC_PROVIDERS]


__all__ = [
    "AGENT_ALIASES",
    "CLASSIC_PROVIDERS",
    "ETW_PRESETS",
    "LEVEL_INFORMATION",
    "LEVEL_VERBOSE",
    "LEVEL_WARNING",
    "PresetError",
    "apply_preset",
    "describe_presets",
    "has_classic_provider",
    "needs_name_resolution",
]
