"""Screen tool registration for the pry MCP server — v15.

``desktop_manage`` is the visual-inspection surface of the target:

- ``capture`` — desktop (DXGI duplication) or window (WGC) screenshot as PNG.
  Bytes land under ``artifacts/screenshots/``; the envelope carries the path,
  dimensions, sha256 and (opt-in) inline base64. Pillow scales to
  ``max_dimension`` when importable; without it the raw agent PNG passes
  through untouched.
- ``windows`` — Z-ordered window list grouped by process with full per-window
  metadata (class, style/exstyle, status, rects, placement, owner/parent,
  pid/tid, process path, hinstance, flags, DPI). ``include_hidden=True`` opts
  into invisible/cloaked/untitled windows (default: visible only).
- ``displays`` — attached monitor topology.

All three funnel through the session-1 worker on the target (a Session-0
service cannot see the user desktop), so they require a connected target view.
"""

from __future__ import annotations

import asyncio
import base64
import difflib
import re
import time

from ...agent_client.client import ROUTED_VIA
from .._coverage import coverage as _coverage_block
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

_DESKTOP_ACTIONS_MASTER = ["capture", "windows", "displays",
                  # EnumPropsExW + tree +
                  # per-thread grouping. Read-only; session-1-only.
                  "window_props", "window_tree", "window_by_thread",
                  # polls the window list in the orchestrator
                  "wait_window",
                  # SendInput injection (umagent Input
                  # service). Actuator-trust gated; session-1-only.
                  "click", "type", "key", "scroll",
                  "actions"]

# wait_window: below the MCP deadline. Every poll starts a helper process on
# the target, so polls run one after the other with a pause between.
_WAIT_MAX_S = 50.0
_WAIT_POLL_S = 0.5
_WAIT_ROWS = 25            # matching windows returned unless limit= says
_SUGGESTED = 15            # visible windows offered when one is not found
_MAX_NOTCHES = 100         # the umagent stops there without saying so

# shared closure reference so ``desktop_manage`` (new canonical
# tool in ``tools/desktop.py``) can forward through desktop_manage's
# full dispatcher. Set during :func:`register`.
_DESKTOP_MANAGE_FN = None

SCREENSHOT_SUBDIR = "screenshots"

_DESKTOP_ACTION_HELP_INTERNAL = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "desktop_manage(action='actions')"},
    "capture": {"one_liner": "screenshot the desktop or one window (PNG); "
                             "target_name says which window, a miss lists "
                             "the visible ones",
                "key_args": "mode, display_id, hwnd, pid, window_title, "
                            "process_name, max_dimension, embed, "
                            "include_hidden, include_details",
                "example": "desktop_manage(action='capture', pid=4812)"},
    "windows": {"one_liner": "enumerate windows grouped by process with "
                             "full metadata (class, style/exstyle, status, "
                             "rects, placement, z-order, pid/tid, flags, "
                             "dpi); include_children recurses "
                             "EnumChildWindows, include_props attaches "
                             "an EnumPropsExW walk per node (both need "
                             "agent window_walk_version>=1; older agents "
                             "answer top-level only, with a warning)",
                "key_args": "pid, process_name, query, include_hidden, "
                            "include_details, include_children, "
                            "include_props, limit, offset|cursor, fields "
                            "(any of the last three -> flat pageable "
                            "window rows instead of process groups)",
                "example": "desktop_manage(action='windows', "
                           "include_hidden=True, limit=50, "
                           "fields=['hwnd','pid','title'])"},
    "displays": {"one_liner": "list attached displays (device name, "
                              "primary, active, rects)",
                 "key_args": "none",
                 "example": "desktop_manage(action='displays')"},
    "window_props": {"one_liner": "EnumPropsExW walk on one HWND; "
                                   "message-free, safe against hung UI "
                                   "threads (agent window_walk_version"
                                   ">=1; older agents: not_implemented)",
                      "key_args": "hwnd, include_values",
                      "example": "desktop_manage(action='window_props', "
                                 "hwnd='0x10234')"},
    "window_tree": {"one_liner": "parent/child/owner tree rooted at "
                                  "hwnd (0 = GetDesktopWindow()), "
                                  "depth-capped (max_depth=12). Child "
                                  "cycles are broken by an HWND visited "
                                  "set.",
                     "key_args": "hwnd, pid, max_depth, include_props",
                     "example": "desktop_manage(action='window_tree', "
                                "pid=1234, max_depth=4)"},
    "window_by_thread": {"one_liner": "windows grouped by tid instead "
                                       "of pid (orchestrator-side "
                                       "regrouping of the ListWindows "
                                       "RPC — same wire payload)",
                          "key_args": "pid, process_name, query, "
                                      "include_hidden",
                          "example": "desktop_manage(action="
                                     "'window_by_thread', pid=1234)"},
    "wait_window": {"one_liner": "block until a window appears (gone=true: "
                                 "until none is left); criteria combine, "
                                 "case-insensitive substrings; timeout_s "
                                 "default 30, cap 50",
                    "key_args": "process_name | pid | window_title | query, "
                                "gone, include_hidden, timeout_s, limit",
                    "example": "desktop_manage(action='wait_window', "
                               "process_name='notepad', timeout_s=40)"},
    "click": {"one_liner": "SendInput mouse click at (x,y) in screen "
                            "space; x=-1,y=-1 uses the current cursor "
                            "position; with hwnd=, x,y are inside that "
                            "window's client area (session-1, "
                            "actuator-trust gated)",
               "key_args": "x, y, hwnd, button, mode ('click'|'down'|'up'), "
                            "modifiers, click_count, force",
               "example": "desktop_manage(action='click', x=100, y=200)"},
    "scroll": {"one_liner": "mouse wheel, in notches, at (x,y), at the "
                            "current cursor (no x,y) or at the centre of "
                            "hwnd= (session-1, actuator-trust gated)",
               "key_args": "dy (>0 down), dx (>0 right), x, y | hwnd, "
                           "modifiers, force",
               "example": "desktop_manage(action='scroll', dy=3, x=800, "
                          "y=400)"},
    "type": {"one_liner": "SendInput text entry via VkKeyScanW "
                           "(session-1, actuator-trust gated)",
              "key_args": "text, delay_ms, force",
              "example": "desktop_manage(action='type', text='hello')"},
    "key": {"one_liner": "SendInput key / chord like 'Ctrl+C' "
                          "(session-1, actuator-trust gated)",
             "key_args": "key, repeat, force",
             "example": "desktop_manage(action='key', key='Ctrl+A')"},
}


def _scale_and_compress(raw: bytes, max_dim: int) -> tuple[bytes, int, int]:
    """Aspect-ratio preserving bounding-box clamp, PNG re-encode.

    Returns (png_bytes, width, height). Without Pillow (not importable) the
    raw agent PNG passes through with its native size untouched.
    """
    try:
        import io

        from PIL import Image
    except Exception:
        return raw, 0, 0
    img = Image.open(io.BytesIO(raw))
    orig_w, orig_h = img.size
    largest = max(orig_w, orig_h)
    if largest > max_dim:
        s = max_dim / float(largest)
        img = img.resize((max(1, round(orig_w * s)), max(1, round(orig_h * s))),
                         Image.Resampling.LANCZOS)
    out = io.BytesIO()
    img.save(out, format="PNG", optimize=True)
    return out.getvalue(), img.width, img.height


def _parse_windows_json(res: dict) -> dict:
    """Telemetry arrives as raw JSON from the session-1 worker; parse it
    defensively — a truncated/empty blob degrades to an empty list, never an
    exception (the pixels are still deliverable)."""
    raw = res.get("windows_json") or "{}"
    try:
        data = json.loads(raw)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


# lean window projection. The agent's GetWindowInfo /
# GetWindowPlacement walk ships every field it can observe (style /
# exstyle / hinstance / window_status / window_type_atom / cloaked /
# border / show_cmd / normal_pos / parent / owner / topmost / layered /
# tool_window / enabled / is_minimized). A multimodal caller mapping
# image-space clicks back to pixel space needs only identity (hwnd /
# pid / tid / names), geometry (rect / client_rect), stacking order,
# and the visible/foreground/minimized/maximized flags — the Win32
# plumbing is noise in the default path and padded capture envelopes
# by 8–12 KB on a busy desktop. ``include_details=True`` opts back
# into the full dump for a window-manager debugging session.
_LEAN_WINDOW_FIELDS: tuple[str, ...] = (
    "hwnd", "pid", "tid",
    "process_name",
    "title", "class_name",
    "rect", "client_rect",
    "z_order",
    "visible", "is_foreground", "minimized", "maximized", "dpi",
    # which top-level walk saw the window (window_walk_version >= 2):
    # "find_window_ex" marks one EnumWindows skips (an immersive app's).
    "found_by",
    # ``process_path`` is intentionally absent: the WindowsApps Appx
    # path is 100+ chars and ``process_name`` + ``pid`` already name
    # the process for the LLM. Opt back in via ``include_details=true``.
)


def _lean_window(w: dict) -> dict:
    """Return a copy of ``w`` restricted to :data:`_LEAN_WINDOW_FIELDS`.

    Keys absent in ``w`` are omitted (not defaulted) so the serialized
    envelope keeps the same "populated-only" shape it had before,
    apart from the dropped Win32-plumbing fields."""
    out = {k: w[k] for k in _LEAN_WINDOW_FIELDS if k in w}
    # ``children`` / ``props`` only exist when include_children /
    # include_props asked for them (agent window_walk_version >= 1) — keep
    # them on the lean path too; children are projected recursively.
    # ``children_truncated`` marks a cut-off child walk: dropping it would
    # make a partial tree look whole.
    for k in ("children", "props", "children_truncated"):
        if k in w:
            out[k] = w[k]
    if isinstance(out.get("children"), list):
        out["children"] = [_lean_window(ch) if isinstance(ch, dict) else ch
                           for ch in out["children"]]
    return out


def _filter_procs_by_pid(procs: list, pid: int) -> list:
    """Keep only ``pid``'s group / windows. The agent's session-1 worker
    forced pid to 0 in list mode (window_walk_version 0), so ``windows``
    and ``window_by_thread`` returned EVERY process's windows for
    ``pid=``; filtering here makes old agents correct and is a no-op on a
    fixed one."""
    if not pid:
        return procs or []
    out: list = []
    for g in procs or ():
        if int(g.get("pid") or 0) == int(pid):
            out.append(g)
            continue
        wins = [w for w in (g.get("windows") or ())
                if int(w.get("pid") or 0) == int(pid)]
        if wins:
            out.append(dict(g, windows=wins))
    return out


def _flat_window_rows(procs: list) -> list[dict]:
    """``processes[].windows[]`` → one row per window, each carrying its
    ``pid`` / ``process_name`` — the pageable shape behind limit/offset/
    fields."""
    rows: list[dict] = []
    for g in procs or ():
        for w in g.get("windows") or ():
            r = dict(w)
            r.setdefault("pid", g.get("pid"))
            r.setdefault("process_name", g.get("process_name"))
            rows.append(r)
    return rows


_WALK_MISSING = ("this agent predates window_walk_version (top-level "
                 "windows only): {flags} {verb} not implemented and "
                 "returned nothing for {it} — redeploy the agent")

_IMMERSIVE_MISSING = ("this agent predates window_walk_version 2: its "
                      "top-level walk is EnumWindows only, which skips "
                      "immersive (UWP) apps' windows (GameBar.exe, "
                      "StartMenuExperienceHost.exe, ...) — a missing "
                      "window is not proof of absence; redeploy the agent")


_CHILDREN_MISSING = ("this agent predates window_walk_version 3: it walks "
                     "a window's children with GetWindow only, which can "
                     "skip a child owned by another process (GameBar.exe's "
                     "CoreWindow under explorer's ApplicationFrameWindow) "
                     "— a missing child is not proof of absence; redeploy "
                     "the agent")


def _child_walk_coverage(walk_version: int) -> tuple[list[str], list[str]]:
    """``(warnings, coverage limits)`` for a walk below the top level."""
    if walk_version < 3:
        return [_CHILDREN_MISSING], ["cross_process_children_unlisted"]
    return [], []


_CHILDREN_TRUNCATED = ("the child-window walk was cut off (children_truncated):"
                       " some child windows are not listed, so a missing "
                       "child is not proof of absence")


def _any_children_truncated(data: dict) -> bool:
    """``children_truncated`` anywhere: on the payload itself, or on a
    window node at any depth."""
    if data.get("children_truncated"):
        return True
    stack = [w for g in data.get("processes") or ()
             for w in g.get("windows") or ()]
    while stack:
        w = stack.pop()
        if isinstance(w, dict):
            if w.get("children_truncated"):
                return True
            stack.extend(w.get("children") or ())
    return False


def _top_level_coverage(walk_version: int, top: dict | None
                        ) -> tuple[list[str], list[str]]:
    """``(warnings, coverage limits)`` for a top-level window walk.

    Older agents list EnumWindows only; a v2 agent whose FindWindowExW
    walk stopped early may still miss immersive windows."""
    if walk_version < 2:
        return [_IMMERSIVE_MISSING], ["immersive_windows_unlisted"]
    if isinstance(top, dict) and top.get("find_window_ex_incomplete"):
        return (["the FindWindowExW top-level walk stopped early (the "
                 "Z order changed under it); immersive windows may be "
                 "missing — retry"], ["find_window_ex_incomplete"])
    return [], []


def _project_windows_procs(procs: list, include_details: bool) -> list:
    """Project the ``processes[].windows[]`` shape (``capture`` /
    ``windows`` response). ``include_details=True`` passes the agent
    payload through unchanged; ``False`` trims each window dict down
    to :data:`_LEAN_WINDOW_FIELDS`."""
    if include_details:
        return procs or []
    out: list = []
    for group in procs or ():
        g = dict(group)
        g["windows"] = [_lean_window(w)
                        for w in (group.get("windows") or ())]
        out.append(g)
    return out


def _project_threads(threads: list, include_details: bool) -> list:
    """Project the ``threads[].windows[]`` shape (``window_by_thread``
    response). Same rule as :func:`_project_windows_procs` but for the
    tid-grouped shape."""
    if include_details:
        return threads or []
    out: list = []
    for group in threads or ():
        g = dict(group)
        g["windows"] = [_lean_window(w)
                        for w in (group.get("windows") or ())]
        out.append(g)
    return out


# ---- finding one window -----------------------------------------------------

def _rows_in_z_order(data: dict) -> list[dict]:
    """A listing as flat window rows, top-most first (the agent's walk order)."""
    return sorted(_flat_window_rows(data.get("processes") or []),
                  key=lambda w: w.get("z_order") or 0)


async def _list_rows(c, include_hidden: bool = True
                     ) -> tuple[list[dict] | None, dict, str]:
    """``(rows, top_level_walk, "")``, or ``(None, {}, why)``: a listing that
    could not be read is not an empty desktop."""
    res = await c.list_windows(include_hidden=include_hidden,
                               include_details=True)
    if not res.get("ok"):
        return None, {}, res.get("error") or "list_windows_failed"
    data = _parse_windows_json(res)
    if "processes" not in data:
        return None, {}, "the window listing came back unreadable"
    return _rows_in_z_order(data), data.get("top_level_walk") or {}, ""


def _list_failed(why: str) -> dict:
    return {"ok": False, "error": f"the window list failed: {why}",
            "hint": "somebody must be logged on at the target with the "
                    "desktop unlocked; desktop_manage(action='windows') "
                    "shows the same failure"}


def _hwnd_of(w: dict) -> int:
    return int(str(w.get("hwnd") or 0), 0)


def _is_minimized(w: dict) -> bool:
    return bool(w.get("minimized") or w.get("is_minimized"))


def _on_screen(w: dict) -> bool:
    """What a window capture can pick: the agent's visible-only filter
    without its need for a title."""
    r = w.get("rect") or {}
    return (bool(w.get("visible", True)) and not w.get("cloaked")
            and r.get("width", 1) > 0 and r.get("height", 1) > 0)


def _is_listed(w: dict) -> bool:
    """In the default (visible-only) window list."""
    return _on_screen(w) and bool(w.get("title"))


def _window_matches(w: dict, pid: int = 0, process_name: str = "",
                    window_title: str = "", query: str = "") -> bool:
    """Every criterion given; names compare as case-insensitive substrings."""
    def has(needle: str, *fields: str) -> bool:
        return any(needle.casefold() in str(w.get(f) or "").casefold()
                   for f in fields)

    # a path is matched against the image path, as the agent does
    image = "process_path" if "\\" in process_name else "process_name"
    return ((not pid or int(w.get("pid") or 0) == pid)
            and (not process_name or has(process_name, image))
            and (not window_title or has(window_title, "title"))
            and (not query or has(query, "title", "class_name")))


def _capture_criteria(hwnd: int = 0, pid: int = 0, window_title: str = "",
                      process_name: str = "") -> dict:
    """What picks a capture target, with the agent's precedence."""
    if hwnd:
        return {"hwnd": hex(hwnd)}
    if pid:
        return {"pid": pid}
    return {k: v for k, v in (("window_title", window_title),
                              ("process_name", process_name)) if v}


def _matching(rows: list[dict], criteria: dict) -> list[dict]:
    if "hwnd" in criteria:
        hwnd = int(criteria["hwnd"], 16)
        return [w for w in rows if _hwnd_of(w) == hwnd]
    return [w for w in rows if _window_matches(w, **criteria)]


def _brief_window(w: dict) -> dict:
    return {k: w.get(k) for k in ("hwnd", "pid", "process_name", "title")}


def _similarity(w: dict, needles: list[str]) -> float:
    hay = [str(w.get("process_name") or "").casefold().removesuffix(".exe"),
           str(w.get("title") or "").casefold()]
    score = 0.0
    for needle in needles:
        n = needle.casefold().removesuffix(".exe")
        score += max((n in h) + difflib.SequenceMatcher(None, n, h).ratio()
                     for h in hay)
    return score


def _pick(matches: list[dict]) -> dict | None:
    """The one a capture takes of ``matches`` (top-most first): on screen,
    and minimized only when no other is."""
    on = [w for w in matches if _on_screen(w)]
    return next((w for w in on if not _is_minimized(w)),
                on[0] if on else None)


def _visible_windows(rows: list[dict], criteria: dict) -> dict:
    """The windows that are there, those most like what was asked first, so
    the next call can name one."""
    needles = [v for k, v in criteria.items() if k not in ("pid", "hwnd")]
    shown = sorted((w for w in rows if _is_listed(w)),
                   key=lambda w: -_similarity(w, needles))  # stable: Z order
    out: dict = {"visible_windows": [_brief_window(w)
                                     for w in shown[:_SUGGESTED]]}
    if len(shown) > _SUGGESTED:
        out["visible_windows_total"] = len(shown)
    return out


def _minimized_error(w: dict) -> dict:
    return {"ok": False, "kind": "window_minimized",
            "error": f"window {w.get('hwnd')} ({w.get('process_name')}) is "
                     "minimized: it has nothing on screen",
            "hint": "restore it first (click its taskbar button, found with "
                    "a desktop capture), then retry",
            "window": _brief_window(w)}


def _window_on_screen(rows: list[dict], criteria: dict
                      ) -> tuple[dict | None, dict | None]:
    """``(window, None)`` for the window ``criteria`` names, else
    ``(None, error)`` saying why there is none to use."""
    matches = _matching(rows, criteria)
    window = _pick(matches)
    if window is None:
        asked = ", ".join(f"{k}={v!r}" for k, v in criteria.items())
        return None, {
            "ok": False, "kind": "window_not_found",
            "error": (f"only hidden or cloaked windows match {asked}"
                      if matches else f"no window matches {asked}"),
            "criteria": criteria,
            "hint": "pass the hwnd= of one of visible_windows, or wait for "
                    "it with action='wait_window'",
            **_visible_windows(rows, criteria)}
    if _is_minimized(window):
        return None, _minimized_error(window)
    return window, None


async def _hwnd_window(c, hwnd: int
                       ) -> tuple[list[dict], dict | None, dict | None]:
    """``(rows, window, None)`` for a window on screen, else
    ``(rows, None, error)``."""
    rows, _top, why = await _list_rows(c)
    if rows is None:
        return [], None, _list_failed(why)
    window, failure = _window_on_screen(rows, {"hwnd": hex(hwnd)})
    return rows, window, failure


def _covering(rows: list[dict], window: dict, x: int, y: int) -> list[str]:
    """A warning when another window lies over ``(x, y)``: the mouse reaches
    that one."""
    for w in rows:                                  # top-most first
        if w is window:
            break
        r = w.get("rect") or {}
        if (_on_screen(w) and not _is_minimized(w)
                # WS_EX_TRANSPARENT: an overlay that input passes through
                and not int(str(w.get("exstyle") or 0), 0) & 0x20
                and 0 <= x - r.get("x", 0) < r.get("width", 0)
                and 0 <= y - r.get("y", 0) < r.get("height", 0)):
            return [f"window {w.get('hwnd')} ({w.get('process_name')}) lies "
                    f"over ({x}, {y}), so the input most likely goes to it, "
                    f"not to {window.get('hwnd')}"]
    return []


# ---- capture -----------------------------------------------------------------

async def _capture_failure(c, res: dict, criteria: dict) -> dict:
    """A window capture failed: say whether there was a window to capture.
    Older agents answer one generic line for every reason."""
    error = res.get("error") or "capture_failed"
    rows, top, why = await _list_rows(c)
    if rows is None:
        return {"ok": False, "kind": "error", "error": error,
                "hint": _list_failed(why)["hint"]}
    window, failure = _window_on_screen(rows, criteria)
    if window is None:
        if failure["kind"] == "window_not_found":
            warnings, limits = _top_level_coverage(
                await c.feature_version("window_walk_version"), top)
            if limits:
                failure["warnings"] = warnings
        return failure
    hwnd = window.get("hwnd")
    return {"ok": False, "kind": "capture_failed",
            "error": f"window {hwnd} exists but was not captured: {error}",
            "hint": f"retry with hwnd='{hwnd}', or capture the desktop and "
                    "look there",
            "window": _brief_window(window)}


def _captured_window(rows: list[dict], hwnd: int, pid: int,
                     window_title: str, process_name: str) -> dict | None:
    """The window the agent captured: the exact hwnd, else the one it picks
    among the matches. ``None`` when that cannot be told."""
    if hwnd:
        return next((w for w in rows if _hwnd_of(w) == hwnd), None)
    criteria = _capture_criteria(0, pid, window_title, process_name)
    found = _matching(rows, criteria)
    window = _pick(found)
    # Older agents match case-sensitively and would have passed over a window
    # that only matches otherwise.
    title, name = (criteria.get("window_title", ""),
                   criteria.get("process_name", ""))
    exact = _pick([w for w in found
                   if title in str(w.get("title") or "")
                   and name in f"{w.get('process_name')}|"
                               f"{w.get('process_path')}"])
    return window if exact is None or exact is window else None


# ---- wait_window ---------------------------------------------------------------

async def _wait_window(c, criteria: dict, *, gone: bool, include_hidden: bool,
                       timeout_s: float, limit: int) -> dict:
    """Poll until a window meets ``criteria`` (``gone``: until none does)."""
    budget = min(float(timeout_s or 30.0), _WAIT_MAX_S)
    t0 = time.monotonic()
    polls = 0
    already = False
    while True:
        rows, top, why = await _list_rows(c, include_hidden)
        polls += 1
        waited = round(time.monotonic() - t0, 2)
        if rows is None:
            return {**_list_failed(why), "polls": polls, "waited_s": waited}
        found = [w for w in rows if _window_matches(w, **criteria)]
        if polls == 1:
            already = bool(found)
        met = not found if gone else bool(found)
        if met or time.monotonic() - t0 + _WAIT_POLL_S > budget:
            break
        await asyncio.sleep(_WAIT_POLL_S)
    cap = limit if limit > 0 else _WAIT_ROWS
    out: dict = {"ok": True, "condition": "gone" if gone else "appear",
                 "met": met, "timed_out": not met, "waited_s": waited,
                 "polls": polls, "already_there": already,
                 "matched": len(found),
                 "items": [_lean_window(w) for w in found[:cap]]}
    if not met:
        out.update(_visible_windows(rows, criteria))
    warnings, limits = _top_level_coverage(
        await c.feature_version("window_walk_version"), top)
    if len(found) > cap:
        warnings = [*warnings, f"{len(found)} windows match and items holds "
                               f"the first {cap}; pass limit= for more"]
        limits = [*limits, "truncated"]
    if warnings:
        out["warnings"] = warnings
    out["coverage"] = _coverage_block(
        "window-walk", "partial" if limits else "complete", *limits)
    return out


# ---- input ---------------------------------------------------------------------

_REDEPLOY_UMAGENT = ("redeploy the umagent: scripts/update_target.py "
                     "--component umagent")


async def _input_ack(c, res, env: dict, warnings: list[str] | None = None
                     ) -> dict:
    """Complete the ``input_ack`` answer from the umagent's reply."""
    if not isinstance(res, dict):
        res = {"ok": False, "error": f"input_{env['action']}: no response"}
    env["ok"] = bool(res.get("ok", False))
    if warnings:
        env["warnings"] = warnings
    if env["ok"]:
        return env
    env["error"] = res.get("error") or f"input_{env['action']} failed"
    # the helper's lock-screen line comes without a kind
    env["kind"] = res.get("agent_kind") or (
        "desktop_locked" if "desktop is locked" in env["error"]
        else "input_failed")
    hint = res.get("hint")
    if not hint and re.search("locked|logged on|session", env["error"]):
        hint = ("input needs somebody logged on with the desktop unlocked; "
                "look with desktop_manage(action='capture')")
    if hint:
        env["hint"] = hint
    # A umagent that cannot reach the desktop session from its own says so;
    # a newer one can.
    if "session" in env["error"] \
            and not await c.feature_version("input_version"):
        env["kind"] = "agent_version"
        env["hint"] = _REDEPLOY_UMAGENT
    return env


def register(mcp, ctx: Context) -> None:
    """Build the internal ``desktop_manage`` dispatcher and publish it as
    :data:`_DESKTOP_MANAGE_FN` so ``desktop_manage`` can forward verb
    bodies through it.

    No longer registered as an MCP tool. The ``mcp`` argument is
    kept for signature compatibility with ``build_server`` but is unused
    here."""
    del mcp  # unused

    async def desktop_manage(action: Annotated[str, Field(json_schema_extra={"enum": _DESKTOP_ACTIONS_MASTER})],
                            mode: str = "desktop",
                            display_id: str = "",
                            hwnd: str = "",
                            pid: int = 0,
                            window_title: str = "",
                            process_name: str = "",
                            query: str = "",
                            max_dimension: int = 1920,
                            include_hidden: bool = False,
                            # default flipped to False so the
                            # capture / windows / window_by_thread envelopes
                            # carry the lean field set by default. True opts
                            # back into the full Win32 dump.
                            include_details: bool = False,
                            embed: bool = False,
                            include_children: bool = False,
                            include_props: bool = False,
                            max_depth: int = 12,
                            include_values: bool = True,
                            tid: int = 0,
                            # SendInput injection kwargs.
                            # x = -1 && y = -1 → operate on the
                            # current cursor without moving it.
                            x: int = -1,
                            y: int = -1,
                            text: str = "",
                            button: str = "left",
                            modifiers: int = 0,
                            click_count: int = 1,
                            delay_ms: int = 0,
                            key: str = "",
                            repeat: int = 1,
                            force: bool = False,
                            name: str = "",
                            limit: int = 0,
                            offset: int = 0,
                            fields: list[str] | None = None,
                            gone: bool = False,
                            timeout_s: float = 30.0,
                            dy: int = 0,
                            dx: int = 0) -> str:
        """Visual screen inspection of the target: capture screenshots
        (desktop via DXGI, window via WGC) for multimodal analysis, enumerate
        windows grouped by process with full metadata (class, style/exstyle,
        status, rects, placement, z-order, pid/tid, flags, dpi —
        include_hidden=True also lists hidden windows), and inspect display
        topology. Everything runs in the target's interactive session; a
        locked/logged-off box answers with an explicit error. Per-verb help:
        desktop_manage(action='actions')."""
        args = {"action": action, "mode": mode, "name": name,
                # forwarded to the actuator-trust gate so a
                # force=true override on an untrusted machine reaches
                # _check_actuator_trust.
                "force": bool(force)}

        async def run() -> str:
            if action == "actions":
                return _actions_help("desktop_manage", _DESKTOP_ACTION_HELP_INTERNAL)

            c = ctx.session.require_client(name)

            if action == "windows":
                # always ask the agent for the full dump;
                # the orchestrator's lean projection below keeps only
                # _LEAN_WINDOW_FIELDS by default. Letting the agent
                # strip first would double-strip and leave the caller
                # with 5 fields per window even on the lean path
                # (observed: an older agent's lean path drops
                # pid/tid/class_name/dpi/visible).
                res = await c.list_windows(
                    pid=pid, process_name=process_name,
                    query=query,
                    include_hidden=include_hidden,
                    include_details=True,
                    include_children=bool(include_children),
                    include_props=bool(include_props))
                if not res.get("ok"):
                    return _j({"ok": False, "kind": "error",
                               "error": res.get("error") or "list_windows_failed"})
                data = _parse_windows_json(res)
                procs = _project_windows_procs(
                    _filter_procs_by_pid(data.get("processes") or [], pid),
                    include_details)
                total = sum(len(g.get("windows") or []) for g in procs)
                warnings: list[str] = []
                limits: list[str] = []
                walk_version = await c.feature_version("window_walk_version")
                if include_children or include_props:
                    if walk_version < 1:
                        flags = [f for f, on in (
                            ("include_children", include_children),
                            ("include_props", include_props)) if on]
                        warnings.append(_WALK_MISSING.format(
                            flags="/".join(flags), verb="is",
                            it="any window"))
                        limits.append("not_implemented")
                    else:
                        w3, l3 = _child_walk_coverage(walk_version)
                        warnings += w3
                        limits += l3
                if include_children and _any_children_truncated(data):
                    warnings.append(_CHILDREN_TRUNCATED)
                    limits.append("truncated")
                top = data.get("top_level_walk")
                w2, l2 = _top_level_coverage(walk_version, top)
                warnings += w2
                limits += l2
                coverage = _coverage_block(
                    "window-walk", "partial" if limits else "complete",
                    *limits)
                extras = {"include_hidden": include_hidden,
                          "include_details": include_details}
                if isinstance(top, dict):
                    extras["top_level_walk"] = top
                if limit or offset or fields:
                    # Pageable flat rows: one per window, no spill of a
                    # nested process-group payload with 8 preview rows.
                    env = _list_envelope(
                        _flat_window_rows(procs),
                        tool="desktop_manage", action="windows",
                        limit=limit, offset=offset, fields=fields or (),
                        global_cap=ctx.cfg.mcp_max_items(),
                        extras=extras,
                        warnings=warnings)
                    env["coverage"] = coverage
                    return _j(env)
                out = {"ok": True, "kind": "windows",
                       "total_windows": total,
                       "include_hidden": include_hidden,
                       "include_details": include_details,
                       "include_children": bool(include_children),
                       "include_props": bool(include_props),
                       "processes": procs}
                if isinstance(top, dict):
                    out["top_level_walk"] = top
                if warnings:
                    out["warnings"] = warnings
                out["coverage"] = coverage
                return _j(out)
            if action == "window_props":
                # EnumPropsExW walk on one
                # HWND. Message-free (GetProp), safe against hung UI
                # threads per slice doc §Edge cases.
                hwnd_val = int(hwnd, 0) if hwnd else 0
                if hwnd_val == 0:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "window_props: hwnd required"})
                res = await c.list_window_props(
                    hwnd=hwnd_val, include_values=bool(include_values))
                # An agent before window_walk_version 1 answers ok with an
                # empty list for EVERY window — that reads as "no props".
                # Refuse the empty answer from such an agent instead.
                if res.get("ok") and not (res.get("props") or []) \
                        and await c.feature_version(
                            "window_walk_version") < 1:
                    return _j({"ok": False, "kind": "not_implemented",
                               "error": ("window_props: this agent answers "
                                         "an empty prop list for every "
                                         "window (EnumPropsExW is not "
                                         "implemented before "
                                         "window_walk_version 1)"),
                               "hwnd": hwnd_val,
                               "hint": ("redeploy the agent "
                                        "(scripts/update_target.py "
                                        "--component agent)")})
                if not res.get("ok"):
                    env = {"ok": False,
                           "kind": res.get("kind") or "window_props_failed",
                           "error": res.get("error") or "window_props failed",
                           "hwnd": hwnd_val}
                    if env["kind"] == "agent_version":
                        env["hint"] = ("rebuild + redeploy the agent "
                                        "(Agent.ListWindowProps is a "
                                        "newer RPC)")
                    return _j(env)
                return _j({"ok": True, "kind": "window_props",
                           "hwnd": hex(int(res.get("hwnd") or hwnd_val)),
                           "props": [
                               dict(p, data=hex(int(p["data"])))
                               if isinstance(p, dict)
                               and isinstance(p.get("data"), int) else p
                               for p in (res.get("props") or [])]})
            if action == "window_tree":
                # parent/child/owner tree
                # builder. hwnd=0 roots at GetDesktopWindow();
                # max_depth caps the EnumChildWindows recursion
                # (default 12, slice doc §Feature 8).
                hwnd_val = int(hwnd, 0) if hwnd else 0
                res = await c.get_window_tree(
                    hwnd=hwnd_val, pid=pid,
                    max_depth=int(max_depth or 12),
                    include_props=bool(include_props))
                if not res.get("ok"):
                    env = {"ok": False,
                           "kind": res.get("kind") or "window_tree_failed",
                           "error": res.get("error") or "window_tree failed"}
                    if env["kind"] == "agent_version":
                        env["hint"] = ("rebuild + redeploy the agent "
                                        "(Agent.GetWindowTree is a "
                                        "newer RPC)")
                    return _j(env)
                tree_out = {"ok": True, "kind": "window_tree",
                            "root_hwnd": hwnd_val,
                            "pid": pid,
                            "max_depth": int(max_depth or 12),
                            "include_props": bool(include_props),
                            "root": res.get("root")}
                limits = ["truncated"] if res.get("truncated") else []
                tree_warnings: list[str] = []
                walk_version = await c.feature_version("window_walk_version")
                if not hwnd_val:
                    # Rooted at the desktop: the first level is the
                    # top-level walk, which a pre-v2 agent runs with
                    # GetWindow only (immersive windows missing).
                    w2, l2 = _top_level_coverage(walk_version, None)
                    limits += l2
                    tree_warnings += w2
                # Below the top level a pre-v3 agent walks children with
                # GetWindow only (a cross-process child can be missing).
                w3, l3 = _child_walk_coverage(walk_version)
                limits += l3
                tree_warnings += w3
                if tree_warnings:
                    tree_out["warnings"] = tree_warnings
                tree_out["coverage"] = _coverage_block(
                    "window-walk", "partial" if limits else "complete",
                    *limits)
                return _j(tree_out)
            if action == "window_by_thread":
                # orchestrator-side regrouping
                # of ListWindows by tid. Pure Python — no new RPC.
                res = await c.list_windows(
                    pid=pid, process_name=process_name,
                    query=query, include_hidden=include_hidden,
                    include_details=True,
                    include_children=bool(include_children),
                    include_props=bool(include_props))
                if not res.get("ok"):
                    return _j({"ok": False, "kind": "error",
                               "error": res.get("error") or "list_windows_failed"})
                data = _parse_windows_json(res)
                procs = _filter_procs_by_pid(data.get("processes") or [],
                                             pid)
                by_tid: dict[int, dict] = {}
                for g in procs:
                    g_pid = int(g.get("pid") or 0)
                    for w in g.get("windows") or []:
                        wtid = int(w.get("tid") or 0)
                        if tid and wtid != int(tid):
                            continue
                        slot = by_tid.setdefault(
                            wtid, {"tid": wtid, "pid": g_pid,
                                   "process_name": g.get("process_name"),
                                   "windows": []})
                        slot["windows"].append(w)
                threads = sorted(by_tid.values(),
                                 key=lambda s: (s["pid"], s["tid"]))
                total = sum(len(t["windows"]) for t in threads)
                threads = _project_threads(threads, include_details)
                out = {"ok": True, "kind": "window_by_thread",
                       "total_windows": total,
                       "threads": threads,
                       "include_hidden": include_hidden,
                       "include_details": include_details,
                       "include_children": bool(include_children)}
                if include_children and _any_children_truncated(data):
                    out["warnings"] = [_CHILDREN_TRUNCATED]
                    out["coverage"] = _coverage_block(
                        "window-walk", "partial", "truncated")
                return _j(out)

            if action == "wait_window":
                criteria = {k: v for k, v in (
                    ("pid", pid), ("process_name", process_name),
                    ("window_title", window_title), ("query", query)) if v}
                if not criteria:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "wait_window: give process_name=, "
                                        "pid=, window_title= or query="})
                out = await _wait_window(
                    c, criteria, gone=bool(gone),
                    include_hidden=include_hidden, timeout_s=timeout_s,
                    limit=limit)
                routed = ROUTED_VIA.get()
                if routed:   # one detour per poll would drown the answer
                    routed[:] = [r for i, r in enumerate(routed)
                                 if r not in routed[:i]]
                return _j(out)

            if action == "displays":
                res = await c.capture_screen(mode="displays")
                if not res.get("ok"):
                    return _j({"ok": False, "kind": "error",
                               "error": res.get("error") or "displays_failed"})
                data = _parse_windows_json(res)
                return _j({"ok": True, "kind": "displays",
                           "displays": data.get("displays") or []})

            if action == "capture":
                hwnd_val = int(hwnd, 0) if hwnd else 0
                # process_name also selects window mode (worker resolves the
                # topmost visible window of that exe).
                capture_mode = ("window" if (hwnd_val or pid or window_title
                                             or process_name) else "desktop")
                if mode == "window" and capture_mode != "window":
                    # used to return the whole desktop as if it were the
                    # window asked for
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "capture: mode='window' needs hwnd=, "
                                        "pid=, window_title= or "
                                        "process_name="})
                # always ask the agent for full window telemetry;
                # the orchestrator's `_project_windows_procs` trims below.
                # See the matching comment on the `windows` branch.
                res = await c.capture_screen(
                    mode=capture_mode, display_id=display_id, hwnd=hwnd_val,
                    pid=pid, window_title=window_title,
                    process_name=process_name, query=query,
                    # a window capture lists hidden ones too: the window
                    # taken can be untitled, which the default list omits
                    include_hidden=include_hidden or capture_mode == "window",
                    include_details=True)
                if not res.get("ok"):
                    if capture_mode == "window":
                        return _j(await _capture_failure(
                            c, res, _capture_criteria(
                                hwnd_val, pid, window_title, process_name)))
                    return _j({"ok": False, "kind": "error",
                               "error": res.get("error") or "capture_failed"})

                raw = res.get("image_data") or b""
                if not raw:
                    return _j({"ok": False, "kind": "error",
                               "error": "capture: empty image payload"})
                data = _parse_windows_json(res)
                window = None
                # query= also filters the listing, which may then lack the
                # window taken
                if capture_mode == "window" and (hwnd_val or not query):
                    window = _captured_window(
                        _rows_in_z_order(data), hwnd_val, pid, window_title,
                        process_name)
                if window is not None and _is_minimized(window):
                    # the pixels are a stale or black frame
                    return _j(_minimized_error(window))
                target_name = res.get("target_name") or ""
                if not target_name and window is not None:
                    target_name = (
                        f"{window.get('title') or window.get('process_name')} "
                        f"(hwnd={window.get('hwnd')})")
                scaled, w, h = _scale_and_compress(raw, max(1, int(max_dimension)))
                if not w:   # Pillow unavailable: keep native agent dims
                    w, h = int(res.get("width") or 0), int(res.get("height") or 0)

                from datetime import datetime
                now = datetime.now().strftime("%Y%m%d_%H%M%S")
                if pid:
                    target = f"pid_{pid}"
                elif hwnd_val:
                    target = f"hwnd_{hwnd_val:x}"
                elif display_id:
                    target = display_id
                else:
                    target = "primary"
                art_dir = Path(ctx.cfg.artifacts_dir()) / SCREENSHOT_SUBDIR
                art_dir.mkdir(parents=True, exist_ok=True)
                art_path = art_dir / f"screen_{target}_{now}.png"
                art_path.write_bytes(scaled)

                native_w = int(res.get("width") or 0)
                native_h = int(res.get("height") or 0)
                env: dict = {
                    "ok": True,
                    "kind": "screenshot",
                    "capture_mode": capture_mode,
                    "target_type": res.get("target_type") or capture_mode,
                    "target_name": target_name,
                    "width": w,
                    "height": h,
                    "artifact_path": str(art_path),
                }
                # housekeeping fields ride on the full-detail
                # path only. A caller that just wants to look at the
                # frame doesn't need the on-disk hash, the pre-resize
                # dimensions, or the resize boolean; a caller mapping
                # image-space coords back to pixel space passes
                # ``include_details=true`` and gets the scale math
                # back alongside the full Win32 window dump.
                if include_details:
                    env["size_bytes"] = len(scaled)
                    env["sha256"] = hashlib.sha256(scaled).hexdigest()
                    env["filename"] = art_path.name
                    env["scaled"] = bool(w and (w != native_w))
                    env["native_width"] = native_w
                    env["native_height"] = native_h
                    env["scale_factor"] = (round(w / native_w, 6)
                                            if (w and native_w) else 1.0)
                if embed:
                    env["image_base64"] = base64.b64encode(scaled).decode("ascii")
                # Window telemetry always rides along when the worker sent it.
                procs = data.get("processes") or []
                if capture_mode == "window" and not include_hidden:
                    procs = [dict(g, windows=[w for w in g.get("windows") or ()
                                              if _is_listed(w)])
                             for g in procs]
                    procs = [g for g in procs if g["windows"]]
                procs = _project_windows_procs(procs, include_details)
                if procs:
                    env["total_windows"] = sum(len(g.get("windows") or [])
                                               for g in procs)
                    env["processes"] = procs
                return _j(env)

            # SendInput injection. Trust gating runs inside
            # _guard (`_check_actuator_trust` consults the capability
            # registry), so the branches below trust that a request
            # that reached them is already approved.
            if action == "click":
                px, py = int(x), int(y)
                over: list[str] = []
                if hwnd:
                    if px < 0 or py < 0:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": "click: with hwnd=, pass x= and y= "
                                            "inside that window's client area"})
                    rows, window, failure = await _hwnd_window(c, int(hwnd, 0))
                    if window is None:
                        return _j(failure)
                    area = window.get("client_rect") or {}
                    wide, high = area.get("width", 0), area.get("height", 0)
                    if px >= wide or py >= high:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": f"click: ({px}, {py}) is outside "
                                            f"the {wide}x{high} client area of "
                                            f"window {window.get('hwnd')}"})
                    px, py = area["x"] + px, area["y"] + py
                    over = _covering(rows, window, px, py)
                # older umagents drop the move for a negative coordinate and
                # click wherever the cursor is
                if (px, py) != (-1, -1) and min(px, py) < 0 \
                        and not await c.feature_version("input_version"):
                    return _j({"ok": False, "kind": "agent_version",
                               "error": f"click: this umagent cannot reach "
                                        f"({px}, {py}), left of or above the "
                                        f"primary monitor",
                               "hint": _REDEPLOY_UMAGENT})
                res = await c.input_click(
                    x=px, y=py,
                    button=str(button or "left"),
                    action=str(mode) if mode in (
                        "down", "up", "click") else "click",
                    modifiers=int(modifiers or 0),
                    click_count=int(click_count or 1),
                    force=bool(force),
                )
                env = {"ok": True,
                       "kind": "input_ack",
                       "action": "click",
                       "x": px, "y": py,
                       "button": str(button or "left"),
                       "click_count": int(click_count or 1)}
                return _j(await _input_ack(c, res, env, over))
            if action == "type":
                if not text:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "type: text= required"})
                res = await c.input_type(
                    text=str(text),
                    delay_ms=int(delay_ms or 0),
                    force=bool(force),
                )
                # the text can be a secret: only its length is echoed
                env = {"ok": True,
                       "kind": "input_ack",
                       "action": "type",
                       "chars": len(str(text)),
                       "delay_ms": int(delay_ms or 0)}
                return _j(await _input_ack(c, res, env))
            if action == "key":
                if not key:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "key: key= required"})
                res = await c.input_key(
                    key=str(key),
                    action="click",
                    repeat=int(repeat or 1),
                    force=bool(force),
                )
                env = {"ok": True,
                       "kind": "input_ack",
                       "action": "key",
                       "key": str(key),
                       "repeat": int(repeat or 1)}
                return _j(await _input_ack(c, res, env))
            if action == "scroll":
                hwnd_val = int(hwnd, 0) if hwnd else 0
                px, py = int(x), int(y)
                problem = ""
                if not (dx or dy):
                    problem = ("give dy= (wheel notches, >0 down) and/or dx= "
                               "(>0 right)")
                elif max(abs(int(dy)), abs(int(dx))) > _MAX_NOTCHES:
                    problem = (f"at most {_MAX_NOTCHES} notches per call; "
                               "for the end of a page send key='Ctrl+End'")
                elif hwnd_val and (px, py) != (-1, -1):
                    problem = "pass x,y or hwnd=, not both"
                elif (px == -1) != (py == -1):
                    problem = ("pass both x= and y=, or neither for the "
                               "current cursor position")
                if problem:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"scroll: {problem}"})
                # a new RPC: no older umagent has it, interactive or not
                if not await c.feature_version("input_version"):
                    return _j({"ok": False, "kind": "agent_version",
                               "error": "scroll: no umagent of this machine "
                                        "serves Input.Scroll (input_version 0)",
                               "hint": _REDEPLOY_UMAGENT})
                over = []
                if hwnd_val:
                    rows, window, failure = await _hwnd_window(c, hwnd_val)
                    if window is None:
                        return _j(failure)
                    r = window.get("rect") or {}
                    px = r.get("x", 0) + r.get("width", 0) // 2
                    py = r.get("y", 0) + r.get("height", 0) // 2
                    over = _covering(rows, window, px, py)
                res = await c.input_scroll(
                    x=px, y=py, dy=int(dy), dx=int(dx),
                    modifiers=int(modifiers or 0), force=bool(force))
                env = {"ok": True,
                       "kind": "input_ack",
                       "action": "scroll",
                       "x": px, "y": py, "dy": int(dy), "dx": int(dx)}
                return _j(await _input_ack(c, res, env, over))

            return _unknown_action("desktop_manage", action, _DESKTOP_ACTIONS_MASTER,
                                   _DESKTOP_ACTION_HELP_INTERNAL)

        return await _guard(ctx, "desktop_manage", action, args, run)

    # Expose the dispatcher so ``desktop_manage`` can forward through
    # the same body.
    global _DESKTOP_MANAGE_FN
    _DESKTOP_MANAGE_FN = desktop_manage
