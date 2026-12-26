"""Layer 3 paging helper + ``list_envelope`` composer.

Split out of ``_envelope.py`` (Phase 2b modular split). Holds
``apply_page_opts``, its ``_filter_rows`` / ``_project`` support, and the
``list_envelope`` convenience that composes paging + ``envelope_ok`` for
list-returning actions.
"""
from __future__ import annotations

import difflib
import re
from typing import Any, Iterable

from .build import envelope_ok
from .opts import resolve_kind, resolve_limit

# The opaque ``next_cursor`` we emit is ``"offset:N"``. Decode it here so a
# caller can hand the echoed cursor straight back as ``cursor=...`` instead of
# having to parse the string into ``offset=N`` themselves (the field it is
# passed back through used to be silently ignored).
_CURSOR_RE = re.compile(r"^offset:(\d+)$")


def page_offset(offset: Any, cursor: str) -> int:
    """First row of the requested page. An explicit offset wins over a
    passed-back cursor, as in :func:`apply_page_opts`."""
    return max(0, int(offset or 0)) or decode_cursor(cursor)


def decode_cursor(cursor: str) -> int:
    """Return the offset encoded in a ``"offset:N"`` cursor, or 0 when the
    cursor is empty/unrecognized (treated as "start from the top")."""
    if not cursor:
        return 0
    m = _CURSOR_RE.match(str(cursor).strip())
    return int(m.group(1)) if m else 0


# ---------------------------------------------------------------------------
# Paging helper (Layer 3)
# ---------------------------------------------------------------------------

def apply_page_opts(
    rows: list,
    *,
    tool: str,
    action: str,
    limit: int = 0,
    offset: int = 0,
    cursor: str = "",
    fields: Iterable[str] = (),
    filter: Any = "",
    summary: bool = False,
    global_cap: int = 0,
    default_limit: int = 64,
) -> tuple[list, int, int, int, bool]:
    """Apply the shared paging + projection + filter contract to a row list.

    Returns (items, item_count, item_total, next_offset_or_zero, truncated).
    The caller wraps `items` into `data = {"items": items}` and lifts the
    counters into `summary` via envelope_ok(...).

    * `filter` is a substring match against a str(row) rendering when str,
      or a dict of `{field: value_or_regex}` predicates ANDed together.
    * `fields` projects each dict-row down to just those keys (identity
      when empty). Non-dict rows pass through.
    * `summary=True` returns [] items and only the counters — for callers
      that just want to know "how many are there?" without the payload.
    """
    total = len(rows)

    # 1. Filter.
    if filter:
        rows = _filter_rows(rows, filter)

    filtered_total = len(rows)

    # 2. Projection.
    fields_list = [f for f in fields if f]
    if fields_list:
        rows = [_project(r, fields_list) for r in rows]

    # 3. Summary short-circuit.
    if summary:
        return [], 0, filtered_total, 0, filtered_total > 0

    # 4. Slice. An explicit offset wins; otherwise fall back to the offset
    #    encoded in a passed-back cursor ("offset:N").
    offset = page_offset(offset, cursor)
    lim = resolve_limit(tool, action, limit,
                        default_limit=default_limit, global_cap=global_cap)
    end = offset + lim
    sliced = rows[offset:end]
    next_offset = end if end < filtered_total else 0
    return sliced, len(sliced), filtered_total, next_offset, next_offset > 0


def _looks_hex(needle: str) -> bool:
    """``0x…`` with at least one hex digit and nothing else."""
    if len(needle) < 3 or not needle.startswith("0x"):
        return False
    try:
        int(needle, 16)
    except ValueError:
        return False
    return True


def _hex_row_match(row: Any, needle: str) -> bool:
    """Substring match over ``str(row)`` PLUS the hex rendering of every
    integer field value. Rows are filtered while addresses are still
    decimal ints (hexify runs later), so ``filter='0x7ff6…'`` would
    otherwise never match ``start: 140699…``. A hex needle matches the
    ``0x…`` rendering of any int (substring), at any dict nesting depth
    of plain dicts/lists."""
    if needle in str(row).lower():
        return True

    def _walk(v: Any) -> bool:
        if isinstance(v, bool):
            return False
        if isinstance(v, int):
            return v >= 0 and needle in f"0x{v:x}"
        if isinstance(v, dict):
            return any(_walk(x) for x in v.values())
        if isinstance(v, (list, tuple)):
            return any(_walk(x) for x in v)
        return False

    return _walk(row)


def _filter_rows(rows: list, spec: Any) -> list:
    """Filter `rows` by a substring/predicate spec. Str -> substring match
    over `str(row)`. Dict -> AND of {field: needle}: a number equals the
    field, a compiled regex searches it, anything else is a substring of it."""
    if not spec:
        return rows
    if isinstance(spec, str):
        needle = spec.lower()
        if _looks_hex(needle):
            return [r for r in rows if _hex_row_match(r, needle)]
        return [r for r in rows if needle in str(r).lower()]
    if isinstance(spec, dict):
        import re as _re
        preds = []
        for k, v in spec.items():
            if isinstance(v, _re.Pattern):
                preds.append(lambda r, k=k, v=v: bool(v.search(str(r.get(k, "")))))
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                preds.append(lambda r, k=k, n=v: _is_number(r.get(k), n))
            else:
                needle = str(v).lower()
                preds.append(lambda r, k=k, n=needle: n in str(r.get(k, "")).lower())
        return [r for r in rows if all(p(r) for p in preds)]
    return rows


def _is_number(cell: Any, number: float) -> bool:
    """Whether a field is this number, written out or not: ``4``, ``'4'``,
    ``'0x4'``."""
    if isinstance(cell, str):
        try:
            cell = int(cell, 0)
        except ValueError:
            return cell == str(number)
    return cell == number


def _project(row: Any, fields: list[str]) -> Any:
    if not isinstance(row, dict):
        return row
    return {k: row[k] for k in fields if k in row}


def list_envelope(
    rows: list,
    *,
    tool: str,
    action: str,
    kind: str | None = None,
    limit: int = 0,
    offset: int = 0,
    cursor: str = "",
    fields: Iterable[str] = (),
    filter: Any = "",
    summary: bool = False,
    global_cap: int = 0,
    default_limit: int = 64,
    extras: dict | None = None,
    warnings: Iterable[str] = (),
    items_key: str = "items",
) -> dict:
    """Compose apply_page_opts + envelope_ok into a full envelope for
    a list-returning action. Every migrated list action returns:
        return _list_envelope(rows, tool="memory_manage", action="modules", ...)
    and inherits the uniform {data: {items: [...]}, summary: {item_count,
    item_total, truncated, next_cursor?}} shape automatically.

    ``warnings`` are the caller's own (e.g. a row selector this verb
    cannot honour); the field-projection warnings below are appended to
    them. A list action must never answer a request it silently ignored.

    ``items_key`` renames the payload list for a verb whose established
    response names it something else (``hits``, ``artifacts``).
    """
    fields = [f for f in (fields or ()) if f]
    warnings = [str(w) for w in (warnings or []) if w]
    warnings += unknown_fields_warning(rows, fields)
    warnings += empty_fields_warning(rows, fields)
    bad_filter = unknown_filter_warning(rows, filter)
    warnings += bad_filter
    items, count, total, next_offset, truncated = apply_page_opts(
        rows, tool=tool, action=action,
        limit=limit, offset=offset, cursor=cursor, fields=fields, filter=filter,
        summary=summary,
        global_cap=global_cap, default_limit=default_limit,
    )
    # ``items_key`` lets a verb with an established payload name
    # ("hits", "artifacts") move onto this envelope without either
    # breaking its callers or carrying the rows twice.
    data: dict[str, Any] = {items_key: items}
    if extras:
        data.update(extras)
    next_cursor = None
    if next_offset > 0:
        # Opaque cursor — we only encode `offset:N` for now, but future
        # spilled-list follow-up may replace it with a sha256 pointer.
        next_cursor = f"offset:{next_offset}"
    env = envelope_ok(
        data,
        kind=resolve_kind(tool, action, kind),
        tool=tool, action=action,
        item_count=count,
        item_total=total,
        truncated=truncated,
        next_cursor=next_cursor,
        warnings=warnings,
    )
    # Notes for ``finalize``, which removes the key. Coverage is set by the
    # caller after this returns, so it cannot be adjusted here.
    shaping: dict[str, Any] = {}
    if fields:
        shaping["projected"] = True
    if bad_filter:
        shaping["coverage_limit"] = "unknown_filter_key"
    if shaping:
        env["_shaping"] = shaping
    return env


def unknown_filter_warning(rows: list, spec: Any) -> list[str]:
    """A warning when a dict ``filter=`` names a key no row has. Such a
    predicate matches nothing, which reads as "there is no such row"
    (``{'name': ...}`` on rows keyed ``image_name``). Every row is checked,
    since a column may be left out where it is empty; no rows -> no warning.
    """
    if not isinstance(spec, dict) or not spec:
        return []
    keys: set[str] = set()
    for r in rows:
        if isinstance(r, dict):
            keys.update(r)
    unknown = [k for k in spec if k not in keys]
    if not keys or not unknown:
        return []
    near = [f"{k!r} -> {c!r}" for k in unknown
            if (c := _closest_column(str(k), keys))]
    hint = f" (closest: {', '.join(near)})" if near else ""
    return [f"filter= key(s) {unknown} are not on any row, so nothing can "
            f"match them{hint}; available: {sorted(keys)}"]


def _closest_column(name: str, keys: set[str]) -> str:
    """``name`` -> ``image_name``: a column containing the word first, else
    the nearest spelling."""
    low = name.lower()
    containing = sorted((k for k in keys if low and low in k.lower()),
                        key=lambda k: (len(k), k))
    if containing:
        return containing[0]
    near = difflib.get_close_matches(name, sorted(keys), n=1, cutoff=0.6)
    return near[0] if near else ""


def unknown_fields_warning(rows: list, fields: Iterable[str]) -> list[str]:
    """A warning when ``fields=`` names columns no row has.

    Projection silently drops unknown names, so ``fields=['pid','name']``
    on rows keyed ``image_name`` used to come back as just ``pid`` with no
    hint why. Checks the first 200 dict rows; no rows -> no warning."""
    wanted = [f for f in (fields or ()) if f]
    if not wanted:
        return []
    keys: set[str] = set()
    for r in rows[:200]:
        if isinstance(r, dict):
            keys.update(r.keys())
    if not keys:
        return []
    unknown = [f for f in wanted if f not in keys]
    if not unknown:
        return []
    return [f"fields= ignored unknown field(s) {unknown}; available: "
            f"{sorted(keys)}"]


def empty_fields_warning(rows: list, fields: Iterable[str]) -> list[str]:
    """A warning when ``fields=`` names a real column that is empty on
    every row.

    The compact renderer drops empty scalars from a row, so a requested
    column that happens to be blank everywhere comes back looking
    *dropped* — indistinguishable from "this tool ignored my field".
    Saying so costs one line and settles the question. Only fires when
    the caller asked for fields explicitly, and never for a field
    ``unknown_fields_warning`` already reported."""
    wanted = [f for f in (fields or ()) if f]
    if not wanted:
        return []
    dict_rows = [r for r in rows[:200] if isinstance(r, dict)]
    if not dict_rows:
        return []
    keys: set[str] = set()
    for r in dict_rows:
        keys.update(r.keys())
    def _invisible(v: Any) -> bool:
        # Exactly what _text_line_kv drops: empties and a False flag.
        # ``is False`` rather than ``in (…, False)`` so an honest 0
        # (stale=0, which the compact line DOES render) never counts.
        return v is False or v is None or v in ("", [], {})

    blank = [f for f in wanted if f in keys
             and all(_invisible(r.get(f)) for r in dict_rows)]
    if not blank:
        return []
    return [f"fields= {blank} exist but are empty on every returned row "
            "(the column is real; the rows have no value for it)"]
