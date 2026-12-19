"""Layer 3 paging helper + ``list_envelope`` composer.

Split out of ``_envelope.py`` (Phase 2b modular split). Holds
``apply_page_opts``, its ``_filter_rows`` / ``_project`` support, and the
``list_envelope`` convenience that composes paging + ``envelope_ok`` for
list-returning actions.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from .build import envelope_ok
from .opts import resolve_kind, resolve_limit


# The opaque ``next_cursor`` we emit is ``"offset:N"``. Decode it here so a
# caller can hand the echoed cursor straight back as ``cursor=...`` instead of
# having to parse the string into ``offset=N`` themselves (the field it is
# passed back through used to be silently ignored).
_CURSOR_RE = re.compile(r"^offset:(\d+)$")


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
    offset = max(0, int(offset)) or decode_cursor(cursor)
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
    over `str(row)`. Dict -> AND of {field: needle} where needle can be a
    plain value (equality) or a compiled regex."""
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
            else:
                needle = str(v).lower()
                preds.append(lambda r, k=k, n=needle: n in str(r.get(k, "")).lower())
        return [r for r in rows if all(p(r) for p in preds)]
    return rows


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
    warnings = [str(w) for w in (warnings or []) if w]
    warnings += unknown_fields_warning(rows, fields)
    warnings += empty_fields_warning(rows, fields)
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
    return envelope_ok(
        data,
        kind=resolve_kind(tool, action, kind),
        tool=tool, action=action,
        item_count=count,
        item_total=total,
        truncated=truncated,
        next_cursor=next_cursor,
        warnings=warnings,
    )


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
            "(the column is real; the rows have no value for it) — the "
            "compact row rendering omits empty values"]
