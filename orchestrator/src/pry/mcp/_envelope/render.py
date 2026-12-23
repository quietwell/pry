"""Compact-by-default post-processors + text-line row renderers.

Split out of ``_envelope.py`` (Phase 2b modular split). Holds the
``_strip_mirror_keys`` / ``_collapse_flag_wrappers`` compaction passes,
the per-row ``_text_line_*`` renderers, the ``COMPACT_TRANSFORMS``
registry, and the ``_apply_compact_transform`` dispatcher.
"""
from __future__ import annotations

from typing import Any

# ---------------------------------------------------------------------------
# Compact-by-default post-processors
# ---------------------------------------------------------------------------

def _strip_mirror_keys(obj: Any, *, suffix: str) -> Any:
    """Drop every `<key><suffix>` sibling whose bare `<key>` also lives in
    the same dict. `suffix` is `"_int"` for hex mirrors or `"_decoded"` for
    enum siblings. Recurses into nested dicts and lists."""
    if isinstance(obj, dict):
        base_keys = {k for k in obj if not k.endswith(suffix)}
        return {
            k: _strip_mirror_keys(v, suffix=suffix)
            for k, v in obj.items()
            if not (k.endswith(suffix) and k[: -len(suffix)] in base_keys)
        }
    if isinstance(obj, list):
        return [_strip_mirror_keys(x, suffix=suffix) for x in obj]
    return obj


# Keys allowed inside a "flag wrapper" dict. If a dict's keys are a subset
# of this set and it contains "value", it collapses to the bare value.
_FLAG_WRAPPER_KEYS: frozenset[str] = frozenset({
    "value", "source", "note", "confidence", "raw",
})


def _collapse_flag_wrappers(obj: Any) -> Any:
    """Collapse `{value, source, note?, confidence?}` wrappers to the bare
    `value`. `target_manage host_info` and driver-absent status shapes wrap
    every posture bit as such a dict; the wrapper doubles response bytes
    for information the caller rarely uses. Recurses into nested containers.
    """
    if isinstance(obj, dict):
        keys = set(obj.keys())
        if "value" in keys and keys <= _FLAG_WRAPPER_KEYS:
            return obj["value"]
        return {k: _collapse_flag_wrappers(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_collapse_flag_wrappers(x) for x in obj]
    return obj


# ---------------------------------------------------------------------------
# A-2 · Compact text-line collapse (verbosity="compact")
# ---------------------------------------------------------------------------
#
# List-returning actions like ``memory_manage disasm`` / ``vad`` / ``handles`` /
# ``exports`` / ``imports`` / ``heaps`` produce per-row dicts that carry a
# lot of structure a human reader will scan-not-parse anyway. Collapsing
# each row to a single text line at ``verbosity="compact"`` cuts wire
# tokens ~55-70% on a full 64-row disasm and reads a lot better in a
# terminal, without losing information a caller who wanted it structured
# couldn't get back by not passing ``verbosity="compact"``.
#
# Registration is per-``(tool, action)``: a callable that receives the raw
# row list and returns a list of strings. The value in
# :data:`COMPACT_TRANSFORMS` is ``(source_key, callable)``: ``source_key``
# is the key inside ``data`` that holds the row list (``"items"`` for
# actions that go through :func:`list_envelope`, ``"entries"`` /
# ``"heaps"`` for actions that build their own envelope shape).

def _fmt_hex_or_int(v: Any, *, width: int = 0) -> str:
    """Render a value that may already be a hex string (``"0x1234"``) or a
    plain int. ``width`` right-justifies the resulting hex string."""
    if isinstance(v, str):
        s = v
    else:
        try:
            s = hex(int(v))
        except Exception:  # noqa: BLE001 - keep the row printable
            s = str(v)
    return s.rjust(width) if width else s


def _text_line_disasm(rows: list) -> list[str]:
    """``{addr|address, bytes, mnemonic, op_str, size, sym?}`` →
    ``"0x1234  90 90 90       nop"`` (address · bytes · mnemonic · op_str)."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        ea = r.get("address") or r.get("addr") or ""
        ea_s = _fmt_hex_or_int(ea, width=18)
        by = str(r.get("bytes") or "")
        mn = str(r.get("mnemonic") or "")
        op = str(r.get("op_str") or r.get("operands") or "")
        sym = str(r.get("sym") or "")
        line = f"{ea_s}  {by:<24}  {mn} {op}".rstrip()
        if sym:
            line += f"  ; {sym}"
        out.append(line)
    return out


def _text_line_handles(rows: list) -> list[str]:
    """``{handle, type_name, object, name}`` →
    ``"handle=0x8c  type=File  obj=0xffff…  path=..."`` (drops
    ``granted_access`` — callers who care re-run at verbosity="normal")."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        h = _fmt_hex_or_int(r.get("handle") or 0)
        obj = _fmt_hex_or_int(r.get("object") or 0)
        type_name = str(r.get("type_name") or "")
        name = str(r.get("name") or "")
        parts = [f"handle={h}", f"type={type_name}", f"obj={obj}"]
        if name:
            parts.append(f"path={name}")
        out.append("  ".join(parts))
    return out


def _decoded_or_hex(r: dict, key: str) -> str:
    """Prefer the ``<key>_decoded`` sibling; else decode the raw value;
    else fall back to hex. Keeps the compact line readable without a
    second lookup (``0x4`` -> ``PAGE_READWRITE``)."""
    dec = r.get(f"{key}_decoded")
    if dec:
        return str(dec)
    v = r.get(key)
    if v in (None, ""):
        return ""
    try:
        from .._decode_enums import decode_protect
        return decode_protect(v)
    except Exception:  # noqa: BLE001 - keep the row printable
        return _fmt_hex_or_int(v)


def _text_line_vad(rows: list) -> list[str]:
    """``{start, end, alloc_protect, vad_type, mem_type, commit_charge}`` →
    ``"0x1234-0x5678  alloc=PAGE_READWRITE  type=image(VadImageMap)  private  commit=4096"``.

    Legacy rows (``protect`` key, no ``mem_type``) still render, with the
    VadType decoded instead of the raw int."""
    from .._decode_enums import decode_vad_type
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        s = _fmt_hex_or_int(r.get("start") or 0)
        e = _fmt_hex_or_int(r.get("end") or 0)
        key = "alloc_protect" if "alloc_protect" in r else "protect"
        prot = _decoded_or_hex(r, key) or _fmt_hex_or_int(r.get(key) or 0)
        vt_raw = r.get("vad_type", 0)
        vt = r.get("vad_type_decoded") or decode_vad_type(vt_raw)
        mt = r.get("mem_type")
        tstr = f"{mt}({vt})" if mt else str(vt)
        parts = [f"{s}-{e}", f"alloc={prot}", f"type={tstr}"]
        if r.get("private") is True:
            parts.append("private")
        cc = r.get("commit_charge", 0)
        parts.append(f"commit={cc}")
        out.append("  ".join(parts))
    return out


def _text_line_regions(rows: list) -> list[str]:
    """Region rows → ``"0x…-0x…  prot=PAGE_EXECUTE_READ  alloc=…  COMMIT  image  file"``."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        s = _fmt_hex_or_int(r.get("base") or 0)
        e = _fmt_hex_or_int(r.get("end") or 0)
        parts = [f"{s}-{e}"]
        if "protect" in r:
            parts.append(f"prot={_decoded_or_hex(r, 'protect') or '-'}")
        parts.append(f"alloc={_decoded_or_hex(r, 'allocation_protect') or '-'}")
        if r.get("state_decoded"):
            parts.append(str(r["state_decoded"]).replace("MEM_", ""))
        if r.get("mem_type"):
            parts.append(str(r["mem_type"]))
        if r.get("mapped_file"):
            parts.append(str(r["mapped_file"]))
        out.append("  ".join(parts))
    return out


def _text_line_heaps(rows: list) -> list[str]:
    """``{handle, committed, allocated, flags}`` →
    ``"heap=0x…  committed=… allocated=… flags=0x…"``."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        handle = _fmt_hex_or_int(r.get("handle") or 0)
        flags = _fmt_hex_or_int(r.get("flags") or 0)
        out.append(f"heap={handle}  committed={r.get('committed', 0)}  "
                   f"allocated={r.get('allocated', 0)}  flags={flags}")
    return out


def _text_line_exports(rows: list) -> list[str]:
    """``{name, ordinal, rva, address, forwarder}`` →
    ``"0x…  ord=N  name  → forwarder"`` (forwarder only when set)."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        addr = _fmt_hex_or_int(r.get("address") or r.get("rva") or 0,
                               width=18)
        ordinal = r.get("ordinal", 0)
        name = str(r.get("name") or "")
        fwd = str(r.get("forwarder") or "")
        line = f"{addr}  ord={ordinal}  {name}"
        if fwd:
            line += f" → {fwd}"
        out.append(line)
    return out


def _text_line_imports(rows: list) -> list[str]:
    """``{dll, name, ordinal, iat_slot, resolved, resolved_module, hooked}``
    → ``"iat_slot=0x…  dll!name  → resolved  [HOOKED]"``."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        iat = _fmt_hex_or_int(r.get("iat_slot") or 0)
        dll = str(r.get("dll") or "")
        name = str(r.get("name") or "")
        ord_num = r.get("ordinal", 0)
        target = name if name else f"#{ord_num}"
        resolved = _fmt_hex_or_int(r.get("resolved") or 0)
        resolved_mod = str(r.get("resolved_module") or "")
        hooked = bool(r.get("hooked"))
        line = f"iat_slot={iat}  {dll}!{target}  → {resolved}"
        if resolved_mod:
            line += f" ({resolved_mod})"
        if hooked:
            line += "  [HOOKED]"
        out.append(line)
    return out


# Keys whose integer values read better as hex (addresses, handles, slots).
# Exact membership — substring matching would catch "value" via "va", etc.
_ADDR_KEYS: frozenset[str] = frozenset({
    "va", "start_va", "win32_start_va", "teb", "base", "base_address",
    "image_base", "address", "addr", "object", "handle", "start", "end",
    "rip", "rsp", "rbp", "ret", "ret_addr", "iat_slot", "resolved", "rva",
    "entry", "stack", "stack_ptr", "ptr", "dr6", "slot",
})


def _kv_scalar(k: str, v: Any) -> str | None:
    """One ``k=v`` token for a scalar, or ``None`` when the compact line
    omits it (empties, a False flag). Address-ish ints render as hex."""
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return str(k) if v else None
    leaf = k.rsplit(".", 1)[-1]
    if isinstance(v, int) and (leaf in _ADDR_KEYS or leaf.endswith("_hex")):
        return f"{k}={hex(v)}"
    return f"{k}={v}"


def _kv_tokens(k: str, v: Any) -> list[str]:
    """Tokens for one row field. Scalars → ``k=v``. A one-level dict
    (the thread include_* columns, small nested records) is flattened to
    ``k.sub=v`` — or ``k=!reason`` when it is an ``{error: reason}``
    sentinel — instead of being dropped: dropping it made opt-in columns
    vanish from the default rendering after one RPC per row was spent on
    them. A list of scalars → ``k=a|b|c``. Deeper nesting is still dropped
    (re-request at verbosity='full')."""
    if isinstance(v, dict):
        if not v:
            return []
        if "error" in v and isinstance(v.get("error"), str) and v["error"]:
            return [f"{k}=!{v['error']}"]
        out: list[str] = []
        for sk, sv in v.items():
            if isinstance(sv, (dict, list)):
                if isinstance(sv, list) and sv and all(
                        not isinstance(x, (dict, list)) for x in sv):
                    out.append(f"{k}.{sk}=" + "|".join(str(x) for x in sv))
                continue
            tok = _kv_scalar(f"{k}.{sk}", sv)
            if tok:
                out.append(tok)
        return out
    if isinstance(v, list):
        if v and all(not isinstance(x, (dict, list)) for x in v):
            return [f"{k}=" + "|".join(str(x) for x in v)]
        return []
    tok = _kv_scalar(k, v)
    return [tok] if tok else []


def _text_line_kv(rows: list) -> list[str]:
    """Generic row → ``"k=v k=v ..."`` renderer for list actions without a
    bespoke renderer. Lossless for scalar fields (every non-empty scalar is
    kept); one-level dict values flatten to ``k.sub=v`` (``k=!reason`` for
    an error sentinel) and scalar lists to ``k=a|b``; deeper nesting is
    dropped (re-request at verbosity="full"/"raw" to get it). Int values
    whose key names an address/handle render as hex. Booleans render as a
    bare flag name when true and are omitted when false. Much cheaper than
    a JSON row and scannable in a terminal."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        parts: list[str] = []
        for k, v in r.items():
            parts.extend(_kv_tokens(str(k), v))
        out.append(" ".join(parts))
    return out


# Keys the thread line prints itself (in a fixed order) — everything
# else on the row follows through the generic kv rendering.
_THREAD_LINE_OWN = frozenset({
    "tid", "pid", "state", "state_name", "wait_reason", "wait_reason_name",
    "base_priority", "start_va", "win32_start_va", "teb", "in_module",
    "module", "attributed_on",
    # the with_context register dump is ~20 keys per row: it stays a
    # verbosity='full' payload rather than bloating every line.
    "context_regs",
})


def _text_line_threads(rows: list) -> list[str]:
    """Thread row → ``tid=… pid=… state=Waiting wait=UserRequest(6) prio=8
    start=0x… w32=0x… [ntdll.dll] …include columns…``. The decoded names
    come from ``state_name`` / ``wait_reason_name`` (set by the thread
    handler); a bare number is printed when no name is known."""
    out: list[str] = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(str(r))
            continue
        parts: list[str] = []
        for k in ("tid", "pid"):
            if r.get(k) not in (None, ""):
                parts.append(f"{k}={r[k]}")
        if "state" in r or "state_name" in r:
            parts.append(f"state={r.get('state_name') or r.get('state')}")
        if "wait_reason" in r or "wait_reason_name" in r:
            num = r.get("wait_reason")
            nm = r.get("wait_reason_name")
            parts.append(f"wait={nm}({num})" if nm and str(nm) != str(num)
                         else f"wait={num}")
        if r.get("base_priority") not in (None, ""):
            parts.append(f"prio={r['base_priority']}")
        for k, lbl in (("start_va", "start"), ("win32_start_va", "w32"),
                       ("teb", "teb")):
            v = r.get(k)
            if v not in (None, "", 0, "0x0"):
                parts.append(f"{lbl}={_fmt_hex_or_int(v)}")
        if r.get("in_module") is True:
            parts.append(f"[{r.get('module') or 'in_module'}]")
        elif r.get("in_module") is False:
            parts.append("[no_module]")
        for k, v in r.items():
            if k in _THREAD_LINE_OWN:
                continue
            parts.extend(_kv_tokens(str(k), v))
        out.append(" ".join(parts))
    return out


# ``source_key`` is the ``data`` sub-key that holds the row list.
#   - ``"items"`` for actions that build via :func:`list_envelope`.
#   - ``"heaps"`` for the ``heaps`` legacy shape.
#   - ``"values"`` for ``reg_manage enum`` (``{subkeys, values}`` shape).
# NOTE: ``modules`` and ``obj_enum`` are intentionally absent — they feed the
# completion-retention hook (tools.common._retain_inventory_from_env), which
# reads dict rows after finalize, so collapsing them to strings would break
# argument completion.
COMPACT_TRANSFORMS: dict[tuple[str, str], tuple[str, Any]] = {
    ("memory_manage", "disasm"):  ("items",   _text_line_disasm),
    ("memory_manage", "handles"): ("items",   _text_line_handles),
    ("memory_manage", "vad"):     ("items",   _text_line_vad),
    ("memory_manage", "regions"): ("items",   _text_line_regions),
    ("memory_manage", "heaps"):   ("heaps",   _text_line_heaps),
    ("memory_manage", "heap_info"): ("items", _text_line_kv),
    ("memory_manage", "exports"): ("items",   _text_line_exports),
    ("memory_manage", "imports"): ("items",   _text_line_imports),
    # generic kv-collapse for the other high-volume list actions.
    ("memory_manage", "process_list"):     ("items",  _text_line_kv),
    ("memory_manage", "threads"):          ("items",  _text_line_threads),
    ("debug_manage", "threads"):    ("items",  _text_line_kv),
    ("debug_manage", "stacktrace"): ("items",  _text_line_kv),
    ("debug_manage", "regions"):    ("items",  _text_line_kv),
    # bp_manage has no verbosity param, so a caller could not opt back out to
    # structured rows — left uncollapsed (the list is small anyway).
    ("knowledge_manage", "list"):   ("items",  _text_line_kv),
    # search answers under its established `hits` key (see
    # paging.list_envelope's items_key), so that is what collapses.
    ("knowledge_manage", "search"): ("hits",   _text_line_kv),
    ("reg_manage", "enum"):         ("values", _text_line_kv),
}


def _apply_compact_transform(env: dict) -> None:
    """If ``env`` is registered in :data:`COMPACT_TRANSFORMS`, rewrite the
    row list under ``data[source_key]`` in place. No-op otherwise."""
    key = (env.get("tool"), env.get("action"))
    entry = COMPACT_TRANSFORMS.get(key)  # type: ignore[arg-type]
    if entry is None:
        return
    data = env.get("data")
    if not isinstance(data, dict):
        return
    source_key, fn = entry
    rows = data.get(source_key)
    if not isinstance(rows, list):
        return
    data[source_key] = fn(rows)
    if rows:
        # A caller that indexes rows by column must be able to tell.
        env.setdefault("summary", {})["row_format"] = "text"


# Verbs that build their rows under a name of their own. On the wire every
# list is ``data.items``, so a caller needs no per-verb knowledge to read
# one; a single-object ``get`` answers one row there, like a list would.
ROWS_KEY: dict[tuple[str, str], str] = {
    ("bp_manage", "list"): "breakpoints",
    ("debug_manage", "access_trace_list"): "jobs",
    ("desktop_manage", "displays"): "displays",
    ("emulate_manage", "list"): "sessions",
    ("event_manage", "etw_sessions"): "sessions",
    ("event_manage", "list"): "subscriptions",
    ("exec_manage", "shells"): "session_ids",
    ("file_manage", "follow_list"): "follows",
    ("file_manage", "list_dir"): "entries",
    ("knowledge_manage", "artifacts"): "artifacts",
    ("knowledge_manage", "search"): "hits",
    ("knowledge_manage", "list"): "hits",         # q= is served by search
    ("machines_manage", "list"): "machines",
    ("memory_manage", "watch_list"): "watches",
    ("process_manage", "kill"): "processes",
    ("process_manage", "resume"): "processes",
    ("process_manage", "suspend"): "processes",
    ("script_manage", "jobs"): "jobs",
    ("script_manage", "list"): "plugins",
    ("svc_manage", "get"): "item",
    ("target_manage", "list_peers"): "peers",
    ("target_manage", "recent_ops"): "ops",
    ("token_manage", "logon_sessions"): "sessions",
    ("token_manage", "well_known_sids"): "rows",
    ("trace_manage", "list"): "sessions",
    ("watchdog_manage", "list"): "watchdogs",
}


def rows_under_items(env: dict) -> None:
    """Move the rows of a :data:`ROWS_KEY` verb to ``data.items``. Leaves
    a spilled payload (its rows are in the artifact) alone."""
    key = ROWS_KEY.get((env.get("tool"), env.get("action")))  # type: ignore[arg-type]
    data = env.get("data")
    if key is None or not isinstance(data, dict) or "items" in data \
            or not isinstance(data.get(key), (list, dict)):
        return
    rows = data[key]
    env["data"] = {("items" if k == key else k):
                   ((rows if isinstance(rows, list) else [rows])
                    if k == key else v)
                   for k, v in data.items()}
