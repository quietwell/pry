"""Filter / summary helpers for memory_manage list-returning actions.

Each ``_<kind>_summary(rows)`` returns an aggregate dict and
``_apply_<kind>_filter(rows, filter_dict)`` applies the per-call
``filter=`` to narrow the row list before the summary is computed.
"""

from __future__ import annotations


def _modules_summary(rows: list[dict]) -> dict:
    by_signer: dict[str, int] = {}
    total_size = 0
    for r in rows:
        signer = str(r.get("signer") or r.get("path") or "unknown")
        by_signer[signer] = by_signer.get(signer, 0) + 1
        try:
            total_size += int(r.get("size", 0)) if not isinstance(r.get("size"), str) \
                          else int(r.get("size", "0"), 0)
        except Exception:
            pass
    return {"total": len(rows), "by_signer": by_signer, "total_size": total_size}


def _apply_modules_filter(rows: list[dict], f: dict) -> list[dict]:
    import fnmatch
    import re
    out = rows
    if f.get("name_regex"):
        pat = re.compile(f["name_regex"], re.I)
        out = [r for r in out if pat.search(str(r.get("name", "")))]
    if f.get("name_glob"):
        gl = str(f["name_glob"]).lower()
        out = [r for r in out
                if fnmatch.fnmatch(str(r.get("name", "")).lower(), gl)]
    if f.get("min_size"):
        min_size = int(f["min_size"])
        def _sz(r):
            s = r.get("size", 0)
            return int(s, 0) if isinstance(s, str) else int(s)
        out = [r for r in out if _sz(r) >= min_size]
    if f.get("path_contains"):
        s = str(f["path_contains"]).lower()
        out = [r for r in out if s in str(r.get("path", "")).lower()]
    return out


class FilterError(ValueError):
    """A dict ``filter=`` the verb cannot honour (unknown key / bad value).

    Handlers turn it into a ``bad_arg`` envelope: a list verb must never
    answer a filter it silently ignored."""


# Keys shared by the vad + regions dict filters (address / window selectors).
_WINDOW_KEYS = ("address", "start", "end", "range")

VAD_FILTER_KEYS: tuple[str, ...] = (
    "address", "start", "end", "range", "mem_type", "vad_type",
    "alloc_protect", "protect", "min_size",
)
REGION_FILTER_KEYS: tuple[str, ...] = (
    "address", "start", "end", "range", "mem_type", "type", "state",
    "protect", "alloc_protect", "min_size", "include_free",
    "include_reserve",
)


def _to_int(v, what: str = "value") -> int:
    if isinstance(v, bool):
        raise FilterError(f"filter {what}: expected an address/int, got {v!r}")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v.strip(), 0)
        except ValueError:
            pass
    raise FilterError(f"filter {what}: expected an address/int, got {v!r}")


def _row_extent(r: dict) -> tuple[int, int]:
    """(start, end) of a vad row (start/end) or region row (base/size)."""
    if "start" in r:
        s = r.get("start", 0)
        e = r.get("end", 0)
        s = int(s, 0) if isinstance(s, str) else int(s or 0)
        e = int(e, 0) if isinstance(e, str) else int(e or 0)
        return s, e
    b = r.get("base", 0)
    z = r.get("size", 0)
    b = int(b, 0) if isinstance(b, str) else int(b or 0)
    z = int(z, 0) if isinstance(z, str) else int(z or 0)
    return b, b + z


def _check_keys(f: dict, accepted: tuple[str, ...], verb: str) -> None:
    unknown = sorted(k for k in f if k not in accepted)
    if unknown:
        raise FilterError(
            f"{verb} filter: unknown key(s) {unknown}; accepted keys: "
            f"{list(accepted)}")


def _apply_window_filters(rows: list[dict], f: dict) -> list[dict]:
    """``address`` (row containing it) + ``start``/``end``/``range``
    (overlap) selectors shared by vad and regions."""
    out = rows
    if f.get("address") is not None:
        a = _to_int(f["address"], "address")
        out = [r for r in out
               if (lambda se: se[0] <= a < se[1])(_row_extent(r))]
    lo: int | None = None
    hi: int | None = None
    if f.get("range") is not None:
        rg = f["range"]
        if isinstance(rg, str):
            for sep in ("-", ",", ".."):
                if sep in rg[1:]:
                    parts = rg.split(sep, 1)
                    rg = [parts[0], parts[1]]
                    break
        if not isinstance(rg, (list, tuple)) or len(rg) != 2:
            raise FilterError("filter range: expected [lo, hi] (or 'lo-hi')")
        lo, hi = _to_int(rg[0], "range[0]"), _to_int(rg[1], "range[1]")
    if f.get("start") is not None:
        lo = _to_int(f["start"], "start")
    if f.get("end") is not None:
        hi = _to_int(f["end"], "end")
    if lo is not None or hi is not None:
        lo_v = lo if lo is not None else 0
        hi_v = hi if hi is not None else (1 << 64)
        out = [r for r in out
               if (lambda se: se[0] < hi_v and se[1] > lo_v)(_row_extent(r))]
    return out


def _protect_wanted(raw, want) -> bool:
    from ..._decode_enums import decode_protect
    wants = set(want) if isinstance(want, (list, tuple, set)) else {want}
    wants_upper = {str(x).upper() for x in wants}
    try:
        n = int(raw, 0) if isinstance(raw, str) else int(raw or 0)
    except (TypeError, ValueError):
        return False
    dec = decode_protect(n).upper()
    return (str(n) in wants_upper or hex(n).upper() in wants_upper
            or any(w in dec for w in wants_upper))


def _mem_type_wanted(row_label: str, want) -> bool:
    wants = {str(x).strip().lower() for x in
             (want if isinstance(want, (list, tuple, set)) else [want])}
    wants = {w[4:] if w.startswith("mem_") else w for w in wants}
    if row_label in wants:
        return True
    # a VadNone row from a driver without the PrivateMemory bit is either
    # private or mapped: never silently drop it for those labels.
    return row_label == "private_or_mapped" and bool(wants & {"private", "mapped"})


def _vad_type_wants(vt) -> set[int]:
    from ..._decode_enums import VAD_TYPES
    names = {n.lower(): i for i, n in VAD_TYPES.items()}
    for i, n in VAD_TYPES.items():
        names[n.lower()[3:]] = i  # "imagemap", "none", "awe", ...
    names["image"] = 2
    out: set[int] = set()
    for x in (vt if isinstance(vt, (list, tuple, set)) else [vt]):
        if isinstance(x, bool):
            raise FilterError(f"filter vad_type: bad value {x!r}")
        if isinstance(x, int):
            out.add(x)
            continue
        k = str(x).strip().lower()
        if k in names:
            out.add(names[k])
            continue
        try:
            out.add(int(k, 0))
        except ValueError:
            raise FilterError(
                f"filter vad_type: unknown value {x!r}; use an int or one of "
                f"{sorted(n for n in VAD_TYPES.values())} (a label like "
                "'image'; private/mapped are mem_type)") from None
    return out


def _vad_summary(rows: list[dict]) -> dict:
    from ..._decode_enums import decode_protect, decode_vad_type
    by_alloc_protect: dict[str, int] = {}
    by_vad_type: dict[str, int] = {}
    by_mem_type: dict[str, int] = {}
    total_commit = 0
    for r in rows:
        p = decode_protect(r.get("alloc_protect", r.get("protect", 0)))
        v = decode_vad_type(r.get("vad_type", 0))
        m = r.get("mem_type")
        if m is None:
            from ..._decode_enums import vad_mem_type
            m = vad_mem_type(r.get("vad_type", 0), r.get("private_memory"),
                             bool(r.get("ext_valid")))
        by_alloc_protect[p] = by_alloc_protect.get(p, 0) + 1
        by_vad_type[v] = by_vad_type.get(v, 0) + 1
        by_mem_type[m] = by_mem_type.get(m, 0) + 1
        try:
            total_commit += int(r.get("commit_charge", 0))
        except Exception:
            pass
    return {"total": len(rows), "by_mem_type": by_mem_type,
            "by_alloc_protect": by_alloc_protect,
            "by_vad_type": by_vad_type, "total_commit_charge": total_commit}


def _apply_vad_filter(rows: list[dict], f: dict) -> list[dict]:
    """Dict filter for ``memory_manage(action='vad')``.

    Keys: ``address`` (the VAD containing it), ``start``/``end``/``range``
    (overlap), ``mem_type`` (image|private|mapped, str or list),
    ``vad_type`` (int or label), ``alloc_protect``/``protect`` (raw int,
    hex or a decoded substring such as ``EXECUTE``), ``min_size``.
    Raises :class:`FilterError` on an unknown key or unusable value."""
    _check_keys(f, VAD_FILTER_KEYS, "vad")
    out = _apply_window_filters(rows, f)
    for key in ("alloc_protect", "protect"):
        if f.get(key):
            want = f[key]
            out = [r for r in out
                   if _protect_wanted(r.get("alloc_protect", r.get("protect", 0)), want)]
    if f.get("mem_type") is not None:
        want = f["mem_type"]
        out = [r for r in out if _mem_type_wanted(str(r.get("mem_type", "")), want)]
    if f.get("vad_type") is not None:
        wants = _vad_type_wants(f["vad_type"])
        out = [r for r in out if int(r.get("vad_type", 0)) in wants]
    if f.get("min_size"):
        min_size = _to_int(f["min_size"], "min_size")
        out = [r for r in out if (lambda se: se[1] - se[0])(_row_extent(r)) >= min_size]
    return out


_REGION_STATE_ALIASES = {
    "commit": 0x1000, "committed": 0x1000, "mem_commit": 0x1000,
    "reserve": 0x2000, "reserved": 0x2000, "mem_reserve": 0x2000,
    "free": 0x10000, "mem_free": 0x10000,
}


def _apply_region_filter(rows: list[dict], f: dict) -> list[dict]:
    """Dict filter for ``memory_manage(action='regions')``.

    Keys: ``address`` (containing region), ``start``/``end``/``range``
    (overlap), ``mem_type`` / ``type`` (image|private|mapped, or MEM_*
    names/ints), ``state`` (committed|reserve|free), ``protect`` (CURRENT
    protection: int, hex or decoded substring, e.g. ``EXECUTE``),
    ``alloc_protect``, ``min_size``; ``include_free`` / ``include_reserve``
    are request flags (accepted here, applied by the verb).
    Raises :class:`FilterError` on an unknown key or unusable value."""
    _check_keys(f, REGION_FILTER_KEYS, "regions")
    out = _apply_window_filters(rows, f)
    if f.get("protect"):
        want = f["protect"]
        out = [r for r in out if _protect_wanted(r.get("protect", 0), want)]
    if f.get("alloc_protect"):
        want = f["alloc_protect"]
        out = [r for r in out
               if _protect_wanted(r.get("allocation_protect", 0), want)]
    mt = f.get("mem_type", f.get("type"))
    if mt is not None:
        wants_raw = mt if isinstance(mt, (list, tuple, set)) else [mt]
        labels: set[str] = set()
        ints: set[int] = set()
        for x in wants_raw:
            if isinstance(x, int) and not isinstance(x, bool):
                ints.add(x)
                continue
            k = str(x).strip().lower()
            if k.startswith("mem_"):
                k = k[4:]
            if k in ("image", "private", "mapped"):
                labels.add(k)
            else:
                try:
                    ints.add(int(k, 0))
                except ValueError:
                    raise FilterError(
                        f"filter type: unknown value {x!r}; use image, "
                        "private, mapped (or MEM_* ints)") from None
        out = [r for r in out
               if str(r.get("mem_type", "")) in labels
               or int(_to_int(r.get("type", 0))) in ints]
    if f.get("state") is not None:
        wants_raw = f["state"] if isinstance(f["state"], (list, tuple, set)) else [f["state"]]
        st: set[int] = set()
        for x in wants_raw:
            if isinstance(x, int) and not isinstance(x, bool):
                st.add(x)
            elif str(x).strip().lower() in _REGION_STATE_ALIASES:
                st.add(_REGION_STATE_ALIASES[str(x).strip().lower()])
            else:
                raise FilterError(
                    f"filter state: unknown value {x!r}; use committed, "
                    "reserve or free")
        out = [r for r in out if _to_int(r.get("state", 0)) in st]
    if f.get("min_size"):
        min_size = _to_int(f["min_size"], "min_size")
        out = [r for r in out if (lambda se: se[1] - se[0])(_row_extent(r)) >= min_size]
    return out


def _handles_summary(rows: list[dict]) -> dict:
    by_type: dict[str, int] = {}
    for r in rows:
        t = str(r.get("type_name") or r.get("type") or "unknown")
        by_type[t] = by_type.get(t, 0) + 1
    return {"total": len(rows), "by_type": by_type}


def _apply_handles_filter(rows: list[dict], f: dict) -> list[dict]:
    import re
    out = rows
    if f.get("type_name"):
        want = f["type_name"]
        wants = {str(x).lower() for x in (want if isinstance(want, list) else [want])}
        out = [r for r in out if str(r.get("type_name", "")).lower() in wants]
    if f.get("name_regex"):
        pat = re.compile(f["name_regex"], re.I)
        out = [r for r in out if pat.search(str(r.get("name", "")))]
    if f.get("name_substring"):
        s = str(f["name_substring"]).lower()
        out = [r for r in out if s in str(r.get("name", "")).lower()]
    if f.get("granted_access_and"):
        mask = int(f["granted_access_and"])
        out = [r for r in out if (int(r.get("granted_access", 0)) & mask) == mask]
    return out


def _processes_summary(rows: list[dict]) -> dict:
    by_parent: dict[int, int] = {}
    for r in rows:
        pp = int(r.get("parent_pid", 0))
        by_parent[pp] = by_parent.get(pp, 0) + 1
    return {"total": len(rows), "by_parent": by_parent}


def _apply_processes_filter(rows: list[dict], f: dict) -> list[dict]:
    import re
    out = rows
    if f.get("image_regex"):
        pat = re.compile(f["image_regex"], re.I)
        out = [r for r in out if pat.search(str(r.get("image_name", "")))]
    if f.get("parent_pid") is not None:
        pp = int(f["parent_pid"])
        out = [r for r in out if int(r.get("parent_pid", 0)) == pp]
    if f.get("pid_range"):
        lo, hi = f["pid_range"]
        out = [r for r in out if int(lo) <= int(r.get("pid", 0)) <= int(hi)]
    return out


__all__ = [
    "_modules_summary",
    "_apply_modules_filter",
    "FilterError",
    "VAD_FILTER_KEYS",
    "REGION_FILTER_KEYS",
    "_vad_summary",
    "_apply_vad_filter",
    "_apply_region_filter",
    "_handles_summary",
    "_apply_handles_filter",
    "_processes_summary",
    "_apply_processes_filter",
]
