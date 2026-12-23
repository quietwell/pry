"""Engine-backed ``bin_manage`` actions — function recovery, CFG, xrefs,
call paths, driver-surface passes, audit, diff, pseudo.

Split from ``bin.py`` so the parse-only actions stay dependency-free and
this module can demand the codegen extra (capstone) on first use.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
import time
from collections import Counter, OrderedDict
from typing import Any

from .. import _coverage
from .common import (  # noqa: F401 — shared helpers the dispatcher uses
    _codegen_extra_err,
    _j,
    _list_envelope,
    _unknown_action,
)


def _jh(data):
    """Same extended-key hexify as bin.py — kept local so this module
    stays importable on its own."""
    from .._hex_addresses import HEX_ADDRESS_KEYS, HEX_SIZE_KEYS, hexify_dict
    from .bin import _BIN_ADDR_KEYS, _BIN_SIZE_KEYS
    return _j(hexify_dict(
        data,
        addr_keys=HEX_ADDRESS_KEYS | _BIN_ADDR_KEYS,
        size_keys=HEX_SIZE_KEYS | _BIN_SIZE_KEYS,
        add_int_mirror=True))


def _engine_view(_an, data: bytes, img, img_base: int):
    """Build the ImageView for engine work: PE image when parseable,
    blob wrapper otherwise.

    `img_base` is the *live* base for `source="memory"` (the parsed
    header keeps the linker's preferred base under KASLR) — passing it
    through makes every VA this view produces directly usable.
    """
    from ...analysis import engine as _eng
    if img is not None:
        return _eng.ImageView(img, base_va=img_base or 0)
    base = img_base or 0
    return _eng.wrap_blob(data, base_va=base)


def label_partial(out: dict, *, insns: int | None = None,
                  salvage: Any = None, also: Any = ()) -> dict:
    """Mark an answer that did not see everything it was asked about.

    A truncated inventory (*insns* = instructions decoded when the budget
    stopped it) and zero-filled holes in a live read (*salvage*) both make
    "not found" meaningless, so they become ``coverage.status='partial'``
    plus a warning. *also* adds further ``(limit, warning)`` pairs. Limits
    the answer already has are kept, and "unknown" stays unknown. A complete
    answer, or an error, is returned untouched.
    """
    found = list(also)
    if insns is not None:
        found.append((
            "instruction_budget",
            f"analysis is PARTIAL: the decoder stopped at its instruction "
            f"budget after {insns} instructions — missing functions, xrefs "
            "and edges are not evidence of absence; raise max_instructions="))
    if (salvage or {}).get("holes"):
        found.append((
            "memory_read_holes",
            f"{salvage.get('bytes_missing')} byte(s) of the source could not "
            "be read and were zero-filled — nothing in those ranges was "
            "looked at"))
    if found and out.get("ok") is not False:
        added = _coverage.coverage(
            "static-analysis", "partial", *[limit for limit, _ in found])
        own = out.get("coverage")
        out["coverage"] = _coverage.merge(own, added) if own else added
        out["warnings"] = [*(out.get("warnings") or []),
                           *[warning for _, warning in found]]
    return out


_ROP_ACTIONS = frozenset({"gadgets", "gadget_check", "chain_check"})

# Gadget indexes are expensive to build (full exec-region decode sweep)
# and cheap to keep — cache per (image sha256, base VA, max gadget bytes,
# scan budget) with a small FIFO cap. `refresh=true` rebuilds. Keyed on
# base VA because bad_bytes / VA-bearing rows differ per boot for
# source="memory"; on the build knobs because a budget-truncated index
# must not answer a later call that asked for a bigger budget.
_GADGET_CACHE: "OrderedDict[tuple[str, int, int, int], Any]" = OrderedDict()
_GADGET_CACHE_CAP = 8

# The same goes for the engine's whole-image analysis (function inventory
# + xref graph): every engine action needs it and rebuilding per call is
# seconds on a multi-MB driver. Cached per (sha256, base_va,
# budget); `refresh=true` bypasses. The dispatch now runs in a worker
# thread, so both caches share one lock.
_ANALYSIS_CACHE: "OrderedDict[tuple[str, int, int], Any]" = OrderedDict()
_ANALYSIS_CACHE_CAP = 4
# An analysis costs about 330 bytes per decoded instruction (ntoskrnl: 4.3
# million, 1.4 GB), so what is held is bounded by instructions as well as by
# entries, to about 2 GB. The newest result is kept whatever its size.
_ANALYSIS_CACHE_INSNS = 6_000_000
_CACHE_LOCK = threading.Lock()


def _sha(data: bytes, sha: str = "") -> str:
    """The caller's precomputed digest, else hash once here."""
    return sha or hashlib.sha256(data).hexdigest()


def live_id(data: bytes, view, where: str) -> str:
    """What the analysis of a module in a running target is cached by, given as
    ``sha=``. Its writable data differs with every read, so by all its bytes
    no analysis would ever be found again. A small module goes by its code and
    constants. Of a big one, pages of code come and go as well, and its
    background build is looked up a minute later: it goes by *where* it is
    (machine, process, name) and its header, until ``refresh=true``."""
    h = hashlib.sha256(f"{where}|{len(data)}|".encode())
    h.update(data[:0x1000])
    if view.img is None or not _is_big(view):
        for s in view.img.sections if view.img is not None else ():
            if not s.writable:
                h.update(view.read(view.base_va + s.va, max(s.vsize, s.raw_size)))
        if view.img is None:
            h.update(data)
    return "live:" + h.hexdigest()


def _is_big(view) -> bool:
    """Too much code to analyse within a call."""
    return sum(e - s for s, e in view.exec_ranges()) > _ENGINE_SYNC_MAX


def _cached_analysis(data: bytes, view, budget: int,
                     refresh: bool = False, sha: str = ""):
    """analyze_image() behind the sha/base/budget-keyed cache.
    Returns (analysis, from_cache). Callers MUST NOT mutate the result —
    it is shared across calls."""
    from ...analysis import engine as _eng
    sha = _sha(data, sha)
    key = (sha, view.base_va, int(budget))
    if not refresh:
        with _CACHE_LOCK:
            hit = _ANALYSIS_CACHE.get(key)
            if hit is not None:
                _ANALYSIS_CACHE.move_to_end(key)
                return hit, True
    analysis = _eng.analyze_image(view, budget=budget)
    _cache_put(key, analysis)
    return analysis, False


def _cache_put(key: tuple, analysis) -> None:
    """Cache *analysis* as the most recent one, then drop the older results
    that no longer fit: from the cache and from the finished jobs, which would
    otherwise keep them alive."""
    with _CACHE_LOCK:
        _ANALYSIS_CACHE[key] = analysis
        _ANALYSIS_CACHE.move_to_end(key)
        while len(_ANALYSIS_CACHE) > _ANALYSIS_CACHE_CAP:
            _ANALYSIS_CACHE.popitem(last=False)
        jobs = list(_AJOBS.values())
        # most recently used first; what only a job holds is older still
        newest = list(reversed(_ANALYSIS_CACHE.values())) + [
            j["analysis"] for j in reversed(jobs)
            if j.get("analysis") is not None]
        total = 0
        fits: dict[int, bool] = {}
        for a in newest:
            if id(a) in fits:
                continue
            fits[id(a)] = not fits or \
                total + a.insns_decoded <= _ANALYSIS_CACHE_INSNS
            if fits[id(a)]:
                total += a.insns_decoded
        for k, a in list(_ANALYSIS_CACHE.items()):
            if not fits[id(a)]:
                del _ANALYSIS_CACHE[k]
        for j in jobs:
            if not fits.get(id(j.get("analysis")), True):
                j["analysis"] = None


# ---------------------------------------------------------------------------
# Analysis jobs — background function-inventory builds (memory_manage scan_jobs
# shape). On a large image a cold analysis can outlive client-side MCP
# timeouts even though to_thread keeps the loop alive, so engine actions
# past _ENGINE_SYNC_MAX auto-kick a job instead of blocking: the caller polls
# analyze_status, then re-issues and hits the warm cache.
#
# The retry MUST land somewhere. ``_ANALYSIS_CACHE`` alone could not carry
# that promise: it is an LRU capped at _ANALYSIS_CACHE_CAP images, and the
# job registry kept only counters, matching a job solely while its status
# was "running". So once the entry aged out, every re-issue of the same
# call started a NEW job and returned the same "poll, then re-issue, it
# will hit the warm cache" hint — an unbounded re-queue with nothing ever
# served. Finished jobs now RETAIN their Analysis (the same object the
# cache holds, under the same size bound) and a repeat call re-primes the
# cache from it; when the result is genuinely gone the envelope says so with
# its own kind instead of quietly queueing again.
# ---------------------------------------------------------------------------

ENGINE_ACTIONS = frozenset({
    "funcs", "disasm_func", "xrefs", "paths", "callgraph", "cfg",
    "irp_surface", "ioctl_surface", "audit", "diff", "pseudo"})

# Exec bytes; bigger → background job. A cold build costs about 2 s per MB of
# code (ntdll, 1.4 MB: 3 s), so 4 MB still answers within one call.
_ENGINE_SYNC_MAX = 4 * 1024 * 1024

_AJOBS: "OrderedDict[str, dict]" = OrderedDict()
_AJOB_SEQ = [0]
_AJOB_CAP = 32

#: How many FINISHED jobs keep a strong reference to their Analysis.
#: Matched to the analysis cache so retention costs nothing beyond what
#: the cache already holds.
_AJOB_RETAIN = _ANALYSIS_CACHE_CAP


def _ajob_progress(job: dict) -> dict:
    eng = job.get("engine")
    r = getattr(eng, "result", None)
    return {"insns_decoded": getattr(r, "insns_decoded", 0)
                            or job.get("insns_decoded", 0),
            "functions": (len(r.functions) if r is not None
                          else job.get("functions", 0)),
            # The engine handle only exists while the task runs, so
            # reading the budget off it reported 0 both before the task
            # started and after it finished — a display artifact that
            # reads exactly like "no budget". The job record carries the
            # real figure.
            "budget": getattr(eng, "budget", 0) or job.get("budget", 0),
            "elapsed_s": round(
                (job.get("finished_ts") or time.time()) - job["started_ts"],
                1)}


def _finished_job_for(key: tuple) -> dict | None:
    """The most recent FINISHED job for *key* (ready or error), if any."""
    for job in reversed(_AJOBS.values()):
        if job["key"] == key and job["status"] != "running":
            return job
    return None


def _retain_analysis(job: dict) -> None:
    """Keep this job's Analysis reachable, dropping the oldest beyond
    :data:`_AJOB_RETAIN` so the registry can never outgrow the cache."""
    holders = [j for j in _AJOBS.values() if j.get("analysis") is not None]
    for old in holders[:max(0, len(holders) - _AJOB_RETAIN)]:
        if old is not job:
            old["analysis"] = None


def _prune_ajobs() -> None:
    """Trim the job registry to _AJOB_CAP, oldest FINISHED jobs first.
    A running job is never evicted — its caller still polls it and the
    task still writes into the record."""
    if len(_AJOBS) <= _AJOB_CAP:
        return
    for jid in [j for j, rec in _AJOBS.items() if rec["status"] != "running"]:
        if len(_AJOBS) <= _AJOB_CAP:
            break
        _AJOBS.pop(jid, None)


def start_or_join_analysis(data: bytes, view, budget: int,
                           origin: str, owner: str, *,
                           refresh: bool = False, sha: str = "") -> dict:
    """Start (or attach to) a background analyze_image() for this image.
    Returns the job record; {"status": "ready", "cached": True} when the
    analysis cache is already warm.

    ``refresh=True`` drops the inventory held for this image first, so
    nothing can answer from the old one while the rebuild is running; a
    rebuild already in flight is joined, not duplicated."""
    sha = _sha(data, sha)
    key = (sha, view.base_va, int(budget))
    if refresh:
        with _CACHE_LOCK:
            _ANALYSIS_CACHE.pop(key, None)
        for old in _AJOBS.values():
            if old["key"] == key:
                old["analysis"] = None
    else:
        with _CACHE_LOCK:
            if key in _ANALYSIS_CACHE:
                return {"status": "ready", "cached": True}
        # Cache aged out but a finished job still holds the result —
        # re-prime rather than rebuild.
        done = _finished_job_for(key)
        if done is not None and done.get("analysis") is not None:
            _cache_put(key, done["analysis"])
            return {"status": "ready", "cached": True,
                    "from_job": done["analyze_id"]}
    for job in _AJOBS.values():
        if job["key"] == key and job["status"] == "running":
            return job
    _AJOB_SEQ[0] += 1
    jid = f"a{_AJOB_SEQ[0]:04d}"
    job: dict[str, Any] = {
        "analyze_id": jid, "key": key, "kind": "engine",
        "status": "running", "origin": origin, "owner": owner,
        "budget": int(budget),
        "started_ts": time.time(), "finished_ts": None,
        "error": "", "task": None, "engine": None, "analysis": None}

    async def _run() -> None:
        from ...analysis import engine as _eng
        try:
            eng = _eng.Engine(view, budget=budget)
            job["engine"] = eng          # live progress handle
            analysis = await asyncio.to_thread(eng.analyze)
            job["status"] = "ready"
            job["functions"] = len(analysis.functions)
            job["insns_decoded"] = analysis.insns_decoded
            job["truncated"] = analysis.truncated
            # Keep the result reachable through the job so a re-issue
            # after a cache eviction serves instead of re-queueing.
            job["analysis"] = analysis
            _cache_put(key, analysis)
            _retain_analysis(job)
        except Exception as exc:  # noqa: BLE001 — surfaced via status
            job["status"] = "error"
            job["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            job["finished_ts"] = time.time()
            job["engine"] = None
            _prune_ajobs()

    _AJOBS[jid] = job
    _prune_ajobs()
    job["task"] = asyncio.create_task(_run(), name=f"pry-an-{jid}")
    return job


def maybe_start_job(action: str, data: bytes, img, img_base: int,
                    budget: int, origin: str, owner: str,
                    refresh: bool = False, sha: str = "") -> dict | None:
    """Gate for engine actions: ``None`` → run inline (small image or
    warm cache; ``refresh=true`` on a small image rebuilds inline); a dict
    envelope → job kicked, caller returns it.

    A SECOND background build for an image a finished job already covers
    is refused rather than queued silently: the envelope then carries
    ``kind='analysis_failed'`` (the earlier run errored) or
    ``kind='analysis_incomplete'`` (it finished but the result is no
    longer held), both naming the earlier job. Re-queueing is an explicit
    caller choice via ``refresh=true``.
    """
    view = _engine_view(None, data, img, img_base)
    exec_bytes = sum(e - s for s, e in view.exec_ranges())
    if exec_bytes <= _ENGINE_SYNC_MAX:
        return None
    sha = _sha(data, sha)
    key = (sha, view.base_va, int(budget))
    if not refresh:
        with _CACHE_LOCK:
            if key in _ANALYSIS_CACHE:
                return None      # warm — the inline call is instant
        # A rebuild in flight wins over an older finished job.
        rebuilding = any(j["key"] == key and j["status"] == "running"
                         for j in _AJOBS.values())
        done = None if rebuilding else _finished_job_for(key)
        if done is not None and done.get("analysis") is None:
            # A rebuild is the only way back to a result, but it must be
            # the caller's decision — the old code queued one every time
            # and answered with the same "re-issue, it will be warm"
            # hint, forever.
            if done["status"] == "error":
                return {"ok": False, "kind": "analysis_failed",
                        "error": f"analysis of {origin} failed: "
                                 f"{done.get('error') or 'unknown'}",
                        "analyze_id": done["analyze_id"],
                        "action": action, "exec_bytes": exec_bytes,
                        "hint": "fix the source, or retry ONE call with "
                                "refresh=true and then repeat it WITHOUT "
                                "refresh=true"}
            return {"ok": False, "kind": "analysis_incomplete",
                    "error": (f"analysis {done['analyze_id']} of {origin} "
                              "completed but its inventory is no longer "
                              "held (newer results replace it: at most "
                              f"{_ANALYSIS_CACHE_CAP} images and about "
                              f"{_ANALYSIS_CACHE_INSNS // 10 ** 6} million "
                              "instructions are cached), so "
                              f"{action} cannot be served from it"),
                    "analyze_id": done["analyze_id"],
                    "action": action, "exec_bytes": exec_bytes,
                    "previous_run": {
                        "functions": done.get("functions"),
                        "insns_decoded": done.get("insns_decoded"),
                        "truncated": done.get("truncated"),
                        "budget": done.get("budget"),
                        "finished_ts": done.get("finished_ts")},
                    "hint": ("rebuild with ONE call of "
                             f"bin_manage(action='{action}', …, "
                             "refresh=true), wait for analyze_status to say "
                             "ready, then repeat the call WITHOUT "
                             "refresh=true — it will NOT be queued "
                             "implicitly a second time")}
    job = start_or_join_analysis(data, view, budget, origin, owner,
                                 refresh=refresh, sha=sha)
    if job.get("status") == "ready":
        return None
    again = ("repeat this call WITHOUT refresh=true (with it, a finished "
             "rebuild is thrown away and another one starts)"
             if refresh else "re-issue this call")
    out = {"ok": True, "kind": "analysis_running",
           "analyze_id": job["analyze_id"], "status": job["status"],
           "action": action, "exec_bytes": exec_bytes,
           "origin": origin,
           "progress": _ajob_progress(job),
           "hint": ("function inventory is building in the background — "
                    "poll bin_manage(action='analyze_status', job_id="
                    f"'{job['analyze_id']}') until status='ready', then "
                    f"{again}; it will hit the warm cache and return "
                    "instantly" + (
                        "; later calls answer from this read of the live "
                        "module until one passes refresh=true"
                        if sha.startswith("live:") and not refresh else ""))}
    out["next"] = {"poll": {"tool": "bin_manage",
                            "action": "analyze_status",
                            "args": {"job_id": job["analyze_id"]}}}
    return out


def ajob_status(job_id: str, current: str) -> dict:
    job = _AJOBS.get(job_id)
    if job is None:
        return {"ok": False, "kind": "unknown_job",
                "error": f"analyze_id {job_id!r} not found",
                "hint": "bin_manage(action='analyze_list') to see jobs"}
    out = {"ok": True, "analyze_id": job_id, "status": job["status"],
           "progress": _ajob_progress(job),
           "origin": job["origin"], "owner": job["owner"],
           "foreign": job["owner"] != current,
           "started_ts": job["started_ts"],
           "finished_ts": job.get("finished_ts"),
           "functions": job.get("functions"),
           "insns_decoded": job.get("insns_decoded"),
           "truncated": job.get("truncated"),
           # status='ready' used to be the whole story, yet the result
           # could already be gone — the caller re-issued and got a
           # fresh job. Say plainly whether the inventory is still here.
           "result_held": job.get("analysis") is not None,
           "error": job.get("error") or ""}
    if job["status"] == "ready" and not out["result_held"]:
        out["hint"] = ("the inventory this job built is no longer held; "
                       "rebuild with one engine call carrying refresh=true, "
                       "then repeat that call WITHOUT refresh=true")
    elif job.get("truncated"):
        out["hint"] = (f"the decoder stopped at the {job.get('budget')} "
                       "instruction budget — the inventory is PARTIAL; "
                       "raise it with max_instructions=")
    return out


def ajob_list(current: str) -> dict:
    return {"ok": True, "jobs": [
        {"analyze_id": jid, "status": j["status"], "kind": j["kind"],
         "origin": j["origin"], "owner": j["owner"],
         "foreign": j["owner"] != current,
         "progress": _ajob_progress(j), "error": j.get("error") or ""}
        for jid, j in _AJOBS.items()]}


def dispatch(ctx: Any, _an, action: str, data: bytes, img,
             img_base: int, *, target: Any, func: Any,
             compare_path: str, reachability: str, max_functions: int,
             max_instructions: int, limit: int, offset: int,
             fields: Any, filter: Any, summary: bool,
             verbosity: str, ending: str = "", category: str = "",
             reg: str = "", bad_bytes: str = "", max_len: int = 0,
             max_gadget_bytes: int = 0, scan_budget: int = 0,
             unique: bool = False, refresh: bool = False,
             chain: Any = "", expected_json: str = "",
             salvage: Any = None, sha: str = "") -> str:
    from ...analysis import engine as _eng

    list_kw = dict(tool="bin_manage", action=action, limit=limit,
                   offset=offset, fields=fields or (), filter=filter,
                   summary=summary,
                   global_cap=ctx.cfg.mcp_max_items())

    view = _engine_view(_an, data, img, img_base)

    # Gadget passes need only the ImageView — running the recursive-
    # descent recovery first would burn the instruction budget for
    # nothing (and gadget rows come from unaligned decodes the engine
    # never visits).
    if action in _ROP_ACTIONS:
        return _rop_dispatch(
            ctx, view, action, data, img_base, list_kw=list_kw,
            target=target, chain=chain, expected_json=expected_json,
            ending=ending, category=category, reg=reg,
            bad_bytes=bad_bytes, max_len=max_len,
            max_gadget_bytes=max_gadget_bytes, scan_budget=scan_budget,
            unique=unique, refresh=refresh, salvage=salvage, sha=sha)

    try:
        analysis, analysis_cached = _cached_analysis(
            data, view,
            max_instructions or _eng.ANALYSIS_BUDGET,
            refresh=refresh, sha=sha)
    except _eng.AnalysisError as exc:
        return _j({"ok": False, "kind": exc.kind, "error": str(exc),
                   "hint": exc.hint})
    except Exception as exc:
        return _codegen_extra_err(exc)

    def _answer(out: dict, also: Any = ()) -> str:
        return _jh(label_partial(
            out, salvage=salvage, also=also,
            insns=analysis.insns_decoded if analysis.truncated else None))

    if action == "funcs":
        inv = sorted(analysis.functions.values(), key=lambda x: x.start)
        capped = inv[:max_functions] if max_functions > 0 else inv
        rows = [{
            "va": f.start, "name": f.name, "size": f.size,
            "blocks": len(f.blocks), "calls": len(f.calls),
            "xrefs_in": len(f.xrefs_in),
            **({} if f.origin in _LISTED else {"found_by": f.origin}),
        } for f in capped]
        extras = {"truncated": analysis.truncated,
                  "insns_decoded": analysis.insns_decoded,
                  "functions": len(inv), "cached": analysis_cached,
                  "found_by": dict(Counter(f.origin for f in inv)),
                  "code_reached": _code_reached(analysis)}
        if not view.pdata_starts:
            extras["note"] = _NO_PDATA
        if salvage:
            extras["salvage"] = salvage
        return _answer(
            _list_envelope(rows, kind="funcs", extras=extras, **list_kw),
            [("max_functions", f"only the first {len(capped)} of {len(inv)} "
              "functions are listed and searched by filter=: raise or leave "
              "out max_functions=")] if len(capped) < len(inv) else ())

    if action in _FAST_ACTIONS:
        fn = _resolve_func(analysis, view, func)
        if fn is not None:
            out = _show_function(action, analysis, view, fn)
            return _answer(out, also=_missing_cases(out))
        one = _decode_one(action, view, _fast_func_va(view, func),
                          other_starts=analysis.functions, salvage=salvage,
                          note="not in the function inventory: nothing in the "
                               "file refers to this address as a function. It "
                               "was decoded because you named it")
        return _j(_no_function(analysis, view, action, func)) if one is None \
            else _jh(one)

    if action == "xrefs":
        t = _resolve_target(analysis, view, target)
        if t is None:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": "xrefs: target= required (va, '0x…', "
                                "function name, or dll!api)"})
        rows = analysis.xrefs_to.get(t, [])
        return _answer(_list_envelope(rows, kind="xrefs",
                                      extras={"target": t}, **list_kw))

    if action == "paths":
        t = _resolve_target(analysis, view, target)
        if not isinstance(t, int):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": "paths: target must resolve to a function "
                                "address (name or va)"})
        chains = analysis.paths_to(t)
        rows = [{"chain": [f"0x{a:X}" for a in c],
                 "chain_named": [_label(view, analysis, a) for a in c],
                 "depth": len(c)} for c in chains]
        return _answer(_list_envelope(
            rows, kind="paths",
            extras={"target": t,
                    "target_name": _label(view, analysis, t),
                    "note": "indirect dispatch is outside this graph — "
                            "empty does not mean unreachable"},
            **list_kw))

    if action == "callgraph":
        rows = []
        for f in analysis.functions.values():
            callees = sorted(
                c if isinstance(c, str) else f"0x{c:X}"
                for c in f.calls)
            rows.append({"va": f.start, "name": f.name,
                         "callees": callees,
                         "callee_count": len(callees)})
        return _answer(_list_envelope(rows, kind="callgraph", **list_kw))

    if action == "irp_surface":
        from ...analysis import driver as _drv
        return _answer(_drv.driver_surface(view, analysis))

    if action == "ioctl_surface":
        from ...analysis import driver as _drv
        return _answer(_drv.ioctl_surface(view, analysis))

    if action == "audit":
        from ...analysis import audit as _audit
        if reachability not in ("", "confirmed", "confirmed_direct"):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"audit: unknown reachability="
                                f"{reachability!r}",
                       "hint": "reachability='confirmed' keeps the "
                               "confirmed_direct findings, leave it empty "
                               "for all of them"})
        return _answer(_audit.audit(analysis, view,
                                    reachable_only=bool(reachability)))

    if action == "diff":
        return _diff(ctx, _an, data, img, compare_path,
                     list_kw=list_kw, sha=sha, salvage=salvage)

    if action == "pseudo":
        from ...analysis import pseudo as _ps
        fn = _resolve_func(analysis, view, func)
        if fn is None:
            return _j(_no_function(analysis, view, "pseudo", func))
        return _answer(_ps.pseudo(view, analysis, fn))

    return _unknown_action("bin_manage", action,
                           ["funcs", "disasm_func", "cfg", "xrefs",
                            "paths", "callgraph", "irp_surface",
                            "ioctl_surface", "audit", "diff", "pseudo"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _label(view, analysis, va: int) -> str:
    nm = view.name_for(va)
    if nm:
        return nm
    fn = analysis.functions.get(va)
    return fn.name if fn else f"sub_{va:X}"


def _as_va(view, va: int) -> int:
    """A number below the image size is an RVA, not a VA."""
    img = getattr(view, "img", None)
    size = int(getattr(img, "size_of_image", 0) or 0)
    base = int(getattr(view, "base_va", 0) or 0)
    return va + base if va and size and base and va < size else va


def _resolve_target(analysis, view, target: Any):
    """Resolve a target selector: int va, '0x…' str (either may be an
    RVA), function name, or 'dll!api' import name → int va or the name
    string."""
    if target is None or target == "":
        return None
    if isinstance(target, int):
        return _as_va(view, target)
    t = str(target).strip()
    try:
        return _as_va(view, int(t, 0))
    except ValueError:
        pass
    # name → function start, or an import-slot name used as xref key
    for va, nm in view.names.items():
        if nm == t:
            return va
    for f in analysis.functions.values():
        if f.name == t:
            return f.start
    for slot, nm in view.iat_slots.items():
        if nm == t or nm.split("!", 1)[-1] == t:
            return nm
    return t


#: origins that go without saying in a ``funcs`` row: the file lists it
_LISTED = frozenset({"pdata", "export", "entry"})

_NO_PDATA = ("this image has no .pdata (32-bit files never do): functions "
             "come from its own tables, from calls and from pointers, so one "
             "that nothing refers to is not listed")


def _code_reached(analysis) -> str:
    """How much of the executable sections the functions cover. The rest is
    padding, data kept between the code, and code nothing refers to."""
    total = analysis.code_bytes
    return (f"{100 * analysis.reached_bytes // max(total, 1)}% of "
            f"{(total + 1023) // 1024} KB")


def _no_function(analysis, view, action: str, func: Any) -> dict:
    """The honest refusal when a function selector misses.

    "not found" is only true when the recovery covered the address. It ends
    at the instruction budget, and without an exception directory (every
    pe32/x86 image) it cannot know a function nothing refers to. Say which
    case this is, and name the verb that answers the question anyway.
    """
    if analysis.truncated:
        return {"ok": False, "kind": "analysis_incomplete",
                "error": (f"{action}: {func!r} is not in the function "
                          "inventory, and that inventory is TRUNCATED "
                          f"({analysis.insns_decoded} instructions "
                          f"decoded, {len(analysis.functions)} "
                          "functions) — absence here is not evidence"),
                "truncated": True,
                "insns_decoded": analysis.insns_decoded,
                "functions": len(analysis.functions),
                "hint": ("raise the decode budget with "
                         f"bin_manage(action='{action}', …, "
                         "max_instructions=<N>) — the new budget builds its "
                         "own inventory, so keep passing the same N")}
    out = {"ok": False, "kind": "func_not_found",
           "error": f"{action}: no function for {func!r}",
           "functions": len(analysis.functions),
           "code_reached": _code_reached(analysis),
           "hint": "bin_manage(action='funcs') to list"}
    if not view.pdata_starts:
        out["coverage_note"] = (
            f"{_NO_PDATA}. bin_manage(action='pattern_scan', pattern=…) "
            "finds one by its bytes")
    return out


def _resolve_func(analysis, view, func: Any):
    if func is None or func == "":
        return None
    if isinstance(func, int):
        va = func
    else:
        s = str(func).strip()
        try:
            va = int(s, 0)
        except ValueError:
            va = 0
            for st, nm in view.names.items():
                if nm == s:
                    va = st
                    break
            if not va:
                for f in analysis.functions.values():
                    if f.name == s:
                        return f
    va = _as_va(view, va)
    if not va:
        return None
    fn = analysis.functions.get(va)
    if fn is not None:
        return fn
    return analysis.function_at(va)


#: actions the single-function fast path can serve without an inventory
_FAST_ACTIONS = frozenset({"disasm_func", "cfg"})


def _fast_func_va(view, func: Any) -> int:
    """Resolve ``func`` to a VA WITHOUT a function inventory: an int / hex
    string (an RVA when it is below the image size), or an export/PDB
    name from the view. 0 = cannot resolve here."""
    if func is None or func == "":
        return 0
    if isinstance(func, int):
        va = func
    else:
        s = str(func).strip()
        try:
            va = int(s, 0)
        except ValueError:
            for st, nm in view.names.items():
                if nm == s:
                    return st
            return 0
    va = _as_va(view, va)
    return va if view.is_exec(va) else 0


def single_function_fast_path(action: str, data: bytes, img, img_base: int,
                              func: Any, budget: int, *, refresh: bool,
                              sha: str = "", live: bool = False,
                              salvage: Any = None) -> dict | None:
    """``disasm_func`` / ``cfg`` on a big image with a cold cache: recover
    just the one function (``Engine.recover_function`` — no image-wide
    sweep, the starts the file names bound the walk as tail calls) instead of
    queueing a whole-image inventory job and answering ``analysis_running``.

    Returns the rendered response dict, or ``None`` to fall through to the
    normal path (small image, warm cache, ``refresh=true``, an
    unresolvable name, or a non-exec address)."""
    if action not in _FAST_ACTIONS or refresh:
        return None
    from ...analysis import starts
    view = _engine_view(None, data, img, img_base)
    if not _is_big(view):
        return None
    key = (_sha(data, sha), view.base_va, int(budget))
    with _CACHE_LOCK:
        if key in _ANALYSIS_CACHE:
            return None                  # warm — the full path is instant
    return _decode_one(
        action, view, _fast_func_va(view, func), budget=int(budget or 0),
        other_starts=[va for va, _origin in starts.named(view, ())],
        salvage=salvage, note=(
            "single-function mode: only this function was decoded (no "
            "image-wide inventory) — call targets are named from exports/"
            "PDB only and there are no inbound xrefs; " + (
                "a big live module is always read like this, to show the code "
                "as it is now: funcs and xrefs answer from the full inventory"
                if live else
                "bin_manage(action='analyze', …) builds the full inventory")))


def _decode_one(action: str, view, va: int, *, other_starts, note: str,
                salvage: Any, budget: int = 0) -> dict | None:
    """``disasm_func`` / ``cfg`` of the code at *va* without an inventory;
    None when it is no code."""
    from ...analysis import engine as _eng
    if not va or view.read(va, 2) in (b"", b"\0\0", b"\xcc\xcc"):
        return None
    eng = _eng.Engine(view, budget=min(budget or 200_000, 200_000))
    fn = eng.recover_function(va, other_starts=other_starts)
    if not fn.blocks:
        return None
    out = {**_show_function(action, eng.result, view, fn),
           "ok": True, "kind": action, "mode": "single_function",
           "truncated": eng.result.truncated, "note": note}
    return label_partial(
        out, salvage=salvage, also=_missing_cases(out),
        insns=eng.result.insns_decoded if eng.result.truncated else None)


def _show_function(action: str, analysis, view, fn) -> dict:
    """What ``disasm_func`` or ``cfg`` says about *fn*."""
    if action == "disasm_func":
        return _render_function(analysis, view, fn)
    return {"function": fn.name, "start": fn.start,
            "nodes": [f"0x{a:X}" for a in sorted(fn.blocks)],
            "edges": [{"from": b.start, "to": dst, "kind": kind}
                      for b in fn.blocks.values() for dst, kind in b.edges
                      if isinstance(dst, int) and dst in fn.blocks],
            **_indirect_jumps(analysis, fn)}


def _missing_cases(out: dict) -> list[tuple[str, str]]:
    """The ``label_partial`` pair for switches ``cfg`` could not follow."""
    at = [j["jump"] for j in out.get("unresolved_jumps", ())
          if j["reason"] != "not_a_table"]
    return [("switch_not_followed",
             f"the switch at {', '.join(at[:8])} could not be followed: its "
             "cases can be missing from nodes and edges")] if at else []


def _indirect_jumps(analysis, fn) -> dict:
    """What ``cfg`` says about indirect jumps: the switches followed, and the
    jumps that were not, with why."""
    out: dict = {}
    if fn.switches:
        out["switches"] = [{
            "jump": f"0x{s.jump:X}", "table": f"0x{s.table:X}",
            "default": None if s.default is None else f"0x{s.default:X}",
            "cases": [{"slots" if s.first is None else "values": values,
                       "to": f"0x{target:X}"}
                      for values, target in s.cases()],
        } for s in fn.switches]
    why = analysis.unresolved.get(fn.start, {})
    jumps = sorted({b.insns[-1].addr for b in fn.blocks.values()
                    for _dst, kind in b.edges if kind == "jump_indirect"})
    if jumps:
        out["unresolved_jumps"] = [
            {"jump": f"0x{a:X}", "reason": why.get(a, "not_a_table")}
            for a in jumps]
    return out


def _render_function(analysis, view, fn) -> dict:
    """Function-bounded labeled listing — the `disasm_func` output shape."""
    lines = []
    labels = {}
    for b in fn.blocks.values():
        for dst, kind in b.edges:
            if kind in ("jump", "fallthrough") and isinstance(dst, int) \
                    and dst in fn.blocks:
                labels[dst] = f"loc_{dst:X}"
    for bstart in sorted(fn.blocks):
        b = fn.blocks[bstart]
        if bstart in labels:
            lines.append({"label": labels[bstart], "va": bstart})
        for ins in b.insns:
            row = {"va": ins.addr, "bytes": "", "text": f"{ins.mnemonic} {ins.op_str}".strip()}
            tgt = ins.imm()
            op = ins.mnemonic.rsplit(" ", 1)[-1]    # without "bnd"
            if tgt is not None and (op == "call" or op.startswith("j")):
                if isinstance(tgt, int) and tgt in labels:
                    row["text"] = f"{ins.mnemonic} {labels[tgt]}"
                elif isinstance(tgt, int):
                    nm = view.name_for(tgt)
                    if nm:
                        row["text"] = f"{ins.mnemonic} {nm}"
                    elif tgt in analysis.functions \
                            and analysis.functions[tgt].name:
                        row["text"] = f"{ins.mnemonic} {analysis.functions[tgt].name}"
                    else:
                        # unnamed target (single-function mode registers
                        # .pdata starts as nameless placeholders): print
                        # the address, never an empty operand
                        row["text"] = f"{ins.mnemonic} 0x{tgt:X}"
            xr = analysis.xrefs_to.get(ins.addr)
            if xr:
                row["xrefs"] = xr
            lines.append(row)
    return {"function": fn.name, "start": fn.start, "end": fn.end,
            "size": fn.size, "blocks": len(fn.blocks),
            "lines": lines}


def _diff(ctx, _an, data: bytes, img, compare_path: str, *,
          list_kw: dict, sha: str = "", salvage: Any = None) -> str:
    """Function-level diff vs compare_path via normalized body hashes."""
    from ...analysis import engine as _eng
    from ...analysis import pe as _pe

    if not compare_path:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "diff: compare_path= required",
                   "hint": "path to the reference binary under artifacts/"})
    from .._artifacts import resolve_artifact_path
    p = resolve_artifact_path(ctx.cfg, compare_path)
    if p is None:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "diff: compare_path outside artifacts_dir"})
    try:
        other_data = p.read_bytes()
    except OSError as exc:
        return _j({"ok": False, "kind": "file_not_found",
                   "error": f"diff: {exc}"})
    other_img = _maybe_parse(_pe, other_data)
    rows = []
    if img is None or other_img is None:
        return _j({"ok": False, "kind": "bad_magic",
                   "error": "diff: both inputs must parse as PE"})
    a, _ = _cached_analysis(data, _eng.ImageView(img),
                            _eng.ANALYSIS_BUDGET, sha=sha)
    b, _ = _cached_analysis(other_data, _eng.ImageView(other_img),
                            _eng.ANALYSIS_BUDGET)
    a_hashes = {}
    for va, f in a.functions.items():
        a_hashes.setdefault(_eng.body_hash(f), []).append(f.start - img.image_base)
    b_hashes = {}
    for va, f in b.functions.items():
        b_hashes.setdefault(_eng.body_hash(f), []).append(
            f.start - other_img.image_base)
    for h, starts in a_hashes.items():
        if h not in b_hashes:
            for s in starts:
                rows.append({"side": "only_in_left", "rva": s,
                             "body_hash": h[:16]})
    for h, starts in b_hashes.items():
        if h not in a_hashes:
            for s in starts:
                rows.append({"side": "only_in_right", "rva": s,
                             "body_hash": h[:16]})
    common = len(set(a_hashes) & set(b_hashes))
    cut = [x.insns_decoded for x in (a, b) if x.truncated]
    return _jh(label_partial(_list_envelope(
        rows, kind="diff",
        extras={"identical_functions": common,
                "changed_functions": len(rows),
                "left_functions": len(a.functions),
                "right_functions": len(b.functions)},
        **list_kw), salvage=salvage, insns=min(cut) if cut else None))


def _maybe_parse(_pe, data: bytes):
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    for lay in ("file", "image"):
        try:
            return _pe.parse(data, layout=lay)
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# Gadget actions — rp++-style scan + Unicorn validation.
# ---------------------------------------------------------------------------

def _coerce_va(value: Any, what: str = "target") -> int:
    """int / '0x…' hex string → VA. Raises ValueError otherwise."""
    if isinstance(value, bool) or value is None or value == "":
        raise ValueError(f"{what}: expected a VA (int or '0x…' hex)")
    if isinstance(value, int):
        return value
    s = str(value).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 0)
    except ValueError as exc:
        raise ValueError(
            f"{what}: {value!r} is not an int or '0x…' hex VA "
            "(module+offset is not supported here — pass the full VA)"
        ) from exc


def _parse_chain(chain: Any) -> list[int]:
    """chain= accepts a JSON list string, a Python list, or csv/space
    separated hex. Entries are raw stack qwords (gadget VAs and data
    values interleaved)."""
    if chain is None or chain == "":
        raise ValueError("chain_check: chain= is required "
                         "(e.g. '[\"0x…\", 0x4141, \"0x…\"]')")
    if isinstance(chain, str):
        s = chain.strip()
        items: list = []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    items = parsed
            except ValueError:
                pass  # JSON with bare 0x… literals — token fallback
        if not items:
            # Tolerant tokenization: strip brackets/quotes, split on
            # commas/whitespace. Handles csv, "0x… 0x…", and
            # `[0x140001000, "0x4141"]` (not valid JSON).
            body = s[1:-1] if s.startswith("[") and s.endswith("]") else s
            items = [p.strip().strip('"').strip("'")
                     for p in re.split(r"[,\s]+", body)]
            items = [p for p in items if p]
    elif isinstance(chain, (list, tuple)):
        items = list(chain)
    else:
        raise ValueError(f"chain_check: chain= has unsupported type "
                         f"{type(chain).__name__}")
    out: list[int] = []
    for it in items:
        if isinstance(it, bool):
            raise ValueError("chain_check: bool is not a chain entry")
        if isinstance(it, int):
            out.append(it)
            continue
        t = str(it).strip()
        try:
            out.append(int(t, 16) if t.lower().startswith("0x")
                       else int(t, 0))
        except ValueError as exc:
            raise ValueError(
                f"chain_check: {it!r} is not an int/hex qword") from exc
    if not out:
        raise ValueError("chain_check: chain= resolved to zero entries")
    return out


def _parse_expected(spec: str) -> dict | None:
    """expected_json: {"regs": {"rax": "0x…"}, "rsp_delta": N}."""
    if not spec:
        return None
    try:
        obj = json.loads(spec)
    except ValueError as exc:
        raise ValueError(f"expected_json: not valid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("expected_json: expected a JSON object")
    out: dict[str, Any] = {}
    regs = obj.get("regs")
    if regs is not None:
        if not isinstance(regs, dict):
            raise ValueError('expected_json: "regs" must be an object')
        parsed_regs: dict[str, int] = {}
        for k, v in regs.items():
            try:
                parsed_regs[str(k).strip().lower()] = (
                    int(v, 0) if isinstance(v, str) else int(v))
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"expected_json: regs.{k} = {v!r} is not an "
                    "int/hex value") from exc
        out["regs"] = parsed_regs
    if "rsp_delta" in obj:
        try:
            out["rsp_delta"] = int(obj["rsp_delta"])
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "expected_json: rsp_delta must be an integer") from exc
    return out or None


def _rop_dispatch(ctx: Any, view, action: str, data: bytes,
                  img_base: int, *, list_kw: dict, target: Any,
                  chain: Any, expected_json: str, ending: str,
                  category: str, reg: str, bad_bytes: str, max_len: int,
                  max_gadget_bytes: int, scan_budget: int, unique: bool,
                  refresh: bool, salvage: Any = None, sha: str = "") -> str:
    from ...analysis import rop as _rop

    if action == "gadgets":
        try:
            bad = _rop.parse_bad_bytes(bad_bytes)
            _rop.ending_selector(ending)  # validate before the scan
        except ValueError as exc:
            return _j({"ok": False, "kind": "bad_arg", "error": str(exc)})
        sha = _sha(data, sha)
        eff_max_bytes = int(max_gadget_bytes or _rop.DEFAULT_MAX_BYTES)
        eff_budget = int(scan_budget or _rop.DEFAULT_BUDGET)
        key = (sha, view.base_va, eff_max_bytes, eff_budget)
        with _CACHE_LOCK:
            idx = None if refresh else _GADGET_CACHE.get(key)
        cached = idx is not None
        if idx is None:
            try:
                # Always build the full index — it is cached and shared,
                # so an ending-restricted build would poison later
                # queries. Filtering happens at query time.
                idx = _rop.build_index(
                    view, max_bytes=eff_max_bytes, budget=eff_budget)
            except Exception as exc:
                return _codegen_extra_err(exc)
            with _CACHE_LOCK:
                _GADGET_CACHE[key] = idx
                while len(_GADGET_CACHE) > _GADGET_CACHE_CAP:
                    _GADGET_CACHE.popitem(last=False)
        try:
            rows = _rop.query(idx, ending=ending, category=category,
                              reg=reg, bad_bytes=bad, max_len=max_len,
                              unique=unique)
        except ValueError as exc:
            return _j({"ok": False, "kind": "bad_arg", "error": str(exc)})
        extras: dict[str, Any] = {
            "image_sha256": sha,
            "base_va": view.base_va,
            "ranges": [{"label": lbl, "start": s, "end": e}
                       for s, e, lbl in idx.ranges],
            "bytes_scanned": idx.bytes_scanned,
            "terminators": idx.terminators,
            "decode_attempts": idx.decode_attempts,
            "scan_s": idx.scan_s,
            "gadgets_indexed": len(idx.gadgets),
            "truncated": idx.truncated,
            "cached": cached,
        }
        if idx.truncated:
            extras["hint"] = ("scan budget exhausted — raise scan_budget "
                              "or narrow the source (module= / "
                              "address=+size=)")
        if salvage:
            extras["salvage"] = salvage
        cut = ([("scan_budget",
                 "gadget scan is PARTIAL: the scan budget ran out before "
                 "the exec ranges did — raise scan_budget=")]
               if idx.truncated else [])
        return _jh(label_partial(
            _list_envelope(rows, kind="gadgets", extras=extras,
                           default_limit=100, **list_kw),
            salvage=salvage, also=cut))

    # gadget_check / chain_check — private Unicorn validation.
    from ...analysis import rop_emu as _remu

    try:
        if action == "gadget_check":
            va = _coerce_va(target)
            out = _remu.validate_gadget(view, va)
        else:
            qwords = _parse_chain(chain)
            expected = _parse_expected(expected_json)
            out = _remu.validate_chain(view, qwords, expected=expected)
    except ValueError as exc:
        # An x64-only refusal is a property of the validator, not a bad
        # argument: the caller cannot fix it by rewording the call.
        kind = ("not_supported" if "x64-only" in str(exc) else "bad_arg")
        return _j({"ok": False, "kind": kind, "error": str(exc)})
    except Exception as exc:
        return _codegen_extra_err(exc)
    return _jh(label_partial(out, salvage=salvage))
