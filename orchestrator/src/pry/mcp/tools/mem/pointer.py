"""``follow_chain`` + ``leak_scan`` verb bodies.

Phase R5 move — lifted verbatim from ``mem.py``'s ``register()`` closure.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from ..._coverage import coverage as _coverage
from .._runtime.response import _j
from ._common import _iter_readable
from .region_filter import (
    _MEM_PRIVATE,
    _PAGE_GUARD,
    _as_int,
    _vad_may_be_private,
)

# leak_scan limits. Bytes and time are per call, shared by all scopes; the
# hit cap is per scope. A scope that stops early hands back ``next_cursor``.
# The MCP host gives a call about 60 s: no new work starts after the time
# budget, and no listing or read is waited for past the hard limit.
LEAK_BYTE_BUDGET = 256 * 1024 * 1024
LEAK_TIME_BUDGET_S = 40.0
LEAK_HARD_LIMIT_S = 48.0
LEAK_RPC_TIMEOUT_S = 15.0       # one listing or read
LEAK_RPC_FLOOR_S = 1.0          # what one still gets past the hard limit
LEAK_MAX_HITS = 4096
# A driver (VAD) row covers a whole reservation, up to 4 GiB with two pages in
# use. The walk gives up on one after this many unreadable pages in a row.
LEAK_EMPTY_RUN = 512
_PAGE_NOACCESS = 0x01

# leak:<scope>:<pid>:<va> - every match ending at or below <va> (in <pid>)
# has been reported. For kernel_pool the two numbers are the needle index and
# the driver's own pool cursor.
_LEAK_CURSOR = re.compile(
    r"leak:(kernel_pool|module_data|per_process):(\d+):0x([0-9a-fA-F]+)")


async def _leak_rpc(call, hard: float):
    """Await one agent call, but never past the call's hard limit."""
    left = max(LEAK_RPC_FLOOR_S, hard - time.monotonic())
    async with asyncio.timeout(min(LEAK_RPC_TIMEOUT_S, left)):
        return await call


class _LeakWalk:
    """One scope's walk over memory regions: collects the needle hits and
    remembers why and where it stopped."""

    def __init__(self, c, needles: list[bytes], deadline: float,
                 hard: float, spent: list[int]) -> None:
        self.c = c
        self.needles = needles
        self.overlap = max(len(n) for n in needles) - 1
        self.deadline = deadline
        self.hard = hard
        self.spent = spent                          # [bytes read], shared
        self.hits: list[dict] = []
        self.reads = 0          # progress: reads, holes, finished processes
        self.holes = 0
        self.timeouts = 0       # holes that were reads nobody answered
        self.floor = 0          # reported by an earlier call up to here
        self.in_use: int | None = None      # of the range being read
        self.pages = 0                      # read in it
        self.empty_run = 0                  # unreadable pages in a row
        self._timed_out = False
        self.stop: tuple[str, int] | None = None    # (limit, va reached)

    def stop_here(self, va: int) -> bool:
        """True once a budget is spent, but never before this scope has
        got somewhere - every call must advance the cursor."""
        if self.stop is None and self.reads:
            if self.spent[0] >= LEAK_BYTE_BUDGET:
                self.stop = ("byte_budget_reached", va)
            elif time.monotonic() >= self.deadline:
                self.stop = ("time_limit_reached", va)
        return self.stop is not None

    def _before_read(self, va: int) -> bool:
        if self.in_use is not None and (self.pages >= self.in_use
                                        or self.empty_run >= LEAK_EMPTY_RUN):
            return True
        # reading the overlap below the resume point is not progress
        return va > self.floor and self.stop_here(va)

    def _hole(self, _va: int) -> None:
        # In a reservation most of them were never committed: scan() counts
        # what is missing at the end.
        self.empty_run += 1
        self.holes += self.in_use is None
        self.timeouts += self._timed_out
        self.reads += 1

    async def mem_read(self, *args, **kwargs):
        self._timed_out = False
        try:
            return await _leak_rpc(self.c.mem_read(*args, **kwargs),
                                   self.hard)
        except TimeoutError:
            self._timed_out = True
            raise

    async def scan(self, pid: int, lo: int, hi: int, space: str,
                   allow_fault: bool, done_to: int, row: dict,
                   in_use: int | None = None) -> bool:
        """Search [lo, hi) for matches ending above ``done_to``. Returns
        False when not one byte of it was read. ``in_use``: [lo, hi) is a
        reservation with only this many committed pages."""
        got = False
        self.floor = done_to
        self.in_use, self.pages, self.empty_run = in_use, 0, 0
        async for va, buf, carried in _iter_readable(
                self, pid, max(lo, done_to - self.overlap), hi, space,
                overlap=self.overlap, allow_fault=allow_fault,
                should_stop=self._before_read, on_hole=self._hole):
            got = True
            self.reads += 1
            self.empty_run = 0
            self.pages += (len(buf) - carried) >> 12
            self.spent[0] += len(buf) - carried
            found: list[tuple[int, int, bytes]] = []    # (end, va, needle)
            for n in self.needles:
                at = buf.find(n)
                while at >= 0:
                    end = at + len(n)
                    # ``end <= carried``: seen in the previous buffer
                    if end > carried and va + end > done_to:
                        found.append((va + end, va + at, n))
                    at = buf.find(n, end)
            last_end = 0
            for end, hit_va, n in sorted(found):
                if len(self.hits) >= LEAK_MAX_HITS and end != last_end:
                    self.stop = ("hit_cap_reached", end - 1)
                    return True
                self.hits.append({"needle_hex": n.hex(), **row, "va": hit_va})
                last_end = end
        if in_use is not None and not self.stop and done_to <= lo:
            self.holes += max(0, in_use - self.pages)
        return got


async def _private_ranges(c, pid: int
                          ) -> tuple[list[tuple[int, int, int | None]], int]:
    """The private memory of a process: ``([(lo, hi, in_use)], blocked)``.

    Not its heap list: that names the first segment of each Windows heap and
    no other allocator's memory. ``in_use`` is ``None`` for a range that is
    committed throughout, or the number of committed pages somewhere in a
    reservation. ``blocked`` counts guard and no-access pages, which nobody
    can read."""
    try:
        res = await c.query_regions(pid)
    except Exception:  # noqa: BLE001 - old agent or refused: ask the driver
        res = {}
    if res.get("source", "vad") == "vad":
        return sorted(
            (_as_int(v.get("start")), _as_int(v.get("end")),
             _as_int(v.get("commit_charge")))
            for v in await c.vad_list(pid) or []
            if _vad_may_be_private(v) and _as_int(v.get("commit_charge"))), 0
    ranges: list[tuple[int, int]] = []
    blocked = 0
    for r in res.get("regions") or []:
        if (_as_int(r.get("state", 0x1000)) != 0x1000
                or _as_int(r.get("type")) != _MEM_PRIVATE):
            continue
        lo, size = _as_int(r.get("base")), _as_int(r.get("size"))
        if _as_int(r.get("protect")) & (_PAGE_GUARD | _PAGE_NOACCESS):
            blocked += size >> 12
        else:
            ranges.append((lo, lo + size))
    return [(lo, hi, None) for lo, hi in _merge_ranges(ranges)], blocked


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted, non-overlapping [lo, hi) list (the cursor relies on it)."""
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo < out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


async def handle_follow_chain(ctx, c, *, pid: int, addr: int, space: str,
                              offsets: list[int] | None,
                              terminal_size: int, expect_ascii: bool,
                              expect_nonzero: bool, expect_module: str,
                              kernel_lookup: bool,
                              allow_fault: bool) -> str:
    # orchestrator-side pointer-chain chase.
    # Loop N-1 derefs (address + offsets[0], read 8 bytes;
    # that is hop 1's VA. address + offsets[1]; etc). After
    # the final offset, optionally read terminal_size bytes
    # instead of deref'ing. Per-hop {hop, va, read_from,
    # value, ok, error?}. Typed failure names the first bad
    # hop. Coverage: 'complete' when every hop succeeded.
    if not offsets:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "follow_chain: offsets=[...] required",
                   "hint": ("offsets[i] is added to the "
                            "value read at hop i-1 before "
                            "the next deref")})
    hops: list[dict] = []
    cur = int(addr)
    failed: dict | None = None
    hop_count = len(offsets)
    for i, off in enumerate(offsets):
        try:
            off_i = int(off, 0) if isinstance(off, str) else int(off)
        except Exception as exc:  # noqa: BLE001
            failed = {"hop": i, "error": f"bad offset: {exc}",
                      "kind": "bad_offset"}
            break
        read_from = (cur + off_i) & 0xFFFF_FFFF_FFFF_FFFF
        is_last = (i == hop_count - 1)
        if is_last and terminal_size:
            # Read terminal_size raw bytes instead of deref.
            try:
                data = await c.mem_read(pid, read_from,
                                        int(terminal_size),
                                        space,
                                        allow_fault=allow_fault)
            except Exception as exc:  # noqa: BLE001
                failed = {"hop": i, "va": read_from,
                          "error": str(exc),
                          "kind": "terminal_read_failed"}
                break
            hop = {"hop": i, "offset": off_i,
                   "read_from": read_from,
                   "terminal_bytes_hex": data.hex(),
                   "terminal_size": len(data)}
            if data and all(32 <= b < 127 or b in (9, 10, 13)
                            for b in data):
                hop["ascii"] = data.decode("ascii")
            elif expect_ascii:
                hop["ascii_check"] = "failed"
                failed = {"hop": i, "va": read_from,
                          "error": "terminal bytes are "
                                   "not printable ASCII",
                          "kind": "expect_ascii_failed",
                          "preview": data[:32].hex()}
                hops.append(hop)
                break
            hops.append(hop)
            cur = read_from  # terminal VA for return
            break
        # Normal 8-byte deref.
        try:
            data = await c.mem_read(pid, read_from, 8, space,
                                    allow_fault=allow_fault)
        except Exception as exc:  # noqa: BLE001
            failed = {"hop": i, "va": read_from,
                      "error": str(exc),
                      "kind": "hop_read_failed"}
            break
        if len(data) < 8:
            failed = {"hop": i, "va": read_from,
                      "error": (f"deref returned {len(data)} "
                                "bytes, need 8"),
                      "kind": "hop_short_read"}
            break
        hop_value = int.from_bytes(data, "little")
        hops.append({"hop": i, "offset": off_i,
                     "read_from": read_from,
                     "value": hop_value})
        if expect_nonzero and hop_value == 0:
            failed = {"hop": i, "va": read_from,
                      "error": "deref returned NULL",
                      "kind": "expect_nonzero_failed"}
            break
        cur = hop_value
    payload: dict[str, Any] = {
        "action": "follow_chain",
        "start": int(addr),
        "hop_count": len(hops),
        "hops": hops,
        "terminal_va": cur,
    }
    if expect_module and failed is None:
        try:
            mods = await c.mem_modules(pid=pid,
                                       kernel=kernel_lookup)
            rows = mods.get("modules") if isinstance(mods, dict) \
                else (mods or [])
            matched = ""
            for m in (rows or []):
                b = int(m.get("base") or 0)
                s = int(m.get("size") or 0)
                if b and s and b <= cur < b + s:
                    matched = str(m.get("name") or m.get("path")
                                  or "")
                    break
            if expect_module.lower() not in matched.lower():
                failed = {"hop": len(hops) - 1,
                          "va": cur,
                          "error": (f"terminal VA 0x{cur:x} "
                                    f"falls in module "
                                    f"{matched!r}, not "
                                    f"{expect_module!r}"),
                          "kind": "expect_module_failed"}
        except Exception:  # noqa: BLE001 — expect check best-effort
            pass
    if failed is not None:
        payload["ok"] = False
        payload["kind"] = failed.get("kind") or "chain_failed"
        payload["error"] = failed.get("error") or "chain failed"
        payload["failed_at"] = failed
        payload["coverage"] = _coverage(
            "pointer-chain", "partial", "hop_failed")
        if (payload["kind"] in ("hop_read_failed", "hop_short_read",
                                "terminal_read_failed")
                and space == "kernel" and not allow_fault
                and getattr(ctx.cfg.security, "allow_kernel_softfault", False)):
            payload["hint"] = ("a paged-out kernel page reads only with "
                               "options={'allow_fault': true}")
        elif payload["kind"] == "expect_ascii_failed":
            payload["hint"] = ("the last offset is only added, not followed: "
                               "end offsets with 0 to read where the last "
                               "pointer points")
        return _j(payload)
    payload["ok"] = True
    payload["coverage"] = _coverage("pointer-chain", "complete")
    if expect_ascii and not terminal_size:
        payload["warnings"] = [
            "expect_ascii was not checked: it tests the bytes of a terminal "
            "read, add options={'terminal_size': 64}"]
    return _j(payload)


async def handle_leak_scan(ctx, c, *, pid: int, space: str, name: str,
                           needles: list[str] | None,
                           scopes: list[str] | None,
                           max_results: int, kernel_lookup: bool,
                           allow_fault: bool, cursor: str = "") -> str:
    if not needles:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "leak_scan: needles=[...] required",
                   "hint": "pass byte strings or 'hex:...' "
                           "entries"})
    def _norm_needle(s: str) -> bytes:
        if isinstance(s, bytes):
            return s
        s = str(s)
        if s.startswith("hex:") or s.startswith("0x"):
            hx = s.split(":", 1)[1] if s.startswith("hex:") else s[2:]
            try:
                return bytes.fromhex(hx)
            except ValueError as exc:
                raise ValueError(
                    f"leak_scan: bad hex needle: {exc}")
        return s.encode("utf-8", errors="replace")
    try:
        needle_bytes = [_norm_needle(n) for n in needles]
    except ValueError as exc:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": str(exc)})
    if not all(needle_bytes):
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "leak_scan: empty needle"})
    effective_scopes = [str(s).lower() for s in scopes or []]
    resume_scope, resume_pid, resume_va = "", 0, 0
    if cursor:
        m_cur = _LEAK_CURSOR.fullmatch(str(cursor))
        if not m_cur:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"leak_scan: bad cursor {cursor!r}",
                       "hint": "pass a scope's next_cursor back unchanged"})
        resume_scope = m_cur[1]
        resume_pid, resume_va = int(m_cur[2]), int(m_cur[3], 16)
        if effective_scopes and resume_scope not in effective_scopes:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": (f"leak_scan: cursor belongs to scope "
                                 f"{resume_scope!r}, not one of those passed: "
                                 f"{effective_scopes}")})
        if resume_scope == "module_data" and resume_pid != int(pid or 0):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": (f"leak_scan: cursor belongs to "
                                 f"pid={resume_pid}, got pid={pid}")})
        if resume_scope == "per_process" and pid and resume_pid != int(pid):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": (f"leak_scan: cursor belongs to "
                                 f"pid={resume_pid}, got pid={pid}")})
        if resume_scope == "kernel_pool" and resume_pid >= len(needle_bytes):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": ("leak_scan: cursor belongs to a longer "
                                 "needles= list")})
        effective_scopes = [resume_scope]   # a cursor continues one scope
    effective_scopes = effective_scopes or ["kernel_pool", "module_data"]
    unknown = [s for s in effective_scopes
               if s not in ("kernel_pool", "module_data", "per_process")]
    if unknown:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"leak_scan: unknown scope(s) {unknown}",
                   "hint": "kernel_pool | module_data | per_process"})
    started = time.monotonic()
    deadline = started + LEAK_TIME_BUDGET_S
    hard = started + LEAK_HARD_LIMIT_S
    spent = [0]
    warnings: list[str] = []
    results: dict[str, Any] = {
        "ok": True,
        "action": "leak_scan",
        "needle_count": len(needle_bytes),
        "scopes": {},
    }
    for sc in effective_scopes:
        scope_out: dict[str, Any] = {
            "scope": sc,
            "hits": [],
            "coverage": _coverage(f"leak-{sc}", "unknown"),
        }
        if sc == "kernel_pool":
            if ctx.session.view_kind_of(name) == "user":
                scope_out["coverage"] = _coverage(
                    f"leak-{sc}", "unknown", "needs_kernel_view")
                scope_out["skipped"] = ("kernel pool scope "
                                        "needs the kernel view")
            else:
                # One pool_scan per needle; cursor-paginate
                # until the driver reports next_cursor = 0.
                total_holes = 0
                total_trunc = 0
                attempts = 0
                stopped: tuple[int, int] | None = None
                failed = False
                first, resume_cur = (
                    (resume_pid, resume_va) if sc == resume_scope else (0, 0))
                for idx in range(first, len(needle_bytes)):
                    b = needle_bytes[idx]
                    pool_cur = resume_cur if idx == first else 0
                    while True:
                        if attempts and time.monotonic() >= deadline:
                            stopped = (idx, pool_cur)
                            break
                        attempts += 1
                        try:
                            r = await _leak_rpc(c.pool_scan(
                                pattern=b,
                                content_span=max(len(b) * 2, 256),
                                max_results=max(max_results, 64),
                                cursor=pool_cur), hard)
                        except Exception as exc:  # noqa: BLE001
                            failed = True
                            scope_out["error"] = (str(exc)
                                                  or type(exc).__name__)
                            break
                        for e in r.get("entries", []) or []:
                            scope_out["hits"].append({
                                "needle_hex": b.hex(),
                                "va": e.get("matched_offset")
                                     or e.get("va"),
                                "tag_ascii": e.get("tag_ascii"),
                                "size": e.get("size"),
                            })
                        total_holes += int(r.get("holes") or 0)
                        total_trunc += int(
                            r.get("span_truncated") or 0)
                        nxt = int(r.get("next_cursor") or 0)
                        if not nxt or nxt <= pool_cur:
                            break
                        pool_cur = nxt
                    if stopped:
                        break
                reasons: list[str] = []
                if stopped:
                    reasons.append("time_limit_reached")
                    scope_out["next_cursor"] = (
                        f"leak:{sc}:{stopped[0]}:{stopped[1]:#x}")
                if failed:
                    reasons.append("pool_scan_failed")
                if total_holes:
                    reasons.append("pool_read_holes")
                if total_trunc:
                    reasons.append("span_truncated")
                scope_out["coverage"] = _coverage(
                    f"leak-{sc}",
                    "partial" if reasons else "complete",
                    *reasons)
                scope_out["holes"] = total_holes
                scope_out["span_truncated"] = total_trunc
        elif sc == "module_data":
            # Walk the kernel/user modules list and
            # pattern-scan each module's load range for the
            # needle. Fast path: short needles only (longer
            # ones belong on pattern_scan with sections=).
            try:
                mods = await _leak_rpc(
                    c.mem_modules(pid=pid, kernel=kernel_lookup), hard)
                rows = mods.get("modules") if isinstance(
                    mods, dict) else (mods or [])
            except Exception as exc:  # noqa: BLE001
                scope_out["coverage"] = _coverage(
                    f"leak-{sc}", "partial", "modules_failed")
                scope_out["error"] = str(exc) or type(exc).__name__
                rows = []
            read_fail = 0
            read_ok = 0
            walk = _LeakWalk(c, needle_bytes, deadline, hard, spent)
            done_to = resume_va if sc == resume_scope else 0
            for m in sorted(rows or [],
                            key=lambda m: int(m.get("base") or 0)):
                b_va = int(m.get("base") or 0)
                b_sz = int(m.get("size") or 0)
                if not b_va or not b_sz or b_va + b_sz <= done_to:
                    continue
                got = await walk.scan(
                    pid, b_va, b_va + b_sz,
                    space if space != "physical" else "kernel",
                    allow_fault, done_to, {"module": m.get("name")})
                if got:
                    read_ok += 1
                elif not walk.stop:
                    read_fail += 1
                if walk.stop:
                    break
            scope_out["hits"] = walk.hits
            if "error" not in scope_out:
                reasons = []
                if walk.stop:
                    reasons.append(walk.stop[0])
                    scope_out["next_cursor"] = (
                        f"leak:{sc}:{int(pid or 0)}:{walk.stop[1]:#x}")
                if walk.holes:
                    reasons.append("unreadable_pages")
                    scope_out["unreadable_pages"] = walk.holes
                if walk.timeouts:
                    reasons.append("read_timeout")
                if read_fail:
                    reasons.append("module_read_failed")
                scope_out["coverage"] = _coverage(
                    f"leak-{sc}",
                    "partial" if reasons else "complete",
                    *reasons)
                scope_out["module_read_failures"] = read_fail
                scope_out["module_count_scanned"] = read_ok
        elif sc == "per_process":
            # Walk the private memory of every process, or of pid= alone.
            # Honest coverage: per-process iteration is best-effort;
            # failures per pid are counted.
            try:
                procs = await _leak_rpc(c.mem_processes(), hard)
                rows = procs.get("processes") if isinstance(
                    procs, dict) else (procs or [])
            except Exception as exc:  # noqa: BLE001
                scope_out["coverage"] = _coverage(
                    f"leak-{sc}", "partial",
                    "process_list_failed")
                scope_out["error"] = str(exc) or type(exc).__name__
                rows = []
            if pid and "error" not in scope_out:
                rows = [p for p in rows or []
                        if int(p.get("pid") or 0) == int(pid)]
                if not rows:
                    return _j({"ok": False, "kind": "process_gone",
                               "error": f"leak_scan: pid {pid} not found"})
            p_fail = 0
            p_ok = 0
            range_fail = 0
            blocked = 0
            slow_pids: list[int] = []
            walk = _LeakWalk(c, needle_bytes, deadline, hard, spent)
            tpid = 0
            for p in sorted(rows or [],
                            key=lambda p: int(p.get("pid") or 0)):
                if int(p.get("pid") or 0) < resume_pid:
                    continue
                tpid = int(p.get("pid") or 0)
                if not tpid or tpid == 4:
                    continue
                done_to = resume_va if tpid == resume_pid else 0
                if walk.stop_here(done_to):
                    break
                try:
                    ranges, skipped = await _leak_rpc(
                        _private_ranges(c, tpid), hard)
                    p_ok += 1
                    blocked += skipped
                except Exception as exc:  # noqa: BLE001
                    p_fail += 1
                    walk.reads += 1         # done with it: the cursor moves on
                    if isinstance(exc, TimeoutError):
                        slow_pids.append(tpid)
                    continue
                proc = p.get("image_name") or p.get("name")
                for lo, hi, in_use in ranges:
                    if hi <= done_to:
                        continue
                    got = await walk.scan(
                        tpid, lo, hi, "user", False, done_to,
                        {"pid": tpid, "process": proc}, in_use)
                    if walk.stop:
                        break
                    if not got:
                        range_fail += 1
                if walk.stop:
                    break
                walk.reads += 1             # this process is done
            scope_out["hits"] = walk.hits
            if "error" not in scope_out:
                reasons = []
                if walk.stop:
                    reasons.append(walk.stop[0])
                    scope_out["next_cursor"] = (
                        f"leak:{sc}:{tpid}:{walk.stop[1]:#x}")
                if walk.holes:
                    reasons.append("unreadable_pages")
                    scope_out["unreadable_pages"] = walk.holes
                if walk.timeouts:
                    reasons.append("read_timeout")
                if slow_pids:
                    reasons.append("region_list_timeout")
                    scope_out["timed_out_pids"] = slow_pids[:32]
                    warnings.append(
                        f"leak_scan skipped {len(slow_pids)} process(es) "
                        "whose memory list timed out; retry one with "
                        f"pid={slow_pids[0]}")
                if range_fail:
                    reasons.append("range_read_failed")
                    scope_out["range_read_failures"] = range_fail
                if p_fail:
                    reasons.append("process_read_failed")
                scope_out["coverage"] = _coverage(
                    f"leak-{sc}",
                    "partial" if reasons else "complete",
                    *reasons)
                if blocked:
                    scope_out["blocked_pages"] = blocked
                scope_out["process_read_failures"] = p_fail
                scope_out["process_count_scanned"] = p_ok
        if "next_cursor" in scope_out:
            warnings.append(
                f"leak_scan stopped early in scope {sc}: continue with "
                f"cursor={scope_out['next_cursor']!r} and the same needles")
        results["scopes"][sc] = scope_out
    hit_total = sum(len(v.get("hits") or [])
                     for v in results["scopes"].values())
    results["hit_total"] = hit_total
    if not hit_total and not scopes and not cursor:
        warnings.append("process memory was not searched: "
                        "options={'scopes': ['per_process']}")
    results["warnings"] = warnings
    return _j(results)
