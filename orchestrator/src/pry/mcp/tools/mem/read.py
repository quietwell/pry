"""``read`` verb body — plain / batch / VA->PA / typed decode.

Phase R5 move — lifted verbatim from ``mem.py``'s ``register()`` closure.
This file is a slice-doc hard-cap exception (§Phase R5 mapping table):
one logical verb with four parameterizations where splitting would
scatter the "which path am I on" validation.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..._coverage import coverage as _coverage
from .._runtime.addrs import _addr, _addr_resolve
from .._runtime.response import _ascii, _j
from ._common import (
    _MMIO_BLOCKED_HINT,
    _kernel_va_err,
    _looks_invalid_addr,
    _looks_mmio_guard,
)

# hash=: digest algorithm for read; compare_hash=<hex digest> implies
# the algorithm from the digest length when hash= was not given.
_HASH_BY_DIGEST_LEN = {64: "sha256", 40: "sha1", 32: "md5"}
_HASH_ALGOS = ("sha256", "sha1", "md5")

# STATUS_PARTIAL_COPY / ERROR_PARTIAL_COPY: the driver's
# MmCopyVirtualMemory copied 0 bytes (a short copy completes as success).
_PARTIAL_COPY_MARKERS = ("GLE=299", "PARTIAL_COPY", "0X8000000D")
#: one retry after this pause — a protection flip / VAD change / page in
#: transition on the target settles in well under it.
_USER_READ_RETRY_S = 0.03


def _looks_partial_copy(msg: str) -> bool:
    m = (msg or "").upper()
    return any(t in m for t in _PARTIAL_COPY_MARKERS)


async def _user_read_retry(c, pid: int, addr: int, n: int, *,
                           allow_fault: bool, timeout_s: float
                           ) -> tuple[bytes, dict[str, Any]]:
    """User-space read with ONE automatic retry on a 0-byte partial copy.

    A committed, previously readable page can refuse one
    MmCopyVirtualMemory (guard/noaccess flip by the target, page in
    transition, a suspended process's compressed page). Re-reading once
    after a short pause clears the transient case; a second failure
    raises for the caller's diagnostic path. Returns ``(data, meta)``
    with the agent's ``read_path`` / ``driver_error`` when it reports
    them (user_read_fallback_version >= 1) and ``retried: 1`` when the
    retry was needed."""
    import asyncio as _asyncio

    async def _once() -> tuple[bytes, dict[str, Any]]:
        try:
            got = await c.mem_read(pid, addr, n, "user",
                                   allow_fault=allow_fault,
                                   timeout=timeout_s or None,
                                   want_meta=True)
        except TypeError:
            # a client (or test double) without the meta kwarg
            got = await c.mem_read(pid, addr, n, "user",
                                   allow_fault=allow_fault,
                                   timeout=timeout_s or None)
        if isinstance(got, tuple):
            data, meta = got
            return bytes(data), dict(meta or {})
        return bytes(got), {}

    try:
        return await _once()
    except Exception as exc:  # noqa: BLE001 - only the partial-copy class retries
        if not _looks_partial_copy(str(exc)):
            raise
    await _asyncio.sleep(_USER_READ_RETRY_S)
    data, meta = await _once()
    meta["retried"] = 1
    return data, meta


async def _user_partial_copy_err(ctx, c, *, pid: int, addr: int, size: int,
                                 exc: Exception) -> dict[str, Any]:
    """Error envelope for a user read that refused twice — with the
    region the address sits in, so guard/noaccess/decommit is visible,
    and the driver-free sibling view as the next try."""
    out: dict[str, Any] = {
        "ok": False, "kind": "partial_read",
        "error": f"read: {exc}",
        "address": hex(addr), "pid": pid, "size": size, "retried": 1,
        "hint": ("the page refused the read twice (0 bytes copied): it is "
                 "not readable right now — guard/noaccess protection, a "
                 "decommit, or a page in transition. Check `region` below; "
                 "memory_manage(action='vad', pid=…) shows the map. "
                 "options={'partial': true} does not help on a 0-byte "
                 "copy."),
    }
    try:
        rows = await c.vad_list(pid)
    except Exception:  # noqa: BLE001 - the diagnostic is best-effort
        rows = []
    for r in rows or []:
        try:
            lo = int(r.get("start") or r.get("base") or 0)
            hi = int(r.get("end") or 0) or lo + int(r.get("size") or 0)
        except (TypeError, ValueError):
            continue
        if lo <= addr < hi:
            out["region"] = {k: r.get(k) for k in
                             ("start", "end", "base", "size", "protect",
                              "state", "type", "vad_type", "commit")
                             if r.get(k) not in (None, "")}
            break
    try:
        from .._runtime.driver_gate import sibling_view
        sib = sibling_view(ctx, "", kind="user")
    except Exception:  # noqa: BLE001
        sib = ""
    if sib:
        out["sibling_view"] = sib
        out["hint"] += (f" The driver-free view reads through "
                        f"ReadProcessMemory: retry with name={sib!r}.")
    return out


def _apply_hash(payload: dict, data: bytes, algo: str, compare: str) -> None:
    """Replace the raw bytes with a digest (plan fix #6).

    ``algo`` is '' | 'sha256' | 'sha1' | 'md5'; ``compare`` is a hex
    digest matched case-insensitively, implying ``algo`` from its own
    length when the caller did not pick one. The digest covers exactly
    the bytes in ``data`` — what the read actually returned, even when
    short. Drops ``hex``/``ascii`` so a hash-only read is small;
    ``values``/``layout`` from ``decode=`` stay untouched.
    """
    if not algo and not compare:
        return
    algo = (algo or _HASH_BY_DIGEST_LEN.get(len(compare), "")).lower()
    if not algo:
        raise ValueError(
            f"compare_hash length {len(compare)} matches no digest "
            "algorithm (use 64/40/32 hex chars, or pass "
            "options={'hash': ...})")
    payload[algo] = hashlib.new(algo, data).hexdigest()
    if compare:
        payload["hash_match"] = payload[algo] == compare.lower()
    payload.pop("hex", None)
    payload.pop("ascii", None)
    payload["hashed_bytes"] = len(data)


async def handle_read(ctx, c, *, pid: int, addr: int, size: int,
                      space: str, decode: Any, reads: list[dict] | None,
                      from_va: Any, resolve_physical: bool,
                      address: Any, module: str, path: str,
                      include_ascii: bool, allow_fault: bool,
                      allow_mmio: bool, partial: bool,
                      timeout_s: float, offset: int,
                      kernel_lookup: bool,
                      hash: str = "", compare_hash: str = "") -> str:
    # `offset` used to be a silent no-op on read
    # (the read branch never referenced it while `apply_page_opts`
    # consumed it for list actions). A caller migrating from a
    # base+offset call convention would see the wrong bytes with
    # no diagnostic. Refuse the read outright and point at the
    # intended migration path.
    if offset:
        return _j({"ok": False,
                   "kind": "unknown_kwarg",
                   "error": ("'offset' has no meaning on memory_manage read; "
                             "the read address is 'address' itself. "
                             "Pass address=hex(base+offset) if you want a "
                             "shifted read."),
                   "hint": f"add offset to address before calling: "
                           f"address = base + 0x{offset:X}"})
    # hash=/compare_hash= (plan fix #6): validate once here so every
    # return path below can hand the values to `_apply_hash`
    # unconditionally. compare_hash with no hash= picks the algorithm
    # from the digest length (64 -> sha256, 40 -> sha1, 32 -> md5).
    if hash:
        hash = hash.lower()
        if hash not in _HASH_ALGOS:
            return _j({"ok": False, "kind": "invalid_parameter",
                       "error": ("read: hash must be one of "
                                 "'sha256', 'sha1', 'md5' (or empty)"),
                       "hint": "options={'hash': 'sha256'} returns just a "
                               "digest"})
    if compare_hash and not hash and \
            len(compare_hash) not in _HASH_BY_DIGEST_LEN:
        return _j({"ok": False, "kind": "invalid_parameter",
                   "error": (f"read: compare_hash has length "
                             f"{len(compare_hash)}, which matches no "
                             "digest algorithm; pass the hash option or "
                             "a 64/40/32-hex-char digest"),
                   "hint": "options={'compare_hash': '<64 hex chars>'} "
                           "implies sha256"})
    # batch mode — a list of {va, size, decode?} dicts.
    # Every row runs independently; a single failed row appears as
    # {address, error, size:0} and the rest of the batch still
    # returns. `_addr_resolve` is used for module+offset support.
    if reads:
        from ...conversions import ConversionError as _ConvErr
        from ...conversions import decode_buffer as _decode_buf
        results: list[dict] = []
        for spec in reads:
            if not isinstance(spec, dict):
                results.append({"error": f"read entry must be a dict, "
                                f"got {type(spec).__name__}"})
                continue
            va_raw = spec.get("va") if "va" in spec else spec.get("address")
            sz_raw = spec.get("size", 0)
            dec = spec.get("decode")
            try:
                va_i = await _addr_resolve(va_raw, c,
                                           kernel=kernel_lookup,
                                           pid=pid, name="reads[].va")
                sz_i = int(sz_raw or 0)
                if sz_i <= 0:
                    results.append({"address": hex(va_i),
                                    "error": "size required (> 0)"})
                    continue
                row_data = await c.mem_read(pid, va_i, sz_i, space,
                                            allow_fault=allow_fault,
                                            timeout=timeout_s or None)
                row: dict[str, Any] = {"address": hex(va_i),
                                        "size": len(row_data),
                                        "hex": row_data.hex()}
                if include_ascii or not dec:
                    row["ascii"] = _ascii(row_data)
                if dec:
                    try:
                        decoded = _decode_buf(row_data, dec)
                    except _ConvErr as exc:
                        row["decode_error"] = f"{exc.kind}: {exc}"
                    else:
                        row["values"] = decoded["values"]
                        row["layout"] = decoded["layout"]
                        if decoded.get("truncated"):
                            row["truncated"] = True
                        if decoded.get("remainder_hex"):
                            row["remainder_hex"] = decoded["remainder_hex"]
                # each row gets its own digest; a per-row hash= /
                # compare_hash= overrides the top-level one. An invalid
                # per-row value raises into the salvage handler below
                # and only that row errors.
                _apply_hash(row, row_data,
                            spec["hash"] if "hash" in spec else hash,
                            (spec["compare_hash"]
                             if "compare_hash" in spec else compare_hash))
                results.append(row)
            except Exception as exc:  # noqa: BLE001 - per-row salvage: one bad va must not sink the batch
                addr_hint = ""
                try:
                    addr_hint = hex(int(va_raw, 0)
                                    if isinstance(va_raw, str)
                                    else int(va_raw or 0))
                except (TypeError, ValueError):
                    addr_hint = str(va_raw)
                results.append({"address": addr_hint,
                                "error": f"{type(exc).__name__}: {exc}"})
        bad = any("error" in r for r in results)
        return _j({"batch": True,
                   "count": len(results),
                   "coverage": _coverage(
                       "mem-read",
                       "partial" if bad else "complete",
                       *(["read_failed_mid_buffer"] if bad
                         else [])),
                   "results": results})
    # VA -> PA -> physical read shortcut. One
    # driver round-trip replaces (va_translate) +
    # (memory_manage read space=physical). `resolve_physical=true`
    # with a non-physical space is invalid; `from_va` +
    # non-zero `address` is a collision.
    if resolve_physical and space != "physical":
        return _j({"ok": False, "kind": "invalid_parameter",
                   "error": ("options={'resolve_physical': true} only "
                             "makes sense with space='physical'; drop "
                             "either the option or set space='physical'"),
                   "hint": "use plain memory_manage read for kernel or "
                           "user VAs"})
    if from_va and address:
        return _j({"ok": False, "kind": "kwarg_collision",
                   "error": ("read: pass either 'address' OR "
                             "'from_va', not both — the two "
                             "select different code paths (raw "
                             "PA vs VA-first translate)"),
                   "hint": "drop `address` when using from_va"})
    if from_va and (space == "physical" or resolve_physical):
        from_va_i = _addr(from_va, name="from_va")
        try:
            tr = await c.mem_va_translate(from_va_i,
                                           space="kernel",
                                           pid=pid)
        except Exception as exc:  # noqa: BLE001 - translate fault -> pte_absent
            return _j({"ok": False, "kind": "pte_absent",
                       "error": (f"mem_va_translate({hex(from_va_i)}) "
                                 f"failed: {type(exc).__name__}: {exc}"),
                       "hint": "the VA has no PTE; use probe_va for "
                               "the PML4/PDPT/PD/PT layer breakdown"})
        if not tr.get("present"):
            return _j({"ok": False, "kind": "pte_absent",
                       "error": (f"VA {hex(from_va_i)} has no valid PTE "
                                 f"(present=false)"),
                       "translate": tr,
                       "hint": "probe_va shows the layer that fenced "
                               "the walk"})
        pa = int(tr.get("pa", 0))
        n = size or 64
        # vNEXT T3.1 (PR#5): forward allow_mmio through the
        # VA->PA shortcut too. A VA that resolves into MMIO
        # (xHCI BAR for example) would otherwise mysteriously
        # succeed here but be refused by the plain physical
        # read path. Guard both routes identically.
        try:
            data = await c.mem_read(pid, pa, n, "physical",
                                     allow_fault=allow_fault,
                                     allow_mmio=allow_mmio,
                                     timeout=timeout_s or None)
        except Exception as exc:  # noqa: BLE001
            if not allow_mmio and _looks_mmio_guard(str(exc)):
                return _j({"ok": False, "kind": "mmio_blocked",
                           "error": f"read: {exc}",
                           "va": hex(from_va_i),
                           "physical_address": hex(pa),
                           "hint": _MMIO_BLOCKED_HINT})
            raise
        payload: dict[str, Any] = {
            "va": hex(from_va_i),
            "physical_address": hex(pa),
            "size": len(data),
            "hex": data.hex(),
            "cr3": hex(int(tr.get("cr3", 0))),
            "page_size_shift": int(tr.get("page_size_shift", 0)),
        }
        if decode:
            from ...conversions import ConversionError as _ConvErr
            from ...conversions import decode_buffer as _decode_buf
            try:
                decoded = _decode_buf(data, decode)
            except _ConvErr as exc:
                return _j({"ok": False, "kind": exc.kind,
                           "error": str(exc),
                           "hint": getattr(exc, "hint", "")})
            payload["values"] = decoded["values"]
            payload["layout"] = decoded["layout"]
            if decoded.get("truncated"):
                payload["truncated"] = True
        if include_ascii or not decode:
            payload["ascii"] = _ascii(data)
        _apply_hash(payload, data, hash, compare_hash)
        payload["coverage"] = _coverage("mem-read", "complete")
        return _j(payload)
    n = size or 64
    # fail fast when the caller forgot both pid= and
    # space=kernel — otherwise the driver's PryUserMemRead
    # rejects Pid=0 with STATUS_INVALID_PARAMETER (c000000d)
    # and the caller sees a bare gle=87 with no hint. This
    # is the shape the field regression took: `mem_manage
    # read kernel=true` was routing to space=user before
    # the alias-promotion above landed.
    if space == "user" and not pid:
        return _j({"ok": False,
                   "error": "user-space read requires pid=<target>; "
                            "use space='kernel' for kernel VAs "
                            "(the driver rejects pid=0 user reads "
                            "with STATUS_INVALID_PARAMETER)"})
    # gRPC message cap on the agent side is 4 MiB. When the
    # caller asks for more, auto-use the streaming path
    # instead of refusing — v5 wired Memory.ReadStream so
    # this is now transparent.
    MAX_READ = 4 * 1024 * 1024 - 0x1000
    if n > MAX_READ:
        if not hasattr(c, "mem_read_all"):
            return _j({"ok": False,
                       "error": f"read size {n} exceeds per-call cap "
                                f"{MAX_READ}; agent < v5 (no ReadStream)"})
        data = await c.mem_read_all(pid, addr, n, space,
                                     allow_fault=allow_fault,
                                     timeout=timeout_s or None)
        payload: dict[str, Any] = {
            "address": hex(addr), "size": len(data),
            "hex": data.hex(), "ascii": _ascii(data),
            "stream": True,
            "coverage": _coverage(
                "mem-read",
                "complete" if len(data) >= n else "partial",
                *(["read_failed_mid_buffer"]
                  if len(data) < n else []))}
        _apply_hash(payload, data, hash, compare_hash)
        return _j(payload)
    if partial:
        # v6 kernel PARTIAL: caller wants the valid prefix
        # + the offset of the first hole. Surface both.
        got = await c.mem_read(pid, addr, n, space,
                                allow_fault=allow_fault,
                                partial=True, want_meta=True,
                                timeout=timeout_s or None)
        data, meta = got
        hole = int(meta.get("read_bytes", len(data))) < n
        payload: dict[str, Any] = {
            "address": hex(addr), "size": len(data),
            "requested": n,
            "hex": data.hex(), "ascii": _ascii(data),
            "partial": True,
            "read_bytes": meta.get("read_bytes", len(data)),
            "first_bad_offset": meta.get("first_bad_offset", 0),
            "coverage": _coverage(
                "mem-read",
                "partial" if hole else "complete",
                *(["read_failed_mid_buffer"] if hole
                  else []))}
        _apply_hash(payload, data, hash, compare_hash)
        return _j(payload)
    _user_meta: dict[str, Any] = {}
    try:
        # vNEXT T3.1 (PR#5): allow_mmio opts the physical read
        # out of the default-deny guard. want_meta=True surfaces
        # ``agent_without_allow_mmio`` from the agent-client so
        # we can warn when the orchestrator was built against
        # pre-T3.1 proto bindings.
        if space == "physical" and allow_mmio:
            data, _mmio_meta = await c.mem_read(
                pid, addr, n, space,
                allow_fault=allow_fault, want_meta=True,
                allow_mmio=True,
                timeout=timeout_s or None)
        elif space == "user":
            _mmio_meta = {}
            data, _user_meta = await _user_read_retry(
                c, pid, addr, n, allow_fault=allow_fault,
                timeout_s=timeout_s)
        else:
            _mmio_meta = {}
            data = await c.mem_read(pid, addr, n, space,
                                    allow_fault=allow_fault,
                                    timeout=timeout_s or None)
    except Exception as exc:  # noqa: BLE001 - point kernel-read INVALID_ADDRESS at dt/decode
        if space == "user" and _looks_partial_copy(str(exc)):
            return _j(await _user_partial_copy_err(
                ctx, c, pid=pid, addr=addr, size=n, exc=exc))
        # vNEXT T3.1 (PR#5): STATUS_ACCESS_DENIED on a physical
        # read without allow_mmio means the driver guard tripped
        # on an out-of-RAM address. Surface the dedicated kind
        # so callers can distinguish "wedge-dangerous MMIO" from
        # the generic invalid_address family. Check the guard
        # first — INVALID_ADDRESS still routes to the dt/decode
        # pointer for kernel VAs.
        if space == "physical" and not allow_mmio and \
                _looks_mmio_guard(str(exc)):
            return _j({"ok": False, "kind": "mmio_blocked",
                       "error": f"read: {exc}",
                       "address": hex(addr),
                       "hint": _MMIO_BLOCKED_HINT})
        if space in ("kernel", "physical") and \
                _looks_invalid_addr(str(exc)):
            return _j(_kernel_va_err("read", exc))
        raise
    # `decode=` turns the raw bytes into typed
    # values. Always include hex+size so a caller who wants the
    # underlying buffer keeps it; skip the ascii preview unless
    # the caller explicitly asked (the values+layout are the
    # signal now, ascii mostly noise).
    payload: dict[str, Any] = {"address": hex(addr),
                                "size": len(data),
                                "hex": data.hex()}
    if space == "user":
        for k in ("read_path", "driver_error", "retried"):
            if _user_meta.get(k):
                payload[k] = _user_meta[k]
    # vNEXT T3.1 (PR#5): warn when allow_mmio was asked but
    # this orchestrator was built against pre-T3.1 proto
    # bindings. The agent cannot see the flag so the read
    # falls through to pre-guard behaviour — same byte path
    # as before the field was added. Do NOT refuse; a
    # regression vs. today would be worse than a warning.
    if space == "physical" and allow_mmio \
            and _mmio_meta.get("agent_without_allow_mmio"):
        payload.setdefault("warnings", []).append(
            "allow_mmio flag not supported by this agent build; "
            "falling through to pre-guard behavior — upgrade "
            "agent for MMIO default-deny")
    if decode:
        from ...conversions import ConversionError as _ConvErr
        from ...conversions import decode_buffer as _decode_buf
        # named-type decode — decode={'type':
        # '_EPROCESS', 'module': 'ntoskrnl.exe'} (build_id /
        # path / source optional; module=/path= fall back to
        # the outer kwargs). Resolves via the IDA-dumped
        # layout cache or straight from the PDB with dbghelp.
        if isinstance(decode, dict) and \
                (decode.get("type") or decode.get("type_name")):
            from ...conversions import decode_typed_buffer as _decode_typed
            from ..symbols import _resolve_type_layout
            lay, lerr = await _resolve_type_layout(
                ctx, decode, module=module, path=path)
            if lerr is not None:
                return _j(lerr)
            try:
                decoded = _decode_typed(
                    data, lay["members"],
                    type_name=lay.get("type_name", ""),
                    size=lay.get("size", 0),
                    types=lay.get("types"),
                    max_depth=int(decode.get("depth") or 2))
            except _ConvErr as exc:
                return _j({"ok": False, "kind": exc.kind,
                           "error": str(exc),
                           "hint": getattr(exc, "hint", "")})
            payload["type"] = lay.get("type_name")
            payload["layout_source"] = lay.get("source")
            if lay.get("build_id"):
                payload["build_id"] = lay["build_id"]
            if lay.get("image"):
                payload["image"] = lay["image"]
            if lay.get("note"):
                payload["layout_note"] = lay["note"]
        else:
            try:
                decoded = _decode_buf(data, decode)
            except _ConvErr as exc:
                return _j({"ok": False, "kind": exc.kind,
                           "error": str(exc),
                           "hint": getattr(exc, "hint", "")})
        payload["values"] = decoded["values"]
        payload["layout"] = decoded["layout"]
        if decoded.get("truncated"):
            payload["truncated"] = True
        if decoded.get("remainder_hex"):
            payload["remainder_hex"] = decoded["remainder_hex"]
    if include_ascii or not decode:
        payload["ascii"] = _ascii(data)
    _apply_hash(payload, data, hash, compare_hash)
    payload["coverage"] = _coverage(
        "mem-read", "complete" if len(data) >= n else "partial",
        *(["read_failed_mid_buffer"] if len(data) < n else []))
    return _j(payload)
