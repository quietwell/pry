"""``memory_manage(action='inject')`` — allocate, write, protect, run.

Every primitive this composes already existed on **both** views:
``Memory.Alloc`` / ``Write`` / ``Protect`` / ``Free`` and
``Exec.CallFunction``, the last of which the umagent serves for user
space through the shared ``agent/src/exec/call_user.cpp``. So the
end-to-end path worked before this verb — in four MCP round trips, with
no cleanup when one of them failed, and with nothing saying that the
order is mandatory.

Why the order is mandatory: ``CallUser`` does a ``VirtualQueryEx`` on the
target VA and refuses anything outside
``PAGE_EXECUTE .. PAGE_EXECUTE_WRITECOPY``
(``call_user.cpp``), so the page must already be executable when the
call is made — alloc RW, write, protect RX, call. A caller who allocated
RX up front and wrote into it hit the dynamic-code question from the
wrong side; one who left it RW got ``call: target not executable (0)``
with no hint.

What this verb adds:

* one call instead of four, with a per-step timing/status trace so a
  failure is one readable answer rather than four correlated ones;
* **cleanup on every failure path**, so a repeated experiment stops
  leaving orphaned private RW/RX regions in the target — themselves a
  detection surface and noise in any later region scan;
* a preflight on ``ProcessDynamicCodePolicy`` (already reported by
  ``process_manage(action='mitigations')``) so a target that will refuse
  the fourth step is not mutated by the first three;
* ``direct_entry``, which starts the thread **at the shellcode** instead
  of at ``CallUser``'s own 107-byte argument-marshalling stub. That stub
  costs a second private RX allocation in the target per call — exactly
  the artifact an AppContainer-process experiment wants to minimise —
  and is pure overhead for PIC that already follows the
  ``LPTHREAD_START_ROUTINE`` contract.

One hazard the caller must know, documented in ``call_user.hpp``: the
stub installs no SEH, so **an unhandled fault in injected code takes the
whole process down through WerFault**. That is why ``arm_crash_capture``
defaults on — see :mod:`..dump` — so a faulting injection returns the
fault location in the same call that caused it.
"""

from __future__ import annotations

import time
from typing import Any

from .._runtime.response import _j

#: ``flags`` bits on ``CallFunctionRequest`` (proto/pry.proto).
_FLAG_KILL_ON_TIMEOUT = 0x1
_FLAG_FORCE = 0x2
#: Start the thread at the target VA itself, with ``args[0]`` as the
#: thread parameter, instead of at the marshalling stub.
_FLAG_DIRECT_ENTRY = 0x4

#: PAGE_* values the final protection may take. W^X both ways is the
#: caller's business, but RWX is worth a warning: it is the single most
#: scanned-for page protection there is.
_PAGE_EXECUTE_READ = 0x20
_PAGE_EXECUTE_READWRITE = 0x40
_PAGE_READWRITE = 0x04
_EXECUTABLE = frozenset({0x10, 0x20, 0x40, 0x80})

#: Cap on a single injected blob. Shellcode past this is a payload that
#: belongs in a file, not in an MCP argument.
MAX_BLOB = 1 << 20


def _hex_blob(data_hex: str) -> bytes | str:
    """Decode a hex blob, or return an error envelope string."""
    s = "".join(str(data_hex or "").split()).replace("0x", "")
    if not s:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "inject: data_hex (or sha256) is required",
                   "hint": "data_hex is the position-independent "
                           "shellcode, hex-encoded"})
    if len(s) % 2:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"inject: data_hex has an odd length "
                            f"({len(s)} chars)"})
    try:
        blob = bytes.fromhex(s)
    except ValueError as exc:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"inject: data_hex is not valid hex ({exc})"})
    if len(blob) > MAX_BLOB:
        return _j({"ok": False, "kind": "input_too_large",
                   "error": f"inject: blob is {len(blob)} bytes, cap is "
                            f"{MAX_BLOB}",
                   "hint": "upload it with file_manage(action='upload') "
                           "and map it instead"})
    return blob


async def _blob_from_artifact(ctx, sha256: str) -> bytes | str:
    """Read an injected blob out of the local artifact store."""
    from ..._spill import _resolve_by_sha
    try:
        path = _resolve_by_sha(sha256.lower(), ctx.cfg.spill_dir())
    except FileNotFoundError:
        # Not in spill/ — the whole-store index also covers
        # dumps/ingested payloads. A failure here must still come back as
        # an envelope: this runs before anything has been allocated in
        # the target, so raising would turn a missing blob into an
        # internal error.
        try:
            from ... import _artifacts as _art
            hit = await _art.find_artifact_by_sha_async(
                ctx.cfg, sha256, ledger=getattr(ctx, "ledger", None))
        except Exception as exc:  # noqa: BLE001
            return _j({"ok": False, "kind": "artifact_missing",
                       "error": (f"inject: could not look up sha256 "
                                 f"{sha256[:12]}...: "
                                 f"{type(exc).__name__}: {exc}"),
                       "hint": "file_manage(action='list_artifacts')"})
        if hit is None:
            return _j({"ok": False, "kind": "artifact_missing",
                       "error": f"inject: no artifact for sha256 "
                                f"{sha256[:12]}...",
                       "hint": "file_manage(action='list_artifacts')"})
        path = hit[0]
    except ValueError as exc:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"inject: {exc}"})
    try:
        blob = __import__("pathlib").Path(path).read_bytes()
    except OSError as exc:
        return _j({"ok": False, "kind": "read_failed",
                   "error": f"inject: cannot read {path}: {exc}"})
    if len(blob) > MAX_BLOB:
        return _j({"ok": False, "kind": "input_too_large",
                   "error": f"inject: artifact is {len(blob)} bytes, cap "
                            f"is {MAX_BLOB}"})
    return blob


async def _dynamic_code_blocked(c, pid: int) -> tuple[bool, dict[str, Any]]:
    """Is ``ProhibitDynamicCode`` set on *pid*?

    Reads the same ``Mitigations.GetMitigationPolicy`` RPC that backs
    ``process_manage(action='mitigations')``, whose rows carry a nested
    ``dynamic_code`` block (``prohibit`` / ``allow_thread_opt_out`` /
    ``audit``) sourced from ``GetProcessMitigationPolicy``.

    Returns ``(blocked, info)``. A failure to read the policy is NOT
    treated as blocked — refusing on a failed probe would make the verb
    unusable on exactly the protected targets it exists for — but the
    info block records that the preflight was inconclusive, and the
    caller is warned.
    """
    if not hasattr(c, "verify_mitigations"):
        return False, {"checked": False,
                       "note": "this view predates the Mitigations "
                               "service, so the policy could not be read"}
    try:
        res = await c.verify_mitigations([pid])
    except Exception as exc:  # noqa: BLE001 — advisory preflight
        return False, {"checked": False,
                       "error": f"{type(exc).__name__}: {exc}"}
    if not isinstance(res, dict) or not res.get("ok"):
        return False, {"checked": False,
                       "error": str((res or {}).get("error") or
                                    "mitigations unavailable")}
    row = next((r for r in (res.get("rows") or [])
                if isinstance(r, dict) and int(r.get("pid") or 0) == pid),
               None)
    dc = (row or {}).get("dynamic_code") or {}
    if not isinstance(dc, dict) or not dc:
        return False, {"checked": False,
                       "note": "the view reported no dynamic-code policy "
                               "for this pid"}
    prohibit = bool(dc.get("prohibit"))
    opt_out = bool(dc.get("allow_thread_opt_out"))
    audit = bool(dc.get("audit"))
    info = {"checked": True, "prohibit": prohibit,
            "allow_thread_opt_out": opt_out, "audit": audit}
    return (prohibit and not opt_out), info


async def _direct_entry_supported(c) -> tuple[bool, int]:
    """Does this view honour ``CallFunctionRequest.flags`` bit2?

    Advertised by ``StatusResponse.inject_version >= 1``. An agent that
    predates the bit ignores it and runs the marshalling-stub path —
    which still works, so this is a fallback, not a refusal. But the
    response must then say ``stub_used: true``: reporting ``false``
    because we *asked* for direct entry would be a fabrication.
    """
    try:
        st = await c.status()
    except Exception:  # noqa: BLE001 — treat an unknown view as old
        return False, 0
    v = int((st or {}).get("inject_version") or 0)
    return v >= 1, v


async def handle_inject(ctx, c, *, pid: int, data_hex: str = "",
                        sha256: str = "", entry_offset: int = 0,
                        arg: int = 0, protect: int = 0,
                        timeout_ms: int = 0, kill_on_timeout: bool = False,
                        free_on_exit: bool = True,
                        keep_on_failure: bool = False,
                        direct_entry: bool = True,
                        force: bool = False,
                        name: str = "") -> str:
    """Allocate, write, protect, start a thread at the entry, wait, free."""
    steps: list[dict[str, Any]] = []

    def _step(step: str, ok: bool, t0: float, **extra: Any) -> None:
        steps.append({"step": step, "ok": ok,
                      "ms": int((time.monotonic() - t0) * 1000), **extra})

    def _fail(kind: str, error: str, **extra: Any) -> str:
        return _j({"ok": False, "kind": kind, "error": error,
                   "pid": pid, "steps": steps, **extra})

    if not pid:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "inject: pid is required"})
    if data_hex and sha256:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "inject: pass data_hex OR sha256, not both"})

    blob = (await _blob_from_artifact(ctx, sha256) if sha256
            else _hex_blob(data_hex))
    if isinstance(blob, str):        # error envelope
        return blob

    entry_offset = max(0, int(entry_offset))
    if entry_offset >= len(blob):
        return _j({"ok": False, "kind": "bad_arg",
                   "error": (f"inject: entry_offset {entry_offset} is "
                             f"outside the {len(blob)}-byte blob")})
    final_protect = int(protect) or _PAGE_EXECUTE_READ
    if final_protect not in _EXECUTABLE:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": (f"inject: protect=0x{final_protect:x} is not "
                             "executable, so the thread could not start "
                             "there"),
                   "hint": "0x20 PAGE_EXECUTE_READ (default) or 0x40 "
                           "PAGE_EXECUTE_READWRITE"})

    warnings: list[str] = []
    if final_protect == _PAGE_EXECUTE_READWRITE:
        warnings.append(
            "protect=0x40 PAGE_EXECUTE_READWRITE — RWX private memory is "
            "the most scanned-for page protection there is; 0x20 "
            "PAGE_EXECUTE_READ is enough unless the blob self-modifies")

    # ---- direct_entry support ----------------------------------------
    # Fall back to the stub path on a view that does not honour flags
    # bit2, and say so. The stub still works; silently reporting
    # stub_used=false would be the actual problem.
    eff_direct = bool(direct_entry)
    inject_version = 0
    if eff_direct:
        supported, inject_version = await _direct_entry_supported(c)
        if not supported:
            eff_direct = False
            warnings.append(
                f"direct_entry was requested but this view reports "
                f"inject_version={inject_version}, so it ignores "
                "CallFunctionRequest flags bit2 — the call fell back to "
                "the argument-marshalling stub, which means a SECOND "
                "private RX page (0x2000) appears in the target "
                "alongside the blob. Rebuild the agent/umagent to get "
                "the single-allocation path")

    # ---- preflight: do not mutate a target that will refuse the call --
    t0 = time.monotonic()
    blocked, dc_info = await _dynamic_code_blocked(c, pid)
    _step("mitigations", not blocked, t0, **dc_info)
    if blocked and not force:
        return _fail("precondition",
                     "inject: target pid has ProhibitDynamicCode set "
                     "(and no thread opt-out), so private executable "
                     "memory is refused by policy",
                     hint="nothing was allocated. A signed-module load "
                          "path is the option here; force=true attempts "
                          "it anyway and will fail at protect or call",
                     dynamic_code=dc_info)
    if dc_info.get("audit"):
        warnings.append("ProcessDynamicCodePolicy audit mode is on: the "
                        "injection may be allowed but logged")
    if not dc_info.get("checked"):
        warnings.append("dynamic-code policy could not be read, so the "
                        "preflight is inconclusive — a refusal may still "
                        "come from protect or call")

    # ---- alloc RW -----------------------------------------------------
    t0 = time.monotonic()
    try:
        address = await c.mem_alloc(pid, len(blob), _PAGE_READWRITE, False)
    except Exception as exc:  # noqa: BLE001 — surfaced verbatim
        _step("alloc", False, t0, error=str(exc))
        return _fail("alloc_failed", f"inject: alloc: {exc}")
    _step("alloc", True, t0, address=hex(address), size=len(blob))

    async def _cleanup(reason: str) -> bool:
        """Free the allocation. Returns whether it was freed."""
        if keep_on_failure:
            return False
        try:
            await c.mem_free(pid, address, False)
            return True
        except Exception as exc:  # noqa: BLE001 — cleanup never masks
            steps.append({"step": "free", "ok": False,
                          "error": f"{exc}", "after": reason})
            return False

    # ---- write --------------------------------------------------------
    t0 = time.monotonic()
    try:
        wres = await c.mem_write(pid, address, blob)
    except Exception as exc:  # noqa: BLE001
        _step("write", False, t0, error=str(exc))
        freed = await _cleanup("write")
        return _fail("write_failed", f"inject: write: {exc}",
                     address=hex(address), freed=freed)
    written = int((wres or {}).get("written_bytes") or 0)
    _step("write", written == len(blob), t0, written_bytes=written)
    if written != len(blob):
        freed = await _cleanup("short_write")
        return _fail("write_failed",
                     f"inject: short write ({written}/{len(blob)} bytes)",
                     address=hex(address), freed=freed)

    # ---- protect RX ---------------------------------------------------
    t0 = time.monotonic()
    try:
        pres = await c.mem_protect(pid, address, len(blob), final_protect)
    except Exception as exc:  # noqa: BLE001
        _step("protect", False, t0, error=str(exc))
        freed = await _cleanup("protect")
        return _fail("protect_failed", f"inject: protect: {exc}",
                     address=hex(address), freed=freed,
                     hint=("a refusal here is usually the target's "
                           "dynamic-code policy (ACG) rejecting private "
                           "executable memory"))
    old_protect = int((pres or {}).get("old_protect") or 0)
    _step("protect", True, t0, protect=hex(final_protect),
          old_protect=hex(old_protect))

    # ---- call ---------------------------------------------------------
    entry_va = address + entry_offset
    flags = (_FLAG_KILL_ON_TIMEOUT if kill_on_timeout else 0)
    if force:
        flags |= _FLAG_FORCE
    if eff_direct:
        flags |= _FLAG_DIRECT_ENTRY
    t0 = time.monotonic()
    try:
        r = await c.call_function(pid=pid, target_va=entry_va, args=[int(arg)],
                                  space="user", timeout_ms=timeout_ms,
                                  flags=flags)
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)
        _step("call", False, t0, error=msg)
        freed = await _cleanup("call")
        kind = "agent_old" if "UNIMPLEMENTED" in msg else "call_failed"
        return _fail(kind, f"inject: call: {msg}",
                     address=hex(address), freed=freed,
                     hint=("rebuild the agent with proto v15 "
                           "(Exec.CallFunction)"
                           if kind == "agent_old" else ""))
    timed_out = bool(r.get("timed_out"))
    exception = bool(r.get("exception"))
    _step("call", not timed_out, t0, exit_code=r.get("exit_code"),
          tid=r.get("thread_tid"))

    # ---- free ---------------------------------------------------------
    # A timed-out call without kill_on_timeout leaves a LIVE THREAD
    # running in this page: freeing it would crash the target. Never do
    # it, regardless of free_on_exit.
    freed = False
    if timed_out and not r.get("killed"):
        pass
    elif free_on_exit and not (exception and keep_on_failure):
        t0 = time.monotonic()
        try:
            await c.mem_free(pid, address, False)
            freed = True
            _step("free", True, t0)
        except Exception as exc:  # noqa: BLE001
            _step("free", False, t0, error=str(exc))

    out: dict[str, Any] = {
        "ok": bool(r.get("ok", True)) and not timed_out,
        "status": ("timeout" if timed_out
                   else "exception" if exception else "completed"),
        "pid": pid,
        "address": hex(address),
        "entry_va": hex(entry_va),
        "entry_offset": entry_offset,
        "size": len(blob),
        "protect": hex(final_protect),
        "old_protect": hex(old_protect),
        "freed": freed,
        "stub_used": not eff_direct,
        "direct_entry": eff_direct,
        "exit_code": r.get("exit_code", 0),
        "last_error": r.get("last_error", 0),
        "timed_out": timed_out,
        "exception": exception,
        "exception_code": r.get("exception_code", 0),
        "thread_tid": r.get("thread_tid", 0),
        "stub_va": r.get("stub_va", 0),
        "inject_version": inject_version,
        "steps": steps,
    }
    if eff_direct:
        # Without the marshalling stub there is no mailbox, so rax is
        # never captured. Saying "return_value: 0" would be a fabricated
        # value; the thread exit code is the meaningful one.
        out["return_value_valid"] = False
        out["note"] = ("direct_entry: the thread started at the blob "
                       "itself, so no return value was captured — "
                       "exit_code is the thread's exit code")
    else:
        out["return_value"] = r.get("return_value", 0)
        out["return_value_hex"] = hex(int(r.get("return_value") or 0))
        out["return_value_valid"] = True

    if timed_out:
        out["hint"] = (
            "thread terminated and the page freed (kill_on_timeout)"
            if r.get("killed") else
            f"thread {r.get('thread_tid')} is STILL RUNNING in this page — "
            "the page was deliberately NOT freed (freeing it would crash "
            "the target). Inspect with thread_manage(action='get', "
            f"tid={r.get('thread_tid')}), then "
            f"memory_manage(action='free', pid={pid}, "
            f"address='{hex(address)}') once it exits; or retry with "
            "kill_on_timeout=true")
    elif exception:
        out["hint"] = (
            "the injected code faulted. The call stub installs no SEH, so "
            "an unhandled fault takes the WHOLE PROCESS down through "
            "WerFault — if the pid is gone, that is why. Arm "
            "dump_manage(action='arm_crash_dumps') BEFORE the next "
            "attempt and then dump_manage(action='collect_crash') for the "
            "exception record and faulting RVA")
    if warnings:
        out["warnings"] = warnings
    if dc_info:
        out["dynamic_code"] = dc_info
    return _j(out)


__all__ = ["handle_inject", "MAX_BLOB"]
