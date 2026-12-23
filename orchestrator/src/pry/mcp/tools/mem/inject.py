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

**WOW64 (32-bit) targets.** The marshalling stub is x64 machine code, so
only ``direct_entry`` can serve a 32-bit process: the WOW64 layer brings
a ``CreateRemoteThread`` thread up in 32-bit mode at the entry, which is
the contract ``direct_entry`` already requires. This verb decides that
BEFORE it allocates (``_is_wow64``) and refuses the stub path, or an
agent older than ``inject_version=2``, with ``kind='wow64_unsupported'``
and nothing left behind in the target.

**And whatever the agent says, the caller hears.** Every step used to
stamp itself ``ok`` from local state only — the call step looked at
``timed_out`` and nothing else — so an agent that refused the call
(``"call: WOW64 pid not supported"``, emitted since the first commit)
produced six ok steps and then a bare ``ok: false`` with no ``kind`` and
no ``error``, which the envelope builder rendered as *"unknown error" /
class=internal*. Four escalating payloads, one of them a 6-byte
``mov eax,0x1337; ret``, were debugged against that for a session
before it was clear nothing had ever executed. The call step now
reflects the agent's own ``ok``, and its message is the error.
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


#: Module-path marker that identifies a WOW64 (32-bit) process. A 64-bit
#: process never maps anything out of SysWOW64; a WOW64 one maps its
#: whole 32-bit DLL set from there (alongside the 64-bit ntdll).
_WOW64_DIR = "\\syswow64\\"


async def _is_wow64(c, pid: int) -> tuple[bool | None, str]:
    """``(is_wow64, how)`` for *pid*, or ``(None, why)`` when unknown.

    ``ProcessInfo`` carries no arch field, so this reads the module list
    — one existing, driver-free RPC — and looks for a SysWOW64 path.
    Unknown is never treated as "64-bit": the caller proceeds and lets
    the agent's own ``IsWow64Process`` check be the backstop, so a probe
    failure costs a worse error message, never a wrong decision.
    """
    try:
        mods = await c.mem_modules(pid)
    except Exception as exc:  # noqa: BLE001 — advisory preflight
        return None, f"module list unavailable ({type(exc).__name__}: {exc})"
    if not mods:
        return None, "the module list came back empty"
    for m in mods:
        if not isinstance(m, dict):
            continue
        if _WOW64_DIR in str(m.get("path") or "").lower():
            return True, f"{m.get('name') or m.get('path')} is under SysWOW64"
    return False, "no module maps out of SysWOW64"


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

    # ---- preflight: WOW64 ---------------------------------------------
    # A 32-bit target can only be served by direct_entry: the agent's
    # 107-byte argument-marshalling stub is x64 code and cannot execute
    # in a WOW64 process. Decide BEFORE allocating, for the same reason
    # the dynamic-code preflight exists — a refusal must not leave three
    # mutations behind in the target.
    t0 = time.monotonic()
    wow64, wow_how = await _is_wow64(c, pid)
    _step("wow64", True, t0, wow64=wow64, detail=wow_how)
    wow64_hint = (
        "a 32-bit target runs only on the direct_entry path: "
        "options={'direct_entry': true} (the default) with at most one "
        "argument (the arg option becomes the thread parameter, the 32-bit "
        "LPTHREAD_START_ROUTINE contract) "
        "and give it 32-bit shellcode. No return value is captured "
        "there — exit_code is the result")
    if wow64 and not eff_direct:
        return _fail(
            "wow64_unsupported",
            "inject: pid is a WOW64 (32-bit) process and the "
            "argument-marshalling stub is x64 code, so it cannot run "
            "there",
            hint=wow64_hint, wow64=True, wow64_detail=wow_how)
    # inject_version is only probed on the direct_entry path (the stub
    # path refuses WOW64 at any version, just above), so this branch can
    # only be reached with a known version.
    if wow64 and eff_direct and inject_version < 2:
        return _fail(
            "wow64_unsupported",
            f"inject: pid is a WOW64 (32-bit) process and this view "
            f"reports inject_version={inject_version}, whose CallFunction "
            "refuses every WOW64 pid before it starts a thread",
            hint="rebuild and redeploy the agent/umagent (inject_version "
                 ">= 2 serves a WOW64 target on the direct_entry path). "
                 "Nothing was allocated in the target",
            wow64=True, wow64_detail=wow_how,
            inject_version=inject_version)
    if wow64:
        warnings.append(
            "target is a WOW64 (32-bit) process: the blob must be 32-bit "
            "code and the page must land below 4 GiB. " + wow64_hint)
    elif wow64 is None:
        warnings.append(
            f"could not tell whether the target is WOW64 ({wow_how}); "
            "if it is 32-bit, the call step is where that shows up")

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
    call_ok = bool(r.get("ok", True))
    call_err = str(r.get("error") or "")
    _step("call", call_ok and not timed_out, t0,
          exit_code=r.get("exit_code"), tid=r.get("thread_tid"),
          **({"error": call_err} if call_err else {}))

    # The agent said the mechanism did not run. Report THAT, with its own
    # words: this step used to stamp itself ok (it only looked at
    # timed_out) and the envelope then fell through to a bare ok=false
    # with no kind and no error, which the builder rendered as
    # "unknown error" / kind=unknown / class=internal. A WOW64 refusal —
    # the one the agent has emitted since the first commit — reached the
    # operator as all-steps-ok plus a generic internal error, and cost a
    # whole session chasing shellcode that had never been executed.
    if not call_ok:
        low = call_err.lower()
        if "wow64" in low:
            kind, hint = "wow64_unsupported", wow64_hint
        elif "not executable" in low:
            kind, hint = "call_failed", (
                "the page was not executable when the call was made — "
                "pass protect=0x20/0x40 (this verb already does) and "
                "check the protect step above")
        elif "direct_entry takes at most 1 arg" in low:
            kind, hint = "bad_arg", ("pass options={'direct_entry': false} "
                                     "for a call that needs more than one "
                                     "argument")
        else:
            kind, hint = "call_failed", ""
        freed = await _cleanup("call_refused")
        detail = call_err or "the agent reported the call did not run"
        return _fail(kind, f"inject: call: {detail}",
                     address=hex(address), freed=freed, hint=hint,
                     wow64=wow64, entry_va=hex(entry_va),
                     direct_entry=eff_direct, stub_used=not eff_direct,
                     inject_version=inject_version)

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
        # call_ok is true here (the !call_ok branch above returned), so
        # this can only be the timeout case — and a timeout has its own
        # kind-bearing hint below.
        "ok": not timed_out,
        "status": ("timeout" if timed_out
                   else "exception" if exception else "completed"),
        "pid": pid,
        "wow64": wow64,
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
        # ok=false needs a kind and an error of its own, or the envelope
        # builder renders it as "unknown error" / class=internal — the
        # same hole the refused-call branch above closed.
        out["kind"] = "wait_timeout"
        out["error"] = (
            f"inject: the thread did not finish within "
            f"{timeout_ms or 30000} ms")
        out["hint"] = (
            "thread terminated and the page freed (kill_on_timeout)"
            if r.get("killed") else
            f"thread {r.get('thread_tid')} is STILL RUNNING in this page — "
            "the page was deliberately NOT freed (freeing it would crash "
            "the target). Inspect with thread_manage(action='get', "
            f"tid={r.get('thread_tid')}), then "
            f"memory_manage(action='free', pid={pid}, "
            f"address='{hex(address)}') once it exits; or retry with "
            "options={'kill_on_timeout': true}")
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
