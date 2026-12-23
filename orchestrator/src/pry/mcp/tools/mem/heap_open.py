"""What ``heap_attrib`` and ``heap_info`` share: opening a process for the heap
parser of :mod:`pry.heap`.

It needs only memory reads and the module list, so the kernel and the user view
serve it alike, plus the PDB of the target's ntdll."""
from __future__ import annotations

import asyncio
import time

from ....agent_client._errors import AgentRpcError
from ....heap import offsets
from ....heap.common import Target
from ....heap.reader import MAX_BYTES, Reader, Unreadable
from .._runtime.response import _enrich_error, _j

TIMEOUT_S = 60.0           # of the whole call, unless timeout_s says otherwise

HINTS = {
    "heap_changing": "the target changed its heap while it was read: call again",
    "read_failed": "part of a heap could not be read: call again, or use the kernel view",
    "read_budget": "the call read all it may: {less}",
    "timeout": "out of time: raise timeout_s or {less}",
    "unknown_heap_type": "a heap of an unsupported kind (page heap?) could not be read",
}


class Refused(Exception):
    """The call cannot be answered; ``body`` is the answer that says so."""

    def __init__(self, verb: str, kind: str, error: str, hint: str = "") -> None:
        super().__init__(error)
        body = {"ok": False, "kind": kind, "error": f"{verb}: {error}"}
        if hint:
            body["hint"] = hint
        self.body = _j(body)


def hint(reasons: list[str], less: str) -> str:
    """What to do about them; ``less`` is how to ask for less."""
    return "; ".join(HINTS[r].format(less=less) for r in reasons)


async def _a_teb(c, pid: int, timeout: float) -> int:
    """Any thread's TEB, the way to the PEB; 0 when none is to be had."""
    try:
        listed = await asyncio.wait_for(c.thread_list(pid=pid), timeout)
    except AgentRpcError:
        raise
    except (RuntimeError, TimeoutError):
        return 0
    return next((int(t["teb"]) for t in listed.get("threads") or () if t.get("teb")), 0)


def unreadable(verb: str, user_view: bool, what: str, detail: str) -> Refused:
    """The target would not let ``what`` be read."""
    known = _enrich_error("memory_manage", verb, detail)
    if known.get("kind") in ("process_gone", "process_exiting"):
        return Refused(verb, known["kind"], f"cannot read {what}: {detail}", known["hint"])
    if user_view:
        return Refused(verb, "access_denied", f"cannot read {what}: {detail}",
                       "a protected process is closed to the user view: use the kernel "
                       "view (name='kernel')")
    return Refused(verb, "read_failed", f"cannot read {what}: {detail}",
                   "check the pid is still alive: process_manage(action='list')")


async def open_target(ctx, c, *, verb: str, pid: int, timeout_s: float, name: str,
                      want_peb: bool = False) -> Target:
    """The process ready for the parser, or :class:`Refused`. With ``want_peb``
    also a TEB, the way to the PEB, when one is to be had. ``OutOfBudget`` and
    ``OutOfTime`` get out."""
    if pid <= 0:
        raise Refused(verb, "bad_arg", "pid > 0 is required: heaps belong to a process")

    async def read(address: int, size: int, left: float) -> bytes:
        return await c.mem_read(pid, address, size, "user", timeout=left)

    mem = Reader(read, timeout_s=timeout_s if timeout_s > 0 else TIMEOUT_S,
                 max_bytes=MAX_BYTES)
    user_view = ctx.session.view_kind_of(name) == "user"
    try:
        modules = await asyncio.wait_for(c.mem_modules(pid),
                                         mem.deadline - time.monotonic())
    except TimeoutError:
        raise Refused(verb, "deadline_exceeded", f"the module list of pid {pid} did not "
                      "arrive in time", "raise timeout_s") from None
    except AgentRpcError:
        raise
    except RuntimeError as exc:
        raise unreadable(verb, user_view, f"the module list of pid {pid}",
                         str(exc)) from None
    paths = {str(m.get("name") or "").lower(): str(m.get("path") or "").lower()
             for m in modules}
    if "wow64.dll" in paths or any("\\syswow64\\" in p for p in paths.values()):
        raise Refused(verb, "wow64_unsupported",
                      f"pid {pid} is a 32-bit process; 32-bit heaps are not supported yet",
                      "action='regions' shows what memory it has")
    ntdll = next((int(str(m["base"]), 0) for m in modules
                  if str(m.get("name") or "").lower() == "ntdll.dll"), 0)
    if not ntdll:
        raise Refused(verb, "module_not_found",
                      f"pid {pid} has no ntdll.dll, so no user heaps")

    try:
        layouts = await offsets.load(
            mem, ntdll, cache_dir=str(ctx.cfg.pdb_cache_dir()),
            allow_download=ctx.cfg.symbols.allow_download,
            servers=ctx.cfg.symbols.servers or None)
    except offsets.HeapError as exc:
        raise Refused(verb, exc.kind, str(exc), exc.hint) from None
    except Unreadable:
        raise unreadable(verb, user_view, f"ntdll of pid {pid}", mem.error) from None
    target = Target(mem, layouts)
    unlisted = "RtlpProcessHeaps" not in layouts.symbols
    if unlisted or want_peb:
        target.teb = await _a_teb(c, pid, mem.deadline - time.monotonic())
        if unlisted and not target.teb:
            raise Refused(verb, "unsupported_build", "this ntdll keeps no heap list "
                          "and no thread's TEB is readable to reach the PEB's",
                          "use action='regions' to see what memory it has")
    return target
