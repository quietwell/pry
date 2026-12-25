"""``clr_manage``: the .NET side of a running process or of a process dump.

The work is done by :mod:`pry.clr`: a helper on this PC that understands .NET and
reads the target's memory through the connected view. Nothing is installed or
started on the target, and nothing in it is changed. The tool writes on this PC
only, below ``artifacts/clr``: Microsoft's debugging DLLs (``dac``, and ``incoming``
while one comes from the target), saved assemblies, snapshots of the compiled code
(``jit``) and exports of it.

A module per group of verbs; :mod:`._common` has what they share: which target a
call is about, its time and budget, and what its answer may claim.
"""
from __future__ import annotations

from ..common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from ..context import Context
from ..mem.heap_open import Refused
from ._assemblies import decompile, dump_assembly
from ._code import method_at
from ._common import TIMEOUT_S, Look, page_of
from ._heap import heap_stat
from ._help import CLR_ACTION_HELP
from ._inventory import close, modules, runtimes
from ._jit import export_symbols, jit_diff, jit_snapshot
from ._objects import find_objects, object_info, read_path, statics
from ._pages import Pages
from ._threads import stack, threads

CLR_ACTIONS = ["runtimes", "modules", "method_at", "threads", "stack", "heap_stat",
               "find_objects", "object", "statics", "read_path",
               "dump_assembly", "decompile", "jit_snapshot", "jit_diff", "export_symbols",
               "close", "actions"]


def register(mcp, ctx: Context) -> None:
    """Register the ``clr_manage`` tool on *mcp*."""
    pages = Pages()

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def clr_manage(
            action: Annotated[str, Field(json_schema_extra={"enum": CLR_ACTIONS})],
            pid: int = 0,
            path: str = "",
            sha256: str = "",
            name: str = "",
            runtime: int = -1,
            address: Any = 0,
            addresses: list[Any] | None = None,
            tid: int = 0,
            max_frames: int = 64,
            module: str = "",
            type: str = "",
            value: str = "",
            where: Any = None,
            derived: bool = False,
            max_chars: int = 0,
            from_char: int = 0,
            token: Any = 0,
            ngen: Any = None,
            before: str = "",
            after: str = "",
            timeout_s: float = TIMEOUT_S,
            options: Any = None,
            filter: Any = "",
            fields: list[str] | None = None,
            limit: int = 0,
            offset: int = 0,
            cursor: str = "",
            summary: bool = False,
            verbosity: str = "normal") -> str:
        """The .NET side of a process (pid=) or a process dump (path= /
        sha256=). Start with runtimes. Then: what is it doing -> threads,
        stack; which method is at a code address -> method_at; a value inside
        the program -> read_path from a static field, or statics,
        find_objects, object; what fills its memory -> heap_stat; what does
        its code do -> modules, decompile, dump_assembly; what did it compile
        -> jit_snapshot, jit_diff, export_symbols (for IDA / Ghidra). Nothing
        is installed, started or changed on the target; files go to
        artifacts/clr on this PC. consistency is 'dump' (one moment) or 'live'
        (it ran on meanwhile: `stable` and kind 'unstable' mark what did not
        hold). Look at coverage before you conclude that something is not
        there. For a .NET file on disk use bin_manage(action='dotnet').
        Per-verb help: clr_manage(action='actions', verb='<verb>')."""
        args = {"action": action, "pid": pid, "path": path or sha256, "name": name,
                "runtime": runtime, "tid": tid, "module": module, "type": type,
                "before": before, "after": after, "verbosity": verbosity,
                "fields": fields or [], "filter": filter}

        async def run() -> Any:
            if action not in CLR_ACTIONS:
                return _unknown_action("clr_manage", action, CLR_ACTIONS, CLR_ACTION_HELP)
            if action == "actions":
                return _actions_help("clr_manage", CLR_ACTION_HELP)
            try:
                if action == "close":
                    return await close(ctx, name=name, pid=pid, path=path,
                                       sha256=sha256)
                page = page_of(action, limit=limit, offset=offset, cursor=cursor,
                               fields=fields, filter=filter, summary=summary)
                if action == "jit_diff" and not (pid or path or sha256):
                    look = Look.at_files(ctx, action, timeout_s=timeout_s, options=options,
                                         page=page, pages=pages)
                    return await jit_diff(look, page, runtime=runtime, before=before,
                                          after=after)
                look = await Look.at(ctx, action, pid=pid, path=path, sha256=sha256,
                                     name=name, timeout_s=timeout_s, options=options,
                                     page=page, pages=pages)
                if action == "runtimes":
                    return await runtimes(look, page)
                if action == "modules":
                    return await modules(look, page, runtime=runtime)
                if action == "method_at":
                    return await method_at(look, page, runtime=runtime, address=address,
                                           addresses=addresses)
                if action == "threads":
                    return await threads(look, page, runtime=runtime)
                if action == "stack":
                    return await stack(look, page, runtime=runtime, tid=tid,
                                       max_frames=max_frames)
                if action == "heap_stat":
                    return await heap_stat(look, page, runtime=runtime)
                if action == "find_objects":
                    return await find_objects(look, page, runtime=runtime, type=type,
                                              where=where, derived=derived)
                if action == "object":
                    return await object_info(look, page, runtime=runtime, address=address,
                                             type=type, max_chars=max_chars)
                if action == "statics":
                    return await statics(look, page, runtime=runtime, type=type,
                                         max_chars=max_chars)
                if action == "read_path":
                    return await read_path(look, page, runtime=runtime, value=value, type=type,
                                           max_chars=max_chars, from_char=from_char)
                if action == "dump_assembly":
                    return await dump_assembly(look, page, runtime=runtime, module=module)
                if action == "decompile":
                    return await decompile(look, page, runtime=runtime, module=module,
                                           type=type, token=token)
                if action == "jit_snapshot":
                    return await jit_snapshot(look, page, runtime=runtime, ngen=ngen)
                if action == "jit_diff":
                    return await jit_diff(look, page, runtime=runtime, before=before,
                                          after=after)
                return await export_symbols(look, page, runtime=runtime, ngen=ngen)
            except Refused as refusal:
                return refusal.body

        return await _guard(ctx, "clr_manage", action, args, run)
