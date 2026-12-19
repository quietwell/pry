"""``process_list`` verb body.

Phase R5 move — lifted verbatim from ``mem.py``'s ``register()`` closure.
"""

from __future__ import annotations

from typing import Any

from ..._coverage import coverage as _coverage
from .._runtime.envelope import _list_envelope
from .._runtime.response import _hexify_dict


async def handle_process_list(ctx, c, *, with_cmdline: bool,
                              filter: Any, fields: list[str] | None,
                              summary: bool, limit: int, offset: int,
                              max_results: int, exact_pid: int = 0) -> str:
    res = await c.mem_processes(with_cmdline=with_cmdline, full=True)
    procs = (res.get("processes") if isinstance(res, dict)
             else res) or []
    if exact_pid:
        # Identity lookup (process_manage get): integer equality. The
        # filter={'pid': N} it used to ride is a SUBSTRING match, so pid=12
        # could answer with pid 1234.
        procs = [p for p in procs
                 if isinstance(p, dict)
                 and int(p.get("pid") or 0) == int(exact_pid)]
        if not procs:
            return {"ok": False, "kind": "not_found",
                    "error": f"process_manage.get: pid {exact_pid} not found",
                    "hint": "the process may have exited; "
                            "process_manage(action='list') shows live pids"}
    eff_limit = limit or max_results
    env = _list_envelope(
        procs, tool="memory_manage", action="process_list",
        limit=eff_limit, offset=offset,
        fields=fields or (),
        filter=filter,
        summary=summary,
        global_cap=ctx.cfg.mcp_max_items(),
        extras={"source": res.get("source")
                if isinstance(res, dict) else "agent"},
    )
    env["coverage"] = _coverage("enumeration", "complete")
    return _hexify_dict(env, add_int_mirror=True)
