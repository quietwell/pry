"""Emulate tool registration for the pry MCP server.

Wraps the exact code that used to live inline inside ``build_server``.
Every symbol the closure closes over is re-exported by ``.common`` —
``from .common import *`` brings in the pydantic types, the
``AgentClient`` / ``FindingsLedger`` / ``IdaBridge`` handles, the
``READONLY_*`` annotations, the ``PRIMARY_TARGET`` default, and every
``_helper`` function.
"""

from __future__ import annotations

from .. import _artifacts as _art_index
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

# module-level so the lazy action-enum annotation resolves.
EMU_ACTIONS = ["create", "load_shellcode", "load_pe", "run", "step",
               "api_calls", "regs", "set_regs", "mem_read", "mem_write",
               "map", "unmap", "hook_add", "hook_remove",
               "snapshot", "restore", "seed_from_target",
               "close", "list", "actions"]


def register(mcp, ctx: Context) -> None:
    """Register the ``emulate_manage`` tool on *mcp*, using *ctx* for state."""
    # ------------------------------------------------------------ emulate_manage --

    _EMU_ACTION_HELP = {
        "actions": {"one_liner": "this list — per-verb help",
                    "key_args": "none",
                    "example": "emulate_manage(action='actions')"},
        "create": {"one_liner": "start an emulation session: speakeasy "
                                "(default; emulates Windows and its APIs) or "
                                "unicorn (bare CPU, snapshots, "
                                "seed_from_target)",
                   "key_args": "arch, engine",
                   "example": "emulate_manage(action='create')"},
        "load_shellcode": {"one_liner": "load raw code into the session",
                           "key_args": "session_id, bytes_hex | code | path, "
                                       "entry (its address)",
                           "example": "emulate_manage(action='load_shellcode', "
                                      "session_id='e0001', "
                                      "bytes_hex='4831c0c3')"},
        "load_pe": {"one_liner": "load a program, DLL or driver, 32 or 64 bit "
                                 "(speakeasy)",
                    "key_args": "session_id, path (a name under artifacts/ or "
                                "a full path), cmdline",
                    "example": "emulate_manage(action='load_pe', "
                               "session_id='e0001', path='x.sys')"},
        "run": {"one_liner": "run until the code ends, `until` or a limit; the "
                             "next run goes on from there. halt_reason 'ok' = "
                             "it ended. Lists the API calls, and in "
                             "faked_apis those the emulator only pretends to "
                             "have. real_dlls: the C/C++ runtime DLLs whose "
                             "own code ran ('msvcp140+0x…' in api_calls is a "
                             "call they made). For a driver also its devices "
                             "and IRP handlers",
                "key_args": "session_id, until, max_ins, timeout_s, "
                            "all_entries (also call a DLL's exports / a "
                            "driver's IRP handlers and unload routine)",
                "example": "emulate_manage(action='run', "
                           "session_id='e0001', timeout_s=20)"},
        "step": {"one_liner": "execute the next n instructions",
                 "key_args": "session_id, n",
                 "example": "emulate_manage(action='step', "
                            "session_id='e0001', n=10)"},
        "api_calls": {"one_liner": "every Windows API call since the load, "
                                   "with arguments and result (run shows only "
                                   "the first and last ones)",
                      "key_args": "session_id, filter (part of a line), "
                                  "offset, limit",
                      "example": "emulate_manage(action='api_calls', "
                                 "session_id='e0001', filter='CreateFile')"},
        "regs": {"one_liner": "read the emulated register bank",
                 "key_args": "session_id",
                 "example": "emulate_manage(action='regs', "
                            "session_id='e0001')"},
        "set_regs": {"one_liner": "write emulated registers",
                     "key_args": "session_id, regs_json",
                     "example": "emulate_manage(action='set_regs', "
                                "session_id='e0001', "
                                "regs_json='{\"rsp\":\"0x...\"}')"},
        "mem_read": {"one_liner": "read emulated memory",
                     "key_args": "session_id, address, size",
                     "example": "emulate_manage(action='mem_read', "
                                "session_id='e0001', address='0x...', "
                                "size=64)"},
        "mem_write": {"one_liner": "write emulated memory",
                      "key_args": "session_id, address, bytes_hex",
                      "example": "emulate_manage(action='mem_write', "
                                 "session_id='e0001', address='0x50000000', "
                                 "bytes_hex='90')"},
        "map": {"one_liner": "map a region into the emulated address space",
                "key_args": "session_id, address, size, prot, label",
                "example": "emulate_manage(action='map', "
                           "session_id='e0001', address='0x50000000', "
                           "size=0x1000)"},
        "unmap": {"one_liner": "unmap a region",
                  "key_args": "session_id, address, size",
                  "example": "emulate_manage(action='unmap', "
                             "session_id='e0001', address='0x50000000', "
                             "size=0x1000)"},
        "hook_add": {"one_liner": "hook an API ('kernel32!Create*') or an "
                                  "address. hook_action log: report it in "
                                  "events | return: answer return_value in "
                                  "its place | skip: an API answers 0, at an "
                                  "address one instruction is left out",
                     "key_args": "session_id, kind (api|addr), api | "
                                 "address, hook_action, return_value",
                     "example": "emulate_manage(action='hook_add', "
                                "session_id='e0001', kind='api', "
                                "api='kernel32!VirtualAlloc', "
                                "hook_action='log')"},
        "hook_remove": {"one_liner": "remove a hook",
                        "key_args": "session_id, hook_id",
                        "example": "emulate_manage(action='hook_remove', "
                                   "session_id='e0001', hook_id='h0001')"},
        "snapshot": {"one_liner": "capture session state for later restore "
                                  "(engine='unicorn')",
                     "key_args": "session_id",
                     "example": "emulate_manage(action='snapshot', "
                                "session_id='e0001')"},
        "restore": {"one_liner": "roll back to a snapshot",
                    "key_args": "session_id, snap_id",
                    "example": "emulate_manage(action='restore', "
                               "session_id='e0001', snap_id='s0001')"},
        "seed_from_target": {"one_liner": "copy live memory into the session "
                                          "(engine='unicorn'), and with the "
                                          "target stopped in debug_manage "
                                          "also the thread's registers and "
                                          "TEB; then run or step on from "
                                          "there",
                             "key_args": "session_id, pid, address + size | "
                                         "regions_json",
                             "example": "emulate_manage(action='seed_from_target', "
                                        "session_id='e0001', pid=1234, "
                                        "address='0x7ff600000000', size=0x1000)"},
        "close": {"one_liner": "tear down a session",
                  "key_args": "session_id",
                  "example": "emulate_manage(action='close', "
                             "session_id='e0001')"},
        "list": {"one_liner": "list emulation sessions",
                 "key_args": "none",
                 "example": "emulate_manage(action='list')"},
    }

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def emulate_manage(action: Annotated[str, Field(json_schema_extra={"enum": EMU_ACTIONS})],
                              session_id: str = "",
                              arch: str = "x64",
                              engine: str = "speakeasy",
                              bytes_hex: str = "",
                              code: str = "",
                              path: str = "",
                              entry: int | str = 0,
                              cmdline: str = "",
                              until: int | str = 0,
                              max_ins: int = 0,
                              timeout_s: float = 10.0,
                              all_entries: bool = False,
                              n: int = 1,
                              address: int | str = 0,
                              size: int = 0,
                              prot: str = "rwx",
                              label: str = "",
                              regs_json: str = "{}",
                              kind: str = "api",
                              api: str = "",
                              hook_action: str = "log",
                              return_value: int | str = 0,
                              hook_id: str = "",
                              snap_id: str = "",
                              view: str = "user",
                              pid: int = 0,
                              regions_json: str = "[]",
                              target: str = "",
                              filter: str = "",
                              offset: int = 0,
                              limit: int = 0,
                              cursor: str = "") -> str:
        """Run shellcode, programs, DLLs and drivers in an emulator, off
        the target: create → load_shellcode/load_pe → run/step/regs/mem_*/
        hook_*/api_calls → close. Codegen extra required.
        To call ONE function of a binary with typed args (and compare it
        with a C reconstruction) use reconstruct_manage call/verify.
        Per-verb help: emulate_manage(action='actions')."""
        args = {"action": action, "session_id": session_id,
                "arch": arch, "engine": engine}

        async def run() -> str:
            if action not in EMU_ACTIONS:
                return _unknown_action("emulate_manage", action, EMU_ACTIONS, _EMU_ACTION_HELP)
            if action == "actions":
                return _actions_help("emulate_manage", _EMU_ACTION_HELP)

            # Lazy import so a missing codegen extra doesn't gate the whole
            # tool registration.
            try:
                from ... import emulate as _emu
            except Exception as exc:  # pragma: no cover
                return _j({"ok": False, "kind": "codegen_extra_missing",
                           "error": f"emulate_manage: {exc}",
                           "hint": "pip install 'pry[codegen]'"})

            if action == "create":
                try:
                    s = _emu.create_session(arch=arch, engine=engine)
                except _emu.CodegenUnavailable as exc:
                    return _codegen_extra_err(exc)
                except Exception as exc:
                    return _j({"ok": False, "kind": "engine_init_failed",
                               "error": f"emulate_manage create: {exc}",
                               "hint": "try engine='unicorn' if speakeasy is broken"})
                return _j({"ok": True, **s.summary()})

            if action == "list":
                return _j({"ok": True, "sessions": _emu.list_sessions()})

            if action == "close":
                # Waits for an in-flight run/step on this session first
                # (the per-session lock) — freeing a unicorn handle under
                # a running worker thread was a native crash.
                ok = await _emu.close_session_locked(session_id)
                if not ok:
                    return _j({"ok": False, "kind": "unknown_session",
                               "error": f"close: no session {session_id!r}",
                               "session_id": session_id, "closed": False})
                return _j({"ok": True, "session_id": session_id,
                           "closed": True})

            # All other actions need a live session.
            try:
                s = _emu.get_session(session_id)
            except KeyError as exc:
                return _j({"ok": False, "kind": "no_session",
                           "error": str(exc),
                           "hint": "create one with emulate_manage(action='create')"})

            # One operation at a time per session (run/step in a worker
            # thread vs. regs/mem/hook/close on the loop).
            async with s.lock:
                if s.closed:
                    return _j({"ok": False, "kind": "no_session",
                               "error": f"emulator session {session_id!r} "
                                        "was closed",
                               "hint": "create one with emulate_manage("
                                       "action='create')"})
                return await _session_op(s, _emu)

        async def _session_op(s, _emu) -> str:
            def _regs() -> dict[str, str]:
                return {k: hex(v) for k, v in s.engine.read_regs().items()}

            def _loaded(out: dict) -> str:
                """Say which load options the engine could not honour."""
                notes = list(getattr(s.engine, "load_notes", None) or [])
                if notes:
                    out["not_applied"] = notes
                    out["warnings"] = notes
                return _j_hex(out)

            if action == "load_shellcode":
                data = b""
                if bytes_hex:
                    try:
                        data = bytes.fromhex(bytes_hex.replace(" ", "").replace(",", ""))
                    except ValueError as exc:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": f"bytes_hex: {exc}"})
                elif code:
                    from ...codegen import AssembleError
                    from ...codegen import assemble as _asm
                    try:
                        entry_i = _addr(entry, "entry") if entry else 0
                        data, _cnt, _lbls = _asm(code, s.engine.code_arch,
                                                   address=entry_i)
                    except AssembleError as exc:
                        return _j({"ok": False, "kind": exc.kind,
                                   "error": str(exc)})
                    except Exception as exc:
                        return _codegen_extra_err(exc)
                elif path:
                    try:
                        from pathlib import Path
                        data = Path(_art_index.local_source(
                            ctx.cfg, path)).read_bytes()
                    except Exception as exc:
                        return _j({"ok": False, "kind": "read_failed",
                                   "error": f"path: {exc}"})
                else:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "load_shellcode: supply bytes_hex, code, or path"})
                entry_i = _addr(entry, "entry") if entry else 0
                try:
                    ep = await asyncio.to_thread(
                        s.engine.load_shellcode, data, entry_i)
                except Exception as exc:
                    return _j({"ok": False, "kind": "load_failed",
                               "error": f"load_shellcode: {exc}"})
                s.cursor = ep
                return _loaded({"ok": True, "entry": hex(ep),
                                "arch": s.engine.arch, "size": len(data)})

            if action == "load_pe":
                if not path:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "load_pe: `path` required"})
                source = _art_index.local_source(ctx.cfg, path)
                try:
                    ep = await asyncio.to_thread(
                        s.engine.load_pe, source, cmdline)
                except _emu.CodegenUnavailable as exc:
                    return _j({"ok": False, "kind": "not_supported",
                               "error": f"load_pe: {exc.backend}",
                               "hint": "create the session with "
                                       "engine='speakeasy'"})
                except Exception as exc:
                    return _j({"ok": False, "kind": "load_failed",
                               "error": f"load_pe: {exc}"})
                s.cursor = ep
                return _loaded({"ok": True, "entry": hex(ep),
                                "image_base": hex(s.engine.base),
                                "arch": s.engine.arch, "path": source})

            if action in ("run", "step"):
                try:
                    if action == "step":
                        result = await asyncio.to_thread(
                            s.engine.step, int(n or 1))
                    else:
                        result = await asyncio.to_thread(
                            s.engine.run,
                            until=_addr(until, "until") if until else 0,
                            max_ins=int(max_ins),
                            timeout_s=float(timeout_s),
                            **({"all_entries": True} if all_entries else {}))
                except Exception as exc:
                    return _j({"ok": False, "kind": f"{action}_failed",
                               "error": f"{action}: {exc}"})
                end = result.pop("end_ip")
                result["start_ip"] = hex(result["start_ip"])
                if result["halt_reason"] == "ok":
                    # It returned out of the code: that address says nothing,
                    # and the next run starts at the entry.
                    s.cursor = s.engine.entry
                else:
                    s.cursor = end
                    result["end_ip"] = hex(end)
                for row in result.get("errors", ()):
                    for key in ("pc", "address"):
                        if isinstance(row.get(key), int):
                            row[key] = hex(row[key])
                # The registers save the caller a round trip.
                result["final_regs"] = _regs()
                return _j_hex({"ok": True, **result})

            if action == "api_calls":
                if s.engine.kind != "speakeasy":
                    return _j({"ok": False, "kind": "not_supported",
                               "error": "this session has no Windows APIs",
                               "hint": "create the session with "
                                       "engine='speakeasy'"})
                return _j(_list_envelope(
                    s.engine.api_log, tool="emulate_manage",
                    action="api_calls", filter=filter, offset=offset,
                    limit=limit, cursor=cursor, default_limit=200,
                    global_cap=ctx.cfg.mcp_max_items()))

            if action == "regs":
                return _j_hex({"ok": True, "regs": _regs()})

            if action == "set_regs":
                try:
                    payload = json.loads(regs_json)
                    if not isinstance(payload, dict):
                        raise ValueError("regs_json must be a JSON object")
                    s.engine.write_regs(payload)
                except Exception as exc:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"set_regs: {exc}"})
                return _j_hex({"ok": True, "regs": _regs()})

            if action == "mem_read":
                addr_i = _addr(address, "address")
                n_bytes = int(size or 16)
                try:
                    blob = s.engine.mem_read(addr_i, n_bytes)
                except Exception as exc:
                    return _j({"ok": False, "kind": "mem_read_failed",
                               "error": f"mem_read: {exc}"})
                return _j_hex({"ok": True, "address": addr_i,
                                "size": len(blob),
                                "bytes_hex": blob.hex()})

            if action == "mem_write":
                addr_i = _addr(address, "address")
                if not bytes_hex:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "mem_write: bytes_hex required"})
                try:
                    data = bytes.fromhex(bytes_hex.replace(" ", "").replace(",", ""))
                except ValueError as exc:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"bytes_hex: {exc}"})
                try:
                    written = s.engine.mem_write(addr_i, data)
                except Exception as exc:
                    return _j({"ok": False, "kind": "mem_write_failed",
                               "error": f"mem_write: {exc}"})
                return _j_hex({"ok": True, "address": addr_i,
                                "written": written})

            if action == "map":
                addr_i = _addr(address, "address")
                try:
                    s.engine.mem_map(addr_i, int(size or 0x1000),
                                       prot=prot, label=label)
                except NotImplementedError as exc:
                    return _j({"ok": False, "kind": "not_supported",
                               "error": str(exc)})
                except Exception as exc:
                    return _j({"ok": False, "kind": "map_failed",
                               "error": f"map: {exc}"})
                return _j_hex({"ok": True, "address": addr_i,
                                "size": int(size or 0x1000),
                                "prot": prot, "label": label})

            if action == "unmap":
                addr_i = _addr(address, "address")
                try:
                    s.engine.mem_unmap(addr_i, int(size or 0x1000))
                except NotImplementedError as exc:
                    return _j({"ok": False, "kind": "not_supported",
                               "error": str(exc)})
                except Exception as exc:
                    return _j({"ok": False, "kind": "unmap_failed",
                               "error": f"unmap: {exc}"})
                return _j_hex({"ok": True, "address": addr_i,
                                "size": int(size or 0x1000)})

            if action == "hook_add":
                if hook_action not in ("log", "skip", "return"):
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"hook_action {hook_action!r}: expected "
                                        "log | skip | return"})
                spec: dict[str, Any] = {"kind": kind, "action": hook_action}
                if kind == "api":
                    spec["api"] = api
                if kind == "addr":
                    spec["address"] = address
                if hook_action == "return":
                    spec["return_value"] = return_value
                try:
                    hid = s.engine.add_hook(spec)
                except Exception as exc:
                    return _j({"ok": False, "kind": "hook_failed",
                               "error": f"hook_add: {exc}"})
                return _j({"ok": True, "hook_id": hid,
                           "spec": {k: (str(v) if not isinstance(v, (int, str, bool)) else v)
                                    for k, v in spec.items()}})

            if action == "hook_remove":
                try:
                    ok = s.engine.remove_hook(hook_id)
                except NotImplementedError as exc:
                    return _j({"ok": False, "kind": "not_supported",
                               "error": str(exc), "hook_id": hook_id,
                               "removed": False})
                if not ok:
                    return _j({"ok": False, "kind": "unknown_hook",
                               "error": f"hook_remove: no hook_id {hook_id!r}",
                               "hook_id": hook_id, "removed": False})
                return _j({"ok": True, "hook_id": hook_id, "removed": True})

            if action == "snapshot":
                try:
                    snap = s.engine.snapshot()
                except NotImplementedError as exc:
                    return _j({"ok": False, "kind": "not_supported",
                               "error": str(exc),
                               "hint": "engine=unicorn supports snapshots today"})
                except Exception as exc:
                    return _j({"ok": False, "kind": "snapshot_failed",
                               "error": f"snapshot: {exc}"})
                sid = s.add_snapshot(snap, label=label)
                return _j({"ok": True, "snap_id": sid, "label": label})

            if action == "restore":
                snap = s.snapshots.get(snap_id)
                if snap is None:
                    return _j({"ok": False, "kind": "no_snapshot",
                               "error": f"restore: no snapshot {snap_id!r}"})
                try:
                    s.engine.restore(snap)
                except NotImplementedError as exc:
                    return _j({"ok": False, "kind": "not_supported",
                               "error": str(exc)})
                except Exception as exc:
                    return _j({"ok": False, "kind": "restore_failed",
                               "error": f"restore: {exc}"})
                return _j_hex({"ok": True, "snap_id": snap_id,
                               "regs": _regs()})

            if action == "seed_from_target":
                if s.engine.kind != "unicorn":
                    return _j({"ok": False, "kind": "not_supported",
                               "error": "seed_from_target: a speakeasy session "
                                        "has its own Windows, not the target's",
                               "hint": "emulate_manage(action='create', "
                                       "engine='unicorn')"})
                try:
                    regions = json.loads(regions_json)
                    if not isinstance(regions, list):
                        raise ValueError("regions_json must be a JSON array")
                except Exception as exc:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"regions_json: {exc}"})
                if size and not address:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "seed_from_target: size= needs "
                                        "address="})
                if address:
                    regions.append({"address": _addr(address, "address"),
                                    "size": int(size or 0x1000)})
                try:
                    c = ctx.session.require_client(target or view)
                except Exception as exc:
                    return _j({"ok": False, "kind": "no_target",
                               "error": f"seed_from_target: {exc}",
                               "hint": "target_manage(action='connect') first"})
                try:
                    result = await _emu.seed_from_target(
                        s, client=c,
                        view=view, pid=pid, regions=regions,
                    )
                except Exception as exc:
                    return _j({"ok": False, "kind": "seed_failed",
                               "error": f"seed_from_target: {exc}"})
                if not result["regions_loaded"] and not result["regs_written"]:
                    result["warnings"] = [
                        *result.get("warnings", ()),
                        "nothing was seeded: name memory with address= "
                        "(plus size=) or regions_json=, and registers need "
                        "a debug_manage session on the target"]
                result["regs_written"] = {
                    k: hex(v) for k, v in result["regs_written"].items()}
                return _j_hex(result)

            return _unknown_action("emulate_manage", action, EMU_ACTIONS, _EMU_ACTION_HELP)

        return await _guard_pure(ctx, "emulate_manage", action, args, run)
