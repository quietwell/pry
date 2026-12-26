"""Binary-analysis tool registration — ``bin_manage``.

Static analysis of binaries the orchestrator already holds: module dumps
under ``artifacts/`` (``file_manage dump_module`` / ``moddump`` output),
auto-spilled payloads, or a live module's in-memory image pulled through
the connected view (``source="memory"``).

This is the knife-derived surface: it parses PE structure and runs
extraction/audit passes WITHOUT opening IDA. Deep disassembly-level work
(function recovery, CFG, xrefs, decompile) still lives behind
``ida_manage`` — bin_manage answers the triage questions.

Path inputs are sandboxed to ``artifacts_dir`` (same rule as
``grep_artifact``); a bare 64-hex ``sha256`` resolves through the spill
store. ``source="memory"`` reads the target and needs a connected view.
"""

from __future__ import annotations

import asyncio

from .. import _coverage
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

_BIN_ACTIONS = [
    "info", "sections", "imports", "exports", "hashes", "imphash",
    # function extents from the exception directory (.pdata) and a
    # padding-only code-cave scan with a purity percentage.
    "functions", "caves",
    # .NET header, metadata tables, app host and single-file detection
    "dotnet",
    "sec", "strings", "iocs", "entropy", "scan", "pattern_scan", "caps",
    "funcs", "disasm_func", "xrefs", "paths", "callgraph", "cfg",
    "irp_surface", "ioctl_surface", "audit", "diff", "pseudo",
    "gadgets", "gadget_check", "chain_check",
    # background function-inventory builds for big images
    "analyze", "analyze_status", "analyze_list",
    # discoverability
    "actions",
]

# Engine actions whose results carry a static-analysis coverage block
# (cfg / xrefs / rop gadget passes / ioctl_surface).
_ANALYSIS_COVERAGE_ACTIONS = frozenset({
    "cfg", "xrefs", "gadgets", "gadget_check", "chain_check",
    "ioctl_surface",
})

# Native code recovery run on an IL-only image decodes IL as machine code.
_NATIVE_CODE_ACTIONS = frozenset({
    "funcs", "disasm_func", "xrefs", "paths", "callgraph", "cfg", "pseudo"})
_IL_ONLY = ("this is an IL-only .NET image: its methods are IL, which native "
            "code recovery does not apply to, so these results do not describe "
            "the program; bin_manage(action='dotnet', category='methods') "
            "lists its methods")

_BIN_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "bin_manage(action='actions')"},
    "info": {"one_liner": "PE headers — timestamps, cert table, Rich "
                          "header, debug dir; managed = the .NET summary, "
                          "or null",
             "key_args": "path | sha256 | module+pid",
             "example": "bin_manage(action='info', sha256='...')"},
    "sections": {"one_liner": "section table + per-section entropy",
                 "key_args": "path | sha256 | module+pid",
                 "example": "bin_manage(action='sections', "
                            "module='ntdll.dll', pid=4812)"},
    "functions": {"one_liner": "function extents from the exception "
                               "directory (.pdata RUNTIME_FUNCTION "
                               "table); gaps=true returns the spans "
                               "NOT covered by any function instead",
                  "key_args": "path | sha256 | module+pid, gaps",
                  "example": "bin_manage(action='functions', "
                             "module='ntdll.dll', pid=4812)"},
    "dotnet": {"one_liner": ".NET metadata, read without running anything. "
                            "category= summary (default: il | mixed | "
                            "readytorun | ngen | apphost | single_file | "
                            "nativeaot | none, identity, target framework, "
                            "counts), assemblies (itself and its references; "
                            "the bundled files of a single-file app), types, "
                            "methods (with signatures; code= il | pinvoke | "
                            "native (machine code from C++/CLI at rva, no "
                            "IL) | marked_native (it says so, but may have "
                            "IL: see clr_manage(action='decompile')) | "
                            "runtime | internal_call | none), pinvoke, "
                            "resources, "
                            "strings (literals in the code). A text filter "
                            "on methods and pinvoke also finds 'Type.Method', "
                            "whole or in part; a constructor is 'Type..ctor'",
               "key_args": "path | sha256 | module+pid, category, filter, "
                           "limit, offset",
               "example": "bin_manage(action='dotnet', sha256='...', "
                          "category='methods', filter='TextBox.set_Text')"},
    "caves": {"one_liner": "code caves — runs of PURE padding in "
                           "executable sections, each row carrying its "
                           "purity percentage, aligned usable sub-range "
                           "and whether it sits in a .pdata gap "
                           "(min_purity=100 by default: pure padding "
                           "only)",
              "key_args": "path | sha256 | module+pid, min_size, "
                          "fill_bytes, min_purity, align, sections, "
                          "include_section_slack",
              "example": "bin_manage(action='caves', "
                         "module='ntdll.dll', pid=4812, min_size=32)"},
    "imports": {"one_liner": "flat import rows (dll, name|ordinal, "
                             "thunk_va; live source adds iat_value = the "
                             "bound slot content) — filter={'dll': …} "
                             "narrows; module_manage(action='imports') "
                             "adds the resolved module + hook check",
                "key_args": "path | sha256 | module+pid",
                "example": "bin_manage(action='imports', sha256='...')"},
    "exports": {"one_liner": "export table",
                "key_args": "path | sha256 | module+pid",
                "example": "bin_manage(action='exports', sha256='...')"},
    "hashes": {"one_liner": "sha256 + authentihash + per-section digests",
               "key_args": "path | sha256 | module+pid",
               "example": "bin_manage(action='hashes', sha256='...')"},
    "imphash": {"one_liner": "import hash (pefile convention)",
                "key_args": "path | sha256 | module+pid",
                "example": "bin_manage(action='imphash', sha256='...')"},
    "sec": {"one_liner": "security posture — signing, mitigations "
                         "(CFG/GS/ASLR), cert chain",
            "key_args": "path | sha256 | module+pid",
            "example": "bin_manage(action='sec', sha256='...')"},
    "strings": {"one_liner": "extract printable strings (raw bytes, no PE "
                             "parse needed)",
                "key_args": "path | sha256 | module+pid, min_len",
                "example": "bin_manage(action='strings', sha256='...', "
                           "min_len=8)"},
    "iocs": {"one_liner": "extract indicators — URLs, IPs, registry "
                          "paths, file paths",
             "key_args": "path | sha256 | module+pid",
             "example": "bin_manage(action='iocs', sha256='...')"},
    "entropy": {"one_liner": "whole-blob + windowed entropy profile",
                "key_args": "path | sha256 | module+pid, buckets",
                "example": "bin_manage(action='entropy', sha256='...')"},
    "scan": {"one_liner": "built-in signature + packer-section scan "
                          "over the image (crypto tables, packer "
                          "markers). For a CUSTOM byte pattern use "
                          "bin_manage(action='pattern_scan') on the same "
                          "source; memory_manage scan_start is for LIVE "
                          "memory only",
             "key_args": "path | sha256 | module+pid",
             "example": "bin_manage(action='scan', sha256='...')"},
    "pattern_scan": {"one_liner": "IDA-style byte-pattern search over "
                                  "the source ('?' / '??' = one wildcard "
                                  "byte, '6?' / '?F' pin a nibble). Each "
                                  "hit carries file offset, RVA, VA, "
                                  "containing section and whether it is "
                                  "executable; a hit outside every "
                                  "raw-backed section is reported with "
                                  "in_section=false. Zero hits report "
                                  "the longest matching prefix so a "
                                  "stale signature shows where it "
                                  "diverged",
                     "key_args": "path | sha256 | module+pid, pattern, "
                                 "limit, offset, fields, summary",
                     "example": "bin_manage(action='pattern_scan', "
                                "path='SteamService.dll', "
                                "pattern='55 8B EC 83 EC ?? 53 56')"},
    "caps": {"one_liner": "capability inference — what the binary can "
                          "do (heuristic)",
             "key_args": "path | sha256 | module+pid",
             "example": "bin_manage(action='caps', sha256='...')"},
    "funcs": {"one_liner": "function inventory (paged); xrefs_in = code "
                           "sites that call or tail-jump to the function; "
                           "found_by = how a function was found that neither "
                           ".pdata nor the exports list (call, tail, guard, "
                           "seh, tls, unwind, catch; pointer = inferred from "
                           "its address being stored)",
              "key_args": "path | sha256 | module+pid, limit, offset, "
                          "max_instructions (decode budget, default "
                          "6000000)",
              "example": "bin_manage(action='funcs', sha256='...')"},
    "disasm_func": {"one_liner": "disassemble one function (a big "
                                 "image with a cold cache recovers just "
                                 "this function inline, mode="
                                 "'single_function'; a raw live range: "
                                 "memory_manage(action='disasm', "
                                 "address, size))",
                    "key_args": "path | sha256 | module+pid, func",
                    "example": "bin_manage(action='disasm_func', "
                               "sha256='...', func='0x1000')"},
    "xrefs": {"one_liner": "xrefs to an address/string: kind=call (what "
                           "funcs counts as xrefs_in), jump (between the "
                           "ranges of one function) or data",
              "key_args": "path | sha256 | module+pid, target",
              "example": "bin_manage(action='xrefs', sha256='...', "
                         "target='0x1000')"},
    "paths": {"one_liner": "execution paths between two points",
              "key_args": "path | sha256 | module+pid, func, target",
              "example": "bin_manage(action='paths', sha256='...', "
                         "func='0x1000', target='0x1400')"},
    "callgraph": {"one_liner": "function call graph",
                  "key_args": "path | sha256 | module+pid, func",
                  "example": "bin_manage(action='callgraph', sha256='...')"},
    "cfg": {"one_liner": "control-flow graph for a function, with its "
                         "switches (case values) and the indirect jumps not "
                         "followed",
            "key_args": "path | sha256 | module+pid, func",
            "example": "bin_manage(action='cfg', sha256='...', "
                       "func='0x1000')"},
    "irp_surface": {"one_liner": "driver IRP dispatch handlers (confidence "
                                 "proven|heuristic), device names, kernel "
                                 "primitives",
                    "key_args": "path | sha256 | module+pid",
                    "example": "bin_manage(action='irp_surface', "
                               "sha256='...')"},
    "ioctl_surface": {"one_liner": "driver IOCTL codes per device-control "
                                   "handler; coverage 'partial' says what "
                                   "was not read",
                      "key_args": "path | sha256 | module+pid",
                      "example": "bin_manage(action='ioctl_surface', "
                                 "sha256='...')"},
    "audit": {"one_liner": "bundled security audit — surfaces + "
                           "dangerous-API hits; confirmed_direct = direct "
                           "calls from entry/exports reach the site",
              "key_args": "path | sha256 | module+pid, reachability="
                          "'confirmed' (only those sites)",
              "example": "bin_manage(action='audit', sha256='...')"},
    "diff": {"one_liner": "diff two binaries (bindiff-lite)",
             "key_args": "path | sha256 | module+pid, compare_path",
             "example": "bin_manage(action='diff', sha256='...', "
                        "compare_path='old.sys')"},
    "pseudo": {"one_liner": "pseudo-C rendering of a function (no IDA), "
                            "switch cases included",
               "key_args": "path | sha256 | module+pid, func",
               "example": "bin_manage(action='pseudo', sha256='...', "
                          "func='0x1000')"},
    "gadgets": {"one_liner": "ROP/JOP gadget inventory over exec regions",
                "key_args": "path | sha256 | module+pid, ending, category, bad_bytes",
                "example": "bin_manage(action='gadgets', sha256='...')"},
    "gadget_check": {"one_liner": "verify specific gadget bytes at an "
                                  "address",
                     "key_args": "path | sha256 | module+pid, address "
                                 "(or target) = the gadget VA",
                     "example": "bin_manage(action='gadget_check', "
                                "sha256='...', address='0x140001000')"},
    "chain_check": {"one_liner": "emulate-validate a ROP chain buffer",
                    "key_args": "path | sha256 | module+pid, chain, "
                                "expected_json",
                    "example": "bin_manage(action='chain_check', "
                               "sha256='...', "
                               "chain='[\"0x140001000\", \"0x4141\"]')"},
    "analyze": {"one_liner": "warm the function-inventory cache in the "
                             "background (multi-MB images)",
                "key_args": "path | sha256 | module+pid, "
                            "max_instructions (default 6000000), "
                            "refresh=true (read a big live module again)",
                "example": "bin_manage(action='analyze', "
                           "path='dumps/big.sys')"},
    "analyze_status": {"one_liner": "poll a background analysis job",
                       "key_args": "job_id",
                       "example": "bin_manage(action='analyze_status', "
                                  "job_id='a0001')"},
    "analyze_list": {"one_liner": "list analysis jobs",
                     "key_args": "none",
                     "example": "bin_manage(action='analyze_list')"},
}

# Actions that only need the raw bytes — no PE parse attempted.
# (Gadget actions scan exec regions of a PE when one parses, but a raw
# blob is a valid source too — the whole buffer is treated as exec.)
# pattern_scan is here too: a byte pattern is meaningful over a raw dump
# with no parseable PE (the rows just come back without RVA/VA/section).
_BYTES_ACTIONS = frozenset({"strings", "iocs", "entropy", "scan", "hashes",
                            "pattern_scan",
                            "gadgets", "gadget_check", "chain_check"})

_MAX_SOURCE_BYTES = 256 * 1024 * 1024  # refuse to ingest past this

# hexify keys beyond the shared HEX_ADDRESS_KEYS — analysis rows carry
# domain-specific scalar address fields the generic set doesn't name.
# (Lists of VAs are hex-formatted at construction — hexify only touches
# scalar values.)
_BIN_ADDR_KEYS = frozenset({
    "entry_va", "handler_va", "site_va", "function_va", "thunk_va",
    "iat_value",
    "fastio_dispatch_va", "image_base", "driver_start", "driver_object",
    "expected_rva", "live", "rva", "from", "to", "target", "driver_size",
    # Gadget scan / emulation validation surfaces.
    "base_va", "start_ip", "end_ip", "chain_base", "sentinel_va",
    "scratch_va", "fault_va",
    # pattern_scan hit rows: the buffer offset a hit sits at (file offset
    # for a file-layout source) and the pattern byte that killed a miss.
    "file_offset", "expected_byte",
    # dotnet: where a single-file app's bundle starts in the file
    "bundle_header_offset",
})
_BIN_SIZE_KEYS = frozenset({
    "driver_size", "size_of_image", "overlay_size", "cert_size",
    "raw_size", "vsize", "compressed_size",
})


def _jh(data: Any) -> Any:
    """bin_manage envelope — hexify with the extended address-key set."""
    from .._hex_addresses import HEX_ADDRESS_KEYS, HEX_SIZE_KEYS, hexify_dict
    return _j(hexify_dict(
        data,
        addr_keys=HEX_ADDRESS_KEYS | _BIN_ADDR_KEYS,
        size_keys=HEX_SIZE_KEYS | _BIN_SIZE_KEYS,
        add_int_mirror=True))


def register(mcp, ctx: Context) -> None:
    """Register the ``bin_manage`` tool on *mcp*, using *ctx* for state."""
    # -------------------------------------------------------------- bin_manage --

    @mcp.tool(annotations=READONLY_TRUE, output_schema=None)
    async def bin_manage(action: Annotated[str, Field(json_schema_extra={"enum": _BIN_ACTIONS})],
                         path: str = "",
                         sha256: str = "",
                         source: str = "artifact",
                         module: str = "",
                         pid: int = 0,
                         address: Any = 0,
                         size: int = 0,
                         space: str = "user",
                         name: str = "",
                         kernel: bool = False,
                         layout: str = "auto",
                         min_len: int = 5,
                         buckets: int = 64,
                         # pattern_scan: IDA-style byte pattern, '?'/'??'
                         # per wildcard byte. Optional everywhere else.
                         pattern: str = "",
                         target: Any = "",
                         func: Any = "",
                         compare_path: str = "",
                         reachability: str = "",
                         max_functions: int = 0,
                         max_instructions: int = 0,
                         limit: int = 0,
                         offset: int = 0,
                         cursor: str = "",
                         verbosity: str = "normal",
                         filter: Any = "",
                         summary: bool = False,
                         fields: list[str] | None = None,
                         ending: str = "",
                         category: str = "",
                         reg: str = "",
                         bad_bytes: str = "",
                         max_len: int = 0,
                         max_gadget_bytes: int = 0,
                         scan_budget: int = 0,
                         unique: bool = False,
                         refresh: bool = False,
                         chain: Any = "",
                         expected_json: str = "",
                         # functions / caves
                         gaps: bool = False,
                         min_size: int = 0,
                         fill_bytes: str = "",
                         min_purity: float = 0.0,
                         align: int = 0,
                         sections: str = "",
                         include_section_slack: bool = False,
                         job_id: str = "") -> str:
        """Static binary analysis of artifacts and live module images —
        PE parse (info/imports/sec/caps), .NET metadata (dotnet), byte surface
        (strings/iocs/entropy/scan), code engine (funcs/cfg/xrefs/paths/
        callgraph), driver IRP+IOCTL surfaces, audit/diff/pseudo, ROP
        gadget scan + Unicorn validation. Source via sha256=, path=
        (artifacts-relative), or source='memory' + module=/address=.

        EVERY verb here accepts a LIVE module: pass module='x.dll' + pid=
        and the in-memory image is pulled through the connected view and
        parsed in image layout. That needs no driver, so it works on the
        '<machine>.user' view — section table, .pdata function extents,
        code caves and entropy on a running process without the kernel
        agent. Per-verb help: bin_manage(action='actions')."""
        args = {"action": action, "path": path or sha256 or module,
                "source": source,
                # Forward the response-shaping kwargs so _guard's
                # _opts_from_args honors them in finalize (mirror strips,
                # projection, row-collapse, spill budget). Without these
                # in `args` the per-call verbosity/fields were ignored on
                # the way out, so verbosity='full' could not recover the
                # `_int` mirrors on an address-bearing row.
                "verbosity": verbosity, "fields": fields or [],
                "filter": filter}

        async def run() -> Any:
            from ... import analysis as _an  # local import — cold path
            if action not in _BIN_ACTIONS:
                return _unknown_action("bin_manage", action, _BIN_ACTIONS, _BIN_ACTION_HELP)
            if action == "actions":
                # pure-compute discovery, before _load_source.
                return _actions_help("bin_manage", _BIN_ACTION_HELP)

            # Job-registry verbs answer without loading a source.
            if action in ("analyze_status", "analyze_list"):
                from . import bin_engine as _be
                if action == "analyze_status":
                    return _jh(_be.ajob_status(job_id,
                                               current_client_id()))
                return _jh(_be.ajob_list(current_client_id()))

            data, origin, img_base, img, salvage, data_sha = \
                await _load_source(
                    ctx, source=source, path=path, sha256=sha256,
                    module=module, pid=pid, address=address, size=size,
                    space=space, name=name, kernel=kernel, layout=layout,
                    action=action)
            if isinstance(data, str):  # error envelope from the loader
                return data

            # Breadcrumb: analysis actions on artifacts get indexed so a
            # peer's knowledge_manage(about, artifact_sha=…) surfaces it.
            # The loader hashed the buffer once (off the loop); every
            # consumer below reuses that digest.
            _bin_breadcrumb(ctx, action, data, origin, sha=data_sha)

            # Big-image engine work goes through the job surface: a cold
            # inventory over _ENGINE_SYNC_MAX of exec bytes can outlive
            # client-side MCP timeouts even off the loop. Small images and warm
            # caches still run inline. `analyze` is the explicit verb.
            from . import bin_engine as _be
            engine_sha = data_sha
            if origin.startswith("memory:"):
                engine_sha = await asyncio.to_thread(
                    _be.live_id, data, _be._engine_view(_an, data, img, img_base),
                    f"{ctx.session.resolve_view_name(name)}|{pid}|{origin}")
            if action == "analyze" or action in _be.ENGINE_ACTIONS:
                from ...analysis import engine as _eng
                budget = max_instructions or _eng.ANALYSIS_BUDGET
                if action == "analyze":
                    job = _be.start_or_join_analysis(
                        data, _be._engine_view(_an, data, img, img_base),
                        budget, origin, current_client_id(),
                        refresh=refresh, sha=engine_sha)
                    if job.get("status") == "ready":
                        out = {"ok": True, "kind": "analysis_ready",
                               "cached": True, "origin": origin,
                               "hint": "inventory is cached — engine "
                                       "actions (funcs/xrefs/cfg/…) "
                                       "return instantly now"}
                        # Re-primed from a finished job rather than found
                        # in the cache: say which job it came from.
                        if job.get("from_job"):
                            out["from_job"] = job["from_job"]
                        return _jh(out)
                    return _jh(_be.ajob_status(job["analyze_id"],
                                               current_client_id()))
                # disasm_func / cfg on one function: recover just that
                # function inline instead of queueing a whole-image job. By
                # data_sha, so that a big live module is read as it is now.
                fast = await asyncio.to_thread(
                    _be.single_function_fast_path, action, data, img,
                    img_base, func, budget, refresh=refresh, sha=data_sha,
                    live=origin.startswith("memory:"),
                    salvage=salvage)
                if fast is not None:
                    fast["origin"] = origin
                    return _note_il_only(action, img, _jh(fast))
                gated = _be.maybe_start_job(
                    action, data, img, img_base, budget, origin,
                    current_client_id(), refresh=refresh, sha=engine_sha)
                if gated is not None:
                    return _note_il_only(action, img, _jh(gated))

            # Off the event loop: the engine actions (funcs/xrefs/cfg/
            # audit/gadgets/…) run a synchronous recursive-descent decode
            # that takes seconds on a multi-MB image — inline that
            # stalls every other MCP request and reads as a dead server.
            # Everything under _dispatch_bin is sync + touches only
            # ctx.cfg, so to_thread is safe.
            out = await asyncio.to_thread(
                _dispatch_bin, ctx, _an, action, data, img, img_base,
                                 min_len=min_len, buckets=buckets,
                                 pattern=pattern,
                                 target=((target or address or "")
                                         if action == "gadget_check"
                                         else target),
                                 func=func,
                                 compare_path=compare_path,
                                 reachability=reachability,
                                 max_functions=max_functions,
                                 max_instructions=max_instructions,
                                 limit=limit, offset=offset,
                                 fields=fields, filter=filter,
                                 summary=summary,
                                 verbosity=verbosity,
                                 ending=ending, category=category,
                                 reg=reg, bad_bytes=bad_bytes,
                                 max_len=max_len,
                                 max_gadget_bytes=max_gadget_bytes,
                                 salvage=salvage,
                                 scan_budget=scan_budget,
                                 unique=unique, refresh=refresh,
                                 chain=chain,
                                 expected_json=expected_json,
                                 gaps=gaps, min_size=min_size,
                                 fill_bytes=fill_bytes,
                                 min_purity=min_purity, align=align,
                                 sections=sections,
                                 include_section_slack=(
                                     include_section_slack),
                                 origin=origin,
                                 live_pid=int(pid or 0),
                                 live_module=str(module or ""),
                                 data_sha=data_sha,
                                 engine_sha=engine_sha)
            return _note_il_only(action, img, out)

        return await _guard(ctx, "bin_manage", action, args, run)


# ---------------------------------------------------------------------------
# Source loading — artifact path / spill sha / live memory.
# ---------------------------------------------------------------------------

async def _load_source(ctx: Context, *, source: str, path: str,
                       sha256: str, module: str, pid: int,
                       address: Any, size: int, space: str, name: str,
                       kernel: bool, layout: str,
                       action: str):
    """Resolve the input buffer.

    Returns ``(data:bytes, origin:str, image_base:int|None, img|None,
    salvage:dict|None, sha256:str)`` — *salvage* is set when a
    ``source="memory"`` read needed the bisect-and-zero-fill path
    (``{"holes": [...], "bytes_missing": N}``), else ``None``; *sha256*
    is the buffer digest, computed once here. Error form:
    ``(envelope_str, "", 0, None, None, "")``.

    The file read, PE parse and hash run in a worker thread — a 256 MiB
    source (or a crafted import table) must not stall the event loop.
    """
    import re as _re

    from ...analysis import pe as _pe

    # Auto-infer the live-memory source: a caller who passes a module (or
    # a raw address) + a pid and no artifact path/sha clearly means "read
    # it from the running process", which is exactly what every verb's
    # help now advertises as `module+pid`. Without this they hit a
    # confusing "need source='memory'" error — the item-3 friction that
    # had people rewriting section/pdata/cave analysis in PowerShell.
    if source in ("", "artifact") and not path and not sha256 \
            and (module or address):
        source = "memory"

    if source == "memory":
        data, origin, base, size_img, salvage = await _load_memory(
            ctx, module=module, pid=pid, address=address, size=size,
            space=space, name=name, kernel=kernel, action=action)
        if isinstance(data, str):
            return data, origin, 0, None, None, ""
        img, sha = await asyncio.to_thread(_parse_and_hash, _pe, data,
                                           "image")
        return data, origin, base, img, salvage, sha

    if source not in ("artifact", "file"):
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"bin_manage: unknown source {source!r}",
                   "hint": "source= 'artifact' | 'memory'"}), "", 0, None, \
            None, ""

    p = None
    if sha256:
        if not _re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": "bin_manage: sha256 must be 64 hex chars"}), \
                "", 0, None, None, ""
        # whole-store lookup — dumps/, ingested/, spill/, and
        # store_binary workdirs all carry their content sha, not just
        # spill/. Indexed, and off the loop.
        from .._artifacts import find_artifact_by_sha_async
        hit = await find_artifact_by_sha_async(ctx.cfg, sha256,
                                               ledger=ctx.ledger)
        if hit is None:
            return _j({"ok": False, "kind": "artifact_missing",
                       "error": f"no artifact for sha256 "
                                f"{sha256[:12]}…",
                       "hint": "file_manage(action='list_artifacts') to see "
                               "what's on disk"}), "", 0, None, None, ""
        p = Path(hit[0])
    elif path:
        # Canonical artifact-path resolution — 'dumps/x.sys',
        # 'artifacts/dumps/x.sys', and the abs_path list_artifacts emits
        # all land on the same file; anything outside the store roots is
        # refused (bin_manage is an orchestrator-side tool, not a general
        # FS browser).
        from .._artifacts import resolve_artifact_path
        p = resolve_artifact_path(ctx.cfg, path)
        if p is None:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"bin_manage: {path!r} is outside "
                                "artifacts_dir",
                       "hint": "analysis input must live under artifacts/ "
                               "(dump_module lands there) — for a local file "
                               "outside the sandbox use file_manage("
                               "action='ingest', local_path=…) then pass the "
                               "returned path"}), \
                "", 0, None, None, ""
    else:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "bin_manage: need sha256=, path=, or "
                            "source='memory'",
                   "hint": "dump a module with file_manage(action="
                           "'dump_module') then pass its path"}), "", 0, \
            None, None, ""

    try:
        st_size = p.stat().st_size
    except OSError as exc:
        return _j({"ok": False, "kind": "file_not_found",
                   "error": f"bin_manage: {exc}"}), "", 0, None, None, ""
    if st_size > _MAX_SOURCE_BYTES:
        return _j({"ok": False, "kind": "input_too_large",
                   "error": f"{p.name} is {st_size} bytes — over the "
                            f"{_MAX_SOURCE_BYTES} cap",
                   "hint": "split the dump or analyze a single section"}), \
            "", 0, None, None, ""
    try:
        data, img, sha = await asyncio.to_thread(_read_parse_hash, _pe, p,
                                                 layout)
    except OSError as exc:
        return _j({"ok": False, "kind": "read_failed",
                   "error": f"bin_manage: {exc}"}), "", 0, None, None, ""
    from .. import _artifacts as _art_index
    _art_index.flush_index(ctx.ledger)
    base = img.image_base if img is not None else 0
    return data, f"artifact:{p}", base, img, None, sha


def _parse_and_hash(_pe, data: bytes, layout: str):
    """Blocking: PE parse + sha256 of an in-memory buffer."""
    return _maybe_parse(_pe, data, layout), hashlib.sha256(data).hexdigest()


def _read_parse_hash(_pe, p: Path, layout: str):
    """Blocking: read an artifact, parse it, hash it once, and index the
    digest so a later sha256= lookup of this file is a stat, not a walk."""
    from .. import _artifacts as _art_index
    try:
        st = p.stat()
    except OSError:
        st = None
    data = p.read_bytes()
    img, sha = _parse_and_hash(_pe, data, layout)
    if st is not None and st.st_size == len(data):
        _art_index.note_artifact(p, sha, int(st.st_size), float(st.st_mtime))
    return data, img, sha


async def _load_exports_sparse(c, pid: int, base: int, mod_size: int,
                               space: str, origin: str):
    """Export-table-only image fetch for ``source="memory"``.

    Reads just the PE headers plus the export directory region and
    assembles them into an image-layout buffer (``rva_to_off`` is identity
    in image layout, so gaps between regions parse as unmapped). A kernel
    image is ~20 MB — this keeps `bin_manage(action='exports')` from
    pulling the whole thing across the wire just to reach a 4 KB .edata.

    Returns ``(data, origin, base, mod_size)`` or ``None`` to fall back to
    the full-image read.
    """
    from ...analysis import pe as _pe

    try:
        hdr = await c.mem_read(pid, base, 0x1000, space)
        if isinstance(hdr, tuple):
            hdr = hdr[0]
        if len(hdr) < 0x40 or hdr[:2] != b"MZ":
            return None
        need = _pe.header_extent(hdr)
        if need > len(hdr):
            hdr = await c.mem_read(pid, base, min(need, 0x100000), space)
            if isinstance(hdr, tuple):
                hdr = hdr[0]
        img0 = _pe.parse(bytes(hdr), layout="image")
    except Exception:
        return None
    edata_rva, edata_size = img0.directories[0]
    if not edata_rva or not edata_size:
        # No export directory — the headers alone are the full answer.
        return bytes(hdr), origin, base, mod_size
    # +0x1000 slack: forwarder/name strings can straddle the directory's
    # declared end. Clamp to the module's mapped size.
    want_end = edata_rva + edata_size
    if mod_size:
        want_end = min(want_end + 0x1000, mod_size)
    try:
        ed = await c.mem_read(pid, base + edata_rva,
                              want_end - edata_rva, space)
        if isinstance(ed, tuple):
            ed = ed[0]
    except Exception:
        # .edata paged out / read refused — let the caller take the
        # full-image path, which has its own salvage.
        return None
    if not ed:
        return None
    buf = bytearray(max(len(hdr), edata_rva + len(ed)))
    buf[: len(hdr)] = hdr
    buf[edata_rva: edata_rva + len(ed)] = ed
    return bytes(buf), origin, base, mod_size


# Salvage granularity: first try 1 MiB reads, bisect failures down to a
# page. The driver's PARTIAL walk stops at the first page MmCopyMemory
# refuses and completes the IOCTL with STATUS_PARTIAL_COPY — which the
# I/O manager turns into a *failed* DeviceIoControl (gle=299) and drops
# the partial bytes, so a single big read cannot salvage a module with
# paged-out pages. Bisecting re-reads the resident neighbours and
# zero-fills only the pages that actually refuse.
_SALVAGE_CHUNK = 1 << 20
_SALVAGE_PAGE = 0x1000


async def _salvage_read(c, pid: int, base: int, size: int, space: str,
                        buf: bytearray, off: int,
                        holes: list[dict]) -> None:
    """Read ``[base, base+size)`` into ``buf[off:]``, bisecting on failure
    and zero-filling pages that refuse."""
    if size <= 0:
        return
    try:
        data = await c.mem_read(pid, base, size, space, partial=True)
        if isinstance(data, tuple):
            data = data[0]
    except Exception:
        data = b""
    if len(data) >= size:
        buf[off:off + size] = data
        return
    if data:
        # Short read — a driver that *does* deliver the prefix. Keep the
        # bytes and continue right after them (the hole follows).
        buf[off:off + len(data)] = data
        await _salvage_read(c, pid, base + len(data), size - len(data),
                            space, buf, off + len(data), holes)
        return
    if size <= _SALVAGE_PAGE:
        holes.append({"va": base, "offset": off, "size": size})
        return
    half = max(_SALVAGE_PAGE, (size // 2) & ~0xFFF)
    await _salvage_read(c, pid, base, half, space, buf, off, holes)
    await _salvage_read(c, pid, base + half, size - half, space,
                        buf, off + half, holes)


def _merge_holes(holes: list[dict]) -> list[dict]:
    """Coalesce adjacent page holes into ranges (reporting only)."""
    if not holes:
        return []
    out = [dict(holes[0])]
    for h in holes[1:]:
        last = out[-1]
        if h["offset"] == last["offset"] + last["size"]:
            last["size"] += h["size"]
        else:
            out.append(dict(h))
    return out


async def _salvage_module(c, pid: int, base: int, size: int,
                          space: str) -> tuple[bytearray, list[dict]]:
    """Chunked read of a whole module with hole zero-fill.

    Returns ``(buffer, holes)`` — holes are page-granular, coalesced,
    zero-filled regions (the same policy ``file_manage dump_module``
    applies to discarded PAGE/INIT sections). The buffer stays a
    bytearray so the caller can merge the fast-path prefix over it.
    """
    buf = bytearray(size)
    holes: list[dict] = []
    off = 0
    while off < size:
        want = min(_SALVAGE_CHUNK, size - off)
        await _salvage_read(c, pid, base + off, want, space, buf, off, holes)
        off += want
    return buf, _merge_holes(holes)


async def _stream_module(c, pid: int, base: int, size: int,
                         space: str) -> bytes | None:
    """Collect a module image via ``Memory.ReadStream`` — the streaming RPC
    has no ``maxMemReadBytes`` ceiling (it reads in 1 MiB chunks), unlike
    the unary ``Memory.Read``. Returns the contiguous prefix fetched;
    ``None`` when streaming is unavailable or the first read failed.
    """
    if not hasattr(c, "mem_read_stream"):
        return None
    buf = bytearray(size)
    got = 0
    try:
        async for off, chunk in c.mem_read_stream(pid, base, size, space):
            end = min(off + len(chunk), size)
            if off < end:
                buf[off:end] = chunk[: end - off]
                got = max(got, end)
    except Exception:
        pass
    if got < 0x40:
        return None
    return bytes(buf[:got])


async def _load_memory(ctx: Context, *, module: str, pid: int,
                       address: Any, size: int, space: str, name: str,
                       kernel: bool, action: str = ""):
    """Pull a live module image (or raw range) through the connected view."""
    try:
        c = ctx.session.require_client(name)
    except Exception as exc:
        return _j({"ok": False, "kind": "no_target",
                   "error": f"bin_manage memory source: {exc}",
                   "hint": "target_manage(action='connect') first"}), "", 0, 0, None

    use_kernel = kernel or space in ("kernel", "physical")
    base, mod_size = 0, 0
    if module:
        try:
            mods = await c.mem_modules(pid, use_kernel)
        except Exception as exc:
            return _j({"ok": False, "kind": "enum_failed",
                       "error": f"module list failed: {exc}"}), "", 0, 0, None
        # a file name, or the end of a path
        want = "\\" + module.lower().replace("/", "\\").lstrip("\\")
        hits = {int(m.get("base", 0)): m for m in mods
                if any(("\\" + str(m.get(k) or "").lower()
                        .replace("/", "\\")).endswith(want)
                       for k in ("name", "path"))}
        if len(hits) > 1:
            paths = [str(m.get("path") or "") for m in hits.values()]
            return _j({"ok": False, "kind": "ambiguous_module",
                       "error": f"{len(hits)} modules are called {module!r} "
                                "(a 32-bit process has the 64-bit ntdll too)",
                       "candidates": [f"{base:#x} {path}" for base, path
                                      in zip(hits, paths)],
                       "hint": "pass the end of the path, e.g. module="
                               + repr("\\".join(paths[-1].split("\\")[-2:]))
                       }), "", 0, 0, None
        hit = next(iter(hits.values()), None)
        if hit is None:
            return _j({"ok": False, "kind": "module_not_found",
                       "error": f"module {module!r} not in the "
                                f"{'kernel' if use_kernel else 'user'} list",
                       "hint": "module_manage(action='list') to browse"}), "", 0, 0, None
        base = int(hit.get("base", 0))
        mod_size = int(hit.get("size", 0))
    else:
        if not address:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": "memory source needs module= or "
                                "address=[+size]"}), "", 0, 0, None
        try:
            base = int(address) if not isinstance(address, str) \
                else int(address, 0)
        except (TypeError, ValueError):
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"bad address {address!r}"}), "", 0, 0, None
        mod_size = size
    if not mod_size:
        # Try reading the headers to discover SizeOfImage, else default 1 MiB.
        try:
            hdr = await c.mem_read(pid, base, 0x400,
                                   "kernel" if use_kernel else "user",
                                   partial=True)
            if isinstance(hdr, tuple):
                hdr = hdr[0]
            if len(hdr) >= 0x40 and hdr[:2] == b"MZ":
                import struct as _st
                e_lfanew = _st.unpack_from("<I", hdr, 0x3C)[0]
                if e_lfanew + 0x5C <= len(hdr):
                    magic = _st.unpack_from(
                        "<H", hdr, e_lfanew + 24)[0]
                    off = e_lfanew + 24 + 56
                    if magic in (0x10B, 0x20B) and off + 4 <= len(hdr):
                        mod_size = _st.unpack_from("<I", hdr, off)[0]
        except Exception:
            pass
        if not mod_size or mod_size > _MAX_SOURCE_BYTES:
            mod_size = min(mod_size or (1 << 20), _MAX_SOURCE_BYTES)
    read_space = "kernel" if use_kernel else "user"
    origin = (f"memory:{'kernel' if use_kernel else 'user'}:"
              f"{module or hex(base)}")
    if action == "exports":
        # Fast path: headers + .edata only — a 20 MB kernel image trips
        # the unary read cap for a 4 KB answer otherwise.
        fast = await _load_exports_sparse(c, pid, base, mod_size,
                                          read_space, origin)
        if fast is not None:
            return fast[0], fast[1], fast[2], fast[3], None
    # Fast path: one read. Over the unary cap ReadStream has no
    # maxMemReadBytes ceiling — it walks in 1 MiB chunks.
    cap = int(getattr(ctx.cfg.security, "max_mem_read_mb", 8)) * 1024 * 1024
    data: bytes | None = None
    if mod_size > cap and hasattr(c, "mem_read_stream"):
        data = await _stream_module(c, pid, base, mod_size, read_space)
    else:
        try:
            got = await c.mem_read(pid, base, mod_size, read_space,
                                   partial=True, want_meta=True)
            data = got[0] if isinstance(got, tuple) else got
        except TypeError:
            try:
                data = await c.mem_read(pid, base, mod_size, read_space,
                                        partial=True)
            except Exception:
                data = None
        except Exception:
            data = None
    if data and len(data) >= mod_size:
        return bytes(data), origin, base, mod_size, None

    # Salvage: the fast path failed or came up short (paged-out pages —
    # newer drivers deliver the valid prefix; older builds fail the IOCTL
    # with gle=299 and drop the bytes). Re-read in bisected chunks —
    # resident pages come back, refused pages are zero-filled and
    # reported so callers can tell "no gadgets here" from "no data here".
    buf, holes = await _salvage_module(c, pid, base, mod_size, read_space)
    if data:
        buf[:len(data)] = data[:mod_size]  # keep the fast-path prefix
    if not any(buf):
        return _j({"ok": False, "kind": "read_failed",
                   "error": f"bin_manage: read of {mod_size} bytes at "
                            f"{hex(base)} returned nothing",
                   "hint": "check the address with memory_manage(action='probe_va');"
                           " exports only? bin_manage(action='exports') "
                           "fetches just the .edata region"}), "", 0, 0, None
    salvage = {"holes": holes,
               "bytes_missing": sum(h["size"] for h in holes)}
    if holes:
        salvage["note"] = ("paged-out/unreadable pages are zero-filled "
                           "(same policy as file_manage dump_module); "
                           "gadgets/functions in those ranges are absent, "
                           "not 'none'")
    return bytes(buf), origin, base, mod_size, salvage


def _maybe_parse(_pe, data: bytes, layout: str):
    """Parse PE under the requested layout; 'auto' tries file then image.
    Returns a PeImage or None (non-PE buffers are still analyzable by the
    byte-surface actions)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    for lay in (("file", "image") if layout == "auto" else (layout,)):
        try:
            img = _pe.parse(data, layout=lay)
        except Exception:
            continue
        # Sanity: in file layout the entrypoint must map into the buffer;
        # if it doesn't, the image was likely dumped as-mapped.
        if lay == "file" and layout == "auto":
            if img.entry_rva and img.rva_to_off(img.entry_rva) is None \
                    and img.sections and all(s.raw_off == 0
                                             for s in img.sections):
                continue
        return img
    return None


def _bin_breadcrumb(ctx: Context, action: str, data: bytes,
                    origin: str, *, sha: str = "") -> None:
    """Best-effort artifact index row + tool event for the analyzed image."""
    try:
        sha = sha or hashlib.sha256(data).hexdigest()
        cid = current_client_id()
        sid = ctx.get_current_session_id(cid) or ""
        alias = origin.rsplit(":", 1)[-1].rsplit("/", 1)[-1] \
            .rsplit("\\", 1)[-1]
        ctx.ledger.upsert_artifact(
            sha, name=alias, kind=_kind_from_ext(alias),
            size=len(data), origin=f"bin_manage:{action}", alias=alias)
        ctx.ledger.event(
            "bin_manage", action, agent_id=cid, session_id=sid,
            artifact_sha=sha, module=alias,
            summary=f"{action} on {origin} ({len(data)} bytes)")
    except Exception:
        pass


#: Mirrors ``analysis.pe.MAX_PDATA_ENTRIES`` — when the parse hit this
#: ceiling the function list is a prefix, not the whole table.
_MAX_PDATA = 262144


def _parse_fill_bytes(spec: str):
    """``'00,cc,90'`` / ``'0x00 0xCC'`` -> ``[0, 204, 144]``.

    Returns an error envelope (a ``str``) on bad input rather than
    raising, matching how the rest of this dispatcher reports arg
    errors. Empty input returns ``None`` so the scanner's defaults win.
    """
    if not spec or not str(spec).strip():
        return None
    out: list[int] = []
    for tok in str(spec).replace(",", " ").split():
        t = tok.strip().lower()
        if not t:
            continue
        try:
            v = int(t, 16) if not t.startswith("0x") else int(t, 16)
        except ValueError:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"caves: fill_bytes token {tok!r} is not "
                                "a hex byte",
                       "hint": "fill_bytes='00,cc,90' — comma or space "
                               "separated hex bytes"})
        if not 0 <= v <= 0xFF:
            return _j({"ok": False, "kind": "bad_arg",
                       "error": f"caves: fill_bytes {tok!r} is out of "
                                "range for a byte"})
        out.append(v)
    return out or None


def _dispatch_bin(ctx: Context, _an, action: str, data: bytes, img,
                  img_base: int, *, min_len: int, buckets: int,
                  pattern: str = "",
                  target: Any, func: Any, compare_path: str,
                  reachability: str, max_functions: int,
                  max_instructions: int, limit: int, offset: int,
                  fields: Any, filter: Any, summary: bool,
                  verbosity: str, ending: str = "", category: str = "",
                  reg: str = "", bad_bytes: str = "", max_len: int = 0,
                  max_gadget_bytes: int = 0, scan_budget: int = 0,
                  unique: bool = False, refresh: bool = False,
                  chain: Any = "", expected_json: str = "",
                  gaps: bool = False, min_size: int = 0,
                  fill_bytes: str = "", min_purity: float = 0.0,
                  align: int = 0, sections: str = "",
                  include_section_slack: bool = False,
                  origin: str = "",
                  salvage: dict | None = None, data_sha: str = "",
                  engine_sha: str = "",
                  live_pid: int = 0, live_module: str = "") -> str:
    """Route one bin_manage action to its analysis pass."""
    from ...analysis import caps as _caps
    from ...analysis import entropy as _entropy
    from ...analysis import extract as _extract
    from ...analysis import hardening as _hard
    from ...analysis import pe as _pe
    from ...analysis import signatures as _sigs

    needs_pe = action not in _BYTES_ACTIONS
    if needs_pe and img is None:
        return _j({"ok": False, "kind": "bad_magic",
                   "error": f"{action}: source is not a parseable PE",
                   "hint": "byte-surface actions (strings/iocs/entropy/scan/"
                           "hashes) still work on raw buffers"})
    list_kw = dict(tool="bin_manage", action=action,
                   limit=limit, offset=offset, fields=fields or (),
                   filter=filter, summary=summary,
                   global_cap=ctx.cfg.mcp_max_items())

    if action == "info":
        from . import bin_engine
        return _jh(bin_engine.label_partial(
            _info(img), salvage=_section_holes(img, salvage)))
    if action == "dotnet":
        return _jh(_dotnet(img, category, list_kw,
                           _section_holes(img, salvage)))
    if action == "sections":
        rows = []
        for s in img.sections:
            raw = data[s.raw_off:s.raw_off + s.raw_size] \
                if img.layout == "file" else img.read_rva(s.va, s.vsize)
            rows.append({
                "name": s.name, "va": img_base + s.va, "rva": s.va,
                "vsize": s.vsize, "raw_off": s.raw_off,
                "raw_size": s.raw_size,
                "entropy": round(_entropy.shannon(raw), 3),
                "flags": ("X" if s.exec else "-")
                         + ("R" if s.readable else "-")
                         + ("W" if s.writable else "-"),
            })
        return _jh(_list_envelope(rows, kind="sections", **list_kw))
    if action == "functions":
        # Function extents from the exception directory. `_parse_pdata`
        # has always built this table (it seeds the analysis engine);
        # until now only its COUNT was reachable, via info's
        # `pdata_functions`.
        from ...analysis import caves as _caves
        if not img.pdata:
            x86 = not img.pe32_plus
            return _jh({
                "ok": True, "kind": "functions", "functions": [],
                "count": 0, "origin": origin,
                "machine": hex(img.machine),
                "coverage": {"source": "exception_directory",
                             "status": "complete"},
                "note": ("this image has no .pdata — x86/32-bit PEs carry "
                         "no exception directory, so function extents must "
                         "come from bin_manage(action='analyze'/'funcs')"
                         if x86 else
                         "the exception directory is empty or absent; use "
                         "bin_manage(action='analyze'/'funcs') for a "
                         "recovered inventory"),
            })
        rows = []
        for f in img.pdata:
            b, e = int(f["begin_rva"]), int(f["end_rva"])
            sec = next((s.name for s in img.sections
                        if s.va <= b < s.va + max(s.vsize, 1)), "")
            rows.append({
                "begin_rva": b, "end_rva": e, "size": e - b,
                "begin_va": img_base + b, "end_va": img_base + e,
                "unwind_rva": int(f.get("unwind_rva") or 0),
                "section": sec,
            })
        if gaps:
            # The honest function-extent view: what is NOT covered by a
            # RUNTIME_FUNCTION inside each executable section.
            grows = []
            for s in img.sections:
                if not s.exec or s.vsize <= 0:
                    continue
                for g0, g1 in _caves.pdata_gaps(
                        img.pdata, section_rva=s.va,
                        section_end=s.va + s.vsize):
                    grows.append({"rva": g0, "size": g1 - g0,
                                  "va": img_base + g0, "section": s.name,
                                  "end_rva": g1})
            grows.sort(key=lambda r: (-r["size"], r["rva"]))
            return _jh({"ok": True, "kind": "function_gaps",
                        "gaps": grows, "count": len(grows),
                        "functions_total": len(rows), "origin": origin,
                        "coverage": {"source": "exception_directory",
                                     "status": "complete"}})
        env = _list_envelope(rows, kind="functions", **list_kw)
        if isinstance(env, dict):
            env["coverage"] = {
                "source": "exception_directory",
                "status": ("partial" if len(img.pdata) >= _MAX_PDATA
                           else "complete"),
                **({"limits": ["pdata_cap"]}
                   if len(img.pdata) >= _MAX_PDATA else {}),
            }
        return _jh(env)
    if action == "caves":
        from ...analysis import caves as _caves
        fills = _parse_fill_bytes(fill_bytes)
        if isinstance(fills, str):
            return fills
        sec_names = [s.strip() for s in (sections or "").split(",")
                     if s.strip()]
        spans = _caves.spans_from_image(
            img, only_exec=not sec_names, names=sec_names or None,
            include_slack=bool(include_section_slack))
        # Pages the live read could not get are zeros in this buffer, which
        # is exactly what a cave looks like. Only scan what was really read.
        holes = (salvage or {}).get("holes") or []
        wanted = sum(len(s.data) for s in spans)
        spans = _caves.without_holes(
            spans, [(h["offset"], h["offset"] + h["size"]) for h in holes])
        unread = wanted - sum(len(s.data) for s in spans)
        gone = {} if not unread else {
            "salvage": salvage,
            "warnings": [f"{unread} bytes of the searched sections could not "
                         "be read from memory and were left out; the file on "
                         "disk (source=<path>) has them"]}
        if not spans and unread:
            return _jh({"ok": True, "kind": "caves", "caves": [],
                        "count": 0, "origin": origin,
                        "coverage": {"source": origin, "status": "unknown",
                                     "limits": ["memory_read_holes"]},
                        **gone})
        if not spans:
            return _jh({"ok": True, "kind": "caves", "caves": [],
                        "count": 0, "origin": origin,
                        "coverage": {"source": origin, "status": "complete"},
                        "note": ("no executable section bytes were "
                                 "readable in this source"
                                 if not sec_names else
                                 f"no section matched {sections!r}")})
        gap_list = None
        if img.pdata:
            gap_list = []
            for s in spans:
                gap_list.extend(_caves.pdata_gaps(
                    img.pdata, section_rva=s.rva,
                    section_end=s.rva + len(s.data)))
        res = _caves.scan_caves(
            spans, min_size=min_size or 24, fill_bytes=fills,
            min_purity=100.0 if min_purity <= 0 else float(min_purity),
            align=align or 16, gaps=gap_list)
        for row in res["caves"]:
            row["va"] = img_base + row["rva"]
            row["fill"] = hex(row["fill"])
            row["aligned_va"] = img_base + row["aligned_rva"]
        res.update({
            "ok": True, "kind": "caves", "origin": origin,
            "fill_bytes": [hex(f) for f in res["fill_bytes"]],
            "pdata_cross_referenced": gap_list is not None,
            "coverage": {"source": origin,
                         "status": "partial" if res["truncated"] or unread
                                   else "complete",
                         **({"limits": [
                             *(["max_caves"] if res["truncated"] else []),
                             *(["memory_read_holes"] if unread else [])]}
                            if res["truncated"] or unread else {})},
            **gone,
        })
        if gap_list is None:
            res["note"] = ("no .pdata in this image, so in_pdata_gap is "
                           "absent — a run inside a function's extent "
                           "cannot be told from one between functions")
        return _jh(res)
    if action == "imports":
        # A live image (source='memory', image layout) holds the BOUND IAT:
        # the slot value is the resolved target, already in the pulled
        # buffer — read it here at zero RPC cost. A file-layout artifact's
        # slot holds the unbound hint/name RVA, which would mislead, so the
        # column is live-only.
        live = str(origin).startswith("memory:") and img.layout == "image"
        ptr = 8 if img.pe32_plus else 4
        rows = []
        for d in img.imports:
            for e in d["entries"]:
                row = {
                    "dll": d["dll"], "delayed": d["delayed"],
                    "name": e["name"],
                    "ordinal": e["ordinal"],
                    "thunk_va": img_base + e["thunk_rva"],
                }
                if live:
                    raw = img.read_rva(e["thunk_rva"], ptr)
                    if len(raw) == ptr:
                        row["iat_value"] = int.from_bytes(raw, "little")
                rows.append(row)
        extras = None
        if live:
            extras = {"see_also": {
                "tool": "module_manage", "action": "imports",
                "args": {"pid": live_pid, "module": live_module},
                "why": ("resolved module per slot + hook check "
                        "(iat_value here is the raw slot content)")}}
        return _jh(_list_envelope(rows, kind="imports", extras=extras,
                                  **list_kw))
    if action == "exports":
        rows = [dict(e) for e in img.exports]
        # For source="memory" the parse-time `va` used the header's
        # *preferred* ImageBase — under ASLR/KASLR that's not where the
        # image is loaded. img_base carries the live base in that case.
        if img_base and img_base != img.image_base:
            for r in rows:
                r["va"] = img_base + r.get("rva", 0)
        return _jh(_list_envelope(rows, kind="exports", **list_kw))
    if action in ("hashes", "imphash"):
        out = {
            "size": len(data),
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": data_sha or hashlib.sha256(data).hexdigest(),
        }
        if img is not None:
            out["imphash"] = _pe.imphash(img)
            out["imphash_note"] = (
                "normalized 'lib.func' order, md5 — malware-family pivot")
        elif action == "imphash":
            return _j({"ok": False, "kind": "bad_magic",
                       "error": "imphash needs a PE source"})
        return _jh(out)
    if action == "sec":
        out = _hard.audit(img)
        out["module_hint"] = _module_hint(img)
        return _jh(out)
    if action == "strings":
        from .._envelope.paging import _filter_rows
        from . import bin_engine

        def _keep(row: dict) -> bool:
            va = img.off_to_va(row["offset"]) if img else -1
            if va >= 0:
                row["va"] = va
            # filter= has to run here: applied only to the returned page
            # set it could never find a string past the cap.
            return not filter or bool(_filter_rows([row], filter))

        stats: dict = {}
        rows = _extract.find_strings(data, min_len=min_len, keep=_keep,
                                     stats=stats)
        extras: dict = {"truncated": stats["capped"]}
        if salvage:
            extras["salvage"] = salvage
        cut = []
        if stats["capped"]:
            cut.append(("string_cap",
                        f"strings stopped at {_extract.MAX_STRINGS} results "
                        "and more exist — "
                        + ("narrow filter=" if filter else
                           "filter= searches the whole image")))
        return _jh(bin_engine.label_partial(
            _list_envelope(rows, kind="strings", extras=extras,
                           default_limit=500, **list_kw),
            salvage=salvage, also=cut))
    if action == "iocs":
        rows = _extract.find_iocs(data)
        for r in rows:
            va = img.off_to_va(r["offset"]) if img else -1
            if va >= 0:
                r["va"] = va
        return _jh(_list_envelope(rows, kind="iocs",
                                 default_limit=500, **list_kw))
    if action == "entropy":
        out = {"entropy": round(_entropy.shannon(data), 4),
               "size": len(data),
               "map": _entropy.bucket_map(data, buckets)}
        if img is not None:
            out["sections"] = [
                {"name": s.name,
                 "entropy": round(_entropy.shannon(
                     img.read_rva(s.va, s.vsize) if img.layout == "image"
                     else data[s.raw_off:s.raw_off + s.raw_size]), 3),
                 "exec": s.exec}
                for s in img.sections]
        return _jh(out)
    if action == "scan":
        rows = _sigs.scan(data)
        if img is not None:
            for s in img.sections:
                tag = _sigs.PACKER_SECTIONS.get(s.name.strip("\0").lower())
                if tag:
                    rows.append({"name": "packer_section",
                                 "category": "packer_marker",
                                 "offset": s.raw_off,
                                 "note": f"section {s.name!r} → {tag}"})
            rows.sort(key=lambda h: h["offset"])
        return _jh(_list_envelope(rows, kind="scan", **list_kw))
    if action == "pattern_scan":
        from ...analysis import patterns as _pat
        try:
            res = _pat.scan(data, img, pattern=pattern, base_va=img_base)
        except _pat.PatternError as exc:
            return _j({"ok": False, "kind": exc.kind, "error": str(exc),
                       "hint": exc.hint})
        rows = res.pop("hits")
        extras = dict(res)
        if salvage:
            extras["salvage"] = salvage
        if extras.get("capped"):
            extras["hint"] = (
                f"{extras['hits_total']} hits, capped at {_pat.MAX_HITS} "
                "rows (the paging total counts the returned rows, "
                "hits_total the real figure) — the pattern is too short "
                "to be a signature; pin more bytes")
        elif not extras["hits_total"]:
            extras["hint"] = ("no hit; prefix_probe says how far the "
                              "pattern got before it diverged")
        from . import bin_engine
        return _jh(bin_engine.label_partial(
            _list_envelope(rows, kind="pattern_scan", extras=extras,
                           **list_kw),
            salvage=salvage))
    if action == "caps":
        imp = {e["name"] for d in img.imports for e in d["entries"]
               if e["name"]}
        exp = {e["name"] for e in img.exports if e["name"]}
        rows = _caps.infer_capabilities(imp, exp)
        return _jh(_list_envelope(rows, kind="caps", **list_kw))

    # ---------------- engine / driver / heavy passes -------------------
    from . import bin_engine
    out = bin_engine.dispatch(ctx, _an, action, data, img, img_base,
                              target=target, func=func,
                              compare_path=compare_path,
                              reachability=reachability,
                              max_functions=max_functions,
                              max_instructions=max_instructions,
                              limit=limit, offset=offset, fields=fields,
                              filter=filter, summary=summary,
                              verbosity=verbosity,
                              ending=ending, category=category,
                              reg=reg, bad_bytes=bad_bytes,
                              max_len=max_len,
                              max_gadget_bytes=max_gadget_bytes,
                              scan_budget=scan_budget, unique=unique,
                              refresh=refresh, chain=chain,
                              expected_json=expected_json,
                              salvage=salvage,
                              sha=engine_sha if action in bin_engine.ENGINE_ACTIONS
                              else data_sha)
    if action in _ANALYSIS_COVERAGE_ACTIONS:
        # static-analysis coverage: the decoder ran over the buffer we
        # handed it — complete unless the memory-source read had holes
        # (paged-out pages zero-filled), which makes matches in those
        # ranges absent, not "none".
        out = _coverage.attach(out, _coverage.coverage(
            "static-analysis",
            "partial" if salvage else "complete",
            *(["memory_read_holes"] if salvage else [])))
    return out


def _info(img) -> dict:
    from ...analysis.pe import MACHINE_NAMES, SUBSYSTEM_NAMES
    dbg = next((d for d in img.debug if d.get("pdb_path")), None)
    return {
        "format": "pe32+" if img.pe32_plus else "pe32",
        "layout": img.layout,
        "arch": MACHINE_NAMES.get(img.machine, hex(img.machine)),
        "image_base": img.image_base,
        "entry_va": img.image_base + img.entry_rva,
        "size_of_image": img.size_of_image,
        "subsystem": SUBSYSTEM_NAMES.get(img.subsystem,
                                       str(img.subsystem)),
        "is_driver": img.subsystem == 1,
        "characteristics": img.characteristics,
        "dll_characteristics": img.dll_characteristics,
        "timestamp": img.timestamp,
        "checksum": img.checksum,
        "sections": len(img.sections),
        "imports_dlls": len(img.imports),
        "imports_total": sum(len(d["entries"]) for d in img.imports),
        # delay-load entries are in imports_total but not in the loader's
        # bound IAT walk (module_manage imports), which is why the two
        # totals differ by this much.
        "imports_delayed": sum(len(d["entries"]) for d in img.imports
                               if d.get("delayed")),
        "exports_total": len(img.exports),
        "signed": bool(img.cert_size),
        "cert_size": img.cert_size,
        "overlay_bytes": img.overlay_size,
        "pdb": ({"path": dbg["pdb_path"], "guid": dbg.get("guid"),
                 "age": dbg.get("age")} if dbg else None),
        "pdata_functions": len(img.pdata),
        "reloc_blocks": img.reloc_blocks,
        "load_config": bool(img.load_config),
        "managed": _managed(img),
    }


def _managed(img) -> dict | None:
    """The .NET summary for ``info``; None when the image is not .NET. One
    that cannot be read says so: that is not the same as "not .NET"."""
    from ...analysis import dotnet as _net
    try:
        net = _net.parse(img)
        if net is None:
            return None
        out = net.summary()
    except _net.PeError as exc:
        return {"problem": str(exc)}
    return {**out, **{key: found for key, found in (
        ("problems", net.problems + net.limits), ("notes", net.notes))
        if found}}


def _section_holes(img, salvage: dict | None) -> dict | None:
    """*salvage* without the holes between sections. .NET images align their
    sections to 8 KB, so in a process the page behind a short section was
    never there, and a read that misses it has missed nothing."""
    holes = [h for h in (salvage or {}).get("holes") or ()
             if any(s.va < h["offset"] + h["size"]
                    and h["offset"] < s.va + max(s.vsize, 1)
                    for s in img.sections)]
    return {**salvage, "holes": holes,
            "bytes_missing": sum(h["size"] for h in holes)} if holes else None


#: category= on an image that holds no metadata of its own -> why the list is
#: empty, and whether that means there is nothing.
_NO_METADATA = {
    "none": ("this image has no .NET header", True),
    "apphost": ("this is only the native launcher of a .NET app: the code is "
                "in the .dll it starts, usually beside it with the same name",
                True),
    "single_file": ("this is a single-file .NET app: its code is in the "
                    "bundled assemblies, which this call did not open; "
                    "category='assemblies' on the file lists them", False),
    "nativeaot": ("NativeAOT compiled this .NET program to machine code and "
                  "left no metadata tables; use funcs, xrefs and pseudo",
                  False),
    "readytorun": ("this is a composite ReadyToRun image: the metadata is in "
                   "the assemblies it was built from", False),
}


class _Member(dict):
    """A row of ``methods`` or ``pinvoke``. A text filter searches
    ``str(row)``, where type and name stand apart; this adds them the way
    people write them, so that 'Type.Method' does not look like a method
    that does not exist. The row itself stays as it is."""

    __slots__ = ()

    def __str__(self) -> str:
        name = self.get("name") or self.get("method")
        whole = f"\n{self['type']}.{name}" if name and self.get("type") else ""
        return dict.__repr__(self) + whole


def _json_object(spec: Any) -> Any:
    """A filter by column that arrived as JSON text -> the object. As plain
    text it would be searched for in the rows and never found."""
    if isinstance(spec, str) and spec.lstrip().startswith("{"):
        try:
            return json.loads(spec) or spec      # {} is a text to look for
        except (ValueError, RecursionError):
            pass
    return spec


def _dotnet(img, category: str, list_kw: dict, salvage: dict | None) -> dict:
    """bin_manage(action='dotnet'): the summary, or one listing. *salvage*
    names the parts of the image a live read could not get."""
    from ...analysis import dotnet as _net
    from .._envelope.ops import warn
    from . import bin_engine
    category = str(category or "summary").strip().lower()
    if category not in _net.CATEGORIES:
        return {"ok": False, "kind": "bad_arg",
                "error": f"dotnet: unknown category={category!r}",
                "hint": "category= " + " | ".join(_net.CATEGORIES)}
    list_kw = {**list_kw, "filter": _json_object(list_kw["filter"])}
    cut: list[tuple[str, str]] = []
    try:
        net = _net.parse(img)
        # not needed any more, and up to 200 MB in a file made for it
        img.pdata, img.imports, img.exports = [], [], []
        kind = net.kind if net else "none"
        if category == "summary":
            out = net.summary() if net else {"kind": kind}
            if net and net.problems:
                cut.append(("bad_metadata", "not read: "
                            + "; ".join(net.problems)))
        else:
            found = net.listing(category) if net else _net.Listing([], 0)
            rows = found.rows
            if category in ("methods", "pinvoke") and list_kw["filter"]:
                for i, row in enumerate(rows):   # in place: not twice as many
                    rows[i] = _Member(row)
            out = _list_envelope(
                rows, kind="dotnet", **list_kw,
                extras={"category": category, "image_kind": kind})
            if found.truncated:
                least = "" if found.counted else "at least "
                full = len(rows) >= _net.MAX_LISTED and found.counted
                cut.append(("row_cap" if full else "work_budget",
                            f"only the first {len(rows)} of {least}"
                            f"{found.total} entries are listed, counted in "
                            "item_total and searched by filter="
                            + ("" if full else ": reading stopped at the "
                               "limit of work and memory for one call")
                            + (", so how many there are is not known"
                               if least else "")))
            if found.bad_rows:
                cut.append(("bad_metadata", f"{found.bad_rows} row(s) are "
                            "damaged or incomplete; `problem` says why"))
            if not found.rows and (net is None or net.meta is None):
                why, nothing_there = _NO_METADATA[kind]
                if nothing_there:
                    warn(out, why)
                else:
                    cut.append(("no_metadata", why))
        if net and net.limits:
            cut.append(("table_cap", "; ".join(net.limits)))
        for note in net.notes if net else ():
            warn(out, note)
    except _net.PeError as exc:
        return {"ok": False, "kind": "pe_parse",
                "error": f"dotnet: {exc}",
                "hint": exc.hint or (
                    "parts of the module could not be read from the process: "
                    "run this on the file" if salvage else
                    "the .NET metadata is damaged, or was changed so that "
                    "tools cannot read it; strings, sections and entropy "
                    "still work"),
                **({"salvage": salvage} if salvage else {})}
    out = bin_engine.label_partial(out, salvage=salvage, also=cut)
    out.setdefault("coverage",
                   _coverage.coverage("static-analysis", "complete"))
    if salvage and kind == "none":
        # the marker of an app host may be in the part that was not read
        out["coverage"]["status"] = "unknown"
    return out


def _note_il_only(action: str, img, answer: str) -> str:
    """Say on a native code answer that the image has no native code."""
    from ...analysis import dotnet as _net
    if action not in _NATIVE_CODE_ACTIONS or img is None \
            or not _net.is_il_only(img):
        return answer
    out = json.loads(answer)
    if out.get("ok") is False:
        out["hint"] = "; ".join(filter(None, (out.get("hint"), _IL_ONLY)))
    else:
        out["warnings"] = [*(out.get("warnings") or []), _IL_ONLY]
    return _j(out)


def _module_hint(img) -> str:
    for d in img.debug:
        p = d.get("pdb_path") or ""
        if p:
            return p.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if img.imports:
        return img.imports[0]["dll"]
    return ""
