"""Shared tool-catalog helpers: snapshot load, live rebuild, README table.

One implementation serves three consumers:

- ``scripts/gen_tool_catalog.py`` (thin CLI: regenerate the JSON snapshot
  and the README tool-table block),
- ``tests/test_tool_catalog.py`` (snapshot-vs-live drift test),
- ``tests/test_docs_drift.py`` (SKILL count + README table drift tests),
  and later Part 4's prompt test.

The catalog shape is::

    {"tools": [{"tool": "target_manage",
                "actions": ["connect", ...],
                "alias_of": null,
                "readonly": false}, ...]}

sorted by tool name, ``json.dumps(indent=2, sort_keys=True)`` + trailing
newline, so regeneration is byte-idempotent.
"""

from __future__ import annotations

import atexit
import importlib
import json
import shutil
import tempfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ORCHESTRATOR_DIR = TESTS_DIR.parent
REPO_ROOT = ORCHESTRATOR_DIR.parent

CATALOG_PATH = TESTS_DIR / "tool_catalog.json"
PYPROJECT_PATH = ORCHESTRATOR_DIR / "pyproject.toml"
SERVER_PY_PATH = ORCHESTRATOR_DIR / "src" / "pry" / "server.py"
README_PATH = REPO_ROOT / "README.md"
SKILL_PATH = REPO_ROOT / ".kilo" / "skills" / "pry" / "SKILL.md"

# tool name -> (module, *_ACTIONS constant) collecting each tool's verb list,
# or None for an open passthrough surface. ida_manage / ghidra_manage
# deliberately have NO action enum (every unknown verb is forwarded
# verbatim to the analysis backend) — null in the catalog. Add new tools
# HERE and regenerate the snapshot.
_TOOL_ACTIONS: dict[str, tuple[str, str] | None] = {
    "bin_manage": ("pry.mcp.tools.bin", "_BIN_ACTIONS"),
    "bp_manage": ("pry.mcp.tools.bp", "BP_ACTIONS"),
    "clr_manage": ("pry.mcp.tools.clr", "CLR_ACTIONS"),
    "cpu_manage": ("pry.mcp.tools.cpu", "CPU_ACTIONS"),
    "debug_manage": ("pry.mcp.tools.debug", "DEBUG_ACTIONS"),
    "desktop_manage": ("pry.mcp.tools.desktop", "DESKTOP_ACTIONS"),
    "device_manage": ("pry.mcp.tools.device", "DEVICE_ACTIONS"),
    "dump_manage": ("pry.mcp.tools.dump", "DUMP_ACTIONS"),
    "emulate_manage": ("pry.mcp.tools.emulate", "EMU_ACTIONS"),
    "event_manage": ("pry.mcp.tools.events", "EVENT_ACTIONS"),
    "exec_manage": ("pry.mcp.tools.exec_", "EXEC_ACTIONS"),
    "file_manage": ("pry.mcp.tools.files", "FILE_ACTIONS"),
    "ghidra_manage": None,
    "ida_manage": None,
    "kernel_manage": ("pry.mcp.tools.kernel", "KERNEL_ACTIONS"),
    "knowledge_manage": ("pry.mcp.tools.knowledge", "KNOWLEDGE_ACTIONS"),
    "machines_manage": ("pry.mcp.tools.machines", "MACHINES_ACTIONS"),
    "memory_manage": ("pry.mcp.tools.memory", "MEMORY_ACTIONS"),
    "module_manage": ("pry.mcp.tools.module", "MODULE_ACTIONS"),
    "net_manage": ("pry.mcp.tools.net", "NET_ACTIONS"),
    "object_manage": ("pry.mcp.tools.object", "OBJECT_ACTIONS"),
    "process_manage": ("pry.mcp.tools.process", "PROCESS_ACTIONS"),
    "reconstruct_manage": ("pry.mcp.tools.reconstruct", "RECON_ACTIONS"),
    "reg_manage": ("pry.mcp.tools.reg", "REG_ACTIONS"),
    "script_manage": ("pry.mcp.tools.scripts", "SCRIPT_ACTIONS"),
    "selfprot_manage": ("pry.mcp.tools.selfprot", "SELFPROT_ACTIONS"),
    "svc_manage": ("pry.mcp.tools.svc", "SVC_ACTIONS"),
    "tls_manage": ("pry.mcp.tools.tls", "TLS_ACTIONS"),
    "mitm_manage": ("pry.mcp.tools.mitm", "MITM_ACTIONS"),
    "trace_manage": ("pry.mcp.tools.trace", "TRACE_ACTIONS"),
    "symbols_manage": ("pry.mcp.tools.symbols", "SYMBOL_ACTIONS"),
    "target_manage": ("pry.mcp.tools.target", "TARGET_ACTIONS"),
    "thread_manage": ("pry.mcp.tools.thread", "THREAD_ACTIONS"),
    "token_manage": ("pry.mcp.tools.token", "TOKEN_ACTIONS"),
    "value_manage": ("pry.mcp.tools.value", "VALUE_MANAGE_ACTIONS"),
    "watchdog_manage": ("pry.mcp.tools.watchdog", "WDG_ACTIONS"),
}

# no tool-level aliases.
_ALIASES: dict[str, str] = {}

# README tool-table rows: name -> coverage one-liner. Order matches the
# long-standing README table (not alphabetical) to keep the diff stable;
# wording copied verbatim from the pre-CI README so regeneration starts
# as a no-op. Every non-alias tool MUST have an entry — the generator
# fails loudly on a new tool until it gets a row here.
TOOL_PURPOSE: dict[str, str] = {
    'target_manage':
        "connect / disconnect / reconnect / use (per-chat focus machine) of named target views (`<machine>.kernel` driver-backed, `.user` driver-free umagent), status, targets, sysinfo, host_info, driver_load / driver_unload, parity (kernel-vs-usermode byte-for-byte check), wait_connectable / wait_agent / wait_boot_change, rediscover, boot_recover, post-crash forensics (recent_ops, recent_ops_agent, crash_state, timeline), reboot / shutdown / poweroff / logoff / reboot_abort (actuators), tool_index. Multi-agent: whoami, list_peers, release_peer, subscribe_peers.",
    'debug_manage':
        'DbgEng user-mode debugging: launch, attach, detach, continue, step_into / step_over, regs / set_regs, threads, stacktrace, read, write, regions, events (from_seq replay), cmd (raw dbgeng).',
    'bp_manage':
        'add / remove / enable / disable / list for software (int3 via dbgeng) and hardware (DR0–3 via the driver, per-thread or `global`) breakpoints; events drains hw-BP hits (kernel int1 hook, DbgEng debug-port fallback for user-space bps).',
    'exec_manage':
        "run_exe (args_list for quoting-safe args), run_cmd, run_powershell (script_b64 for -EncodedCommand), run_script (upload local_path / inline script=, shell auto-detect; inline text is kept in the scratchpad for a while and can be run again by its `script_file` name); background=true detaches any run_* verb; run_detached + detached_status / detached_tail / detached_kill / detached_follow for anything that can hang; run_as='user' or 'user_elevated' on every run verb (the logged-in user and their desktop instead of SYSTEM); sleep; persistent shells (start_shell / write_console / read_console / stop_shell / shells); call (synchronous in-context function call, gated by `security.allow_function_call`). Process kill / suspend / resume live on process_manage.",
    'file_manage':
        "upload / download (recursive=true mirrors a remote dir tree into artifacts/downloads/), read (inline ranged file bytes, decode=, side='orchestrator' for artifacts), dump_module (user + kernel PE dumps), hash, list_dir (remote FS), delete, yara, tail, search (regex over remote files), wait (for a file or a log line), follow_start / follow_poll / follow_stop / follow_list (streamed `tail -f`); orchestrator-side artifacts: read_artifact, grep_artifact, list_artifacts, ingest (local file → artifacts/).",
    'ida_manage':
        'Headless idalib-mcp sessions: open, open_async, open_status, apply_pdb, list, close, schemas; shim extensions create_function, exec_idapython, idb_save, ida_status, ida_log, get_struct_member; every other action forwards verbatim as an idalib-mcp tool name.',
    'ghidra_manage':
        'Headless Ghidra engine (opt-in `ghidra.enabled`): same session surface as ida_manage (open, open_async, open_status, list, close, schemas, jobs) over ONE shared JVM + shared project hosting N programs. Decompile, disasm, P-code, xrefs, callgraph, imports/exports, strings, pattern/qword scans, rename/retype/comment/patch, struct layout (`dump_layout` feeds symbols_manage), `exec_ghidra_script` escape hatch; every other action forwards verbatim as a pyghidra backend tool name. Needs Ghidra install + JDK + pyghidra; see `ghidra:` block in configs/example.yaml.',
    'emulate_manage':
        'CPU-emulation sessions (speakeasy default, unicorn escape hatch; codegen extra): create, load_shellcode / load_pe, run, step, regs / set_regs, mem_read / mem_write / map / unmap, hook_add / hook_remove, snapshot / restore, seed_from_target, list, close.',
    'bin_manage':
        'Static binary analysis without IDA — artifact `path`/`sha256` or a live module image (`source="memory"`). Parse: info, sections, imports, exports, hashes, imphash, sec, caps, and dotnet (.NET metadata: identity, references, types, methods, P/Invokes, resources, string literals; names app hosts, single-file apps and NativeAOT). Byte surface: strings, iocs, entropy, scan (built-in signatures), pattern_scan (IDA-style wildcard byte pattern over the artifact itself — hits located by file offset / RVA / VA / section; the live-memory twin is memory_manage pattern_scan). Engine: funcs, disasm_func, cfg, xrefs, paths, callgraph — images over 4 MiB of code background the inventory build (`analyze`, `analyze_status`, `analyze_list`; re-issue once `ready` and it hits the warm cache, and if that cache aged out the re-issue says `analysis_incomplete` instead of queueing another build). Recovery is seeded from .pdata + exports + entry, so on an image with no exception directory a small function count means not-reached, not not-present. cfg and pseudo follow the switches whose jump table is proven. Drivers: irp_surface (handlers, proven or heuristic), ioctl_surface (codes per handler; `partial` says what was not read). Plus audit, diff, pseudo and the ROP passes gadgets, gadget_check, chain_check.',
    'clr_manage':
        "The .NET side of a running process or of a process dump, with nothing installed on the target: runtimes (.NET Framework 4, .NET 5+, single-file apps; says whether each can be inspected), modules (in-memory and dynamic assemblies too), method_at (code address → method, token, IL offset), threads (with the current exception), stack (managed frames), heap_stat (objects and bytes per type), find_objects / object / statics / read_path (the values in the program's objects: by type and field value, by address, or along a path such as `App.Main.Items[3].Name`), dump_assembly (save a loaded assembly, also one that was only in memory), decompile (a type or member as C#, also from a file), jit_snapshot / jit_diff (which methods are compiled, where, and what changed), export_symbols (that code with its names for IDA and Ghidra), close. Both views, x64 and 32-bit processes. Every answer says whether it is a `dump` or `live`, and its coverage. Needs the helper that `scripts/build_clrhost.ps1` builds.",
    'reconstruct_manage':
        'Reconstruct-and-verify one function: compile a C reconstruction into a DLL (host MSVC or clang-cl, x64 or x86; gated by `security.allow_host_compile`), then verify it against the original under Unicorn — explicit + boundary + coverage-guided inputs, every declared output compared, the original\'s block coverage reported. toolchains, compile, call (one run, no gate), verify. A pass is bounded by its inputs and coverage.',
    'symbols_manage':
        'PDB-backed symbol/type queries: info, ensure (MSDL download/cache), resolve (name → RVA/VA), search (wildcard/regex over PDB symbols), lookup (VA → nearest symbol), layout; IDA-dumped layout cache: struct_info, resolve_member, enum_info, layouts.',
    'device_manage':
        "ioctl — send one CTL_CODE to a device (double-gated actuator; a bad code can bugcheck the target). ETW inventory lives on event_manage.",
    'cpu_manage':
        "Per-core MSR / CPUID reader (PR#6): msr_read (`msr` accepts int, hex, or well-known name — VM_CR, IA32_EFER, IA32_FEATURE_CONTROL, IA32_VMX_BASIC, …), cpuid (well-known leaves decoded under `decoded`: leaf 1 ECX bits 2/5/31 for VMX/hypervisor_present, 0x80000001 ECX bit 2 for AMD SVM, 0/0x40000000 vendor, 0x80000002..4 brand), list_known_msrs. Driver pins each core via `KeSetSystemGroupAffinityThread`; `__readmsr`/`__cpuidex` under `__try/__except` so #GP on unimplemented MSRs returns per-row `nt_status != STATUS_SUCCESS` (never a bugcheck). Needs the pry driver loaded.",
    'event_manage':
        "Kernel notify-event stream (process/thread create+exit, image load, bp_hit): subscribe, poll, unsubscribe, list, stats; private ETW sessions (etw_start / etw_stop / etw_tail / etw_events / etw_stats / etw_trace_sessions) and the box-wide ETW inventory (etw_providers / etw_sessions).",
    'watchdog_manage':
        'Wedge→bugcheck watchdog: arm, kick, disarm, list; auto_kick / auto_status / auto_stop keep the target alive only while the orchestrator runs.',
    'script_manage':
        'Plugins under `plugins/` (local `scripts_user/` overlay shadows them): list, run, history.',
    'knowledge_manage':
        'Shared cross-agent knowledge base: record, update, list, add_evidence, sessions, about, search (FTS), annotate, link, mark_stale, artifacts, export_json. Every list-returning verb narrows by the selectors it documents (list: session_id/status/finding_id/artifact_sha/alias/module/address/function/agent/severity/target, ANDed) and reports any selector it cannot apply in warnings, so an unfiltered answer is never silent; filter={field: value} reaches any other column. record(supersedes=<id>) is provenance only and does not mark that finding stale \u2014 mark_stale does.',
    'machines_manage':
        "Machine registry CRUD: register / set / unregister / list / prune. Persists machine host/ports/token + purpose/note/trust/tags in `artifacts/targets.json`; usable immediately, no restart. `trust` gates actuator verbs via `security.min_trust_actuator`; YAML-defined machines keep their config-sourced endpoints (metadata-only unless `force=true`).",
    'selfprot_manage':
        "Driver self-protection: config / status. `config` installs / refreshes / disables the driver's `ObRegisterCallbacks` handle-rights stripper for a PID list (`enable=0/1/2`); `status` reads the counters + whether the altitude install took.",
    'reg_manage':
        "Remote registry get / set / enum / delete — `wow64_32` 32-bit view, `create_subkey`, `recursive` subtree delete, `impersonate` for another user's HKCU.",
    'value_manage':
        'Pure-compute, target-less value ops: cast, views, pack / unpack, swap, split, join, bits, err_lookup, time, guid, encode / decode, str_convert, hash, eval, constants, ioctl_decode / ioctl_encode.',
    'dump_manage':
        "Kernel/usermode crash-dump triage without leaving MCP: `latest` pulls the newest `C:\\Windows\\Minidump\\*.dmp` off the target and parses it (bugcheck code+name, the 4 params, context, stack qwords — resolved to module!sym+off when the dump is same-boot-fresh); `parse` takes a local `path`, an artifact-store `sha256`, or a `remote_path` pulled first. Pry-watchdog bugchecks self-identify (`fired_by='pry_watchdog'`).",
    'process_manage':
        "Process inventory: list / get / mitigations (or `verify_mitigations=True` on list) / hidden / wait; kill / suspend / resume by pid or exact image name.",
    'thread_manage':
        "Thread inventory: list / get / stack (kernel+user frame walk) plus one verb per ThreadInspect column — wait / irp (kernel view) and impersonation / com / rpc / power / fiber (user view); `include_*` kwargs on `list` add the same columns to every row.",
    'module_manage':
        "Module inventory: list / get / imports / exports / coherency (in-memory image vs on-disk file). No mitigation data on module rows — see process_manage(action='mitigations').",
    'object_manage':
        "Handles + object namespace: handles / handle_dup / handle_close / handle_compare / enum, plus the background name-find job (find / find_status / find_result / find_cancel / find_list).",
    'kernel_manage':
        "Kernel structures: pool_scan (pool tag / content scan), idt, struct_read (named struct, decoded). Not generic kernel memory — use memory_manage(space='kernel') for raw bytes.",
    'memory_manage':
        "Memory R/W + address-space + scan/forensics surface: read / write / alloc / free / protect, vad / heaps / heap_info / heap_attrib (the heap block behind an address), pattern & value scans (scan_start + scan_*, next_scan), pointer maps / pointer scans, dissect / dissect_compare, walk_list, follow_chain, leak_scan, watch, disasm / assemble. resolve takes module!symbol via a local image's PDB or, failing that, the live module's export table. inject on a 32-bit (WOW64) target runs only with the default direct_entry option (the x64 marshalling stub cannot execute there) and is refused up front otherwise, before anything is allocated. Per-verb settings go in `options={...}`; its description names them all. Verbs with a canonical home elsewhere answer with a `moved` pointer.",
    'desktop_manage':
        "Desktop/window inspection: capture / displays / windows / window_props / window_tree / window_by_thread / wait_window (block until a window appears or is gone); SendInput click / scroll / type / key on the logged-in user's desktop (actuator-trust gated).",
    'token_manage':
        "Token / privilege / SID viewer + mutators: view / lookup_sid / well_known_sids / logon_sessions / enable_privilege / disable_privilege / remove_privilege / set_integrity_level / set_virtualization / impersonate / stop_impersonate / modify_default_dacl. Mutators gated by `security.allow_token_adjust`.",
    'net_manage':
        "Network inspection, .user view only: list / interfaces / stats / kill. `kill` gated by `security.allow_kill_connection`.",
    'tls_manage':
        "Observe-only TLS plaintext capture, umagent only: install / remove (ACTUATORS, gated by security.allow_tls_capture) / list / stream / http (HTTP pairs, as_har for HAR 1.2).",
    'mitm_manage':
        "System-root-trust HTTPS interception of a lab VM, kernel view: start / renew (ACTUATORS, security.allow_mitm + machine trust 'lab', no force) / stop / purge (cleanup, never gated) / status / audit / flows / flow / har (redacted by default; reveal=[...] is logged).",
    'trace_manage':
        "Procmon-class process tracing of a lab VM, kernel view: start (ACTUATOR; security.allow_trace + security.allow_event_stream + machine trust 'lab', no force; classes= a list or 'all' (never syscall or object); capture='file_write' keeps file write bytes; syscall= a preset, a dict {profile, accept_cost, store} or the compact 'profile=injection;accept_cost=true' turns on the experimental hal_etw syscall source (trace.allow_hal_etw, accept_cost=true, build allow-list, machine-wide cost); lease heartbeats while the orchestrator runs) / stop / status / list / purge / audit (cleanup, never gated) / events / event / tree / summary / timeline / find / tail / export / payload / file_reconstruct (rebuilds a written file from its captured writes; needs capture) / profile_create / profile_list / profile_delete / diff_profile (profile= takes overview, full, or the persistence, injection, ransomware presets); bounded; redacted by default, reveal=[...] is logged.",
    'svc_manage':
        "SCM services + drivers, read-only: list / get / dependencies (service=) / drivers. Row `kind='service'|'driver'`.",
}

README_TABLE_START = "<!-- tool-table:start -->"
README_TABLE_END = "<!-- tool-table:end -->"


def load_catalog() -> dict:
    """Load the committed snapshot ``tests/tool_catalog.json``."""
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def _minimal_context():
    """A throwaway Context good enough to ``build_server`` on.

    Mirrors the fixture pattern in ``tests/_multi_fakes.py`` but with a
    process-lifetime temp dir (findings DB + artifacts) and no fake
    agents — tool registration never connects anywhere.
    """
    from pry.config import PryConfig
    from pry.findings import FindingsLedger
    from pry.ida_bridge import IdaBridge, IdaConfigLite
    from pry.mcp.tools import Context
    from pry.session import Session

    global _TEMP_ROOT
    if _TEMP_ROOT is None:
        _TEMP_ROOT = Path(tempfile.mkdtemp(prefix="pry-tool-catalog-"))
        atexit.register(shutil.rmtree, _TEMP_ROOT, ignore_errors=True)
    artifacts = _TEMP_ROOT / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    cfg = PryConfig()
    cfg.artifacts.dir = str(artifacts)
    ledger = FindingsLedger(":memory:")     # an open file could not be removed
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), artifacts)
    return Context(cfg=cfg, session=Session(cfg), ledger=ledger, bridge=bridge)


_TEMP_ROOT: Path | None = None


def _actions_for(name: str) -> list[str] | None:
    """Action list from the tool module's ``*_ACTIONS`` constant.

    Open-passthrough tools (ida_manage, ghidra_manage) have no enum —
    they return ``None``. Unknown tool names raise so a freshly
    registered tool forces a map + snapshot update instead of silently
    drifting.
    """
    if name not in _TOOL_ACTIONS:
        raise ValueError(
            f"tool {name!r} is not in _TOOL_ACTIONS (tests/_catalog.py) — "
            "add its actions constant (or None for an open passthrough "
            "surface) and regenerate the catalog")
    ref = _TOOL_ACTIONS[name]
    if ref is None:
        return None
    module = importlib.import_module(ref[0])
    return sorted(getattr(module, ref[1]))


def by_registration_names() -> set[str]:
    """The registered tool names recorded in the map (test helper)."""
    return set(_TOOL_ACTIONS)


async def build_live_catalog() -> dict:
    """Enumerate the live FastMCP registry into the catalog shape."""
    from pry.mcp.tools import build_server

    server = build_server(_minimal_context())
    tools = await server.list_tools()
    entries: list[dict] = []
    for tool in sorted(tools, key=lambda t: t.name):
        ann = getattr(tool, "annotations", None)
        if ann is None:
            readonly = False
        elif hasattr(ann, "read_only_hint"):
            readonly = bool(ann.read_only_hint)
        else:
            readonly = bool(getattr(ann, "readOnlyHint", False))
        entries.append({
            "tool": tool.name,
            "actions": _actions_for(tool.name),
            "alias_of": _ALIASES.get(tool.name),
            "readonly": readonly,
        })
    return {"tools": entries}


def catalog_to_json(catalog: dict) -> str:
    """Stable serialization: sorted keys, indent 2, trailing newline."""
    return json.dumps(catalog, indent=2, sort_keys=True) + "\n"


def readme_table_block(catalog: dict) -> str:
    """The README tool-surface table, regenerated from the catalog.

    One row per real (non-alias) tool: ``| ``tool`` | purpose |``. Row
    order follows TOOL_PURPOSE (the README's long-standing order), and a
    real tool without a TOOL_PURPOSE entry is a hard error — the docs
    must describe the whole surface.
    """
    real = [e for e in catalog["tools"] if not e["alias_of"]]
    missing = sorted(e["tool"] for e in real if e["tool"] not in TOOL_PURPOSE)
    if missing:
        raise ValueError(
            "no TOOL_PURPOSE one-liner for: " + ", ".join(missing) +
            " (tests/_catalog.py) — add one and regenerate")
    lines = ["| Tool | Coverage |", "|---|---|"]
    for entry in real:
        lines.append(f"| `{entry['tool']}` | {TOOL_PURPOSE[entry['tool']]} |")
    return "\n".join(lines)


def readme_full_block(catalog: dict) -> str:
    """Markers + table, i.e. the exact README region owned by the catalog."""
    return (README_TABLE_START + "\n" + readme_table_block(catalog) +
            "\n" + README_TABLE_END)
