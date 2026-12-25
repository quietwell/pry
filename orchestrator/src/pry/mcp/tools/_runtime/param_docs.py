"""Param descriptions + schema overrides for the published tool schemas.

:func:`surface.finalize_surface` writes these into each tool's
``inputSchema`` so an agent reading ``tools/list`` sees what an
overloaded or loosely typed param means without a help round trip.

Precedence for a ``(tool, param)`` description:

1. :data:`OVERLOADED` - curated text for params whose meaning changes per
   verb (the case that most needs explaining);
2. :data:`HARVESTED` - the per-param ``Field(description=...)`` text the
   per-tool pydantic arg models carried (version markers stripped);
3. :data:`COMMON` - params that mean the same thing on every tool, keyed
   by param name, unless the tool is listed in :data:`NAME_IS_NOT_VIEW`.

Only params that need a word get one; the shared paging/shaping params
(limit, offset, fields, filter, summary, verbosity) are explained once
in the server instructions.

Schema overrides (:data:`TYPED`) replace the ``{}`` schema pydantic
emits for ``Any`` params with the real union. FastMCP validates calls
against the Python signature, so these never narrow what is accepted.
"""

from __future__ import annotations

from typing import Any

# Generated once from the per-tool pydantic arg models (MemArgs, EmuArgs,
# FileArgs, ...); edit here, those models are gone.
HARVESTED: dict[str, dict[str, str]] = {'bp_manage': {'address': "int, hex string ('0x140018078'), module+offset "
                          "('ntoskrnl.exe+0x1234'), or module!export "
                          "('user32.dll!GetMessageW')",
               'commands': 'SW: dbgeng command list run every hit',
               'condition': "SW: dbgeng expression (`j (…) 'gc'; 'gc'` on "
                            'hit) — target stays running unless the '
                            'expression is true',
               'dangerous_ok': 'HW: bypass the PatchGuard refusal (lab only)',
               'force': 'ownership: override a foreign-owner refusal',
               'global_': 'HW: system-wide bp, ignores pid (driver cap 2)',
               'hit_count': 'SW: pass_count — ignore the first (N-1) hits, '
                            'break on the Nth',
               'kernel_target': 'display hint only — HW BPs are always '
                                'driver-backed',
               'kind': 'sw|hw',
               'one_shot': 'SW: auto-remove the bp after its first break',
               'tid': 'HW: engine tid filter. SW: match_tid — break only '
                      'when the hitting thread matches this engine tid.'},
 'debug_manage': {'address': "int, '0x...' hex, or 'module+offset'",
                  'command': 'cmd: raw dbgeng command',
                  'exception_action': "exception: 'break' | 'ignore' | "
                                      "'second_chance'",
                  'exception_code': 'exception: exception NTSTATUS '
                                    '(0xC0000005 etc.)',
                  'force': 'mutating actions: override a foreign-owner debug '
                           'lease',
                  'from_seq': 'events: replay from sequence number',
                  'image': 'attach: process image name (pid resolved)',
                  'kind': "dump: 'mini' | 'full'",
                  'monitor': 'launch/attach: auto-resume bp / exception hits '
                             'instead of parking the target',
                  'path': 'dump: output file path on the target',
                  'symbol': "resolve: 'module!name' or 'module+0xN'",
                  'tid': 'regs / set_regs / stacktrace: target thread id (0 '
                         '= current)',
                  'timeout_s': 'run/wait/pause/run_to/step_out: cap 30s, '
                               'default 20s on 0',
                  'wait_s': 'attach: wait seconds for the pid lease before '
                            "kind='busy'"},
 'dump_manage': {'allow_cancel': 'create_kernel_dump: register a cancel '
                                 'event with SysDbg so a client disconnect '
                                 'can cancel',
                 'assume_fresh': 'resolve even on stale-boot dumps (opt-in — '
                                 'wrong bases)',
                 'compression': 'create_kernel_dump: convenience alias for '
                                "dump_flags=['compression'] — ORs in "
                                'SYSDBG_LIVEDUMP_FLAG_COMPRESS_MEMORY_PAGES_DATA',
                 'count': 'stack: max frames returned (of frames_total)',
                 'detail': "parse/stack: 'complete' (default) delivers the "
                           'full payload inline (still retained under '
                           "artifacts/evidence/); 'summary' returns counts + "
                           'provenance + coverage only and pages the full '
                           'record back via...',
                 'dump_flags': 'process_snapshot: MINIDUMP_TYPE flag names '
                               "(e.g. ['WithFullMemory','WithThreadInfo']). "
                               'Empty uses WithFullMemory | WithThreadInfo | '
                               'WithHandleData | WithUnloadedModules | '
                               'WithFullMemoryInfo | WithTokenInformation.',
                 'output_path': 'process_snapshot: absolute Win32 path for '
                                'the written .dmp; empty uses '
                                '%TEMP%\\pry\\dumps\\pid_<pid>_<unix-ms>.dmp',
                 'path': 'parse: orchestrator-local or artifacts-relative '
                         '.dmp path',
                 'pid': 'process_snapshot: target pid (>0; dumping the '
                        'agent/umagent itself is refused as self_pid)',
                 'remote_path': 'parse: target-side .dmp path — pulled into '
                                'artifacts/dumps first',
                 'resolve': 'resolve pointers to module!sym+off (same-boot '
                            'dumps only)',
                 'sha256': 'parse: artifact-store sha256 (prefix ok)',
                 'use_snapshot': 'process_snapshot: true runs '
                                 'PssCaptureSnapshot first (consistent '
                                 'cross-thread view); false invokes '
                                 'MiniDumpWriteDump directly'},
 'emulate_manage': {'address': 'VA for mem_*, map, unmap, hook_add(addr), '
                               'seed_from_target',
                    'all_entries': "run: also call a DLL's exports / a "
                                   "driver's IRP handlers and unload routine",
                    'api': "hook_add(api): 'kernel32!VirtualAlloc'; * matches "
                           "any part",
                    'arch': 'create: x64|x86 for shellcode (load_pe takes '
                            "the file's own)",
                    'bytes_hex': 'load_shellcode: raw hex buffer',
                    'cmdline': 'load_pe: command line',
                    'code': 'load_shellcode: assembly source (auto-assembled '
                            'via keystone)',
                    'engine': 'create: speakeasy (emulated Windows) | unicorn '
                              '(bare CPU; for seed_from_target, snapshot)',
                    'entry': 'load_shellcode: base VA (default '
                             'engine-picked)',
                    'filter': 'api_calls: part of a line',
                    'hook_action': 'hook_add: log|skip|return',
                    'hook_id': 'hook_remove',
                    'kind': 'hook_add: api|addr',
                    'label': 'map/snapshot: cosmetic tag',
                    'max_ins': 'run: instruction cap (0 = none)',
                    'n': 'step: number of instructions',
                    'path': 'load_pe or load_shellcode: a name under '
                            'artifacts/ or a full path on this side',
                    'pid': 'seed_from_target: target pid',
                    'prot': 'map: r/w/x combo (default rwx)',
                    'regions_json': 'seed_from_target: JSON list of '
                                    '{address, size, label}',
                    'regs_json': 'set_regs: JSON object (\'{"rax": 1, "rcx": '
                                 '"0x1000"}\')',
                    'return_value': 'hook_add(action=return): value to '
                                    'return',
                    'session_id': 'from `create`',
                    'size': 'mem_read/map: byte count',
                    'snap_id': 'restore',
                    'target': 'seed_from_target: session view to read from '
                              '(defaults to `view`)',
                    'timeout_s': 'run: seconds the whole run may take',
                    'until': 'run: halt at this VA',
                    'view': 'seed_from_target: user|kernel view'},
 'exec_manage': {'address': "call: function VA — int, '0x…', 'module+offset' "
                            "or 'module!export'",
                 'background': 'run via run_detached, return handle_id',
                 'call_args': 'call: up to 16 fixed64 args (ms64 order)',
                 'force': 'override foreign_owned on shell/detached handles; '
                          'kernel call: skip module-range checks',
                 'handle_id': 'detached_*: the handle from run_detached',
                 'kill_on_timeout': 'call: on user-space timeout, '
                                    'TerminateThread the injected thread + '
                                    'free the page',
                 'local_path': 'run_script: local script to upload+run',
                 'log_path': 'run_detached: stdout+stderr sugar + unbuffer '
                             'env',
                 'script': 'run_script: inline script text',
                 'script_b64': 'base64 UTF-16LE script (decoded server-side)',
                 'shell': 'start_shell/run_script: cmd|powershell|python — '
                          'empty auto-detects',
                 'space': "call: 'user' | 'kernel'",
                 'stderr_path': 'run_detached: redirect stderr',
                 'stdout_path': 'run_detached: redirect stdout',
                 'tail_bytes': 'detached_tail: bytes of log end',
                 'run_as': "spawn verbs: '' = SYSTEM | 'user' = logged-in "
                           "user's desktop | 'user_elevated' = as admin",
                 'timeout_ms': 'run_*: agent-side kill timeout; sleep: how '
                               'long (ms)',
                 'timeout_s': 'orchestrator-side call deadline (s); sleep: '
                              'how long (cap 50)'},
 'process_manage': {'all_matches': 'kill/suspend/resume by image=: act on '
                                   'every match',
                    'force': 'override the trust gate and the refusal for '
                             "critical processes / pry's agents",
                    'image': "exact image name, '.exe' optional "
                             '(kill/suspend/resume/wait)'},
 'file_manage': {'bytes': 'tail: bytes from the file end',
                 'context': 'search / grep_artifact: context lines per match '
                            '(search: none unless passed)',
                 'decode': 'read: typed decode spec (same as memory_manage '
                           'read)',
                 'dump_type': 'dump_module: as_loaded | unrelocated',
                 'duration_s': 'follow_start: stream lifetime (cap 3600)',
                 'follow_id': 'follow_poll/stop: the id from follow_start',
                 'follow_rotation': 'follow_start: reopen on size shrink',
                 'from_offset': 'follow_start: 0 = backfill tail, -1 = start '
                                'at EOF. wait: 0 = existing content counts, '
                                '-1 = only new, N = from byte N',
                 'from_seq': 'follow_poll: drain chunks since this seq',
                 'initial_tail_bytes': 'follow_start: EOF backfill bytes',
                 'kernel': 'dump_module: kernel module via '
                           'PsLoadedModuleList (driver required)',
                 'length': 'read: bytes (0=to EOF, cap 4 MiB); read_artifact: 0 = '
                           'a ~16 KB page',
                 'line_align': 'tail/follow_*: skip partial first line',
                 'local_path': 'orchestrator-side file; relative = under '
                               'artifacts/',
                 'max_bytes': 'follow_start: 0 = unlimited. read_artifact: '
                              'answer byte budget, -1 = none',
                 'max_chunk_bytes': 'follow_start: max bytes per chunk',
                 'max_matches': 'grep_artifact: match cap; search: last N '
                                'matches (50)',
                 'offset': 'read/read_artifact: byte offset',
                 'page': 'read_artifact: page index for .jsonl artifacts',
                 'page_size': 'read_artifact: rows per page for .jsonl (max '
                              '1000)',
                 'pattern': 'search / wait / grep_artifact: Python regex',
                 'poll_interval_ms': 'follow_start: agent poll interval '
                                     '(floor 10 ms)',
                 'quiesce': 'dump_module: suspend target for a consistent '
                            'image',
                 'ring_cap': 'follow_start: chunks buffered per follow_id',
                 'rule': 'yara: inline rule source',
                 'rule_path': 'yara: local rule file path',
                 'sha256': 'read_artifact: sha256 of the spilled artifact',
                 'side': "read: 'target'|'orchestrator'",
                 'gone': 'wait: until the path no longer exists',
                 'tail_bytes': 'read_artifact: last N bytes; search: how much '
                               'of the file end to scan (64 MiB, max 1 GiB)',
                 'tail_lines': 'read_artifact: last N lines / rows',
                 'timeout_s': 'wait: seconds to block (default 30, cap 50)',
                 'view': "read: '' uses cfg.file_manage_default_view "
                         "(defaults to 'auto'). 'auto'=text when the data "
                         "sniffs as text, else hex; 'text'=force text "
                         "(not_text on binary); 'hex'=hex only; "
                         "'both'=hex+ascii+text (pre-PR#1 shape);..."},
 'script_manage': {'params_json': 'params, validated against plugin.yaml'}}

COMMON: dict[str, str] = {
    "name": "view '<machine>.<kind>' or '<machine>'; '' = focus machine",
    "space": "'user' | 'kernel' | 'physical'",
    "address": "int, '0x...' hex, 'module+offset' or 'module!export'",
    "force": "override the machine-trust gate on actuator verbs",
}

# Tools whose ``name`` param is not the target view.
NAME_IS_NOT_VIEW: dict[str, str] = {
    "script_manage": "plugin directory name (plugins/<name>)",
    "ida_manage": "IDA session name (from open; defaults to the binary name)",
    "ghidra_manage": "Ghidra program/session name (from open)",
    "symbols_manage": ("symbol name for resolve ('module!sym' or bare "
                       "with module=); the target view is view="),
    "machines_manage": "machine name (same as machine=)",
}

OVERLOADED: dict[str, dict[str, str]] = {
    "symbols_manage": {
        "mask": "search: whole-name wildcard (*, ?); optional module! prefix",
        "regex": "search: additional Python regex on symbol names",
        "sym_kind": "search: function, data, public (comma-separated)",
        "decorated": "search: return decorated names (for applying to IDA)",
    },
    # every listed memory_manage param (its optional settings are explained by
    # the verb help, mem/_action_help.py)
    "memory_manage": {
        "pid": "target process id; needed when space='user'",
        "address": "int, '0x..', 'module+0xN' or 'module!export'",
        "base": "same forms as address= (range start); heap_info: only this heap",
        "size": ("bytes; alloc/protect: 0 = 4096; scan_start needs it; "
                 "dissect: max 65536; walk_list: per node"),
        "space": "'user' (default) | 'kernel' | 'physical'",
        "module": "module file name, e.g. 'ntoskrnl.exe'",
        "path": "local image file for symbol/type lookup",
        "data_hex": "write/inject: bytes as hex, e.g. '9090'",
        "value": ("value_scan/next_scan: value to match; resolve: "
                  "'module!symbol' or VA; dt: type name"),
        "value_type": "int8..int64, uint8..uint64, float, double, string, utf16",
        "op": ("eq,lt,gt,between,unknown; next_scan also (un)changed, "
               "increased, decreased, increased_by, decreased_by"),
        "pattern": "bytes to find, e.g. '4D 5A ?? 9?'",
        "pattern_hex": "raw hex instead of pattern= (wildcards via mask=)",
        "mask": "for pattern_hex, per byte: 'x' = match, '?' = any",
        "sections": "PE sections of module=, e.g. '.data,.rdata' or '!exec'",
        "scope": ("'heap' (private memory except stacks), 'stack', 'image' "
                  "or 'all'"),
        "writable": "scan only writable pages",
        "scan_id": "from scan_start or value_scan",
        "map_id": "from pointer_map_create or pointer_map_load",
        "map_id_b": "pointer_map_diff: the second map",
        "target_va": "pointer_scan: address the chains must reach",
        "offsets": ("follow_chain: one per pointer read; with terminal_size "
                    "the last is only added (0 = read there)"),
        "base_vas": "dissect_compare: instance addresses, max 32",
        "window_size": "dissect_compare: bytes per instance, max 65536",
        "vas": "heap_attrib: addresses (int or '0x..') to attribute",
        "needles": "leak_scan: text needles, or 'hex:4D5A..' for bytes",
        "code": "assemble: source (labels allowed)",
        "bytes_hex": "disasm: raw hex buffer (no target contact)",
        "write_to": "assemble: write here (needs options dry_run=false)",
        "reads": "read: batch [{va, size, decode?}]",
        "count": "disasm: instructions; read_qwords: qwords",
        "protect": "Win32 PAGE_*: 0x04 RW (alloc default), 0x20 RX (inject)",
        "sha256": "inject: stored artifact instead of data_hex=",
        "remote_path": "pointer_map_save/load: file path on the target",
        "max_results": "row cap (default 64; value_scan 4096)",
        "filter": ("row filter (substring or {field: substring}); "
                   "resolve_range/dps: also the row kind"),
        "detail": "'summary' or 'complete'; disasm: true adds operand detail",
        "timeout_s": "agent call timeout in seconds",
        "force": ("override the machine-trust gate; inject: also try when the "
                  "target blocks dynamic code"),
    },
    "kernel_manage": {
        "module": "struct_read: module that owns type_name",
        "protect": "not used; pool_scan takes content_offset=",
        "size": "pool_scan: content window bytes (required with pattern)",
        "pattern": "pool_scan: IDA-style hex pattern '48 8B ?? 05' (bytes, not text)",
        "name": COMMON["name"],
    },
    "desktop_manage": {
        "mode": ("click: 'click' (default) | 'down' | 'up' - press or "
                 "release only; the mouse button is button="),
        "hwnd": ("window handle '0x...'; click: x,y become coordinates in "
                 "its client area; scroll: at its centre"),
        "x": ("screen x; -1 with y=-1 = the current cursor (click with "
              "hwnd=: client-area x)"),
        "y": "screen y (click with hwnd=: client-area y)",
        "dy": "scroll: wheel notches, >0 down",
        "dx": "scroll: wheel notches, >0 right",
        "gone": "wait_window: wait until no window matches",
        "timeout_s": "wait_window: seconds to wait (default 30, cap 50)",
    },
    "target_manage": {
        "samples": ("recent_ops/timeline: row cap; parity: number of "
                    "sampled reads"),
    },
    "value_manage": {
        "to_type": "cast: target type; hash: algorithm (md5|sha1|sha256|...)",
        "from_type": "cast/pack/unpack: source type (e.g. 'u64', 'f32')",
        "value": "the input value: int, float, hex string or text",
    },
    "file_manage": {
        "path": ("remote path; list_artifacts: kind/extension filter; "
                 "read side='orchestrator': artifact path"),
        "sha256": "artifact id; list_artifacts: sha256 prefix filter",
    },
    "svc_manage": {
        "service": "get/dependencies: SCM service short name (e.g. 'Spooler')",
    },
    "bp_manage": {
        "global_": "hw: system-wide breakpoint, ignores pid (driver cap 2)",
        "slot": ("hw: debug-register slot 0-3, or 255 = auto (default); an "
                 "explicit slot already in use returns busy"),
    },
    "bin_manage": {
        "category": ("dotnet: summary | assemblies | types | methods | pinvoke | "
                     "resources | strings; gadgets: gadget category"),
    },
    "clr_manage": {
        "pid": "a running process; pass one of pid, path, sha256",
        "path": "a process dump under artifacts/; decompile: or a .NET file",
        "sha256": "the same by its hash in the artifact store (prefix ok)",
        "runtime": "index from action='runtimes'; -1 = the only one",
        "address": ("method_at: code, int or '0x..', live also 'module+0xN'; "
                    "object: that of an object, from find_objects or read_path"),
        "addresses": "method_at: a list of them, at most 1024",
        "tid": "stack: Windows thread id; 0 = all .NET threads",
        "max_frames": "stack: frames per thread, at most 1000",
        "module": ("dump_assembly / decompile: file or assembly name, or base "
                   "'0x..' (see modules)"),
        "type": ("find_objects / statics / decompile: full type name, "
                 "'Outer+Inner', 'List<System.Int32>'; object / read_path "
                 "'@0x..': what the object has to be"),
        "value": ("read_path: Type.field.field[3]['key'], or "
                  "@0xADDRESS.field"),
        "where": "find_objects: {field or path: value}, all have to fit",
        "derived": "find_objects: objects of derived types, too",
        "max_chars": "length of each text shown (1024, at most 65536)",
        "from_char": "read_path: show the text from this character on",
        "token": "decompile: metadata token of a type or member",
        "ngen": ("jit_snapshot / export_symbols: list these NGEN images too: "
                 "parts of module names, or ['*']"),
        "before": "jit_diff: id of the earlier jit_snapshot",
        "after": "jit_diff: id of the later one; without it: as it is now",
        "cursor": "the next page: summary.next_cursor of the one before",
        "offset": "rows to skip in a new look; cursor= stays with the old one",
        "timeout_s": "seconds the call may take, at most 55",
    },
    "reconstruct_manage": {
        "sha256": "original: artifact sha256 (as bin_manage)",
        "path": "original: artifacts-relative PE path (as bin_manage)",
        "source": "original: 'artifact' (default) | 'memory' (live image)",
        "module": "original, source='memory': module name to read",
        "pid": "original, source='memory': process id",
        "address": "original, source='memory': image base",
        "size": "original, source='memory': bytes to read",
        "space": "original, source='memory': 'user' | 'kernel'",
        "kernel": "original, source='memory': kernel module",
        "layout": "original: 'auto' | 'file' | 'image'",
        "func": "original's function: VA, 'module+0xRVA' or export name",
        "build_id": "reconstruction: 16-hex id from compile",
        "export": "reconstruction: exported function to call",
        "code": "compile / verify: C source text of the reconstruction",
        "code_path": "compile / verify: artifacts-relative .c file",
        "exports": "compile: function names to export from the DLL",
        "toolchain": "compile: 'msvc' | 'clang-cl' (default from config)",
        "arch": "compile: 'x64' | 'x86'; call/verify: blob originals only",
        "options_json": ("advanced knobs: compile opt (Od|O1|O2), fp, "
                         "intrinsics, defines, x86_arch; run boundary, "
                         "probe, max_insns, inputs (guided|random)"),
        "signature_json": ("prototype {ret, params:[{name,type,...}], cc, "
                           "stubs, ignore} — see docs/RECONSTRUCT.md"),
        "args_json": "call: {param: value} for one run",
        "cases": ("verify: generated cases, coverage-guided unless "
                  "inputs='random' (default 256, max 10000)"),
        "seed": "verify: RNG seed — echoed; same seed, same cases",
        "cases_json": "verify: explicit cases [{param: value}, ...]",
        "cases_path": "verify: replay an inputs.jsonl under artifacts/",
        "timeout_s": "verify: wall-clock budget; past it the result is partial",
        "min_coverage": "verify: 0..1; lower original block coverage → inconclusive",
    },
}

_STR_OR_OBJ = {"anyOf": [{"type": "string"}, {"type": "object"}]}
_INT_OR_STR = {"anyOf": [{"type": "integer"}, {"type": "string"}]}
_NUM_OR_STR = {"anyOf": [{"type": "number"}, {"type": "string"}]}

# (tool or "*", param) -> schema for params declared ``Any``.
TYPED: dict[tuple[str, str], dict[str, Any]] = {
    ("*", "filter"): dict(_STR_OR_OBJ),
    ("*", "decode"): {"anyOf": [{"type": "string"}, {"type": "object"},
                                {"type": "array"}],
                      "description": ("typed decode: 'u64[4]' shorthand, "
                                      "{type, module} or a field list")},
    ("memory_manage", "decode"): {
        "anyOf": [{"type": "string"}, {"type": "object"}, {"type": "array"}],
        "description": ("'u64[4]' style (u8..u64, i8..i64, ptr, f32, f64, "
                        "cstr, wstr, utf8, utf16le), {type, module} or a "
                        "list")},
    ("*", "align"): {**_INT_OR_STR,
                     "description": "scan alignment in bytes, or 'auto'"},
    ("*", "value_hi"): {**_NUM_OR_STR,
                        "description": "value_scan op='between': upper bound"},
    ("*", "delta"): {**_NUM_OR_STR,
                     "description": ("value_scan op='increased_by'/"
                                     "'decreased_by': the delta")},
    ("bin_manage", "address"): {**_INT_OR_STR,
                                "description": "VA/RVA (int or hex string)"},
    ("bin_manage", "target"): {**_INT_OR_STR,
                               "description": "xrefs/paths: target VA or symbol"},
    ("bin_manage", "func"): {**_INT_OR_STR,
                             "description": "function VA or name"},
    ("clr_manage", "address"): {**_INT_OR_STR},
    ("clr_manage", "token"): {**_INT_OR_STR},
    ("clr_manage", "where"): {**_STR_OR_OBJ},
    ("clr_manage", "ngen"): {"anyOf": [
        {"type": "array", "items": {"type": "string"}}, {"type": "string"}]},
    ("clr_manage", "options"): {
        "type": "object",
        "description": ("max_read_mb: MB of the process to read at most "
                        "(256); heap_stat min_count: leave out rarer types")},
    ("cpu_manage", "msr"): {**_INT_OR_STR,
                            "description": ("MSR index (int/hex) or a "
                                            "well-known name, e.g. 'IA32_EFER'")},
    ("cpu_manage", "leaf"): {**_INT_OR_STR,
                             "description": "CPUID leaf (int or hex string)"},
    ("device_manage", "code"): {**_INT_OR_STR,
                                "description": "IOCTL code (int or hex string)"},
    ("reconstruct_manage", "func"): {
        **_INT_OR_STR,
        "description": "function VA, 'module+0xRVA' or export name"},
    ("reconstruct_manage", "address"): {
        **_INT_OR_STR, "description": "source='memory': image base"},
    ("reconstruct_manage", "signature_json"): {
        **_STR_OR_OBJ, "description": "prototype {ret, params, cc, ...}"},
    ("reconstruct_manage", "args_json"): {
        **_STR_OR_OBJ, "description": "call: {param: value}"},
    ("reconstruct_manage", "options_json"): {
        **_STR_OR_OBJ, "description": ("{opt, fp, intrinsics, defines, "
                                       "x86_arch, boundary, probe, "
                                       "max_insns, inputs}")},
    ("reconstruct_manage", "cases_json"): {
        "anyOf": [{"type": "string"}, {"type": "array"}, {"type": "object"}],
        "description": "verify: explicit cases [{param: value}, ...]"},
}


# Shaping params every list verb shares; the server instructions explain
# them once, so a per-tool copy would only cost tokens.
SHARED_SHAPING = frozenset({"limit", "offset", "cursor", "fields", "filter",
                            "summary", "verbosity", "compact"})

_MAX_DESC = 110


def _cap(text: str) -> str:
    if len(text) <= _MAX_DESC:
        return text
    cut = text[: _MAX_DESC - 3]
    if " " in cut:
        cut = cut[: cut.rfind(" ")]
    return cut.rstrip(",;:") + "..."


def describe_param(tool: str, param: str) -> str:
    """Description for ``(tool, param)`` or ``''``."""
    d = OVERLOADED.get(tool, {}).get(param)
    if d:
        return d
    if param in SHARED_SHAPING:
        return ""
    d = HARVESTED.get(tool, {}).get(param)
    if d:
        return _cap(d)
    if param == "name":
        return NAME_IS_NOT_VIEW.get(tool, COMMON["name"])
    return COMMON.get(param, "")


def schema_override(tool: str, param: str, current: dict) -> dict | None:
    """A replacement schema for an untyped (``{}``) param, or ``None``."""
    if current and any(k in current for k in ("type", "anyOf", "enum",
                                               "$ref", "allOf", "oneOf")):
        return None
    spec = TYPED.get((tool, param)) or TYPED.get(("*", param))
    if spec is None:
        return None
    out = dict(spec)
    if "default" in current:
        out["default"] = current["default"]
    return out


__all__ = ["COMMON", "HARVESTED", "NAME_IS_NOT_VIEW", "OVERLOADED",
           "SHARED_SHAPING", "TYPED",
           "describe_param", "schema_override"]
