"""Per-verb help text table for ``memory_manage(action='actions')``.

Lifted verbatim out of ``mem.py``'s ``register()`` closure in Phase R5
to keep the dispatcher under the 700-line cap. Pure data; no runtime
dependencies — tests can import ``_MEMORY_ACTION_HELP`` directly without
pulling in FastMCP or the per-verb modules.
"""

from __future__ import annotations

_MEMORY_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "memory_manage(action='actions')"},
    "read": {"one_liner": "read memory (user/kernel/physical space); "
                          "decode='u64[4]' primitives or decode="
                          "{'type':'_EPROCESS','module':...} named "
                          "type (dt is the shortcut for that). The hash "
                          "option returns the digest of the bytes read "
                          "instead of the hex; compare_hash checks it. "
                          "space='physical' default-denies out-of-RAM "
                          "with kind='mmio_blocked' — the allow_mmio "
                          "option opts in (WARNING: PCI MMIO can wedge "
                          "the driver)",
             "key_args": "pid, address, size, space, decode, reads",
             "example": "memory_manage(action='read', "
                        "address='0x...', size=1320, space='kernel', "
                        "options={'hash': 'sha256'})"},
    "follow_chain": {"one_liner": "pointer-chain chase — walk "
                                  "address+offsets[0], deref, add "
                                  "offsets[1], ... reports every hop "
                                  "and the terminal read",
                     "key_args": "address, offsets, pid, space",
                     "example": "memory_manage(action='follow_chain', "
                                "pid=1234, address='0x7ff60000', "
                                "offsets=[0x18, 0x30, 0], "
                                "options={'terminal_size': 16})"},
    "leak_scan": {"one_liner": "look for needle(s) across kernel pool, "
                               "module data sections, and/or the private "
                               "memory of every process (heaps, .NET, "
                               "stacks; pid= limits it to one); one "
                               "coverage block per scope",
                  "key_args": "needles, max_results, pid, cursor (a scope's "
                              "next_cursor after a time / byte / hit "
                              "limit)",
                  "example": "memory_manage(action='leak_scan', "
                             "needles=['Secret\\x00'], "
                             "options={'scopes': ['kernel_pool', "
                             "'module_data']})"},
    "resolve": {"one_liner": "VA <-> module+offset, and "
                             "module!symbol(+addend) -> VA via the "
                             "PDB when a local image exists, else out "
                             "of the LIVE module's export table "
                             "(symbol_source says which; an export-only "
                             "answer carries the degradation warning "
                             "and cannot see internal names)",
                "key_args": "value, pid, space, path",
                "example": "memory_manage(action='resolve', space='kernel', "
                           "value='ntoskrnl.exe!PsLoadedModuleList')"},
    "write": {"one_liner": "write memory (data_hex)",
              "key_args": "pid, address, data_hex, space",
              "example": "memory_manage(action='write', pid=1234, "
                         "address='0x...', data_hex='90')"},
    "inject": {"one_liner": "ONE call: allocate RW, write the blob, "
                            "flip to RX, start a thread at the entry, "
                            "wait, free. Driver-free (the usermode "
                            "VirtualAllocEx family), so it answers on "
                            "the '<machine>.user' view. The blob must be "
                            "POSITION-INDEPENDENT. Gated by "
                            "security.allow_function_call. Frees the "
                            "allocation on every failure path, and "
                            "NEVER frees it while a timed-out thread is "
                            "still running in it. Preflights the "
                            "target's dynamic-code policy before "
                            "mutating anything. WARNING: the call stub "
                            "installs no SEH, so an unhandled fault in "
                            "the blob takes the WHOLE PROCESS down via "
                            "WerFault — arm "
                            "dump_manage(action='arm_crash_dumps') "
                            "first and collect_crash after",
               "key_args": "pid, data_hex | sha256, protect (0x20 default), "
                           "name",
               "example": "memory_manage(action='inject', pid=7312, "
                          "data_hex='4831c0c3', options={'arg': 0})"},
    "alloc": {"one_liner": "VirtualAlloc(Ex) in the target",
              "key_args": "pid, size, protect, space",
              "example": "memory_manage(action='alloc', pid=1234, size=0x1000, "
                         "protect=0x40)"},
    "free": {"one_liner": "free an allocation",
             "key_args": "pid, address",
             "example": "memory_manage(action='free', pid=1234, address='0x...')"},
    "protect": {"one_liner": "change page protection",
                "key_args": "pid, address, size, protect",
                "example": "memory_manage(action='protect', pid=1234, "
                           "address='0x...', size=0x1000, protect=0x20)"},
    "pattern_scan": {"one_liner": "sync byte-pattern scan over a range "
                                  "(use scan_start for wide sweeps)",
                     "key_args": "pid, address/base, size, pattern|"
                                 "pattern_hex, mask, space, sections",
                     "example": "memory_manage(action='pattern_scan', "
                                "space='kernel', base='ntoskrnl.exe+0x1000', "
                                "size=0x100000, pattern='4C 8B ?? 15')"},
    "vad": {"one_liner": "VAD tree for a process: ALLOCATION-time protection "
                         "(alloc_protect — VirtualProtect never updates it), "
                         "vad_type + mem_type (image|private|mapped), "
                         "commit_charge. For current protection use regions. "
                         "filter dict keys: address (containing VAD), "
                         "start/end/range (overlap), mem_type, vad_type, "
                         "alloc_protect, min_size — unknown keys are a "
                         "bad_arg; a string filter is a substring match "
                         "(0x… needles also match integer fields). "
                         "address= returns the containing VAD",
            "key_args": "pid, filter, address, summary",
            "example": "memory_manage(action='vad', pid=1234, "
                       "filter={'mem_type': 'image'})"},
    "regions": {"one_liner": "VirtualQueryEx region map: CURRENT protection "
                             "(protect), allocation_protect, state "
                             "(MEM_COMMIT/RESERVE/FREE), type "
                             "(MEM_IMAGE/MAPPED/PRIVATE) + mem_type label. "
                             "Answers 'image RX vs private RX' (the VAD "
                             "cannot). Falls back to driver VAD rows with "
                             "source='vad' + a warning when the process "
                             "cannot be opened. filter dict keys: address, "
                             "start/end/range, mem_type|type, state, "
                             "protect (e.g. 'EXECUTE'), alloc_protect, "
                             "min_size, include_free, include_reserve; "
                             "the want_names option adds mapped_file "
                             "(NT path)",
                "key_args": "pid, address, size, filter, summary",
                "example": "memory_manage(action='regions', pid=1234, "
                           "filter={'protect': 'EXECUTE', 'mem_type': "
                           "'private'})"},
    "heaps": {"one_liner": "heap list as Windows' debug API reports it. "
                           "heap_info says more; use this one when the "
                           "target's ntdll symbols are not to be had",
              "key_args": "pid",
              "example": "memory_manage(action='heaps', pid=1234)"},
    "heap_info": {"one_liner": "the Windows heaps of a process (NT and "
                               "segment heap): one row per heap with its "
                               "kind, segments, committed and reserved "
                               "bytes. options={'level': 'sizes'} counts "
                               "the blocks by size (what fills the heap), "
                               "'blocks' lists each busy or free block with "
                               "the user data in it, 'segments' the memory "
                               "each heap owns. base= narrows to one heap. "
                               "Parsed from memory reads of the running "
                               "process; x64 only; needs the target's ntdll "
                               "PDB. The block at an address: heap_attrib",
                  "key_args": "pid, base (one heap), filter (e.g. "
                              "{'user_size': 64}), timeout_s",
                  "example": "memory_manage(action='heap_info', pid=1234, "
                             "options={'level': 'sizes'})"},
    "probe_va": {"one_liner": "probe whether an address is readable "
                              "(no data returned)",
                 "key_args": "pid, address, space",
                 "example": "memory_manage(action='probe_va', space='kernel', "
                            "address='0xfffff800...')"},
    "phys_ranges": {"one_liner": "valid physical-memory ranges "
                                 "(MmPhysicalMemoryBlock)",
                    "key_args": "none",
                    "example": "memory_manage(action='phys_ranges')"},
    "va_translate": {"one_liner": "VA -> PA via the driver's page-table "
                                  "walk (kernel space only; cr3= "
                                  "override needs ABI v12)",
                     "key_args": "pid, address, space",
                     "example": "memory_manage(action='va_translate', pid=1234, "
                                "address='0x...')"},
    "watch": {"one_liner": "arm a memory watch — by default it polls "
                           "from the orchestrator (<=30 s and <=32 events "
                           "collect inline, longer runs return a "
                           "watch_id). The first event is the starting "
                           "value, not a change. options={'mode': 'hw'} (ABI v14+) "
                           "arms a DR0..DR3 slot via the driver and routes "
                           "hits through the CLASS_BP notify ring (demux by "
                           "watch_cookie, falls back to poll under HVCI)",
              "key_args": "pid, address, size (1..256), pattern_hex",
              "example": "memory_manage(action='watch', pid=1234, "
                         "address='0x...', size=8, options={'mode': 'hw'})"},
    "watch_list": {"one_liner": "list active watches",
                   "key_args": "none",
                   "example": "memory_manage(action='watch_list')"},
    "watch_stop": {"one_liner": "stop a watch",
                   "key_args": "watch_id",
                   "example": "memory_manage(action='watch_stop', "
                              "watch_id='w0001')"},
    "disasm": {"one_liner": "disassemble bytes or live memory "
                            "(bytes_hex short-circuits with no target; "
                            "space='physical' works — reads via "
                            "mem_read)",
               "key_args": "address|bytes_hex, size, count, detail",
               "example": "memory_manage(action='disasm', bytes_hex='4889C8')"},
    "assemble": {"one_liner": "assemble to bytes (dry-run when no "
                              "write_to; writing also needs the dry_run "
                              "option off)",
                 "key_args": "code, write_to, address",
                 "example": "memory_manage(action='assemble', code='nop;ret')"},
    "scan_start": {"one_liner": "start a background scan job — returns "
                                "scan_id immediately",
                   "key_args": "pid, address/base, size, pattern, "
                               "space, sections, max_results",
                   "example": "memory_manage(action='scan_start', space='kernel', "
                              "base='ntoskrnl.exe+0x1000', size=0x200000, "
                              "pattern='48 8B ??')"},
    "scan_status": {"one_liner": "poll a scan job's progress",
                    "key_args": "scan_id",
                    "example": "memory_manage(action='scan_status', "
                               "scan_id='s3')"},
    "scan_result": {"one_liner": "fetch a finished scan's hits",
                    "key_args": "scan_id, limit, offset",
                    "example": "memory_manage(action='scan_result', "
                               "scan_id='s3')"},
    "scan_cancel": {"one_liner": "cancel a running scan",
                    "key_args": "scan_id",
                    "example": "memory_manage(action='scan_cancel', "
                               "scan_id='s3')"},
    "scan_list": {"one_liner": "list scan jobs",
                  "key_args": "none",
                  "example": "memory_manage(action='scan_list')"},
    "walk_list": {"one_liner": "follow a linked list from address: read "
                               "the next pointer at the next_offset option "
                               "in each node; stops on NULL, a revisit or "
                               "max_hops",
                  "key_args": "address, space, pid, size, decode",
                  "example": "memory_manage(action='walk_list', space='kernel', "
                             "address='0xfffff80312345678', "
                             "options={'next_offset': '0x448', "
                             "'max_hops': 32})"},
    "read_qwords": {"one_liner": "read N qwords as a table (pointer "
                                 "walks)",
                    "key_args": "pid, address, count",
                    "example": "memory_manage(action='read_qwords', "
                               "space='kernel', address='0x...', "
                               "count=16)"},
    "read_unicode_string": {"one_liner": "read a UNICODE_STRING at "
                                         "address",
                            "key_args": "pid, address, space",
                            "example": "memory_manage(action='read_unicode_string', "
                                       "space='kernel', address='0x...')"},
    "read_ansi_string": {"one_liner": "read an ANSI_STRING at address",
                         "key_args": "pid, address, space",
                         "example": "memory_manage(action='read_ansi_string', "
                                    "space='kernel', address='0x...')"},
    "strings": {"one_liner": "extract printable strings from live "
                             "memory",
                "key_args": "pid, address, size",
                "example": "memory_manage(action='strings', pid=1234, "
                           "address='0x...', size=0x1000)"},
    "iocs": {"one_liner": "extract indicators from live memory",
             "key_args": "pid, address, size",
             "example": "memory_manage(action='iocs', pid=1234, address='0x...', "
                        "size=0x1000)"},
    "entropy": {"one_liner": "entropy profile over a live range",
                "key_args": "pid, address, size",
                "example": "memory_manage(action='entropy', pid=1234, "
                           "address='0x...', size=0x1000)"},
    "resolve_range": {"one_liner": "scan a range, resolve every "
                                   "pointer-looking qword to "
                                   "module!sym+off (dps-style)",
                      "key_args": "address|base, size (<=1 MiB), space, "
                                  "pid, filter ('ptr' default, 'all' "
                                  "dumps everything)",
                      "example": "memory_manage(action='resolve_range', "
                                 "space='kernel', address='0x...', "
                                 "size=0x200)"},
    "dps": {"one_liner": "alias for resolve_range",
            "key_args": "address|base, size (<=1 MiB), space, pid, "
                        "filter",
            "example": "memory_manage(action='dps', space='kernel', "
                       "address='0x...', size=0x200)"},
    "dt": {"one_liner": "named-type read sugar — value='<TYPE>' "
                        "decodes at address via the PDB layout "
                        "(read decode={'type'} without the dict)",
           "key_args": "value (type name), address, module, space, "
                       "pid, size, decode (build_id / source / depth "
                       "keys)",
           "example": "memory_manage(action='dt', value='_KTRAP_FRAME', "
                      "module='ntoskrnl.exe', space='kernel', "
                      "address='0x...')"},
    # --- v16 Memory scanner wave 1: typed value_scan + next_scan ---
    "value_scan": {
        "one_liner": "typed first-scan over user/kernel memory — "
                     "snapshot every match of (value_type, op, value) "
                     "and keep it for next_scan refine. Region filter: "
                     "sections=/module=, writable=, scope=heap|stack|"
                     "image|all (heap = private memory except stacks), "
                     "plus the executable/cow/include_guarded/mem_types "
                     "options. v15 fallback runs orchestrator-RAM today; "
                     "v16 agent delegates to on-target ScanService once "
                     "scan_service_version flips to 1.",
        "key_args": "pid, value_type (int8..int64 / uint8..uint64 / "
                    "float / double / string / utf16), op "
                    "(eq|lt|gt|between|unknown), value, value_hi, "
                    "address, size, sections, module, writable, "
                    "scope, max_results (default 4096; status "
                    "'capped' when it cuts the scan short)",
        "example": "memory_manage(action='value_scan', pid=1234, "
                   "value_type='float', op='eq', value=100.0, "
                   "scope='heap', options={'tolerance': 0.01})"},
    "next_scan": {
        "one_liner": "refine a value_scan snapshot — re-read every "
                     "stored VA and keep rows where the new sample "
                     "satisfies op against the prev sample (changed / "
                     "unchanged / increased / decreased / "
                     "increased_by=delta / decreased_by=delta) or "
                     "against value / value_hi (eq / lt / gt / "
                     "between). Pushes the prior snapshot onto the "
                     "scan's undo stack (depth 4).",
        "key_args": "scan_id, op, value, value_hi, delta",
        "example": "memory_manage(action='next_scan', scan_id='v0001', "
                   "op='decreased')"},
    "scan_undo": {
        "one_liner": "pop one frame off a value scan's undo stack "
                     "(undoes one next_scan). Depth 4 per scan — "
                     "beyond that the oldest frame is dropped.",
        "key_args": "scan_id",
        "example": "memory_manage(action='scan_undo', scan_id='v0001')"},
    "scan_destroy": {
        "one_liner": "free a value scan's snapshot + undo stack (and, "
                     "for an on-target v16 scan, its agent-side state + "
                     "disk spill). Pattern scans finish on their own "
                     "and don't need this.",
        "key_args": "scan_id",
        "example": "memory_manage(action='scan_destroy', "
                   "scan_id='v0001')"},
    # --- v17 Memory scanner wave 2: pointer map + reverse scan + diff ---
    "pointer_map_create": {
        "one_liner": "scan a target process for every aligned pointer; "
                     "snapshot (source_va -> target_va) on target + "
                     "disk mirror under <agent_dir>\\pointer_maps\\. "
                     "Immutable after create (rescan + diff is the "
                     "workflow). Refuses with kind='needs_v17' on "
                     "pre-v17 agents.",
        "key_args": "pid, scope (image|heap|stack|all), sections, "
                    "writable",
        "example": "memory_manage(action='pointer_map_create', "
                   "pid=1234, scope='all', writable=True, "
                   "options={'max_candidates': 1000000})"},
    "pointer_map_status": {
        "one_liner": "poll in-flight map scan progress.",
        "key_args": "map_id",
        "example": "memory_manage(action='pointer_map_status', "
                   "map_id='pm0017_0001')"},
    "pointer_map_list": {
        "one_liner": "list live pointer maps on this view.",
        "key_args": "(none)",
        "example": "memory_manage(action='pointer_map_list')"},
    "pointer_map_cancel": {
        "one_liner": "cancel an in-flight map scan (observed per-chunk).",
        "key_args": "map_id",
        "example": "memory_manage(action='pointer_map_cancel', "
                   "map_id='pm0017_0001')"},
    "pointer_map_save": {
        "one_liner": "copy a map's on-disk mirror to `remote_path` on "
                     "the target. The live map_id stays usable.",
        "key_args": "map_id, remote_path",
        "example": "memory_manage(action='pointer_map_save', "
                   "map_id='pm0017_0001', "
                   "remote_path='D:/maps/explorer_pre')"},
    "pointer_map_load": {
        "one_liner": "mmap a previously-saved map, restore it to the "
                     "registry.",
        "key_args": "remote_path, map_id (optional; minted when empty)",
        "example": "memory_manage(action='pointer_map_load', "
                   "remote_path='D:/maps/explorer_pre')"},
    "pointer_map_destroy": {
        "one_liner": "unmap + free registry entry. The keep_disk "
                     "option leaves the on-disk mirror in place.",
        "key_args": "map_id",
        "example": "memory_manage(action='pointer_map_destroy', "
                   "map_id='pm0017_0001')"},
    "pointer_scan": {
        "one_liner": "reverse-BFS a pointer map for chains anchored on "
                     "image sections (static) or heap/stack/other "
                     "(dynamic). Chain sort: (depth asc, anchor_va "
                     "asc, offsets asc). Hard caps per plan §2.7 "
                     "(max_depth, max_offset, max_results, "
                     "fanout_per_level, wall_ms). Each chain's "
                     "anchor_va is decorated with 'module!Symbol+disp' "
                     "under 'anchor_sym' when a PDB is cached (the "
                     "decorate option turns that off).",
        "key_args": "map_id, target_va, max_results",
        "example": "memory_manage(action='pointer_scan', "
                   "map_id='pm0017_0001', target_va='0x7ff89b162000', "
                   "options={'max_depth': 3})"},
    "pointer_map_diff": {
        "one_liner": "diff two maps (same pid, possibly across a "
                     "reboot). Canonical identity is "
                     "'<basename>!<offset>' via each map's stored "
                     "module snapshot. The chains option narrows the "
                     "diff to chains that still resolve in map B.",
        "key_args": "map_id (A), map_id_b (B)",
        "example": "memory_manage(action='pointer_map_diff', "
                   "map_id='pm_a', map_id_b='pm_b', "
                   "options={'static_only': False})"},
    "dissect": {
        "one_liner": "one-shot per-slot typed decode of a memory "
                     "window — every aligned slot reports u64/i32/u32/"
                     "f32/f64 + ascii/utf16 prefix + probable_type "
                     "(pointer > utf16 > ascii > f64 > f32 > i32). "
                     "v16 agents fall back to the orchestrator-side "
                     "glue (one read + python decode). Slots whose "
                     "ptr_module is set are decorated with "
                     "'module!Symbol+disp' under 'ptr_sym' when a PDB "
                     "is cached (the decorate option turns that off).",
        "key_args": "pid, address, size (max 65536), space, decode",
        "example": "memory_manage(action='dissect', pid=1234, "
                   "address='0x7ff00000', size=256, "
                   "options={'align': 8})"},
    "dissect_compare": {
        "one_liner": "multi-instance structure compare — decode N "
                     "candidate base VAs of 'same struct' and classify "
                     "each aligned offset (stable, per_instance_ptr, "
                     "per_instance_scalar, shared_pointer, noisy, "
                     "unreadable, inconclusive). Shared_pointer offsets "
                     "carry the resolved 'module!Symbol+disp' under "
                     "'shared_target' when a PDB is cached. Caps: 32 "
                     "instances, window <= 65536; with fewer than 3 "
                     "readable instances (min_instances_for_class) every "
                     "offset is 'inconclusive'. Requires dissect_version "
                     ">= 2 (Wave 3 P1).",
        "key_args": "pid, base_vas, window_size, space",
        "example": "memory_manage(action='dissect_compare', pid=1234, "
                   "base_vas=[0x7ff00000, 0x7ff10000, 0x7ff20000], "
                   "window_size=256, options={'align': 8})"},
    "heap_attrib": {
        "one_liner": "which Windows heap block holds each address: verdict "
                     "busy | free | heap_internal | in_heap (heap memory, no "
                     "block) | not_in_heap | unknown (see reason), with the "
                     "heap, block and user data bounds. busy = what the heap "
                     "says (a block another thread just freed can still read "
                     "busy). Parsed from memory reads; x64 processes, NT and "
                     "segment heaps; needs the target's ntdll PDB. timeout_s "
                     "bounds the call (default 60)",
        "key_args": "pid, vas (addresses, max 4096), timeout_s",
        "example": "memory_manage(action='heap_attrib', pid=1234, "
                   "vas=['0x1d579a30860', '0x1d579a30880'])"},
}


# Settings memory_manage does not list as parameters: callers pass them as
# options={...}, never beside it. The published ``options``
# description is built from these names and ``action='actions'`` serves the
# texts, so a setting that is missing here cannot be found by an agent.
_VERB_OPTIONS = {
    "read": "allow_fault allow_mmio compare_hash from_va hash include_ascii "
            "partial resolve_physical",
    "write": "allow_fault allow_map_write verify",
    "inject": "arg direct_entry entry_offset free_on_exit keep_on_failure "
              "kill_on_timeout timeout_ms",
    "pattern_scan": "cow executable include_guarded mem_types",
    "scan_start": "cow executable include_guarded mem_types",
    "value_scan": "align confirm_full_space cow encoding endian executable "
                  "include_guarded mem_types tolerance",
    "next_scan": "tolerance",
    "pointer_map_create": "cow disk_spill_mode executable include_guarded "
                          "max_candidates mem_types",
    "pointer_map_destroy": "keep_disk",
    "pointer_scan": "decorate fanout_per_level max_depth max_offset "
                    "static_only wall_ms",
    "pointer_map_diff": "chains static_only",
    "dissect": "align decorate with_modules",
    "dissect_compare": "align decorate min_instances_for_class "
                       "shared_ptr_min_vote with_modules",
    "regions": "want_names",
    "heap_info": "level",
    "watch": "access interval_s max_events mode preempt_ok slot tag tid",
    "follow_chain": "allow_fault expect_ascii expect_module expect_nonzero "
                    "terminal_size",
    "leak_scan": "allow_fault scopes",
    "walk_list": "allow_fault max_hops next_offset",
    "read_qwords": "allow_fault",
    "read_unicode_string": "allow_fault",
    "read_ansi_string": "allow_fault",
    "strings": "allow_fault min_len partial",
    "iocs": "allow_fault partial",
    "entropy": "allow_fault buckets partial",
    "resolve_range": "allow_fault compact include_ascii resolve_symbols",
    "dps": "allow_fault compact include_ascii resolve_symbols",
    "dt": "allow_fault include_ascii",
    "disasm": "allow_fault arch resolve_symbols syntax",
    "assemble": "allow_map_write arch dry_run",
}

_OPTION_TEXT = {
    # reads and writes
    "allow_fault": "bool, default false: a kernel read may page memory in. "
                   "Can wedge the target; refused unless the config sets "
                   "security.allow_kernel_softfault",
    "allow_mmio": "bool, default false: with space='physical', read outside "
                  "RAM (device / firmware). Can wedge the target",
    "allow_map_write": "bool, default false: needed to write space="
                       "'physical'",
    "compare_hash": "hex digest to compare the bytes with; adds hash_match "
                    "and picks the algorithm from its length",
    "from_va": "a VA (int or '0x..') to translate and then read physically; "
               "use with space='physical' instead of address=",
    "hash": "'sha256', 'sha1' or 'md5': return the digest of the bytes "
            "instead of the hex",
    "include_ascii": "bool, default false: with decode=, also return the "
                     "bytes as ASCII",
    "partial": "bool, default false: a kernel read goes page by page and "
               "returns what is readable before the first hole",
    "resolve_physical": "bool, default false: with space='physical', treat "
                        "address as a VA and read its physical page",
    "verify": "bool, default false: read back after the write and compare",
    # inject
    "arg": "int, default 0: the one argument of the entry (32-bit target: "
           "the thread parameter)",
    "direct_entry": "bool, default true: start the thread at the blob itself, "
                    "without the x64 argument stub",
    "entry_offset": "int, default 0: offset of the entry point in the blob",
    "free_on_exit": "bool, default true: free the page after the thread exits",
    "keep_on_failure": "bool, default false: keep the page when a step fails "
                       "or the code faults",
    "kill_on_timeout": "bool, default false: terminate the thread when "
                       "timeout_ms runs out",
    "timeout_ms": "int, 0 = 30000: how long to wait for the thread",
    # region filter
    "cow": "bool, default false: only copy-on-write pages",
    "executable": "bool, default false: only executable pages",
    "include_guarded": "bool, default false: also try PAGE_GUARD pages. "
                       "Windows refuses to read them, so they only show up "
                       "as skipped in the coverage",
    "mem_types": "list of 'private', 'mapped', 'image' (default: all)",
    # value scan
    "align": "1, 2, 4, 8 or 'auto' (default: the value's size; strings 1)",
    "confirm_full_space": "bool, default false: allow a scan with no range "
                          "and no filter (writable pages only)",
    "encoding": "text encoding: 'utf8' (default) or 'ascii' for string; "
                "'utf16le' (default) or 'utf16be' for utf16",
    "endian": "'le' (default) or 'be'; numbers only",
    "tolerance": "float / double match distance (default 1e-4 float, "
                 "1e-7 double)",
    # pointer maps and scans
    "disk_spill_mode": "'auto' (default) or 'ram_only' (refuse rather than "
                       "spill to disk)",
    "max_candidates": "int, 0 = the agent's default, cap 2^28: pointers "
                      "collected",
    "keep_disk": "bool, default false: keep the snapshot files on the target",
    "decorate": "bool, default true: add module!symbol names from PDBs",
    "fanout_per_level": "int, 0 = 2048 (the cap): pointers followed per node",
    "max_depth": "int, 0 = 7 (the cap): hops per chain",
    "max_offset": "int, 0 = 0x1000 (the cap): offset added per hop",
    "static_only": "bool, default true: only chains that start inside a "
                   "module image",
    "wall_ms": "int, 0 = 15000 (the cap): time budget in ms",
    "chains": "list of chain objects from pointer_scan: diff only these",
    # dissect and heap
    "with_modules": "bool, default true: name the module a pointer lands in",
    "min_instances_for_class": "int, 0 = 3: with fewer readable instances an "
                               "offset is 'inconclusive'",
    "shared_ptr_min_vote": "int, 0 = 2: instances that must hold the same "
                           "pointer to call it shared",
    "want_names": "bool, default false: add each region's mapped file path",
    "level": "one row per: 'heaps' (default), 'segments', 'sizes' (blocks "
             "counted by size, biggest total first) or 'blocks'",
    # watch
    "access": "hw mode: 'write' (default) or 'rw' (reads alone cannot be "
              "watched)",
    "interval_s": "poll mode: seconds between reads (default 0.1)",
    "max_events": "int, default 64: event cap, and the duration in seconds; "
                  "30 or less with up to 32 events answers inline",
    "mode": "'poll' (default: read and compare) or 'hw' (debug register; "
            "needs security.allow_hw_bp_hook; size 1, 2, 4 or 8)",
    "preempt_ok": "hw mode: when all 4 debug registers are taken, take over "
                  "the oldest watch",
    "slot": "hw mode: debug register 0-3; 255 (default) = any free one",
    "tag": "free text stored with the watch",
    "tid": "hw mode: only this thread; 0 (default) = all threads of pid",
    # walks and views
    "arch": "'x64' (default) or 'x86'",
    "resolve_symbols": "bool, default false: annotate addresses as "
                       "module+offset",
    "syntax": "'intel' (default) or 'att'",
    "dry_run": "bool, default true: false writes the bytes at write_to",
    "next_offset": "int or '0x..', default 0: where the next pointer sits "
                   "inside a node",
    "max_hops": "int, default 64: nodes to follow",
    "min_len": "int, default 5, floor 3: shortest string reported",
    "buckets": "int, default 64: number of windows measured",
    "compact": "bool, default false: shorter rows",
    "expect_ascii": "bool: fail unless the final read is printable ASCII "
                    "(needs terminal_size)",
    "expect_module": "module name: fail unless the final pointer lands in it",
    "expect_nonzero": "bool: fail when a hop reads 0",
    "terminal_size": "int, default 0: bytes to read at the end of the chain. "
                     "The last offset is then only added, not followed: end "
                     "offsets with 0 to read where the last pointer points",
    "scopes": "list of 'kernel_pool', 'module_data', 'per_process' (default: "
              "the first two)",
}

# where one name means something else on one verb
_SLOT_ALIGN = "4 (default) or 8: bytes per slot"
_ZEROS = "bool, default false: also list zero qwords (despite the name)"
_OPTION_TEXT_FOR = {
    ("dissect", "align"): _SLOT_ALIGN,
    ("dissect_compare", "align"): _SLOT_ALIGN,
    ("resolve_range", "include_ascii"): _ZEROS,
    ("dps", "include_ascii"): _ZEROS,
}

for _verb, _names in _VERB_OPTIONS.items():
    _MEMORY_ACTION_HELP[_verb]["options"] = {
        _name: _OPTION_TEXT_FOR.get((_verb, _name), _OPTION_TEXT[_name])
        for _name in _names.split()}
