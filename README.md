<p align="center">
  <img alt="pry — MCP server for Windows security research" src="assets/banner-dark.svg" width="100%">
</p>

<p align="center">
  <img alt="Platform: Windows" src="https://img.shields.io/badge/platform-Windows-FF7A1A">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-server-FF7A1A">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-FF7A1A"></a>
</p>

**pry** is a [Model Context Protocol](https://modelcontextprotocol.io) server that lets AI assistants pry open applications and malware on a remote Windows machine, from the binary on disk to the live process in memory. A kernel driver and a user-mode agent on an isolated lab VM sit behind a single local MCP endpoint, so an assistant can inspect, debug and instrument a live target and keep what it learns in a shared findings ledger.

> [!WARNING]
> pry is for authorized security research, testing and education only. Use it only on systems you own or have explicit permission to assess. You are responsible for how you use it.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Connecting a client](#connecting-a-client)
- [Usage](#usage)
- [Dashboard](#dashboard)
- [Tools](#tools)
- [Configuration](#configuration)
- [Security model](#security-model)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Live memory and process inspection** — read, write, allocate and scan user, kernel and physical memory; enumerate processes, threads, handles, tokens, modules, VADs and heaps on the target.
- **Process tracing** — Procmon-style tracing of a lab VM: process, thread, image, file, registry and handle events with bounded, redacted queries, plus an experimental, build-pinned syscall tier (see [docs/TRACE.md](docs/TRACE.md)).
- **User- and kernel-mode debugging** — DbgEng sessions with software and hardware breakpoints, registers, stepping and stack walks, plus kernel structure, pool and IDT reads.
- **Static and dynamic analysis** — headless IDA and Ghidra sessions, PE and driver analysis without IDA, CPU emulation, and a reconstruct-and-verify loop that compiles a C reconstruction of a function and checks it against the original.
- **.NET inspection** — the .NET side of a running process or a process dump: loaded assemblies, the method behind an address, managed threads and stacks, objects by type, with nothing installed on the target (see [docs/CLR.md](docs/CLR.md)).
- **Crash-safe lab workflow** — a wedge-to-bugcheck watchdog, post-crash forensics with minidump triage, periodic pre-crash memory snapshots, and helpers for lab boxes that reboot or change address.
- **Shared findings** — a findings ledger and knowledge base shared across assistants, with report generation.
- **Guard rails** — allowlisted targets, a bearer-token agent link, per-machine trust levels and config-gated destructive actions.

How the pieces fit together:

```
MCP client (LLM)
   │  streamable HTTP (127.0.0.1:8765/mcp)
   ▼
Orchestrator (Python 3.12, FastAPI + FastMCP + grpcio)
   │  gRPC (unary + server-streaming), bearer token
   ▼
Agent on the target (pry_agent.exe, C++20, service or console)
   ├── comm/     IOCTL broker → pry_driver.sys (WDM kernel driver)
   ├── DbgEng    user-mode debugging
   ├── Files     upload, download, hash, dump_module
   └── Exec      processes, one-shot and persistent shells
Driver-free user-mode agent (pry_umagent.exe) — second view for parity checks
IDA / Ghidra bridges — headless sessions proxied through ida_manage / ghidra_manage
.NET helper (pry-clrhost.exe, C#, on the orchestrator's PC) — reads .NET programs for clr_manage
Findings — SQLite ledger and report generator; dashboard — web UI with a live feed
```

## Requirements

- **Target:** a Windows 10 or 11 x64 lab VM — snapshot it first. The service-loaded driver needs administrator rights and `bcdedit /set TESTSIGNING ON` plus a reboot. The optional `manual_map` route uses `driver_mapper.exe` and needs HVCI/VBS off, an operator-supplied helper, and a PDB matching the target's running ntoskrnl; mapped images stay resident until reboot. See [`driver_mapper/README.md`](driver_mapper/README.md).
- **Build host:** Windows 10/11 x64 with Visual Studio 2022 or newer (C++ tools), CMake 3.28 or newer, the Windows Driver Kit for the driver, and [vcpkg](https://vcpkg.io) for gRPC (`grpc:x64-windows-static-release`) and SQLite (`sqlite3:x64-windows-static-release`, used by the proc_trace store). If `VCPKG_ROOT` is on an exFAT volume, point `VCPKG_DOWNLOADS` at an NTFS path — tool extraction fails on exFAT.
- **Orchestrator host** (may be the build host): [uv](https://docs.astral.sh/uv/) — it provisions Python 3.12 and the orchestrator environment.
- **Optional:** IDA Pro 8.3+ with an activated idalib for `ida_manage`; a Ghidra install, a JDK and pyghidra for `ghidra_manage`; the .NET 10 SDK on the build host for the helper of `clr_manage` (see [docs/CLR.md](docs/CLR.md#build-the-helper)).
- An MCP client (Claude Desktop, Claude Code, or any other MCP-compatible client).

## Installation

Build from source — there are no packaged releases.

```powershell
# 1. Build everything: protobuf stubs, driver, agent, umagent, tools, the .NET helper (skipped without the .NET 10 SDK)
#    and the orchestrator environment
.\scripts\build.ps1                       # -Target user builds user-mode only (no WDK needed)

# 2. Deploy to the lab VM: enables test-signing, copies the binaries, installs the agent service
.\scripts\sign_driver.ps1                 # after any driver change
.\scripts\deploy_to_vm.ps1 -Computer <lab-vm-ip> -Dest C:\pry

# 3. Run the driver gate on the target before enabling driver operations
.\scripts\verify_roundtrip.ps1 -Computer <lab-vm-ip>

# 4. Configure and start the orchestrator
Copy-Item configs\example.yaml configs\local.yaml    # set the target host, token and the authorized_targets allowlist
cd orchestrator
uv sync --extra dev --extra codegen
uv run pry-server --config ..\configs\local.yaml
```

Service mode remains the default. For DSE-enabled targets, stage `driver_helper.sys` and the running kernel's matching PDB (normally `C:\pry\symbols\ntkrnlmp.pdb`), then use `driver_load(method='manual_map')`. `driver_mapper.exe --check-symbols --symbol-path C:\pry\symbols` validates symbol resolution without loading a helper or mapping anything. See [`driver_mapper/README.md`](driver_mapper/README.md) for deployment, persistent logs, cleanup, and limitations.

`configs\local.yaml` is git-ignored because it holds the agent token. `scripts\install_orchestrator_service.ps1` installs the MCP host as a Windows service with automatic restart.

**Running it day to day.** The `pry` CLI (in `orchestrator\.venv\Scripts\`, or `uv run pry` from `orchestrator\`) reads `configs\local.yaml` by default and runs the orchestrator in the background:

```powershell
pry                 # one-line status and the common commands
pry start           # start in the background, wait for /health (uses the service if installed)
pry status          # pid, uptime, URLs, connected views and machines (exit code 3 = not running)
pry restart         # after editing tool code
pry stop            # stops only a process that looks like pry, unless you pass --force
pry logs -f         # follow logging.file, or the last start's stderr (pry logs err | boot | start | service)
pry open            # dashboard in the browser (also: logs, artifacts, config, repo; --print for the path)
pry serve           # foreground, same as pry-server
```

<p align="center">
  <img alt="pry CLI: the bare pry overview and pry status with pid, uptime, URLs and connected views" src="assets/console-preview.jpg" width="100%">
</p>

Every command takes `--config <file>` and `--json`.

**`pry` not found?** `uv sync` installs the command to `orchestrator\.venv\Scripts\pry.exe`, but that folder is not on `PATH`, so a new shell reports the term as not recognized. Any of these works:

- call it by full path: `orchestrator\.venv\Scripts\pry.exe status`
- `uv run pry status` from `orchestrator\`, or `python -m pry.cli status` with the venv activated
- put a `pry.cmd` shim in a folder on `PATH`, such as `%USERPROFILE%\.local\bin`, containing `@"<repo>\orchestrator\.venv\Scripts\pry.exe" %*`

If `uv sync` fails with "Access is denied" on `pry-server.exe`, the orchestrator is still running: run `pry stop` first.

**Updating a target.** After the first deployment, `scripts\update_target.py` pushes new builds through the agent's own gRPC channel — no WinRM needed — and reads the host, ports and token from `configs\local.yaml`:

```powershell
.\scripts\build.ps1
orchestrator\.venv\Scripts\python.exe scripts\update_target.py --component all    # or: agent | umagent | driver | driver_mapper
```

Agents are replaced by a detached on-target script that stops the service, moves the old binary to `prev\`, promotes the new one, restarts, health-checks the listen port and rolls back on failure. The driver is unloaded, swapped and reloaded; if the unload fails, the new `.sys` is staged as `pry_driver.sys.new` and a reboot completes the swap. Agent and driver must always be deployed together. `driver_mapper.exe` is replaced as a plain verified file swap — no service bounce, no driver activity — and the operator-supplied `driver_helper.sys` is never touched.

## Connecting a client

pry speaks MCP over streamable HTTP. The orchestrator listens on `http://127.0.0.1:8765/mcp` by default and needs no auth unless `mcp.auth_token` is set. Point your client at that URL.

**The quick way.** The `pry` CLI finds the MCP clients installed on this machine and adds pry to their user-scope config. It keeps your other servers, comments and formatting, backs each file up first, and is safe to re-run:

```powershell
cd orchestrator
uv run pry clients                      # what is installed, and where pry is registered
uv run pry clients add --detected       # every detected client (or name them: claude-code opencode ...)
uv run pry clients add cursor --dry-run # show the diff, write nothing
uv run pry clients remove --all
```

It covers Claude Code, Claude Desktop, opencode, Kilo, Cursor, Devin, Antigravity and pi. The endpoint URL comes from `configs\local.yaml`, or from `--url`. `--token` adds the bearer header for `mcp.auth_token`. `pry clients snippet <client>` prints the entry so you can paste it by hand. Manual steps per client follow.

**Claude Desktop** — the recommended route is the `pry.mcpb` extension: double-click [`configs/mcp_clients/pry.mcpb`](configs/mcp_clients/pry.mcpb), or use Settings → Extensions → Install. It is a small stdio bridge that Desktop runs with its own Node, so there is no `npx` and no console window flashing on chat switch. Set the endpoint (default `http://127.0.0.1:8765/mcp`) and, only if `mcp.auth_token` is set, the bearer token in the extension's settings. If the orchestrator is down, the extension stays connected and reconnects on its own. Use it *instead of* the config-file entry below, not both (`pry clients remove claude-desktop` removes that entry). Desktop also offers its extensions in the Code tab, where this repository's `.mcp.json` already registers `pry`: turn the extension off there, or every chat loads pry twice. Rebuild details are in [`configs/mcp_clients/README.md`](configs/mcp_clients/README.md).

Without the extension, add this to `%APPDATA%\Claude\claude_desktop_config.json`, then restart the app:

```json
{
  "mcpServers": {
    "pry": { "type": "http", "url": "http://127.0.0.1:8765/mcp" }
  }
}
```

`pry clients add claude-desktop` (or the older `scripts\install_claude_desktop.ps1`, now a wrapper around it) merges the entry for you; `--stdio-fallback` is for older builds without streamable-HTTP support, and an existing `npx mcp-remote` bridge is kept unless you pass `--http`.

**Claude Code**

```powershell
claude mcp add --transport http pry http://127.0.0.1:8765/mcp
```

The repository also ships a project-scope registration in [`.mcp.json`](.mcp.json): open it in Claude Code and approve the project server.

**Other clients** — [`configs/mcp_clients/`](configs/mcp_clients/) has ready-to-paste snippets for Kilo, Cursor, Devin, Antigravity, pi.dev and opencode, and project-scope registrations for most of them are already committed.

To check the connection, ask the assistant to list pry's tools, or call `target_manage(action='tool_index')`.

### Troubleshooting

**Claude Desktop extension.** Desktop runs its own installed copy of `pry.mcpb`, not the file in the repo, so a rebuild only takes effect after reinstalling: uninstall it in Settings → Extensions, install the new file, restart Desktop, and check the version shown in Settings. Desktop's log is `%APPDATA%\Claude\logs\mcp-server-Pry.log` (or its MSIX-virtualized equivalent). If pry tools are missing or calls say to run `pry start`, the orchestrator is down. Full details are in [`configs/mcp_clients/README.md`](configs/mcp_clients/README.md#claude-desktop-extension).

## Usage

Connect a target (`target_manage(action='connect', machine='lab2')`), then ask in plain language. For example:

- "Connect to `lab2`, list the loaded kernel modules and flag anything that isn't signed by Microsoft."
- "Attach to `notepad.exe`, set a hardware write-breakpoint on this address and tell me which code touches it."
- "Pull `disk.sys` from the target, open it in IDA and map its IRP dispatch handlers."
- "The VM just bugchecked — wait for it to come back, pull the minidump and tell me what crashed."

Every tool describes itself: `<tool>(action='actions')` lists its verbs and shows a worked example, and `target_manage(action='tool_index')` dumps the whole surface.

## Dashboard

The orchestrator also serves a live web UI on `http://127.0.0.1:8766` (`dashboard.enabled`, on by default). Pick a machine to see its views, host and driver state and Windows protections; connect, disconnect, add, edit and remove machines; and follow tool calls, events and findings as they happen.

<p align="center">
  <img alt="pry dashboard: machine list, views, host and driver details, protections and the tool-call log" src="assets/dashboard.png" width="100%">
</p>

## Tools

Consolidated manage-style tools: one tool per domain and an `action` parameter per operation, deliberately without tool sprawl.

<!-- tool-table:start -->
| Tool | Coverage |
|---|---|
| `bin_manage` | Static binary analysis without IDA — artifact `path`/`sha256` or a live module image (`source="memory"`). Parse: info, sections, imports, exports, hashes, imphash, sec, caps, and dotnet (.NET metadata: identity, references, types, methods, P/Invokes, resources, string literals; names app hosts, single-file apps and NativeAOT). Byte surface: strings, iocs, entropy, scan (built-in signatures), pattern_scan (IDA-style wildcard byte pattern over the artifact itself — hits located by file offset / RVA / VA / section; the live-memory twin is memory_manage pattern_scan). Engine: funcs, disasm_func, cfg, xrefs, paths, callgraph — images over 4 MiB of code background the inventory build (`analyze`, `analyze_status`, `analyze_list`; re-issue once `ready` and it hits the warm cache, and if that cache aged out the re-issue says `analysis_incomplete` instead of queueing another build). Recovery is seeded from .pdata + exports + entry, so on an image with no exception directory a small function count means not-reached, not not-present. cfg and pseudo follow the switches whose jump table is proven. Drivers: irp_surface (handlers, proven or heuristic), ioctl_surface (codes per handler; `partial` says what was not read). Plus audit, diff, pseudo and the ROP passes gadgets, gadget_check, chain_check. |
| `bp_manage` | add / remove / enable / disable / list for software (int3 via dbgeng) and hardware (DR0–3 via the driver, per-thread or `global`) breakpoints; events drains hw-BP hits (kernel int1 hook, DbgEng debug-port fallback for user-space bps). |
| `clr_manage` | The .NET side of a running process or of a process dump, with nothing installed on the target: runtimes (.NET Framework 4, .NET 5+, single-file apps; says whether each can be inspected), modules (in-memory and dynamic assemblies too), method_at (code address → method, token, IL offset), threads (with the current exception), stack (managed frames), heap_stat (objects and bytes per type), find_objects / object / statics / read_path (the values in the program's objects: by type and field value, by address, or along a path such as `App.Main.Items[3].Name`), dump_assembly (save a loaded assembly, also one that was only in memory), decompile (a type or member as C#, also from a file), jit_snapshot / jit_diff (which methods are compiled, where, and what changed), export_symbols (that code with its names for IDA and Ghidra), close. Both views, x64 and 32-bit processes. Every answer says whether it is a `dump` or `live`, and its coverage. Needs the helper that `scripts/build_clrhost.ps1` builds. |
| `cpu_manage` | Per-core MSR / CPUID reader (PR#6): msr_read (`msr` accepts int, hex, or well-known name — VM_CR, IA32_EFER, IA32_FEATURE_CONTROL, IA32_VMX_BASIC, …), cpuid (well-known leaves decoded under `decoded`: leaf 1 ECX bits 2/5/31 for VMX/hypervisor_present, 0x80000001 ECX bit 2 for AMD SVM, 0/0x40000000 vendor, 0x80000002..4 brand), list_known_msrs. Driver pins each core via `KeSetSystemGroupAffinityThread`; `__readmsr`/`__cpuidex` under `__try/__except` so #GP on unimplemented MSRs returns per-row `nt_status != STATUS_SUCCESS` (never a bugcheck). Needs the pry driver loaded. |
| `debug_manage` | DbgEng user-mode debugging: launch, attach, detach, continue, step_into / step_over, regs / set_regs, threads, stacktrace, read, write, regions, events (from_seq replay), cmd (raw dbgeng). |
| `desktop_manage` | Desktop/window inspection: capture / displays / windows / window_props / window_tree / window_by_thread / wait_window (block until a window appears or is gone); SendInput click / scroll / type / key on the logged-in user's desktop (actuator-trust gated). |
| `device_manage` | ioctl — send one CTL_CODE to a device (double-gated actuator; a bad code can bugcheck the target). ETW inventory lives on event_manage. |
| `dump_manage` | Kernel/usermode crash-dump triage without leaving MCP: `latest` pulls the newest `C:\Windows\Minidump\*.dmp` off the target and parses it (bugcheck code+name, the 4 params, context, stack qwords — resolved to module!sym+off when the dump is same-boot-fresh); `parse` takes a local `path`, an artifact-store `sha256`, or a `remote_path` pulled first. Pry-watchdog bugchecks self-identify (`fired_by='pry_watchdog'`). |
| `emulate_manage` | CPU-emulation sessions (speakeasy default, unicorn escape hatch; codegen extra): create, load_shellcode / load_pe, run, step, regs / set_regs, mem_read / mem_write / map / unmap, hook_add / hook_remove, snapshot / restore, seed_from_target, list, close. |
| `event_manage` | Kernel notify-event stream (process/thread create+exit, image load, bp_hit): subscribe, poll, unsubscribe, list, stats; private ETW sessions (etw_start / etw_stop / etw_tail / etw_events / etw_stats / etw_trace_sessions) and the box-wide ETW inventory (etw_providers / etw_sessions). |
| `exec_manage` | run_exe (args_list for quoting-safe args), run_cmd, run_powershell (script_b64 for -EncodedCommand), run_script (upload local_path / inline script=, shell auto-detect; inline text is kept in the scratchpad for a while and can be run again by its `script_file` name); background=true detaches any run_* verb; run_detached + detached_status / detached_tail / detached_kill / detached_follow for anything that can hang; run_as='user' or 'user_elevated' on every run verb (the logged-in user and their desktop instead of SYSTEM); sleep; persistent shells (start_shell / write_console / read_console / stop_shell / shells); call (synchronous in-context function call, gated by `security.allow_function_call`). Process kill / suspend / resume live on process_manage. |
| `file_manage` | upload / download (recursive=true mirrors a remote dir tree into artifacts/downloads/), read (inline ranged file bytes, decode=, side='orchestrator' for artifacts), dump_module (user + kernel PE dumps), hash, list_dir (remote FS), delete, yara, tail, search (regex over remote files), wait (for a file or a log line), follow_start / follow_poll / follow_stop / follow_list (streamed `tail -f`); orchestrator-side artifacts: read_artifact, grep_artifact, list_artifacts, ingest (local file → artifacts/). |
| `ghidra_manage` | Headless Ghidra engine (opt-in `ghidra.enabled`): same session surface as ida_manage (open, open_async, open_status, list, close, schemas, jobs) over ONE shared JVM + shared project hosting N programs. Decompile, disasm, P-code, xrefs, callgraph, imports/exports, strings, pattern/qword scans, rename/retype/comment/patch, struct layout (`dump_layout` feeds symbols_manage), `exec_ghidra_script` escape hatch; every other action forwards verbatim as a pyghidra backend tool name. Needs Ghidra install + JDK + pyghidra; see `ghidra:` block in configs/example.yaml. |
| `ida_manage` | Headless idalib-mcp sessions: open, open_async, open_status, apply_pdb, list, close, schemas; shim extensions create_function, exec_idapython, idb_save, ida_status, ida_log, get_struct_member; every other action forwards verbatim as an idalib-mcp tool name. |
| `kernel_manage` | Kernel structures: pool_scan (pool tag / content scan), idt, struct_read (named struct, decoded). Not generic kernel memory — use memory_manage(space='kernel') for raw bytes. |
| `knowledge_manage` | Shared cross-agent knowledge base: record, update, list, add_evidence, sessions, about, search (FTS), annotate, link, mark_stale, artifacts, export_json. Every list-returning verb narrows by the selectors it documents (list: session_id/status/finding_id/artifact_sha/alias/module/address/function/agent/severity/target, ANDed) and reports any selector it cannot apply in warnings, so an unfiltered answer is never silent; filter={field: value} reaches any other column. record(supersedes=<id>) is provenance only and does not mark that finding stale — mark_stale does. |
| `machines_manage` | Machine registry CRUD: register / set / unregister / list / prune. Persists machine host/ports/token + purpose/note/trust/tags in `artifacts/targets.json`; usable immediately, no restart. `trust` gates actuator verbs via `security.min_trust_actuator`; YAML-defined machines keep their config-sourced endpoints (metadata-only unless `force=true`). |
| `memory_manage` | Memory R/W + address-space + scan/forensics surface: read / write / alloc / free / protect, vad / heaps / heap_info / heap_attrib (the heap block behind an address), pattern & value scans (scan_start + scan_*, next_scan), pointer maps / pointer scans, dissect / dissect_compare, walk_list, follow_chain, leak_scan, watch, disasm / assemble. resolve takes module!symbol via a local image's PDB or, failing that, the live module's export table. inject on a 32-bit (WOW64) target runs only with the default direct_entry option (the x64 marshalling stub cannot execute there) and is refused up front otherwise, before anything is allocated. Per-verb settings go in `options={...}`; its description names them all. Verbs with a canonical home elsewhere answer with a `moved` pointer. |
| `mitm_manage` | System-root-trust HTTPS interception of a lab VM, kernel view: start / renew (ACTUATORS, security.allow_mitm + machine trust 'lab', no force) / stop / purge (cleanup, never gated) / status / audit / flows / flow / har (redacted by default; reveal=[...] is logged). |
| `module_manage` | Module inventory: list / get / imports / exports / coherency (in-memory image vs on-disk file). No mitigation data on module rows — see process_manage(action='mitigations'). |
| `net_manage` | Network inspection, .user view only: list / interfaces / stats / kill. `kill` gated by `security.allow_kill_connection`. |
| `object_manage` | Handles + object namespace: handles / handle_dup / handle_close / handle_compare / enum, plus the background name-find job (find / find_status / find_result / find_cancel / find_list). |
| `process_manage` | Process inventory: list / get / mitigations (or `verify_mitigations=True` on list) / hidden / wait; kill / suspend / resume by pid or exact image name. |
| `reconstruct_manage` | Reconstruct-and-verify one function: compile a C reconstruction into a DLL (host MSVC or clang-cl, x64 or x86; gated by `security.allow_host_compile`), then verify it against the original under Unicorn — explicit + boundary + coverage-guided inputs, every declared output compared, the original's block coverage reported. toolchains, compile, call (one run, no gate), verify. A pass is bounded by its inputs and coverage. |
| `reg_manage` | Remote registry get / set / enum / delete — `wow64_32` 32-bit view, `create_subkey`, `recursive` subtree delete, `impersonate` for another user's HKCU. |
| `script_manage` | Plugins under `plugins/` (local `scripts_user/` overlay shadows them): list, run, history. |
| `selfprot_manage` | Driver self-protection: config / status. `config` installs / refreshes / disables the driver's `ObRegisterCallbacks` handle-rights stripper for a PID list (`enable=0/1/2`); `status` reads the counters + whether the altitude install took. |
| `svc_manage` | SCM services + drivers, read-only: list / get / dependencies (service=) / drivers. Row `kind='service'|'driver'`. |
| `symbols_manage` | PDB-backed symbol/type queries: info, ensure (MSDL download/cache), resolve (name → RVA/VA), search (wildcard/regex over PDB symbols), lookup (VA → nearest symbol), layout; IDA-dumped layout cache: struct_info, resolve_member, enum_info, layouts. |
| `target_manage` | connect / disconnect / reconnect / use (per-chat focus machine) of named target views (`<machine>.kernel` driver-backed, `.user` driver-free umagent), status, targets, sysinfo, host_info, driver_load / driver_unload, parity (kernel-vs-usermode byte-for-byte check), wait_connectable / wait_agent / wait_boot_change, rediscover, boot_recover, post-crash forensics (recent_ops, recent_ops_agent, crash_state, timeline), reboot / shutdown / poweroff / logoff / reboot_abort (actuators), tool_index. Multi-agent: whoami, list_peers, release_peer, subscribe_peers. |
| `thread_manage` | Thread inventory: list / get / stack (kernel+user frame walk) plus one verb per ThreadInspect column — wait / irp (kernel view) and impersonation / com / rpc / power / fiber (user view); `include_*` kwargs on `list` add the same columns to every row. |
| `tls_manage` | Observe-only TLS plaintext capture, umagent only: install / remove (ACTUATORS, gated by security.allow_tls_capture) / list / stream / http (HTTP pairs, as_har for HAR 1.2). |
| `token_manage` | Token / privilege / SID viewer + mutators: view / lookup_sid / well_known_sids / logon_sessions / enable_privilege / disable_privilege / remove_privilege / set_integrity_level / set_virtualization / impersonate / stop_impersonate / modify_default_dacl. Mutators gated by `security.allow_token_adjust`. |
| `trace_manage` | Procmon-class process tracing of a lab VM, kernel view: start (ACTUATOR; security.allow_trace + security.allow_event_stream + machine trust 'lab', no force; classes= a list or 'all' (never syscall or object); capture='file_write' keeps file write bytes; syscall= a preset, a dict {profile, accept_cost, store} or the compact 'profile=injection;accept_cost=true' turns on the experimental hal_etw syscall source (trace.allow_hal_etw, accept_cost=true, build allow-list, machine-wide cost); lease heartbeats while the orchestrator runs) / stop / status / list / purge / audit (cleanup, never gated) / events / event / tree / summary / timeline / find / tail / export / payload / file_reconstruct (rebuilds a written file from its captured writes; needs capture) / profile_create / profile_list / profile_delete / diff_profile (profile= takes overview, full, or the persistence, injection, ransomware presets); bounded; redacted by default, reveal=[...] is logged. |
| `value_manage` | Pure-compute, target-less value ops: cast, views, pack / unpack, swap, split, join, bits, err_lookup, time, guid, encode / decode, str_convert, hash, eval, constants, ioctl_decode / ioctl_encode. |
| `watchdog_manage` | Wedge→bugcheck watchdog: arm, kick, disarm, list; auto_kick / auto_status / auto_stop keep the target alive only while the orchestrator runs. |
<!-- tool-table:end -->

Cross-cutting behaviour:

- Address parameters accept ints, `'0x…'` hex strings or `'module+offset'` (`'ntoskrnl.exe+0x1234'`).
- Errors are enriched: Win32 and NTSTATUS codes come back with symbolic names, and failures carry a typed `kind` so callers can branch instead of parsing English.
- Large responses spill to disk and return a preview plus a handle; reads past the gRPC message cap switch to the server-streaming path automatically.
- Several assistants can share one orchestrator: calls carry a stable `client_id`, shared state is tagged `owner` / `foreign`, and mutating a peer's leases is refused unless `force=true`.
- Destructive operations (`file_manage delete`, `kill_process`, `driver_unload`, `device_manage ioctl`, `watchdog_manage arm`, `exec_manage call`) are marked non-read-only and highlighted in the dashboard's tool-call log.

## Configuration

Settings live in a YAML file passed with `--config` (start from [`configs/example.yaml`](configs/example.yaml)). Unknown or mistyped keys are logged at startup and listed in `target_manage(action='status')`; they are ignored, so a typo in a security knob keeps its safe default.

| Option | Default | Description |
| --- | --- | --- |
| `target.host`, `target.port`, `target.token` | — | Endpoint and bearer token of the kernel-backed agent (must match the agent's `--token`) |
| `targets.user` | — | Endpoint of the driver-free umagent view, used for parity cross-checks |
| `machines.<name>` | — | Named multi-box registry; also managed at runtime with `machines_manage` |
| `security.authorized_targets` | loopback + lab CIDR | Connections to addresses outside these CIDRs are refused before any packet is sent |
| `security.allow_*` | mostly `false` | Gates for delete, connection kill, live kernel dump, token mutators, kernel soft-faults, host compile, remote function calls and hardware-breakpoint hooks |
| `security.min_trust_actuator` | `untrusted` (no gating) | Machines below this trust level need `force=true` for actuator verbs |
| `security.allow_trace`, `security.allow_event_stream` | `false` | Both needed to start a `trace_manage` session (kernel notify callbacks); cleanup verbs are never gated |
| `trace.*` | `allow_hal_etw: false`, `syscall_build_allowlist: ['26200.9457']` | `trace_manage` caps, lease, ring and reveal settings, and the experimental syscall-tier gates; see [docs/TRACE.md](docs/TRACE.md) |
| `mcp.bind`, `mcp.port`, `mcp.path` | `127.0.0.1`, `8765`, `/mcp` | MCP endpoint |
| `mcp.auth_token` | unset | Optional shared secret required on every request except the agent beacon |
| `dashboard.enabled`, `.bind`, `.port` | `true`, `127.0.0.1`, `8766` | Web dashboard |
| `artifacts.dir`, `artifacts.findings_db` | `artifacts`, `artifacts/findings.db` | Artifact store and shared knowledge-base database |
| `ida.*`, `ghidra.*` | IDA on, Ghidra off | Analysis engines (install paths, timeouts, backend interpreters) |
| `clr.*` | on, helper in `build/clrhost` | `clr_manage`: where its helper is, how many run at a time, and a debugging DLL to try first; see [docs/CLR.md](docs/CLR.md#configuration) |
| `watchdog.auto_arm`, `snapshots` | off | Re-arm the wedge watchdog after driver load and reboot; periodic capture of chosen memory ranges |
| `PRY_ARTIFACTS_DIR` | — | Environment override for the artifact store root |
| `scratchpad.dir`, `.keep_hours`, `.max_mb` | `scratchpad`, `48`, `1024` | pry's own temporary files (scripts sent with `run_script`, IDA and Ghidra helper logs), deleted when unused for that long or when the folder gets too big |
| `PRY_SCRATCHPAD_DIR` | — | Environment override for the scratchpad folder |
| `PRY_MCP_SPILL_DIR` | `<artifacts>/spill` | Where oversized responses spill |
| `PRY_MCP_MAX_BYTES`, `PRY_MCP_MAX_ITEMS`, `PRY_MCP_PREVIEW_BYTES` | 32 KiB, 256, 512 | Response size budget (`-1` disables spilling), list-length cap and inline preview size |
| `PRY_AUDIT_BASE_DIR` | `~/.pry/audit` | Root of the per-session audit trail |
| `--takeover` | off | `pry-server` flag: free the MCP port before binding |

## Security model

pry runs with the privileges of the process that starts it, and the assistant can call any tool it exposes. Keep that in mind:

- Run it against a VM or a dedicated research machine, never one that holds data you care about. Snapshot the VM first.
- Targets are allowlist-gated by `security.authorized_targets`; a connection outside it is refused before any packet leaves the orchestrator.
- The MCP endpoint and dashboard bind to `127.0.0.1` by default, and the agent link is bearer-token authenticated.
- Review tool calls before approving them — most MCP clients show each call for confirmation.
- pry writes to `artifacts/` (artifact store, findings database, spills, trace exports and payloads under `artifacts/trace/`, Microsoft's .NET debugging DLLs under `artifacts/clr/`), `reports/` and its log file; the driver keeps an operation log on the target.
- The driver uses its own IOCTL range, `METHOD_BUFFERED` control with `OUT_DIRECT` / `IN_DIRECT` bulk transfers, pool tag `PryD`, `ExAllocatePool2`, `__try/__except` around every dereference and explicit IRQL checks. Its device is `\\.\PryDrv`, reachable by administrators and SYSTEM only. The kernel ABI is revision-checked at ping, so agent and driver must match.
- `tools\drv_exerciser.exe` exercises every IOCTL independently, and `scripts\verify_roundtrip.ps1` runs the full matrix on the target; no gRPC verb is wired to an unexercised IOCTL.
- Kernel `.text` int3 breakpoints are PatchGuard-unsafe, so kernel breakpoints default to DR0–3 and context operations; int3-in-kernel is for PG-defanged, test-signed lab VMs only. HVCI/VBS block some physical writes, and the agent reports their state at connect.

Found a vulnerability in pry itself? Please report it privately to the maintainers rather than opening a public issue.

## Development

```powershell
cd orchestrator
uv sync --extra dev --extra codegen
uv run pytest -q
uv run ruff check src tests
uv run mypy src/pry
uv run pry-server --config ..\configs\example.yaml
```

The C++ side builds with `.\scripts\build.ps1` and its unit tests run with `ctest --test-dir build -C Release`. When the tool surface changes, run `uv run python scripts/gen_tool_catalog.py` from `orchestrator/`: it regenerates `tests/tool_catalog.json` and the tool table above, which the drift tests check. More design notes live in [`docs/`](docs/).

Project layout:

```
proto/          pry.proto — the agent control plane (all RPCs, status envelope)
driver/         pry_driver.sys — WDM kernel driver (C, WDK)
comm/           user-mode C++ driver communication library and the shared ABI headers
agent/          pry_agent.exe — gRPC agent for the target (kernel-backed view)
umagent/        pry_umagent.exe — driver-free user-mode agent
tools/          drv_exerciser.exe — one subcommand per IOCTL (the safety gate)
driver_mapper/  driver_mapper.exe — standalone manual-map loader for pry_driver.sys
clrhost/        pry-clrhost.exe — .NET inspection helper for clr_manage (C#, ClrMD), its tests and test programs
orchestrator/   Python 3.12: MCP server, agent client, IDA/Ghidra bridges, findings, dashboard
plugins/        built-in analysis plugins (a local scripts_user/ overlay shadows them)
scripts/        build, deploy, install, smoke and verification scripts
configs/        example configuration and per-client MCP snippets
docs/           design notes: SDK, debugger MCP, memory scanner, reconstruct-and-verify, .NET inspection, ...
assets/         brand assets: logos, banner, icons
```

## License

MIT — see [LICENSE](LICENSE). Third-party components keep their own licenses (Capstone BSD-3, Keystone/Unicorn GPLv2, Speakeasy Apache-2.0); the optional `codegen` extra installs Keystone and Unicorn separately and they are not vendored here. What the built .NET helper contains is listed in [clrhost/THIRD-PARTY-NOTICES.md](clrhost/THIRD-PARTY-NOTICES.md).
