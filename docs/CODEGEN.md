# Codegen / emulate — analyst walkthrough

Delivered by [.kilo/plans/2026-09-11-codegen-craft-emulate.md](../.kilo/plans/2026-09-11-codegen-craft-emulate.md).
Three capabilities layered so analysis never has to touch the target
just to ask "what do these bytes do":

1. **Disassemble / assemble on demand** — read bytes at a target VA and
   decode them; hand-write a snippet and get bytes back. All local; no
   round trip to IDA for `what does this shellcode do?`.
2. **Emulate off-target** — take assembled bytes, a program or a driver,
   run them in Speakeasy's emulated Windows (or on a bare Unicorn CPU),
   watch the API calls and registers, single-step. Answers "will this
   decoder produce the right plaintext?" without ever touching the target.
3. **Seed the emulator from live target state** — pull registers and
   memory regions off the target, hydrate the emulator with them, and
   step from exactly the CPU state the real thread saw. "Why is this
   branch taken?" without live debug.

> **Withdrawn: Windows Sandbox (Phase 3).** The `.wsb` / `run_sandbox`
> surface was removed —
> Windows Sandbox inside a nested VM proved unstable in live testing
> (instant `0xC0000142` fast-fails, multi-minute boots, and eventually
> a hard guest crash). For real-machine execution use a disposable VM
> with snapshot rollback; everything code-level is covered by
> `emulate_manage`.

## Install

Everything under `memory_manage disasm/assemble` and `emulate_manage` needs the
`codegen` extra:

```bash
pip install 'pry[codegen]'
# or: uv sync --extra codegen
```

That pulls capstone, keystone-engine, unicorn, and speakeasy-emulator.
The core stack works without it — the tool actions raise a named
`codegen_extra_missing` error on first call.

## Phase 1 — disasm / assemble

`memory_manage` learned two new actions. Both accept a raw hex buffer for
pure-compute or an `address=` for target-read.

Disassemble bytes:

```json
{
  "tool": "memory_manage",
  "arguments": {
    "action": "disasm",
    "bytes_hex": "4889e5c3",
    "arch": "x64",
    "syntax": "intel",
    "address": "0x140001000"
  }
}
```

Response carries per-instruction `{addr, bytes, mnemonic, op_str, size, sym}`.
`resolve_symbols=true` annotates operand constants that resolve inside a
loaded module as `module+offset`, in the same shape `memory_manage resolve`
already accepts.

Disassemble the target's memory at a live VA:

```json
{
  "tool": "memory_manage",
  "arguments": {
    "action": "disasm",
    "address": "0x140012340",
    "size": 256,
    "space": "user",
    "pid": 1234,
    "resolve_symbols": true
  }
}
```

One region can be given as `address` + `size` instead of `regions_json`.

Uses the v6 partial-read path — an unmapped page produces a `truncated:
true` + `first_bad_offset` response, not a full failure.

Assemble a snippet (pure-compute; no target contact):

```json
{
  "tool": "memory_manage",
  "arguments": {
    "action": "assemble",
    "code": "mov rax, 1; syscall",
    "arch": "x64",
    "address": "0x140001000"
  }
}
```

Response includes `bytes_hex`, `size`, `ins_count`, `roundtrip`
(auto-disasm of what was assembled), and `labels` when any bare
`name:` markers resolve.

Write assembled bytes back to the target (destructive; must set
`dry_run=false` explicitly, or the tool refuses with `unsafe_default`):

```json
{
  "tool": "memory_manage",
  "arguments": {
    "action": "assemble",
    "code": "int3; ret",
    "write_to": "0x140001500",
    "space": "user",
    "pid": 1234,
    "dry_run": false
  }
}
```

## Phase 2 — emulator sessions

`emulate_manage` creates and drives emulator sessions. The lifecycle
mirrors `ida_manage`:

```json
{"tool": "emulate_manage", "arguments": {"action": "create", "arch": "x64", "engine": "unicorn"}}
```

→ `{"session_id": "e0001", "engine": "unicorn", ...}`

Load bytes (or assemble on the way in), then run:

```json
{"tool": "emulate_manage", "arguments": {
  "action": "load_shellcode",
  "session_id": "e0001",
  "code": "mov rax, 1; ret"}}

{"tool": "emulate_manage", "arguments": {
  "action": "run",
  "session_id": "e0001",
  "max_ins": 1000}}
```

`run` says in `halt_reason` why the CPU stopped, the same on both engines:

| `halt_reason` | Meaning |
|---|---|
| `ok` | the code ran to its end: it returned or exited |
| `until_reached` | execution arrived at `until` |
| `stepped` | `step` executed its `n` instructions |
| `instruction_limit`, `time_limit` | `max_ins` / `timeout_s` was used up |
| `invalid_read`, `invalid_instruction`, … | the code failed; `errors` says where and on which address |
| `halted` | the bare CPU met a `hlt` |

`run` and `step` go on from where the CPU stopped, also after a failure: map
the missing memory or fix a register and call `run` again. Once the code has
ended, the next `run` starts at the entry. Memory stays as it is, so load
again for a fresh start.

### Programs, DLLs and drivers

```json
{"tool": "emulate_manage", "arguments": {
  "action": "load_pe", "session_id": "e0001", "path": "dumps/foo.sys"}}

{"tool": "emulate_manage", "arguments": {
  "action": "run", "session_id": "e0001", "all_entries": true}}
```

`path` is a name under `artifacts/` or a full path on the orchestrator's side;
32- and 64-bit files both load, whatever the session was created with. The
answer has

- `exit_code` (program) or `return_value` (DLL, driver, shellcode);
- `api_calls`, one line per call with its arguments and result. Long runs show
  the first and last ones; `api_calls` as a verb pages and filters all of them;
- `faked_apis`: APIs Speakeasy knows by name only. They answer with a made-up
  success, so what the code did after them may differ from real Windows;
- `real_dlls`: the runtime DLLs whose own code ran, see below;
- `driver`: the devices a driver created and the handler of each IRP;
- `dynamic_code`: memory the code allocated and then ran, such as an unpacked
  payload. Read it with `mem_read`;
- `files_written`: files the code wrote in the emulated file system.

`all_entries` also calls the exports of a DLL, or the IRP handlers and the
unload routine of a driver. Each gets a fifth of `timeout_s`; `entries` says
how each one ended.

A guest gets at most 512 MB of memory and sees no file of the host.

**The C and C++ runtime is the real one.** A program that needs a function of
the runtime Speakeasy has no handler for gets it from this PC's Windows
(`System32` / `SysWOW64`), or from the program's own folder when the runtime is
not installed: `msvcrt`, `ucrtbase`, `vcruntime*`, `msvcp*`, MFC and ATL, and
any DLL the program uses C++ classes of. That code runs in the emulator too, on
Speakeasy's Windows calls. So C++ exceptions are caught, and strings, locales,
streams and MFC programs work. What it means for the answer:

- a call such a DLL makes itself starts with its name (`mfc42u+0x2f555
  user32.SetWindowsHookExW(…)`). Its locks, heap and thread data are left out
  and counted in `housekeeping_calls_left_out`; the `api_calls` verb has them;
- a call *to* a real function is no line in `api_calls`. An API hook on it works
  (`hook_add api='msvcp140!*'`, `hook_action='log'`);
- `step` and `max_ins` start with the program, after its DLLs have started.

Without a Windows folder (an orchestrator on Linux) these functions answer with
a made-up value like any other.

`GetProcAddress` finds only what the DLL on this PC exports, so a program that
looks for `wine_get_version` learns nothing.

### The bridge action — `seed_from_target`

Pull the live target's regs + selected memory regions into the emulator
so the LLM can single-step from the exact CPU state a real thread saw. The
session must be created with `engine="unicorn"`: Speakeasy has a Windows of
its own, not the target's.

```json
{"tool": "emulate_manage", "arguments": {
  "action": "seed_from_target",
  "session_id": "e0001",
  "view": "user", "pid": 1234,
  "regions_json": "[{\"address\":\"0x7ff600000000\",\"size\":\"0x50000\",\"label\":\"image\"},{\"address\":\"0x1234abcd\",\"size\":\"0x1000\",\"label\":\"heap\"}]"}}
```

One region can be given as `address` + `size` instead of `regions_json`.

Uses the v6 partial-read path (kernel view) so unmapped pages produce
holes (reported in the response) rather than aborting the whole seed —
user-view seeding uses the plain read path. Registers come from the
`debug_manage` session on the same pid, which must be stopped; the thread's
TEB comes with them, so code that reads `gs:[…]` works. Add the page under
`rsp` as a region for code that uses its stack.

### Engine choice

`create(engine="speakeasy")` (default) uses Mandiant's Speakeasy: an
emulated Windows with loader, processes, files, registry and handlers for
some 1700 APIs. For shellcode, programs, DLLs and drivers.

`create(engine="unicorn")` is the bare CPU: no OS, no APIs, and a `syscall`
stops the run (`unhandled_interrupt`). For code that calls nothing, for a
thread's state from the target (`seed_from_target`, kernel addresses
included), and for snapshot / restore of the whole machine.

### Hooks

```json
{"tool": "emulate_manage", "arguments": {
  "action": "hook_add",
  "session_id": "e0001",
  "kind": "api",
  "api": "kernel32!VirtualAlloc",
  "hook_action": "return",
  "return_value": "0x1000000"}}
```

`hook_action: "log"` only observes: the API still runs. `"return"` answers
`return_value` in its place, `"skip"` answers 0. The name takes wildcards
(`kernel32!Create*`), and a hook on `kernel32` also matches a program that
imports the API from `kernelbase` or an `api-ms-win-*` name.

`kind: "addr"` hooks an address, on both engines: `"skip"` leaves out that
instruction, `"return"` returns from the function that starts there.

Hooks stay installed when another image is loaded. `events` in a `run`
answer lists what they saw during that run.

## Phase 4 — putting it together

The [`craft_test`](../plugins/craft_test/) reference plugin
demonstrates the full loop:

```bash
pry script_manage run --name craft_test --params '{
  "code": "mov rdi, 0x2000; mov rcx, 32; loop: xor byte ptr [rdi], 0xAA; inc rdi; dec rcx; jnz loop; ret",
  "arch": "x64",
  "entry": 4096,
  "emulate": true,
  "emu_engine": "unicorn"
}'
```

Assembles the source, disassembles the bytes back for a round-trip
check, spins up the emulator, runs to halt, dumps the final regs.

The plugin is intentionally short — copy it and adapt for whatever
lightweight assemble → verify → emulate loop your analysis needs.

## When to use which

| You want to... | Reach for |
|---|---|
| Know what these bytes at VA `0x…` do | `memory_manage disasm(address=…)` |
| Hand-craft a payload | `memory_manage assemble(code=…, dry_run=true)` |
| Round-trip verify assembly is correct | assemble → disasm on the returned `bytes_hex` |
| Test a decoder / stub off-target | `emulate_manage create/load_shellcode/run` |
| See which APIs an obfuscated shellcode calls | Speakeasy engine, `api_calls` in the `run` answer |
| See which IRPs a driver handles, without loading it | `emulate_manage load_pe` + `run(all_entries=true)` |
| Replay a live thread's state | `emulate_manage seed_from_target` |
| Write a plugin that chains all of the above | copy `plugins/craft_test/` |
| Test under a real Windows kernel | disposable VM with snapshot rollback (external to this stack) |

## Known limitations

- **One Speakeasy version.** The engine reaches into Speakeasy's internals,
  so `pyproject.toml` pins 2.2.0 and `create` refuses any other version.
- **An emulated Windows is not Windows.** Of 200 of Windows' own programs
  (24H2), started without arguments, 175 ran until they ended themselves (89 of
  109 64-bit, 86 of 91 32-bit). 136 of them were also run on a real machine
  and ended there by themselves: 90 gave the same exit code in the emulator.
  DriverEntry of 92 of 110 drivers returned, 67 times with success. The rest
  mostly fail on COM, RPC and services Speakeasy only knows by name;
  `faked_apis` and `errors` show it. Framework drivers (KMDF) register their
  handlers where the emulator does not call them.
- **.NET assemblies** do not load.
- **Snapshots and `seed_from_target`** need `engine="unicorn"`, `load_pe` and
  API hooks need `engine="speakeasy"`.
- **Seed registers without a debug session.** `seed_from_target` always
  copies memory; registers need a `debug_manage` session that is stopped in
  `pid`. Without one the response carries a `regs_error` hole.
- **A seeded thread ends at its first system call.** There is no Windows
  behind the bare CPU. Memory that was not copied stops the run with
  `invalid_read`: `map` it, `mem_write` the bytes and `run` again.
- **Sessions share the orchestrator's process.** They run in parallel, but
  Unicorn itself is not made for several threads; `_share_unicorn_safely` in
  `codegen.py` holds that together. Create CPUs through `_load_unicorn()`,
  never by importing `unicorn` first.
- **`Windows fatal exception: access violation` under faulthandler.**
  Unicorn's Windows port dispatches hooks via vectored exception
  handlers, so every hardware AV it handles internally is also
  announced by Python's faulthandler (pytest enables it by default).
  The process is fine — handled AVs only. To silence the noise:
  `pytest -p no:faulthandler`. Sessions are also closed deterministically
  via an `atexit` hook so native handles never outlive module teardown.
