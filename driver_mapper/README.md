# driver_mapper — standalone cold loader for `pry_driver.sys`

`driver_mapper.exe` maps the configured Pry driver image into the kernel
without any Pry driver already loaded and without an SCM service entry.
It is the manual-map half of `target_manage(action='driver_load',
method='manual_map')`; the agent launches it with exactly its configured
driver path:

```
driver_mapper.exe --image C:\pry\pry_driver.sys [--helper C:\pry\driver_helper.sys] [--symbol-path C:\pry\symbols] [--log C:\pry\driver_mapper.log] [--quiet]
driver_mapper.exe --cleanup [--log C:\pry\driver_mapper.log] [--quiet]
driver_mapper.exe --check-symbols [--nt-image C:\path\ntoskrnl.exe] [--symbol-path C:\pry\symbols] [--log C:\pry\driver_mapper.log] [--quiet]
```

## Diagnostics log (`--log`)

`--log <path>` mirrors every diagnostic (ASCII and wide) to a persistent
UTF-8 file, because the mapper's stdout only exists inside the launching
RPC's response — a `DEADLINE_EXCEEDED` or a target bugcheck loses it.
Records are **appended** and flushed to disk after every line, so the
file survives losing the process as far as Windows buffering allows. The
log holds only safe data: the startup arguments as paths
(image/helper/log), helper load/unload, symbol-path **source** (its value
is never logged — it can hold credentials), mapping start/result with the
entry status, base, function-table state and `.pdata` geometry when
available, and the post-map `PING`
verification — no image contents, no secrets, and unrecognized argument
values are never echoed into it.

* `--quiet` suppresses console output only — never the log.
* `--cleanup` honors `--log` too, and appends: a post-mortem cleanup run
  after a killed mapper never truncates the map run's records.
* If the log cannot be opened the run fails with exit 1 **before** any
  helper or mapping work. The agent always passes `driver_mapper.log`
  beside this exe (`agent/src/driver_mgr.cpp`), so a missing or
  unwritable log is a deterministic failure — never a silent loss of
  diagnostics.

The repo never ships the helper binary. To stage one next to the exe,
run `scripts/deploy_to_vm.ps1 -Computer <vm> -HelperPath <local\helper.sys>`
(or `scripts/install_agent_service.ps1 -HelperPath ...` on the target):
it is copied under the fixed name `driver_helper.sys`. Omitting
`-HelperPath` does not block service-mode use — only `manual_map` needs
the helper (or a later `--helper` run).

## How it works

1. Refuses to run under HVCI/KMCI (VBS makes unsigned kernel code
   unexecutable) and refuses when `\\.\PryDrv` already answers (a driver
   is already loaded — service or mapped).
2. Resolves the kernel function-table symbols from the PDB matching the
   machine's own nt image (see below) **before the helper is staged**: a
   missing PDB or symbol aborts with zero driver/helper impact. The RVAs
   are bound to the identity of the image they were resolved from.
3. Loads a signed vulnerable helper driver (a NAL/"iqvw64e"-class driver
   supplied by the operator at `driver_helper.sys` next to the exe, or via
   `--helper`) under the fixed service name `PryMapHelper`, giving kernel
   memory read/write and a kernel-call thunk. Lifecycle is deterministic
   and torn down on every exit path (helper.hpp/helper.cpp).
4. Proves the **running kernel is exactly the image the RVAs came from**
   before any allocation, registration or entry call: bounded reads of
   the live PE headers (`TimeDateStamp`, `SizeOfImage`) and the debug
   directory's CodeView RSDS record (GUID + age) through the helper,
   compared against the resolved image identity
   (`src/nt_symbols.hpp: VerifyLiveKernelIdentity`). File identity is
   never treated as proof of the running kernel; a mismatch or malformed
   live debug data is a loud refusal naming the field and both values.
5. Stages `pry_driver.sys` with strict bounds-checked PE processing
   (pe_image.cpp): headers + clamped section copies, DIR64 base
   relocations, strict import resolution against already-loaded kernel
   modules (ntoskrnl/HAL — see below), and /GS security-cookie fix-up.
   A malformed or missing exception (`.pdata`) function table is refused
   here — before any kernel allocation exists.
6. Allocates nonpaged kernel pool for the image, writes it, registers the
   image's exception/function table with the kernel's inverted function
   table (`RtlInsertInvertedFunctionTable(ImageBase, SizeOfImage)`,
   resolved from the matching PDB — see below) and only then calls the
   PE entry with `(NULL, NULL)` — the driver's mapped-entry contract
   (`driver/src/DriverEntry.c`): `PryEntry` resolves `IoCreateDriver` and
   brings up `\Driver\PryDrv` exactly like a service load. Exceptions and
   stack walks through the mapped image work from the first instruction
   of the entry (an unregistered table is what crash KB 0bbfa8c40bf8
   cost).
7. Verifies over the ordinary IOCTL surface: `PING` must answer with
   `PRY_ABI_VERSION` and `PRY_FLAG_MANUAL_MAPPED`.
8. Unloads the helper. The mapped image itself stays resident until
   reboot — there is deliberately no self-free path.

The map result — console and `--log` — reports the function-table
registration state (`registered`, `register-unknown`, `removed`,
`remove-failed`, `remove-unknown`, `not-registered`) and the `.pdata`
geometry the registration covered (RVA, size, entry count). The state
labels report the registration outcome **only**: there is no
`RtlLookupFunctionEntry` post-verification behind them. The residual
states (`register-unknown`, `remove-failed`, `remove-unknown`) say
explicitly that the image and/or its function table may remain until
reboot (see the cleanup policy below).

## Function-table symbols (`--check-symbols`)

A manually mapped image's `.pdata`/`.xdata` function table is invisible
to `RtlLookupFunctionEntry` until it is registered — crash analysis
showed every exception or stack walk through the mapped image bugchecks
without it (crash KB 0bbfa8c40bf8). The normal registration entry
(`RtlAddFunctionTable`) is not exported by ntoskrnl, but the matching
ntoskrnl PDB carries the internal routines the kernel itself uses:
`RtlInsertInvertedFunctionTable` / `RtlRemoveInvertedFunctionTable`.
These names have no stable offset across builds, so the mapper resolves
them from the PDB that matches the nt image on the machine being mapped
(`src/nt_symbols.hpp`): **no hardcoded offsets and no pattern scans**.

`--check-symbols` is a NON-mapping diagnostic that exercises exactly this
resolution and reports only:

* the image identity: path, `TimeDateStamp`, `SizeOfImage`, and the PDB
  GUID + age dbghelp bound to the image;
* the two symbol names and their 0-relative PE RVAs, each validated to
  lie inside the image;
* the symbol search path **source** — never the composed path.

It loads no helper, probes no driver state, and changes nothing on the
system. Exit codes: 0 resolved, 1 failure (the error says whether the
image, the PDB, or a named symbol failed), 2 usage. `--nt-image` points
the resolution at an explicitly supplied local nt image (diagnostics and
tests); without it the image is `%SystemRoot%\System32\ntoskrnl.exe`.

The map pipeline (`MapDriver`) consumes these RVAs to register the mapped
image's function table (and to unregister it on rollback). The map *mode*
resolves them itself — before the helper driver is staged, so missing
symbols abort with zero driver/helper impact — and then **proves the
running kernel matches the resolved image identity** (bounded live
PE/CodeView reads through the helper, see "How it works" step 4) before
they are used. `MapDriver` refuses zero/out-of-image RVAs rather than map
an image whose table cannot be registered.

The RVAs are meaningful ONLY for an image with that exact identity —
never treat one machine's RVAs as constants for another. The identity
check is what makes the RVAs safe: `TimeDateStamp`, `SizeOfImage` **and**
the CodeView RSDS GUID/age of the running kernel must all match the
resolved image, or the run aborts before anything touches the kernel.

### Symbol search path (deterministic)

Precedence, highest first (an empty value counts as unset):

1. `--symbol-path <path>` — explicit command-line path, used verbatim
   (both map and `--check-symbols` modes). When omitted, everything
   below applies unchanged.
2. `_PRY_SYMBOL_PATH` — explicit Pry override, used verbatim (lets the
   agent steer the mapper without touching the machine-wide variable).
3. `_NT_SYMBOL_PATH` — the standard Windows convention, used verbatim.
4. default — `srv*%ProgramData%\pry\symbols*https://msdl.microsoft.com/download/symbols`
   (local cache first, then the Microsoft public symbol server).

Diagnostics report only the source (`explicit` /
`_PRY_SYMBOL_PATH` / `_NT_SYMBOL_PATH` / `default`), never the composed
path: env values and `--symbol-path` can
carry credentials such as `srv*https://user:pass@proxy/...` and neither
the console nor `--log` may leak them. Resolution fails clearly when the
image cannot be opened, is not an x64 PE32+, has no matching PDB
reachable (exports-only is refused — the names are internal), or when a
name does not resolve. The dbghelp session is private (a duplicated
process handle), restores the process-global option mask, and always
runs `SymCleanup` — the mapper never disturbs any other DbgHelp user.

### Offline symbol directory (`symbols` beside the exe)

For offline/air-gapped targets the expected route is a plain local PDB
directory: place the PDB that matches the target's **running ntoskrnl**
in a directory named `symbols` beside `driver_mapper.exe`. The agent
(`agent/src/driver_mgr.cpp: MapperSymbolPathArgs`) then appends
`--symbol-path <that-dir>` to the mapper command automatically —
correctly quoted, re-probed on every manual map — so a local PDB
directory works with **no agent restart and no environment change**.
When the directory is absent (or is a file) nothing is appended and the
mapper keeps its `_PRY_SYMBOL_PATH` / `_NT_SYMBOL_PATH` / default
behavior untouched.

The directory must contain the PDB matching the target's running
ntoskrnl — the identity check refuses a PDB for any other build. A plain
directory needs no `symsrv.dll` and no network access. A direct
`driver_mapper.exe` run gets the same effect with an explicit
`--symbol-path`.

`srv*` fetching is done by dbghelp's symbol-server client (`symsrv.dll`,
shipped with Debugging Tools for Windows / the WDK, **not** with the OS):
on a machine without it the default path can only answer from an
already-populated cache and otherwise fails with the clear "no matching
PDB" error above. A pre-populated cache — the default's
`%ProgramData%\pry\symbols` in symstore layout, or a plain-directory
`--symbol-path` / `_PRY_SYMBOL_PATH` holding the PDB file directly —
resolves fine without symsrv.dll; the `symbols`-beside-the-exe route
above is the expected one for air-gapped targets.

## Image contract

* x64 PE32+ driver, entry callable as `DriverEntry(NULL, NULL)`.
* Imports must resolve against **already loaded** kernel modules. The
  current `pry_driver.sys` imports only `ntoskrnl.exe` + `HAL.dll` (the
  /GS support is statically linked via `BufferOverflowK.lib`), which are
  always present. **Named** forwarded exports (`MODULE.FUNCTION`, e.g.
  ntoskrnl's HAL-style `KeQueryPerformanceCounter` forward) are supported
  and followed strictly (`src/forwarder.hpp`): the forwarder string is
  read with a strict byte bound and must be terminated and well-formed;
  the target module is matched **exactly** against the loaded-module list
  (spelled with or without `.dll`; the only other suffixes tried are the
  explicit bounded set `.exe`/`.sys`) and the target function is matched
  **case-sensitively**. Refused with explicit errors: ordinal forwarders
  (`MODULE.#123`), malformed/unterminated forwarder strings, missing
  target modules/functions, forwarding cycles, and chains deeper than a
  small maximum depth — the error names the forwarding path. There is
  **no fallback**: an unresolved forwarder is never silently rebound to
  another module. Ordinal imports are refused — nothing is ever silently
  misresolved.
* The /GS security cookie must still hold its link-time default; an
  already-fixed cookie is refused.
* The exception (`.pdata`) function table must be present and
  well-formed: nonzero `IMAGE_DIRECTORY_ENTRY_EXCEPTION`, inside the
  image, a whole number of `RUNTIME_FUNCTION` records, sane entry count.
  It is what the mapper registers with the kernel after mapping; a
  missing or malformed table is refused before anything is staged or
  entered.

## Explicit non-goals (audited)

* No anti-forensic trace clearing (no PiDDBCacheTable /
  MmUnloadedDrivers / KernelHashBucketList scrubbing).
* No security-control tampering (the reference kdmapper edits Windows
  Defender's WdFilter runtime driver list — not done here).
* No file shredding on cleanup (plain `DeleteFile`, honest errors).
* No randomized helper names or concealment: fixed service/file names so
  leftovers are findable and reportable.
* No image discovery: `--image` is required and is only ever the
  configured `pry_driver.sys` (the agent never passes anything else).

## Cleanup policy

The function table and the image are rolled back as two independent
axes; the image is only ever freed while no registered (or
possibly-registered) function table points into it.

* Every failure **before** the function-table registration frees the
  kernel allocation (`ExFreePoolWithTag` with the allocation's tag); free
  failures are appended to the error, never swallowed.
* A registration that failed **guaranteed not invoked** registers
  nothing: the ordinary pre-entry free applies. A registration of
  *unknown outcome* (call exception, restore failure) **never frees** — a
  registered table may point into the image (crash KB 0bbfa8c40bf8) — the
  image stays resident and the error says so loudly.
* A failed entry — **guaranteed not invoked**, or one that **ran and
  returned a failure NTSTATUS** (the driver's entry fully unwinds before
  returning failure — `DriverEntry.c` documents this contract) — removes
  the function table first and frees **only when the removal completed**.
* A removal that failed or has an *unknown outcome* **never frees** the
  image: a residual table must never point at freed pages. Both the
  residual table state and the resident image are reported.
* An entry call that failed **after being invoked** (call exception,
  syscall-restore failure) is an *unknown outcome*: the image may be live,
  so it is **never freed**, its table **stays registered**, and the error
  says so loudly (`OUTCOME UNKNOWN ... resident until reboot`). Freeing
  live driver code is a bugcheck; a leak until reboot is not.
* A **successfully entered image is never freed** and its table stays
  registered: it is resident until reboot, and `DriverUnload` on the
  service route is the only supported unload (mapped images have no
  unload).
* The helper service + temp copy are removed on every path, including
  early failures and crashes of the mapping stages (RAII + explicit
  funnel in `main.cpp`). When the mapper *process* dies without running
  its cleanup (the agent kills it on timeout, or it crashes), the agent
  runs `driver_mapper.exe --cleanup` (with the same `--log`), which
  removes only the verified
  deterministic helper leftovers (see below).
* A pre-existing `PryMapHelper` service is adopted only after its
  `ImagePath` verifies against the deterministic temp copy (quotes, native
  prefixes and case are normalized); an unrecognized service is refused
  and never stopped or deleted. The staged helper copy is size-checked
  against the source. No service is ever touched on the basis of its name
  alone.

## Tests

`driver_mapper_tests` (CTest) covers the pure staging core: malformed PE
rejection, relocation bounds and unsupported types, ordinal/OFT import
handling, strict import failure (no fallback), security-cookie
refusal/fix-up, and exception (`.pdata`) table validation (missing,
partial-record and out-of-image tables refused; the validated geometry is
exposed). `driver_mapper_map_tests` covers the mapping lifecycle
through a fake kernel primitive: the free/tag contract, free-failure
reporting, and the invoked/outcome-unknown cleanup rule; the
function-table lifecycle (`(ImageBase, SizeOfImage)` registration after
the write and before the entry, not-invoked insert frees, unknown insert
never frees/enters, entry failures remove-then-free, removal
failure/unknown blocks the free, entry unknown/success leaves table and
image resident) including the zero-RVA refusal, the map-result state
labels and their residual (`may remain until reboot`) flags, plus the helper
ImagePath identity check — and the named-forwarder rules
(`src/forwarder.hpp`) over a fake kernel: representative HAL-style
forwarders and multi-hop chains, already-qualified module spellings
(`.dll`/`.exe`/`.sys`), malformed/unterminated string refusal, ordinal
forwarder refusal, missing target modules/functions, case-sensitive
function matching, and cycle/depth-limit refusal with the forwarding path
in the error. `driver_mapper_log_tests` covers the diagnostics layer: the
CLI argument contract (an unrecognized argument stops the parse and
reports it, a flag missing its value reports the flag, repeated options
take the last value, `--symbol-path` is captured for both modes and
leaves env/default behavior when absent) and the log policy (an unopenable log fails cleanly
and records become no-ops, every record is flushed to disk before the
call returns, wide records land as UTF-8, and reopening appends).
`driver_mapper_ntsym_tests` covers the symbol resolver offline: the
symbol-path composition precedence and env hand-off, the default
cache-dir shape, image-identity parsing (`TimeDateStamp`/`SizeOfImage`,
malformed files refused), the resolver failure paths against
missing, non-PE and PDB-less images (clear errors, never a guessed RVA),
and the live-kernel identity check (`VerifyLiveKernelIdentity`) behind
its read callback: exact match passes, every identity mismatch
(`TimeDateStamp`/`SizeOfImage`/CodeView GUID/age) and every malformed
live PE / debug-directory / CodeView case is refused clearly —
all against a local-only symbol path, so no suite touches the network
or a symbol server. The positive resolution path needs a real matching
PDB and is exercised by the `--check-symbols` smoke against the
machine's own nt image; host RVAs from such a run are never constants
for another machine. The agent suite (`pry_unit_tests`) covers the
`symbols`-directory command-line convention (`MapperSymbolPathArgs`).
None of the suites needs a target or a helper driver.
