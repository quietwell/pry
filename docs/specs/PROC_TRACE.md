# proc_trace — Procmon-class tracing of a usermode process tree (SPEC, DRAFT)

Status: **draft v3**; M0-M7 implemented (see §12, Status / outcomes). §0 records decisions; **where §0/§9a conflict with the older §9 answers, §0 wins** (§9 is kept as history). Syscall spike done (§9a Q15, report: `docs/plans/2026-11-30-syscall-hook-spike-report.md`). Implementation plan: `docs/plans/2026-12-01-proc-trace.md`.
Recommendations are marked **(R)**.

## 0. Decisions so far (from review 1)

| # | Decision |
|---|---|
| Use case | Total visibility: everything the app reads, writes, calls, loads — triage + injection/persistence hunting |
| Targeting | **Arm-and-wait by image name** (glob) and by PID; **no launch-under-trace**. The driver's process-create callback adds every match (many PIDs, same name) to the tracked set *before it runs*, and `follow_children` is on by default |
| Classes | proc, thread, image, file, reg, handle, remote-thread, **other kernel objects**, **syscall**. **Network out of scope** for now |
| Memory ops | Inferred (handle masks + VAD diff), labelled "inferred" |
| Stacks | Opt-in per class; default on for writes and proc/thread create |
| Data capture | Event rows carry a **preview** (first N bytes/chars). Full payloads are **retrievable on demand** (see §5a) |
| Driver | **Required.** No ETW-only fallback mode |
| Export | JSONL / CSV / SQLite only. **No PML** |
| Gating | MITM-style: `security.allow_trace`, trust >= `lab`, no `force` |
| Presets | Yes (persistence, injection, ransomware, ...) |
| Objects | mutant, section, named pipe, ALPC port, token, job (rest only as raw syscall rows) |
| Storage | **Cached on the target** (not streamed whole to the orchestrator); agent queries it remotely, see §5b |
| Syscall filtering | Default view/profile hides noise (dupes, handle closes, ...); suppressed items are still counted and stored; profiles selectable + custom |
| Capture limits | Defaults 1 MiB/event, 2 GiB/session, per-session overridable by the agent (within a hard config ceiling) |
| Capture scope | writes + registry sets + process args full-capturable; reads metadata-only |
| Retention | 7 days then auto-purge |
| Syscall mechanism | **Pluggable source.** (e) = HalPrivateDispatchTable swap + ETW PMC trigger, the **hal_etw** source: **productized in M7** as the opt-in, lab-only source behind `syscall=` on `start`. It needs `trace.allow_hal_etw`, `accept_cost=true`, a build on `trace.syscall_build_allowlist` (pinned to 26200.9457), VBS/HVCI off and no kernel debugger, and it costs about +240 ns per syscall, system-wide, on every process while armed (measured on 26200.9457: +235 ns single-thread, +250 ns with 6 threads). `classes='all'` never includes it. Default (a) = kernel-installed instrumentation callback: **still not prototyped** (plan M7a, a read-only feasibility study, pending). Both refuse to start when VBS/HVCI is on. No DLL injection / image-load into the target. Details: docs/TRACE.md, "Syscall tracing (experimental)" |

## 1. Goal

Let an agent (or human) pick a usermode process on a lab machine and get a
Procmon-style, *complete* record of what it does — file, registry, process/thread,
image load, network, and optionally memory/handle/object operations — with the
detail Procmon cannot give: kernel-sourced (not hookable from user mode), with call
stacks, PIDs/TIDs/tokens, results, durations, and no loss without an honest count.

Non-goals (v1): blocking/modifying operations, stealth, evasion of the target's own
defenses, replacing Procmon's GUI. Authorized lab machines only (AGENTS.md rules
apply: reached only via `mcp__pry__*`).

## 2. What exists today (grounded in the repo)

| Piece | State |
|---|---|
| `Notify.c` — process/thread/image-load callbacks → static overwrite-oldest `PRY_EVT` ring (344 B records, `PryEvtDropped` loss counter) | **Done** |
| `event_manage` — `subscribe/poll/unsubscribe/stats`; orchestrator-side background consumer + bounded buffer; ETW verbs (`etw_start/tail/events`) | **Done**, gated by `security.allow_event_stream` |
| `FsInformer.c` (minifilter pre-op: CREATE/WRITE/SET_INFORMATION/CLEANUP) | **Empty scaffold** (SI #22) |
| `RegInformer.c` (`CmRegisterCallbackEx`, altitude 370000) | **Empty scaffold** (SI #22) |
| Minifilter comm-port push channel (SI #20) | Planned, `docs/plans/system-informer-adoption/03-driver-infrastructure.md` |
| ObRegisterCallbacks (handle open/dup) | Only in `SelfProt.c` (self-protection), not as an informer |
| Network | `net_manage`, `mitm_manage` (HTTPS only, opt-in) — no kernel flow events |
| Plugin model | `plugins/*` run-to-completion w/ timeout; built-in tools (like `mitm_manage`) for long-lived sessions |

So this feature is mostly: **finish the Fs/Reg informers, add a per-target filter
and enrichment stage, and expose a session-oriented tool.** It is not a greenfield
driver.

## 3. Placement: built-in tool, not a plugin **(R)**

Same reasoning as `docs/plans/2026-11-30-mitm-system-root.md` §2: a trace is
long-lived, needs `start/status/query/stop` verbs, must honour the `allow_*` gates,
op log and provenance, and must guarantee driver-side cleanup. Proposed tool:
**`trace_manage`** (domain-style name, `trace_manage(action=...)`, like `mitm_manage`).
A thin plugin could later wrap it for canned scenarios (e.g. "malware triage").

## 4. Concepts

- **Trace session** — one running capture with a target spec, event classes, filter,
  and storage. Multiple sessions per machine allowed (cap N) ; each has an id and a lease.
- **Target spec** — what "this process" means:
  - `pid` (exact; fragile to PID reuse — bind to `(pid, create_time)`),
  - `image` glob / `cmdline` regex (matches future launches, i.e. "arm and wait"),
  - `launch` (pry starts it under trace so *nothing* is missed from first instruction),
  - `follow_children` (default true), `follow_injection` (remote threads / hollowing
    targets spawned by the tracked tree), `include_services_hosted` (svchost issue, §9).
- **Event classes** (bitmask, each independently subscribable):
  `proc`, `thread`, `image`, `file`, `reg`, `net`, `handle` (ObRegisterCallbacks),
  `mem` (VirtualAlloc/protect/write-process-memory — see §6), `syscall` (opt-in, heavy).
- **Event record** — common header (seq, QPC ts, pid, tid, session, class, op,
  result NTSTATUS, duration where paired) + class payload (path, key/value, address, ...)
  + optional call stack (frames, module+offset resolved lazily on the orchestrator).
- **Pre/post pairing** — pre-op captures args, post-op captures result/duration; the
  orchestrator stores one row per operation.

## 5. Architecture (proposed)

```
 target (kernel view)                          orchestrator                    agent
 ┌────────────────────────────┐   push/poll   ┌─────────────────────┐  MCP   ┌──────────┐
 │ Notify.c  proc/thread/image│ ────────────► │ trace session mgr   │ ◄───── │ trace_   │
 │ FsInformer.c   (minifilter)│  PRY_EVT ring │  - target tracker   │        │ manage   │
 │ RegInformer.c  (CmCallback)│  or Flt comm  │  - enrich/resolve   │        └──────────┘
 │ ObInformer.c   (new)       │  port         │  - SQLite store     │
 │ NetInformer (WFP / ETW)    │               │  - query/export     │
 │ TargetFilter (in-driver)   │               └─────────────────────┘
 └────────────────────────────┘
```

Key choices:

1. **Filter in the driver, not the orchestrator.** Fs/reg events burst >10k/s (SI plan
   risk note). The driver holds a small *tracked-PID set* (updated from process-create
   callbacks when `follow_children`), and drops non-matching events before they touch
   the ring. Orchestrator-side filtering alone would saturate the ring on a busy box. **(R)**
2. **Transport:** v1 = existing `PRY_EVT` ring + poll/stream (works today). Move to the
   minifilter comm-port push channel (SI #20) when it lands; the orchestrator-side
   interface stays the same. **(R)**
3. **Storage:** on the **target** (§5b), SQLite-indexed; the orchestrator only caches
   query results/exports (`artifacts/trace/<session>/`). Queries are pushed down, never
   "dump everything into the LLM context". **(R, decided)**
4. **Enrichment is lazy/orchestrator-side:** path normalization (DOS names, reparse
   points), module+symbol resolution of stack frames, token/user lookup, image hash on
   first sight of a module. The driver only emits raw data.
5. **Honest loss accounting:** every response carries `dropped`, `gaps[]` (seq ranges),
   and `coverage` (which classes were actually registered). Never imply completeness
   when `coverage.status != "complete"` (matches existing tool conventions).

## 5a. Full-payload capture (new)

The agent must be able to see *what* was written, not just that a write happened.
Two tiers:

- **Preview (always, cheap):** first N bytes/chars (default 256) of file write/read
  buffers, registry value data, command lines, ALPC/pipe messages — stored in the row.
- **Full capture (opt-in per session/class, `capture={'file_write':{'max_bytes':..}, 'reg_set':..}`):**
  the driver copies the buffer at *pre-op* (the only moment the data is reliably
  available; reading the file afterwards is racy and misses temp files that get
  deleted) into a blob ring; the orchestrator drains it into a content-addressed blob
  store (`artifacts/trace/<session>/blobs/<sha256>`). Rows reference the blob.
- **Retrieval verbs:** `event(id, payload='full')` returns/streams the bytes (hex/base64 or
  saved path), `export(kind='payloads', ...)` dumps matching payloads to a directory,
  `file_reconstruct(path)` stitches captured writes to one path back into a file
  (offset-aware, reports holes). Caps: per-event, per-session, and total disk; capped
  events are flagged `truncated:true`, never silently cut.
- Also used for: dropped/created executables (hash + optional copy on first sight),
  scripts passed via `-EncodedCommand`, registry blobs.

## 5b. Target-side store and token-efficient querying

- **Store on the target** (`C:\ProgramData\pry\trace\<session>\`, SYSTEM-only ACL):
  segmented append-only event files + index + blob store, written by the agent
  service from the driver ring. Survives orchestrator death; only filtered rows cross
  the wire. The tracer's own I/O is self-filtered. Tamper concern: the traced app runs
  unprivileged-or-not but must not be able to modify the store — ACL + the store path is
  excluded from the tracked set's file view.
- **Everything is stored; filtering is a view.** Recording keeps raw events (subject to
  the syscall deny-list for the hottest calls, which are *counted*, not stored — see Q17
  below). Queries pick a **profile**:
  - `overview` (default): collapses duplicates (same op+target repeated N times →
    one row `x N, first/last ts`), drops handle-benign rows (handle closes and other benign handle operations), benign query/ref ops, successful
    repeated reads of the same file, loader noise; always shows failures, writes,
    creates/deletes, process/thread/remote-thread, image loads, registry sets, object
    creation. Rows are ~one short line each.
  - `full`: every stored event.
  - `persistence`, `injection`, `ransomware`, ... presets.
  - **custom**: agent supplies a named profile (`profile_create`) — include/exclude by
    class/op/path/key/syscall/result, dedupe keys, collapse windows — persisted per session
    or globally.
- **Navigation, not dumping:** every response is bounded and starts with a header
  (`shown/total`, `collapsed`, `suppressed_by_profile` counts per reason, how to widen).
  Verbs: `summary` (rollup counts + top-N), `tree` (process tree), `timeline`
  (time-bucketed counts to spot bursts), `events` (paged, cursor), `event` (one in
  full), `find` (path/key/string search), `diff_profile` (what a profile hid).
  Default `fields` are minimal; ids let the agent drill into any row.
- Query pushdown: filter/dedupe/aggregate run **on the target** (agent-side query
  verb; new gRPC method), not in the orchestrator, so a 5M-event trace never moves.

**Profile evaluation (M2a, confirmed; same as contracts §3).** Rules are tried in profile order and the first matching rule decides; no match means include. An include row is emitted on its own and ends any open collapse run. An exclude row is counted under its `reason` and does not end a run. A collapse row joins the open run when its collapse key matches (default `proc, cls, op, path` case-insensitive, `status`; `dedupe_keys` overrides the key) and its time is within `collapse_window_ms` of the run's first row (0 means the default 1000 ms); otherwise it starts a new run. Each run is emitted as one row: `repeat` = member count, `time` = first member, `last_time` = last member, `id` = first member seq, and the cursor basis is the last member seq. Accounting invariant: `total_matching` = `output_total` + sum(`suppressed`); every excluded row and every collapsed-away member (`repeat - 1` per run) is counted under its reason, and `collapsed` = sum(`repeat - 1`). The built-in `overview` never excludes or collapses failures, writes, creates/deletes, process or thread events, image loads or registry sets.

## 6. Event classes — detail & feasibility

| Class | Source | Notes / limits |
|---|---|---|
| proc | `PsSetCreateProcessNotifyRoutineEx` | have it. Add cmdline, parent, token integrity, image hash, creator PID/TID |
| thread | `PsSetCreateThreadNotifyRoutine` | have it. Flag **remote-created** (creator pid ≠ owner pid) → injection signal |
| image | `PsSetLoadImageNotifyRoutine` | have it. Add signed/unsigned later via orchestrator hash lookup |
| file | minifilter pre/post: CREATE, READ, WRITE, SET_INFO (rename/delete), CLEANUP, QUERY_INFO, DIR_CONTROL, FSCTL | pre/post pairing; read/write payload size only, **no data capture** in v1 |
| reg | `CmRegisterCallbackEx` | open/create/query/set/delete/enum/rename; value data truncated to N bytes |
| net | *(out of scope for now)* WFP callout or ETW `Microsoft-Windows-Kernel-Network` | ETW is cheaper/driver-free and already half-built (`etw_*`); WFP gives per-process attribution + blocking later. **(R) ETW first.** |
| handle | `ObRegisterCallbacks` (process/thread handle create/dup) | detects OpenProcess(PROCESS_VM_WRITE) etc. against/from tracked procs. Pry already holds an Ob altitude for self-protection — need to share/segregate |
| mem | no clean callback. Options: ETW `Microsoft-Windows-Threat-Intelligence` (PPL-only consumer), Ob handle access masks + VAD diff, or syscall tracing | **hard**; see §9 Q5 |
| syscall | pluggable source, §9a Q15 | (a) instrumentation callback = default, every syscall return, no args. (e) HalPrivateDispatchTable + ETW PMC trigger = opt-in, entry-side SSN + args 1–5, exactly once per syscall (spike-verified on 26200.9457), **+240 ns/syscall system-wide** |
| objects (mutex, event, section, semaphore, job, token, ALPC port, pipe, desktop...) | `ObRegisterCallbacks` only covers process/thread/desktop; the rest via syscall tracing (NtCreateMutant, NtCreateSection...) and/or ETW kernel object provider (OB_HANDLE) | Syscall tier is the clean answer; see Q15–Q16 |
| stacks | `RtlWalkFrameChain`/`KeCaptureStackBackTrace` at callback time | adds cost; opt-in per class (`stacks=['file','reg']`); user-mode frames need the process context — fine in pre-op callbacks, not in async post-op |

Anti-recursion: pry's own agent/umagent/orchestrator traffic must be self-filtered
(Procmon does the same); the Fs/Reg informer discipline noted in the scaffolds
("self-filter + rate-limit") applies.

## 7. Tool surface (draft)

`trace_manage(action=...)`:

| action | purpose |
|---|---|
| `start` | create session: `target={...}`, `classes=[...]`, `stacks=[...]`, `filters={path_include/exclude, key_include, result=...}`, `ttl_s`, `max_events`, `max_db_mb` |
| `status` | per-session: counters, coverage, dropped, tracked PIDs, db size |
| `events` | paged query: `session`, `since_seq`, filters (class/op/path glob/result/tid/time range), `fields=[...]`, `limit`, `summary=true` for counts-only |
| `event` | one event in full (incl. resolved stack, raw fields) |
| `tree` | process tree observed (parents, children, exits, durations, cmdlines) |
| `summary` | rollups: top paths/keys, files written/deleted, registry persistence keys touched, modules loaded, network endpoints, failed ops (ACCESS_DENIED / NAME_NOT_FOUND) |
| `tail` | long-poll for new events since cursor (same pattern as `event_manage poll`) |
| `export` | CSV, JSONL, SQLite file, or raw payload directory (**no PML**, decided) |
| `stop` | stop capture, unregister callbacks if last user, keep data (`keep=true`) or delete |
| `list` | sessions on the machine |
| `purge` | delete stored sessions |

Output discipline: responses are bounded, projected (`fields=`), and marked
`provenance.untrusted_content` — **paths, cmdlines and registry data are
attacker-controlled text** and must be treated as data (existing pry rule).

## 8. Safety, gating, performance

- New gate `security.allow_trace` (off by default) in addition to `allow_event_stream`;
  machine trust ≥ `lab`; no `force` override (same posture as MITM) — or reuse
  `min_trust_actuator`? (decided §0)
- Observe-only: no blocking, no modification, v1. The same callbacks could block; that
  is an explicit non-goal until separately approved.
- Data sensitivity: file paths/registry values/cmdlines can hold secrets; reuse
  `_redact.py` and the MITM "redact by default, explicit `reveal=`" pattern. **(R)**
- Resource limits: hard caps on events/session, DB size, session TTL, stack depth,
  captured data bytes; driver-side token-bucket per class. Overload degrades by
  dropping with counted loss, never by stalling the traced process.
- Lifecycle: orchestrator death must not leave callbacks armed forever → driver-side
  lease/heartbeat with auto-unregister on expiry (mirrors the MITM janitor idea). **(R)**
- Driver risk: minifilter + `CmCallback` run in the I/O path of the whole machine.
  Needs the existing Driver Verifier / VM snapshot discipline before shipping; a bug
  here is a BSOD on every traced op, not just on the target.
- Signing/loading: minifilter needs an INF-less registration path via the existing
  loader, a registered altitude, and `FltRegisterFilter` — confirm against current
  test-signing setup (Q10).

## 9. Open questions — HISTORICAL (superseded by §0; recommendations below were pre-review)

Each has a recommendation; reply with letters/overrides.

1. **Primary use case?**  (a) malware/behaviour triage of an unknown binary,
   (b) debugging your own software, (c) hunting injection/persistence, (d) all.
   **(R) (a)+(c)** — they share the same event set, and drive the `summary` rollups.
2. **Target selection?** pid only / image-name arm-and-wait / launch-under-trace.
   **(R)** all three, but launch-under-trace first: it's the only way to see a process
   from its first instruction, and it makes follow-children trivially correct.
3. **Which classes in v1?** **(R)** proc, thread, image, file, reg + remote-thread /
   handle-open detection. Net via ETW in v1.1. Mem/syscall deferred.
4. **Call stacks?** **(R)** opt-in per class, default on for file+reg writes and
   process/thread create, off for reads/queries (cost).
5. **Memory operations (VirtualAllocEx/WriteProcessMemory/protect changes)** — important
   for injection work, but no supported kernel callback. Options: (i) infer from
   Ob handle masks + remote thread + periodic VAD diffs (pry already has `Vad.c`),
   (ii) Threat-Intelligence ETW (needs PPL consumer/ELAM-class signing),
   (iii) skip. **(R) (i)**, label as "inferred".
6. **Data capture?** Only metadata (sizes, offsets, result) or also bytes written to
   files / registry data? **(R)** metadata + first N bytes of registry values;
   no file content in v1.
7. **Storage/retention & scale?** Expected peak events/s and session length? **(R)**
   SQLite, 5M-event default cap, ring + driver filter sized for ~50k ev/s bursts.
8. **Interop?** Do you want Procmon `.PML` export/import (so results open in
   Procmon GUI)? PML is an undocumented-ish format; reading is feasible, writing is
   work. **(R)** JSONL + SQLite + CSV first; PML export only if you actually need the GUI.
9. **Gating?** New `security.allow_trace`, trust≥`lab`, no force. OK, or should it
   follow the standard `min_trust_actuator` + `force=true` model? **(R)** MITM-style
   (no force) — it hooks the machine-wide I/O path.
10. **Kernel view required?** The usermode view (`umagent`) can only do ETW
    (file/registry/process/network ETW providers; no stacks via callbacks, no
    filtering at source, drops under load). Do you want a **driver-free fallback** mode
    for machines without the driver? **(R)** yes, as a reduced-fidelity mode that
    reports `coverage` honestly — ETW already exists in the codebase.
11. **svchost / shared-host processes** — tracking `svchost.exe -k X` by pid is
    fine, but "this service's activity" is per-thread. Need per-thread attribution
    (e.g. RPC/COM client impersonation)? **(R)** no, not in v1.
12. **Multi-machine?** One trace session per machine, merged view later? **(R)** one
    machine per session; defer correlation.
13. **Plugin/SDK shape** — expose as `sdk.trace` (start/stream/query) so plugins can
    drive traces programmatically, in addition to the MCP tool? **(R)** yes; MCP tool
    and SDK share one session manager (as `mitm` does).
14. **Scenario presets?** e.g. `preset='persistence'` (Run keys, services, tasks, WMI,
    startup folder), `preset='injection'`, `preset='ransomware'` (mass write/rename).
    **(R)** yes, as filter bundles on top of `summary` — cheap and high value.

## 9a. New open questions (from your answers)

15. **Syscall tracing mechanism** — constraints: PatchGuard-safe, **no DLL load /
    image-load event in the target**, hard to evade by direct syscalls.
    - (a) **Kernel-installed instrumentation callback.** The *driver* sets
      `EPROCESS->InstrumentationCallback` (no usermode call, no `LoadLibrary`, no
      image-load event) and maps a tiny stub via kernel-side allocation. Catches every
      syscall return (direct/indirect syscalls included): syscall id/return addr/result.
      Not a DLL. Weakness: the target can clear/overwrite it via `NtSetInformationProcess`
      or check it; the driver can re-assert it and flag tampering. No argument capture on
      its own (arguments are on the stack/regs at entry, not at return) — decode args by
      pairing with Ob/Fs/Reg callbacks, or via (b').
    - (b') **Entry-side capture**: same stub installed at the kernel->user *transition*
      isn't available; arguments need either the hook below or a hypervisor.
    - (e) **HalPrivateDispatchTable pointer swap (your proposal).** Honest assessment,
      unverified for this build: (1) the swap itself only gives control when the HAL calls
      that entry; it is not on the syscall path, so by itself it does not intercept
      syscalls — known techniques that use it (e.g. PatchGuard-bypass research, ETW-based
      "InfinityHook"-style syscall tracing via the logger's `GetCpuClock` pointer) rely on
      an *extra* trigger (ETW sample/PMC interrupts) to get called per syscall; (2)
      Microsoft hardened the ETW variant in recent builds; (3) writing nt/HAL data is
      still a kernel patch, so PG/HyperGuard behaviour must be tested on the lab build
      (Win11 26100); (4) **VBS/HVCI/KDP** on a target can make these pointers read-only
      and kills it outright; (5) it is system-wide, so the in-driver tracked-PID filter
      must be first-thing in the hook (cheap). Worth a time-boxed research spike
      before committing the design to it.
    - (c) **Hypervisor/EPT** monitor: complete and invisible; whole new component.
    - (d) Existing `BpTrap.c` IDT hook: PG-sensitive, rejected for always-on.
    **(R)** Build the syscall tier behind a *pluggable "syscall source" interface*.
    Ship (a) first (works today, no DLL). Run a **spike** on (e) on a throwaway VM and
    adopt it only if it demonstrably (i) survives PG on 26100, (ii) fires per syscall,
    (iii) gives argument access. Everything else in the spec is independent of which
    source wins.
    Needed from you: do lab targets run **VBS/HVCI** (Memory Integrity)? That decides
    whether any kernel-patching approach (e/d) is even possible on them.
    **Spike outcome (2026-12-01, build 26200.9457, bare metal, VBS off):** GO-WITH-CONDITIONS
    for (e) as an opt-in source. Slot `+0x248` (HAL PMC collector) fires only while an ETW
    system logger traces `SysCallEnter` with PMC counters attached; then exactly once per
    syscall (N+2 for N up to 1e6), at IRQL 2, with SSN, args 1–5 and the user trap frame
    readable from the kernel stack; user-pointer args decoded later at PASSIVE (TOCTOU).
    PatchGuard soaks: 2h37m (37.6e9 calls) + 20m under Driver Verifier, no bugcheck;
    200/200 hook/unhook cycles; table byte-identical after restore. Self-calibration at
    install replaces pinned offsets. Refuse unless: VBS/HVCI off, build on allow-list,
    calibration passes, logger slot + PMC free, operator accepts system-wide slowdown,
    no kernel debugger. Not tested: VBS-on, sleep/resume, second build.
    **M7 outcome (2026-12-01): hal_etw productized, instrumentation callback still pending.**
    The hal_etw source ships as an opt-in, lab-only source behind `syscall=` on `start`
    (orchestrator: `trace.allow_hal_etw` false by default, `accept_cost=true` required,
    `trace.syscall_build_allowlist` = `['26200.9457']`). Its refusals are typed
    (`vbs_hvci_on`, `kernel_debugger`, `build_not_allowlisted`, `calibration_failed`,
    `logger_or_pmc_busy`, plus the orchestrator's own), and each arms nothing. Syscalls are
    **stored** (rows for the classes and presets the operator picks) or **counted** (per
    process and name, never a row, and it makes coverage partial). Stored rows with an
    unresolved handle or buffer, or one that may have changed before its decode, carry
    the agent's TOCTOU/UNRESOLVED flag; their decoded fields are not evidence (the register
    arguments captured at entry are exact). The cost is machine-wide: `classes='all'`
    never adds the source. The instrumentation-callback source (a) is still a separate,
    read-only feasibility study (M7a): nothing about it is decided here.
16. ~~Other objects~~ **Decided:** mutant, section, named pipe, ALPC port, token, job.
17. ~~Syscall volume~~ **Decided:** cached on target; hot noise syscalls (e.g.
    `NtYieldExecution`, `NtQueryPerformanceCounter`, `NtWaitFor*` on idle loops) counted
    not stored; everything else stored; viewing via profiles (§5b).
18. ~~Capture limits~~ **Decided:** 1 MiB/event, 2 GiB/session defaults, agent-overridable per
    session up to a config ceiling; writes + reg sets + process args.
19. ~~Retention~~ **Decided:** 7 days.

## 10. Phasing (indicative; the binding breakdown is in `docs/plans/2026-12-01-proc-trace.md`)

1. **Slice A:** `trace_manage` + SQLite/blob store + in-driver tracked-PID set (arm-and-wait
   by image name, follow children) over the existing `proc/thread/image` ring.
2. **Slice B (driver):** finish `RegInformer` + `FsInformer` with in-driver PID filter,
   pre/post pairing, rate limit, lease-based auto-unregister.
3. **Slice C:** Ob handle informer, stacks, remote-thread/injection heuristics,
   presets and `summary`.
4. **Slice D:** minifilter push channel (SI #20), PML export, WFP net, memory inference.

## 11. Risks

- Kernel bug = machine-wide BSOD (I/O-path callbacks). Mitigate: VM snapshots, Verifier, small slices.
- Event volume (FS bursts) vs ring size → loss. Mitigate: in-driver filter, per-class buckets, honest counters.
- PID reuse / races in "follow children". Mitigate: key on `(pid, create_time)`, register tracked set from the process-create callback *before* the child runs.
- ObRegisterCallbacks altitude / duplicate registration with `SelfProt.c`.
- Syscall tier: (e) is an unsupported kernel-data write that merely *survived* PatchGuard soaks on one build; any Windows update can break it → build allow-list + refuse-to-start checks + opt-in. (a) is unprototyped.
- Untrusted data in every field (paths, cmdlines, reg strings) → provenance flag, redaction, never auto-act.

## 12. Status / outcomes

- **Milestones.** M0-M7 are implemented: the orchestrator `trace_manage` tool and `sdk.trace`, the agent store and gRPC `Trace` service, the driver core (ABI 18, M1), and the hal_etw syscall source (M7b, ABI 19, driver 1.11). The instrumentation-callback source (M7a) is not implemented; it remains a read-only feasibility study. M8 (hardening, the `triage` preset, residue and soak tests) is not closed by this status.
- **M7 live check** on build 26200.9457 with VBS off:
  - The smoke check passes after the driver r14 fix; the agent's own pid now gets a counter block.
  - A 2-minute soak made about 601M syscalls with no bugcheck.
  - The measured cost is about +240 ns per syscall, system-wide, on every process while armed (measured on 26200.9457 with VBS off: +235 ns single-thread, +250 ns with 6 threads, for an untracked process; the unarmed baseline is about 163 ns per call). The start warning, the `status` cost field and the `TraceConfig` comments quote the same +240 ns figure.
  - The hot-path optimisation in the speed-optimised driver brought the cost down from +388 ns (single-thread) and +632 ns (6 threads) measured on the previous driver build.
  - Lease-expiry restore latency was measured at about 12-14 s on the previous driver build. The lease tick is now 250 ms; that latency has not been re-measured on the current driver.
- **Allow-list.** Build 26200.9457 is listed in `trace.syscall_build_allowlist` and passed the 2-minute soak and the spike soak. A longer PatchGuard soak is still recommended before wider use.
- **Open.** Only build 26200.9457 is supported. The feature stays experimental and lab-only.

