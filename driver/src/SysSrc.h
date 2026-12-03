/*
 * driver/src/SysSrc.h — proc_trace M7: syscall tier (source hal_etw).
 *
 * Internal header shared by SysSrcHal.c (arm/calibrate/hook/restore), SysDecode.c (staging ring,
 * decode thread, emission) and the Trace.c integration. The wire contract is comm/abi/trace.h
 * (section "proc_trace M7"). Docs: docs/plans/2026-12-01-proc-trace-contracts.md section 7.
 *
 * LOCK AND IRQL RULES (as implemented; HIGH-4):
 *   SysLock      KMUTEX (KeWaitForSingleObject). PASSIVE_LEVEL only. Held by arm (LEARN, and the COMMIT
 *                bookkeeping before and after its rundown wait), restore BEGIN and END, START acquire and
 *                unacquire, release, expire-arm, disarm, shutdown bookkeeping, and the table readers
 *                (stats, counters, config, ssnmap). Never taken by the hook, the decode path, or at
 *                DISPATCH. Lock order: SysLock -> Trace.c CtlLock (never the reverse).
 *                Legal under SysLock: PsCreateSystemThread (the decode thread is created under the lock,
 *                so no free path can miss it, F8); the decode join (ZwWaitForSingleObject; the decode path
 *                never takes SysLock); queueing a log line. Log lines are queued under a spin lock and
 *                written by PrySysLogFlush AFTER SysLock is released (PryLog does file I/O).
 *                The GAVEUP fallback of Trace.c's tracked-set read takes CtlLock at DISPATCH: legal (a
 *                bounded spin lock), and it is the only lock the hook takes.
 *   Outside SysLock: every rundown WAIT (a restore's or a commit's, up to PRY_SYS_DRAIN_LIMIT_MS, and the
 *                unbounded unload loop), the registry UBR read, the code-integrity query, RtlGetVersion,
 *                and PryLog. A restore is BEGIN (under SysLock: slot write-back, Busy set), WAIT (no lock),
 *                END (under SysLock: DISARMED or STUCK). Every other entry point waits for Busy to clear
 *                (PASSIVE poll, SysLock released between polls) before it reads or changes the state (F4).
 *
 * RUNDOWN, STUCK AND UNLOAD (MED-1, MED-2, F4):
 *   The per-CPU rundown counter is the barrier. The forwarder counts at ANY IRQL: the per-CPU cell is
 *   fixed at entry and the same cell is decremented at exit, so the sum stays exact even if the thread
 *   migrates. The hook work runs at DISPATCH_LEVEL only (the PMC path).
 *   KeIpiGenericCall orders the slot write-back for every CPU. It does NOT wait for a forwarder that is
 *   mid-call on another CPU (the IPI can interrupt DISPATCH-level code); the rundown counter does.
 *   A restore whose rundown is still non-zero after PRY_SYS_DRAIN_LIMIT_MS marks the subsystem STUCK: the
 *   slot is back, arms and STARTs are refused (STUCK, reason 18), and the memory is KEPT, because a hook
 *   call may still be running on another CPU. STUCK clears on a later drain that reads zero.
 *   DO NOT STOP THE SERVICE WHILE STUCK: the unload loop (outside SysLock) does not return, and frees
 *   nothing, until the rundown reads zero.
 *
 * COUNTER BLOCKS (F10, F14): a released block becomes DIRTY (not zeroed). A hook increments a block only
 *   after it reads the block LIVE for its own identity, and checks the identity again after the increment
 *   (undo on mismatch). DIRTY blocks are zeroed at the next START, under SysLock but NOT under CtlLock,
 *   and only when the rundown reads zero at that moment (PrySysBlocksRefill).
 */

#ifndef PRY_SYS_SRC_H
#define PRY_SYS_SRC_H

#include <ntifs.h>
#include <ntddk.h>
#include <ntimage.h>
#include "../../comm/pry_abi.h"

// Not declared by this SDK's ntddk.h (PryDriver.h declares it the same way: ULONG class).
NTKERNELAPI NTSTATUS ZwQuerySystemInformation(_In_ ULONG SystemInformationClass,
                                              _Out_writes_bytes_opt_(SystemInformationLength) PVOID SystemInformation,
                                              _In_ ULONG SystemInformationLength,
                                              _Out_opt_ PULONG ReturnLength);

// ---- Trace.c entry points this module uses (defined in Trace.c; declared here so the file compiles alone) ----
VOID PryLog(_In_ PCSTR Format, ...);
BOOLEAN PryTraceActive(VOID);
// Lock-free tracked-set read for the syscall hook. Returns the sessions in ClassAnyMask that track the
// process, the entry's counter block, and the per-session generations at the read (MED-5). IRQL <= DISPATCH.
BOOLEAN PryTraceSysTrackedMask(_In_ PEPROCESS Process, _In_ UINT32 ClassAnyMask,
                               _Out_ PUINT32 MaskOut, _Out_ PULONG BlockOut, _Out_writes_(PRY_TRACE_MAX_SESSIONS) UINT32* GenOut);
// Emit with the generations captured at the hook (MED-5) and the record's own create time (F2). A session
// whose generation changed since the capture receives nothing. *Accepted is TRUE only when a record was
// actually written (F13, L-6). PASSIVE callers only (the decode thread).
NTSTATUS PryTraceEmitStamped(UINT16 Class, UINT16 Op, UINT32 SessionMask, const UINT32* Gen,
                             UINT32 Pid, UINT32 Tid, UINT64 ProcCreateTime, INT32 Status, UINT32 Flags,
                             const VOID* Payload, UINT32 PayloadLen, PBOOLEAN Accepted);
VOID PryTraceSysAssignBlocks(VOID);                 // takes CtlLock: claim blocks for live entries that lack one
VOID PryTraceSysReleaseBlocks(VOID);                // takes CtlLock: release every block a live entry holds
// Arm lease: DeadlineMs (interrupt-time ms; 0 clears) and the arm generation it belongs to (L-1/L-2). Takes CtlLock.
VOID PryTraceSysSetArmDeadline(UINT64 DeadlineMs, ULONG ArmGen);

#define PRY_SYS_POOL_TAG      'SyrP'
#define PRY_SYS_BLOCK_NONE    0xFFFFFFFFu
#define PRY_SYS_MAX_CPUS      256
#define PRY_SYS_EVT_BYTES     216                   // sizeof(PRY_SYS_EVT), asserted below
#define PRY_SYS_DRAIN_STEP_MS 1
#define PRY_SYS_DRAIN_LIMIT_MS 10000                // a restore waits this long, then marks STUCK (MED-1); outside SysLock
#define PRY_SYS_DECODE_BUDGET_US 2000               // one decode pass drains for at most this long, then yields
#define PRY_SYS_DECODE_YIELD_MS 1                   // every pass yields this long (F3), even when entries remain
#define PRY_SYS_LOGQ_MAX      32
#define PRY_SYS_LEARN_OTHER_MAX 8                   // distinct non-calibration SSNs kept for the refusal log
// Block owner states (PRY_SYS_CNT_BLOCK.Owner): 0 clean and free, 1 being claimed, 2 live, 3 released and
// DIRTY (its counters are zeroed by PrySysBlocksRefill, after a rundown barrier, never under CtlLock: F14).
#define PRY_SYS_BLOCK_FREE    0
#define PRY_SYS_BLOCK_CLAIM   1
#define PRY_SYS_BLOCK_LIVE    2
#define PRY_SYS_BLOCK_DIRTY   3
// Session class bits the syscall source serves (SYSCALL records and OBJECT records).
#define PRY_SYS_CLASS_ANY     (PRY_TRACE_CLASS_BIT(PRY_TRC_SYSCALL) | PRY_TRACE_CLASS_BIT(PRY_TRC_OBJECT))

// Hook-facing counter table index for an SSN (see the ABI comment for the index space).
static __forceinline ULONG PrySysCntIndex(ULONG Ssn)
{
    if (Ssn & 0x1000u) {
        ULONG w = Ssn & 0x7FFu;
        return (w < PRY_SYS_W32_MAX) ? (1024u + w) : PRY_SYS_CNT_UNKNOWN;
    }
    return (Ssn < PRY_SYS_NT_MAX) ? Ssn : PRY_SYS_CNT_UNKNOWN;
}

// One rundown counter per CPU, on its own cache line (DECLSPEC_CACHEALIGN: before the speed review the
// array started at 40 mod 64, so one CPU's FilteredOut shared a line with the next CPU's Inflight).
//
// Cells 0..PRY_SYS_MAX_CPUS-1 belong to one CPU each. A forwarder that runs at exactly DISPATCH_LEVEL on a CPU
// below PRY_SYS_MAX_CPUS uses its CPU's cell: it cannot migrate, and nothing else on that CPU can run between
// the load and the store of an add (a DPC cannot preempt DISPATCH_LEVEL code, and every forwarder above
// DISPATCH_LEVEL uses the shared cell), so that CPU at DISPATCH_LEVEL is the only writer of the cell's
// statistics and increments them with plain adds (no lock prefix). Every other forwarder (any IRQL other than
// DISPATCH_LEVEL, e.g. the IRQL 13 context-switch path, or a CPU index past the table) uses the SHARED cell,
// whose fields are all updated with interlocked operations.
// Inflight, the rundown, is interlocked in every cell (F4): its proof does not change.
#pragma warning(push)
#pragma warning(disable: 4324)       // structure padded due to alignment specifier: intended
typedef struct DECLSPEC_CACHEALIGN _PRY_SYS_CPU {
    volatile LONG64 Inflight;        // rundown: forwarder bodies in progress (any IRQL; the cell is fixed at entry)
    LONG64          Calls;           // forwarder entries counted on this cell (statistic)
    LONG64          CallerMatch;     // SysCallEnter from the committed return address (statistic)
    LONG64          FilteredOut;     // SysCallEnter of a process outside every syscall set (statistic)
    UCHAR           Pad[32];
} PRY_SYS_CPU;
#pragma warning(pop)
C_ASSERT(sizeof(PRY_SYS_CPU) == 64);
#define PRY_SYS_CPU_SHARED    PRY_SYS_MAX_CPUS      // index of the shared (interlocked) cell
#define PRY_SYS_CPU_CELLS     (PRY_SYS_MAX_CPUS + 1)

// Per-process counter block, keyed by (Pid, CreateTime). The hook increments first and checks the
// identity afterwards; a mismatch undoes the increment (F10, L-9).
typedef struct _PRY_SYS_CNT_BLOCK {
    volatile LONG  Owner;            // PRY_SYS_BLOCK_*
    ULONG          Pid;
    UINT64         CreateTime;
    volatile LONG64 Total;
    volatile LONG64 Cnt[PRY_SYS_CNT_SLOTS];
} PRY_SYS_CNT_BLOCK;

// Staging entry (216 bytes). Written by the hook (Seq = -1 while writing, index+1 when published).
// Gen[] is the per-session generation captured with the tracked-set read (MED-5): the decode emits with it.
typedef struct _PRY_SYS_EVT {
    volatile LONG64 Seq;             // 0
    UINT64          Tsc;             // 8   captured at the hook (decode latency = now - Tsc)
    UINT32          Pid;             // 16  actor (process of the syscall)
    UINT32          Tid;             // 20  actor thread
    UINT64          ProcCreateTime;  // 24  identity of Pid at capture (F2: emitted with the record)
    UINT32          Ssn;             // 32  win32k: 0x1000 | index
    UINT32          Flags;           // 36  PRY_SYS_EF_* known at capture
    UINT64          UserRip;         // 40
    UINT64          UserRsp;         // 48
    UINT32          Mask;            // 56  sessions that track Pid with the class (captured)
    UINT32          Gen[PRY_TRACE_MAX_SESSIONS]; // 60..75
    UINT8           NArgs;           // 76
    UINT8           Policy;          // 77  PRY_SYS_POLICY_*
    UINT8           DecodeKind;      // 78
    UINT8           ObjectOp;        // 79
    UINT8           ObjectVerb;      // 80
    UINT8           Pad0[3];         // 81
    UINT32          Irql;            // 84
    UINT64          Args[PRY_SYS_ARGS_MAX]; // 88 .. 215 (entries beyond NArgs are zeroed at stage, F9)
} PRY_SYS_EVT;
C_ASSERT(sizeof(PRY_SYS_EVT) == 216);

// Learn record: one SysCallEnter of the calibration thread. Window holds the stack qwords from
// hit-3 (index 0) to hit+(LEARN_AFTER), and the top-relative trap-frame window below StackBase - 1536.
#define PRY_SYS_LEARN_BEFORE    3u
#define PRY_SYS_LEARN_AFTER     44u
#define PRY_SYS_LEARN_WIN       (PRY_SYS_LEARN_BEFORE + PRY_SYS_LEARN_AFTER)   // 47 qwords
#define PRY_SYS_LEARN_TOP       192u                                        // qwords below StackBase - 1536
#define PRY_SYS_LEARN_TOP_BYTES (PRY_SYS_LEARN_TOP * 8u)                    // RIP (~952 B) and RAX (~1264 B) fit

typedef struct _PRY_SYS_LEARN {
    UINT64 Ra;                        // return address of the PMC-reserve call
    LONG   Ssn;                       // SSN from the service-routine scan (-1 = scan miss)
    ULONG  Valid;                     // 1 = hit found and window captured
    UINT64 Win[PRY_SYS_LEARN_WIN];    // stack from hit-3
    UINT64 Top[PRY_SYS_LEARN_TOP];    // stack from StackBase - LEARN_TOP_BYTES upward (top-relative)
} PRY_SYS_LEARN;

// Pure analysis output (SysSrcHal.c). The harness calls PrySysAnalyzeLearn directly. Review round 4: the
// diagnostics fields below are what the refusal log and the STATS calibration counters report.
typedef struct _PRY_SYS_CALIB {
    BOOLEAN Ok;
    ULONG   Reason;                   // PRY_SYS_R_* when !Ok
    ULONG   Stage;
    ULONG64 CallerRa;
    LONG    ArgOff[5];
    ULONG   StackArgsContig;          // 1 when args 0..10 read back exactly from the 11-argument sample (F1)
    ULONG   ArgUnit;                  // F1: bytes per stack-argument unit the layout was proven with (PRY_SYS_ARG_UNIT)
    LONG    RipOff;                   // bytes below StackBase to the trap frame
    LONG    RaxOff;                   // qword offset of saved RAX relative to RIP
    // ---- diagnostics (round 4) ----
    ULONG   FailSub;                  // PRY_SYS_SUB_* of the first failed check (0 when Ok)
    ULONG   Samples;                  // MagicCount
    ULONG   QipUsable;                // stored NtQueryInformationProcess events with the calibration return address
    ULONG   CteUsable;                // stored NtCreateThreadEx events with the calibration return address
    ULONG   RaTotal;                  // stored QIP/CTE events considered for the return address
    ULONG   RaVotes;                  // events that share CallerRa
    ULONG   Matched;                  // samples matched by value to a stored QIP event (first event per sample)
    ULONG   Consistent;               // matched samples whose args sit at the winning offsets
    ULONG   Outliers;                 // matched-but-inconsistent samples plus duplicate events for a sample
    ULONG   Missing;                  // samples with no stored QIP event
    ULONG   ArgVotes[5];              // votes of the winning offset per argument
    ULONG   ArgTies[5];               // offsets that tie for the winning vote count (copies; first one taken)
    ULONG   ArgFailed;                // 1 + index of the argument whose offset was not found (0 = none)
    ULONG   TrapEvents;               // events considered for the trap frame and RAX (matched QIP + the CTE event)
    ULONG   TrapVotes;                // votes of the winning trap-frame position
    ULONG   RaxVotes;                 // votes of the winning RAX slot
    ULONG   CteCandidates;            // stored CTE events tried against the 11-argument magic
    ULONG   CteBadArg;                // first argument of the first CTE candidate that failed (0..10)
    UINT64  CteObs;                   // what that candidate holds in that argument's slot
    UINT64  CteExp;                   // the magic value expected there
} PRY_SYS_CALIB;

// Queued log line (written by PrySysLogFlush after SysLock is released). Up to 8 values per line (round 4).
typedef struct _PRY_SYS_LOGQ {
    PCSTR  Fmt;
    ULONG64 V[8];
} PRY_SYS_LOGQ;

typedef struct _PRY_SYS_DEC PRY_SYS_DEC;             // decode scratch (SysDecode.c)

// The whole subsystem state. One static instance (SysSrcHal.c). Cpu[] makes it cache-line aligned.
#pragma warning(push)
#pragma warning(disable: 4324)       // padding before Cpu[] (DECLSPEC_CACHEALIGN): intended
typedef struct _PRY_SYS {
    KMUTEX      Lock;                 // SysLock (PASSIVE only)
    volatile LONG State;              // PRY_SYS_STATE_*
    volatile LONG Refs;               // arm reference (1) + one per syscall session
    volatile LONG Busy;               // 1 while an unlocked phase runs (restore or commit WAIT); others wait (F4)
    ULONG       LastReason;           // last typed refusal
    ULONG       ArmSession;           // SessionId the arm was issued for
    ULONG       ArmGen;               // arm generation: bumped at LEARN and at COMMIT (L-1/L-2)
    volatile LONG HookLive;           // 1 while the forwarder may do work
    volatile LONG Mode;               // 0 none, 1 learn, 2 commit
    BOOLEAN     Stuck;                // a restore did not drain: memory kept, arms refused (MED-1)
    ULONG       CalibTid;             // learn: only this thread's SysCallEnter events are learned
    ULONG       CalibPid;
    ULONG       TscPerUs;             // TSC ticks per microsecond, calibrated once at LEARN (HIGH-2); 0 = unknown
    ULONG       ArgUnit;              // F1: stack-argument unit in use (PRY_SYS_ARG_UNIT after calibration)

    // installed slot
    PVOID volatile* Slot;
    PVOID       Orig;
    PVOID       Forwarder;
    ULONG64     SlotOffset;
    ULONG       OrigRva;
    ULONG64     NtBase, NtEnd;
    ULONG64     KiServiceVa;
    ULONG       KiServiceRva;
    ULONG       NtCount, W32Count;
    ULONG64     W32Base;              // win32k shadow table base (HIGH-3)
    ULONG64     W32Lo, W32Hi;         // target range of the win32k routines (built with the SSDT)
    UCHAR       NtArgBytes[PRY_SYS_NT_MAX];
    UCHAR       W32ArgBytes[PRY_SYS_W32_MAX];
    ULONG       TableVersion;

    // committed facts (commit stage)
    PRY_SYS_CALIB Calib;
    ULONG       Build, Ubr;           // Ubr: the value the registry reported (L-11)
    ULONG       HookId, HeaderA, HeaderB;
    ULONG       SsnCreateThreadEx;

    // learn storage (NonPaged, phase 1 .. commit or disarm). LearnCount = stored QIP/CreateThreadEx events.
    PRY_SYS_LEARN* Learn;
    volatile LONG LearnCount;
    ULONG       SsnQip;               // LEARN: the SSN the window stores (with SsnCreateThreadEx); other SSNs do not take a slot
    // per-window learn counters (reset at LEARN; written only by the calibration thread's hook, read at COMMIT under SysLock)
    volatile LONG WinSeen;            // calibration-thread SysCallEnter events that passed the HookId check
    volatile LONG WinScanMiss;        // ...whose stack scan found no service routine
    volatile LONG WinOther;           // ...of an SSN the window does not store
    volatile LONG WinHookMiss;        // calibration-thread events whose ETW record was unreadable or had another HookId
    volatile LONG WinOverflow;        // QIP/CreateThreadEx events dropped because the window was full
    ULONG       WinOtherSsn[PRY_SYS_LEARN_OTHER_MAX];
    ULONG       WinOtherCnt[PRY_SYS_LEARN_OTHER_MAX];
    ULONG       WinOtherDistinct;
    // calibration facts of the last COMMIT (STATS: CalibFailSub, CalibMatched, CalibOutliers)
    ULONG       CalibFailSub, CalibMatched, CalibOutliers;

    // policy tables (SYSCALL_CONFIG). Byte writes under SysLock; hook reads lock-free.
    UCHAR       Policy[PRY_SYS_CNT_SLOTS];
    UCHAR       DecodeKind[PRY_SYS_CNT_SLOTS];
    UCHAR       ObjectOp[PRY_SYS_CNT_SLOTS];
    UCHAR       ObjectVerb[PRY_SYS_CNT_SLOTS];
    ULONG       PolicyStore;

    // counters (PRY_SYS_CPU_CELLS: one per CPU and the shared cell; see PRY_SYS_CPU)
    PRY_SYS_CPU Cpu[PRY_SYS_CPU_CELLS];
    PRY_SYS_CNT_BLOCK* Blocks;        // PRY_SYS_BLOCKS entries, NonPaged
    volatile LONG BlocksWanted;       // 1 while a syscall reference is held (Trace.c reads it)
    volatile LONG64 StatStored, StatEmitted, StatCounted, StatKmode, StatRingDropped, StatToctou,
                    StatDecoded, StatOtherHookIds, StatScanMiss, StatBlockOverflow, StatBlockStale,
                    StatLearn, StatRaRejected, StatDecodeYields;

    // staging ring
    PRY_SYS_EVT* Stage;
    volatile LONG64 StageHead;        // producers: InterlockedIncrement64
    LONG64      StageTail;            // consumer only (decode thread)

    // decode thread (SysDecode.c). The handle is kept even if the object reference fails (L-4).
    HANDLE      DecodeHandle;
    KEVENT      DecodeWake;
    volatile LONG DecodeStop;
    PRY_SYS_DEC* DecBuf;              // per-thread decode scratch, reused by every pass
    UCHAR*      PayloadBuf;           // per-thread payload buffer
    PRY_SYS_EVT* CopyBuf;             // per-thread copy of one staged entry

    // queued log lines
    PRY_SYS_LOGQ LogQ[PRY_SYS_LOGQ_MAX];
    ULONG       LogN;
    ULONG       LogDropped;           // lines dropped because the queue was full (reported at the next flush)
} PRY_SYS;
#pragma warning(pop)

extern PRY_SYS g_PrySys;

// ---- SysSrcHal.c ----
VOID     PrySysInit(VOID);                         // PASSIVE; no allocation; cannot fail
VOID     PrySysShutdown(VOID);                     // PASSIVE; forces restore, waits (unbounded, outside SysLock), frees
NTSTATUS PrySysAcquire(_In_ UINT32 SessionId, _Out_ PBOOLEAN Converted);  // PASSIVE; START of a SYSCALL/OBJECT session
VOID     PrySysUnacquire(_In_ BOOLEAN Converted); // PASSIVE; START gives its reference back (ring retry / unpublished) without tearing down the arm (F12)
VOID     PrySysRelease(VOID);                      // PASSIVE; STOP/rollback/owed session release
VOID     PrySysReleaseOwedFromWorkRoutine(VOID);   // PASSIVE; the lease work routine's release of a session reference
VOID     PrySysExpireArm(_In_ ULONG ArmGen);       // PASSIVE; the arm lease of ArmGen expired (no-op for a stale generation)
VOID     PrySysNoteRefusal(_In_ ULONG Reason);     // records the typed reason of a refused START (any IRQL)
BOOLEAN  PrySysIsStuck(VOID);                      // DISPATCH-safe: TRUE while a restore is STUCK (MED-1)
VOID     PrySysLogFlush(VOID);                     // PASSIVE, no SysLock held: writes the queued log lines
UINT32   PrySysSupportedClassBits(VOID);          // DISPATCH-safe: SYSCALL|OBJECT when PENDING or HELD and not busy or STUCK
BOOLEAN  PrySysBlocksWanted(VOID);                // DISPATCH-safe
ULONG    PrySysBlockClaim(_In_ UINT32 Pid, _In_ UINT64 CreateTime);   // DISPATCH-safe; PRY_SYS_BLOCK_NONE on none
VOID     PrySysBlockRelease(_In_ ULONG Block);     // DISPATCH-safe: the block becomes DIRTY until a refill zeroes it

NTSTATUS PrySysCtlArm(_In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_ARM_OUT* Out);
NTSTATUS PrySysCtlDisarm(_In_ const PRY_SYS_DISARM_IN* In, _Out_ PRY_SYS_DISARM_OUT* Out);
VOID     PrySysCtlStats(_Out_ PRY_SYS_STATS_OUT* Out);
NTSTATUS PrySysCtlCounters(_In_ const PRY_SYS_COUNTERS_IN* In, _Out_ PRY_SYS_COUNTERS_OUT* Out);
NTSTATUS PrySysCtlConfig(_In_ const PRY_SYS_CONFIG_IN* In, _Out_ PRY_SYS_CONFIG_OUT* Out);
NTSTATUS PrySysCtlSsnMap(_In_ const PRY_SYS_SSNMAP_IN* In, _Out_ PRY_SYS_SSNMAP_OUT* Out);

// Pure analysis (SysSrcHal.c): no kernel calls, so the host harness exercises them directly.
NTSTATUS PrySysAnalyzeLearn(_In_ const PRY_SYS_LEARN* Learn, _In_ ULONG Count,
                            _In_ const PRY_SYS_ARM_IN* In, _Out_ PRY_SYS_CALIB* Out);
// PrySysRefuseChecks: the first failing refusal in checklist order, or PRY_SYS_R_OK.
// RegUbr is the UBR read from HKLM at PASSIVE (L-11); VbsRunning is the agent's flag (MED-6).
ULONG    PrySysRefuseChecks(_In_ ULONG Build, _In_ ULONG AgentUbr, _In_ ULONG RegUbr, _In_ BOOLEAN HvciOn,
                            _In_ BOOLEAN VbsRunning, _In_ BOOLEAN KdOn, _In_ ULONG Flags, _In_ ULONG SlotOffset,
                            _In_ ULONG TableVersion, _In_ ULONG TableVersionExpected, _In_ BOOLEAN LoggerOk);

// ---- SysDecode.c ----
NTSTATUS PrySysStageAlloc(VOID);                   // PASSIVE; allocates the staging ring
VOID     PrySysStageFree(VOID);                    // PASSIVE; after the decode thread is joined and the rundown drained
VOID     PrySysStageEvent(_In_ UINT32 Pid, _In_ UINT32 Tid, _In_ UINT64 ProcCreateTime, _In_ ULONG Ssn,
                          _In_ ULONG Flags, _In_ UINT64 UserRip, _In_ UINT64 UserRsp, _In_ UINT32 Mask,
                          _In_reads_(PRY_TRACE_MAX_SESSIONS) const UINT32* Gen, _In_ UINT8 NArgs,
                          _In_reads_(NArgs) const UINT64* Args, _In_ UCHAR Policy, _In_ UCHAR DecodeKind,
                          _In_ UCHAR ObjectOp, _In_ UCHAR ObjectVerb, _In_ UCHAR Irql);
NTSTATUS PrySysDecodeStart(VOID);                  // PASSIVE; allocates scratch, creates the thread (under SysLock is legal)
VOID     PrySysDecodeStopAndJoin(VOID);            // PASSIVE; drains to empty, joins (keeps the handle), frees scratch
BOOLEAN  PrySysDecodeDrain(_In_ ULONG BudgetUs);   // PASSIVE; drains until empty or the budget; TRUE = more pending
BOOLEAN  PrySysDecodePass(VOID);                   // PASSIVE; one thread pass: drain for the budget, then yield (F3)
VOID     PrySysDecodeOnce(VOID);                   // PASSIVE; drains until empty (tests and the thread's final pass)

#endif // PRY_SYS_SRC_H
