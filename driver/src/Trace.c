// UNVERIFIED ASSUMPTIONS (proc_trace M1). The live tester must check each one on
// the target before trusting M1 output. Each entry says what the driver does if
// the assumption is wrong. None of them has been run on a real target yet.
//
//  A1. PsGetProcessSessionId and PsGetProcessInheritedFromUniqueProcessId are
//      exported by ntoskrnl on build 26200. PryTraceInit resolves both with
//      MmGetSystemRoutineAddress. Fallback when missing: the pointer stays NULL
//      and the value is 0. That means SessionOfProc = 0 in PROC create and META
//      adopted payloads, and ParentPid = 0 for TRACE_ADD_PID and explicit-pid
//      entries. Check: a PROC create record for an interactive process shows
//      SessionOfProc = 1, and an ADD_PID entry shows its real parent pid.
//  A2. A drive-letter glob is expanded through the symbolic link \GLOBAL??\X:
//      (PryTrcDriveToNt, called only by START). Fallback when the open or the
//      query fails: START returns that NTSTATUS and creates no session, with no
//      state change. Use the NT form \Device\HarddiskVolumeN\... in the glob
//      instead. Check: START with "C:\Windows\*\notepad.exe" must succeed on the
//      target.
//  A3. The UNICODE_STRING returned by SeLocateProcessImageName is pool memory
//      that ExFreePool releases (PryTrcAdoptExisting and PryTrcAddPid). Fallback
//      when SeLocate itself fails: the image is unknown. MATCH_EXISTING then
//      cannot match that process by glob (follow-children can still adopt it),
//      and ADD_PID emits META adopted with no image. A wrong free contract would
//      be pool corruption, and there is no runtime fallback for that. Check:
//      START with MATCH_EXISTING under Driver Verifier pool checking, no bugcheck.

#include "Trace.h"
#include "FsPayload.h"
#include "SysSrc.h"

#include <intrin.h>

// proc_trace M1: tracked set, trace ring, session table, lease timer and the
// informer table.
//
// LOCKING AND IRQL (the rules every function below relies on)
//   PryTrcCtlLock  KSPIN_LOCK, DISPATCH_LEVEL. Guards the session table (bits,
//                  generations, informer holdings) and EVERY write to the
//                  tracked set. Order: CtlLock -> Ring.Lock, never reversed.
//                  Held only for bounded work: table probes, seqlock writes and,
//                  for the termination records only (PryTrcEndSessionPassive and
//                  the lease DPC), one bounded ring copy. Never held across a
//                  process lookup, an allocation, a SeLocate* call, an informer
//                  callback or a wait.
//   Tracked set    open addressing keyed by pid, one live entry per pid (the
//                  entry's CreateTime names the process; a mismatch means the
//                  entry is stale). READERS ARE LOCK-FREE: a seqlock
//                  (PryTrcSeq, odd while a writer is inside) validates a slot
//                  copy; readers retry on change. Writers bump the seqlock with
//                  interlocked increments (full fences) around their stores, and
//                  only ever run under CtlLock. Probing is bounded
//                  (PRY_TRC_PROBE_MAX). A full window drops the new entry, counts
//                  it and writes a rate-limited META gap (L7). Slots never move;
//                  TOMB slots are reused by inserts, and when the live count
//                  reaches zero every TOMB goes back to EMPTY (L6).
//                  A lock-free read that gives up after PRY_TRC_READ_RETRY_MAX
//                  passes is answered under CtlLock instead (PryTrcSnapshotPid,
//                  MEDIUM-1) and counted in STATS.LockedFallbacks.
//   Generations    PRY_TRC_SESSION.Gen is bumped by every START publish, under
//                  CtlLock, before the session bit is set. A hook copies the
//                  active sessions and their generations into a PRY_TRC_STAMP
//                  before it reads the tracked set. PryTrcEmitRecords (under
//                  Ring.Lock) and PryTrcValidLocked (under CtlLock) drop every
//                  bit whose generation changed, so a reused slot never receives
//                  a previous generation's records (LOW-1).
//   Ring           ONE NonPaged byte ring of variable-length records, guarded by
//                  Ring.Lock (DISPATCH). Emit copies bounded records; READ copies
//                  out in chunks so producers are never stalled for long.
//                  Overwrite-oldest, with loss accounting that becomes a META gap
//                  record on the next READ.
//   Hook protocol  PryTrcEnter/PryTrcLeave bracket every hook body. Shutdown sets
//                  ActiveMask to 0 and then waits for PryTrcInFlight to drain
//                  before freeing ring or table.
//   Lease          KTIMER + DPC, period 1 s, DISPATCH. The DPC writes the
//                  lease_expired records while the expired sessions are still
//                  active, clears their bits and queues the work item (PASSIVE)
//                  that releases their references. Expiry keeps a non-empty ring
//                  readable for PRY_TRC_KEEP_CAP_MS (C3, 60 s) and then frees it.
//   Work items     IoAllocateWorkItem(PryDeviceObject) per request, and only in the
//                  lease DPC (LOW-2, A3). The DPC allocates one when PryTrcWorkQueued
//                  goes 0 -> 1, PryTrcClosing is clear and owed counts exist; it counts
//                  the item in PryTrcWorkOutstanding and queues it. A failed allocation
//                  leaves the owed counts pending. The lease timer is not cancelled while
//                  owed counts are pending (PryTrcMaybeCancelTimerLocked), so the next
//                  tick retries the allocation. The routine takes the owed counts and
//                  clears PryTrcWorkQueued in ONE
//                  CtlLock section, so a DPC that adds owed counts either precedes that
//                  section (the routine sees them) or follows it (the DPC sees the flag
//                  clear and queues again). The routine never queues anything. It frees
//                  its own item (IoFreeWorkItem) and then decrements PryTrcWorkOutstanding
//                  as its last statement. Shutdown sets PryTrcClosing, then waits (10 ms
//                  steps) until PryTrcWorkOutstanding and PryTrcInFlight are zero. A 5 ms
//                  delay follows as a best-effort allowance for the I/O worker's return
//                  path after the routine's last statement. It is not a barrier: that path's
//                  timing was not verified for every load route, and the delay does not
//                  guarantee it has finished. The delay touches no driver state.
//
// REFERENCE ACCOUNTING (notify and informer classes: one release per acquire)
//   Acquire  START takes PryNotifyTraceAcquire once and PryTraceInformerAcquire
//            once per informer class it requests (the 0 -> 1 edge calls Enable),
//            both before the session is published. A START that fails before
//            publish releases exactly what it acquired.
//   Hold     A published session holds one notify reference and one reference per
//            class in PRY_TRC_SESSION.InformerMask until its bit is cleared.
//   Release  Whoever clears the bit owns the release. PryTrcEndSessionPassive
//            returns TRUE for exactly one caller, and it takes the session's
//            holdings out under CtlLock in the same step:
//              STOP and START rollback release the holdings directly;
//              the lease DPC adds one to PryTrcOwed[0] (notify) and one to
//              PryTrcOwed[1+slot] per informer class of each expired session;
//              the work item releases the owed counts (PASSIVE);
//              shutdown releases the owed counts plus the holdings of every
//              session active at its step 1, after the work item is idle.
//   Proof    A holding is created once (acquire, before publish). It is either
//            (a) never published (failed START: released by START), or (b) moved
//            out of its session by the single caller whose bit clear succeeded
//            (STOP, rollback, the DPC, shutdown step 1), or (c) moved into
//            PryTrcOwed by the DPC under CtlLock and consumed exactly once by the
//            work item or shutdown step 5 (InterlockedExchange to zero). Expired
//            sessions cannot reach (b) again, because the DPC and shutdown step 1
//            clear the bit before they read the holdings, and the holdings field
//            is zeroed in the same critical section.
//
// IRQL of the entry points: the process-create / process-exit / thread / image
// hooks are Ps notify routines. They are designed to run at PASSIVE_LEVEL, so
// they may call PsLookupProcessByProcessId, SeLocateProcessImageName and
// FsRtlIsNameInExpression. They never allocate pool and never log. Every hook
// checks KeGetCurrentIrql() first: above APC_LEVEL it returns at once and counts
// the call in PryTrcIrqlSkips (STATS.IrqlSkips), so a wrong IRQL assumption shows
// up as counted skips, not as illegal calls. PryTraceEmit and
// PryTraceIsTrackedProcess take the same guard at DISPATCH_LEVEL (L1): they take
// spinlocks, so above DISPATCH they count the call and return. PryTraceActive and
// PryTraceAppendStr are safe at any IRQL (PryTraceAppendStr's source must be
// non-paged when called above PASSIVE). PryTraceIsTrackedPid resolves the pid with
// PsLookupProcessByProcessId, checks the IRQL the same way, and is IRQL <=
// APC_LEVEL. Control entry points run at PASSIVE_LEVEL (IOCTL context).
//
// Payload buffers: the PROC create hook takes its ~5.2 KB payload buffer from a
// small pool (PryTrcPool, PRY_TRC_POOL_SLOTS slots, claimed with an atomic bit
// test-and-set; allocated at the first START, freed at shutdown). Nothing large
// lives on the kernel stack. The IOCTL-side emitters (ADD_PID, MATCH_EXISTING)
// allocate one buffer per call with PryAlloc (tag 'DyrP') and free it on every
// exit path. The image hook keeps a 1,066-byte stack buffer (small by design).

// ---------------------------------------------------------------- constants

#define PRY_TRC_HDR_BYTES        ((UINT32)sizeof(PRY_TRACE_REC))
#define PRY_TRC_ALIGN8(x)        (((x) + 7u) & ~7u)
#define PRY_TRC_REC_MAX          PRY_TRC_ALIGN8(PRY_TRC_HDR_BYTES + PRY_TRACE_MAX_PAYLOAD)
#define PRY_TRC_GAP_REC_SIZE     PRY_TRC_ALIGN8(PRY_TRC_HDR_BYTES + (UINT32)sizeof(PRY_TRACE_GAP_PAYLOAD))
#define PRY_TRC_SLOTS            4096u
#define PRY_TRC_SLOT_SHIFT       20u     // 32 - log2(PRY_TRC_SLOTS)
// L5: MATCH_EXISTING iterates to a fixpoint. A chain of N unadopted ancestors needs about N
// passes, so the bound is the table capacity: no chain of live processes can need more.
#define PRY_TRC_MATCH_PASSES_MAX PRY_TRC_SLOTS
// L7: a tracked-set drop writes a META gap on the first drop and then once per this many.
#define PRY_TRC_GAP_EVERY        64u
#define PRY_TRC_PROBE_MAX        64u
#define PRY_TRC_READ_RETRY_MAX   64u
#define PRY_TRC_READ_CHUNK       (64u * 1024u)
// Lease tick. An expired lease is seen at most one tick after its deadline: 250 ms (was 1000 ms) bounds the
// expiry-to-restore delay of the hal_etw slot to the lease plus 250 ms plus the work item (speed review).
#define PRY_TRC_TICK_MS          250u
// C3: a ring kept after the last session ended is freed by the lease timer if it is not
// drained within this time (its pending records are then discarded and counted as a gap).
#define PRY_TRC_KEEP_CAP_MS      60000u
// A2: while START is still adopting processes the lease is provisional: the deadline is at
// least this far away, so the lease DPC cannot disarm a session mid-START. The real lease
// (LeaseMs from the end of the adoption phases) is set under CtlLock before START succeeds.
#define PRY_TRC_PROVISIONAL_MS   10000u
// A7: how many times START re-allocates a kept ring that the lease DPC freed mid-START.
#define PRY_TRC_START_RING_RETRIES 3u
// B2: the driver's record bound must match the ABI constant the agent sizes buffers with.
C_ASSERT(PRY_TRC_REC_MAX == PRY_TRACE_REC_MAX_BYTES);
#define PRY_TRC_GLOB_CHARS       320u    // resolved glob storage (device-path expansion)
#define PRY_TRC_ALL_SESSIONS     ((1u << PRY_TRACE_MAX_SESSIONS) - 1u)
// Classes the process/thread/image hooks produce. META is always accepted; the
// informer classes join PryTraceSupportedMask when their descriptor is Implemented.
#define PRY_TRC_SUPPORTED        (PRY_TRACE_CLASS_BIT(PRY_TRC_PROC) | PRY_TRACE_CLASS_BIT(PRY_TRC_THREAD) | \
                                  PRY_TRACE_CLASS_BIT(PRY_TRC_IMAGE))
#define PRY_TRC_META_BIT         PRY_TRACE_CLASS_BIT(PRY_TRC_META)
#define PRY_TRC_START_FLAGS      (PRY_TRACE_F_FOLLOW_CHILDREN | PRY_TRACE_F_MATCH_EXISTING | PRY_TRACE_F_STACKS)
// Informer slots: slot = class - PRY_TRC_FILE (FILE 4, REG 5, HANDLE 6, OBJECT 7).
#define PRY_TRC_INF_CLASS(s)     (PRY_TRC_FILE + (s))
#define PRY_TRC_INF_BIT(s)       PRY_TRACE_CLASS_BIT(PRY_TRC_INF_CLASS(s))
// PryTrcOwed kinds: [0] notify reference, [1 + slot] informer reference.
#define PRY_TRC_OWED_KINDS       (3u + PRY_TRACE_INFORMER_SLOTS)
// M7: owed kind of a syscall session's reference (index 1 + PRY_TRACE_INFORMER_SLOTS), and owed kind of
// an expired arm (2 + slots). They are separate: a PENDING arm that a START converts to a session
// reference in the meantime must not be restored by the arm's expiry (PrySysExpireArm checks the state).
#define PRY_TRC_OWED_SYS         (1u + PRY_TRACE_INFORMER_SLOTS)
#define PRY_TRC_OWED_ARM         (2u + PRY_TRACE_INFORMER_SLOTS)

// Slot states and the internal reason for self-excluded processes.
#define PRY_TRC_SLOT_EMPTY       0u
#define PRY_TRC_SLOT_LIVE        1u
#define PRY_TRC_SLOT_TOMB        2u
#define PRY_TRC_REASON_SELF      4u      // never reported; entry carries Mask = 0

// Lock-free lookup results.
#define PRY_TRC_LK_ABSENT        0
#define PRY_TRC_LK_FOUND         1
#define PRY_TRC_LK_GAVEUP        2

// Ring filler class: written at the wrap point, never returned by READ.
#define PRY_TRC_FILLER_CLASS     0u

// Payload pool for PROC create records. The create hook claims one slot
// (PryTrcPoolClaim), so the callback neither allocates pool memory nor keeps the
// payload on the stack.
// A1: 32 slots (the claim bitmap is a 32-bit LONG). One NonPaged allocation: 32 x PRY_TRC_POOL_STRIDE.
#define PRY_TRC_POOL_SLOTS       32u
#define PRY_TRC_POOL_STRIDE      ((PRY_TRACE_MAX_PAYLOAD + 15u) & ~15u)

// ---------------------------------------------------------------- types

typedef struct _PRY_TRC_SLOT {
    volatile UINT32 State;
    volatile UINT32 Pid;
    volatile UINT64 CreateTime;
    volatile UINT32 Mask;          // bit i = SessionId i+1; 0 only for SELF markers
    volatile UINT32 Reason;        // PRY_TRACE_TRK_* or PRY_TRC_REASON_SELF
    volatile UINT32 ParentPid;
    volatile UINT32 SysBlk;        // M7: syscall counter block of this entry (PRY_SYS_BLOCK_NONE when none)
} PRY_TRC_SLOT;
C_ASSERT(sizeof(PRY_TRC_SLOT) == 32);

// Lock-free copy of one slot (what a reader gets after a clean seqlock pass).
typedef struct _PRY_TRC_SNAP {
    UINT64 CreateTime;
    UINT32 Mask;
    UINT32 Reason;
    UINT32 ParentPid;
    UINT32 SysBlk;
} PRY_TRC_SNAP;

// The session bits a hook may act on, with the generation each carried when the
// stamp was taken (LOW-1). Taken before the tracked set is read; checked at emit.
typedef struct _PRY_TRC_STAMP {
    UINT32 Mask;
    UINT32 Gen[PRY_TRACE_MAX_SESSIONS];
} PRY_TRC_STAMP;

// A4: per-entry image-name cache for MATCH_EXISTING: one slot per entry of the snapshot, kept for
// the whole walk (all passes) and freed by it. A name is located once per process identity
// (State 1 with Ct), so the walk costs one SeLocateProcessImageName per process, not per pass.
typedef struct _PRY_TRC_IMG {
    UINT64 Ct;              // create time the slot was located for
    PUNICODE_STRING Img;    // pool memory from SeLocateProcessImageName (State 1 only)
    UINT32 State;           // 0 unknown, 1 located with a name, 2 located without one
} PRY_TRC_IMG;

// Layout (speed review 2026-12-02): the syscall hook reads Gen (PryTrcStampRead) and ClassMask
// (PryTraceSysTrackedMask) on every syscall of the machine. They sit on the session's first cache line;
// the per-record counters (EventsEmitted, EventsFiltered) start a line of their own, and the struct is
// cache-line aligned, so a busy session's record writes do not evict the hook's reads. Before, Gen shared
// a line with both counters.
#pragma warning(push)
#pragma warning(disable: 4324)            // padded to the alignment: intended
typedef struct DECLSPEC_CACHEALIGN _PRY_TRC_SESSION {
    UINT32 ClassMask;              // PRY_TRACE_CLASS_BIT(c) & PryTraceSupportedMask (valid while active)
    volatile UINT32 Gen;           // CtlLock write at START publish (LOW-1)
    UINT32 Flags;                  // PRY_TRACE_F_*
    UINT32 LeaseMs;
    UINT64 DeadlineMs;             // interrupt-time ms; CtlLock
    UINT32 GlobCount;
    BOOLEAN GlobIsPath[PRY_TRACE_MAX_GLOBS];
    UINT32 TrackedCount;           // CtlLock: live entries carrying this session's bit
    UINT32 InformerMask;           // CtlLock: informer class bits whose reference this session holds
    UINT32 SysHold;                // M7: 1 while this session holds the syscall reference (CtlLock)
    DECLSPEC_CACHEALIGN UINT64 EventsEmitted;   // Ring.Lock (per record: its own cache line)
    UINT64 EventsFiltered;         // InterlockedIncrement64
    UNICODE_STRING Glob[PRY_TRACE_MAX_GLOBS];
    WCHAR GlobBuf[PRY_TRACE_MAX_GLOBS][PRY_TRC_GLOB_CHARS];
} PRY_TRC_SESSION;
#pragma warning(pop)
C_ASSERT(FIELD_OFFSET(PRY_TRC_SESSION, Gen) < SYSTEM_CACHE_ALIGNMENT_SIZE);
C_ASSERT(FIELD_OFFSET(PRY_TRC_SESSION, EventsEmitted) % SYSTEM_CACHE_ALIGNMENT_SIZE == 0);
C_ASSERT(sizeof(PRY_TRC_SESSION) % SYSTEM_CACHE_ALIGNMENT_SIZE == 0);

typedef struct _PRY_TRC_RING {
    KSPIN_LOCK Lock;
    PUCHAR Buf;                    // NULL = not allocated (every access checks it under Lock)
    UINT32 Bytes;                  // capacity, multiple of 8
    UINT64 HeadV;                  // virtual write position (monotonic); phys = HeadV % Bytes
    UINT64 TailV;                  // virtual oldest position; HeadV - TailV <= Bytes
    UINT64 Records;                // live non-filler records between TailV and HeadV
    UINT64 NextSeq;                // last Seq issued (first record gets 1)
    UINT64 DroppedRecords;         // cumulative
    UINT64 DroppedBytes;
    BOOLEAN GapPending;            // losses since the last READ, not yet reported
    UINT64 GapRecords;
    UINT64 GapBytes;
    UINT64 GapFirstSeq;
    UINT64 GapLastSeq;
    BOOLEAN KeepAfterStop;         // last session ended with records kept for READ
} PRY_TRC_RING;

typedef ULONG  (*PRY_TRC_SESSION_ID_FN)(_In_ PEPROCESS Process);
typedef HANDLE (*PRY_TRC_INHERITED_PPID_FN)(_In_ PEPROCESS Process);

// ---------------------------------------------------------------- state

static KSPIN_LOCK PryTrcCtlLock;
static PRY_TRC_RING PryTrcRing;
static PRY_TRC_SESSION PryTrcSessions[PRY_TRACE_MAX_SESSIONS];
static volatile LONG PryTrcActiveMask;     // bit i = session i+1 active
// Hooks currently inside. Every PryTrcEnter/Leave (notify callbacks, informer callbacks, emits) writes it
// with an interlocked op, while the syscall hook reads ActiveMask, Seq, Table and Live on every syscall of the
// machine: the counter gets a cache line of its own so those writes do not evict the read set (speed review).
#pragma warning(push)
#pragma warning(disable: 4324)            // padded to the alignment: intended
typedef struct DECLSPEC_CACHEALIGN _PRY_TRC_INFLIGHT_LINE {
    volatile LONG Count;
} PRY_TRC_INFLIGHT_LINE;
#pragma warning(pop)
C_ASSERT(sizeof(PRY_TRC_INFLIGHT_LINE) == SYSTEM_CACHE_ALIGNMENT_SIZE);
static PRY_TRC_INFLIGHT_LINE PryTrcInFlightLine;
#define PryTrcInFlight (PryTrcInFlightLine.Count)
static volatile LONG PryTrcSeq;            // tracked-set seqlock
static PRY_TRC_SLOT* PryTrcTable;          // NonPaged, first START .. shutdown
static volatile LONG PryTrcLive;           // LIVE slots
static volatile LONG PryTrcTombsDirty;     // L6: a slot became TOMB since the table was last reset to EMPTY
static volatile LONG PryTrcTrackedDropped; // process matches dropped by a full window
static volatile LONG64 PryTrcLockedFallbacks; // MEDIUM-1: lock-free reads answered under CtlLock
static KTIMER PryTrcTimer;
static KDPC PryTrcDpc;
static volatile LONG PryTrcWorkQueued;     // 1 while a routine is responsible for owed counts (set by the DPC, cleared under CtlLock by the routine)
static volatile LONG PryTrcWorkOutstanding; // A3: work items queued or running (DPC increments, routine decrements last)
static volatile LONG PryTrcClosing;        // M4: set by shutdown under CtlLock; no further queueing, routine stops
static volatile LONG PryTrcUnloadingFlag; // B3: set by shutdown at its first step (PryTraceUnloading)
static volatile LONG PryTrcOwed[PRY_TRC_OWED_KINDS]; // references owed by expired sessions (see REFERENCE ACCOUNTING)
static volatile LONG64 PryTrcIrqlSkips;    // hook calls skipped above APC_LEVEL (STATS.IrqlSkips)
static PUCHAR PryTrcPool;                  // PRY_TRC_POOL_SLOTS payload buffers: first START .. shutdown
static volatile LONG PryTrcPoolBusy;       // bit i set = pool slot i is claimed
static UINT64 PryTrcKeepSinceMs;           // C3: when the ring was last kept with no session left (interrupt ms)
static UINT64 PryTrcSysArmDeadlineMs;      // M7: lease of a PENDING/LEARNING syscall arm (0 = none); CtlLock
static ULONG  PryTrcSysArmGen;            // M7: generation of that lease (L-1/L-2); CtlLock
static ULONG  PryTrcSysArmOwedGen;        // M7: generation of the expired lease whose owed count is pending; CtlLock
static PRY_TRC_SESSION_ID_FN PryTrcSessionIdFn;
static PRY_TRC_INHERITED_PPID_FN PryTrcInheritedPpidFn;

// Informers (Part 2). The table is written only by PryTraceInit (and by the test
// harness before any session exists); the refcounts only under PryTrcInfMutex.
const PRY_TRACE_INFORMER* PryTraceInformers[PRY_TRACE_INFORMER_SLOTS];
static KMUTEX PryTrcInfMutex;              // PASSIVE; serialises Enable/Disable and the refcounts
static LONG PryTraceInformerRefs[PRY_TRACE_INFORMER_SLOTS];
static UINT32 PryTraceSupportedMask;       // PROC|THREAD|IMAGE|META + implemented informer classes

// ---------------------------------------------------------------- basics

static __forceinline UINT64 PryTrcNowMs(VOID)
{
    return KeQueryInterruptTime() / 10000ULL;
}

static __forceinline UINT32 PryTrcHash(_In_ UINT32 Pid)
{
    return ((Pid >> 2) * 0x9E3779B1u) >> PRY_TRC_SLOT_SHIFT;
}

// Seqlock bracket. Call only under CtlLock. Interlocked ops are full fences
// on x64 (the only target), so the plain stores between them stay ordered.
static __forceinline VOID PryTrcSeqWriteBegin(VOID)
{
    InterlockedIncrement(&PryTrcSeq);
}

static __forceinline VOID PryTrcSeqWriteEnd(VOID)
{
    InterlockedIncrement(&PryTrcSeq);
}

// Hook entry protocol. The fast path reads ActiveMask without writing shared
// state. The slow path counts itself in, then re-checks: shutdown clears
// ActiveMask before it waits for InFlight, so either it sees this count or
// this re-check sees the cleared mask. IRQL: any.
static BOOLEAN PryTrcEnter(VOID)
{
    if (PryTrcActiveMask == 0) {
        return FALSE;
    }
    InterlockedIncrement(&PryTrcInFlight);
    if (PryTrcActiveMask != 0) {
        return TRUE;
    }
    InterlockedDecrement(&PryTrcInFlight);
    return FALSE;
}

static VOID PryTrcLeave(VOID)
{
    InterlockedDecrement(&PryTrcInFlight);
}

// Copies the sessions in Mask that are active now, with their generations
// (LOW-1). Generations change only at START publish, which needs the bit clear
// first, so a stamp that names an active bit names one generation. IRQL: any.
static VOID PryTrcStampRead(_In_ UINT32 Mask, _Out_ PRY_TRC_STAMP* St)
{
    UINT32 i;
    UINT32 active = (UINT32)PryTrcActiveMask & Mask & PRY_TRC_ALL_SESSIONS;

    St->Mask = active;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        St->Gen[i] = (active & (1u << i)) ? PryTrcSessions[i].Gen : 0;
    }
}

// Sessions in Mask whose ClassMask includes ClassBit. Counts the rest as
// filtered. IRQL: <= DISPATCH (reads only; counters are interlocked).
static UINT32 PryTrcFilterByClass(_In_ UINT32 Mask, _In_ UINT32 ClassBit)
{
    UINT32 i, keep = 0;

    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        UINT32 b = 1u << i;
        if (!(Mask & b)) {
            continue;
        }
        if (PryTrcSessions[i].ClassMask & ClassBit) {
            keep |= b;
        } else {
            InterlockedIncrement64((volatile LONG64*)&PryTrcSessions[i].EventsFiltered);
        }
    }
    return keep;
}

// Create time of the process named by ProcessId. The current process is
// answered without a lookup. Other processes take PsLookupProcessByProcessId
// and drop the reference again. IRQL: <= APC_LEVEL.
static BOOLEAN PryTrcCreateTimeOf(_In_ HANDLE ProcessId, _Out_ PUINT64 CreateTime)
{
    PEPROCESS proc = NULL;
    NTSTATUS st;

    *CreateTime = 0;
    if (ProcessId == PsGetCurrentProcessId()) {
        *CreateTime = (UINT64)PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess());
        return *CreateTime != 0;
    }
    st = PsLookupProcessByProcessId(ProcessId, &proc);
    if (!NT_SUCCESS(st)) {
        return FALSE;
    }
    *CreateTime = (UINT64)PsGetProcessCreateTimeQuadPart(proc);
    ObDereferenceObject(proc);
    return *CreateTime != 0;
}

// ------------------------------------------- tracked set: slot lookup (CtlLock)

// Probes for Pid. Returns the LIVE index or -1. *FreeIdx receives the first
// reusable (TOMB or EMPTY) index seen before the match or the EMPTY stop, or
// -1. EMPTY ends a probe chain: no entry lies beyond it. That holds because the
// table is only reset to all-EMPTY when no LIVE entry exists (L6). IRQL: DISPATCH,
// under CtlLock (and inside a seqlock write section when the caller writes).
static LONG PryTrcFindLocked(_In_ UINT32 Pid, _Out_opt_ PLONG FreeIdx)
{
    UINT32 h = PryTrcHash(Pid), i;
    LONG freeIdx = -1;

    for (i = 0; i < PRY_TRC_PROBE_MAX; i++) {
        LONG idx = (LONG)((h + i) & (PRY_TRC_SLOTS - 1));
        PRY_TRC_SLOT* s = &PryTrcTable[idx];
        UINT32 st = s->State;

        if (st == PRY_TRC_SLOT_EMPTY) {
            if (freeIdx < 0) {
                freeIdx = idx;
            }
            break;
        }
        if (st == PRY_TRC_SLOT_TOMB) {
            if (freeIdx < 0) {
                freeIdx = idx;
            }
            continue;
        }
        if (s->Pid == Pid) {
            if (FreeIdx) {
                *FreeIdx = freeIdx;
            }
            return idx;
        }
    }
    if (FreeIdx) {
        *FreeIdx = freeIdx;
    }
    return -1;
}

// ------------------------------------------------- tracked set: reads (lock-free)

// One lock-free attempt at a consistent copy of the live entry for Pid. IRQL: any.
// Returns PRY_TRC_LK_FOUND / PRY_TRC_LK_ABSENT, or PRY_TRC_LK_GAVEUP after
// PRY_TRC_READ_RETRY_MAX passes while writers kept the seqlock busy.
static LONG PryTrcLookupFree(_In_ UINT32 Pid, _Out_ PRY_TRC_SNAP* Out)
{
    UINT32 retry;

    RtlZeroMemory(Out, sizeof(*Out));
    if (!PryTrcTable || PryTrcLive <= 0) {
        return PRY_TRC_LK_ABSENT;
    }
    for (retry = 0; retry < PRY_TRC_READ_RETRY_MAX; retry++) {
        LONG s1 = PryTrcSeq;
        UINT32 h, i;
        LONG result = PRY_TRC_LK_ABSENT;
        PRY_TRC_SNAP tmp;

        RtlZeroMemory(&tmp, sizeof(tmp));
        if (s1 & 1) {
            continue;                       // a writer is inside: try again
        }
        _ReadWriteBarrier();
        h = PryTrcHash(Pid);
        for (i = 0; i < PRY_TRC_PROBE_MAX; i++) {
            PRY_TRC_SLOT* s = &PryTrcTable[(h + i) & (PRY_TRC_SLOTS - 1)];
            UINT32 st = s->State;
            if (st == PRY_TRC_SLOT_EMPTY) {
                break;
            }
            if (st == PRY_TRC_SLOT_LIVE && s->Pid == Pid) {
                tmp.CreateTime = s->CreateTime;
                tmp.Mask = s->Mask;
                tmp.Reason = s->Reason;
                tmp.ParentPid = s->ParentPid;
                tmp.SysBlk = s->SysBlk;
                result = PRY_TRC_LK_FOUND;
                break;
            }
        }
        _ReadWriteBarrier();
        if (PryTrcSeq == s1) {
            if (result == PRY_TRC_LK_FOUND) {
                *Out = tmp;
            }
            return result;
        }
    }
    return PRY_TRC_LK_GAVEUP;
}

// The same copy, read under CtlLock. Caller holds CtlLock.
static BOOLEAN PryTrcReadLocked(_In_ UINT32 Pid, _Out_ PRY_TRC_SNAP* Out)
{
    LONG idx;

    RtlZeroMemory(Out, sizeof(*Out));
    if (!PryTrcTable) {
        return FALSE;
    }
    idx = PryTrcFindLocked(Pid, NULL);
    if (idx < 0) {
        return FALSE;
    }
    Out->CreateTime = PryTrcTable[idx].CreateTime;
    Out->Mask = PryTrcTable[idx].Mask;
    Out->Reason = PryTrcTable[idx].Reason;
    Out->ParentPid = PryTrcTable[idx].ParentPid;
    Out->SysBlk = PryTrcTable[idx].SysBlk;
    return TRUE;
}

// Consistent copy of the live entry for Pid. IRQL: <= DISPATCH. The lock-free
// read is tried first. When it gives up under heavy writes, the entry is read
// under CtlLock instead (MEDIUM-1): a hook never silently records nothing
// because of contention. The fallback is counted in LockedFallbacks.
static BOOLEAN PryTrcSnapshotPid(_In_ UINT32 Pid, _Out_ PRY_TRC_SNAP* Out)
{
    KIRQL irql;
    BOOLEAN found;
    LONG r = PryTrcLookupFree(Pid, Out);

    if (r != PRY_TRC_LK_GAVEUP) {
        return r == PRY_TRC_LK_FOUND;
    }
    InterlockedIncrement64(&PryTrcLockedFallbacks);
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    found = PryTrcReadLocked(Pid, Out);
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
    return found;
}

// -------------------------------------------- tracked set: writers (CtlLock)

// Keeps TrackedCount in step when a slot's session bits change. IRQL: DISPATCH,
// CtlLock held.
static VOID PryTrcCountDeltaLocked(_In_ UINT32 Old, _In_ UINT32 New)
{
    UINT32 i;

    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        UINT32 b = 1u << i;
        if ((New & b) && !(Old & b)) {
            PryTrcSessions[i].TrackedCount++;
        } else if ((Old & b) && !(New & b)) {
            // M2: clamped at zero, so a double count can never wrap the counter.
            if (PryTrcSessions[i].TrackedCount) {
                PryTrcSessions[i].TrackedCount--;
            }
        }
    }
}

// M7: a dropped syscall counter block goes back to the pool when its entry leaves the set. CtlLock held.
static VOID PryTrcDropBlockLocked(_Inout_ PRY_TRC_SLOT* S)
{
    if (S->SysBlk != PRY_SYS_BLOCK_NONE) {
        PrySysBlockRelease(S->SysBlk);
        S->SysBlk = PRY_SYS_BLOCK_NONE;
    }
}

// Upserts Pid's entry and ORs AddMask into it. AddMask may be 0 only for
// SELF markers. A stale entry (same pid, other create time) is replaced.
// Returns FALSE only when the probe window is full (nothing changed).
// *OldMask receives the session bits the entry carried before this call.
// IRQL: DISPATCH, CtlLock held, inside a seqlock write section.
static BOOLEAN PryTrcUpsertLocked(_In_ UINT32 Pid, _In_ UINT64 CreateTime, _In_ UINT32 AddMask,
                                  _In_ UINT32 Reason, _In_ UINT32 ParentPid, _Out_ PUINT32 OldMask)
{
    LONG freeIdx = -1;
    LONG idx = PryTrcFindLocked(Pid, &freeIdx);
    PRY_TRC_SLOT* s;

    *OldMask = 0;
    if (idx >= 0) {
        s = &PryTrcTable[idx];
        if (s->CreateTime == CreateTime) {
            UINT32 oldMask = s->Mask;
            UINT32 newMask = oldMask | AddMask;
            PryTrcCountDeltaLocked(oldMask, newMask);
            s->Mask = newMask;
            if (oldMask == 0 || Reason == PRY_TRACE_TRK_EXPLICIT) {
                s->Reason = Reason;
            }
            // M7: an entry that gains its session bits through this update path (an ADD_PID over
            // the START caller's SELF marker, for example) is a normal tracked entry from here on
            // and needs its counter block, like the insert path below claims one. The block is what
            // the syscall hook counts into: without it the entry tracks but never counts.
            if (newMask != 0 && s->Reason != PRY_TRC_REASON_SELF && s->SysBlk == PRY_SYS_BLOCK_NONE &&
                PrySysBlocksWanted()) {
                s->SysBlk = PrySysBlockClaim(Pid, CreateTime);
            }
            *OldMask = oldMask;
            return TRUE;
        }
        // Stale: the process that owned this pid exited without our callback.
        PryTrcCountDeltaLocked(s->Mask, 0);
        PryTrcDropBlockLocked(s);
        s->State = PRY_TRC_SLOT_TOMB;
        InterlockedExchange(&PryTrcTombsDirty, 1);
        s->Mask = 0;
        s->Reason = 0;
        InterlockedDecrement(&PryTrcLive);
        freeIdx = idx;
    }
    if (freeIdx < 0) {
        // C1: probe window full. Nothing is written; the caller counts the drop in
        // TrackedDropped (no record, by design: table full means counter only).
        return FALSE;
    }
    s = &PryTrcTable[freeIdx];
    s->Pid = Pid;
    s->CreateTime = CreateTime;
    s->Mask = AddMask;
    s->Reason = Reason;
    s->ParentPid = ParentPid;
    s->SysBlk = PRY_SYS_BLOCK_NONE;
    if (Reason != PRY_TRC_REASON_SELF && PrySysBlocksWanted()) {
        s->SysBlk = PrySysBlockClaim(Pid, CreateTime);   // M7: a counter block while a syscall reference is held
    }
    s->State = PRY_TRC_SLOT_LIVE;
    InterlockedIncrement(&PryTrcLive);
    PryTrcCountDeltaLocked(0, AddMask);
    return TRUE;
}

// L6: when the live count is zero, every TOMB slot goes back to EMPTY, so probe chains
// do not fill up with tombstones over a long run. Called only with no LIVE entry, which
// is what makes EMPTY safe to restore: no chain can hide a live entry behind it. IRQL:
// DISPATCH, CtlLock held, inside a seqlock write section (readers retry on the change).
static VOID PryTrcResetTableLocked(VOID)
{
    UINT32 i;

    if (!PryTrcTable || PryTrcLive != 0 || !PryTrcTombsDirty) {
        return;
    }
    for (i = 0; i < PRY_TRC_SLOTS; i++) {
        PryTrcTable[i].State = PRY_TRC_SLOT_EMPTY;
    }
    InterlockedExchange(&PryTrcTombsDirty, 0);
}

// Removes a LIVE slot. IRQL: DISPATCH, CtlLock held, inside a seqlock write.
static VOID PryTrcRemoveLocked(_In_ LONG Idx)
{
    PRY_TRC_SLOT* s = &PryTrcTable[Idx];
    PryTrcCountDeltaLocked(s->Mask, 0);
    PryTrcDropBlockLocked(s);
    s->State = PRY_TRC_SLOT_TOMB;
    InterlockedExchange(&PryTrcTombsDirty, 1);
    s->Mask = 0;
    s->Reason = 0;
    InterlockedDecrement(&PryTrcLive);
    PryTrcResetTableLocked();
}

// Clears Bit from every live entry (a session ended). Entries left with no
// session bit are removed, except SELF markers unless PurgeSelf. Returns how
// many entries carried Bit. IRQL: DISPATCH, CtlLock held, inside a seqlock
// write section.
static UINT32 PryTrcSweepLocked(_In_ UINT32 Bit, _In_ BOOLEAN PurgeSelf)
{
    UINT32 i, had = 0;

    if (!PryTrcTable) {
        return 0;
    }
    for (i = 0; i < PRY_TRC_SLOTS; i++) {
        PRY_TRC_SLOT* s = &PryTrcTable[i];
        if (s->State != PRY_TRC_SLOT_LIVE) {
            continue;
        }
        if (s->Mask & Bit) {
            had++;
            PryTrcCountDeltaLocked(s->Mask, s->Mask & ~Bit);
            s->Mask &= ~Bit;
        }
        if (s->Mask == 0 && (s->Reason != PRY_TRC_REASON_SELF || PurgeSelf)) {
            PryTrcDropBlockLocked(s);
            s->State = PRY_TRC_SLOT_TOMB;
            InterlockedExchange(&PryTrcTombsDirty, 1);
            s->Reason = 0;
            InterlockedDecrement(&PryTrcLive);
        }
    }
    PryTrcResetTableLocked();               // L6: nothing left LIVE, so the tombstones go
    return had;
}

// Session bits of St that are still active with the generation St carries.
// Reads only (ActiveMask and the generations, both volatile). Under CtlLock it is the
// authoritative check for the tracked set. Outside the lock (M3) it answers as of the
// call: a bit whose slot restarted since St was taken is no longer valid.
static UINT32 PryTrcValidLocked(_In_ const PRY_TRC_STAMP* St)
{
    UINT32 i, m = St->Mask & (UINT32)PryTrcActiveMask & PRY_TRC_ALL_SESSIONS;

    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        UINT32 b = 1u << i;
        if ((m & b) && PryTrcSessions[i].Gen != St->Gen[i]) {
            m &= ~b;
        }
    }
    return m;
}

// Removes the entry for (Pid, CreateTime) and returns the session bits it carried
// that are valid under St: the bits whose exit record may be written. The entry
// is removed whatever the bits were (SELF markers included). A stale entry (other
// create time) is left alone. IRQL: DISPATCH, CtlLock held, inside a seqlock write.
static UINT32 PryTrcClaimLocked(_In_ UINT32 Pid, _In_ UINT64 CreateTime, _In_ const PRY_TRC_STAMP* St)
{
    LONG idx;
    UINT32 mask = 0;

    if (!PryTrcTable) {
        return 0;
    }
    idx = PryTrcFindLocked(Pid, NULL);
    if (idx < 0 || PryTrcTable[idx].CreateTime != CreateTime) {
        return 0;
    }
    mask = PryTrcTable[idx].Mask & PryTrcValidLocked(St);
    PryTrcRemoveLocked(idx);
    return mask;
}

static UINT32 PryTrcEmitRecords(_In_ UINT16 Class, _In_ UINT16 Op, _In_ UINT32 SessionMask,
                              _In_ UINT32 Pid, _In_ UINT32 Tid, _In_ INT32 Status, _In_ UINT32 Flags,
                              _In_ UINT64 CreateTime, _In_reads_bytes_opt_(PayloadLen) const VOID* Payload,
                              _In_ UINT32 PayloadLen, _In_ const PRY_TRC_STAMP* St);

// L7: a match the table could not hold (probe window full). Counts it in
// TrackedDropped and, for the sessions in Bits that are valid under St, writes a META gap
// on the first drop and then once every PRY_TRC_GAP_EVERY drops. The gap payload carries the
// cumulative drop count in DroppedRecords. FirstLostSeq and LastLostSeq stay 0, because a
// tracked-set drop is not a loss of ring sequence numbers. IRQL: DISPATCH, CtlLock held,
// inside a seqlock write section (lock order Ctl -> Ring, as in PryTrcEmitRecords).
static VOID PryTrcTableFullLocked(_In_ UINT32 Bits, _In_ const PRY_TRC_STAMP* St)
{
    LONG n = InterlockedIncrement(&PryTrcTrackedDropped);
    PRY_TRACE_GAP_PAYLOAD gp;

    if (Bits == 0 || (n != 1 && ((UINT32)n % PRY_TRC_GAP_EVERY) != 0)) {
        return;
    }
    RtlZeroMemory(&gp, sizeof(gp));
    gp.DroppedRecords = (UINT64)n;
    PryTrcEmitRecords(PRY_TRC_META, PRY_TRACE_OP_META_GAP, Bits, 0, 0, 0, 0, 0, &gp, sizeof(gp), St);
}

// Inserts Pid for session bit Bit (LOW-4). IRQL: DISPATCH, CtlLock held, inside a
// seqlock write section. STATUS_CANCELLED when the bit is not valid under St (the
// session ended or restarted); STATUS_INSUFFICIENT_RESOURCES when the probe window
// is full (counted and gapped here, L7); STATUS_SUCCESS when inserted;
// STATUS_PROCESS_IS_TERMINATING when the process has already exited, in which case
// the entry is claimed here too, so it cannot outlive the process. *ExitMask
// receives the bits to report as PROC exit: the bits of EVERY session that held the
// entry and is valid under AllSt (M2), not only the caller's bit. Exactly one path
// emits that exit: the claim removes the entry under the lock, so a later exit
// callback finds nothing.
static NTSTATUS PryTrcInsertLocked(_In_ PEPROCESS Proc, _In_ UINT32 Pid, _In_ UINT64 Ct, _In_ UINT32 Bit,
                                   _In_ UINT32 Reason, _In_ UINT32 ParentPid, _In_ const PRY_TRC_STAMP* St,
                                   _In_ const PRY_TRC_STAMP* AllSt,
                                   _Out_ PUINT32 OldMask, _Out_ PUINT32 ExitMask)
{
    *OldMask = 0;
    *ExitMask = 0;
    if (!(PryTrcValidLocked(St) & Bit)) {
        return STATUS_CANCELLED;
    }
    if (!PryTrcUpsertLocked(Pid, Ct, Bit, Reason, ParentPid, OldMask)) {
        PryTrcTableFullLocked(Bit, St);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (PsGetProcessExitStatus(Proc) != STATUS_PENDING) {
        *ExitMask = PryTrcClaimLocked(Pid, Ct, AllSt);
        return STATUS_PROCESS_IS_TERMINATING;
    }
    return STATUS_SUCCESS;
}

// ------------------------------------------------------------ payload pool

// Allocates the pool once, from START (PASSIVE). Idempotent. NonPaged, tag
// 'DyrP' (PryAlloc). IRQL: PASSIVE_LEVEL.
static NTSTATUS PryTrcPoolAlloc(VOID)
{
    PUCHAR p;

    if (PryTrcPool) {
        return STATUS_SUCCESS;
    }
    p = (PUCHAR)PryAlloc((SIZE_T)PRY_TRC_POOL_SLOTS * PRY_TRC_POOL_STRIDE);
    if (!p) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    PryTrcPool = p;
    return STATUS_SUCCESS;
}

// Claims a free slot. Lock-free: each bit is taken with an atomic test-and-set,
// so two claimers can never get the same slot. Returns the slot index, or -1
// when every slot is busy (or there is no pool). IRQL: any.
static LONG PryTrcPoolClaim(VOID)
{
    LONG i;

    if (!PryTrcPool) {
        return -1;
    }
    for (i = 0; i < (LONG)PRY_TRC_POOL_SLOTS; i++) {
        if (!_interlockedbittestandset((LONG*)&PryTrcPoolBusy, i)) {
            return i;
        }
    }
    return -1;
}

// Releases a slot claimed by PryTrcPoolClaim. IRQL: any.
static VOID PryTrcPoolRelease(_In_ LONG Slot)
{
    _interlockedbittestandreset((LONG*)&PryTrcPoolBusy, Slot);
}

static __forceinline PUCHAR PryTrcPoolBuffer(_In_ LONG Slot)
{
    return PryTrcPool + (SIZE_T)Slot * PRY_TRC_POOL_STRIDE;
}

// ---------------------------------------------------------------- ring

// Physical offset of virtual position V. Bytes is a multiple of 8.
static __forceinline UINT32 PryTrcPhys(_In_ const PRY_TRC_RING* R, _In_ UINT64 V)
{
    return (UINT32)(V % R->Bytes);
}

// L8: records the ring discarded that no READ has reported yet are accounted as a gap, so the
// next READ starts with a META gap record. Used by every path that discards records without
// a sequence number to report (the corrupt-record resets). Ring.Lock held.
static VOID PryTrcRingNoteGapLocked(_Inout_ PRY_TRC_RING* R, _In_ UINT64 Records, _In_ UINT64 Bytes)
{
    if (!R->GapPending) {
        R->GapPending = TRUE;
        R->GapRecords = 0;
        R->GapBytes = 0;
        R->GapFirstSeq = R->NextSeq;
    }
    R->GapRecords += Records;
    R->GapBytes += Bytes;
    R->GapLastSeq = R->NextSeq;
}

// Drops the oldest record (filler or real). Accounts real losses. Ring.Lock
// held. A record that fails the sanity check means memory corruption; the
// ring is then reset and that is counted as one lost record, and reported as a gap (L8).
static VOID PryTrcRingEvictOneLocked(_Inout_ PRY_TRC_RING* R)
{
    UINT32 off = PryTrcPhys(R, R->TailV);
    UINT32 size = *(UINT32*)(R->Buf + off);
    UINT16 cls = *(UINT16*)(R->Buf + off + 4);
    UINT64 seq = 0;

    // H2: a filler may be only 8 bytes (Size and Class), so Seq is read only for a
    // real record, which is always at least a full header long. The bound is checked
    // in 64 bits so a corrupt Size cannot wrap it.
    if (size < 8 || (size & 7) || (UINT64)off + size > R->Bytes ||
        (cls != PRY_TRC_FILLER_CLASS && size < PRY_TRC_HDR_BYTES)) {
        PryLog("trace ring: corrupt record at %x, resetting", off);
        PryTrcRingNoteGapLocked(R, R->Records ? R->Records : 1, R->HeadV - R->TailV);
        R->DroppedRecords += R->Records ? R->Records : 1;
        R->DroppedBytes += R->HeadV - R->TailV;
        R->TailV = R->HeadV;
        R->Records = 0;
        return;
    }
    if (cls != PRY_TRC_FILLER_CLASS) {
        seq = *(UINT64*)(R->Buf + off + 8);
        if (!R->GapPending) {
            R->GapPending = TRUE;
            R->GapRecords = 0;
            R->GapBytes = 0;
            R->GapFirstSeq = seq;
        }
        R->GapRecords++;
        R->GapBytes += size;
        R->GapLastSeq = seq;
        R->DroppedRecords++;
        R->DroppedBytes += size;
        R->Records--;
    }
    R->TailV += size;
}

// Makes room for a Size-byte record at the write position. Writes the
// wrap filler when the record would straddle the end. Returns the physical
// offset to write at, or -1 when Size can never fit (cannot happen with the
// minimum ring size; checked anyway). Ring.Lock held.
static LONG PryTrcRingReserveLocked(_Inout_ PRY_TRC_RING* R, _In_ UINT32 Size)
{
    UINT32 off, filler;

    if (Size > R->Bytes || Size < PRY_TRC_HDR_BYTES) {
        return -1;
    }
    for (;;) {
        off = PryTrcPhys(R, R->HeadV);
        filler = (off + Size > R->Bytes) ? (R->Bytes - off) : 0;
        if (R->HeadV == R->TailV) {
            // Empty: the tail gap is skipped virtually, nothing is written.
            if (filler) {
                R->HeadV += filler;
                R->TailV = R->HeadV;
                off = 0;
                filler = 0;
            }
            break;
        }
        if (R->Bytes - (R->HeadV - R->TailV) >= (UINT64)filler + Size) {
            break;
        }
        PryTrcRingEvictOneLocked(R);
    }
    if (filler) {
        // filler is >= 8 bytes and 8-aligned, so Size and Class fit
        *(UINT32*)(R->Buf + off) = filler;
        *(UINT16*)(R->Buf + off + 4) = (UINT16)PRY_TRC_FILLER_CLASS;
        R->HeadV += filler;
        off = 0;
    }
    return (LONG)off;
}

// Writes header + payload + zero padding at Off, advancing HeadV. Hdr.Size and
// Hdr.Seq must already be set. Ring.Lock held, reservation done.
static VOID PryTrcRingWriteLocked(_Inout_ PRY_TRC_RING* R, _In_ UINT32 Off, _In_ const PRY_TRACE_REC* Hdr,
                                  _In_reads_bytes_opt_(PayloadLen) const VOID* Payload, _In_ UINT32 PayloadLen)
{
    PUCHAR dst = R->Buf + Off;
    UINT32 pad = Hdr->Size - PRY_TRC_HDR_BYTES - PayloadLen;

    RtlCopyMemory(dst, Hdr, PRY_TRC_HDR_BYTES);
    if (PayloadLen) {
        RtlCopyMemory(dst + PRY_TRC_HDR_BYTES, Payload, PayloadLen);
    }
    if (pad) {
        RtlZeroMemory(dst + PRY_TRC_HDR_BYTES + PayloadLen, pad);
    }
    R->HeadV += Hdr->Size;
    R->Records++;
}

// Writes one record per bit of SessionMask that is still valid under St (LOW-1):
// the bit must be in the stamp, active now, and carry the stamped generation.
// Each record gets its own Seq and its SessionId (bit i -> i+1). Quietly does
// nothing when the ring is not allocated. IRQL: <= DISPATCH. Takes Ring.Lock.
// Termination records are written by callers that still hold their session
// active (PryTrcEndSessionPassive, the lease DPC), so they pass the check too.
static UINT32 PryTrcEmitRecords(_In_ UINT16 Class, _In_ UINT16 Op, _In_ UINT32 SessionMask,
                              _In_ UINT32 Pid, _In_ UINT32 Tid, _In_ INT32 Status, _In_ UINT32 Flags,
                              _In_ UINT64 CreateTime, _In_reads_bytes_opt_(PayloadLen) const VOID* Payload,
                              _In_ UINT32 PayloadLen, _In_ const PRY_TRC_STAMP* St)
{
    KIRQL irql;
    LARGE_INTEGER now;
    PRY_TRACE_REC hdr;
    UINT32 i;
    UINT32 written = 0;

    if (!SessionMask) {
        return 0;
    }
    KeQuerySystemTimePrecise(&now);
    RtlZeroMemory(&hdr, sizeof(hdr));
    hdr.Size = PRY_TRC_ALIGN8(PRY_TRC_HDR_BYTES + PayloadLen);
    hdr.Class = Class;
    hdr.Op = Op;
    hdr.Time100ns = (UINT64)now.QuadPart;
    hdr.Pid = Pid;
    hdr.Tid = Tid;
    hdr.Status = Status;
    hdr.Flags = Flags;
    hdr.PayloadLen = PayloadLen;
    hdr.ProcCreateTime = CreateTime;

    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    // LOW-1: keep only the bits that are still valid for the stamp, checked under Ring.Lock.
    // M1: a non-META record is kept only for sessions whose ClassMask includes its class.
    // Every other valid bit is counted in EventsFiltered. Every record writer (the process
    // hooks, the informers through PryTraceEmit, the lease and START markers) goes through
    // here, so the filter applies to all of them.
    {
        UINT32 keep = 0;
        for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
            UINT32 b = 1u << i;
            if ((SessionMask & b) && (St->Mask & b) && (PryTrcActiveMask & b) &&
                PryTrcSessions[i].Gen == St->Gen[i]) {
                if (Class != PRY_TRC_META && !(PryTrcSessions[i].ClassMask & PRY_TRACE_CLASS_BIT(Class))) {
                    InterlockedIncrement64((volatile LONG64*)&PryTrcSessions[i].EventsFiltered);
                    continue;
                }
                keep |= b;
            }
        }
        SessionMask = keep;
    }
    if (PryTrcRing.Buf) {
        for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
            LONG off;
            if (!(SessionMask & (1u << i))) {
                continue;
            }
            hdr.SessionId = i + 1;
            off = PryTrcRingReserveLocked(&PryTrcRing, hdr.Size);
            if (off < 0) {
                PryTrcRing.DroppedRecords++;
                PryTrcRing.DroppedBytes += hdr.Size;
                continue;
            }
            hdr.Seq = ++PryTrcRing.NextSeq;
            PryTrcRingWriteLocked(&PryTrcRing, (UINT32)off, &hdr, Payload, PayloadLen);
            PryTrcSessions[i].EventsEmitted++;
            written++;
        }
    }
    KeReleaseSpinLock(&PryTrcRing.Lock, irql);
    return written;
}

// ------------------------------------------------------- string and payloads

UINT32 PryTraceAppendStr(_Out_writes_bytes_(Cap) PUCHAR Dst, _In_ UINT32 Cap,
                         _In_reads_opt_(SrcChars) const WCHAR* Src, _In_ UINT32 SrcChars,
                         _In_ UINT32 CapChars, _Inout_ PUINT32 Flags)
{
    UINT32 chars = Src ? SrcChars : 0;
    UINT16 bytes;

    if (Cap < 2) {
        *Flags |= PRY_TRACE_RF_TRUNCATED;
        return 0;
    }
    if (chars > CapChars) {
        chars = CapChars;
        *Flags |= PRY_TRACE_RF_TRUNCATED;
    }
    if (chars > (Cap - 2) / 2) {
        chars = (Cap - 2) / 2;
        *Flags |= PRY_TRACE_RF_TRUNCATED;
    }
    bytes = (UINT16)(chars * sizeof(WCHAR));
    RtlCopyMemory(Dst, &bytes, sizeof(bytes));
    if (bytes) {
        RtlCopyMemory(Dst + 2, Src, bytes);
    }
    return 2u + bytes;
}

// PROC-create layout: fixed part, Image, CmdLine. Used for PROC create and
// for META adopted. Returns the payload length. IRQL: PASSIVE when the
// strings may be paged.
static UINT32 PryTrcBuildProcPayload(_Out_writes_bytes_(Cap) PUCHAR Dst, _In_ UINT32 Cap,
                                     _In_ UINT32 ParentPid, _In_ UINT32 CreatorPid,
                                     _In_ UINT32 CreatorTid, _In_ UINT32 SessionOfProc,
                                     _In_ UINT64 ParentCreateTime,
                                     _In_opt_ PCUNICODE_STRING Image, _In_opt_ PCUNICODE_STRING CmdLine,
                                     _Inout_ PUINT32 Flags)
{
    PRY_TRACE_PROC_CREATE_FIXED* f = (PRY_TRACE_PROC_CREATE_FIXED*)Dst;
    UINT32 n;

    RtlZeroMemory(f, sizeof(*f));
    f->ParentPid = ParentPid;
    f->CreatorPid = CreatorPid;
    f->CreatorTid = CreatorTid;
    f->IntegrityRid = 0;             // not collected at create time (M1)
    f->SessionOfProc = SessionOfProc;
    f->ParentCreateTime = ParentCreateTime;
    n = (UINT32)sizeof(*f);
    n += PryTraceAppendStr(Dst + n, Cap - n,
                           Image ? Image->Buffer : NULL,
                           Image ? (UINT32)(Image->Length / sizeof(WCHAR)) : 0,
                           PRY_TRACE_IMAGE_CCH, Flags);
    n += PryTraceAppendStr(Dst + n, Cap - n,
                           CmdLine ? CmdLine->Buffer : NULL,
                           CmdLine ? (UINT32)(CmdLine->Length / sizeof(WCHAR)) : 0,
                           PRY_TRACE_CMDLINE_CCH, Flags);
    return n;
}

// ---------------------------------------------------------- public queries

BOOLEAN PryTraceActive(VOID)
{
    return PryTrcActiveMask != 0;
}

BOOLEAN PryTraceUnloading(VOID)
{
    return PryTrcUnloadingFlag != 0;
}

// D3: see Trace.h. Written by Dispatcher.c around each control request.
PKTHREAD PryTraceDispatchThread = NULL;

// proc_trace M5 (FILE informer): the sessions in Mask whose ClassMask includes Class.
// The rest are counted as filtered, as the process hooks do. IRQL <= DISPATCH.
UINT32 PryTraceSessionsWithClass(UINT32 Mask, UINT16 Class)
{
    return PryTrcFilterByClass(Mask & PRY_TRC_ALL_SESSIONS, PRY_TRACE_CLASS_BIT(Class));
}

// M3: a session bit is answered only if its generation is the one stamped BEFORE the table
// was read (PryTrcStampRead) and the session is still active when the call checks it. A
// slot that was ended and restarted during the read therefore never names the new
// generation for this lookup. The residual, documented in Trace.h: the caller's mask can
// still name a generation that restarts AFTER this call returns and BEFORE the caller's
// PryTraceEmit takes its own stamp. Nothing in this file closes that window.
BOOLEAN PryTraceIsTrackedProcess(_In_ PEPROCESS Process, _Out_opt_ PUINT32 SessionMaskOut)
{
    UINT32 pid, mask;
    UINT64 ct;
    PRY_TRC_SNAP snap;
    PRY_TRC_STAMP st;
    BOOLEAN result = FALSE;

    if (SessionMaskOut) {
        *SessionMaskOut = 0;
    }
    if (KeGetCurrentIrql() > DISPATCH_LEVEL) {       // L1: the locked fallback takes a spinlock
        InterlockedIncrement64(&PryTrcIrqlSkips);
        return FALSE;
    }
    if (!Process || !PryTrcEnter()) {       // L8: counted in flight, so shutdown drains it
        return FALSE;
    }
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);   // M3: before the table snapshot
    pid = (UINT32)(ULONG_PTR)PsGetProcessId(Process);
    ct = (UINT64)PsGetProcessCreateTimeQuadPart(Process);
    if (PryTrcSnapshotPid(pid, &snap) && snap.CreateTime == ct) {
        mask = snap.Mask & PryTrcValidLocked(&st);
        if (SessionMaskOut) {
            *SessionMaskOut = mask;
        }
        result = mask != 0;
    }
    PryTrcLeave();
    return result;
}

BOOLEAN PryTraceIsTrackedPid(_In_ UINT32 Pid, _Out_opt_ PUINT32 SessionMaskOut)
{
    UINT64 ct = 0;
    PRY_TRC_SNAP snap;
    PRY_TRC_STAMP st;
    UINT32 mask;
    BOOLEAN result = FALSE;

    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&PryTrcIrqlSkips);
        if (SessionMaskOut) {
            *SessionMaskOut = 0;
        }
        return FALSE;
    }

    // C2: this resolves the pid with PsLookupProcessByProcessId, so it is IRQL <=
    // APC_LEVEL. Above that it returns FALSE and counts the call (the guard above).
    if (SessionMaskOut) {
        *SessionMaskOut = 0;
    }
    if (!PryTrcEnter()) {                   // L8: counted in flight, so shutdown drains it
        return FALSE;
    }
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);   // M3: before the create-time lookup and snapshot
    if (PryTrcCreateTimeOf((HANDLE)(ULONG_PTR)Pid, &ct) &&
        PryTrcSnapshotPid(Pid, &snap) && snap.CreateTime == ct) {
        mask = snap.Mask & PryTrcValidLocked(&st);
        if (SessionMaskOut) {
            *SessionMaskOut = mask;
        }
        result = mask != 0;
    }
    PryTrcLeave();
    return result;
}

// M7: the syscall hook's read. Lock-free like PryTraceIsTrackedProcess, but it returns the sessions
// whose ClassMask includes any bit of ClassAnyMask (no filtered counting on the hot path), and the
// entry's counter block. Caller guarantees the table stays allocated: the syscall rundown is drained
// before PryTraceShutdown frees it (SysSrcHal.c). IRQL <= DISPATCH.
BOOLEAN PryTraceSysTrackedMask(_In_ PEPROCESS Process, _In_ UINT32 ClassAnyMask,
                               _Out_ PUINT32 MaskOut, _Out_ PULONG BlockOut,
                               _Out_writes_(PRY_TRACE_MAX_SESSIONS) UINT32* GenOut)
{
    UINT32 pid, mask, i;
    UINT64 ct;
    PRY_TRC_SNAP snap;
    PRY_TRC_STAMP st;

    *MaskOut = 0;
    *BlockOut = PRY_SYS_BLOCK_NONE;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        GenOut[i] = 0;
    }
    // The IRQL guard reads CR8 inline (what the WDK's NT_INLINE_GET_CURRENT_IRQL form of KeGetCurrentIrql
    // does): this runs on every syscall of the machine while the syscall source is armed.
    if (Process == NULL || (KIRQL)__readcr8() > DISPATCH_LEVEL) {
        return FALSE;
    }
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);     // M3: before the table snapshot
    pid = (UINT32)(ULONG_PTR)PsGetProcessId(Process);
    if (!PryTrcSnapshotPid(pid, &snap)) {
        return FALSE;                               // untracked: the common case, decided before the create time
    }
    ct = (UINT64)PsGetProcessCreateTimeQuadPart(Process);   // immutable for the process: read only on a hit
    if (snap.CreateTime != ct) {
        return FALSE;
    }
    mask = snap.Mask & PryTrcValidLocked(&st);
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if ((mask & (1u << i)) && !(PryTrcSessions[i].ClassMask & ClassAnyMask)) {
            mask &= ~(1u << i);
        }
    }
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if (mask & (1u << i)) {
            GenOut[i] = st.Gen[i];                  // MED-5: the generation the hook saw, carried to the emit
        }
    }
    *MaskOut = mask;
    *BlockOut = snap.SysBlk;
    return mask != 0;
}

// Claims a counter block for every live entry that lacks one (START of a syscall reference).
// Takes CtlLock. Called under SysLock (PrySysAcquire): SysLock then CtlLock, never the reverse.
VOID PryTraceSysAssignBlocks(VOID)
{
    KIRQL irql;
    UINT32 i;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    if (PryTrcTable) {
        PryTrcSeqWriteBegin();
        for (i = 0; i < PRY_TRC_SLOTS; i++) {
            PRY_TRC_SLOT* s = &PryTrcTable[i];
            if (s->State == PRY_TRC_SLOT_LIVE && s->Reason != PRY_TRC_REASON_SELF &&
                s->Mask != 0 && s->SysBlk == PRY_SYS_BLOCK_NONE) {
                s->SysBlk = PrySysBlockClaim(s->Pid, s->CreateTime);
            }
        }
        PryTrcSeqWriteEnd();
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
}

// Releases every block a live entry holds (the last syscall reference is gone). Takes CtlLock.
VOID PryTraceSysReleaseBlocks(VOID)
{
    KIRQL irql;
    UINT32 i;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    if (PryTrcTable) {
        PryTrcSeqWriteBegin();
        for (i = 0; i < PRY_TRC_SLOTS; i++) {
            PRY_TRC_SLOT* s = &PryTrcTable[i];
            if (s->State == PRY_TRC_SLOT_LIVE) {
                PryTrcDropBlockLocked(s);
            }
        }
        PryTrcSeqWriteEnd();
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
}

// ProcCreateTime for a record of Pid. META records use Pid 0 and always get 0.
// The lock-free read and its locked fallback are both inside PryTrcSnapshotPid.
static UINT64 PryTrcCreateTimeForEmit(_In_ UINT32 Pid)
{
    PRY_TRC_SNAP snap;

    if (PryTrcSnapshotPid(Pid, &snap)) {
        return snap.CreateTime;
    }
    return 0;
}

// Writes one PROC exit record for Mask (the bits claimed for an exiting process).
// IRQL: <= DISPATCH.
static VOID PryTrcEmitProcExit(_In_ UINT32 Pid, _In_ UINT64 Ct, _In_ UINT32 Mask, _In_ UINT32 ExitStatus,
                               _In_ UINT32 Tid, _In_ const PRY_TRC_STAMP* St)
{
    PRY_TRACE_PROC_EXIT_PAYLOAD payload;

    RtlZeroMemory(&payload, sizeof(payload));
    payload.ExitStatus = ExitStatus;
    PryTrcEmitRecords(PRY_TRC_PROC, PRY_TRACE_OP_PROC_EXIT, Mask, Pid, Tid, (INT32)ExitStatus, 0,
                      Ct, &payload, sizeof(payload), St);
}

NTSTATUS PryTraceEmit(_In_ UINT16 Class, _In_ UINT16 Op, _In_ UINT32 SessionMask, _In_ UINT32 Pid,
                      _In_ UINT32 Tid, _In_ INT32 Status, _In_ UINT32 Flags,
                      _In_reads_bytes_opt_(PayloadLen) const VOID* Payload, _In_ UINT32 PayloadLen)
{
    PRY_TRC_STAMP st;

    if (KeGetCurrentIrql() > DISPATCH_LEVEL) {  // L1: the ring lock is a spinlock
        InterlockedIncrement64(&PryTrcIrqlSkips);
        return STATUS_INVALID_DEVICE_STATE;
    }
    SessionMask &= PRY_TRC_ALL_SESSIONS;
    if (SessionMask == 0) {
        return STATUS_SUCCESS;
    }
    if (PayloadLen > PRY_TRACE_MAX_PAYLOAD || (PayloadLen && !Payload)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!PryTrcEnter()) {                   // L8: no session active, so no record
        return STATUS_SUCCESS;
    }
    // L8/LOW-1: only sessions that are active now, with the generation stamped here.
    PryTrcStampRead(SessionMask, &st);
    if (st.Mask) {
        PryTrcEmitRecords(Class, Op, st.Mask, Pid, Tid, Status, Flags,
                          PryTrcCreateTimeForEmit(Pid), Payload, PayloadLen, &st);
    }
    PryTrcLeave();
    return STATUS_SUCCESS;
}

// M7 (MED-5): emit with the generations captured when the tracked set was read (PryTraceSysTrackedMask).
// A session whose generation changed since the capture (it ended, or its slot restarted) receives
// nothing. *Accepted is TRUE only when at least one record was written (L-6). The decode thread (PASSIVE)
// calls this; IRQL <= DISPATCH.
NTSTATUS PryTraceEmitStamped(_In_ UINT16 Class, _In_ UINT16 Op, _In_ UINT32 SessionMask,
                             _In_reads_(PRY_TRACE_MAX_SESSIONS) const UINT32* Gen,
                             _In_ UINT32 Pid, _In_ UINT32 Tid, _In_ UINT64 ProcCreateTime,
                             _In_ INT32 Status, _In_ UINT32 Flags,
                             _In_reads_bytes_opt_(PayloadLen) const VOID* Payload, _In_ UINT32 PayloadLen,
                             _Out_ PBOOLEAN Accepted)
{
    PRY_TRC_STAMP st;
    UINT32 i, ok = 0, written = 0;
    UINT64 ct;

    *Accepted = FALSE;
    if (KeGetCurrentIrql() > DISPATCH_LEVEL) {
        InterlockedIncrement64(&PryTrcIrqlSkips);
        return STATUS_INVALID_DEVICE_STATE;
    }
    SessionMask &= PRY_TRC_ALL_SESSIONS;
    if (SessionMask == 0) {
        return STATUS_SUCCESS;
    }
    if (PayloadLen > PRY_TRACE_MAX_PAYLOAD || (PayloadLen && !Payload)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!PryTrcEnter()) {
        return STATUS_SUCCESS;
    }
    st.Mask = SessionMask;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        st.Gen[i] = Gen[i];
    }
    st.Mask = PryTrcValidLocked(&st);                // only the bits whose generation is still the captured one
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if ((st.Mask & (1u << i)) && (PryTrcSessions[i].ClassMask & PRY_TRACE_CLASS_BIT(Class))) {
            ok |= 1u << i;
        }
    }
    if (ok) {
        // F2: a syscall record carries the create time captured with the event. The live lookup is only
        // for a record whose time was not captured (pid 0 / META always gets 0).
        ct = ProcCreateTime;
        if (ct == 0 && Pid != 0) {
            ct = PryTrcCreateTimeForEmit(Pid);
        }
        st.Mask = ok;
        written = PryTrcEmitRecords(Class, Op, ok, Pid, Tid, Status, Flags, ct, Payload, PayloadLen, &st);
    }
    *Accepted = (written != 0);                      // F13: accepted only when a record was actually written (L-6)
    PryTrcLeave();
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------- matching

// Leaf name of an NT image path (text after the last backslash). Points into
// Image's buffer; allocates nothing.
static UNICODE_STRING PryTrcLeaf(_In_ PCUNICODE_STRING Image)
{
    UNICODE_STRING leaf;
    USHORT n = (USHORT)(Image->Length / sizeof(WCHAR));
    USHORT i = n;

    leaf.Buffer = Image->Buffer;
    leaf.Length = Image->Length;
    while (i > 0) {
        i--;
        if (Image->Buffer[i] == L'\\') {
            leaf.Buffer = &Image->Buffer[i + 1];
            leaf.Length = (USHORT)((n - i - 1) * sizeof(WCHAR));
            break;
        }
    }
    leaf.MaximumLength = leaf.Length;
    return leaf;
}

// Round 4 (live defect): self-exclusion is by identity, never inherited from the parent.
//   * The START caller is SELF by its exact pid and create time (PryTraceCtlStart writes the marker).
//   * A pry executable is SELF by its image leaf (this list, case-insensitive). It is never tracked,
//     whoever started it, and it does not pass SELF on to its children.
// Every other process, including a direct child of the START caller that the operator started through
// exec, is evaluated by the session globs and by FOLLOW like any process. The list covers the executables
// the pry install ships (agent, umagent, driver mapper, exerciser); pry_tlscap is a DLL loaded into
// umagent and is not a process.
static const WCHAR* const PryTrcSelfLeaves[] = {
    L"PRY_AGENT.EXE",
    L"PRY_UMAGENT.EXE",
    L"DRIVER_MAPPER.EXE",
    L"MAPPER.EXE",
    L"DRV_EXERCISER.EXE",
};

// TRUE when the image's leaf name is one of pry's own executables. IRQL: PASSIVE or below.
static BOOLEAN PryTrcImageIsPryBinary(_In_opt_ PCUNICODE_STRING Image)
{
    UNICODE_STRING leaf;
    UINT32 i;

    if (!Image || !Image->Buffer || Image->Length == 0) {
        return FALSE;
    }
    leaf = PryTrcLeaf(Image);
    for (i = 0; i < (UINT32)(sizeof(PryTrcSelfLeaves) / sizeof(PryTrcSelfLeaves[0])); i++) {
        UNICODE_STRING lit;
        RtlInitUnicodeString(&lit, PryTrcSelfLeaves[i]);
        if (RtlEqualUnicodeString(&leaf, &lit, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

// Sessions in Sessions whose glob matches the image: a leaf glob is matched
// against the leaf name, a path glob against the whole NT path. Globs are
// upper-cased at START and matched case-insensitively. IRQL: PASSIVE (the
// process-create hook).
static UINT32 PryTrcGlobMatch(_In_opt_ PCUNICODE_STRING Image, _In_ UINT32 Sessions)
{
    UINT32 mask = 0, i;
    UNICODE_STRING leaf;
    UNICODE_STRING full;

    if (!Image || !Image->Buffer || Image->Length == 0) {
        return 0;
    }
    leaf = PryTrcLeaf(Image);
    full = *Image;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        UINT32 b = 1u << i;
        PRY_TRC_SESSION* ss = &PryTrcSessions[i];
        UINT32 g;

        if (!(Sessions & b)) {
            continue;
        }
        for (g = 0; g < ss->GlobCount; g++) {
            PUNICODE_STRING name = ss->GlobIsPath[g] ? &full : &leaf;
            if (FsRtlIsNameInExpression(&ss->Glob[g], name, TRUE, NULL)) {
                mask |= b;
                break;
            }
        }
    }
    return mask;
}

// Session bits that follow children (active sessions with FOLLOW_CHILDREN).
static UINT32 PryTrcFollowMask(_In_ UINT32 Active)
{
    UINT32 i, mask = 0;

    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if ((Active & (1u << i)) && (PryTrcSessions[i].Flags & PRY_TRACE_F_FOLLOW_CHILDREN)) {
            mask |= 1u << i;
        }
    }
    return mask;
}

// ------------------------------------------------------------ hooks: process

// Process exit (PASSIVE). The entry is claimed under CtlLock, so the PROC exit
// record is written exactly once: by this hook, or by the path that already
// claimed the entry (LOW-4). A reused pid's entry (other create time) stays.
static VOID PryTrcOnProcExit(_In_ PEPROCESS Process, _In_ UINT32 Pid)
{
    UINT64 ct = (UINT64)PsGetProcessCreateTimeQuadPart(Process);
    PRY_TRC_STAMP st;
    UINT32 mask;
    KIRQL irql;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);   // A6: the stamp is taken under the lock, right before the claim
    PryTrcSeqWriteBegin();
    mask = PryTrcClaimLocked(Pid, ct, &st);
    PryTrcSeqWriteEnd();
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
    if (mask) {
        // L2: Tid is the thread that runs the exit notify (the exiting thread in the
        // normal case). The exits found at insert time carry Tid 0 instead.
        PryTrcEmitProcExit(Pid, ct, mask, (UINT32)PsGetProcessExitStatus(Process),
                           (UINT32)(ULONG_PTR)PsGetCurrentThreadId(), &st);
    }
}

// Process create (PASSIVE, before the child runs). Decides tracked-ness:
//   (a) the parent is tracked for a session that follows children, or
//   (b) the image matches a session glob.
// A pry executable (by image leaf) gets a SELF marker and is never tracked. The START caller is SELF
// by its own table marker; its children are not SELF by inheritance (round 4).
// Emission happens after the control lock is released.
static VOID PryTrcOnProcCreate(_In_ PEPROCESS Process, _In_ UINT32 Pid, _In_ PPS_CREATE_NOTIFY_INFO Info)
{
    UINT32 ppid = (UINT32)(ULONG_PTR)Info->ParentProcessId;
    UINT32 creatorPid = (UINT32)(ULONG_PTR)Info->CreatingThreadId.UniqueProcess;
    UINT32 creatorTid = (UINT32)(ULONG_PTR)Info->CreatingThreadId.UniqueThread;
    UINT64 ct = (UINT64)PsGetProcessCreateTimeQuadPart(Process);
    UINT64 pct = 0;
    PRY_TRC_SNAP parent;
    PRY_TRC_STAMP st;
    BOOLEAN parentTracked = FALSE, selfImg = FALSE;
    UINT32 childMask = 0, glob = 0, oldMask = 0, newBits = 0, flags = 0, plen;
    UINT32 sessionOfProc = 0;
    KIRQL irql;
    LONG slot = -1;                         // payload pool slot, or -1

    RtlZeroMemory(&parent, sizeof(parent));
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);
    // Parent identity (PASSIVE: lookup allowed). Only a live tracked parent
    // whose create time matches counts.
    if (PryTrcCreateTimeOf(Info->ParentProcessId, &pct) &&
        PryTrcSnapshotPid(ppid, &parent) && parent.CreateTime == pct) {
        parentTracked = TRUE;
    }

    // Round 4: SELF is the image (a pry executable). A parent's SELF marker is NOT inherited: a direct child
    // of the START caller started through exec is evaluated like any other process.
    selfImg = PryTrcImageIsPryBinary(Info->ImageFileName);
    if (!selfImg) {
        if (parentTracked) {
            childMask = parent.Mask & PryTrcFollowMask(st.Mask) & st.Mask;
        }
        glob = PryTrcGlobMatch(Info->ImageFileName, st.Mask);
        childMask |= glob;
    }

    // Claim the payload slot before the table is touched. With no slot the match is
    // dropped and counted (TrackedDropped): a process is tracked only together with
    // its create record, never half-tracked.
    if (childMask) {
        slot = PryTrcPoolClaim();
        if (slot < 0) {
            // A1: no payload slot is free. The match is dropped and the drop is a gap for the sessions
            // that asked for it, like every other tracked-set drop (it was only counted before).
            KeAcquireSpinLock(&PryTrcCtlLock, &irql);
            PryTrcSeqWriteBegin();
            PryTrcTableFullLocked(childMask & PryTrcValidLocked(&st), &st);
            PryTrcSeqWriteEnd();
            KeReleaseSpinLock(&PryTrcCtlLock, irql);
            childMask = 0;
        }
    }

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    PryTrcSeqWriteBegin();
    if (selfImg) {
        // A pry executable is marked, never tracked. A marker that cannot be
        // inserted is counted (L6), and no marker is left behind for a session that ended.
        if (PryTrcActiveMask != 0 && !PryTrcUpsertLocked(Pid, ct, 0, PRY_TRC_REASON_SELF, ppid, &oldMask)) {
            PryTrcTableFullLocked((UINT32)PryTrcActiveMask, &st);      // L6/L7: counted and gapped
        }
    } else if (childMask) {
        // LOW-1: a session that ended, or whose slot restarted, since the stamp gets nothing.
        childMask &= PryTrcValidLocked(&st);
        if (childMask) {
            UINT32 reason = (glob & childMask) ? PRY_TRACE_TRK_ROOT : PRY_TRACE_TRK_CHILD;
            if (!PryTrcUpsertLocked(Pid, ct, childMask, reason, ppid, &oldMask)) {
                PryTrcTableFullLocked(childMask, &st);                 // L7: counted and gapped
                childMask = 0;
            }
        }
    }
    PryTrcSeqWriteEnd();
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    newBits = childMask & ~oldMask;
    newBits = PryTrcFilterByClass(newBits, PRY_TRACE_CLASS_BIT(PRY_TRC_PROC));
    if (newBits && slot >= 0) {
        sessionOfProc = PryTrcSessionIdFn ? (UINT32)PryTrcSessionIdFn(Process) : 0;
        plen = PryTrcBuildProcPayload(PryTrcPoolBuffer(slot), PRY_TRACE_MAX_PAYLOAD, ppid, creatorPid,
                                      creatorTid, sessionOfProc, pct, Info->ImageFileName, Info->CommandLine,
                                      &flags);
        PryTrcEmitRecords(PRY_TRC_PROC, PRY_TRACE_OP_PROC_CREATE, newBits, Pid, creatorTid, 0, flags,
                          ct, PryTrcPoolBuffer(slot), plen, &st);
    }
    if (slot >= 0) {
        PryTrcPoolRelease(slot);            // every path past the claim releases the slot
    }
}

// Process notify entry (Ex). Create when CreateInfo is set, exit otherwise.
VOID PryTraceOnProcEx(_In_ PEPROCESS Process, _In_ HANDLE ProcessId, _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UINT32 pid;

    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&PryTrcIrqlSkips);
        return;
    }
    pid = (UINT32)(ULONG_PTR)ProcessId;

    if (!PryTrcEnter()) {
        return;
    }
    if (CreateInfo) {
        PryTrcOnProcCreate(Process, pid, CreateInfo);
    } else {
        PryTrcOnProcExit(Process, pid);
    }
    PryTrcLeave();
}

// -------------------------------------------------------- hooks: thread/image

VOID PryTraceOnThread(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId, _In_ BOOLEAN Create)
{
    UINT32 pid;
    UINT32 tid;
    UINT64 ct = 0;
    PRY_TRC_SNAP snap;
    PRY_TRC_STAMP st;
    UINT32 mask;

    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&PryTrcIrqlSkips);
        return;
    }
    pid = (UINT32)(ULONG_PTR)ProcessId;
    tid = (UINT32)(ULONG_PTR)ThreadId;

    if (!PryTrcEnter()) {
        return;
    }
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);
    if (PryTrcCreateTimeOf(ProcessId, &ct) && PryTrcSnapshotPid(pid, &snap) && snap.CreateTime == ct) {
        mask = PryTrcFilterByClass(snap.Mask & st.Mask, PRY_TRACE_CLASS_BIT(PRY_TRC_THREAD));
        if (mask) {
            if (Create) {
                PRY_TRACE_THREAD_CREATE_PAYLOAD payload;
                UINT32 creatorPid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
                UINT32 creatorTid = (UINT32)(ULONG_PTR)PsGetCurrentThreadId();
                RtlZeroMemory(&payload, sizeof(payload));
                payload.ThreadId = tid;
                payload.CreatorPid = creatorPid;
                payload.CreatorTid = creatorTid;
                PryTrcEmitRecords(PRY_TRC_THREAD, PRY_TRACE_OP_THREAD_CREATE, mask, pid, creatorTid, 0,
                                  (creatorPid != pid) ? PRY_TRACE_RF_REMOTE : 0, ct, &payload, sizeof(payload), &st);
            } else {
                PRY_TRACE_THREAD_EXIT_PAYLOAD payload;
                RtlZeroMemory(&payload, sizeof(payload));
                payload.ThreadId = tid;
                PryTrcEmitRecords(PRY_TRC_THREAD, PRY_TRACE_OP_THREAD_EXIT, mask, pid, tid, 0, 0,
                                  ct, &payload, sizeof(payload), &st);
            }
        }
    }
    PryTrcLeave();
}

VOID PryTraceOnImage(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo)
{
    UINT32 pid;
    UINT64 ct = 0;
    PRY_TRC_SNAP snap;
    PRY_TRC_STAMP st;
    UINT32 mask, flags = 0;

    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&PryTrcIrqlSkips);
        return;
    }
    pid = (UINT32)(ULONG_PTR)ProcessId;

    if (!PryTrcEnter()) {
        return;
    }
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &st);
    // Kernel-mode images (pid 0) are never tracked in M1.
    if (pid != 0 && ImageInfo && PryTrcCreateTimeOf(ProcessId, &ct) &&
        PryTrcSnapshotPid(pid, &snap) && snap.CreateTime == ct) {
        mask = PryTrcFilterByClass(snap.Mask & st.Mask, PRY_TRACE_CLASS_BIT(PRY_TRC_IMAGE));
        if (mask) {
            UCHAR payload[sizeof(PRY_TRACE_IMAGE_FIXED) + 2 + PRY_TRACE_IMAGE_CCH * 2];
            PRY_TRACE_IMAGE_FIXED* f = (PRY_TRACE_IMAGE_FIXED*)payload;
            UINT32 n;

            RtlZeroMemory(f, sizeof(*f));
            f->BaseAddress = (UINT64)(ULONG_PTR)ImageInfo->ImageBase;
            f->ImageSize = (UINT64)ImageInfo->ImageSize;
            n = (UINT32)sizeof(*f);
            n += PryTraceAppendStr(payload + n, (UINT32)sizeof(payload) - n,
                                   FullImageName ? FullImageName->Buffer : NULL,
                                   FullImageName ? (UINT32)(FullImageName->Length / sizeof(WCHAR)) : 0,
                                   PRY_TRACE_IMAGE_CCH, &flags);
            PryTrcEmitRecords(PRY_TRC_IMAGE, PRY_TRACE_OP_IMAGE_LOAD, mask, pid,
                              (UINT32)(ULONG_PTR)PsGetCurrentThreadId(), 0, flags, ct, payload, n, &st);
        }
    }
    PryTrcLeave();
}

// ------------------------------------------------------- informer plug-in (Part 2)

// HANDLE slot (class 6): the descriptor lives in ObInformer.c (proc_trace M6).
const PRY_TRACE_INFORMER* PryObHandleInformerDescriptor(VOID);

static const PRY_TRACE_INFORMER* PryTrcHandleInformerDescriptor(VOID)
{
    return PryObHandleInformerDescriptor();
}

// Recomputes the supported mask from the attached descriptors. PASSIVE, at init
// (or by the harness) with no session active.
static VOID PryTraceRebuildSupported(VOID)
{
    UINT32 k, m = PRY_TRC_SUPPORTED | PRY_TRC_META_BIT;

    for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
        const PRY_TRACE_INFORMER* d = PryTraceInformers[k];
        if (d && d->Implemented) {
            m |= PRY_TRACE_CLASS_BIT(d->Class);
        }
    }
    PryTraceSupportedMask = m;
}

// Attaches the descriptor for slot Slot. A descriptor whose Class does not match
// the slot is ignored (the slot stays empty). PASSIVE, no session active.
static VOID PryTraceAttachInformer(_In_ UINT32 Slot, _In_opt_ const PRY_TRACE_INFORMER* D)
{
    if (Slot >= PRY_TRACE_INFORMER_SLOTS) {
        return;
    }
    if (D && D->Class != PRY_TRC_INF_CLASS(Slot)) {
        D = NULL;
    }
    PryTraceInformers[Slot] = D;
    PryTraceRebuildSupported();
}

// One reference on informer slot Slot (PASSIVE). The 0 -> 1 edge calls Enable; a
// failed Enable leaves the count unchanged, so the caller owes nothing for it.
static NTSTATUS PryTraceInformerAcquire(_In_ UINT32 Slot)
{
    NTSTATUS st = STATUS_SUCCESS;

    KeWaitForSingleObject(&PryTrcInfMutex, Executive, KernelMode, FALSE, NULL);
    if (!PryTraceInformers[Slot]) {
        st = STATUS_NOT_SUPPORTED;
    } else if (PryTraceInformerRefs[Slot] == 0) {
        st = PryTraceInformers[Slot]->Enable();
    }
    if (NT_SUCCESS(st)) {
        PryTraceInformerRefs[Slot]++;
    }
    KeReleaseMutex(&PryTrcInfMutex, FALSE);
    return st;
}

// Drops one reference on informer slot Slot (PASSIVE). The 1 -> 0 edge calls Disable.
static VOID PryTraceInformerRelease(_In_ UINT32 Slot)
{
    KeWaitForSingleObject(&PryTrcInfMutex, Executive, KernelMode, FALSE, NULL);
    if (PryTraceInformerRefs[Slot] > 0) {
        PryTraceInformerRefs[Slot]--;
        if (PryTraceInformerRefs[Slot] == 0) {
            // The reference is released whatever Disable reports (B3): a failed quiesce is logged and
            // the informer keeps its registration; its next Enable retries the teardown.
            NTSTATUS dst = PryTraceInformers[Slot]->Disable();
            if (!NT_SUCCESS(dst)) {
                PryLog("trace: informer %s did not quiesce (st=%x); registration kept",
                       PryTraceInformers[Slot]->Name, dst);
            }
        }
    }
    KeReleaseMutex(&PryTrcInfMutex, FALSE);
}

// Acquires one reference for each informer class in ClassMask (PASSIVE). On a
// failed Enable the references already taken are released again, so the call
// either takes all of them or none. *Acquired receives the class bits taken.
static NTSTATUS PryTraceInformersAcquire(_In_ UINT32 ClassMask, _Out_ PUINT32 Acquired)
{
    UINT32 k;

    *Acquired = 0;
    for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
        NTSTATUS st;
        if (!(ClassMask & PRY_TRC_INF_BIT(k))) {
            continue;
        }
        st = PryTraceInformerAcquire(k);
        if (!NT_SUCCESS(st)) {
            for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
                if (*Acquired & PRY_TRC_INF_BIT(k)) {
                    PryTraceInformerRelease(k);
                }
            }
            *Acquired = 0;
            return st;
        }
        *Acquired |= PRY_TRC_INF_BIT(k);
    }
    return STATUS_SUCCESS;
}

// Releases one reference for each class bit in ClassMask (PASSIVE).
static VOID PryTraceInformersRelease(_In_ UINT32 ClassMask)
{
    UINT32 k;

    for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
        if (ClassMask & PRY_TRC_INF_BIT(k)) {
            PryTraceInformerRelease(k);
        }
    }
}

// ------------------------------------------------------- session management

// Resolves \??\X: to its device prefix (for example \Device\HarddiskVolume3).
// PASSIVE_LEVEL (opens a symbolic link).
static NTSTATUS PryTrcDriveToNt(_In_ WCHAR Drive, _Out_writes_(OutChars) WCHAR* Out, _In_ UINT32 OutChars,
                                _Out_ PUINT32 OutLen)
{
    WCHAR linkBuf[16];
    UNICODE_STRING link;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    WCHAR tgtBuf[256];
    UNICODE_STRING tgt;
    ULONG retLen = 0;
    NTSTATUS st;

    *OutLen = 0;
    if (Drive >= L'a' && Drive <= L'z') {
        Drive = (WCHAR)(Drive - (L'a' - L'A'));
    }
    // "\GLOBAL??\X:" (10 chars of prefix)
    RtlZeroMemory(linkBuf, sizeof(linkBuf));
    linkBuf[0] = L'\\';
    linkBuf[1] = L'G';
    linkBuf[2] = L'L';
    linkBuf[3] = L'O';
    linkBuf[4] = L'B';
    linkBuf[5] = L'A';
    linkBuf[6] = L'L';
    linkBuf[7] = L'?';
    linkBuf[8] = L'?';
    linkBuf[9] = L'\\';
    linkBuf[10] = Drive;
    linkBuf[11] = L':';
    RtlInitUnicodeString(&link, linkBuf);
    InitializeObjectAttributes(&oa, &link, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    st = ZwOpenSymbolicLinkObject(&h, SYMBOLIC_LINK_QUERY, &oa);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    RtlZeroMemory(tgtBuf, sizeof(tgtBuf));
    tgt.Buffer = tgtBuf;
    tgt.Length = 0;
    tgt.MaximumLength = sizeof(tgtBuf);
    st = ZwQuerySymbolicLinkObject(h, &tgt, &retLen);
    ZwClose(h);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    if (tgt.Length / sizeof(WCHAR) > OutChars) {
        return STATUS_NAME_TOO_LONG;
    }
    RtlCopyMemory(Out, tgt.Buffer, tgt.Length);
    *OutLen = (UINT32)(tgt.Length / sizeof(WCHAR));
    return STATUS_SUCCESS;
}

// Resolves one request glob into Dst (NT form, upper-cased). Drive-letter
// globs are expanded to the device prefix. A glob containing a backslash is a
// path glob. Dst's buffer is DstBuf (DstChars WCHARs). PASSIVE_LEVEL.
static NTSTATUS PryTrcResolveGlob(_In_reads_(Chars) const WCHAR* Src, _In_ UINT32 Chars,
                                  _Out_ PUNICODE_STRING Dst, _Out_ PBOOLEAN IsPath,
                                  _Out_writes_(DstChars) WCHAR* DstBuf, _In_ UINT32 DstChars)
{
    WCHAR raw[PRY_TRC_GLOB_CHARS];
    UNICODE_STRING rawStr;
    UINT32 i, rawLen = 0;
    BOOLEAN hasSlash = FALSE;
    NTSTATUS st;

    for (i = 0; i < Chars; i++) {
        if (Src[i] == L'\\') {
            hasSlash = TRUE;
        }
    }
    *IsPath = hasSlash;
    RtlZeroMemory(raw, sizeof(raw));
    if (Chars >= 2 && Src[1] == L':') {
        UINT32 devLen = 0;
        WCHAR d = Src[0];
        if (Chars < 3 || Src[2] != L'\\' ||
            !((d >= L'A' && d <= L'Z') || (d >= L'a' && d <= L'z'))) {
            return STATUS_INVALID_PARAMETER;
        }
        st = PryTrcDriveToNt(d, raw, PRY_TRC_GLOB_CHARS, &devLen);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        if (devLen + (Chars - 2) > PRY_TRC_GLOB_CHARS) {
            return STATUS_NAME_TOO_LONG;
        }
        RtlCopyMemory(raw + devLen, Src + 2, (Chars - 2) * sizeof(WCHAR));
        rawLen = devLen + (Chars - 2);
        *IsPath = TRUE;
    } else {
        if (Chars > PRY_TRC_GLOB_CHARS) {
            return STATUS_NAME_TOO_LONG;
        }
        RtlCopyMemory(raw, Src, Chars * sizeof(WCHAR));
        rawLen = Chars;
    }
    rawStr.Buffer = raw;
    rawStr.Length = (USHORT)(rawLen * sizeof(WCHAR));
    rawStr.MaximumLength = rawStr.Length;
    Dst->Buffer = DstBuf;
    Dst->Length = 0;
    Dst->MaximumLength = (USHORT)(DstChars * sizeof(WCHAR));
    return RtlUpcaseUnicodeString(Dst, &rawStr, FALSE);
}

// Frees the ring when it is no longer needed. Ring.Lock is NOT held. The
// caller has already cleared the session bits and stopped new emits (ring
// accesses all check Buf under the lock).
static VOID PryTrcRingReleaseAfterLastSession(_In_ BOOLEAN Keep)
{
    KIRQL irql;
    PUCHAR victim = NULL;

    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    if (PryTrcRing.Buf) {
        if (Keep && PryTrcRing.Records > 0) {
            PryTrcRing.KeepAfterStop = TRUE;
            PryTrcKeepSinceMs = PryTrcNowMs();      // C3: the kept ring is freed after PRY_TRC_KEEP_CAP_MS
        } else {
            if (PryTrcRing.Records > 0) {
                // Pending records are discarded, and the discard is reported as a gap.
                UINT64 used = PryTrcRing.HeadV - PryTrcRing.TailV;
                UINT64 p = PryTrcRing.TailV;
                UINT64 firstSeq = 0;

                while (p < PryTrcRing.HeadV) {
                    UINT32 off = PryTrcPhys(&PryTrcRing, p);
                    UINT32 size = *(UINT32*)(PryTrcRing.Buf + off);
                    UINT16 cls = *(UINT16*)(PryTrcRing.Buf + off + 4);
                    // H2: Seq exists only in a real record (never in an 8-byte filler).
                    if (size < 8 || (UINT64)off + size > PryTrcRing.Bytes) {
                        break;
                    }
                    if (cls != PRY_TRC_FILLER_CLASS) {
                        if (size >= PRY_TRC_HDR_BYTES) {
                            firstSeq = *(UINT64*)(PryTrcRing.Buf + off + 8);
                        }
                        break;
                    }
                    p += size;
                }
                if (!PryTrcRing.GapPending) {
                    PryTrcRing.GapPending = TRUE;
                    PryTrcRing.GapRecords = 0;
                    PryTrcRing.GapBytes = 0;
                    PryTrcRing.GapFirstSeq = firstSeq;
                }
                PryTrcRing.GapRecords += PryTrcRing.Records;
                PryTrcRing.GapBytes += used;
                PryTrcRing.GapLastSeq = PryTrcRing.NextSeq;
                PryTrcRing.DroppedRecords += PryTrcRing.Records;
                PryTrcRing.DroppedBytes += used;
            }
            victim = PryTrcRing.Buf;
            PryTrcRing.Buf = NULL;
            PryTrcRing.HeadV = 0;
            PryTrcRing.TailV = 0;
            PryTrcRing.Records = 0;
            PryTrcRing.KeepAfterStop = FALSE;
        }
    }
    KeReleaseSpinLock(&PryTrcRing.Lock, irql);
    if (victim) {
        PryFree(victim);
    }
}

// Arms (or re-arms) the lease tick (PRY_TRC_TICK_MS). IRQL: <= DISPATCH.
static VOID PryTrcArmTimer(VOID)
{
    LARGE_INTEGER due;

    due.QuadPart = -(LONGLONG)PRY_TRC_TICK_MS * 10000LL;   // relative
    (void)KeSetTimerEx(&PryTrcTimer, due, (LONG)PRY_TRC_TICK_MS, &PryTrcDpc);
}

// Ends session Idx. PASSIVE or DISPATCH. Under PryTrcCtlLock: if this call clears
// the session bit, it first writes the termination record Op (session_stop or
// lease_expired) while the session is still active, then takes the session's
// informer holdings out of it and clears the bit. Returns TRUE only for the
// caller that cleared the bit (H1); that caller owns the notify and informer
// releases. FALSE means another path ended the session first, and that path owns
// them. *NewActive is the active mask after the call and *Removed the entries the
// session released. Records are NOT otherwise touched here (see
// PryTrcRingReleaseAfterLastSession). The lease timer is not touched here either:
// the caller calls PryTrcMaybeCancelTimer once the ring is settled.
static BOOLEAN PryTrcEndSessionPassive(_In_ UINT32 Idx, _In_ UINT16 Op, _Out_ PUINT32 NewActive,
                                       _Out_ PUINT32 Removed, _Out_ PUINT32 InfMask, _Out_ PUINT32 SysHeld)
{
    KIRQL irql;
    UINT32 bit = 1u << Idx;
    UINT32 newMask;
    BOOLEAN owned = FALSE;
    PRY_TRC_STAMP st;

    *Removed = 0;
    *InfMask = 0;
    *SysHeld = 0;
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    newMask = (UINT32)PryTrcActiveMask;
    if (newMask & bit) {
        owned = TRUE;
        PryTrcStampRead(bit, &st);
        PryTrcEmitRecords(PRY_TRC_META, Op, bit, 0, 0, 0, 0, 0, NULL, 0, &st);
        newMask &= ~bit;
        *InfMask = PryTrcSessions[Idx].InformerMask;
        PryTrcSessions[Idx].InformerMask = 0;
        *SysHeld = PryTrcSessions[Idx].SysHold;          // M7: owned by whoever cleared the bit
        PryTrcSessions[Idx].SysHold = 0;
        PryTrcSeqWriteBegin();
        InterlockedExchange(&PryTrcActiveMask, (LONG)newMask);
        *Removed = PryTrcSweepLocked(bit, newMask == 0);
        PryTrcSeqWriteEnd();
        PryTrcSessions[Idx].TrackedCount = 0;
    }
    *NewActive = newMask;
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
    return owned;
}

static BOOLEAN PryTrcOwedAnyLocked(VOID);

// Cancels the lease timer when no session is active, no ring is kept, and no owed reference is
// pending. A kept ring keeps the tick running so that the 60 s cap (C3) is enforced. Owed
// references keep it running too: a work item whose allocation failed is retried by the next
// tick (A3), and cancelling would leave those references until shutdown. The decision and the
// cancel happen under PryTrcCtlLock, so a START that publishes afterwards always re-arms
// the timer after this point. Caller holds PryTrcCtlLock. Lock order: Ctl -> Ring.
static VOID PryTrcMaybeCancelTimerLocked(VOID)
{
    KIRQL irql;
    BOOLEAN kept;

    if (PryTrcActiveMask != 0) {
        return;
    }
    if (PryTrcOwedAnyLocked() || PryTrcSysArmDeadlineMs != 0) {   // M7: the arm lease needs the tick too
        return;
    }
    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    kept = PryTrcRing.KeepAfterStop;
    KeReleaseSpinLock(&PryTrcRing.Lock, irql);
    if (!kept) {
        KeCancelTimer(&PryTrcTimer);
    }
}

// PASSIVE or DISPATCH. Takes PryTrcCtlLock and calls PryTrcMaybeCancelTimerLocked.
static VOID PryTrcMaybeCancelTimer(VOID)
{
    KIRQL irql;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    PryTrcMaybeCancelTimerLocked();
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
}

// Undoes a published session after a failed START (PASSIVE). Ends the session
// (emitting session_stop, as STOP does: LOW-5) and releases its references only
// if this call ended it (H1). When the lease DPC ended it first, the DPC owns the
// release, so nothing is released twice. A ring this START did not allocate
// (RingAllocated FALSE) is kept for READ rather than discarded (LOW-5): it may hold
// records of an earlier session that was stopped with KEEP.
static VOID PryTrcRollbackStart(_In_ UINT32 Idx, _In_ BOOLEAN RingAllocated)
{
    UINT32 newActive = 0, removed = 0, infMask = 0, sysHeld = 0;

    if (PryTrcEndSessionPassive(Idx, PRY_TRACE_OP_META_SESSION_STOP, &newActive, &removed, &infMask, &sysHeld)) {
        PryNotifyTraceRelease();
        PryTraceInformersRelease(infMask);
        if (sysHeld) {
            PrySysRelease();                               // M7
        }
        if (newActive == 0) {
            PryTrcRingReleaseAfterLastSession(!RingAllocated);
        }
    }
    PryTrcMaybeCancelTimer();
}

// Adds Pid to session Idx (explicit pid or ADD_PID). PASSIVE. Emits META adopted
// (inferred, PROC layout) when the process was not already tracked for the session
// and Emit is TRUE. When the process has already exited, the PROC exit is emitted
// as well and STATUS_PROCESS_IS_TERMINATING is returned (LOW-4). St is the stamp
// of the caller, so a session that ended since then gets nothing.
static NTSTATUS PryTrcAddPid(_In_ UINT32 Idx, _In_ UINT32 Pid, _In_ UINT32 Reason, _In_ BOOLEAN Emit,
                             _In_ const PRY_TRC_STAMP* St)
{
    PEPROCESS proc = NULL;
    NTSTATUS st, ins;
    UINT64 ct;
    UINT32 bit = 1u << Idx;
    UINT32 oldMask = 0, exitMask = 0, parentPid = 0, sessionOfProc = 0, flags = PRY_TRACE_RF_INFERRED, plen;
    KIRQL irql;
    PUNICODE_STRING image = NULL;
    PUCHAR payload = NULL;
    PRY_TRC_STAMP all;

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Pid, &proc);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    // The payload is pool memory (PASSIVE context), allocated before the table is
    // touched: a failed allocation leaves nothing half-tracked.
    if (Emit) {
        payload = (PUCHAR)PryAlloc(PRY_TRACE_MAX_PAYLOAD);
        if (!payload) {
            InterlockedIncrement((volatile LONG*)&PryTrcTrackedDropped);
            ObDereferenceObject(proc);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    ct = (UINT64)PsGetProcessCreateTimeQuadPart(proc);
    if (PryTrcInheritedPpidFn) {
        parentPid = (UINT32)(ULONG_PTR)PryTrcInheritedPpidFn(proc);
    }
    if (PryTrcSessionIdFn) {
        sessionOfProc = (UINT32)PryTrcSessionIdFn(proc);
    }

    // M2: the session bit is re-checked under the lock, because the lease DPC may have
    // ended the session since START or since the previous ADD_PID. The stamp for the exit
    // claim covers EVERY session, so a terminating process's exit reaches each session that
    // held its entry, not only this one. Taken before the lock, as every stamp is.
    PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &all);
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    PryTrcSeqWriteBegin();
    ins = PryTrcInsertLocked(proc, Pid, ct, bit, Reason, parentPid, St, &all, &oldMask, &exitMask);
    PryTrcSeqWriteEnd();
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    if (ins == STATUS_CANCELLED || ins == STATUS_INSUFFICIENT_RESOURCES) {
        if (payload) {
            PryFree(payload);
        }
        ObDereferenceObject(proc);
        return ins;
    }
    // STATUS_SUCCESS or STATUS_PROCESS_IS_TERMINATING: the entry carries the bit.
    if (Emit && !(oldMask & bit)) {
        // SeLocateProcessImageName allocates the name; it is freed below.
        if (!NT_SUCCESS(SeLocateProcessImageName(proc, &image))) {
            image = NULL;
        }
        plen = PryTrcBuildProcPayload(payload, PRY_TRACE_MAX_PAYLOAD, parentPid, 0, 0, sessionOfProc, 0,
                                      image, NULL, &flags);
        PryTrcEmitRecords(PRY_TRC_META, PRY_TRACE_OP_META_ADOPTED, bit, Pid, 0, 0, flags, ct,
                          payload, plen, St);
    }
    if (exitMask) {
        // L2: the exiting thread is not known on this path (the exit was found at insert, not
        // in the exit callback), so the record carries Tid 0.
        PryTrcEmitProcExit(Pid, ct, exitMask, (UINT32)PsGetProcessExitStatus(proc), 0, &all);
    }
    if (image) {
        ExFreePool(image);
    }
    if (payload) {
        PryFree(payload);
    }
    ObDereferenceObject(proc);
    return ins;
}

// MATCH_EXISTING (PASSIVE). Walks the running processes until no more are
// adopted. A process is adopted when a glob matches its image, or when its
// parent is tracked for this session and the session follows children. A
// pry executable (by image leaf) gets a SELF marker instead; SELF is not inherited from the parent
// (round 4). Emits META adopted for
// each adoption. Returns the adoption count through *Adopted.
static NTSTATUS PryTrcAdoptExisting(_In_ UINT32 Idx, _In_ BOOLEAN Follow, _In_ const PRY_TRC_STAMP* St,
                                    _Out_ PUINT32 Adopted)
{
    ULONG size = 1u << 20;
    PUCHAR buf = NULL;
    PUCHAR payload = NULL;                  // one payload buffer per call (pool memory)
    NTSTATUS st = STATUS_SUCCESS;
    UINT32 bit = 1u << Idx;
    UINT32 pass, count = 0;
    NTSTATUS adoptSt = STATUS_SUCCESS;      // first failure; ends the walk (M2 / L6)
    PRY_TRC_IMG* cache = NULL;              // A4: image name per entry, kept across the passes
    UINT32 nEnt = 0, c;

    *Adopted = 0;
    for (;;) {
        if (buf) {
            PryFree(buf);
        }
        buf = (PUCHAR)PryAlloc(size);
        if (!buf) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        st = ZwQuerySystemInformation(PRY_SYS_PROC_INFO_CLASS, buf, size, NULL);
        if (NT_SUCCESS(st)) {
            break;
        }
        // L1: the cap is tested before doubling, so the buffer never grows past 64 MiB.
        if (st != STATUS_INFO_LENGTH_MISMATCH || size >= (64u << 20)) {
            PryFree(buf);
            return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
        }
        size *= 2;
    }

    payload = (PUCHAR)PryAlloc(PRY_TRACE_MAX_PAYLOAD);
    if (!payload) {
        PryFree(buf);
        return STATUS_INSUFFICIENT_RESOURCES;   // START rolls the session back
    }
    // A4: one cache slot per snapshot entry. The walk counts the entries first.
    {
        PUCHAR walk = buf;
        for (;;) {
            PRY_SYS_PROC_INFO* we = (PRY_SYS_PROC_INFO*)walk;
            nEnt++;
            if (!we->NextEntryOffset) {
                break;
            }
            walk += we->NextEntryOffset;
        }
    }
    cache = (PRY_TRC_IMG*)PryAlloc((SIZE_T)nEnt * sizeof(PRY_TRC_IMG));
    if (!cache) {
        PryFree(payload);
        PryFree(buf);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(cache, (SIZE_T)nEnt * sizeof(PRY_TRC_IMG));

    for (pass = 0; ; pass++) {
        BOOLEAN changed = FALSE;
        PUCHAR cur = buf;
        UINT32 eidx = 0;                    // index of the entry in this snapshot (cache key)

        for (;;) {
            PRY_SYS_PROC_INFO* e = (PRY_SYS_PROC_INFO*)cur;
            UINT32 pid = (UINT32)(ULONG_PTR)e->UniqueProcessId;
            UINT32 ppid = (UINT32)(ULONG_PTR)e->InheritedFromProcessId;

            // Pid 0 (idle) and 4 (System) are never adopted.
            if (pid != 0 && pid != 4) {
                PEPROCESS proc = NULL;
                if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) {
                    UINT64 ct = (UINT64)PsGetProcessCreateTimeQuadPart(proc);
                    // A4: the parent is the live InheritedFromUniqueProcessId of this process, read
                    // after the lookup (as PryTrcAddPid does). The snapshot value is the fallback
                    // when the export is missing.
                    if (PryTrcInheritedPpidFn) {
                        ppid = (UINT32)(ULONG_PTR)PryTrcInheritedPpidFn(proc);
                    }
                    PRY_TRC_SNAP self;
                    // HIGH-1: "known" means this session already tracks the process, or the
                    // process is a SELF marker. A process that only another session tracks
                    // is still adopted for this one. A process that has already exited is
                    // not adopted: its exit callback, if it has not run yet, claims any entry.
                    // Adopting it here would emit a create and an exit for a process that is
                    // gone, and a later pass would emit them again (the duplicate exit).
                    BOOLEAN exiting = (PsGetProcessExitStatus(proc) != STATUS_PENDING);
                    BOOLEAN known = exiting || (PryTrcSnapshotPid(pid, &self) && self.CreateTime == ct &&
                                    (((self.Mask & bit) != 0) || self.Reason == PRY_TRC_REASON_SELF));

                    if (!known) {
                        PRY_TRC_SNAP parent;
                        BOOLEAN parentTracked = FALSE, selfImg = FALSE;
                        UINT32 glob = 0, reason;
                        UINT64 pct = 0;

                        if (PryTrcSnapshotPid(ppid, &parent)) {
                            UINT64 live = 0;
                            // L4: the parent entry names a process only while pid ppid still
                            // belongs to that process. A reused pid is not a tracked parent.
                            if (PryTrcCreateTimeOf((HANDLE)(ULONG_PTR)ppid, &live) && live == parent.CreateTime) {
                                parentTracked = (parent.Mask & bit) != 0;
                                pct = parent.CreateTime;
                            }
                        }
                        // Round 4: the image decides SELF (a pry executable), never the parent. The image is
                        // located once per process identity and reused by every pass (A4).
                        PUNICODE_STRING image = NULL;
                            PRY_TRC_IMG* slot = &cache[eidx];
                            if (slot->State == 0 || slot->Ct != ct) {
                                if (slot->State == 1 && slot->Img) {
                                    ExFreePool(slot->Img);
                                }
                                slot->Img = NULL;
                                slot->Ct = ct;
                                slot->State = 2;                 // located: no name
                                if (NT_SUCCESS(SeLocateProcessImageName(proc, &slot->Img)) && slot->Img) {
                                    slot->State = 1;
                                }
                            }
                            image = (slot->State == 1) ? slot->Img : NULL;
                            selfImg = PryTrcImageIsPryBinary(image);
                        if (selfImg) {
                            KIRQL irql;
                            UINT32 mask = 0;
                            BOOLEAN live, marked = FALSE;
                            KeAcquireSpinLock(&PryTrcCtlLock, &irql);
                            live = (PryTrcValidLocked(St) & bit) != 0;     // M2/LOW-1: re-check under the lock
                            if (live) {
                                PryTrcSeqWriteBegin();
                                marked = PryTrcUpsertLocked(pid, ct, 0, PRY_TRC_REASON_SELF, ppid, &mask);
                                if (!marked) {
                                    PryTrcTableFullLocked(bit, St);        // L6/L7: counted and gapped
                                }
                                PryTrcSeqWriteEnd();
                            }
                            KeReleaseSpinLock(&PryTrcCtlLock, irql);
                            // L6: a caller's descendant that cannot be marked is never tracked
                            // instead: START fails rather than track the caller.
                            if (!live) {
                                adoptSt = STATUS_CANCELLED;
                            } else if (!marked) {
                                adoptSt = STATUS_INSUFFICIENT_RESOURCES;
                            }
                            changed = TRUE;
                        } else {
                            if (image) {
                                glob = PryTrcGlobMatch(image, bit);
                            }
                            if (glob || (Follow && parentTracked)) {
                                UINT32 oldMask = 0, exitMask = 0, flags = PRY_TRACE_RF_INFERRED, plen;
                                NTSTATUS ins;
                                KIRQL irql;
                                PRY_TRC_STAMP all;
                                UINT32 sessionOfProc = PryTrcSessionIdFn ? (UINT32)PryTrcSessionIdFn(proc) : 0;

                                reason = glob ? PRY_TRACE_TRK_ROOT : PRY_TRACE_TRK_CHILD;
                                PryTrcStampRead(PRY_TRC_ALL_SESSIONS, &all);   // M2: exit claim covers every session
                                KeAcquireSpinLock(&PryTrcCtlLock, &irql);
                                PryTrcSeqWriteBegin();
                                ins = PryTrcInsertLocked(proc, pid, ct, bit, reason, ppid, St, &all, &oldMask, &exitMask);
                                PryTrcSeqWriteEnd();
                                KeReleaseSpinLock(&PryTrcCtlLock, irql);
                                if (ins == STATUS_CANCELLED) {
                                    adoptSt = STATUS_CANCELLED;        // session ended by the lease
                                } else if (ins == STATUS_INSUFFICIENT_RESOURCES) {
                                    // L6/L7: counted and gapped under the lock (PryTrcInsertLocked)
                                } else {
                                    if (!(oldMask & bit)) {
                                        plen = PryTrcBuildProcPayload(payload, PRY_TRACE_MAX_PAYLOAD, ppid, 0, 0,
                                                                      sessionOfProc, pct, image, NULL, &flags);
                                        PryTrcEmitRecords(PRY_TRC_META, PRY_TRACE_OP_META_ADOPTED, bit, pid, 0, 0,
                                                          flags, ct, payload, plen, St);
                                        if (ins == STATUS_SUCCESS) {
                                            count++;
                                            changed = TRUE;
                                        }
                                    }
                                    if (exitMask) {
                                        // L2: Tid 0, the exiting thread is not known on this path.
                                        PryTrcEmitProcExit(pid, ct, exitMask, (UINT32)PsGetProcessExitStatus(proc),
                                                           0, &all);
                                    }
                                }
                            }
                        }
                    }
                    ObDereferenceObject(proc);
                }
            }
            if (adoptSt != STATUS_SUCCESS) {
                break;                          // the session is gone or cannot be marked
            }
            if (!e->NextEntryOffset) {
                break;
            }
            eidx++;
            cur += e->NextEntryOffset;
        }
        if (adoptSt != STATUS_SUCCESS || !changed) {
            break;
        }
        if (pass + 1 >= PRY_TRC_MATCH_PASSES_MAX) {
            // L5/A4: the walk is still adopting at the bound. The truncation is a gap for this session
            // (counted in TrackedDropped and written as a META gap, as every other drop is) and is logged.
            {
                KIRQL lirql;
                KeAcquireSpinLock(&PryTrcCtlLock, &lirql);
                PryTrcSeqWriteBegin();
                PryTrcTableFullLocked(bit, St);
                PryTrcSeqWriteEnd();
                KeReleaseSpinLock(&PryTrcCtlLock, lirql);
            }
            PryLog("trace: MATCH_EXISTING stopped at the pass bound with adoptions pending");
            break;
        }
    }
    for (c = 0; c < nEnt; c++) {
        if (cache[c].State == 1 && cache[c].Img) {
            ExFreePool(cache[c].Img);
        }
    }
    PryFree(cache);
    PryFree(payload);
    PryFree(buf);
    *Adopted = count;
    return adoptSt;
}

// C3: START re-reads the FILE descriptor. Its export resolution is retried on every call until it
// succeeds; a descriptor that became implemented is attached (under the informer mutex) and the
// supported mask is rebuilt. Sessions that already run are not affected: a new bit only adds a
// class that START can now accept. PASSIVE.
static VOID PryTraceRefreshInformers(VOID)
{
    const PRY_TRACE_INFORMER* d = PryFsInformerDescriptor();

    if (d && d->Implemented && !(PryTraceSupportedMask & PRY_TRC_INF_BIT(0))) {
        KeWaitForSingleObject(&PryTrcInfMutex, Executive, KernelMode, FALSE, NULL);
        PryTraceAttachInformer(0, d);
        KeReleaseMutex(&PryTrcInfMutex, FALSE);
    }
}

// Pids that a session never tracks, whatever the caller asks: 0 (idle) and 4 (System). Round 5.
static BOOLEAN PryTrcPidNeverTracked(_In_ UINT32 Pid)
{
    return (Pid == 0 || Pid == 4) ? TRUE : FALSE;
}

// M7: class bits START accepts now: the informer-backed set plus SYSCALL/OBJECT while the syscall
// subsystem is armed (PENDING or HELD). DISPATCH-safe.
static UINT32 PryTrcSupportedNow(VOID)
{
    return PryTraceSupportedMask | PrySysSupportedClassBits();
}

// TRACE_START (PASSIVE, IOCTL context). Validates everything before changing
// state, then: resolves globs; allocates the ring, table, work item and pool on
// first use; takes the notify and informer references; publishes the session
// (START-caller SELF marker, fields, generation, active bit); arms the lease
// timer; emits session_start; runs MATCH_EXISTING; adds explicit pids. Failures
// after the publish roll the session back (PryTrcRollbackStart). The caller sets
// Out->Status from the result.
NTSTATUS PryTraceCtlStart(_In_ const PRY_TRACE_START_IN* In, _Out_ PRY_TRACE_START_OUT* Out)
{
    NTSTATUS st;
    UINT32 idx, bit, i, g, len, ringMiB;
    PRY_TRC_SESSION* ss;
    BOOLEAN allocRing = FALSE;
    KIRQL irql, ringIrql;
    UINT64 now, deadline;
    UINT32 active, adopted = 0, infMask = 0, ringRetries = 0;
    BOOLEAN sysHeld = FALSE;               // M7: this START holds the syscall reference
    BOOLEAN sysConverted = FALSE;          // M7: that reference converted the PENDING arm (F12)
    PRY_TRC_STAMP stamp;

    RtlZeroMemory(Out, sizeof(*Out));
    PryTraceRefreshInformers();              // C3: a FILE descriptor whose export resolution succeeded since init

    // ---- validate; nothing is changed yet ----
    if (In->SessionId < 1 || In->SessionId > PRY_TRACE_MAX_SESSIONS) {
        return STATUS_INVALID_PARAMETER;
    }
    idx = In->SessionId - 1;
    bit = 1u << idx;
    if (In->ClassMask & PRY_SYS_CLASS_ANY) {
        if (!PrySysSupportedClassBits()) {
            // M7 (MED-1): while a restore is STUCK the typed reason is 18 (BUSY); otherwise not_armed.
            PrySysNoteRefusal(PrySysIsStuck() ? PRY_SYS_R_STUCK : PRY_SYS_R_NOT_ARMED);
            return PrySysIsStuck() ? STATUS_DEVICE_BUSY : STATUS_NOT_SUPPORTED;   // SYSCALL/OBJECT need an armed source
        }
    }
    if (In->ClassMask & ~PryTrcSupportedNow()) {
        return STATUS_NOT_SUPPORTED;     // classes whose informer is not implemented are refused
    }
    // A9: any non-empty subset of the supported classes that are not META. Tracking does not
    // depend on the class bits: the process-create hook follows and records membership from the
    // session mask (st.Mask), and exits claim entries whatever the ClassMask says. The ClassMask only
    // decides which records reach the ring (PryTrcEmitRecords). A FILE-only or REG-only session
    // therefore tracks processes and emits only its own class plus META.
    if (!(In->ClassMask & (PryTrcSupportedNow() & ~PRY_TRC_META_BIT))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (In->Flags & ~PRY_TRC_START_FLAGS) {
        return STATUS_INVALID_PARAMETER;
    }
    if (In->LeaseMs < PRY_TRACE_LEASE_MIN_MS || In->LeaseMs > PRY_TRACE_LEASE_MAX_MS) {
        return STATUS_INVALID_PARAMETER;
    }
    if (In->RingMiB > PRY_TRACE_RING_MIB_MAX || In->Reserved != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (In->GlobCount > PRY_TRACE_MAX_GLOBS || In->PidCount > PRY_TRACE_MAX_PIDS ||
        In->GlobCount + In->PidCount == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < In->PidCount; i++) {
        PEPROCESS probe = NULL;
        // Round 5: pid 0 (idle) and pid 4 (System) are never tracked. Tracking System would record every
        // registry and file operation System performs for any process as belonging to the tracked set.
        if (PryTrcPidNeverTracked(In->Pid[i])) {
            return STATUS_INVALID_PARAMETER;
        }
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)In->Pid[i], &probe))) {
            return STATUS_NOT_FOUND;     // reported before any state change
        }
        ObDereferenceObject(probe);
    }
    if (PryTrcActiveMask & bit) {
        return STATUS_OBJECT_NAME_COLLISION;
    }

    // ---- resolve globs into the (inactive) session slot ----
    ss = &PryTrcSessions[idx];
    RtlZeroMemory(ss->GlobBuf, sizeof(ss->GlobBuf));
    RtlZeroMemory(ss->Glob, sizeof(ss->Glob));
    RtlZeroMemory(ss->GlobIsPath, sizeof(ss->GlobIsPath));
    ss->GlobCount = 0;
    for (g = 0; g < In->GlobCount; g++) {
        len = 0;
        while (len < PRY_TRACE_GLOB_CCH && In->Glob[g][len] != L'\0') {
            len++;
        }
        if (len == 0 || len == PRY_TRACE_GLOB_CCH) {
            return STATUS_INVALID_PARAMETER;    // empty, or not NUL-terminated in the field
        }
        st = PryTrcResolveGlob(In->Glob[g], len, &ss->Glob[g], &ss->GlobIsPath[g],
                               ss->GlobBuf[g], PRY_TRC_GLOB_CHARS);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        ss->GlobCount = g + 1;
    }

    // ---- ring, table, work item, pool (allocated once; ring freed at last STOP/READ) ----
    // L2: the loss state (GapPending, GapRecords/Bytes/FirstSeq/LastSeq and the Dropped
    // totals) is deliberately NOT cleared when the ring is (re)allocated. Sequence numbers
    // are global, so a loss is a fact of the global Seq stream, and the next READ reports
    // it whichever session reads. Clearing it would hide a discard that no READ has seen.
retry_ring:                                 // A7: re-entered when the ring vanished before publish
    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    if (!PryTrcRing.Buf) {
        KeReleaseSpinLock(&PryTrcRing.Lock, irql);
        ringMiB = In->RingMiB ? In->RingMiB : PRY_TRACE_RING_MIB_DEF;
        {
            PUCHAR buf = (PUCHAR)PryAlloc((SIZE_T)ringMiB * 1024u * 1024u);
            if (!buf) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
            PryTrcRing.Buf = buf;
            PryTrcRing.Bytes = ringMiB * 1024u * 1024u;
            PryTrcRing.HeadV = 0;
            PryTrcRing.TailV = 0;
            PryTrcRing.Records = 0;
            PryTrcRing.KeepAfterStop = FALSE;
            KeReleaseSpinLock(&PryTrcRing.Lock, irql);
            allocRing = TRUE;
        }
    } else {
        KeReleaseSpinLock(&PryTrcRing.Lock, irql);
    }
    if (!PryTrcTable) {
        PRY_TRC_SLOT* t = (PRY_TRC_SLOT*)PryAlloc(PRY_TRC_SLOTS * sizeof(PRY_TRC_SLOT));
        if (!t) {
            if (allocRing && PryTrcActiveMask == 0) {
                PryTrcRingReleaseAfterLastSession(FALSE);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        PryTrcTable = t;
    }
    // A3: START allocates no work item. The lease DPC allocates one per request (LOW-2 is kept:
    // every item is bound to PryDeviceObject), and the routine frees it.
    st = PryTrcPoolAlloc();
    if (!NT_SUCCESS(st)) {
        if (allocRing && PryTrcActiveMask == 0) {
            PryTrcRingReleaseAfterLastSession(FALSE);
        }
        return st;
    }

    // ---- references: notify first, then one per requested informer class ----
    st = PryNotifyTraceAcquire();
    if (!NT_SUCCESS(st)) {
        if (allocRing && PryTrcActiveMask == 0) {
            PryTrcRingReleaseAfterLastSession(FALSE);
        }
        return st;
    }
    st = PryTraceInformersAcquire(In->ClassMask & ~PRY_SYS_CLASS_ANY, &infMask);
    if (!NT_SUCCESS(st)) {
        PryNotifyTraceRelease();
        if (allocRing && PryTrcActiveMask == 0) {
            PryTrcRingReleaseAfterLastSession(FALSE);
        }
        return st;
    }
    if (In->ClassMask & PRY_SYS_CLASS_ANY) {
        // M7: the syscall reference, taken before publish. OBJECT is served by the syscall source, not an informer.
        st = PrySysAcquire(In->SessionId, &sysConverted);
        if (!NT_SUCCESS(st)) {
            PryTraceInformersRelease(infMask);
            PryNotifyTraceRelease();
            if (allocRing && PryTrcActiveMask == 0) {
                PryTrcRingReleaseAfterLastSession(FALSE);
            }
            return st;
        }
        sysHeld = TRUE;
    }

    // ---- publish: ring check, START-caller marker, fields, generation, StartSeq, active bit ----
    now = PryTrcNowMs();
    // A2: provisional deadline (see PRY_TRC_PROVISIONAL_MS); replaced after the adoption phases.
    deadline = now + (In->LeaseMs > PRY_TRC_PROVISIONAL_MS ? In->LeaseMs : PRY_TRC_PROVISIONAL_MS);
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    {
        // C3: the lease DPC may have freed a kept ring since the check above. The ring must
        // exist before the session is published, so refuse otherwise.
        BOOLEAN ringOk;

        KeAcquireSpinLock(&PryTrcRing.Lock, &ringIrql);
        ringOk = PryTrcRing.Buf != NULL;
        KeReleaseSpinLock(&PryTrcRing.Lock, ringIrql);
        if (!ringOk) {
            // A7: the lease DPC freed a kept ring after the check above. The references taken for
            // this attempt are released (H1), and the ring is allocated again: a bounded retry.
            KeReleaseSpinLock(&PryTrcCtlLock, irql);
            PryTraceInformersRelease(infMask);
            PryNotifyTraceRelease();
            if (sysHeld) {
                PrySysUnacquire(sysConverted);        // F12: never a teardown of the arm; restores PENDING
                sysHeld = FALSE;
            }
            if (++ringRetries <= PRY_TRC_START_RING_RETRIES) {
                infMask = 0;
                goto retry_ring;
            }
            return STATUS_DEVICE_BUSY;
        }
    }
    {
        PEPROCESS self = PsGetCurrentProcess();
        UINT32 oldMask = 0;
        BOOLEAN marked;
        PryTrcSeqWriteBegin();
        marked = PryTrcUpsertLocked((UINT32)(ULONG_PTR)PsGetCurrentProcessId(),
                                    (UINT64)PsGetProcessCreateTimeQuadPart(self),
                                    0, PRY_TRC_REASON_SELF, 0, &oldMask);
        PryTrcSeqWriteEnd();
        if (!marked) {
            // L6: refuse rather than track the caller. The session is not published, so
            // only the references taken above are undone (H1: exactly one release each).
            InterlockedIncrement((volatile LONG*)&PryTrcTrackedDropped);
            KeReleaseSpinLock(&PryTrcCtlLock, irql);
            PryTraceInformersRelease(infMask);
            PryNotifyTraceRelease();
            if (sysHeld) {
                PrySysUnacquire(sysConverted);        // F12: never a teardown of the arm; restores PENDING
                sysHeld = FALSE;
            }
            if (allocRing && PryTrcActiveMask == 0) {
                PryTrcRingReleaseAfterLastSession(FALSE);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    ss->ClassMask = In->ClassMask & PryTrcSupportedNow();
    ss->Flags = In->Flags;
    ss->LeaseMs = In->LeaseMs;
    ss->DeadlineMs = deadline;
    ss->TrackedCount = 0;
    ss->InformerMask = infMask;
    ss->SysHold = sysHeld ? 1u : 0u;             // M7
    InterlockedExchange64((volatile LONG64*)&ss->EventsFiltered, 0);
    ss->Gen = ss->Gen + 1;                       // LOW-1: a new generation, before the bit is set
    // LOW-3: StartSeq is captured here, under Ring.Lock and before the bit is published. Any
    // record emitted for this session therefore has Seq >= StartSeq.
    KeAcquireSpinLock(&PryTrcRing.Lock, &ringIrql);
    Out->StartSeq = PryTrcRing.NextSeq + 1;
    Out->RingBytes = PryTrcRing.Bytes;
    ss->EventsEmitted = 0;
    KeReleaseSpinLock(&PryTrcRing.Lock, ringIrql);
    active = (UINT32)PryTrcActiveMask | bit;
    InterlockedExchange(&PryTrcActiveMask, (LONG)active);
    PryTrcStampRead(bit, &stamp);
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    PryTrcArmTimer();
    PryTrcEmitRecords(PRY_TRC_META, PRY_TRACE_OP_META_SESSION_START, bit, 0, 0, 0, 0, 0, NULL, 0, &stamp);

    // ---- already-running matches, then explicit pids ----
    if (In->Flags & PRY_TRACE_F_MATCH_EXISTING) {
        st = PryTrcAdoptExisting(idx, (In->Flags & PRY_TRACE_F_FOLLOW_CHILDREN) != 0, &stamp, &adopted);
        if (!NT_SUCCESS(st)) {
            // Roll back: a session never reports success half-adopted.
            PryTrcRollbackStart(idx, allocRing);
            return st;
        }
    }
    for (i = 0; i < In->PidCount; i++) {
        st = PryTrcAddPid(idx, In->Pid[i], PRY_TRACE_TRK_EXPLICIT, TRUE, &stamp);
        if (!NT_SUCCESS(st)) {
            // Same rollback as a failed MATCH_EXISTING: a session never reports success
            // half-configured (a pid that exited meanwhile: STATUS_PROCESS_IS_TERMINATING,
            // or the lease ending the session during START: STATUS_CANCELLED).
            PryTrcRollbackStart(idx, allocRing);
            return st;
        }
    }

    // A2/A5: the lease starts now, after the adoption phases, and the session must still be
    // active. A session that the lease DPC ended during START (its bit is clear, and the DPC owns
    // the references) is not reported as started.
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    if (PryTrcActiveMask & bit) {
        ss->DeadlineMs = PryTrcNowMs() + In->LeaseMs;
        ss->LeaseMs = In->LeaseMs;
        active = 1;
    } else {
        active = 0;
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
    if (!active) {
        PryTrcRollbackStart(idx, allocRing);     // a no-op for the references: the DPC released them
        return STATUS_CANCELLED;
    }

    Out->AdoptedExisting = adopted;
    Out->RingBytes = PryTrcRing.Bytes;
    return STATUS_SUCCESS;
}

// ------------------------------------------------------- session control

// TRACE_STOP (PASSIVE). Stopping an inactive session succeeds (cleanup must
// always work). Flags bit0 KEEP keeps pending records for READ when this is the
// last active session; without KEEP, pending records are discarded and the
// discard is reported as a gap. Only the last session frees the ring.
NTSTATUS PryTraceCtlStop(_In_ UINT32 SessionId, _In_ UINT32 Flags, _Out_ PUINT32 TrackedAtStop)
{
    UINT32 idx, newActive = 0, infMask = 0, sysHeld = 0;

    *TrackedAtStop = 0;
    if (SessionId < 1 || SessionId > PRY_TRACE_MAX_SESSIONS || (Flags & ~PRY_TRACE_STOP_F_KEEP)) {
        return STATUS_INVALID_PARAMETER;
    }
    idx = SessionId - 1;
    // Fast idempotence test. The authoritative test is the ownership result below (H1).
    if (!(PryTrcActiveMask & (1 << idx))) {
        return STATUS_SUCCESS;
    }
    if (!PryTrcEndSessionPassive(idx, PRY_TRACE_OP_META_SESSION_STOP, &newActive, TrackedAtStop, &infMask, &sysHeld)) {
        // The lease DPC ended this session after the test above. The DPC owns the
        // release, the lease_expired record and the ring policy.
        return STATUS_SUCCESS;
    }
    PryNotifyTraceRelease();      // the single release for this session (H1)
    PryTraceInformersRelease(infMask);
    if (sysHeld) {
        PrySysRelease();          // M7: the syscall reference; the last one restores the slot
    }
    if (newActive == 0) {
        PryTrcRingReleaseAfterLastSession((Flags & PRY_TRACE_STOP_F_KEEP) != 0);
    }
    PryTrcMaybeCancelTimer();
    return STATUS_SUCCESS;
}

// TRACE_HEARTBEAT (PASSIVE). Refreshes the lease. STATUS_NOT_FOUND tells the
// agent its session was already disarmed.
NTSTATUS PryTraceCtlHeartbeat(_In_ UINT32 SessionId, _In_ UINT32 LeaseMs, _Out_ PUINT32 RemainingMs)
{
    KIRQL irql;
    UINT32 idx;
    NTSTATUS st = STATUS_NOT_FOUND;

    *RemainingMs = 0;
    if (SessionId < 1 || SessionId > PRY_TRACE_MAX_SESSIONS ||
        LeaseMs < PRY_TRACE_LEASE_MIN_MS || LeaseMs > PRY_TRACE_LEASE_MAX_MS) {
        return STATUS_INVALID_PARAMETER;
    }
    idx = SessionId - 1;
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    if (PryTrcActiveMask & (1 << idx)) {
        PryTrcSessions[idx].LeaseMs = LeaseMs;
        PryTrcSessions[idx].DeadlineMs = PryTrcNowMs() + LeaseMs;
        *RemainingMs = LeaseMs;
        st = STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
    return st;
}

// TRACE_ADD_PID (PASSIVE). Explicit pids are tracked for the session; their
// children follow the session's FOLLOW_CHILDREN setting.
NTSTATUS PryTraceCtlAddPid(_In_ UINT32 SessionId, _In_ UINT32 Pid, _In_ UINT32 Flags)
{
    UINT32 idx;
    PRY_TRC_STAMP st;

    if (SessionId < 1 || SessionId > PRY_TRACE_MAX_SESSIONS || PryTrcPidNeverTracked(Pid) || Flags != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    idx = SessionId - 1;
    if (!(PryTrcActiveMask & (1 << idx))) {
        return STATUS_NOT_FOUND;
    }
    PryTrcStampRead(1u << idx, &st);
    return PryTrcAddPid(idx, Pid, PRY_TRACE_TRK_EXPLICIT, TRUE, &st);
}

// TRACE_STATS (PASSIVE). Snapshot of counters. Lock order CtlLock then Ring.Lock
// is never reversed (emission takes Ring.Lock only).
VOID PryTraceCtlStats(_In_ UINT32 SessionId, _Out_ PRY_TRACE_STATS_OUT* Out)
{
    KIRQL irql;
    UINT32 i, active, infActive = 0, infPartial = 0, k;
    UINT64 now = PryTrcNowMs();

    // The informer refcounts are read under their mutex (PASSIVE), before the spinlocks.
    KeWaitForSingleObject(&PryTrcInfMutex, Executive, KernelMode, FALSE, NULL);
    for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
        if (PryTraceInformerRefs[k] > 0) {
            infActive |= PRY_TRC_INF_BIT(k);
            // (C) an active informer whose descriptor says its coverage is partial
            if (PryTraceInformers[k] && PryTraceInformers[k]->PartialCoverage) {
                infPartial |= PRY_TRC_INF_BIT(k);
            }
        }
    }
    KeReleaseMutex(&PryTrcInfMutex, FALSE);

    RtlZeroMemory(Out, sizeof(*Out));
    Out->Status = STATUS_SUCCESS;
    // (A) per-informer drop totals, index = slot (0 FILE, 1 REG, 2 HANDLE, 3 OBJECT). Read
    // outside the spinlocks: each getter reads interlocked counters only.
    for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
        const PRY_TRACE_INFORMER* d = PryTraceInformers[k];
        Out->InformerDropped[k] = (d && d->Dropped) ? d->Dropped() : 0;
    }
    Out->InformerPartialMask = infPartial;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    active = (UINT32)PryTrcActiveMask;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        PRY_TRACE_SESSION_STATS* st = &Out->Session[i];
        UINT32 bit = 1u << i;
        st->Active = (active & bit) ? 1u : 0u;
        st->Tracked = PryTrcSessions[i].TrackedCount;
        if ((active & bit) && PryTrcSessions[i].DeadlineMs > now) {
            st->LeaseRemainingMs = (UINT32)(PryTrcSessions[i].DeadlineMs - now);
        }
    }
    Out->TrackedTotal = (UINT32)PryTrcLive;
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        Out->Session[i].EventsEmitted = PryTrcSessions[i].EventsEmitted;
        Out->Session[i].EventsFiltered = (UINT64)PryTrcSessions[i].EventsFiltered;
    }
    Out->RingCapacity = PryTrcRing.Buf ? PryTrcRing.Bytes : 0;
    Out->RingUsed = PryTrcRing.HeadV - PryTrcRing.TailV;
    Out->DroppedRecords = PryTrcRing.DroppedRecords;
    Out->DroppedBytes = PryTrcRing.DroppedBytes;
    Out->NextSeq = PryTrcRing.NextSeq;
    KeReleaseSpinLock(&PryTrcRing.Lock, irql);

    Out->InflightCallbacks = (UINT32)PryTrcInFlight;
    Out->TrackedDropped = (UINT64)PryTrcTrackedDropped;
    Out->IrqlSkips = (UINT64)PryTrcIrqlSkips;
    Out->LockedFallbacks = (UINT64)PryTrcLockedFallbacks;
    Out->SupportedClassMask = PryTraceSupportedMask;
    Out->ActiveInformerMask = infActive;
    {
        // M7: the syscall summary (full detail is SYSCALL_STATS).
        PRY_SYS_STATS_OUT sy;
        PrySysCtlStats(&sy);
        Out->SyscallState = sy.State;
        Out->SyscallReason = sy.Reason;
        Out->SyscallStored = sy.Stored;
        Out->SyscallCounted = sy.Counted;
        Out->SyscallKmodeExcluded = sy.KmodeExcluded;
        Out->SyscallRingDropped = sy.RingDropped;
        Out->SyscallToctou = sy.Toctou;
        Out->SyscallEmitted = sy.Emitted;
    }

    if (SessionId != 0) {
        for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
            if (i != SessionId - 1) {
                RtlZeroMemory(&Out->Session[i], sizeof(Out->Session[i]));
            }
        }
    }
}

// TRACE_TRACKED (PASSIVE). Lists the entries the session tracks (SELF markers
// are not reported). Writes the header, then up to Max entries that fit.
NTSTATUS PryTraceCtlTracked(_In_ UINT32 SessionId, _In_ UINT32 Max, _Out_writes_bytes_(CapBytes) PVOID Buf,
                            _In_ SIZE_T CapBytes, _Out_ PUINT32 Count)
{
    KIRQL irql;
    PRY_TRACE_TRACKED_HDR* hdr = (PRY_TRACE_TRACKED_HDR*)Buf;
    PRY_TRACE_TRACKED_ENTRY* out = (PRY_TRACE_TRACKED_ENTRY*)((PUCHAR)Buf + sizeof(*hdr));
    SIZE_T capacity = (CapBytes - sizeof(*hdr)) / sizeof(PRY_TRACE_TRACKED_ENTRY);
    UINT32 limit, written = 0, i, bit;
    BOOLEAN truncated = FALSE;

    *Count = 0;
    RtlZeroMemory(hdr, sizeof(*hdr));
    if (SessionId < 1 || SessionId > PRY_TRACE_MAX_SESSIONS) {
        return STATUS_INVALID_PARAMETER;
    }
    bit = 1u << (SessionId - 1);
    limit = (Max < capacity) ? Max : (UINT32)capacity;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    if (PryTrcTable) {
        for (i = 0; i < PRY_TRC_SLOTS; i++) {
            PRY_TRC_SLOT* s = &PryTrcTable[i];
            if (s->State != PRY_TRC_SLOT_LIVE || !(s->Mask & bit) || s->Reason == PRY_TRC_REASON_SELF) {
                continue;
            }
            if (written >= limit) {
                truncated = TRUE;
                break;
            }
            out[written].Pid = s->Pid;
            out[written].Flags = s->Reason;
            out[written].CreateTime = s->CreateTime;
            out[written].ParentPid = s->ParentPid;
            out[written].Reserved = 0;
            written++;
        }
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    hdr->Count = written;
    hdr->Status = truncated ? (UINT32)STATUS_BUFFER_OVERFLOW : (UINT32)STATUS_SUCCESS;
    *Count = written;
    return truncated ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

// TRACE_READ (PASSIVE). Drains the ring oldest-first into Buf (after a
// READ header). If records were lost since the last READ, a synthesized META
// gap record comes first. Copies are done in chunks so that producers are
// never stalled for long. A kept ring is freed once it is empty and no session
// is left.
NTSTATUS PryTraceCtlRead(_In_ UINT32 MaxBytes, _Out_writes_bytes_(CapBytes) PVOID Buf,
                         _In_ SIZE_T CapBytes, _Out_ PSIZE_T TotalBytes)
{
    PRY_TRACE_READ_HDR* hdr;
    PUCHAR out;
    SIZE_T outCap;
    UINT32 limit, written = 0, count = 0;
    UINT64 lastSeq = 0;
    BOOLEAN gapDone = FALSE;
    KIRQL irql;
    PUCHAR victim = NULL;

    // B2: the size check comes first. On the too-small path nothing is written and outCap
    // is not computed. The caller must offer room for the largest record (the header plus
    // PRY_TRC_REC_MAX), or no progress would ever be possible.
    if (CapBytes < PRY_TRACE_READ_MIN_OUT) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    hdr = (PRY_TRACE_READ_HDR*)Buf;
    out = (PUCHAR)Buf + sizeof(*hdr);
    outCap = CapBytes - sizeof(*hdr);
    *TotalBytes = sizeof(*hdr);
    RtlZeroMemory(hdr, sizeof(*hdr));
    limit = (MaxBytes && MaxBytes < outCap) ? MaxBytes : (UINT32)outCap;
    if (limit < PRY_TRC_REC_MAX) {
        limit = PRY_TRC_REC_MAX;           // same reason: never a zero-progress read
    }

    for (;;) {
        BOOLEAN done = FALSE;
        UINT32 chunkEnd = (written > 0xFFFFFFFFu - PRY_TRC_READ_CHUNK) ? 0xFFFFFFFFu : written + PRY_TRC_READ_CHUNK;

        KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
        if (!gapDone) {
            // Losses since the last READ are reported first, even when the ring
            // itself has been released meanwhile.
            gapDone = TRUE;
            if (PryTrcRing.GapPending) {
                PRY_TRACE_REC gh;
                PRY_TRACE_GAP_PAYLOAD gp;
                LARGE_INTEGER now;
                KeQuerySystemTimePrecise(&now);
                RtlZeroMemory(&gh, sizeof(gh));
                RtlZeroMemory(&gp, sizeof(gp));
                gh.Size = PRY_TRC_GAP_REC_SIZE;
                gh.Class = PRY_TRC_META;
                gh.Op = PRY_TRACE_OP_META_GAP;
                gh.Time100ns = (UINT64)now.QuadPart;
                gh.PayloadLen = sizeof(gp);
                gp.DroppedRecords = PryTrcRing.GapRecords;
                gp.DroppedBytes = PryTrcRing.GapBytes;
                gp.FirstLostSeq = PryTrcRing.GapFirstSeq;
                gp.LastLostSeq = PryTrcRing.GapLastSeq;
                RtlCopyMemory(out + written, &gh, sizeof(gh));
                RtlCopyMemory(out + written + sizeof(gh), &gp, sizeof(gp));
                written += PRY_TRC_GAP_REC_SIZE;
                count++;
                PryTrcRing.GapPending = FALSE;
                PryTrcRing.GapRecords = 0;
                PryTrcRing.GapBytes = 0;
            }
        }
        if (!PryTrcRing.Buf) {
            done = TRUE;
        } else {
            for (;;) {
                UINT32 off, size;
                UINT16 cls;
                UINT64 seq;

                if (PryTrcRing.HeadV == PryTrcRing.TailV) {
                    done = TRUE;
                    break;
                }
                off = PryTrcPhys(&PryTrcRing, PryTrcRing.TailV);
                size = *(UINT32*)(PryTrcRing.Buf + off);
                cls = *(UINT16*)(PryTrcRing.Buf + off + 4);
                seq = 0;
                // H2: Seq exists only in a real record (never in an 8-byte filler), so it is
                // read after the class check, just before the copy. The bound is checked in 64 bits.
                if (size < 8 || (size & 7) || (UINT64)off + size > PryTrcRing.Bytes ||
                    (cls != PRY_TRC_FILLER_CLASS && size < PRY_TRC_HDR_BYTES)) {
                    // Cannot happen (the writer only emits 8-aligned records that never wrap).
                    PryLog("trace read: corrupt record at %x, resetting ring", off);
                    PryTrcRingNoteGapLocked(&PryTrcRing, PryTrcRing.Records ? PryTrcRing.Records : 1,
                                            PryTrcRing.HeadV - PryTrcRing.TailV);   // L8: reported by the next READ
                    PryTrcRing.DroppedRecords += PryTrcRing.Records;
                    PryTrcRing.DroppedBytes += PryTrcRing.HeadV - PryTrcRing.TailV;
                    PryTrcRing.TailV = PryTrcRing.HeadV;
                    PryTrcRing.Records = 0;
                    done = TRUE;
                    break;
                }
                if (cls == PRY_TRC_FILLER_CLASS) {
                    PryTrcRing.TailV += size;
                    continue;
                }
                if (written + size > limit) {
                    done = TRUE;               // the caller's buffer is full
                    break;
                }
                if (written >= chunkEnd) {
                    break;                     // give producers a turn; come back
                }
                seq = *(UINT64*)(PryTrcRing.Buf + off + 8);
                RtlCopyMemory(out + written, PryTrcRing.Buf + off, size);
                written += size;
                count++;
                lastSeq = seq;
                PryTrcRing.TailV += size;
                PryTrcRing.Records--;
            }
        }
        KeReleaseSpinLock(&PryTrcRing.Lock, irql);
        if (done) {
            break;
        }
    }

    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    hdr->Status = (UINT32)STATUS_SUCCESS;
    hdr->Count = count;
    hdr->Bytes = written;
    hdr->LastSeq = lastSeq;
    hdr->DroppedRecordsTotal = PryTrcRing.DroppedRecords;
    hdr->DroppedBytesTotal = PryTrcRing.DroppedBytes;
    hdr->RingCapacityBytes = PryTrcRing.Buf ? PryTrcRing.Bytes : 0;
    hdr->RingUsedBytes = PryTrcRing.HeadV - PryTrcRing.TailV;
    if (PryTrcRing.KeepAfterStop && PryTrcActiveMask == 0 && PryTrcRing.HeadV == PryTrcRing.TailV &&
        !PryTrcRing.GapPending && PryTrcRing.Buf) {
        // Drained after the last session ended: release the kept ring.
        victim = PryTrcRing.Buf;
        PryTrcRing.Buf = NULL;
        PryTrcRing.HeadV = 0;
        PryTrcRing.TailV = 0;
        PryTrcRing.Records = 0;
        PryTrcRing.KeepAfterStop = FALSE;
    }
    KeReleaseSpinLock(&PryTrcRing.Lock, irql);
    if (victim) {
        PryFree(victim);
        PryTrcMaybeCancelTimer();           // the drained ring was the last reason to tick
    }

    *TotalBytes = sizeof(*hdr) + written;
    return STATUS_SUCCESS;
}

// ------------------------------------------------------------ lease and unload

// M7: the lease of a PENDING or LEARNING syscall arm. 0 clears it. Takes CtlLock (SysLock is never
// held here: SysSrcHal.c calls this from its PASSIVE paths under SysLock, which is the allowed order).
VOID PryTraceSysSetArmDeadline(UINT64 DeadlineMs, ULONG ArmGen)
{
    KIRQL irql;

    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    PryTrcSysArmDeadlineMs = DeadlineMs;
    PryTrcSysArmGen = ArmGen;
    if (DeadlineMs != 0) {
        PryTrcArmTimer();
    } else {
        PryTrcMaybeCancelTimerLocked();
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
}

static IO_WORKITEM_ROUTINE PryTrcWorkRoutine;

// Lease tick (DISPATCH, every PRY_TRC_TICK_MS). Disarms every session whose
// deadline has passed. For each one it writes lease_expired while the session
// is still active, clears its bit, sweeps its entries, moves its references to
// PryTrcOwed (the work item releases them at PASSIVE), and keeps pending records
// readable.
// True when any owed count is pending. Caller holds CtlLock (DISPATCH). IRQL: DISPATCH.
static BOOLEAN PryTrcOwedAnyLocked(VOID)
{
    UINT32 k;
    for (k = 0; k < PRY_TRC_OWED_KINDS; k++) {
        if (PryTrcOwed[k] != 0) {
            return TRUE;
        }
    }
    return FALSE;
}

static VOID PryTrcLeaseDpc(_In_ PKDPC Dpc, _In_opt_ PVOID Context, _In_opt_ PVOID Arg1, _In_opt_ PVOID Arg2)
{
    UINT64 now = PryTrcNowMs();
    UINT32 active, expired = 0, newMask, i, k;
    PRY_TRC_STAMP st;

    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Arg1);
    UNREFERENCED_PARAMETER(Arg2);

    KeAcquireSpinLockAtDpcLevel(&PryTrcCtlLock);
    active = (UINT32)PryTrcActiveMask;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if ((active & (1u << i)) && now > PryTrcSessions[i].DeadlineMs) {
            expired |= 1u << i;
        }
    }
    if (expired) {
        newMask = active & ~expired;
        PryTrcStampRead(expired, &st);
        // The lease_expired records are written while the sessions are still active.
        for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
            if (expired & (1u << i)) {
                PryTrcEmitRecords(PRY_TRC_META, PRY_TRACE_OP_META_LEASE_EXPIRED, 1u << i, 0, 0, 0, 0, 0,
                                  NULL, 0, &st);
            }
        }
        PryTrcSeqWriteBegin();
        for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
            if (expired & (1u << i)) {
                (void)PryTrcSweepLocked(1u << i, newMask == 0);
                // One notify reference, and one per informer class, owed by this session.
                // M7: and the syscall reference, when this session holds it.
                if (PryTrcSessions[i].SysHold) {
                    InterlockedIncrement(&PryTrcOwed[PRY_TRC_OWED_SYS]);
                    PryTrcSessions[i].SysHold = 0;
                }
                InterlockedIncrement(&PryTrcOwed[0]);
                for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
                    if (PryTrcSessions[i].InformerMask & PRY_TRC_INF_BIT(k)) {
                        InterlockedIncrement(&PryTrcOwed[1 + k]);
                    }
                }
                PryTrcSessions[i].InformerMask = 0;
                PryTrcSessions[i].TrackedCount = 0;
            }
        }
        PryTrcSeqWriteEnd();
        InterlockedExchange(&PryTrcActiveMask, (LONG)newMask);
        if (newMask == 0) {
            // The last session ended: keep the ring for READ if it has records. C3 starts
            // the 60 s clock here.
            KeAcquireSpinLockAtDpcLevel(&PryTrcRing.Lock);
            if (PryTrcRing.Buf) {
                PryTrcRing.KeepAfterStop = TRUE;
                PryTrcKeepSinceMs = now;
            }
            KeReleaseSpinLockFromDpcLevel(&PryTrcRing.Lock);
        }
    }
    // M7: a PENDING or LEARNING syscall arm with no START by its deadline owes its arm reference.
    if (PryTrcSysArmDeadlineMs != 0 && now > PryTrcSysArmDeadlineMs) {
        PryTrcSysArmDeadlineMs = 0;
        PryTrcSysArmOwedGen = PryTrcSysArmGen;
        InterlockedIncrement(&PryTrcOwed[PRY_TRC_OWED_ARM]);
    }
    // A3 (H1, LOW-2, M4): the DPC is the only place that queues a work item. It queues one when
    // owed counts are pending, no routine is responsible for them (PryTrcWorkQueued is clear) and
    // shutdown has not begun. Each request gets its own item, allocated here (legal at
    // DISPATCH_LEVEL, NonPaged) and freed by the routine that runs it. An allocation failure leaves
    // the owed counts pending, and the next tick retries. Every item is bound to PryDeviceObject.
    if (!PryTrcClosing && !PryTrcWorkQueued && PryTrcOwedAnyLocked()) {
        PIO_WORKITEM item = IoAllocateWorkItem(PryDeviceObject);
        if (item) {
            InterlockedExchange(&PryTrcWorkQueued, 1);
            InterlockedIncrement(&PryTrcWorkOutstanding);
            IoQueueWorkItem(item, PryTrcWorkRoutine, DelayedWorkQueue, item);
        }
    }
    // C3: with no session left, a kept ring is freed once it is 60 s old (its pending
    // records are discarded and counted as a gap). The free happens under PryTrcCtlLock,
    // so a START that publishes concurrently either sees the ring or is refused (below).
    if (PryTrcActiveMask == 0) {
        BOOLEAN keep;
        UINT64 since;

        KeAcquireSpinLockAtDpcLevel(&PryTrcRing.Lock);
        keep = PryTrcRing.KeepAfterStop;
        since = PryTrcKeepSinceMs;
        KeReleaseSpinLockFromDpcLevel(&PryTrcRing.Lock);
        if (keep && now - since >= PRY_TRC_KEEP_CAP_MS) {
            PryTrcRingReleaseAfterLastSession(FALSE);
        }
        // Cancel the tick only when neither a session nor a kept ring remains.
        PryTrcMaybeCancelTimerLocked();
    }
    KeReleaseSpinLockFromDpcLevel(&PryTrcCtlLock);
}

// Releases the references owed by expired sessions (PASSIVE). Context is the work item the
// DPC queued for this request (A3). The routine owns the item: it frees it with IoFreeWorkItem
// before it returns, and it does not touch the item afterwards. The I/O manager holds a
// reference on PryDeviceObject while a routine runs (IoQueueWorkItem); that is the documented
// lifetime rule this design relies on for the driver image. See the Work item paragraph.
// Each pass takes the owed counts and, when there are none, clears PryTrcWorkQueued, both under
// CtlLock. A DPC adds owed counts under the same lock, so it either precedes the pass (the pass
// takes them) or follows the clear (the DPC sees the flag clear and queues a new item). Once
// PryTrcClosing is set the routine stops and leaves the remaining owed counts to shutdown's
// step 5. PryTrcWorkOutstanding counts queued and running items: incremented when the DPC
// queues, decremented as the routine's last statement, after IoFreeWorkItem.
// Release order of the owed kinds in the work routine: syscall session, syscall arm, notify, informers 0..3.
static const UINT32 PryTrcOwedOrder[] = { PRY_TRC_OWED_SYS, PRY_TRC_OWED_ARM, 0u, 1u, 2u, 3u, 4u };
C_ASSERT(PRY_TRACE_INFORMER_SLOTS == 4);
C_ASSERT(ARRAYSIZE(PryTrcOwedOrder) == PRY_TRC_OWED_KINDS);

static VOID PryTrcWorkRoutine(_In_ PDEVICE_OBJECT DeviceObject, _In_opt_ PVOID Context)
{
    KIRQL irql;
    UINT32 k, o;
    ULONG armGen = 0;
    PIO_WORKITEM item = (PIO_WORKITEM)Context;

    UNREFERENCED_PARAMETER(DeviceObject);
    for (;;) {
        LONG n[PRY_TRC_OWED_KINDS];
        BOOLEAN any = FALSE;

        KeAcquireSpinLock(&PryTrcCtlLock, &irql);
        if (PryTrcClosing) {
            InterlockedExchange(&PryTrcWorkQueued, 0);
            KeReleaseSpinLock(&PryTrcCtlLock, irql);
            break;
        }
        for (k = 0; k < PRY_TRC_OWED_KINDS; k++) {
            n[k] = InterlockedExchange(&PryTrcOwed[k], 0);
            if (n[k] != 0) {
                any = TRUE;
            }
        }
        armGen = PryTrcSysArmOwedGen;                // M7: the generation of the arm lease these counts belong to
        if (!any) {
            InterlockedExchange(&PryTrcWorkQueued, 0);
            KeReleaseSpinLock(&PryTrcCtlLock, irql);
            break;
        }
        KeReleaseSpinLock(&PryTrcCtlLock, irql);
        // Round 5: the lease expiry that owes references is visible in the log (PASSIVE, the routine; not the DPC).
        PryLog("trace: work routine releases owed references: notify=%ld file=%ld reg=%ld handle=%ld object=%ld",
               (LONG)n[0], (LONG)n[1], (LONG)n[2], (LONG)n[3], (LONG)n[4]);

        // Order (speed review): the syscall kinds first. Their release restores the hal_etw slot, which ends a
        // machine-wide cost; the notify and informer releases (with their own drain waits) follow. The kinds
        // are independent references, so the order changes no guarantee.
        for (o = 0; o < PRY_TRC_OWED_KINDS; o++) {
            k = PryTrcOwedOrder[o];
            while (n[k] > 0) {
                n[k]--;
                if (k == 0) {
                    PryNotifyTraceRelease();
                } else if (k == PRY_TRC_OWED_SYS) {
                    PrySysReleaseOwedFromWorkRoutine();      // M7: a session's reference, PASSIVE, no CtlLock held
                } else if (k == PRY_TRC_OWED_ARM) {
                    PrySysExpireArm(armGen);                 // M7: the arm's lease of that generation; a stale one is a no-op
                } else {
                    PryTraceInformerRelease(k - 1);
                }
            }
        }
    }
    IoFreeWorkItem(item);                       // the routine's own item; not touched after this
    InterlockedDecrement(&PryTrcWorkOutstanding);   // last statement
}

// PASSIVE_LEVEL, once, at DriverEntry, before any callback can be registered.
// Allocates nothing and cannot fail. The informer table is attached from the
// descriptors of the informer files.
VOID PryTraceInit(VOID)
{
    UNICODE_STRING name;

    KeInitializeSpinLock(&PryTrcCtlLock);
    KeInitializeSpinLock(&PryTrcRing.Lock);
    PrySysInit();                                 // M7: syscall source (fast mutex, decode event)
    InterlockedExchange(&PryTrcClosing, 0);     // M4: a fresh init is not closing (shutdown sets it)
    InterlockedExchange(&PryTrcUnloadingFlag, 0);   // B3: not unloading until shutdown starts
    KeInitializeTimer(&PryTrcTimer);
    KeInitializeDpc(&PryTrcDpc, PryTrcLeaseDpc, NULL);
    KeInitializeMutex(&PryTrcInfMutex, 0);

    // Informer table (Part 2): FILE, REG, HANDLE, OBJECT. A placeholder descriptor
    // (Implemented FALSE) leaves its class out of the supported mask.
    PryTraceAttachInformer(0, PryFsInformerDescriptor());
    PryTraceAttachInformer(1, PryRegInformerDescriptor());
    PryTraceAttachInformer(2, PryTrcHandleInformerDescriptor());
    PryTraceAttachInformer(3, PryObInformerDescriptor());

    // Undocumented exports, resolved at runtime (same pattern as Notify.c).
    RtlInitUnicodeString(&name, L"PsGetProcessSessionId");
    PryTrcSessionIdFn = (PRY_TRC_SESSION_ID_FN)MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"PsGetProcessInheritedFromUniqueProcessId");
    PryTrcInheritedPpidFn = (PRY_TRC_INHERITED_PPID_FN)MmGetSystemRoutineAddress(&name);
    // Round 5: the resolution result is in the log. Without PsGetProcessSessionId the SessionOfProc field is 0.
    PryLog("trace: PsGetProcessSessionId %s, PsGetProcessInheritedFromUniqueProcessId %s",
           PryTrcSessionIdFn ? "resolved" : "NOT resolved", PryTrcInheritedPpidFn ? "resolved" : "NOT resolved");
}

// PASSIVE_LEVEL, DriverUnload path (service route). Ends every session, releases every
// notify and informer reference the module holds, waits for the lease work item and
// the hooks in flight, then frees the work item, the ring, the pool and the table.
//
// Order (H3, M1, LOW-2, M4):
//   1. Set PryTrcClosing and clear the active mask UNDER PryTrcCtlLock, so the lease DPC
//      can no longer expire or queue anything, read out every session's holdings, and
//      clear the table.
//   2. Cancel the timer and flush the DPC, which also waits for a DPC already running.
//   3. Clear the mask again: a DPC that ran before the flush may have written one back.
//   4. Wait, with no bound, until PryTrcWorkOutstanding (queued or running work items)
//      and PryTrcInFlight are zero. The wait yields in 10 ms steps and logs every 5 s.
//      A routine pass that starts here sees PryTrcClosing and releases nothing, and only
//      clears the flag; a pass that had already taken its counts finishes releasing those.
//      Each routine frees its own item, so nothing is freed here. A short delay then
//      covers the I/O worker's return path (see the Work items paragraph in the header).
//   5. Release the references: the owed counts (read under the lock once the work item
//      is idle) plus the holdings read in step 1. Memory is freed only after this.
VOID PryTraceShutdown(VOID)
{
    KIRQL irql;
    UINT32 prev = 0, i, k, waitedMs = 0;
    LONG held = 0, infHeld[PRY_TRACE_INFORMER_SLOTS], owed[PRY_TRC_OWED_KINDS], n;
    LONG sysHeldN = 0;                            // M7: syscall references held by active sessions
    PUCHAR ring;
    PRY_TRC_SLOT* table;
    LARGE_INTEGER interval;

    RtlZeroMemory(infHeld, sizeof(infHeld));
    InterlockedExchange(&PryTrcUnloadingFlag, 1);   // B3: informer Disable may wait without a bound from here on

    // 1. producers stop (under the lock). Holdings are read out exactly once here. Closing
    //    stops the DPC from queueing the work item and makes the routine stop (M4).
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    InterlockedExchange(&PryTrcClosing, 1);
    prev = (UINT32)PryTrcActiveMask;
    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if (prev & (1u << i)) {
            held++;
            for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
                if (PryTrcSessions[i].InformerMask & PRY_TRC_INF_BIT(k)) {
                    infHeld[k]++;
                }
            }
        }
        PryTrcSessions[i].InformerMask = 0;
        if (PryTrcSessions[i].SysHold) {
            sysHeldN++;
            PryTrcSessions[i].SysHold = 0;
        }
        PryTrcSessions[i].TrackedCount = 0;
    }
    InterlockedExchange(&PryTrcActiveMask, 0);
    if (PryTrcTable) {
        PryTrcSeqWriteBegin();
        (void)PryTrcSweepLocked(PRY_TRC_ALL_SESSIONS, TRUE);
        PryTrcSeqWriteEnd();
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    // 2. timer and DPC
    KeCancelTimer(&PryTrcTimer);
    KeFlushQueuedDpcs();

    // 3. M1: the DPC may have written a mask back before the flush
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    InterlockedExchange(&PryTrcActiveMask, 0);
    KeReleaseSpinLock(&PryTrcCtlLock, irql);

    // 4. unbounded, yielding wait (10 ms steps) until no work item is outstanding (queued or
    //    running: A3) and no hook is in flight (H3, M4). Items are freed by their own routines,
    //    so there is nothing to free here.
    while (PryTrcWorkOutstanding > 0 || PryTrcInFlight > 0) {
        interval.QuadPart = -10 * 1000 * 10; // 10 ms
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        waitedMs += 10;
        if ((waitedMs % 5000) == 0) {
            PryLog("TRACE: unload waiting: work items outstanding %ld, hooks in flight %ld",
                   PryTrcWorkOutstanding, PryTrcInFlight);
        }
    }
    // A3: the routine's last statement is the outstanding decrement, made after IoFreeWorkItem.
    // The 5 ms tail is kept on purpose: I did not verify, for this driver's load routes, when the
    // I/O worker drops its device-object reference relative to the routine's return. The tail
    // covers only that return path (see the Work item paragraph in the header).
    interval.QuadPart = -10 * 1000 * 5;     // 5 ms
    KeDelayExecutionThread(KernelMode, FALSE, &interval);

    // 5. the references (H1): owed by expired sessions, plus the holdings of step 1
    KeAcquireSpinLock(&PryTrcCtlLock, &irql);
    for (k = 0; k < PRY_TRC_OWED_KINDS; k++) {
        owed[k] = PryTrcOwed[k];
        PryTrcOwed[k] = 0;
    }
    KeReleaseSpinLock(&PryTrcCtlLock, irql);
    for (n = owed[0] + held; n > 0; n--) {
        PryNotifyTraceRelease();
    }
    // M7: the syscall references (owed by expired sessions and the arm, plus the active sessions'),
    // then the source itself: forced restore of the slot, join of the decode thread, frees.
    for (n = owed[PRY_TRC_OWED_SYS] + sysHeldN; n > 0; n--) {
        PrySysRelease();
    }
    PrySysShutdown();
    for (k = 0; k < PRY_TRACE_INFORMER_SLOTS; k++) {
        for (n = owed[1 + k] + infHeld[k]; n > 0; n--) {
            PryTraceInformerRelease(k);
        }
        // A8: a reference that the accounting above did not reach (a leak elsewhere) must not
        // survive into the frees below: an informer callback may still run against the payload
        // ring and the tables. Release it through the normal path, which calls the informer's
        // Disable at the 1 -> 0 edge (Disable drains in-flight callbacks). The count of such
        // releases is reported, so a leak is visible in the log.
        if (PryTraceInformerRefs[k] > 0) {
            PryLog("TRACE WARNING: informer slot %u still referenced at unload (%ld): forcing Disable",
                   k, PryTraceInformerRefs[k]);
            while (PryTraceInformerRefs[k] > 0) {
                PryTraceInformerRelease(k);
            }
        }
    }

    // Nothing can reach the ring, the pool or the table now: free them.
    KeAcquireSpinLock(&PryTrcRing.Lock, &irql);
    ring = PryTrcRing.Buf;
    PryTrcRing.Buf = NULL;
    PryTrcRing.KeepAfterStop = FALSE;
    KeReleaseSpinLock(&PryTrcRing.Lock, irql);
    table = PryTrcTable;
    PryTrcTable = NULL;
    if (PryTrcPoolBusy != 0) {
        PryLog("TRACE WARNING: payload pool slots still claimed at unload (mask %x)", (UINT32)PryTrcPoolBusy);
    }
    PryFree(PryTrcPool);
    PryTrcPool = NULL;
    PryFree(ring);
    PryFree(table);
    // proc_trace M5: the FILE payload ring (the FILE informer is disabled by now).
    PryFsPayloadShutdown();
    PryLog("trace shutdown: dropped=%llu nextseq=%llu", PryTrcRing.DroppedRecords, PryTrcRing.NextSeq);
}
