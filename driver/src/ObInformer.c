#include "PryDriver.h"
#include "Trace.h"

// ObInformer.c -- proc_trace object-manager informers.
//
//   HANDLE (PRY_TRC_HANDLE = 6): process and thread handle create/duplicate, observed
//   with one ObRegisterCallbacks registration (pre-operation only). Real informer, M6.
//   OBJECT (PRY_TRC_OBJECT = 7): descriptor placeholder only. Implemented FALSE, so
//   START refuses the class. Its ABI is in comm/abi/trace.h (schema, no emitter yet).
//
// HANDLE contract (read-only, never changes the caller's access):
//   - The callback never writes DesiredAccess and always returns OB_PREOP_SUCCESS.
//   - Registered only while a HANDLE reference is held (Enable 0->1, Disable 1->0), so
//     with no HANDLE session nothing is registered and nothing runs.
//   - Self-opens (actor process == target process, kernel self-opens included) are
//     dropped at once: they are noise.
//   - An event is recorded when the actor or the target process is tracked (for
//     duplicates the two processes named by the duplicate info count as well). The
//     session mask is the OR of the tracked masks, and PryTraceEmit re-checks it.
//   - Only emitted events take a token from a token bucket. An empty bucket counts a
//     drop (PryObStatRateDropped) and nothing is logged.
//   - Image names are leaf names from EPROCESS.ImageFileName (at most 15 characters),
//     widened on a stack buffer. No full path, no allocation, no paging.
//
// Altitude: 389110..389119. SelfProt.c owns 389100..389109 and is not changed. Both
// registrations coexist because the altitudes differ. The OB manager calls pre-operation
// callbacks from the highest altitude down, so this callback sees the access the caller
// asked for before SelfProt strips it (documented order; see the M6 report).
//
// Injection signal, derived by the orchestrator and not here: a HANDLE record with
// PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS, plus a THREAD create with RF_REMOTE (Notify.c,
// unchanged), plus syscall data later (M4+), describe remote-thread injection.
//
// IRQL: the callback runs at the caller's IRQL, which the OB manager documents as
// PASSIVE or APC level (VERIFY on a lab target). Everything it calls
// (PryTraceIsTrackedProcess, PryTraceEmit, PryTraceAppendStr, PsGetProcessId,
// PsGetProcessCreateTimeQuadPart, PsGetProcessImageFileName, KeQueryInterruptTimePrecise,
// and the bucket spinlock) is DISPATCH-safe.

#ifndef STATUS_FLT_INSTANCE_ALTITUDE_COLLISION
#define STATUS_FLT_INSTANCE_ALTITUDE_COLLISION ((NTSTATUS)0xC01C000AL)
#endif

#define PRY_OBI_ALTITUDE_BASE      389110u
#define PRY_OBI_ALTITUDE_SPAN      10u            // 389110..389119
#define PRY_OBI_ALTITUDE_CCH       16
#define PRY_OBI_NAME_CCH           15             // EPROCESS.ImageFileName is 15 bytes, not always NUL-terminated
#define PRY_OBI_RATE_PER_SEC       2000u          // emitted HANDLE records per second
#define PRY_OBI_BURST              4096u          // token bucket capacity (records)
#define PRY_OBI_DRAIN_LOG_MS       5000u
#define PRY_OBI_PAYLOAD_MAX \
    ((UINT32)sizeof(PRY_TRACE_HANDLE_FIXED) + 2u + PRY_TRACE_HANDLE_IMAGE_CCH * 2u + \
     2u + PRY_TRACE_HANDLE_IMAGE_CCH * 2u)

C_ASSERT(PRY_OBI_PAYLOAD_MAX <= PRY_TRACE_MAX_PAYLOAD);
C_ASSERT(PRY_OBI_ALTITUDE_BASE > 389109u);        // stays above SelfProt.c's 389100..389109

// PsGetProcessImageFileName is exported by ntoskrnl but absent from the WDK 10 headers
// (driver/src/spike resolves it the same way). Resolved with MmGetSystemRoutineAddress in
// Enable (PASSIVE). NULL means leaf names are empty; the informer still runs.
typedef PCHAR (*PRY_OBI_PROCNAME_FN)(_In_ PEPROCESS Process);
static PRY_OBI_PROCNAME_FN PryObProcName;

// Registration handle. Written by Enable and cleared by Disable, both under the informer
// mutex (PASSIVE). Never read by a callback.
static PVOID PryObRegHandle;

// Callbacks inside PryObHandlePreOp. Incremented on entry, before anything else, so that
// Disable can wait for every callback that entered.
static volatile LONG PryObInFlight;

// Token bucket. Guarded by PryObBucketLock (KSPIN_LOCK, DISPATCH). Only emitted events use it.
static KSPIN_LOCK PryObBucketLock;
static UINT64 PryObBucketTokens;               // whole records
static UINT64 PryObBucketStampMs;              // interrupt time (ms) of the last refill

// Counters (interlocked). Read by the host harness through the static names.
static volatile LONG64 PryObStatEmitted;       // PryTraceEmit returned success
static volatile LONG64 PryObStatEmitFailed;    // PryTraceEmit returned an error
static volatile LONG64 PryObStatRateDropped;   // token bucket empty

// Takes one token. Returns FALSE when the bucket is empty (the caller counts the drop).
// Refill: PRY_OBI_RATE_PER_SEC tokens per second, capped at PRY_OBI_BURST. The refill
// stamp moves only when at least one token was added, so the fraction of a millisecond
// is not lost. IRQL <= DISPATCH.
static BOOLEAN PryObTakeToken(VOID)
{
    UINT64 qpc = 0;
    UINT64 nowMs;
    UINT64 elapsed;
    UINT64 add;
    KIRQL irql;
    BOOLEAN ok = FALSE;

    // D4: the clock is read after the bucket lock is held, so two callers cannot refill out of order.
    KeAcquireSpinLock(&PryObBucketLock, &irql);
    nowMs = KeQueryInterruptTimePrecise(&qpc) / 10000u;   // 100 ns units -> ms
    if (nowMs > PryObBucketStampMs) {
        elapsed = nowMs - PryObBucketStampMs;
        add = elapsed * PRY_OBI_RATE_PER_SEC / 1000u;
        if (add > 0) {
            if (PryObBucketTokens + add >= PRY_OBI_BURST) {
                PryObBucketTokens = PRY_OBI_BURST;
            } else {
                PryObBucketTokens += add;
            }
            PryObBucketStampMs = nowMs;
        }
    } else if (nowMs < PryObBucketStampMs) {
        PryObBucketStampMs = nowMs;                       // clock went back: re-stamp, keep tokens
    }
    if (PryObBucketTokens > 0) {
        PryObBucketTokens--;
        ok = TRUE;
    }
    KeReleaseSpinLock(&PryObBucketLock, irql);
    return ok;
}

// Writes the leaf name of Process into Out (at most PRY_OBI_NAME_CCH characters, widened
// from the EPROCESS bytes). Returns the number of characters, 0 when unresolved.
static UINT32 PryObLeaf(_In_ PEPROCESS Process, _Out_writes_(PRY_OBI_NAME_CCH) WCHAR* Out)
{
    PCHAR s;
    UINT32 i;
    UINT32 n = 0;

    if (!PryObProcName || !Process) {
        return 0;
    }
    s = PryObProcName(Process);
    if (!s) {
        return 0;
    }
    for (i = 0; i < PRY_OBI_NAME_CCH && s[i] != '\0'; i++) {
        Out[n++] = (WCHAR)(UCHAR)s[i];
    }
    return n;
}

// Records one handle create or duplicate that involves a tracked process. Read-only:
// Info->Parameters is only read. IRQL <= DISPATCH. Called only while a session is active.
static VOID PryObObserve(_In_ POB_PRE_OPERATION_INFORMATION Info)
{
    PEPROCESS actor;
    PEPROCESS target;
    PEPROCESS dupSrc = NULL;
    PEPROCESS dupDst = NULL;
    BOOLEAN isThread;
    BOOLEAN isDup;
    UINT32 srcMask = 0;
    UINT32 tgtMask = 0;
    UINT32 mask;
    UINT32 m;
    UINT32 actorPid;
    UINT32 targetPid;
    UINT32 access;
    UINT32 original;
    UINT32 flags = 0;
    UINT32 suspiciousMask;
    UINT32 n;
    UINT32 srcChars;
    UINT32 tgtChars;
    UINT32 tid;
    UINT32 recFlags;
    UINT32 dupDstPid = 0;
    PRY_TRACE_HANDLE_FIXED fixed;
    UCHAR payload[PRY_OBI_PAYLOAD_MAX];
    WCHAR srcName[PRY_OBI_NAME_CCH];
    WCHAR tgtName[PRY_OBI_NAME_CCH];
    NTSTATUS st;

    isDup = (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE);
    if (!isDup && Info->Operation != OB_OPERATION_HANDLE_CREATE) {
        return;
    }
    if (Info->ObjectType == *PsProcessType) {
        isThread = FALSE;
        target = (PEPROCESS)Info->Object;
    } else if (Info->ObjectType == *PsThreadType) {
        isThread = TRUE;
        target = IoThreadToProcess((PETHREAD)Info->Object);
    } else {
        return;
    }
    if (!target) {
        return;
    }

    // D3: the driver's own IOCTL-driven handle activity (the dispatch thread) is not the target's activity.
    if (PryTraceDispatchThread != NULL && KeGetCurrentThread() == PryTraceDispatchThread) {
        return;
    }
    actor = PsGetCurrentProcess();
    actorPid = (UINT32)(ULONG_PTR)PsGetCurrentProcessId();
    targetPid = (UINT32)(ULONG_PTR)PsGetProcessId(target);
    if (!isDup && actorPid == targetPid) {
        return;                                   // create: a self-open or kernel self-open is dropped
    }

    // Tracked masks. PryTraceIsTrackedProcess writes 0 to the mask when it is not tracked.
    (void)PryTraceIsTrackedProcess(actor, &m);
    srcMask = m;
    (void)PryTraceIsTrackedProcess(target, &m);
    tgtMask = m;

    if (isDup) {
        // The two processes the duplicate info names, as additional endpoints.
        dupSrc = (PEPROCESS)Info->Parameters->DuplicateHandleInformation.SourceProcess;
        dupDst = (PEPROCESS)Info->Parameters->DuplicateHandleInformation.TargetProcess;
        if (dupSrc) {
            (void)PryTraceIsTrackedProcess(dupSrc, &m);
            srcMask |= m;
        }
        if (dupDst) {
            (void)PryTraceIsTrackedProcess(dupDst, &m);
            tgtMask |= m;
        }
    }

    mask = srcMask | tgtMask;
    if (mask == 0) {
        return;                                   // no session tracks either side
    }
    // D1: only the sessions that select HANDLE count. A session without HANDLE costs nothing more,
    // and a mask that selects none returns before the token bucket.
    mask = PryTraceSessionsWithClass(mask, PRY_TRC_HANDLE);
    if (mask == 0) {
        return;
    }
    // D2: a duplicate is dropped only when the object, the duplicate source and the duplicate target
    // all belong to the actor. A duplicate that places the handle in another process is an event even
    // when the object is the actor's own. The record's RF_REMOTE tells the two apart (see trace.h).
    if (isDup) {
        UINT32 dsPid = dupSrc ? (UINT32)(ULONG_PTR)PsGetProcessId(dupSrc) : actorPid;
        UINT32 ddPid = dupDst ? (UINT32)(ULONG_PTR)PsGetProcessId(dupDst) : actorPid;
        if (targetPid == actorPid && dsPid == actorPid && ddPid == actorPid) {
            return;
        }
        dupDstPid = ddPid;
    }

    if (isDup) {
        access = Info->Parameters->DuplicateHandleInformation.DesiredAccess;
        original = Info->Parameters->DuplicateHandleInformation.OriginalDesiredAccess;
    } else {
        access = Info->Parameters->CreateHandleInformation.DesiredAccess;
        original = Info->Parameters->CreateHandleInformation.OriginalDesiredAccess;
    }

    if (Info->KernelHandle) {
        flags |= PRY_TRACE_HANDLE_F_KERNEL;
    }
    if (tgtMask) {
        flags |= PRY_TRACE_HANDLE_F_TARGET_TRACKED;
    }
    if (srcMask) {
        flags |= PRY_TRACE_HANDLE_F_SOURCE_TRACKED;
    }
    suspiciousMask = isThread ? PRY_TRACE_ACCESS_SUSPICIOUS_THREAD_MASK
                              : PRY_TRACE_ACCESS_SUSPICIOUS_PROC_MASK;
    if ((original & suspiciousMask) != 0) {
        flags |= PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS;
    }

    if (!PryObTakeToken()) {
        InterlockedIncrement64(&PryObStatRateDropped);
        return;
    }

    tid = (UINT32)(ULONG_PTR)PsGetCurrentThreadId();
    RtlZeroMemory(&fixed, sizeof(fixed));
    fixed.SourcePid = actorPid;
    fixed.SourceTid = tid;
    fixed.TargetPid = targetPid;
    fixed.TargetTid = isThread ? (UINT32)(ULONG_PTR)PsGetThreadId((PETHREAD)Info->Object) : 0;
    fixed.DesiredAccess = access;
    fixed.OriginalDesiredAccess = original;
    fixed.Operation = isDup ? PRY_TRACE_HANDLE_OPERATION_DUPLICATE : PRY_TRACE_HANDLE_OPERATION_CREATE;
    fixed.Flags = flags;
    fixed.SourceCreateTime = (UINT64)PsGetProcessCreateTimeQuadPart(actor);
    fixed.TargetCreateTime = (UINT64)PsGetProcessCreateTimeQuadPart(target);
    fixed.DupSourcePid = dupSrc ? (UINT32)(ULONG_PTR)PsGetProcessId(dupSrc) : 0;
    fixed.DupTargetPid = dupDst ? (UINT32)(ULONG_PTR)PsGetProcessId(dupDst) : 0;

    RtlCopyMemory(payload, &fixed, sizeof(fixed));
    n = (UINT32)sizeof(fixed);

    // Truncation of a name sets RF_TRUNCATED through AppendStr. The REMOTE flag is set above.
    // REMOTE: a create always has actor != target (self-opens are dropped above). A duplicate is
    // REMOTE when the handle lands in a process other than the actor (D2).
    recFlags = (!isDup || dupDstPid != actorPid) ? PRY_TRACE_RF_REMOTE : 0;
    srcChars = PryObLeaf(actor, srcName);
    n += PryTraceAppendStr(payload + n, (UINT32)sizeof(payload) - n, srcName, srcChars,
                           PRY_TRACE_HANDLE_IMAGE_CCH, &recFlags);
    tgtChars = PryObLeaf(target, tgtName);
    n += PryTraceAppendStr(payload + n, (UINT32)sizeof(payload) - n, tgtName, tgtChars,
                           PRY_TRACE_HANDLE_IMAGE_CCH, &recFlags);

    st = PryTraceEmit(PRY_TRC_HANDLE,
                      isThread ? PRY_TRACE_OP_HANDLE_THREAD : PRY_TRACE_OP_HANDLE_PROCESS,
                      mask, actorPid, tid, 0, recFlags, payload, n);
    if (NT_SUCCESS(st)) {
        InterlockedIncrement64(&PryObStatEmitted);
    } else {
        InterlockedIncrement64(&PryObStatEmitFailed);
    }
}

// Pre-operation callback for PsProcessType and PsThreadType (create and duplicate).
// READ-ONLY: Info->Parameters is never written; the status is always OB_PREOP_SUCCESS.
static OB_PREOP_CALLBACK_STATUS PryObHandlePreOp(
    _In_ PVOID RegistrationContext,
    _In_ POB_PRE_OPERATION_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    InterlockedIncrement(&PryObInFlight);
    if (PryTraceActive()) {
        PryObObserve(Info);
    }
    InterlockedDecrement(&PryObInFlight);
    return OB_PREOP_SUCCESS;
}

// Enable for the HANDLE slot (PASSIVE, informer mutex). Registers the callbacks at the
// first free altitude in the span. Failure (STATUS_ACCESS_DENIED without the integrity
// flag, altitude exhaustion, anything else) is returned to START, which rolls back. No
// callback runs before Enable has set its state, because state is set first.
static NTSTATUS PryObHandleEnable(VOID)
{
    // D4: the registration tables and the altitude string have static storage (not stack): they are
    // read by ObRegisterCallbacks, and the enable path runs at PASSIVE under the informer mutex, so
    // there is exactly one user at a time.
    static OB_OPERATION_REGISTRATION ops[2];
    static OB_CALLBACK_REGISTRATION reg;
    static UNICODE_STRING alt;
    static WCHAR altBuf[PRY_OBI_ALTITUDE_CCH];
    UNICODE_STRING name;
    UINT64 qpc = 0;
    NTSTATUS st = STATUS_UNSUCCESSFUL;
    UINT32 attempt;

    if (PryObRegHandle) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    RtlInitUnicodeString(&name, L"PsGetProcessImageFileName");
    PryObProcName = (PRY_OBI_PROCNAME_FN)MmGetSystemRoutineAddress(&name);
    if (!PryObProcName) {
        PryLog("OBINFORMER: PsGetProcessImageFileName not exported, HANDLE leaf names will be empty");
    }

    KeInitializeSpinLock(&PryObBucketLock);
    PryObBucketTokens = PRY_OBI_BURST;
    PryObBucketStampMs = KeQueryInterruptTimePrecise(&qpc) / 10000u;

    RtlZeroMemory(ops, sizeof(ops));
    ops[0].ObjectType = PsProcessType;
    ops[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[0].PreOperation = PryObHandlePreOp;
    ops[0].PostOperation = NULL;
    ops[1].ObjectType = PsThreadType;
    ops[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[1].PreOperation = PryObHandlePreOp;
    ops[1].PostOperation = NULL;

    for (attempt = 0; attempt < PRY_OBI_ALTITUDE_SPAN; attempt++) {
        const UINT32 cand = PRY_OBI_ALTITUDE_BASE + attempt;
        RtlStringCchPrintfW(altBuf, PRY_OBI_ALTITUDE_CCH, L"%u", cand);
        RtlInitUnicodeString(&alt, altBuf);
        RtlZeroMemory(&reg, sizeof(reg));
        reg.Version = OB_FLT_REGISTRATION_VERSION;
        reg.OperationRegistrationCount = 2;
        reg.Altitude = alt;
        reg.RegistrationContext = NULL;
        reg.OperationRegistration = ops;

        st = ObRegisterCallbacks(&reg, &PryObRegHandle);
        if (NT_SUCCESS(st)) {
            PryLog("OBINFORMER: handle callbacks registered altitude=%u", cand);
            return STATUS_SUCCESS;
        }
        if (st != STATUS_FLT_INSTANCE_ALTITUDE_COLLISION) {
            break;                                // not an altitude clash: retrying cannot help
        }
    }
    PryObRegHandle = NULL;
    PryLog("OBINFORMER: ObRegisterCallbacks failed st=%x", (UINT32)st);
    return st;
}

// Disable for the HANDLE slot (PASSIVE, informer mutex). Unregisters, then waits until
// every callback that entered has left. After ObUnRegisterCallbacks no new pre-operation
// starts. The wait is unbounded but finite: callbacks do bounded work and never wait.
static NTSTATUS PryObHandleDisable(VOID)
{
    LARGE_INTEGER interval;
    UINT32 waitedMs = 0;

    if (PryObRegHandle) {
        ObUnRegisterCallbacks(PryObRegHandle);
        PryObRegHandle = NULL;
        PryLog("OBINFORMER: handle callbacks unregistered");   // Round 5: PASSIVE, once per HANDLE disable
    }
    while (PryObInFlight > 0) {
        interval.QuadPart = -10 * 1000;           // 1 ms, relative
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        waitedMs++;
        if ((waitedMs % PRY_OBI_DRAIN_LOG_MS) == 0) {
            PryLog("OBINFORMER: waiting for %ld HANDLE callbacks to leave (%u ms)",
                   PryObInFlight, waitedMs);
        }
    }
    // D4: the epilogue of the last callback to leave may still be running (the 5 ms tail the Trace
    // shutdown and the REG Disable take).
    interval.QuadPart = -10 * 1000 * 5;
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
    return STATUS_SUCCESS;
}

// OBJECT placeholder (class 7): Implemented FALSE, so START refuses the class.
static NTSTATUS PryObInformerEnable(VOID)
{
    return STATUS_NOT_SUPPORTED;
}

static NTSTATUS PryObInformerDisable(VOID)
{
    return STATUS_SUCCESS;
}

static const PRY_TRACE_INFORMER PryObInformer = {
    PRY_TRC_OBJECT, "object", PryObInformerEnable, PryObInformerDisable, FALSE, NULL, FALSE
};

// (A) HANDLE drops. The only drop kind this informer has is the token bucket (PryObStatRateDropped):
// no name drop (the leaf name is written, empty when unresolved) and no allocation (the payload
// is on the stack). Self-opens are filtered, not counted as drops.
static UINT64 PryObHandleDroppedCount(VOID)
{
    return (UINT64)PryObStatRateDropped;
}

static const PRY_TRACE_INFORMER PryObHandleInformer = {
    PRY_TRC_HANDLE, "handle", PryObHandleEnable, PryObHandleDisable, TRUE,
    PryObHandleDroppedCount,
    /* D4: TRUE. Inherited handles (created before the session, or passed without an open the callback
     * sees) may not be observed, so the HANDLE class is partial while it is active. */
    TRUE
};

const PRY_TRACE_INFORMER* PryObInformerDescriptor(VOID)
{
    return &PryObInformer;
}

// HANDLE descriptor. Trace.c attaches it to slot 2 (see the Trace.c hunk that calls this).
const PRY_TRACE_INFORMER* PryObHandleInformerDescriptor(VOID)
{
    return &PryObHandleInformer;
}
