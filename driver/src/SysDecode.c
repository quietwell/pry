/*
 * driver/src/SysDecode.c — proc_trace M7: staging ring and decode thread for the syscall source.
 *
 * The hook (SysSrcHal.c) captures the arguments synchronously from the kernel stack copy and stages
 * one PRY_SYS_EVT per STORE/OBJECT syscall into a fixed ring (PRY_SYS_STAGE_EVENTS entries, interlocked
 * index). The decode thread (PASSIVE, elevated priority) drains the ring until it is empty (or a time
 * budget is used up, then it continues without sleeping) and resolves what the arguments point at.
 *
 * CONSUMER (HIGH-1): PrySysDecodeNext returns OK, SKIP or NONE. A lapped entry (the producer reused
 * its slot) and a torn entry (Seq changed while it was copied) are SKIP: counted in RingDropped and
 * never decoded or emitted. The copy buffer is reused; a SKIP never re-emits the previous copy.
 *
 * DECODE (HIGH-2, MED-7, L-6): handle-derived ids are resolved after attaching to the event's process
 * (KeStackAttachProcess, batched across consecutive events of the same process; identity checked by
 * pid and create time; no attach when the process has exited). A value that came from a real
 * (non-pseudo) handle carries TOCTOU flags: "unverifiable handle" always, and "latency" when the
 * decode happens more than PRY_SYS_DECODE_LATENCY_US after the hook (TSC calibrated at arm). Values
 * read from user memory carry "user memory". Flags go in the PRY_SYS_TOCTOU_TLV (kind 13) and the
 * record's TOCTOU_OR_UNRESOLVED bit. Pseudo handles name the event's own process/thread: verifiable.
 *
 * EMIT (MED-5, L-6): records go out with PryTraceEmitStamped and the generations captured at the hook;
 * StatEmitted counts only records the Trace.c side accepted. A rejected record is a discard, counted
 * in RingDropped (L-5).
 *
 * LOCKING: this file never takes SysLock. The thread is created under SysLock (F8, SysSrcHal.c: the
 * handle is stored before the lock is released, so no free path can miss it). The join also runs under
 * SysLock: it is safe because the decode path never takes it. Each pass yields 1 ms (F3).
 */

#include "SysSrc.h"
#include <intrin.h>

#define PRY_SYS_PAYLOAD_BYTES       4096         // well under PRY_TRACE_MAX_PAYLOAD (5172)
#define PRY_SYS_NAME_CCH            520
#define PRY_SYS_CONTEXT_RBX         0x90         // offsetof(CONTEXT, Rbx) on x64
#define PRY_SYS_NEXT_NONE           0
#define PRY_SYS_NEXT_OK             1
#define PRY_SYS_NEXT_SKIP           2

C_ASSERT((PRY_SYS_STAGE_EVENTS & (PRY_SYS_STAGE_EVENTS - 1)) == 0);

// Decode result for one event. Field flags accumulate; the TLV is written from them.
struct _PRY_SYS_DEC {
    UINT32 Flags;                 // PRY_SYS_EF_DECODED / PRY_SYS_EF_TOCTOU_OR_UNRESOLVED
    UINT32 FieldMask;             // PRY_SYS_TF_* fields that may be stale
    UINT32 Reason;                // PRY_SYS_TR_* why
    UINT32 LatencyUs;             // decode latency of this event
    BOOLEAN Late;                 // latency above the threshold: handle-derived fields carry LATENCY
    BOOLEAN HavePid, HaveTid, HaveBase, HaveSize, HaveProt, HaveAccess, HaveSa, HaveRoutine, HaveRbx;
    UINT32 TargetPid, TargetTid;
    UINT64 RegionBase, RegionSize;
    UINT32 Protection, Access, SectionAttrs;
    UINT64 Routine, CtxRbx;
    UINT16 NameBytes, FileBytes;
    WCHAR  Name[PRY_SYS_NAME_CCH];
    WCHAR  File[PRY_SYS_NAME_CCH];
};

// ---------------------------------------------------------------- staging ring

NTSTATUS PrySysStageAlloc(VOID)
{
    if (g_PrySys.Stage != NULL) {
        return STATUS_SUCCESS;
    }
    g_PrySys.Stage = (PRY_SYS_EVT*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                        sizeof(PRY_SYS_EVT) * (SIZE_T)PRY_SYS_STAGE_EVENTS, PRY_SYS_POOL_TAG);
    if (g_PrySys.Stage == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_PrySys.Stage, sizeof(PRY_SYS_EVT) * (SIZE_T)PRY_SYS_STAGE_EVENTS);
    g_PrySys.StageHead = 0;
    g_PrySys.StageTail = 0;
    return STATUS_SUCCESS;
}

VOID PrySysStageFree(VOID)
{
    if (g_PrySys.Stage != NULL) {
        ExFreePoolWithTag(g_PrySys.Stage, PRY_SYS_POOL_TAG);
        g_PrySys.Stage = NULL;
    }
    g_PrySys.StageHead = 0;
    g_PrySys.StageTail = 0;
}

// Producer side, called from the hook (IRQL 2). No lock, no allocation. The entry is marked busy
// (Seq -1) while it is written and published with index+1.
VOID PrySysStageEvent(_In_ UINT32 Pid, _In_ UINT32 Tid, _In_ UINT64 ProcCreateTime, _In_ ULONG Ssn,
                      _In_ ULONG Flags, _In_ UINT64 UserRip, _In_ UINT64 UserRsp, _In_ UINT32 Mask,
                      _In_reads_(PRY_TRACE_MAX_SESSIONS) const UINT32* Gen, _In_ UINT8 NArgs,
                      _In_reads_(NArgs) const UINT64* Args, _In_ UCHAR Policy, _In_ UCHAR DecodeKind,
                      _In_ UCHAR ObjectOp, _In_ UCHAR ObjectVerb, _In_ UCHAR Irql)
{
    PRY_SYS_EVT* e;
    LONG64 idx;
    ULONG j;

    if (g_PrySys.Stage == NULL) {
        return;
    }
    idx = InterlockedIncrement64(&g_PrySys.StageHead) - 1;
    e = &g_PrySys.Stage[idx & (PRY_SYS_STAGE_EVENTS - 1)];
    InterlockedExchange64(&e->Seq, -1);
    e->Tsc = __rdtsc();
    e->Pid = Pid;
    e->Tid = Tid;
    e->ProcCreateTime = ProcCreateTime;
    e->Ssn = (UINT32)Ssn;
    e->Flags = Flags;
    e->UserRip = UserRip;
    e->UserRsp = UserRsp;
    e->Mask = Mask;
    for (j = 0; j < PRY_TRACE_MAX_SESSIONS; j++) {
        e->Gen[j] = Gen[j];
    }
    e->NArgs = NArgs;
    e->Policy = Policy;
    e->DecodeKind = DecodeKind;
    e->ObjectOp = ObjectOp;
    e->ObjectVerb = ObjectVerb;
    e->Irql = Irql;
    for (j = 0; j < PRY_SYS_ARGS_MAX; j++) {
        e->Args[j] = (j < NArgs && j < PRY_SYS_ARGS_MAX) ? Args[j] : 0;   // F9: nothing past NArgs survives from an earlier entry
    }
    KeMemoryBarrier();
    InterlockedExchange64(&e->Seq, idx + 1);
    InterlockedIncrement64(&g_PrySys.StatStored);
    if (idx == g_PrySys.StageTail) {
        KeSetEvent(&g_PrySys.DecodeWake, IO_NO_INCREMENT, FALSE);   // ring was empty: wake the drainer
    }
}

// Consumer side: OK (Copy holds one valid entry), SKIP (lapped or torn: counted, nothing to emit),
// or NONE (nothing ready). Copy is only ever written with a validated entry.
static LONG PrySysDecodeNext(_Out_ PRY_SYS_EVT* Copy)
{
    LONG64 head, tail;
    PRY_SYS_EVT* e;
    LONG64 s1;

    if (g_PrySys.Stage == NULL) {
        return PRY_SYS_NEXT_NONE;
    }
    head = g_PrySys.StageHead;
    tail = g_PrySys.StageTail;
    if (head - tail > (LONG64)PRY_SYS_STAGE_EVENTS) {
        LONG64 newTail = head - (LONG64)PRY_SYS_STAGE_EVENTS;
        InterlockedAdd64(&g_PrySys.StatRingDropped, newTail - tail);
        tail = newTail;
        g_PrySys.StageTail = tail;
    }
    if (tail >= head) {
        return PRY_SYS_NEXT_NONE;
    }
    e = &g_PrySys.Stage[tail & (PRY_SYS_STAGE_EVENTS - 1)];
    s1 = e->Seq;
    if (s1 == -1 || s1 < tail + 1) {
        return PRY_SYS_NEXT_NONE;                      // being written, or not yet published
    }
    if (s1 > tail + 1) {
        LONG64 newTail = head - (LONG64)PRY_SYS_STAGE_EVENTS;
        if (newTail < tail + 1) {
            newTail = tail + 1;
        }
        InterlockedAdd64(&g_PrySys.StatRingDropped, newTail - tail);   // lapped: the producer reused this slot
        g_PrySys.StageTail = newTail;
        return PRY_SYS_NEXT_SKIP;
    }
    RtlCopyMemory(Copy, e, sizeof(*Copy));
    KeMemoryBarrier();
    g_PrySys.StageTail = tail + 1;
    if (e->Seq != s1 || Copy->Seq != s1) {
        InterlockedIncrement64(&g_PrySys.StatRingDropped);   // torn: overwritten while copied; never emitted
        return PRY_SYS_NEXT_SKIP;
    }
    return PRY_SYS_NEXT_OK;
}

// ---------------------------------------------------------------- user memory, handles, objects

// Reads user memory in the attached process. FALSE on any fault.
static BOOLEAN PrySysDecRead(_In_ UINT64 Va, _Out_writes_bytes_(Len) PVOID Dst, _In_ SIZE_T Len)
{
    BOOLEAN ok = FALSE;
    if (Va == 0 || Len == 0) {
        return FALSE;
    }
    __try {
        ProbeForRead((PVOID)(ULONG_PTR)Va, Len, 1);
        RtlCopyMemory(Dst, (PVOID)(ULONG_PTR)Va, Len);
        ok = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }
    return ok;
}

// Process id behind a handle in the attached process. (HANDLE)-1 is the caller itself (pseudo).
static BOOLEAN PrySysDecProcess(_In_ UINT64 Handle, _In_ UINT32 EvPid, _Out_ PUINT32 PidOut, _Out_ PBOOLEAN Pseudo)
{
    PVOID obj = NULL;
    NTSTATUS st;

    *Pseudo = FALSE;
    if ((LONG64)Handle == -1) {
        *PidOut = EvPid;
        *Pseudo = TRUE;
        return TRUE;
    }
    if (Handle == 0 || (Handle & 0xFFFFFFFF80000000ull) != 0) {
        return FALSE;
    }
    st = ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)Handle, 0, *PsProcessType, KernelMode, &obj, NULL);
    if (!NT_SUCCESS(st)) {
        return FALSE;
    }
    *PidOut = (UINT32)(ULONG_PTR)PsGetProcessId((PEPROCESS)obj);
    ObDereferenceObject(obj);
    return TRUE;
}

// Thread id and owner pid behind a handle in the attached process. (HANDLE)-2 is the caller's thread.
static BOOLEAN PrySysDecThread(_In_ UINT64 Handle, _In_ UINT32 EvPid, _In_ UINT32 EvTid,
                               _Out_ PUINT32 TidOut, _Out_ PUINT32 PidOut, _Out_ PBOOLEAN Pseudo)
{
    PVOID obj = NULL;
    NTSTATUS st;

    *Pseudo = FALSE;
    if ((LONG64)Handle == -2) {
        *TidOut = EvTid;
        *PidOut = EvPid;
        *Pseudo = TRUE;
        return TRUE;
    }
    if (Handle == 0 || (Handle & 0xFFFFFFFF80000000ull) != 0) {
        return FALSE;
    }
    st = ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)Handle, 0, *PsThreadType, KernelMode, &obj, NULL);
    if (!NT_SUCCESS(st)) {
        return FALSE;
    }
    *TidOut = (UINT32)(ULONG_PTR)PsGetThreadId((PETHREAD)obj);
    *PidOut = (UINT32)(ULONG_PTR)PsGetThreadProcessId((PETHREAD)obj);
    ObDereferenceObject(obj);
    return TRUE;
}

// Marks a field as possibly stale. Reason bits are OR-ed in; LATENCY is added for late decodes.
static VOID PrySysMark(_Inout_ PRY_SYS_DEC* D, _In_ UINT32 Field, _In_ UINT32 Reason)
{
    D->FieldMask |= Field;
    D->Reason |= Reason;
    if (D->Late) {
        D->Reason |= PRY_SYS_TR_LATENCY;
    }
}

// OBJECT_ATTRIBUTES.ObjectName read from user memory into D->Name (no NUL).
static VOID PrySysDecName(_In_ UINT64 OaVa, _Inout_ PRY_SYS_DEC* D)
{
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING us;
    UINT16 n;

    if (!PrySysDecRead(OaVa, &oa, sizeof(oa)) || oa.ObjectName == NULL) {
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
        return;
    }
    if (!PrySysDecRead((UINT64)(ULONG_PTR)oa.ObjectName, &us, sizeof(us)) || us.Buffer == NULL) {
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
        return;
    }
    n = min(us.Length, (USHORT)(PRY_SYS_NAME_CCH * sizeof(WCHAR)));
    n &= ~1;
    if (n && PrySysDecRead((UINT64)(ULONG_PTR)us.Buffer, D->Name, n)) {
        D->NameBytes = n;
        D->Flags |= PRY_SYS_EF_DECODED;
        PrySysMark(D, PRY_SYS_TF_NAME, PRY_SYS_TR_USER_MEMORY);
    }
}

// File name behind a file handle: FileObject->FileName, no IRP. A real handle: unverifiable identity. The name
// is relative to the open's root directory (F15): it is marked PARTIAL as well as UNVERIFIABLE.
static VOID PrySysDecFileName(_In_ UINT64 Handle, _Inout_ PRY_SYS_DEC* D)
{
    PVOID obj = NULL;
    NTSTATUS st;
    PFILE_OBJECT fo;
    USHORT n;

    if (Handle == 0 || (Handle & 0xFFFFFFFF80000000ull) != 0) {
        return;
    }
    st = ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)Handle, 0, *IoFileObjectType, KernelMode, &obj, NULL);
    if (!NT_SUCCESS(st)) {
        return;
    }
    fo = (PFILE_OBJECT)obj;
    n = min(fo->FileName.Length, (USHORT)(PRY_SYS_NAME_CCH * sizeof(WCHAR)));
    n &= ~1;
    if (n && fo->FileName.Buffer) {
        RtlCopyMemory(D->File, fo->FileName.Buffer, n);
        D->FileBytes = n;
        D->Flags |= PRY_SYS_EF_DECODED;
        PrySysMark(D, PRY_SYS_TF_FILE, PRY_SYS_TR_UNVERIFIABLE_HANDLE | PRY_SYS_TR_PARTIAL_NAME);
    }
    ObDereferenceObject(obj);
}

// Process handle argument (target pid). Pseudo handles are verifiable; real ones are not.
static VOID PrySysDecProcField(_In_ UINT64 Handle, _In_ const UINT32 EvPid, _Inout_ PRY_SYS_DEC* D)
{
    UINT32 pid = 0;
    BOOLEAN pseudo = FALSE;
    if (PrySysDecProcess(Handle, EvPid, &pid, &pseudo)) {
        D->TargetPid = pid;
        D->HavePid = TRUE;
        D->Flags |= PRY_SYS_EF_DECODED;
        if (!pseudo) {
            PrySysMark(D, PRY_SYS_TF_TARGET_PID, PRY_SYS_TR_UNVERIFIABLE_HANDLE);
        }
    } else {
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
    }
}

// Thread handle argument (target tid and pid).
static VOID PrySysDecThreadField(_In_ UINT64 Handle, _In_ UINT32 EvPid, _In_ UINT32 EvTid, _Inout_ PRY_SYS_DEC* D)
{
    UINT32 tid = 0, pid = 0;
    BOOLEAN pseudo = FALSE;
    if (PrySysDecThread(Handle, EvPid, EvTid, &tid, &pid, &pseudo)) {
        D->TargetTid = tid;
        D->HaveTid = TRUE;
        D->TargetPid = pid;
        D->HavePid = TRUE;
        D->Flags |= PRY_SYS_EF_DECODED;
        if (!pseudo) {
            PrySysMark(D, PRY_SYS_TF_TARGET_TID | PRY_SYS_TF_TARGET_PID, PRY_SYS_TR_UNVERIFIABLE_HANDLE);
        }
    } else {
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
    }
}

// ---------------------------------------------------------------- decoders (inside the attached process)

// Argument layouts are fixed per decode kind (see comm/abi/trace.h). A kind that is not decoded here
// leaves the record with args only and TOCTOU_OR_UNRESOLVED set.
static VOID PrySysDecodeArgs(_In_ const PRY_SYS_EVT* E, _Inout_ PRY_SYS_DEC* D)
{
    const UINT64* a = E->Args;
    UINT32 n = E->NArgs;

    switch (E->DecodeKind) {
    case PRY_SYS_DK_NONE:
        break;
    case PRY_SYS_DK_PROC_A1:
        if (n >= 1) PrySysDecProcField(a[0], E->Pid, D);
        break;
    case PRY_SYS_DK_VM_ALLOC:
    case PRY_SYS_DK_VM_PROTECT:
    case PRY_SYS_DK_VM_WRITE:
        if (n >= 1) PrySysDecProcField(a[0], E->Pid, D);
        if (E->DecodeKind == PRY_SYS_DK_VM_WRITE) {
            D->RegionBase = (n >= 2) ? a[1] : 0; D->HaveBase = (n >= 2);     // values, not read
            D->RegionSize = (n >= 4) ? a[3] : 0; D->HaveSize = (n >= 4);
            break;
        }
        if (E->DecodeKind == PRY_SYS_DK_VM_ALLOC) {
            if (n >= 2 && PrySysDecRead(a[1], &D->RegionBase, sizeof(UINT64))) { D->HaveBase = TRUE; PrySysMark(D, PRY_SYS_TF_REGION, PRY_SYS_TR_USER_MEMORY); }
            if (n >= 4 && PrySysDecRead(a[3], &D->RegionSize, sizeof(UINT64))) { D->HaveSize = TRUE; PrySysMark(D, PRY_SYS_TF_REGION, PRY_SYS_TR_USER_MEMORY); }
            if (n >= 6) { D->Protection = (UINT32)a[5]; D->HaveProt = TRUE; }
        } else {
            if (n >= 2 && PrySysDecRead(a[1], &D->RegionBase, sizeof(UINT64))) { D->HaveBase = TRUE; PrySysMark(D, PRY_SYS_TF_REGION, PRY_SYS_TR_USER_MEMORY); }
            if (n >= 3 && PrySysDecRead(a[2], &D->RegionSize, sizeof(UINT64))) { D->HaveSize = TRUE; PrySysMark(D, PRY_SYS_TF_REGION, PRY_SYS_TR_USER_MEMORY); }
            if (n >= 4) { D->Protection = (UINT32)a[3]; D->HaveProt = TRUE; }
        }
        break;
    case PRY_SYS_DK_THREAD_A1:
    case PRY_SYS_DK_APC:
        if (n >= 1) PrySysDecThreadField(a[0], E->Pid, E->Tid, D);
        if (E->DecodeKind == PRY_SYS_DK_APC && n >= 2) {
            D->Routine = a[1]; D->HaveRoutine = TRUE;     // a register value at the syscall: no later read
        }
        break;
    case PRY_SYS_DK_THREAD_CTX:
        if (n >= 1) PrySysDecThreadField(a[0], E->Pid, E->Tid, D);
        if (n >= 2 && PrySysDecRead(a[1] + PRY_SYS_CONTEXT_RBX, &D->CtxRbx, sizeof(UINT64))) {
            D->HaveRbx = TRUE;
            PrySysMark(D, PRY_SYS_TF_CONTEXT, PRY_SYS_TR_USER_MEMORY);
        }
        break;
    case PRY_SYS_DK_CREATE_THREAD:
        if (n >= 4) PrySysDecProcField(a[3], E->Pid, D);
        if (n >= 5) {
            D->Routine = a[4]; D->HaveRoutine = TRUE;     // start routine (the TLV is kind 11)
        }
        break;
    case PRY_SYS_DK_SECTION_CREATE:
        if (n >= 3) PrySysDecName(a[2], D);
        if (n >= 6) { D->SectionAttrs = (UINT32)a[5]; D->HaveSa = TRUE; }
        if (n >= 7) PrySysDecFileName(a[6], D);
        break;
    case PRY_SYS_DK_MAP_VIEW:
        if (n >= 2) PrySysDecProcField(a[1], E->Pid, D);
        if (n >= 3 && PrySysDecRead(a[2], &D->RegionBase, sizeof(UINT64))) { D->HaveBase = TRUE; PrySysMark(D, PRY_SYS_TF_REGION, PRY_SYS_TR_USER_MEMORY); }
        if (n >= 7 && PrySysDecRead(a[6], &D->RegionSize, sizeof(UINT64))) { D->HaveSize = TRUE; PrySysMark(D, PRY_SYS_TF_REGION, PRY_SYS_TR_USER_MEMORY); }
        if (n >= 10) { D->Protection = (UINT32)a[9]; D->HaveProt = TRUE; }
        break;
    case PRY_SYS_DK_OA_A3:
        if (n >= 2) { D->Access = (UINT32)a[1]; D->HaveAccess = TRUE; }
        if (n >= 3) PrySysDecName(a[2], D);
        break;
    case PRY_SYS_DK_DUP:
        // PARTIAL: the source process is resolved; the handle itself is not. Flagged unresolved.
        if (n >= 1) PrySysDecProcField(a[0], E->Pid, D);
        if (n >= 5) { D->Access = (UINT32)a[4]; D->HaveAccess = TRUE; }
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
        break;
    case PRY_SYS_DK_TOKEN_A1:
    default:
        // Not decoded in this build (PARTIAL): the record carries args only.
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
        break;
    }
}

// ---------------------------------------------------------------- record building

static UINT32 PrySysTlv(_Inout_ PUCHAR Buf, _In_ UINT32 Cap, _Inout_ PUINT32 Off, _In_ UINT16 Kind,
                        _In_reads_bytes_(Len) const VOID* Data, _In_ UINT16 Len)
{
    PRY_SYS_TLV_HDR h;
    if (*Off + sizeof(h) + Len > Cap) {
        return 0;
    }
    h.Kind = Kind;
    h.Len = Len;
    RtlCopyMemory(Buf + *Off, &h, sizeof(h));
    if (Len) {
        RtlCopyMemory(Buf + *Off + sizeof(h), Data, Len);
    }
    *Off += sizeof(h) + Len;
    return 1;
}

static VOID PrySysAppendToctou(_Inout_ PUCHAR Buf, _Inout_ PUINT32 Off, _In_ const PRY_SYS_DEC* D)
{
    PRY_SYS_TOCTOU_TLV t;
    if (D->FieldMask == 0) {
        return;
    }
    RtlZeroMemory(&t, sizeof(t));
    t.FieldMask = D->FieldMask;
    t.Reason = D->Reason;
    t.LatencyUs = D->LatencyUs;
    PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, Off, PRY_SYS_TLV_TOCTOU, &t, sizeof(t));
}

// Syscall record payload: fixed part, captured args, TLVs, TOCTOU TLV last.
static UINT32 PrySysBuildSyscallPayload(_In_ const PRY_SYS_EVT* E, _In_ const PRY_SYS_DEC* D,
                                        _Out_writes_bytes_(PRY_SYS_PAYLOAD_BYTES) PUCHAR Buf)
{
    PRY_SYS_EVT_FIXED* fx = (PRY_SYS_EVT_FIXED*)Buf;
    UINT32 off, j, tmp;
    UINT32 n = E->NArgs;

    RtlZeroMemory(Buf, sizeof(PRY_SYS_EVT_FIXED));
    fx->Ssn = E->Ssn;
    fx->ArgCount = n;
    fx->Flags = E->Flags | D->Flags | PRY_SYS_EF_USER;
    if (D->Flags & PRY_SYS_EF_DECODED) {
        fx->Flags |= PRY_SYS_EF_DECODED;
    }
    fx->DecodeKind = E->DecodeKind;
    fx->UserRip = E->UserRip;
    fx->UserRsp = E->UserRsp;
    if (E->UserRip == 0) {
        fx->Flags &= ~PRY_SYS_EF_TRAP;
    }
    for (j = 0; j < n && j < PRY_SYS_ARGS_MAX; j++) {
        RtlCopyMemory(Buf + sizeof(PRY_SYS_EVT_FIXED) + j * sizeof(UINT64), &E->Args[j], sizeof(UINT64));
    }
    off = sizeof(PRY_SYS_EVT_FIXED) + n * sizeof(UINT64);
    if (D->HavePid) { tmp = D->TargetPid; PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_TARGET_PID, &tmp, 4); }
    if (D->HaveTid) { tmp = D->TargetTid; PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_TARGET_TID, &tmp, 4); }
    if (D->NameBytes) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_NAME_UTF16, D->Name, D->NameBytes); }
    if (D->HaveBase) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_REGION_BASE, &D->RegionBase, 8); }
    if (D->HaveSize) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_REGION_SIZE, &D->RegionSize, 8); }
    if (D->HaveProt) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_PROTECTION, &D->Protection, 4); }
    if (D->HaveAccess) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_ACCESS, &D->Access, 4); }
    if (D->HaveSa) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_SECTION_ATTRS, &D->SectionAttrs, 4); }
    if (D->FileBytes) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_FILE_NAME_UTF16, D->File, D->FileBytes); }
    if (D->HaveRoutine) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_APC_ROUTINE, &D->Routine, 8); }
    if (D->HaveRbx) { PrySysTlv(Buf, PRY_SYS_PAYLOAD_BYTES, &off, PRY_SYS_TLV_CONTEXT_REG, &D->CtxRbx, 8); }
    PrySysAppendToctou(Buf, &off, D);
    return off;
}

// OBJECT record payload: PRY_TRACE_OBJECT_FIXED, the name (2-byte length, UTF-16LE), then the TOCTOU TLV.
static UINT32 PrySysBuildObjectPayload(_In_ const PRY_SYS_EVT* E, _In_ const PRY_SYS_DEC* D,
                                       _Out_writes_bytes_(PRY_SYS_PAYLOAD_BYTES) PUCHAR Buf)
{
    PRY_TRACE_OBJECT_FIXED fx;
    UINT16 nb = D->NameBytes;
    UINT32 off;

    RtlZeroMemory(&fx, sizeof(fx));
    fx.Operation = E->ObjectVerb ? E->ObjectVerb : PRY_TRACE_OBJECT_OP_CREATE;
    fx.DesiredAccess = (D->HaveAccess ? D->Access : (UINT32)E->Args[1]);
    RtlCopyMemory(Buf, &fx, sizeof(fx));
    off = sizeof(fx);
    RtlCopyMemory(Buf + off, &nb, sizeof(nb));
    off += sizeof(nb);
    if (nb) {
        RtlCopyMemory(Buf + off, D->Name, nb);
        off += nb;
    }
    PrySysAppendToctou(Buf, &off, D);
    return off;
}

// ---------------------------------------------------------------- process attach (batched)

typedef struct _PRY_SYS_ATTACH {
    PEPROCESS Proc;               // referenced
    KAPC_STATE Apc;
    BOOLEAN   Attached;
    UINT32    Pid;
    UINT64    Ct;
} PRY_SYS_ATTACH;

static VOID PrySysDetach(_Inout_ PRY_SYS_ATTACH* A)
{
    if (A->Attached) {
        KeUnstackDetachProcess(&A->Apc);
        A->Attached = FALSE;
    }
    if (A->Proc) {
        ObDereferenceObject(A->Proc);
        A->Proc = NULL;
    }
    A->Pid = 0;
    A->Ct = 0;
}

// Attaches to the process of E when it is not already the attached one. Returns TRUE when the decode
// may read the process's handles and memory. A process that has exited (or whose identity changed) is
// not attached to (MED-7; the exit-status semantics are UNVERIFIED on the live target).
static BOOLEAN PrySysAttachFor(_In_ const PRY_SYS_EVT* E, _Inout_ PRY_SYS_ATTACH* A)
{
    PEPROCESS p = NULL;
    NTSTATUS st;

    if (A->Attached && A->Pid == E->Pid && A->Ct == E->ProcCreateTime) {
        return TRUE;
    }
    PrySysDetach(A);
    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)E->Pid, &p);
    if (!NT_SUCCESS(st) || p == NULL) {
        return FALSE;
    }
    if ((UINT64)(ULONG_PTR)PsGetProcessCreateTimeQuadPart(p) != E->ProcCreateTime ||
        PsGetProcessExitStatus(p) != STATUS_PENDING) {
        ObDereferenceObject(p);
        return FALSE;
    }
    A->Proc = p;
    KeStackAttachProcess((PRKPROCESS)p, &A->Apc);        // EPROCESS begins with KPROCESS
    A->Attached = TRUE;
    if (PsGetProcessExitStatus(p) != STATUS_PENDING) {   // MED-7: exited between the lookup and the attach
        PrySysDetach(A);
        return FALSE;
    }
    A->Pid = E->Pid;
    A->Ct = E->ProcCreateTime;
    return TRUE;
}

// One validated entry: decode (attached when the kind needs the process), then emit.
static VOID PrySysDecodeEvent(_In_ const PRY_SYS_EVT* E, _Inout_ PRY_SYS_ATTACH* A, _Inout_ PRY_SYS_DEC* D,
                              _Inout_ PUCHAR Payload)
{
    UINT32 len;
    BOOLEAN accepted = FALSE;
    UINT64 now = KeQueryInterruptTime() * 1;      // 100 ns units
    UINT32 latencyUs = 0;

    RtlZeroMemory(D, sizeof(*D));
    if (g_PrySys.TscPerUs != 0 && E->Tsc != 0) {
        UINT64 ticks = __rdtsc() - E->Tsc;
        latencyUs = (UINT32)(ticks / g_PrySys.TscPerUs);
    }
    (void)now;
    D->LatencyUs = latencyUs;
    D->Late = (latencyUs > PRY_SYS_DECODE_LATENCY_US);

    if (E->DecodeKind != PRY_SYS_DK_NONE) {
        if (PrySysAttachFor(E, A)) {
            __try {
                PrySysDecodeArgs(E, D);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
            }
        } else {
            D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;   // exited or changed: unresolved, never a wrong pid
        }
    }
    if (D->FieldMask != 0) {
        D->Flags |= PRY_SYS_EF_TOCTOU_OR_UNRESOLVED;
        InterlockedIncrement64(&g_PrySys.StatToctou);
    }
    if (E->Policy == PRY_SYS_POLICY_OBJECT) {
        len = PrySysBuildObjectPayload(E, D, Payload);
        PryTraceEmitStamped(PRY_TRC_OBJECT, E->ObjectOp, E->Mask, E->Gen, E->Pid, E->Tid, E->ProcCreateTime,
                            0, 0, Payload, len, &accepted);   // F2: the record carries the captured create time
    } else {
        len = PrySysBuildSyscallPayload(E, D, Payload);
        PryTraceEmitStamped(PRY_TRC_SYSCALL, PRY_TRACE_OP_SYSCALL_CALL, E->Mask, E->Gen, E->Pid, E->Tid,
                            E->ProcCreateTime, 0, 0, Payload, len, &accepted);   // F2
    }
    if (accepted) {
        InterlockedIncrement64(&g_PrySys.StatEmitted);     // L-6: counted only when the Trace.c side accepted it
    } else {
        InterlockedIncrement64(&g_PrySys.StatRingDropped); // L-5: a discard (session ended or restarted)
    }
    if (D->Flags & PRY_SYS_EF_DECODED) {
        InterlockedIncrement64(&g_PrySys.StatDecoded);
    }
}

// Ensures the per-thread scratch exists (PASSIVE; no lock held by the caller).
static NTSTATUS PrySysDecodeBuffers(VOID)
{
    if (g_PrySys.DecBuf == NULL) {
        g_PrySys.DecBuf = (PRY_SYS_DEC*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PRY_SYS_DEC), PRY_SYS_POOL_TAG);
    }
    if (g_PrySys.PayloadBuf == NULL) {
        g_PrySys.PayloadBuf = (UCHAR*)ExAllocatePool2(POOL_FLAG_NON_PAGED, PRY_SYS_PAYLOAD_BYTES, PRY_SYS_POOL_TAG);
    }
    if (g_PrySys.CopyBuf == NULL) {
        g_PrySys.CopyBuf = (PRY_SYS_EVT*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PRY_SYS_EVT), PRY_SYS_POOL_TAG);
    }
    if (g_PrySys.DecBuf == NULL || g_PrySys.PayloadBuf == NULL || g_PrySys.CopyBuf == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
}

// Drains the ring until it is empty, or until BudgetUs has passed (0 = no budget). Returns TRUE when
// entries remain (the caller continues without sleeping). The attach is batched across events of one
// process and released at the end of the pass. PASSIVE, no lock.
BOOLEAN PrySysDecodeDrain(_In_ ULONG BudgetUs)
{
    PRY_SYS_ATTACH att;
    UINT64 deadline = 0;
    BOOLEAN more = FALSE;
    LONG res;

    if (PrySysDecodeBuffers() != STATUS_SUCCESS || g_PrySys.Stage == NULL) {
        return FALSE;
    }
    RtlZeroMemory(&att, sizeof(att));
    if (BudgetUs != 0) {
        deadline = KeQueryInterruptTime() + (UINT64)BudgetUs * 10ULL;
    }
    for (;;) {
        res = PrySysDecodeNext(g_PrySys.CopyBuf);
        if (res == PRY_SYS_NEXT_NONE) {
            break;
        }
        if (res == PRY_SYS_NEXT_SKIP) {
            continue;                                  // counted in PrySysDecodeNext; nothing to emit
        }
        PrySysDecodeEvent(g_PrySys.CopyBuf, &att, g_PrySys.DecBuf, g_PrySys.PayloadBuf);
        if (BudgetUs != 0 && KeQueryInterruptTime() >= deadline) {
            more = TRUE;
            break;
        }
    }
    PrySysDetach(&att);
    return more;
}

VOID PrySysDecodeOnce(VOID)
{
    while (PrySysDecodeDrain(0)) {
    }
}

// ---------------------------------------------------------------- decode thread

// One thread pass (F3): drain for the budget, then yield for PRY_SYS_DECODE_YIELD_MS. The yield is taken
// even when entries remain, so a flood of events cannot keep the thread running without a break. The
// return value says whether entries remain (the caller then skips the event wait).
BOOLEAN PrySysDecodePass(VOID)
{
    BOOLEAN more = PrySysDecodeDrain(PRY_SYS_DECODE_BUDGET_US);
    LARGE_INTEGER t;

    t.QuadPart = -10000LL * PRY_SYS_DECODE_YIELD_MS;
    InterlockedIncrement64(&g_PrySys.StatDecodeYields);
    KeDelayExecutionThread(KernelMode, FALSE, &t);
    return more;
}

static VOID PrySysDecodeThread(_In_ PVOID Context)
{
    LARGE_INTEGER wait;

    UNREFERENCED_PARAMETER(Context);
    KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);   // elevated, still PASSIVE work
    wait.QuadPart = -10000LL;                                            // 1 ms: bounded latency without a wake
    while (InterlockedCompareExchange(&g_PrySys.DecodeStop, 0, 0) == 0) {
        if (!PrySysDecodePass()) {
            KeWaitForSingleObject(&g_PrySys.DecodeWake, Executive, KernelMode, FALSE, &wait);
        }
    }
    PrySysDecodeOnce();                                  // final drain: empty before the thread ends
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// Creates the decode thread. PASSIVE, and the caller holds NO SysLock (HIGH-4). The handle is kept
// even when a reference cannot be taken, so the join can still wait on it (L-4).
NTSTATUS PrySysDecodeStart(VOID)
{
    HANDLE h = NULL;
    NTSTATUS st;

    if (g_PrySys.DecodeHandle != NULL) {
        return STATUS_SUCCESS;
    }
    st = PrySysDecodeBuffers();
    if (!NT_SUCCESS(st)) {
        return st;
    }
    InterlockedExchange(&g_PrySys.DecodeStop, 0);
    KeClearEvent(&g_PrySys.DecodeWake);
    st = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, NULL, NULL, NULL, PrySysDecodeThread, NULL);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    g_PrySys.DecodeHandle = h;
    return STATUS_SUCCESS;
}

// Stops and joins the decode thread through its handle, then closes the handle and frees the scratch.
// PASSIVE. Safe under SysLock: the decode path never takes it.
VOID PrySysDecodeStopAndJoin(VOID)
{
    if (g_PrySys.DecodeHandle != NULL) {
        InterlockedExchange(&g_PrySys.DecodeStop, 1);
        KeSetEvent(&g_PrySys.DecodeWake, IO_NO_INCREMENT, FALSE);
        (void)ZwWaitForSingleObject(g_PrySys.DecodeHandle, FALSE, NULL);
        ZwClose(g_PrySys.DecodeHandle);
        g_PrySys.DecodeHandle = NULL;
    }
    if (g_PrySys.DecBuf) {
        ExFreePoolWithTag(g_PrySys.DecBuf, PRY_SYS_POOL_TAG);
        g_PrySys.DecBuf = NULL;
    }
    if (g_PrySys.PayloadBuf) {
        ExFreePoolWithTag(g_PrySys.PayloadBuf, PRY_SYS_POOL_TAG);
        g_PrySys.PayloadBuf = NULL;
    }
    if (g_PrySys.CopyBuf) {
        ExFreePoolWithTag(g_PrySys.CopyBuf, PRY_SYS_POOL_TAG);
        g_PrySys.CopyBuf = NULL;
    }
}
