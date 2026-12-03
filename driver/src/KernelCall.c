#include "PryDriver.h"

// v13: synchronous kernel function call. The IOCTL thread parks on a KEVENT
// while an IO_WORKITEM runs Target at PASSIVE_LEVEL in System context under
// __try/__except (rax + exception capture). Dispatch is serialized
// (Device.c), so only one handler owns the slot at a time; the Busy flag
// protects the slot from a timed-out-but-still-running thunk.
//
// The work item is allocated once against the control device during
// initialization (PryKcallInit) and freed during shutdown, after the thunk
// has been confirmed finished -- never while it could still run, and never
// after the device object it belongs to is gone.

typedef UINT64(*PRY_KC_FN)(UINT64, UINT64, UINT64, UINT64, UINT64, UINT64, UINT64, UINT64,
                              UINT64, UINT64, UINT64, UINT64, UINT64, UINT64, UINT64, UINT64);

typedef struct _PRY_KC_SLOT {
    KEVENT Done;                    // signaled by the thunk; cleared per call
    volatile LONG Busy;             // 1 while a call is queued/running
    PRY_KERNEL_CALL_IN In;
    PRY_KERNEL_CALL_OUT Out;
} PRY_KC_SLOT;

static PRY_KC_SLOT g_kc;
static PIO_WORKITEM g_kc_wi;        // allocated by PryKcallInit against PryDeviceObject

// x64 fastcall ignores surplus register/stack args: a fixed 16-arg typedef
// covers Argc 0..16 and the callee reads only what its signature declares.
// Argc is validated by the handler but not needed by the thunk itself.
static IO_WORKITEM_ROUTINE PryKcallWorker;

static VOID PryKcallWorker(_In_ PDEVICE_OBJECT DeviceObject, _In_opt_ PVOID Context)
{
    const PRY_KERNEL_CALL_IN* in = &g_kc.In;

    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    PRY_KC_FN fn = (PRY_KC_FN)(ULONG_PTR)in->Target;
    UINT64 ret = 0;
    __try {
        ret = fn(in->Args[0], in->Args[1], in->Args[2], in->Args[3], in->Args[4],
                 in->Args[5], in->Args[6], in->Args[7], in->Args[8], in->Args[9],
                 in->Args[10], in->Args[11], in->Args[12], in->Args[13], in->Args[14],
                 in->Args[15]);
        g_kc.Out.Completed = 1;
        g_kc.Out.ReturnValue = ret;
        g_kc.Out.Status = (UINT32)STATUS_SUCCESS;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        g_kc.Out.Completed = 1;
        g_kc.Out.Exception = 1;
        g_kc.Out.ExceptionCode = (UINT32)GetExceptionCode();
        g_kc.Out.Status = (UINT32)GetExceptionCode();
    }
    // slot is free only AFTER the result is committed and the event signaled
    KeSetEvent(&g_kc.Done, IO_NO_INCREMENT, FALSE);
    InterlockedExchange(&g_kc.Busy, 0);
}

SIZE_T PryHandleKernelCall(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_KERNEL_CALL_IN in;
    PVOID out;
    PRY_KERNEL_CALL_OUT result = {0};
    NTSTATUS st = PryInOut(Request, sizeof(in), sizeof(result), &in, &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }

    if (in.Argc > PRY_KC_MAX_ARGS) {
        result.Status = (UINT32)STATUS_INVALID_PARAMETER;
        RtlCopyMemory(out, &result, sizeof(result));
        *Status = STATUS_SUCCESS;
        return sizeof(result);
    }
    // canonical kernel VA unless FORCE (pool-resident / non-module code)
    if (!(in.Flags & PRY_KC_FLAG_FORCE) &&
        (in.Target & 0xFFFF000000000000ULL) != 0xFFFF000000000000ULL) {
        result.Status = (UINT32)STATUS_INVALID_PARAMETER;
        RtlCopyMemory(out, &result, sizeof(result));
        *Status = STATUS_SUCCESS;
        return sizeof(result);
    }

    if (!g_kc_wi) {
        // initialization never got the work item allocated
        *Status = STATUS_DEVICE_NOT_READY;
        return 0;
    }
    if (InterlockedCompareExchange(&g_kc.Busy, 1, 0) != 0) {
        // prior call timed out and its thunk is still running (or queued)
        result.Status = (UINT32)STATUS_DEVICE_BUSY;
        RtlCopyMemory(out, &result, sizeof(result));
        *Status = STATUS_SUCCESS;
        return sizeof(result);
    }
    RtlCopyMemory(&g_kc.In, &in, sizeof(in));
    RtlZeroMemory(&g_kc.Out, sizeof(g_kc.Out));
    KeClearEvent(&g_kc.Done);
    IoQueueWorkItem(g_kc_wi, PryKcallWorker, DelayedWorkQueue, NULL);

    LARGE_INTEGER to;
    to.QuadPart = -(LONGLONG)(in.TimeoutMs ? in.TimeoutMs : 30000) * 10000LL;
    st = KeWaitForSingleObject(&g_kc.Done, Executive, KernelMode, FALSE, &to);
    if (st == STATUS_TIMEOUT) {
        // Busy stays 1: the thunk still owns the slot and signals Done when
        // it finishes; the next call's Busy check serializes against it.
        result.Status = (UINT32)STATUS_TIMEOUT;
    } else {
        RtlCopyMemory(&result, &g_kc.Out, sizeof(result));
    }
    RtlCopyMemory(out, &result, sizeof(result));
    PryLog("KCALL target=%llx argc=%u flags=%x -> st=%x done=%u ex=%u excode=%x ret=%llx",
             (UINT64)in.Target, (UINT32)in.Argc, (UINT32)in.Flags,
             (UINT32)result.Status, (UINT32)result.Completed, (UINT32)result.Exception,
             (UINT32)result.ExceptionCode, (UINT64)result.ReturnValue);
    *Status = STATUS_SUCCESS;
    return sizeof(result);
}

NTSTATUS PryKcallInit(_In_ PDEVICE_OBJECT DeviceObject)
{
    if (g_kc_wi) {
        return STATUS_SUCCESS;
    }
    KeInitializeEvent(&g_kc.Done, SynchronizationEvent, FALSE);
    g_kc.Busy = 0;
    g_kc_wi = IoAllocateWorkItem(DeviceObject);
    if (!g_kc_wi) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
}

// Shutdown ordering: a queued/running thunk lives in this image, so it must
// finish before the code pages go away and before the work item (or the
// device object it was allocated against) is freed. IO_WORKITEM has no
// flush API, so wait for the worker's own completion signal: it always
// signals Done and clears Busy, even on an exception in Target.
//
// FALSE means a thunk is STILL running after the bounded wait -- almost
// certainly a Target that never returns. The work item is then deliberately
// leaked rather than freed under a live callback, and the caller leaves the
// device object alone as well.
BOOLEAN PryKcallShutdown(VOID)
{
    LARGE_INTEGER interval;
    ULONG waitedMs = 0;

    if (!g_kc_wi) {
        return TRUE;
    }
    while (g_kc.Busy != 0 && waitedMs < 60000) {
        interval.QuadPart = -10 * 1000; // 1 ms
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        waitedMs++;
        if (waitedMs != 0 && (waitedMs % 5000u) == 0) {
            PryLog("unload: kernel-call thunk still running after %lu ms", (unsigned long)waitedMs);
        }
    }
    if (g_kc.Busy != 0) {
        PryLog("UNLOAD WARNING: kernel-call thunk still running after %ums "
                 "- work item and control device left in place", waitedMs);
        return FALSE;
    }
    // Busy is cleared by the worker as its last statement, so the callback
    // may still be in its epilogue (and the I/O manager has yet to drop the
    // device reference IoQueueWorkItem took). One short delay closes that
    // window before the work item memory goes away.
    interval.QuadPart = -10 * 1000 * 5; // 5 ms
    KeDelayExecutionThread(KernelMode, FALSE, &interval);

    IoFreeWorkItem(g_kc_wi);
    g_kc_wi = NULL;
    return TRUE;
}