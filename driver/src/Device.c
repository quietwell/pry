#include "PryDriver.h"

// Non-PnP WDM control device: \Device\PryDrv + \??\PryDrv with
// admin/SYSTEM-only SDDL, created through IoCreateDeviceSecure.
//
// This used to be a KMDF control device with a sequential, passive-level
// default queue. Two properties of that queue the rest of the driver
// depends on are reproduced here by hand:
//
//   * every IOCTL handler runs at PASSIVE_LEVEL (the kernel-read fallback
//     faults pageable pages in, the op log issues synchronous ZwWriteFile);
//   * only one handler runs at a time -- the breakpoint tables, the APC
//     bookkeeping and the single kernel-call slot are all written without
//     their own mutual exclusion because the queue serialized callers.
//
// PryDispatchLock below is that serialization: a KMUTEX, so acquisition
// keeps the caller at PASSIVE_LEVEL (a FAST_MUTEX/KGUARDED_MUTEX would
// raise to APC_LEVEL and break the synchronous file I/O in PryLog).

PDEVICE_OBJECT PryDeviceObject = NULL;

static UNICODE_STRING PrySymLink;
static BOOLEAN PrySymLinkLive = FALSE;
static KMUTEX PryDispatchLock;
static BOOLEAN PryDispatchLockReady = FALSE;
// Accepting gate: 1 while the device takes IOCTLs, 0 once teardown has
// begun. An already-open handle can still submit IOCTLs after the symlink
// is gone, and the dispatch drain only covers handlers already in flight -
// PryStopControlDevice flips this OFF BEFORE the drain and the dispatch
// re-checks it under the lock, so late arrivals are refused instead of
// running while callbacks tear down.
static volatile LONG PryAccepting = 0;
// Control-device handles open (CREATE minus CLEANUP). Unload diagnostics only: it does not gate anything.
static volatile LONG PryOpenHandles = 0;

// admin/SYSTEM-only SDDL (kernel+system+admins full control, others denied)
static const WCHAR PrySddlString[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
static const UNICODE_STRING PrySddl = {
    sizeof(PrySddlString) - sizeof(WCHAR), sizeof(PrySddlString), (PWCH)PrySddlString
};

NTSTATUS PryCreateControlDevice(_In_ PDRIVER_OBJECT DriverObject)
{
    NTSTATUS st;
    UNICODE_STRING devName;
    PDEVICE_OBJECT dev = NULL;

    RtlInitUnicodeString(&devName, PRY_DEVICE_NAME);
    RtlInitUnicodeString(&PrySymLink, PRY_SYMLINK_NAME);

    KeInitializeMutex(&PryDispatchLock, 0);
    PryDispatchLockReady = TRUE;

    // FILE_DEVICE_SECURE_OPEN applies the SDDL to opens of names below the
    // device too, not just the device name itself.
    st = IoCreateDeviceSecure(DriverObject,
                              0,                      // no device extension
                              &devName,
                              FILE_DEVICE_UNKNOWN,
                              FILE_DEVICE_SECURE_OPEN,
                              FALSE,                  // not exclusive
                              &PrySddl,
                              NULL,                   // no device class GUID
                              &dev);
    if (!NT_SUCCESS(st)) {
        PryLog("IoCreateDeviceSecure failed st=%x", st);
        PryDispatchLockReady = FALSE;
        return st;
    }

    // IOCTL transfer type comes from the control code's METHOD_* bits, so
    // neither DO_BUFFERED_IO nor DO_DIRECT_IO is needed here. A non-PnP
    // driver must clear DO_DEVICE_INITIALIZING itself. The accepting gate
    // goes ON first: clearing DO_DEVICE_INITIALIZING is what makes the
    // device reachable, and no dispatch may arrive before the gate is up.
    InterlockedExchange(&PryAccepting, 1);
    dev->Flags &= ~DO_DEVICE_INITIALIZING;

    st = IoCreateSymbolicLink(&PrySymLink, &devName);
    if (!NT_SUCCESS(st)) {
        PryLog("IoCreateSymbolicLink failed st=%x", st);
        InterlockedExchange(&PryAccepting, 0);
        IoDeleteDevice(dev);
        PryDispatchLockReady = FALSE;
        return st;
    }
    PrySymLinkLive = TRUE;
    PryDeviceObject = dev;

    PryLog("device ready abi=%u drv=%u.%u mode=%u build=" __DATE__ " " __TIME__,
             PRY_ABI_VERSION, PRY_DRV_VERSION_MAJOR, PRY_DRV_VERSION_MINOR,
             (ULONG)PryLoadMode);
    return STATUS_SUCCESS;
}

VOID PryStopControlDevice(VOID)
{
    // Stop accepting FIRST. Deleting the symlink stops new opens, but
    // handles already open can still submit IOCTLs; the drain below only
    // covers the call that was in flight when it runs. Everything after
    // the flip is refused inside the dispatch lock (PryAccepting check in
    // PryDispatchDeviceControl), so no handler runs while the teardown
    // ordering in PryRuntimeShutdown unregisters callbacks.
    InterlockedExchange(&PryAccepting, 0);
    if (PrySymLinkLive) {
        IoDeleteSymbolicLink(&PrySymLink);
        PrySymLinkLive = FALSE;
    }
    // Drain: whatever dispatch call is in flight owns the lock, so taking
    // it once here returns only after that handler has finished. The wait is
    // unbounded (a bounded one would let teardown free state under a live
    // handler), but it wakes once a second and logs every 5 s, so a stuck
    // unload is visible in the log instead of silent.
    if (PryDispatchLockReady) {
        LARGE_INTEGER to;
        ULONG waitedS = 0;
        NTSTATUS w;

        to.QuadPart = -10LL * 1000 * 1000;   // 1 s, relative
        for (;;) {
            w = KeWaitForSingleObject(&PryDispatchLock, Executive, KernelMode, FALSE, &to);
            if (w != STATUS_TIMEOUT) {
                break;
            }
            waitedS++;
            if ((waitedS % 5) == 0) {
                PryLog("unload: waiting %lu s for an in-flight control call (open control handles=%ld)",
                       (unsigned long)waitedS, PryOpenHandles);
            }
        }
        KeReleaseMutex(&PryDispatchLock, FALSE);
    }
}

// Control-device handles currently open: a create adds one, a cleanup (the owner closed it) removes
// one. Read by the unload diagnostics. A nonzero value at unload begin means a live handle still
// references the device object, which the I/O manager can wait on.
LONG PryDeviceOpenHandles(VOID)
{
    return PryOpenHandles;
}

VOID PryDeleteControlDevice(VOID)
{
    PryStopControlDevice();
    if (PryDeviceObject) {
        IoDeleteDevice(PryDeviceObject);
        PryDeviceObject = NULL;
    }
    PryDispatchLockReady = FALSE;
}

// IRP_MJ_CREATE / IRP_MJ_CLOSE / IRP_MJ_CLEANUP: the control device carries
// no per-handle state, so each is completed successfully as it arrives.
// The SDDL on the device object is what gates who may get here at all.
NTSTATUS PryDispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION isl = IoGetCurrentIrpStackLocation(Irp);

    UNREFERENCED_PARAMETER(DeviceObject);

    // Open-handle count for the unload diagnostics. CLEANUP is the owner closing its handle; CLOSE is the
    // file object going away after the last reference and is not counted.
    if (isl->MajorFunction == IRP_MJ_CREATE) {
        InterlockedIncrement(&PryOpenHandles);
    } else if (isl->MajorFunction == IRP_MJ_CLEANUP) {
        if (PryOpenHandles > 0) {
            InterlockedDecrement(&PryOpenHandles);
        }
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS PryDispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION isl = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = isl->Parameters.DeviceIoControl.IoControlCode;
    NTSTATUS st;
    SIZE_T info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    // Every handler was written for PASSIVE_LEVEL. Nothing in the I/O path
    // should deliver a DeviceIoControl above it, but refuse rather than
    // fault pageable memory or block on a file write at raised IRQL.
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        st = STATUS_INVALID_DEVICE_STATE;
    } else {
        KeWaitForSingleObject(&PryDispatchLock, Executive, KernelMode, FALSE, NULL);
        // Checked UNDER the lock, paired with the gate flip in
        // PryStopControlDevice: either we run before teardown's drain (and
        // finish before it) or we are refused. A late IOCTL from an
        // already-open handle must never run while callbacks are being
        // unregistered.
        if (InterlockedCompareExchange(&PryAccepting, 1, 1) == 0) {
            st = STATUS_DELETE_PENDING;
        } else {
            st = PryHandleIoctl(Irp, code, &info);
        }
        KeReleaseMutex(&PryDispatchLock, FALSE);
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}
