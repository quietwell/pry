#include "PryDriver.h"

// Kernel op log: append-only text file at PRY_KERNEL_LOG_PATH. All call
// sites run at PASSIVE_LEVEL (serialized dispatch, see Device.c), so direct
// ZwWriteFile is safe. Records raised above APC_LEVEL (defensive) go to a small pending ring
// flushed by the next passive call.

#define PRY_LOG_MAX 240
#define PRY_LOG_PENDING 16

typedef struct _PRY_LOG_CTX {
    HANDLE File;
    BOOLEAN Initialized;
    CHAR Pending[PRY_LOG_PENDING][PRY_LOG_MAX];
    volatile LONG PendingCount;
} PRY_LOG_CTX;

static PRY_LOG_CTX PryLogCtx;

NTSTATUS PryLogInit(VOID)
{
    NTSTATUS st;
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attrs;
    IO_STATUS_BLOCK iosb;

    PryLogCtx.File = NULL;
    PryLogCtx.PendingCount = 0;

    RtlInitUnicodeString(&path, PRY_KERNEL_LOG_PATH);
    InitializeObjectAttributes(&attrs, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    st = ZwCreateFile(&PryLogCtx.File,
                      FILE_APPEND_DATA | SYNCHRONIZE,
                      &attrs,
                      &iosb,
                      NULL,
                      FILE_ATTRIBUTE_NORMAL,
                      FILE_SHARE_READ | FILE_SHARE_WRITE,
                      FILE_OPEN_IF,
                      FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
                      NULL,
                      0);
    if (!NT_SUCCESS(st)) {
        PryLogCtx.File = NULL;
        return st;
    }
    PryLogCtx.Initialized = TRUE;
    return STATUS_SUCCESS;
}

static VOID PryLogFlushPending(VOID)
{
    LONG idx;
    CHAR line[PRY_LOG_MAX];

    while (PryLogCtx.PendingCount > 0) {
        idx = InterlockedDecrement(&PryLogCtx.PendingCount);
        if (idx < 0) {
            InterlockedIncrement(&PryLogCtx.PendingCount);
            break;
        }
        if (idx >= PRY_LOG_PENDING) {
            continue;
        }
        RtlCopyMemory(line, PryLogCtx.Pending[idx], PRY_LOG_MAX);
        PryLog("%s", line);
    }
}

VOID PryLogCleanup(VOID)
{
    if (PryLogCtx.File) {
        ZwClose(PryLogCtx.File);
        PryLogCtx.File = NULL;
    }
    PryLogCtx.Initialized = FALSE;
}

// Round 8: PryLog appends through the file cache (FILE_APPEND_DATA, no write-through) and never flushes.
// A line written just before a hang or a crash can be lost with the dirty pages, so the unload lines
// are pushed to disk explicitly. PASSIVE_LEVEL only (the unload path).
static VOID PryLogFlushToDisk(VOID)
{
    IO_STATUS_BLOCK iosb;

    if (PryLogCtx.File) {
        (void)ZwFlushBuffersFile(PryLogCtx.File, &iosb);
    }
}

VOID PryLog(_In_ PCSTR Format, ...)
{
    CHAR text[PRY_LOG_MAX];
    CHAR line[PRY_LOG_MAX + 64];
    va_list args;
    NTSTATUS st;
    IO_STATUS_BLOCK iosb;
    SIZE_T len;
    LARGE_INTEGER now;

    if (!PryLogCtx.File) {
        return;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        LONG idx = InterlockedIncrement(&PryLogCtx.PendingCount) - 1;
        if (idx < PRY_LOG_PENDING) {
            va_start(args, Format);
            RtlStringCbVPrintfA(PryLogCtx.Pending[idx], PRY_LOG_MAX, Format, args);
            va_end(args);
        } else {
            InterlockedDecrement(&PryLogCtx.PendingCount);
        }
        return;
    }

    PryLogFlushPending();

    va_start(args, Format);
    RtlStringCbVPrintfA(text, sizeof(text), Format, args);
    va_end(args);

    KeQuerySystemTime(&now);
    RtlStringCbPrintfA(line, sizeof(line), "[%I64u] [t%Iu] %s\r\n",
                       (UINT64)now.QuadPart, (UINT64)HandleToUlong(PsGetCurrentThreadId()), text);
    RtlStringCbLengthA(line, sizeof(line), &len);

    // single serialized caller (the dispatch lock in Device.c); each append
    // is one synchronous ZwWriteFile issued at PASSIVE_LEVEL
    st = ZwWriteFile(PryLogCtx.File, NULL, NULL, NULL, &iosb, (PVOID)line, (ULONG)len, NULL, NULL);

    UNREFERENCED_PARAMETER(st);
}

ULONG PrySystemFlags(VOID)
{
    ULONG flags = 0;
    ULONG ret = 0;
    NTSTATUS st;
    PRY_CI_INFO ci;

#ifndef SystemCodeIntegrityInformation
#define SystemCodeIntegrityInformation 103
#endif
#ifndef CODEINTEGRITY_OPTION_TESTSIGNING
#define CODEINTEGRITY_OPTION_TESTSIGNING 0x2
#endif
#ifndef CODEINTEGRITY_OPTION_HVCI_KMCI_DISABLED
#define CODEINTEGRITY_OPTION_HVCI_KMCI_DISABLED 0x200
#endif
#ifndef CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
#define CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED 0x400
#endif

    ci.Length = sizeof(ci);
    ci.CodeIntegrityOptions = 0;
    st = ZwQuerySystemInformation(SystemCodeIntegrityInformation,
                                  &ci, sizeof(ci), &ret);
    if (NT_SUCCESS(st)) {
        if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGNING) {
            flags |= PRY_FLAG_TESTSIGNING;
        }
        if (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) {
            flags |= PRY_FLAG_HVCI;
            // v14 (SI #25): HVCI blocks the int1 trap hook that turns a
            // #DB into a ring record, but DR arming still works. Surface
            // the fallback bit so an ABI v14 agent can skip the hooked
            // path for mem_rw watch and poll from userland instead.
            flags |= PRY_FLAG_WATCH_HVCI_FALLBACK;
        }
    }
    // How this image got here. Set only on the manually mapped route, so a
    // caller can tell a mapped driver from a service-loaded one without a
    // wire probe. PRY_PING_OUT's size and layout are unchanged.
    if (PryLoadMode == PryLoadModeMapped) {
        flags |= PRY_FLAG_MANUAL_MAPPED;
    }
    return flags;
}

ULONG PryNtBuild = 0;

// The live driver object (service route: the one the kernel loader passed;
// mapped route: the one IoCreateDriver built) and the route that created it.
PDRIVER_OBJECT PryDriverObject = NULL;
PRY_LOAD_MODE  PryLoadMode = PryLoadModeUnknown;

// ---- Shared runtime initialization ---------------------------------
// Both entry routes (SCM/service load and manually mapped bootstrap) land
// here with a valid DriverObject. RegistryPath is optional and never read:
// a mapped image has no service key to read it from.
//
// Every step that can fail unwinds the steps before it, in reverse order,
// and the real NTSTATUS is returned - the external mapper hands our return
// value straight back to its caller, so a half-initialized driver must
// never look like STATUS_SUCCESS.
NTSTATUS PryRuntimeInitialize(_In_ PDRIVER_OBJECT DriverObject,
                              _In_opt_ PUNICODE_STRING RegistryPath,
                              _In_ PRY_LOAD_MODE Mode)
{
    NTSTATUS st;

    if (!DriverObject) {
        return STATUS_INVALID_PARAMETER;
    }
    PryDriverObject = DriverObject;
    PryLoadMode = Mode;
    // The FILE class needs the service key (Services\<name>\Instances): recorded on the service route only.
    PryFsSetServiceKey(RegistryPath, Mode == PryLoadModeService);

    PryLogInit();
    PryLog("PryDrv %u.%u abi=%u entry mode=%s",
             PRY_DRV_VERSION_MAJOR, PRY_DRV_VERSION_MINOR, PRY_ABI_VERSION,
             Mode == PryLoadModeMapped ? "mapped" : "service");

    {
        // RtlGetVersion: reliable build capture (the NtBuildNumber import
        // reads garbage without dllimport on this toolchain)
        RTL_OSVERSIONINFOW vi;
        RtlZeroMemory(&vi, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        if (NT_SUCCESS(RtlGetVersion(&vi))) {
            PryNtBuild = vi.dwBuildNumber;
        }
        PryLog("build=%u", PryNtBuild);
    }

    // Pure state init, in the order the rest of the driver expects. None of
    // these can fail; PrySelfProtInit is the only one holding a resource (an
    // ERESOURCE) that the unwind paths below have to release.
    PryKmemInit();
    PryBpInit();
    PryBpHwInit();
    PryNotifyInit();
    // proc_trace M1: tracked set, trace ring, lease timer state (no allocation).
    PryTraceInit();
    // SI #21: initialise the self-protection state (callback NOT registered
    // yet - the first SELFPROT_CONFIG(Enable=ON) installs it).
    PrySelfProtInit();

    // Dispatch table - identical in both modes.
    DriverObject->MajorFunction[IRP_MJ_CREATE] = PryDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = PryDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = PryDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PryDispatchDeviceControl;
    // Service route only: a mapped image must stay resident (see
    // PryDriverUnload).
    if (Mode == PryLoadModeService) {
        DriverObject->DriverUnload = PryDriverUnload;
    } else {
        DriverObject->DriverUnload = NULL;
    }

    // Without the control device nothing can reach this driver, so a failure
    // here fails the load rather than leaving an unusable driver reporting
    // success.
    st = PryCreateControlDevice(DriverObject);
    if (!NT_SUCCESS(st)) {
        PryLog("control device failed st=%x", st);
        PrySelfProtShutdown();
        PryLogCleanup();
        PryDriverObject = NULL;
        PryLoadMode = PryLoadModeUnknown;
        return st;
    }

    // v13: the kernel-call work item belongs to the control device, so it is
    // allocated right after it and freed before it.
    st = PryKcallInit(PryDeviceObject);
    if (!NT_SUCCESS(st)) {
        PryLog("kernel-call work item failed st=%x", st);
        PryDeleteControlDevice();
        PrySelfProtShutdown();
        PryLogCleanup();
        PryDriverObject = NULL;
        PryLoadMode = PryLoadModeUnknown;
        return st;
    }

    // From here on every step is best-effort: it is logged and the driver
    // stays up without it, exactly as before.

    // all-thread HW breakpoints reach threads created later. The Ex variant
    // requires the image to be linked with /INTEGRITYCHECK (0xC0000022
    // otherwise); fall back to the classic routine when it is refused.
    st = PsSetCreateThreadNotifyRoutineEx(0, PryOnThreadNotify);
    if (NT_SUCCESS(st)) {
        PryBpThreadNotifyRegistered = 1;
    } else {
        PryLog("thread notify Ex failed st=%x (needs /INTEGRITYCHECK), trying classic", st);
        st = PsSetCreateThreadNotifyRoutine(PryOnThreadNotifyClassic);
        if (NT_SUCCESS(st)) {
            PryBpThreadNotifyRegistered = 2;
        } else {
            PryLog("thread notify register failed st=%x (hw bp on new threads disabled)", st);
        }
    }

    // reap breakpoint records (and their DebugActive gates) when their
    // process exits. Failure is logged inside; the rest of the driver does
    // not depend on it.
    (void)PryBpProcNotifyInit();

    st = PryPhysRangesInit();
    PryLog("phys ranges init st=%x", st);

    // v8: wedge-detector. Best-effort - a failure here does not abort load,
    // but the log line surfaces the state so target_manage(crash_state) has
    // a signal to render.
    {
        NTSTATUS wd = PryWatchdogInit();
        PryLog("watchdog init st=%x", wd);
    }
    return STATUS_SUCCESS;
}

// ---- Manually mapped route -----------------------------------------
// The external mapper copies the image, applies relocations, resolves
// imports and calls the PE entry with (NULL, NULL). There is no driver
// object to work with at that point, so one is created here: IoCreateDriver
// builds a real \Driver\PryDrv object and calls this routine with it.
// Whatever this returns is what IoCreateDriver returns, which is what
// PryEntry returns to the mapper - so a failure is reported truthfully and
// IoCreateDriver tears its own driver object back down.
typedef NTSTATUS (*PRY_IO_CREATE_DRIVER)(_In_opt_ PUNICODE_STRING DriverName,
                                         _In_ PDRIVER_INITIALIZE InitializationFunction);

static NTSTATUS PryMappedInitialize(_In_ PDRIVER_OBJECT DriverObject,
                                    _In_ PUNICODE_STRING RegistryPath)
{
    // RegistryPath here is whatever IoCreateDriver supplies (the driver
    // name, not a service key); common initialization does not read it.
    return PryRuntimeInitialize(DriverObject, RegistryPath, PryLoadModeMapped);
}

// ---- PE entry point ------------------------------------------------
// Linked as the image entry (/ENTRY:PryEntry). Two argument shapes are
// legal: a valid (DriverObject, RegistryPath) pair from the kernel loader,
// and (NULL, NULL) from the external mapper. Anything else - exactly one
// NULL - is a caller bug and is refused without touching any state.
//
// /GS: the CRT's GsDriverEntry (BufferOverflowK.lib) is what normally
// initializes the stack cookie before calling DriverEntry. Taking over the
// image entry means doing that here instead, on the very first instruction
// and on both routes - a /GS-instrumented function returning against an
// uninitialized cookie is a bugcheck. PryEntry itself holds no buffers, so
// it carries no cookie check of its own.
void __cdecl __security_init_cookie(void);

// Shape check for a non-NULL (DriverObject, RegistryPath) pair. The
// external mapper reaches this entry through a short kernel trampoline
// spliced over a syscall (see driver_mapper/src/helper.cpp), so any OTHER
// process calling that syscall during the window lands here with its own
// register arguments: a non-NULL "DriverObject" that is really a user-mode
// atom-name pointer. Rejecting that shape turns a probable bugcheck into a
// failed syscall. A real kernel loader always passes genuine objects.
static BOOLEAN PryEntryArgsSane(_In_opt_ PDRIVER_OBJECT DriverObject,
                                _In_opt_ PUNICODE_STRING RegistryPath)
{
    BOOLEAN ok = FALSE;
    __try {
        ok = (DriverObject != NULL) &&
             (DriverObject->Type == IO_TYPE_DRIVER) &&
             (DriverObject->Size >= (CSHORT)sizeof(DRIVER_OBJECT)) &&
             (RegistryPath != NULL) &&
             (RegistryPath->Length > 0) &&
             (RegistryPath->Length <= 1024) &&
             ((RegistryPath->Length & 1) == 0) &&
             (RegistryPath->Buffer != NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }
    return ok;
}

NTSTATUS PryEntry(_In_opt_ PDRIVER_OBJECT DriverObject, _In_opt_ PUNICODE_STRING RegistryPath)
{
    __security_init_cookie();

    if (!DriverObject && !RegistryPath) {
        UNICODE_STRING routine;
        UNICODE_STRING driverName;
        PRY_IO_CREATE_DRIVER ioCreateDriver;

        // Resolved by name at runtime: IoCreateDriver is exported by
        // ntoskrnl but absent from the WDK headers. No hardcoded addresses,
        // no kernel code pattern scan.
        RtlInitUnicodeString(&routine, L"IoCreateDriver");
        ioCreateDriver = (PRY_IO_CREATE_DRIVER)MmGetSystemRoutineAddress(&routine);
        if (!ioCreateDriver) {
            return STATUS_PROCEDURE_NOT_FOUND;
        }
        RtlInitUnicodeString(&driverName, L"\\Driver\\PryDrv");
        return ioCreateDriver(&driverName, PryMappedInitialize);
    }
    if (!PryEntryArgsSane(DriverObject, RegistryPath)) {
        return STATUS_INVALID_PARAMETER;
    }
    return PryRuntimeInitialize(DriverObject, RegistryPath, PryLoadModeService);
}

// GsDriverEntry in BufferOverflowK.lib references DriverEntry by name, and
// that object gets pulled in for the /GS support routines whether or not
// GsDriverEntry is ever reached. It is NOT this image's entry point
// (/ENTRY:PryEntry is); the definition exists so the symbol resolves, and
// it forwards for anyone who calls the conventional name. The cookie is
// already initialized by then, and initializing it twice is harmless.
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    return PryRuntimeInitialize(DriverObject, RegistryPath, PryLoadModeService);
}

// Runtime shutdown. Shared shape for both routes, but only ever reached on
// the service route (DriverUnload). The ordering below is load-bearing and
// unchanged from the KMDF EvtDriverUnload it replaces; the control-device
// teardown is the only addition.
VOID PryRuntimeShutdown(VOID)
{
    LARGE_INTEGER interval;
    ULONG waitedMs;
    BOOLEAN kcallDrained;

    // Unload diagnostics. "unload begin" in the log means the I/O manager called DriverUnload; a missing
    // line with a service stuck in STOP_PENDING means the unload never started (open handles, or a manually
    // mapped instance holding the device name). The open-handle count shows which.
    {
        LONG handlesOpen = PryDeviceOpenHandles();
        PryLog("unload begin: control-device handles open=%ld", handlesOpen);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, 0, "PryDrv: unload begin (control-device handles open=%ld)\n", handlesOpen);
        PryLogFlushToDisk();
    }

    // Drop the symbolic link so no new handle can be opened, and wait out
    // whatever dispatch call is in flight before touching its tables.
    PryStopControlDevice();

    // The APC kernel routine/rundown and the thread-notify callback live in
    // this image. Both must be drained before the code pages go away or a
    // queued APC fires into unmapped memory (BSOD). DriverUnload cannot
    // fail, so we wait (bounded) and log loudly when busy.
    if (PryBpThreadNotifyRegistered == 1) {
        PsRemoveCreateThreadNotifyRoutine(PryOnThreadNotify);
    } else if (PryBpThreadNotifyRegistered == 2) {
        PsRemoveCreateThreadNotifyRoutine(PryOnThreadNotifyClassic);
    }
    if (PryBpThreadNotifyRegistered) {
        PryBpThreadNotifyRegistered = 0;
        waitedMs = 0;
        while (PryThreadNotifyActive > 0 && waitedMs < 5000) {
            interval.QuadPart = -10 * 1000; // 1 ms
            KeDelayExecutionThread(KernelMode, FALSE, &interval);
            waitedMs++;
        }
        if (PryThreadNotifyActive > 0) {
            PryLog("UNLOAD WARNING: thread notify still active=%d", PryThreadNotifyActive);
        }
    }

    // the process-exit callback must be gone before the table is
    // torn down below (it would otherwise reap records mid-cleanup).
    PryBpProcNotifyShutdown();
    PryBpCleanup();
    PryWatchdogShutdown();
    // proc_trace M1: end every trace session first. It releases the Ps-callback
    // references it holds, so PryNotifyDisable below only tears down what the
    // notify subscriptions still hold, and it drains trace hooks in flight.
    PryTraceShutdown();
    // v10: notify callbacks must be unregistered before the image pages go
    // away, and in-flight callbacks drained (same discipline as the BP
    // thread-notify path above). PryBpCleanup just above clears every HW
    // breakpoint and zeroes PryBpHwArmed before draining its own APCs, so
    // this never gets refused by the "HW bp still armed" guard added there.
    {
        NTSTATUS ndSt = PryNotifyDisable();
        if (!NT_SUCCESS(ndSt)) {
            PryLog("UNLOAD WARNING: NotifyDisable refused st=%x (HW bp still armed?)", ndSt);
        }
    }
    // SI #21: ObUnRegisterCallbacks + drain of any pre-op still running.
    PrySelfProtShutdown();

    // v13: a queued/running kernel-call thunk lives in this image. The wait
    // returns only once the worker is done, so the freed work item can never
    // fire into unmapped code. FALSE = a Target that never returned: the
    // work item stays allocated and the device object it references is left
    // in place.
    kcallDrained = PryKcallShutdown();

    waitedMs = 0;
    while (PryApcOutstanding > 0 && waitedMs < 5000) {
        interval.QuadPart = -10 * 1000; // 1 ms
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        waitedMs++;
    }
    if (PryApcOutstanding > 0) {
        PryLog("UNLOAD WARNING: %d APC(s) still queued - mapped image may be running", PryApcOutstanding);
    }

    // actually free every still-tracked KMEM_ALLOC
    // block (and its bookkeeping record) instead of only counting and
    // logging them -- those blocks have outlived any caller that could
    // still reference them by the time EvtDriverUnload runs.
    PryLog("unload (kalloc blocks freed: %u)", PryKmemFreeAll());

    if (kcallDrained) {
        PryDeleteControlDevice();
    } else {
        PryLog("UNLOAD WARNING: control device NOT deleted (kernel-call work item still live)");
    }

    {
        LONG handlesOpen = PryDeviceOpenHandles();
        PryLog("unload end: control device %s, control-device handles open=%ld",
               kcallDrained ? "deleted" : "kept", handlesOpen);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, 0, "PryDrv: unload end (control device %s, handles open=%ld)\n",
                   kcallDrained ? "deleted" : "kept", handlesOpen);
        PryLogFlushToDisk();
    }
    PryLogCleanup();
}

// Normal WDM unload callback — wired up on the service route only. A
// manually mapped image is never unloaded: freeing or unmapping its own
// running pages from here is not attempted, and mapped code stays resident
// until the machine reboots.
VOID PryDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    PryRuntimeShutdown();
}
