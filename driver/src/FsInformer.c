#include "PryDriver.h"
#include "Trace.h"
#include "FsPayload.h"

#include <ntimage.h>
#include <fltKernel.h>

// FsInformer.c — proc_trace M5: FILE informer (minifilter pre/post operation callbacks).
//
// Design (see docs/plans/2026-12-01-proc-trace-contracts.md section 2, 3 and 5a):
//   * fltmgr is NOT imported. pry_driver.sys has no FLTMGR.SYS import table entry, so
//     the image loads exactly as before on the service route and on the manual-map
//     route. The Flt* entry points are resolved at PryTraceInit (PASSIVE) by reading
//     FLTMGR.SYS's export directory from its loaded image (PsLoadedModuleList). If any
//     is missing the descriptor stays Implemented = FALSE and START refuses FILE.
//   * Registration happens when a session with the FILE class starts (Enable) and
//     ends with the last one (Disable). The filter has no InstanceSetup callback, so
//     FltMgr does not auto-attach: Enable attaches the disk volumes that exist at that
//     moment with FltAttachVolumeAtAltitude (altitude 385200, next 385201..385209 on
//     collision). Volumes mounted while the filter is registered are NOT instrumented.
//     This is a coverage gap. The driver reports it: while the FILE informer is active,
//     TRACE_STATS sets its bit in InformerPartialMask (descriptor PartialCoverage TRUE).
//   * Tracked processes only: PryTraceIsTrackedProcess decides first (lock-free), then
//     the FILE class mask of the session, then the token bucket, then a name query.
//     Untracked I/O returns FLT_PREOP_SUCCESS_NO_CALLBACK at once.
//   * One record per operation, emitted from the post-operation callback with the
//     status, completed bytes and duration. The name and the write preview are captured
//     in the pre-operation callback (IRQL <= APC_LEVEL) and carried in the per-operation
//     context. Post-operation callbacks may run at DISPATCH_LEVEL: they never query
//     names, never page and never wait.
//   * Operations: create, read, write, set information, query information, cleanup,
//     directory query (query only, never notify), file system control, query and set
//     security, flush. IRP_MJ_CLOSE is not registered (see the M5 report).
//     Paging reads and writes are skipped (SKIP_PAGING_IO).
//   * Never fails or alters an I/O: pre-operation callbacks only return
//     SUCCESS_NO_CALLBACK or SUCCESS_WITH_CALLBACK, never COMPLETE.
//   * UNVERIFIED (C2): fltKernel.h says a filter without InstanceSetup is attached to every new volume
//     ("always attach"), which would make the Enable-time attach a partial view of the truth. This file
//     assumes the opposite on the strength of the attach-at-Enable design and reports PartialCoverage
//     TRUE. If the lab shows the always-attach behaviour, PartialCoverage is pessimistic and the bit can
//     be cleared. The lab test settles it; nothing here depends on it for safety.
//   * Post-operation callbacks run at up to DISPATCH_LEVEL; FSCTL is traced at PRE only (C2): its result
//     is not recorded, so a pended or oplocked FSCTL never delays FltUnregisterFilter.
//   * Excluded: the trace store (\pry\trace) and the paging files (pagefile.sys,
//     swapfile.sys), so the tracer does not record its own writes.
//
// IRQL: PRE callbacks <= APC_LEVEL; POST callbacks <= DISPATCH_LEVEL. Every
// callback touches only the context it owns, the token bucket (spinlock), the
// lookaside list (NonPaged) and the payload ring (KMUTEX, PRE only).

// ----------------------------------------------------------- constants ----

#define PRY_FS_ALTITUDE_COUNT      10
#define PRY_FS_MAX_VOLUMES         64
#define PRY_FS_CTX_MAX_INUSE       128
#define PRY_FS_RATE_PER_SEC        20000ull     // FILE class token bucket: events per second
#define PRY_FS_BURST_TOKENS        4096ull
#define PRY_FS_TICKS_PER_SEC       10000000ull  // 100 ns units
#define PRY_FS_CREDIT_PER_TOKEN    PRY_FS_TICKS_PER_SEC
#define PRY_FS_CREDIT_CAP          (PRY_FS_BURST_TOKENS * PRY_FS_CREDIT_PER_TOKEN)
#define PRY_FS_MAX_ELAPSED_TICKS   100000000ull // 10 s: caps the refill after a long idle

#define PRY_FS_FILE_NAME_CCH       PRY_TRACE_FILE_PATH_CCH
#define PRY_FS_RENAME_HDR_BYTES    20u          // ReplaceIfExists/Flags, RootDirectory, FileNameLength, FileName

#define PRY_FS_CLASS_RENAME        10u          // FileRenameInformation
#define PRY_FS_CLASS_RENAME_EX     65u          // FileRenameInformationEx

#define PRY_FS_FLTMGR_NAME         L"FLTMGR.SYS"

// Per-operation state, from the pre-operation callback to the post-operation one.
typedef struct _PRY_FS_CTX {
    UINT64 StartTicks;               // KeQueryPerformanceCounter at the pre-operation callback
    UINT64 ProcCreateTime;
    UINT64 Offset;
    UINT64 Length;
    UINT64 PayloadId;
    UINT32 Pid;
    UINT32 Tid;
    UINT32 Mask;                     // session bits (FILE class) when the operation was seen
    UINT32 CreateOptions;
    UINT32 DesiredAccess;
    UINT32 ShareAccess;
    UINT32 FileAttributes;
    UINT32 InfoClass;
    UINT32 Flags;                    // PRY_TRACE_FILE_PF_*
    UINT32 PayloadLen;
    UINT32 PreviewBytes;
    UINT16 Op;
    UINT16 PathChars;
    UINT16 Path2Chars;
    UINT8  Preview[PRY_TRACE_FILE_PREVIEW_MAX];
    WCHAR  Path[PRY_FS_FILE_NAME_CCH];
    WCHAR  Path2[PRY_FS_FILE_NAME_CCH];
} PRY_FS_CTX;

// The Ldr entry fields this file reads (same offsets as Modules.c asserts).
typedef struct _PRY_FS_LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;           // 0x00
    LIST_ENTRY InMemoryOrderLinks;         // 0x10
    LIST_ENTRY InInitializationOrderLinks; // 0x20
    PVOID DllBase;                         // 0x30
    PVOID EntryPoint;                      // 0x38
    ULONG SizeOfImage;                     // 0x40
    UNICODE_STRING FullDllName;            // 0x48
    UNICODE_STRING BaseDllName;            // 0x58
} PRY_FS_LDR_ENTRY;
C_ASSERT(FIELD_OFFSET(PRY_FS_LDR_ENTRY, DllBase) == 0x30);
C_ASSERT(FIELD_OFFSET(PRY_FS_LDR_ENTRY, BaseDllName) == 0x58);

typedef NTSTATUS (FLTAPI *PRY_FLT_REGISTER_FILTER)(PDRIVER_OBJECT, CONST FLT_REGISTRATION*, PFLT_FILTER*);
typedef VOID     (FLTAPI *PRY_FLT_UNREGISTER_FILTER)(PFLT_FILTER);
typedef NTSTATUS (FLTAPI *PRY_FLT_START_FILTERING)(PFLT_FILTER);
typedef NTSTATUS (FLTAPI *PRY_FLT_ENUMERATE_VOLUMES)(PFLT_FILTER, PFLT_VOLUME*, ULONG, PULONG);
typedef NTSTATUS (FLTAPI *PRY_FLT_GET_VOLUME_PROPERTIES)(PFLT_VOLUME, PFLT_VOLUME_PROPERTIES, ULONG, PULONG);
typedef NTSTATUS (FLTAPI *PRY_FLT_ATTACH_VOLUME_AT_ALTITUDE)(PFLT_FILTER, PFLT_VOLUME, PCUNICODE_STRING,
                                                             PCUNICODE_STRING, PFLT_INSTANCE*);
typedef VOID     (FLTAPI *PRY_FLT_OBJECT_DEREFERENCE)(PVOID);
typedef NTSTATUS (FLTAPI *PRY_FLT_GET_FILE_NAME_INFORMATION)(PFLT_CALLBACK_DATA, FLT_FILE_NAME_OPTIONS,
                                                             PFLT_FILE_NAME_INFORMATION*);
typedef VOID     (FLTAPI *PRY_FLT_RELEASE_FILE_NAME_INFORMATION)(PFLT_FILE_NAME_INFORMATION);
typedef PEPROCESS (FLTAPI *PRY_FLT_GET_REQUESTOR_PROCESS)(PFLT_CALLBACK_DATA);

typedef struct _PRY_FLT_API {
    PRY_FLT_REGISTER_FILTER RegisterFilter;
    PRY_FLT_UNREGISTER_FILTER UnregisterFilter;
    PRY_FLT_START_FILTERING StartFiltering;
    PRY_FLT_ENUMERATE_VOLUMES EnumerateVolumes;
    PRY_FLT_GET_VOLUME_PROPERTIES GetVolumeProperties;
    PRY_FLT_ATTACH_VOLUME_AT_ALTITUDE AttachVolumeAtAltitude;
    PRY_FLT_OBJECT_DEREFERENCE ObjectDereference;
    PRY_FLT_GET_FILE_NAME_INFORMATION GetFileNameInformation;
    PRY_FLT_RELEASE_FILE_NAME_INFORMATION ReleaseFileNameInformation;
    PRY_FLT_GET_REQUESTOR_PROCESS GetRequestorProcess;
    BOOLEAN Ready;                   // every entry above resolved
} PRY_FLT_API;

// Session bits of the FILE class are read by the trace core, not here.
UINT32 PryTraceSessionsWithClass(UINT32 Mask, UINT16 Class);

// ---------------------------------------------------------------- state ----

static PRY_FLT_API PryFltApi;
static PFLT_FILTER PryFsFilter = NULL;           // informer mutex (Enable/Disable)
static NPAGED_LOOKASIDE_LIST PryFsCtxList;
static BOOLEAN PryFsCtxListReady = FALSE;       // informer mutex
static volatile LONG PryFsCtxInUse = 0;

static KSPIN_LOCK PryFsBucketLock;
static UINT64 PryFsBucketCredit = 0;
static UINT64 PryFsBucketStamp = 0;

static volatile LONG64 PryFsCtrRateDropped = 0;
static volatile LONG64 PryFsCtrNoContext = 0;

static const WCHAR* const PryFsAltitudes[PRY_FS_ALTITUDE_COUNT] = {
    L"385200", L"385201", L"385202", L"385203", L"385204",
    L"385205", L"385206", L"385207", L"385208", L"385209",
};

static NTSTATUS PryFsInformerEnable(VOID);
static NTSTATUS PryFsInformerDisable(VOID);

// (A) Events this informer did not report: the token bucket was empty (PryFsCtrRateDropped)
// or no context could be allocated (PryFsCtrNoContext). Those are the only two drop kinds
// this informer has. An unresolved name is never a drop: the record is written with
// PRY_TRACE_FILE_PF_NO_NAME. There is no separate IRQL drop counter: a write payload that
// cannot be captured at its IRQL is counted by PryFsPayloadNoteSkipped, not as a dropped event.
static UINT64 PryFsInformerDroppedCount(VOID)
{
    return (UINT64)PryFsCtrRateDropped + (UINT64)PryFsCtrNoContext;
}

// (C) Volumes present at Enable only (no InstanceSetup): see the header above.
static PRY_TRACE_INFORMER PryFsInformer = {
    PRY_TRC_FILE, "file", PryFsInformerEnable, PryFsInformerDisable, FALSE,
    PryFsInformerDroppedCount, TRUE
};

// -------------------------------------------------- export resolution ----

static BOOLEAN PryFsAsciiEqual(_In_reads_(Len) const CHAR* A, _In_ const CHAR* B, _In_ SIZE_T Len)
{
    SIZE_T i;
    for (i = 0; i < Len; i++) {
        if (A[i] != B[i]) {
            return FALSE;      // stops at the first difference, so A is never read past its NUL
        }
    }
    return A[Len] == '\0' && B[Len] == '\0';
}

// Export VA of Name in the loaded image Base, or NULL. Forwarded exports and any
// malformed table entry give NULL. PASSIVE_LEVEL (reads the image's export directory,
// which may be paged).
static PVOID PryFsFindExport(_In_ PVOID Base, _In_ const CHAR* Name)
{
    PVOID found = NULL;
    SIZE_T nameLen = 0;

    while (Name[nameLen]) {
        nameLen++;
    }
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)Base;
        PIMAGE_NT_HEADERS nt;
        ULONG imageSize, expRva, expSize;
        PIMAGE_EXPORT_DIRECTORY exp;
        PULONG names, funcs;
        PUSHORT ords;
        ULONG i;

        // headers of a loaded x64 driver: MZ, then a small e_lfanew (bounded before use)
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x800) {
            __leave;
        }
        nt = (PIMAGE_NT_HEADERS)((PUCHAR)Base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            __leave;
        }
        imageSize = nt->OptionalHeader.SizeOfImage;
        expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        expSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        if (!expRva || expSize < sizeof(IMAGE_EXPORT_DIRECTORY) || expRva >= imageSize ||
            expSize > imageSize - expRva) {
            __leave;
        }
        exp = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)Base + expRva);
        if (exp->NumberOfNames > 0x10000u || exp->NumberOfFunctions > 0x10000u ||
            exp->AddressOfNames >= imageSize || exp->AddressOfNameOrdinals >= imageSize ||
            exp->AddressOfFunctions >= imageSize) {
            __leave;
        }
        names = (PULONG)((PUCHAR)Base + exp->AddressOfNames);
        ords = (PUSHORT)((PUCHAR)Base + exp->AddressOfNameOrdinals);
        funcs = (PULONG)((PUCHAR)Base + exp->AddressOfFunctions);
        for (i = 0; i < exp->NumberOfNames; i++) {
            const CHAR* n;
            USHORT ord;
            ULONG fRva;

            if (names[i] >= imageSize) {
                __leave;
            }
            n = (const CHAR*)((PUCHAR)Base + names[i]);
            if (!PryFsAsciiEqual(n, Name, nameLen)) {
                continue;
            }
            ord = ords[i];
            if (ord >= exp->NumberOfFunctions) {
                __leave;
            }
            fRva = funcs[ord];
            if (fRva == 0 || fRva >= imageSize || (fRva >= expRva && fRva < expRva + expSize)) {
                __leave;      // forwarded or bogus
            }
            found = (PUCHAR)Base + fRva;
            __leave;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        found = NULL;
    }
    return found;
}

// Base of FLTMGR.SYS from PsLoadedModuleList (PASSIVE). The list is read under the
// loader's resource when it can be resolved.
static PVOID PryFsFindFltMgrBase(VOID)
{
    UNICODE_STRING name;
    PLIST_ENTRY head;
    PERESOURCE res;
    PVOID base = NULL;
    PLIST_ENTRY cur;
    UINT32 guard = 0;

    RtlInitUnicodeString(&name, L"PsLoadedModuleList");
    head = (PLIST_ENTRY)MmGetSystemRoutineAddress(&name);
    if (!head) {
        return NULL;
    }
    RtlInitUnicodeString(&name, L"PsLoadedModuleResource");
    res = (PERESOURCE)MmGetSystemRoutineAddress(&name);
    if (res) {
        KeEnterCriticalRegion();                // C3: the loader resource is held with normal kernel APCs disabled
        ExAcquireResourceSharedLite(res, TRUE);
    }
    __try {
        for (cur = head->Flink; cur && cur != head && guard < 8192u; cur = cur->Flink, guard++) {
            PRY_FS_LDR_ENTRY* e = CONTAINING_RECORD(cur, PRY_FS_LDR_ENTRY, InLoadOrderLinks);
            UNICODE_STRING want;
            RtlInitUnicodeString(&want, PRY_FS_FLTMGR_NAME);
            if (RtlEqualUnicodeString(&e->BaseDllName, &want, TRUE)) {
                base = e->DllBase;
                break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        base = NULL;
    }
    if (res) {
        ExReleaseResourceLite(res);
        KeLeaveCriticalRegion();
    }
    return base;
}

#define PRY_FS_RESOLVE(field, type, name) \
    do { \
        PryFltApi.field = (type)PryFsFindExport(base, name); \
        if (!PryFltApi.field) { missing = name; } \
    } while (0)

// Resolves the Flt* entry points (PASSIVE, once, from PryTraceInit). Sets Ready only
// when every one is present.
static VOID PryFsResolveFltApi(VOID)
{
    PVOID base;
    const CHAR* missing = NULL;

    RtlZeroMemory(&PryFltApi, sizeof(PryFltApi));
    base = PryFsFindFltMgrBase();
    if (!base) {
        PryLog("FILE informer: FLTMGR.SYS not in the loaded-module list; FILE class unavailable");
        return;
    }
    PRY_FS_RESOLVE(RegisterFilter, PRY_FLT_REGISTER_FILTER, "FltRegisterFilter");
    PRY_FS_RESOLVE(UnregisterFilter, PRY_FLT_UNREGISTER_FILTER, "FltUnregisterFilter");
    PRY_FS_RESOLVE(StartFiltering, PRY_FLT_START_FILTERING, "FltStartFiltering");
    PRY_FS_RESOLVE(EnumerateVolumes, PRY_FLT_ENUMERATE_VOLUMES, "FltEnumerateVolumes");
    PRY_FS_RESOLVE(GetVolumeProperties, PRY_FLT_GET_VOLUME_PROPERTIES, "FltGetVolumeProperties");
    PRY_FS_RESOLVE(AttachVolumeAtAltitude, PRY_FLT_ATTACH_VOLUME_AT_ALTITUDE, "FltAttachVolumeAtAltitude");
    PRY_FS_RESOLVE(ObjectDereference, PRY_FLT_OBJECT_DEREFERENCE, "FltObjectDereference");
    PRY_FS_RESOLVE(GetFileNameInformation, PRY_FLT_GET_FILE_NAME_INFORMATION, "FltGetFileNameInformation");
    PRY_FS_RESOLVE(ReleaseFileNameInformation, PRY_FLT_RELEASE_FILE_NAME_INFORMATION, "FltReleaseFileNameInformation");
    PRY_FS_RESOLVE(GetRequestorProcess, PRY_FLT_GET_REQUESTOR_PROCESS, "FltGetRequestorProcess");

    PryFltApi.Ready = (missing == NULL);
    if (missing) {
        PryLog("FILE informer: FltMgr export %s not found; FILE class unavailable", missing);
        RtlZeroMemory(&PryFltApi, sizeof(PryFltApi));
    }
}

// ------------------------------------------------------- token bucket ----

// One token per event for the whole FILE class. Credit accrues at PRY_FS_RATE_PER_SEC
// tokens per second, capped at the burst. IRQL: <= DISPATCH.
static BOOLEAN PryFsBucketTake(VOID)
{
    KIRQL irql;
    UINT64 now = KeQueryInterruptTime();
    BOOLEAN ok = FALSE;

    KeAcquireSpinLock(&PryFsBucketLock, &irql);
    if (PryFsBucketStamp == 0) {
        PryFsBucketCredit = PRY_FS_CREDIT_CAP;
    } else if (now > PryFsBucketStamp) {
        UINT64 elapsed = now - PryFsBucketStamp;
        if (elapsed > PRY_FS_MAX_ELAPSED_TICKS) {
            elapsed = PRY_FS_MAX_ELAPSED_TICKS;
        }
        PryFsBucketCredit += elapsed * PRY_FS_RATE_PER_SEC;
        if (PryFsBucketCredit > PRY_FS_CREDIT_CAP) {
            PryFsBucketCredit = PRY_FS_CREDIT_CAP;
        }
    }
    PryFsBucketStamp = now;
    if (PryFsBucketCredit >= PRY_FS_CREDIT_PER_TOKEN) {
        PryFsBucketCredit -= PRY_FS_CREDIT_PER_TOKEN;
        ok = TRUE;
    }
    KeReleaseSpinLock(&PryFsBucketLock, irql);
    return ok;
}

// ------------------------------------------------------------ contexts ----

static PRY_FS_CTX* PryFsCtxAlloc(VOID)
{
    PRY_FS_CTX* ctx;

    if (InterlockedIncrement(&PryFsCtxInUse) > PRY_FS_CTX_MAX_INUSE) {
        InterlockedDecrement(&PryFsCtxInUse);
        return NULL;
    }
    ctx = (PRY_FS_CTX*)ExAllocateFromNPagedLookasideList(&PryFsCtxList);
    if (!ctx) {
        InterlockedDecrement(&PryFsCtxInUse);
        return NULL;
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
    return ctx;
}

static VOID PryFsCtxFree(_In_ PRY_FS_CTX* Ctx)
{
    ExFreeToNPagedLookasideList(&PryFsCtxList, Ctx);
    InterlockedDecrement(&PryFsCtxInUse);
}

// ------------------------------------------------------------ name helpers ----

static BOOLEAN PryFsContainsCI(_In_reads_(N) const WCHAR* S, _In_ UINT32 N, _In_reads_(M) const WCHAR* Needle, _In_ UINT32 M)
{
    UINT32 i, j;

    if (M == 0 || N < M) {
        return FALSE;
    }
    for (i = 0; i + M <= N; i++) {
        for (j = 0; j < M; j++) {
            WCHAR a = S[i + j], b = Needle[j];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
            if (a != b) break;
        }
        if (j == M) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN PryFsEndsWithCI(_In_reads_(N) const WCHAR* S, _In_ UINT32 N, _In_reads_(M) const WCHAR* Suffix, _In_ UINT32 M)
{
    UINT32 i;

    if (M == 0 || N < M) {
        return FALSE;
    }
    for (i = 0; i < M; i++) {
        WCHAR a = S[N - M + i], b = Suffix[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
        if (a != b) {
            return FALSE;
        }
    }
    return TRUE;
}

// The trace store (\pry\trace) and the paging files are never traced.
static BOOLEAN PryFsIsExcluded(_In_reads_(N) const WCHAR* S, _In_ UINT32 N)
{
    static const WCHAR kStore[] = L"\\pry\\trace\\";
    static const WCHAR kStoreEnd[] = L"\\pry\\trace";
    static const WCHAR kPagefile[] = L"\\pagefile.sys";
    static const WCHAR kSwapfile[] = L"\\swapfile.sys";

    if (PryFsContainsCI(S, N, kStore, (UINT32)(sizeof(kStore) / sizeof(WCHAR) - 1))) {
        return TRUE;
    }
    if (PryFsEndsWithCI(S, N, kStoreEnd, (UINT32)(sizeof(kStoreEnd) / sizeof(WCHAR) - 1))) {
        return TRUE;
    }
    if (PryFsEndsWithCI(S, N, kPagefile, (UINT32)(sizeof(kPagefile) / sizeof(WCHAR) - 1)) ||
        PryFsEndsWithCI(S, N, kSwapfile, (UINT32)(sizeof(kSwapfile) / sizeof(WCHAR) - 1))) {
        return TRUE;
    }
    return FALSE;
}

// Copies the name of the operation into Dst (cap chars). PRE only (IRQL <= APC_LEVEL).
static BOOLEAN PryFsQueryName(_In_ PFLT_CALLBACK_DATA Data, _In_ FLT_FILE_NAME_OPTIONS Opts,
                              _Out_writes_(Cap) WCHAR* Dst, _In_ UINT32 Cap, _Out_ PUINT16 Chars, _Inout_ PUINT32 Flags)
{
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    NTSTATUS st;
    UINT32 n;

    *Chars = 0;
    st = PryFltApi.GetFileNameInformation(Data, Opts, &ni);
    if (!NT_SUCCESS(st) || !ni) {
        return FALSE;
    }
    n = ni->Name.Length / sizeof(WCHAR);
    if (n > Cap) {
        n = Cap;
        *Flags |= PRY_TRACE_FILE_PF_TRUNCATED;
    }
    if (n && ni->Name.Buffer) {
        RtlCopyMemory(Dst, ni->Name.Buffer, n * sizeof(WCHAR));
    }
    *Chars = (UINT16)n;
    PryFltApi.ReleaseFileNameInformation(ni);
    return n != 0;
}

// -------------------------------------------------------- begin / finish ----

// Decides whether the operation is traced and, if so, allocates its context and
// fills the common fields. FALSE: untraced (no context, no work left to do).
static BOOLEAN PryFsBegin(_In_ PFLT_CALLBACK_DATA Data, _In_ UINT16 Op, _Outptr_ PRY_FS_CTX** Out)
{
    PEPROCESS proc;
    UINT32 mask = 0;
    PRY_FS_CTX* ctx;
    LARGE_INTEGER ticks;

    *Out = NULL;
    if (!PryTraceActive()) {
        return FALSE;
    }
    proc = PryFltApi.GetRequestorProcess(Data);
    if (!proc || !PryTraceIsTrackedProcess(proc, &mask)) {
        return FALSE;
    }
    mask = PryTraceSessionsWithClass(mask, PRY_TRC_FILE);
    if (!mask) {
        return FALSE;
    }
    if (!PryFsBucketTake()) {
        InterlockedIncrement64(&PryFsCtrRateDropped);
        return FALSE;
    }
    ctx = PryFsCtxAlloc();
    if (!ctx) {
        InterlockedIncrement64(&PryFsCtrNoContext);
        return FALSE;
    }
    ctx->Op = Op;
    ctx->Pid = (UINT32)(ULONG_PTR)PsGetProcessId(proc);
    ctx->Tid = (UINT32)(ULONG_PTR)PsGetCurrentThreadId();
    ctx->Mask = mask;
    ctx->ProcCreateTime = (UINT64)PsGetProcessCreateTimeQuadPart(proc);
    ticks = KeQueryPerformanceCounter(NULL);
    ctx->StartTicks = (UINT64)ticks.QuadPart;
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        ctx->Flags |= PRY_TRACE_FILE_PF_FAST_IO;
    }
    if (Data->Iopb->IrpFlags & IRP_PAGING_IO) {
        ctx->Flags |= PRY_TRACE_FILE_PF_PAGING_IO;
    }
    if (Data->Iopb->IrpFlags & IRP_NOCACHE) {
        ctx->Flags |= PRY_TRACE_FILE_PF_NON_CACHED;
    }
    *Out = ctx;
    return TRUE;
}

// Keeps the context for the post-operation callback, or drops it when the name is
// excluded. Name-less operations are kept (flagged NO_NAME by the caller).
static FLT_PREOP_CALLBACK_STATUS PryFsFinish(_In_ PRY_FS_CTX* Ctx, _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    // C3: the rename or link target is excluded like the name (a move into the trace store is not traced).
    if ((Ctx->PathChars && PryFsIsExcluded(Ctx->Path, Ctx->PathChars)) ||
        (Ctx->Path2Chars && PryFsIsExcluded(Ctx->Path2, Ctx->Path2Chars))) {
        PryFsCtxFree(Ctx);
        *CompletionContext = NULL;
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    *CompletionContext = Ctx;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

// Common name query: NO_NAME when it fails. The create operation asks for the
// opened name (the file may not exist yet).
static VOID PryFsNameFor(_In_ PFLT_CALLBACK_DATA Data, _In_ PRY_FS_CTX* Ctx, _In_ BOOLEAN Opened)
{
    BOOLEAN ok;
    FLT_FILE_NAME_OPTIONS opts = Opened ? (FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT)
                                        : (FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT);
    ok = PryFsQueryName(Data, opts, Ctx->Path, PRY_FS_FILE_NAME_CCH, &Ctx->PathChars, &Ctx->Flags);
    if (!ok) {
        Ctx->Flags |= PRY_TRACE_FILE_PF_NO_NAME;
    }
}

// Rename / link target, from the kernel system buffer of IRP_MJ_SET_INFORMATION.
// Read only at PASSIVE_LEVEL (the buffer is captured by the I/O manager; the read is
// still guarded). Layout: [0] ReplaceIfExists or Flags, [8] RootDirectory,
// [16] FileNameLength (bytes), [20] FileName.
static VOID PryFsCaptureRenameTarget(_In_ PFLT_CALLBACK_DATA Data, _In_ PRY_FS_CTX* Ctx)
{
    PUCHAR info;
    ULONG len;
    ULONG nameBytes;
    UINT32 n;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    info = (PUCHAR)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    len = Data->Iopb->Parameters.SetFileInformation.Length;
    if (!info || len < PRY_FS_RENAME_HDR_BYTES) {
        return;
    }
    __try {
        nameBytes = *(ULONG*)(info + 16);
        if (nameBytes > len - PRY_FS_RENAME_HDR_BYTES) {
            nameBytes = len - PRY_FS_RENAME_HDR_BYTES;
            Ctx->Flags |= PRY_TRACE_FILE_PF_TRUNCATED;
        }
        n = nameBytes / sizeof(WCHAR);
        if (n > PRY_FS_FILE_NAME_CCH) {
            n = PRY_FS_FILE_NAME_CCH;
            Ctx->Flags |= PRY_TRACE_FILE_PF_TRUNCATED;
        }
        RtlCopyMemory(Ctx->Path2, info + PRY_FS_RENAME_HDR_BYTES, n * sizeof(WCHAR));
        Ctx->Path2Chars = (UINT16)n;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Ctx->Path2Chars = 0;
    }
}

// Write preview and payload capture. The buffer is a system address (MDL mapping or
// buffered system buffer) or, for fast I/O and neither-I/O, a user address (PASSIVE only).
static VOID PryFsCaptureWrite(_In_ PFLT_CALLBACK_DATA Data, _In_ PRY_FS_CTX* Ctx)
{
    ULONG length = Data->Iopb->Parameters.Write.Length;
    PVOID src = NULL;
    BOOLEAN user = FALSE;
    UINT32 cap, n, previewN;
    UINT64 id = 0;
    NTSTATUS st;

    if (length == 0) {
        return;
    }
    if (Data->Iopb->Parameters.Write.MdlAddress) {
        src = MmGetSystemAddressForMdlSafe((PMDL)Data->Iopb->Parameters.Write.MdlAddress, NormalPagePriority);
    } else {
        src = Data->Iopb->Parameters.Write.WriteBuffer;
        user = FLT_IS_FASTIO_OPERATION(Data) || !(Data->Iopb->IrpFlags & IRP_BUFFERED_IO);
    }
    cap = PryFsPayloadCapForMask(Ctx->Mask);
    if (!src) {
        if (cap) {
            Ctx->Flags |= PRY_TRACE_FILE_PF_PAYLOAD_DROPPED;
            PryFsPayloadNoteSkipped();
        }
        return;
    }
    if (user && KeGetCurrentIrql() != PASSIVE_LEVEL) {
        // a user buffer above PASSIVE_LEVEL cannot be probed: no preview, no payload
        if (cap) {
            Ctx->Flags |= PRY_TRACE_FILE_PF_PAYLOAD_DROPPED;
            PryFsPayloadNoteSkipped();      // C1-a: counted only when a capture was wanted
        }
        return;
    }

    // preview (writes only). A cut preview sets PF_TRUNCATED, as the ABI comment says.
    previewN = length < PRY_TRACE_FILE_PREVIEW_MAX ? length : PRY_TRACE_FILE_PREVIEW_MAX;
    if (previewN < length) {
        Ctx->Flags |= PRY_TRACE_FILE_PF_TRUNCATED;
    }
    if (user) {
        __try {
            ProbeForRead(src, previewN, 1);
            RtlCopyMemory(Ctx->Preview, src, previewN);
            Ctx->PreviewBytes = previewN;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Ctx->PreviewBytes = 0;
        }
    } else {
        RtlCopyMemory(Ctx->Preview, src, previewN);
        Ctx->PreviewBytes = previewN;
    }

    // payload (only when the session asked for it)
    if (!cap) {
        return;
    }
    n = length < cap ? length : cap;
    // C1: a user-mode source is probed and copied into a per-call kernel staging buffer here, at
    // PASSIVE_LEVEL and before the payload mutex is taken; the append copies from the staging buffer
    // only. A system source (MDL mapping, buffered system buffer) cannot fault and is appended directly.
    if (user) {
        PUCHAR stage = (PUCHAR)PryAlloc(n);
        BOOLEAN staged = FALSE;
        if (stage) {
            __try {
                ProbeForRead(src, n, 1);
                RtlCopyMemory(stage, src, n);
                staged = TRUE;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                staged = FALSE;
            }
        }
        if (!staged) {
            if (stage) {
                PryFree(stage);
            }
            Ctx->Flags |= PRY_TRACE_FILE_PF_PAYLOAD_DROPPED;
            PryFsPayloadNoteSkipped();
            return;
        }
        st = PryFsPayloadAppend(stage, n, Ctx->Pid, Ctx->Offset,
                                (n < length) ? PRY_TRACE_PAYLOAD_F_TRUNCATED : 0, &id);
        PryFree(stage);
    } else {
        st = PryFsPayloadAppend(src, n, Ctx->Pid, Ctx->Offset,
                                (n < length) ? PRY_TRACE_PAYLOAD_F_TRUNCATED : 0, &id);
    }
    if (NT_SUCCESS(st)) {
        Ctx->PayloadId = id;
        Ctx->PayloadLen = n;
        if (n < length) {
            Ctx->Flags |= PRY_TRACE_FILE_PF_TRUNCATED;
        }
    } else {
        Ctx->Flags |= PRY_TRACE_FILE_PF_PAYLOAD_DROPPED;
    }
}

static VOID PryFsEmit(_In_opt_ PFLT_CALLBACK_DATA Data, _In_ PRY_FS_CTX* Ctx);

// ------------------------------------------------------------ pre callbacks ----

static FLT_PREOP_CALLBACK_STATUS PryFsPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_CREATE, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->CreateOptions = Data->Iopb->Parameters.Create.Options;
    ctx->DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext
                             ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                             : 0;
    ctx->ShareAccess = Data->Iopb->Parameters.Create.ShareAccess;
    ctx->FileAttributes = Data->Iopb->Parameters.Create.FileAttributes;
    PryFsNameFor(Data, ctx, TRUE);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreRead(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                              _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_READ, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->Offset = (UINT64)Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    ctx->Length = Data->Iopb->Parameters.Read.Length;
    PryFsNameFor(Data, ctx, FALSE);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                               _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_WRITE, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->Offset = (UINT64)Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    ctx->Length = Data->Iopb->Parameters.Write.Length;
    PryFsNameFor(Data, ctx, FALSE);
    // excluded names are dropped before any payload is captured (no orphan payloads)
    if (ctx->PathChars && PryFsIsExcluded(ctx->Path, ctx->PathChars)) {
        PryFsCtxFree(ctx);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    PryFsCaptureWrite(Data, ctx);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_SET_INFORMATION, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->InfoClass = (UINT32)Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    ctx->Length = Data->Iopb->Parameters.SetFileInformation.Length;
    PryFsNameFor(Data, ctx, FALSE);
    if (ctx->InfoClass == PRY_FS_CLASS_RENAME || ctx->InfoClass == PRY_FS_CLASS_RENAME_EX) {
        PryFsCaptureRenameTarget(Data, ctx);
    }
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreQueryInfo(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                   _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_QUERY_INFORMATION, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->InfoClass = (UINT32)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass;
    ctx->Length = Data->Iopb->Parameters.QueryFileInformation.Length;
    PryFsNameFor(Data, ctx, FALSE);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_CLEANUP, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    PryFsNameFor(Data, ctx, FALSE);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreDirControl(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                    _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    // Notify requests stay pending for a long time: they are never traced.
    if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_DIR_CONTROL, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ctx->InfoClass = (UINT32)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;
    ctx->Length = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length;
    PryFsNameFor(Data, ctx, FALSE);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreFsctl(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                               _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_FSCTL, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // C2: FSCTL is traced at PRE only. The record is written here and the context is freed; there is no
    // post-operation callback, so a pended or oplocked FSCTL can never hold FltUnregisterFilter. The
    // result of the FSCTL is NOT recorded (status 0, PRY_TRACE_RF_PRE). The name is queried at PRE as for
    // every other class.
    ctx->InfoClass = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    PryFsNameFor(Data, ctx, FALSE);
    if (ctx->PathChars && PryFsIsExcluded(ctx->Path, ctx->PathChars)) {
        PryFsCtxFree(ctx);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    PryFsEmit(NULL, ctx);
    PryFsCtxFree(ctx);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreSecurity(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                  _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_SECURITY, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->MajorFunction == IRP_MJ_QUERY_SECURITY) {
        ctx->InfoClass = Data->Iopb->Parameters.QuerySecurity.SecurityInformation;
        ctx->Length = Data->Iopb->Parameters.QuerySecurity.Length;
    } else {
        ctx->InfoClass = Data->Iopb->Parameters.SetSecurity.SecurityInformation;
    }
    PryFsNameFor(Data, ctx, FALSE);
    return PryFsFinish(ctx, CompletionContext);
}

static FLT_PREOP_CALLBACK_STATUS PryFsPreFlush(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                               _Outptr_result_maybenull_ PVOID* CompletionContext)
{
    PRY_FS_CTX* ctx;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (!PryFsBegin(Data, PRY_TRACE_OP_FILE_FLUSH, &ctx)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    PryFsNameFor(Data, ctx, FALSE);
    return PryFsFinish(ctx, CompletionContext);
}

// ----------------------------------------------------------- post callback ----

static UINT64 PryFsElapsedNs(_In_ UINT64 Start, _In_ UINT64 End, _In_ UINT64 Freq)
{
    UINT64 d, sec, rem;

    if (End < Start || Freq == 0) {
        return 0;
    }
    d = End - Start;
    sec = d / Freq;
    rem = d % Freq;
    return sec * 1000000000ull + (rem * 1000000000ull) / Freq;
}

// Writes the FILE record for one completed operation. IRQL <= DISPATCH_LEVEL.
// Data NULL is the pre-operation form (C2, FSCTL): the record carries status 0, information 0,
// duration 0 and PRY_TRACE_RF_PRE, because the result of a pended or oplocked FSCTL is never seen.
static VOID PryFsEmit(_In_opt_ PFLT_CALLBACK_DATA Data, _In_ PRY_FS_CTX* Ctx)
{
    UCHAR buf[PRY_TRACE_FILE_REC_MAX_PAYLOAD];
    PRY_TRACE_FILE_FIXED* f = (PRY_TRACE_FILE_FIXED*)buf;
    UINT32 n, strFlags = 0, recFlags = Data ? PRY_TRACE_RF_POST : PRY_TRACE_RF_PRE;
    UINT32 flags = Ctx->Flags;
    LARGE_INTEGER freq;
    LARGE_INTEGER now;

    RtlZeroMemory(f, sizeof(*f));
    f->CreateOptions = Ctx->CreateOptions;
    f->DesiredAccess = Ctx->DesiredAccess;
    f->ShareAccess = Ctx->ShareAccess;
    f->FileAttributes = Ctx->FileAttributes;
    f->Offset = Ctx->Offset;
    f->Length = Ctx->Length;
    f->Information = Data ? (UINT64)Data->IoStatus.Information : 0;
    f->FileId = 0;
    f->InfoClass = Ctx->InfoClass;
    if (Data) {
        now = KeQueryPerformanceCounter(&freq);
        f->DurationNs = PryFsElapsedNs(Ctx->StartTicks, (UINT64)now.QuadPart, (UINT64)freq.QuadPart);
    } else {
        f->DurationNs = 0;
    }
    f->PayloadId = Ctx->PayloadId;
    f->PayloadLen = Ctx->PayloadLen;
    f->PreviewBytes = Ctx->PreviewBytes;

    n = (UINT32)sizeof(*f);
    n += PryTraceAppendStr(buf + n, (UINT32)(sizeof(buf) - n), Ctx->Path, Ctx->PathChars, PRY_TRACE_FILE_PATH_CCH, &strFlags);
    n += PryTraceAppendStr(buf + n, (UINT32)(sizeof(buf) - n), Ctx->Path2, Ctx->Path2Chars, PRY_TRACE_FILE_PATH_CCH, &strFlags);
    if (Ctx->PreviewBytes) {
        RtlCopyMemory(buf + n, Ctx->Preview, Ctx->PreviewBytes);
        n += Ctx->PreviewBytes;
    }
    if (strFlags & PRY_TRACE_RF_TRUNCATED) {
        flags |= PRY_TRACE_FILE_PF_TRUNCATED;
        recFlags |= PRY_TRACE_RF_TRUNCATED;
    }
    f->Flags = flags;
    PryTraceEmit(PRY_TRC_FILE, Ctx->Op, Ctx->Mask, Ctx->Pid, Ctx->Tid,
                 Data ? (INT32)Data->IoStatus.Status : 0, recFlags, buf, n);
}

static FLT_POSTOP_CALLBACK_STATUS PryFsPostOp(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                               _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PRY_FS_CTX* ctx = (PRY_FS_CTX*)CompletionContext;

    UNREFERENCED_PARAMETER(FltObjects);
    if (!ctx) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    // A draining post (the filter is being unregistered) frees without emitting.
    if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        PryFsEmit(Data, ctx);
    }
    PryFsCtxFree(ctx);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

// ---------------------------------------------------- registration tables ----

static const FLT_OPERATION_REGISTRATION PryFsOperations[] = {
    { IRP_MJ_CREATE, 0, PryFsPreCreate, PryFsPostOp, NULL },
    { IRP_MJ_READ, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PryFsPreRead, PryFsPostOp, NULL },
    { IRP_MJ_WRITE, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PryFsPreWrite, PryFsPostOp, NULL },
    { IRP_MJ_QUERY_INFORMATION, 0, PryFsPreQueryInfo, PryFsPostOp, NULL },
    { IRP_MJ_SET_INFORMATION, 0, PryFsPreSetInfo, PryFsPostOp, NULL },
    { IRP_MJ_QUERY_SECURITY, 0, PryFsPreSecurity, PryFsPostOp, NULL },
    { IRP_MJ_SET_SECURITY, 0, PryFsPreSecurity, PryFsPostOp, NULL },
    { IRP_MJ_DIRECTORY_CONTROL, 0, PryFsPreDirControl, PryFsPostOp, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, PryFsPreFsctl, NULL, NULL },   /* C2: PRE only */
    { IRP_MJ_FLUSH_BUFFERS, 0, PryFsPreFlush, PryFsPostOp, NULL },
    { IRP_MJ_CLEANUP, 0, PryFsPreCleanup, PryFsPostOp, NULL },
    { IRP_MJ_OPERATION_END, 0, NULL, NULL, NULL }
};

// ------------------------------------------------------- volumes (Enable) ----

// Attaches the disk volumes present now. Volumes mounted later are not instrumented.
// C3: the volume array is sized from the enumeration itself (no fixed cap that can silently leave
// volumes out), and an enumeration failure is returned to Enable: the informer never reports a
// partial attach as success because enumeration failed.
static NTSTATUS PryFsAttachVolumes(_In_ PFLT_FILTER Filter, _Out_ PUINT32 Attached, _Out_ PUINT32 Failed)
{
    PFLT_VOLUME* vols = NULL;
    ULONG count = 0, i;
    NTSTATUS st;
    UINT32 tries;

    *Attached = 0;
    *Failed = 0;
    st = PryFltApi.EnumerateVolumes(Filter, NULL, 0, &count);
    if (!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL) {
        PryLog("FILE informer: FltEnumerateVolumes (size) failed st=%x", st);
        return st;
    }
    if (count == 0) {
        return STATUS_SUCCESS;
    }
    // A volume mounted between the two calls makes the second call report STATUS_BUFFER_TOO_SMALL:
    // the array is then sized again (bounded retries).
    for (tries = 0; ; tries++) {
        vols = (PFLT_VOLUME*)PryAlloc((SIZE_T)count * sizeof(PFLT_VOLUME));
        if (!vols) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        st = PryFltApi.EnumerateVolumes(Filter, vols, count, &count);
        if (st != STATUS_BUFFER_TOO_SMALL || tries >= 3) {
            break;
        }
        PryFree(vols);
        vols = NULL;
    }
    if (!NT_SUCCESS(st)) {
        PryLog("FILE informer: FltEnumerateVolumes failed st=%x", st);
        PryFree(vols);
        return st;
    }
    for (i = 0; i < count; i++) {
        UCHAR propsBuf[1024];
        PFLT_VOLUME_PROPERTIES props = (PFLT_VOLUME_PROPERTIES)propsBuf;
        ULONG ret = 0;
        NTSTATUS pst;
        ULONG k;
        BOOLEAN attached = FALSE;

        pst = PryFltApi.GetVolumeProperties(vols[i], props, sizeof(propsBuf), &ret);
        if (!NT_SUCCESS(pst) && pst != STATUS_BUFFER_OVERFLOW) {
            (*Failed)++;
            PryFltApi.ObjectDereference(vols[i]);
            continue;
        }
        if (props->DeviceType != FILE_DEVICE_DISK_FILE_SYSTEM) {
            PryFltApi.ObjectDereference(vols[i]);
            continue;
        }
        for (k = 0; k < PRY_FS_ALTITUDE_COUNT; k++) {
            UNICODE_STRING alt;
            PFLT_INSTANCE inst = NULL;

            RtlInitUnicodeString(&alt, PryFsAltitudes[k]);
            st = PryFltApi.AttachVolumeAtAltitude(Filter, vols[i], &alt, NULL, &inst);
            if (NT_SUCCESS(st)) {
                if (inst) {
                    PryFltApi.ObjectDereference(inst);
                }
                attached = TRUE;
                break;
            }
            if (st != STATUS_FLT_INSTANCE_ALTITUDE_COLLISION) {
                break;
            }
        }
        if (attached) {
            (*Attached)++;
        } else {
            // Round 5 logging: the per-volume failure with its status (PASSIVE, per attach; not on the I/O path).
            PryLog("FILE informer: volume %u attach failed st=%x (altitudes tried from 385200)", i, st);
            (*Failed)++;
        }
        PryFltApi.ObjectDereference(vols[i]);
    }
    PryFree(vols);
    return STATUS_SUCCESS;
}

// --------------------------------------------------- informer descriptor ----

// ---- service instance key (round 5, live finding S6) ------------------------------------------
// FltRegisterFilter reads Services\<name>\Instances (DefaultInstance, and one subkey per instance with
// Altitude and Flags). Without it the registration fails with STATUS_OBJECT_NAME_NOT_FOUND (c0000034) and
// every FILE session fails to start. The service route records its RegistryPath at load (PryFsSetServiceKey);
// the mapped route has no service key, so the FILE class is refused there. Enable creates the keys before
// FltRegisterFilter and Disable removes them after FltUnregisterFilter: the service key keeps no residue
// once the FILE class is released. Each step that fails logs its name and status; the keys made so far are
// removed again, and the handles are closed on every path.
#define PRY_FS_SVC_KEY_CCH   256u
#define PRY_FS_PATH_CCH      (PRY_FS_SVC_KEY_CCH + 48u)

static WCHAR PryFsSvcKey[PRY_FS_SVC_KEY_CCH];
static UINT32 PryFsSvcKeyChars = 0;            // 0: no service key recorded (mapped route, or too long)
static BOOLEAN PryFsInstancesCreated = FALSE;  // this driver created the Instances subkey (removed at Disable)
static const WCHAR PryFsInstanceName[] = L"PryFsInstance";
static const WCHAR PryFsInstanceAltitude[] = L"385200";   // the first altitude the attach path uses

// Records the service RegistryPath (service route only). PASSIVE, called from PryRuntimeInitialize.
VOID PryFsSetServiceKey(_In_opt_ PUNICODE_STRING RegistryPath, _In_ BOOLEAN ServiceRoute)
{
    UINT32 n;

    PryFsSvcKeyChars = 0;
    if (!ServiceRoute || !RegistryPath || !RegistryPath->Buffer) {
        return;
    }
    n = RegistryPath->Length / sizeof(WCHAR);
    if (n == 0 || n + 48u >= PRY_FS_SVC_KEY_CCH) {
        return;
    }
    RtlCopyMemory(PryFsSvcKey, RegistryPath->Buffer, n * sizeof(WCHAR));
    PryFsSvcKey[n] = L'\0';
    PryFsSvcKeyChars = n;
}

// Appends Tail to Dst (which holds Len characters) and returns the new length. Dst has room (the callers
// check against PRY_FS_PATH_CCH).
static UINT32 PryFsJoin(_Inout_updates_(PRY_FS_PATH_CCH) WCHAR* Dst, _In_ UINT32 Len, _In_z_ const WCHAR* Tail)
{
    while (*Tail != L'\0' && Len + 1u < PRY_FS_PATH_CCH) {
        Dst[Len++] = *Tail++;
    }
    Dst[Len] = L'\0';
    return Len;
}

static VOID PryFsInitOa(_Out_ OBJECT_ATTRIBUTES* Oa, _Out_ UNICODE_STRING* Name, _In_z_ const WCHAR* Path)
{
    RtlInitUnicodeString(Name, Path);
    RtlZeroMemory(Oa, sizeof(*Oa));
    Oa->Length = sizeof(*Oa);
    Oa->ObjectName = Name;
    Oa->Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
}

static NTSTATUS PryFsSetSz(_In_ HANDLE Key, _In_z_ const WCHAR* Name, _In_z_ const WCHAR* Value)
{
    UNICODE_STRING vn;
    ULONG bytes = sizeof(WCHAR);       // the terminator
    const WCHAR* p = Value;

    while (*p++ != L'\0') {
        bytes += sizeof(WCHAR);
    }
    RtlInitUnicodeString(&vn, Name);
    return ZwSetValueKey(Key, &vn, 0, REG_SZ, (PVOID)Value, bytes);
}

static NTSTATUS PryFsSetDword(_In_ HANDLE Key, _In_z_ const WCHAR* Name, _In_ ULONG Value)
{
    UNICODE_STRING vn;

    RtlInitUnicodeString(&vn, Name);
    return ZwSetValueKey(Key, &vn, 0, REG_DWORD, &Value, sizeof(Value));
}

// PASSIVE. Removes the instance subkey and DefaultInstance, and the Instances subkey if this driver created
// it. Every registry call is best effort: a missing key is not an error here. Handles are closed.
static VOID PryFsInstancesRemove(VOID)
{
    WCHAR instPath[PRY_FS_PATH_CCH];
    WCHAR instancePath[PRY_FS_PATH_CCH];
    UNICODE_STRING nm, vn;
    OBJECT_ATTRIBUTES oa;
    HANDLE hInst = NULL, hX = NULL;
    NTSTATUS st;
    UINT32 n;

    if (PryFsSvcKeyChars == 0) {
        return;
    }
    RtlCopyMemory(instPath, PryFsSvcKey, PryFsSvcKeyChars * sizeof(WCHAR));
    instPath[PryFsSvcKeyChars] = L'\0';
    n = PryFsJoin(instPath, PryFsSvcKeyChars, L"\\Instances");
    RtlCopyMemory(instancePath, instPath, n * sizeof(WCHAR));
    instancePath[n] = L'\0';
    PryFsJoin(instancePath, n, L"\\");
    PryFsJoin(instancePath, n + 1u, PryFsInstanceName);

    PryFsInitOa(&oa, &nm, instancePath);
    st = ZwOpenKey(&hX, KEY_READ | KEY_WRITE, &oa);
    if (NT_SUCCESS(st)) {
        ZwDeleteKey(hX);
        ZwClose(hX);
    }
    PryFsInitOa(&oa, &nm, instPath);
    st = ZwOpenKey(&hInst, KEY_READ | KEY_WRITE, &oa);
    if (NT_SUCCESS(st)) {
        RtlInitUnicodeString(&vn, L"DefaultInstance");
        ZwDeleteValueKey(hInst, &vn);
        if (PryFsInstancesCreated) {
            ZwDeleteKey(hInst);
        }
        ZwClose(hInst);
    }
    PryFsInstancesCreated = FALSE;
    PryLog("FILE informer: service instance keys removed");
}

// PASSIVE. Creates Services\<name>\Instances with DefaultInstance and the instance subkey (Altitude REG_SZ,
// Flags REG_DWORD 0). A failing step logs its name and status, removes what was created, and returns the
// status: FltRegisterFilter is never reached without the keys.
static NTSTATUS PryFsInstancesAdd(VOID)
{
    WCHAR instPath[PRY_FS_PATH_CCH];
    WCHAR instancePath[PRY_FS_PATH_CCH];
    UNICODE_STRING nm;
    OBJECT_ATTRIBUTES oa;
    HANDLE hInst = NULL, hX = NULL;
    ULONG disp = 0;
    UINT32 n;
    NTSTATUS st;
    const CHAR* step = "";

    if (PryFsSvcKeyChars == 0) {
        PryLog("FILE informer: no service key recorded (mapped route): FILE class refused");
        return STATUS_NOT_SUPPORTED;
    }
    RtlCopyMemory(instPath, PryFsSvcKey, PryFsSvcKeyChars * sizeof(WCHAR));
    instPath[PryFsSvcKeyChars] = L'\0';
    n = PryFsJoin(instPath, PryFsSvcKeyChars, L"\\Instances");
    RtlCopyMemory(instancePath, instPath, n * sizeof(WCHAR));
    instancePath[n] = L'\0';
    PryFsJoin(instancePath, n, L"\\");
    PryFsJoin(instancePath, n + 1u, PryFsInstanceName);

    step = "create Instances";
    PryFsInitOa(&oa, &nm, instPath);
    st = ZwCreateKey(&hInst, KEY_READ | KEY_WRITE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp);
    if (!NT_SUCCESS(st)) {
        goto fail;
    }
    PryFsInstancesCreated = (disp == REG_CREATED_NEW_KEY);

    step = "set DefaultInstance";
    st = PryFsSetSz(hInst, L"DefaultInstance", PryFsInstanceName);
    if (!NT_SUCCESS(st)) {
        goto fail;
    }

    step = "create instance key";
    PryFsInitOa(&oa, &nm, instancePath);
    st = ZwCreateKey(&hX, KEY_READ | KEY_WRITE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp);
    if (!NT_SUCCESS(st)) {
        goto fail;
    }

    step = "set Altitude";
    st = PryFsSetSz(hX, L"Altitude", PryFsInstanceAltitude);
    if (!NT_SUCCESS(st)) {
        goto fail;
    }

    step = "set Flags";
    st = PryFsSetDword(hX, L"Flags", 0);
    if (!NT_SUCCESS(st)) {
        goto fail;
    }

    ZwClose(hX);
    ZwClose(hInst);
    PryLog("FILE informer: instance keys set (DefaultInstance=PryFsInstance altitude=385200 created=%u)",
           PryFsInstancesCreated ? 1u : 0u);
    return STATUS_SUCCESS;

fail:
    if (hX) {
        ZwClose(hX);
    }
    if (hInst) {
        ZwClose(hInst);
    }
    PryLog("FILE informer: instance key step '%s' failed st=%x; keys made so far removed", step, st);
    PryFsInstancesRemove();
    return st;
}

// PASSIVE, Enable (0 -> 1 edge). Registers the filter, starts it and attaches the
// current disk volumes. Any failure unwinds and returns its status.
static NTSTATUS PryFsInformerEnable(VOID)
{
    FLT_REGISTRATION reg;
    PFLT_FILTER filter = NULL;
    NTSTATUS st;
    UINT32 attached = 0, failed = 0;

    if (!PryFltApi.Ready) {
        // C3: the export resolution is retried here (it may have failed at init, e.g. before FLTMGR was
        // loaded). The descriptor is re-read by START, so a successful retry is reachable.
        PryFsResolveFltApi();
    }
    if (!PryFltApi.Ready) {
        return STATUS_NOT_SUPPORTED;
    }
    if (PryFsFilter) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (!PryFsCtxListReady) {
        ExInitializeNPagedLookasideList(&PryFsCtxList, NULL, NULL, 0, sizeof(PRY_FS_CTX), PRY_POOL_TAG, 0);
        PryFsCtxListReady = TRUE;
    }

    RtlZeroMemory(&reg, sizeof(reg));
    reg.Size = sizeof(FLT_REGISTRATION);
    reg.Version = FLT_REGISTRATION_VERSION;
    reg.Flags = FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP;
    reg.OperationRegistration = PryFsOperations;

    // The service instance keys come first: FltRegisterFilter reads them (S6). A failure here registers nothing.
    st = PryFsInstancesAdd();
    if (!NT_SUCCESS(st)) {
        return st;
    }
    PryFsPayloadSetEnabled(TRUE);
    st = PryFltApi.RegisterFilter(PryDriverObject, &reg, &filter);
    if (!NT_SUCCESS(st)) {
        PryFsPayloadSetEnabled(FALSE);
        PryFsInstancesRemove();
        PryLog("FILE informer: FltRegisterFilter st=%x (instance keys removed)", st);
        return st;
    }
    st = PryFltApi.StartFiltering(filter);
    if (!NT_SUCCESS(st)) {
        PryFltApi.UnregisterFilter(filter);
        PryFsPayloadSetEnabled(FALSE);
        PryFsInstancesRemove();
        PryLog("FILE informer: FltStartFiltering st=%x", st);
        return st;
    }
    st = PryFsAttachVolumes(filter, &attached, &failed);
    if (!NT_SUCCESS(st) || (attached == 0 && failed != 0)) {
        // C3: the informer does not start half-attached: a volume enumeration failure, or no volume at
        // all attached while some attach failed, fails the START (Enable's failure rolls it back).
        PryLog("FILE informer: volume attach failed st=%x attached=%u failed=%u; FILE class refused", st,
               attached, failed);
        PryFltApi.UnregisterFilter(filter);
        PryFsPayloadSetEnabled(FALSE);
        PryFsInstancesRemove();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    PryFsFilter = filter;
    PryLog("FILE informer: registered, volumes attached=%u failed=%u", attached, failed);
    return STATUS_SUCCESS;
}

// PASSIVE, Disable (1 -> 0 edge). Unregistering drains the callbacks in flight and
// detaches every instance. The unregister call is synchronous with respect to the
// pre- and post-operation callbacks, so the payload ring is only released after it.
static NTSTATUS PryFsInformerDisable(VOID)
{
    if (PryFsFilter) {
        PryFltApi.UnregisterFilter(PryFsFilter);
        PryFsFilter = NULL;
    }
    // After the unregister: the service instance keys this driver created are removed (no residue).
    PryFsInstancesRemove();
    PryFsPayloadSetEnabled(FALSE);
    if (PryFsCtxListReady) {
        if (PryFsCtxInUse == 0) {
            ExDeleteNPagedLookasideList(&PryFsCtxList);
            PryFsCtxListReady = FALSE;
        } else {
            PryLog("FILE informer: %ld context(s) still in use at disable; list kept", PryFsCtxInUse);
        }
    }
    return STATUS_SUCCESS;
}

const PRY_TRACE_INFORMER* PryFsInformerDescriptor(VOID)
{
    static BOOLEAN inited = FALSE;

    if (!inited) {
        inited = TRUE;
        KeInitializeSpinLock(&PryFsBucketLock);
        PryFsPayloadInit();
    }
    if (!PryFltApi.Ready) {
        // C3: the export resolution is retried on every call until it succeeds. START calls this
        // (Trace.c PryTraceRefreshInformers), so a FLTMGR that loads later makes the class available.
        PryFsResolveFltApi();
        PryFsInformer.Implemented = PryFltApi.Ready;
    }
    return &PryFsInformer;
}
