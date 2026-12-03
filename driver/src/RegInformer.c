#include "PryDriver.h"
#include "Trace.h"

// RegInformer.c — proc_trace REG informer (class PRY_TRC_REG = 5, M4).
//
// CmRegisterCallbackEx at altitude "370000" (370001..370009 on a collision). The
// callback reports the POST-operation classes listed in PryRegReportable and
// ignores every other class. It never fails or alters the operation: it always
// returns STATUS_SUCCESS and never writes PostInfo->ReturnStatus.
//
// Hot path (Trace.h contract): PryTraceActive, then PryTraceIsTrackedProcess for
// the calling process, then the token bucket, then one work block from PryAlloc,
// then PryTraceEmit in the same callback. Untracked callers cost one tracked-set
// query and nothing else. A kernel-mode request is reported only when its
// calling process is tracked, the same test as for user-mode requests.
//
// IRQL: callbacks run at or below APC_LEVEL. Above APC_LEVEL the callback counts
// the call (PryRegIrqlSkips) and returns. Every read of user memory (value data,
// output buffers, UNICODE_STRING buffers) is inside __try/__except and copies
// into the work block first; parsing then runs on that kernel copy, so a user
// buffer that changes between the length check and the parse cannot push a read
// out of bounds. Object names come only from CmCallbackGetKeyObjectIDEx, acquired and
// released in the same callback (B1: there is no ObQueryNameString fallback, which
// can wait on the key being operated on). An unresolved name is a counted drop.
//
// Memory: one PryAlloc'd PRY_REG_WORK (about 7 KB) per reported event, freed on
// every path after the token is taken. The session-class and token checks run
// before the allocation, so a registry storm cannot exhaust the pool.
//
// Lifetime: Enable and Disable run at PASSIVE under the informer mutex. Disable
// clears PryRegEnabled, waits for PryRegInFlight to reach zero (bounded by
// PRY_REG_DRAIN_BOUND_MS, unbounded only while the driver unloads: B3), and only
// then unregisters. A drain that times out keeps the registration (see Disable).
//
// Data and status (B4): value data is copied into a 1 KB kernel buffer; a copy that
// fills before the data ends sets PRY_TRACE_REG_F_DATA_TRUNCATED, while a fault or an
// unparseable layout sets PRY_TRACE_REG_F_DATA_UNREADABLE. The record Status is
// PostInfo->ReturnStatus: the status the caller receives.
//
// Operations (PRY_TRACE_OP_REG_*, comm/abi/trace.h). Post-op classes used:
//   RegNtPostOpenKeyEx / RegNtPostCreateKeyEx      key_open / key_create
//   RegNtPostSetValueKey / RegNtPostDeleteValueKey value_set / value_delete
//   RegNtPostDeleteKey                              key_delete
//   RegNtPostQueryValueKey                          value_query
//   RegNtPostEnumerateKey / RegNtPostEnumerateValueKey  key_enum / value_enum
//   RegNtPostRenameKey                              key_rename
//   RegNtPostQueryKey                               key_query
//   RegNtPostLoadKey / RegNtPostSaveKey / RegNtPostFlushKey  key_load / key_save / key_flush
// The legacy RegNtPostCreateKey / RegNtPostOpenKey classes are not reported (B4:
// XP-only; the Ex classes carry the same information, so no dedupe is needed).

#define PRY_REG_ALTITUDES_N     10u        // "370000" and "370001".."370009"
#define PRY_REG_BURST_EVENTS    20000u     // token bucket depth (events)
#define PRY_REG_REFILL_PER_MS   20u        // 20000 events per second = 20 per millisecond
#define PRY_REG_OUT_BYTES       1024u      // kernel copy of a query or enumerate output buffer
#define PRY_REG_DRAIN_BOUND_MS  2000u      // B3: in-flight drain bound on every Disable except the unload path

// The work block (B1: the ObQueryNameString scratch is gone).
typedef struct _PRY_REG_WORK {
    UCHAR Payload[PRY_TRACE_REG_MAX_PAYLOAD];
    WCHAR Key[PRY_TRACE_REG_KEY_CCH];
    WCHAR Value[PRY_TRACE_REG_VALUE_CCH];
    WCHAR NewName[PRY_TRACE_REG_NEWNAME_CCH];
    UCHAR Out[PRY_REG_OUT_BYTES];
    UCHAR Preview[PRY_TRACE_REG_PREVIEW];
} PRY_REG_WORK;

// One event being built. Strings are kernel-resident in W (Key, Value, NewName),
// the preview bytes in W->Preview.
typedef struct _PRY_REG_EV {
    PRY_REG_WORK* W;
    UINT16 Op;
    NTSTATUS Status;
    UINT32 Mask;                    // session mask from PryTraceIsTrackedProcess
    UINT32 HdrFlags;                // PRY_TRACE_RF_* for the record header
    UINT32 KeyChars;                // W->Key
    UINT32 ValueChars;              // W->Value
    UINT32 NewChars;                // W->NewName
    UINT32 PreviewLen;              // W->Preview
    PRY_TRACE_REG_FIXED Fixed;
} PRY_REG_EV;

// Parsed KEY_VALUE_*_INFORMATION header, from the kernel copy of the output.
typedef struct _PRY_REG_VI {
    BOOLEAN Ok;
    BOOLEAN HasName;
    BOOLEAN HasData;
    UINT32 Type;
    UINT32 DataLen;
    UINT32 DataOff;
    UINT32 DataAvail;               // bytes of data present in the copy
    UINT32 NameOff;
    UINT32 NameLen;                 // bytes, as declared
    UINT32 NameAvail;               // bytes of the name present in the copy
} PRY_REG_VI;

// Class values of KEY_VALUE_INFORMATION_CLASS and KEY_INFORMATION_CLASS used here.
#define PRY_REG_KVI_BASIC           0u
#define PRY_REG_KVI_FULL            1u
#define PRY_REG_KVI_PARTIAL         2u
#define PRY_REG_KVI_PARTIAL_ALIGN64 4u
#define PRY_REG_KI_BASIC            0u

static volatile LONG PryRegEnabled;          // 1 while the callback is registered
static volatile LONG PryRegInFlight;         // callbacks inside the hook
static LARGE_INTEGER PryRegCookie;           // valid while PryRegRegistered is TRUE
// L13: TRUE from a successful CmRegisterCallbackEx until a CmUnRegisterCallback succeeds. It
// is separate from PryRegEnabled: Disable can clear the enable flag when the unregister
// fails, and the registration (with its cookie) is then still live.
static BOOLEAN PryRegRegistered;
static KSPIN_LOCK PryRegBucketLock;          // guards the two bucket fields below
static UINT64 PryRegBucketTokens;
static UINT64 PryRegBucketMs;                // interrupt-time ms of the last refill
static volatile LONG64 PryRegDroppedRate;    // token bucket empty
static volatile LONG64 PryRegDroppedName;    // key name not resolved, or no pre-info
static volatile LONG64 PryRegDroppedAlloc;   // work block allocation failed
static volatile LONG64 PryRegIrqlSkips;      // reportable call above APC_LEVEL
static volatile LONG64 PryRegUnreadable;     // user buffer unreadable, or layout not parsed
static volatile LONG64 PryRegEmitted;        // records handed to PryTraceEmit

UINT64 PryRegInformerDroppedCount(VOID);

// ------------------------------------------------------------ small readers

static UINT32 PryRegU32(_In_reads_bytes_(4) const UCHAR* P)
{
    UINT32 v;
    RtlCopyMemory(&v, P, sizeof(v));
    return v;
}

static VOID PryRegEvInit(_Out_ PRY_REG_EV* E, _Inout_ PRY_REG_WORK* W, _In_ UINT16 Op, _In_ NTSTATUS Status,
                         _In_ UINT32 Mask)
{
    RtlZeroMemory(E, sizeof(*E));
    E->W = W;
    E->Op = Op;
    E->Status = Status;
    E->Mask = Mask;
}

// ------------------------------------------------------------- token bucket

// Fills the bucket and clears the refill clock. Called from Enable (PASSIVE) before
// the callback is registered, so no callback can see the bucket half set up.
static VOID PryRegBucketReset(VOID)
{
    KIRQL irql;

    KeAcquireSpinLock(&PryRegBucketLock, &irql);
    PryRegBucketTokens = PRY_REG_BURST_EVENTS;
    PryRegBucketMs = KeQueryInterruptTime() / 10000ULL;
    KeReleaseSpinLock(&PryRegBucketLock, irql);
}

// One event token. The bucket refills at PRY_REG_REFILL_PER_MS per millisecond up to
// PRY_REG_BURST_EVENTS. Returns FALSE when empty. IRQL: <= DISPATCH (spin lock).
static BOOLEAN PryRegBucketTake(VOID)
{
    KIRQL irql;
    UINT64 now = KeQueryInterruptTime() / 10000ULL;
    BOOLEAN ok = FALSE;

    KeAcquireSpinLock(&PryRegBucketLock, &irql);
    if (now > PryRegBucketMs) {
        UINT64 add = (now - PryRegBucketMs) * PRY_REG_REFILL_PER_MS;
        UINT64 next = PryRegBucketTokens + add;
        PryRegBucketTokens = (next > PRY_REG_BURST_EVENTS || next < add) ? PRY_REG_BURST_EVENTS : next;
        PryRegBucketMs = now;
    }
    if (PryRegBucketTokens > 0) {
        PryRegBucketTokens--;
        ok = TRUE;
    }
    KeReleaseSpinLock(&PryRegBucketLock, irql);
    return ok;
}

// ----------------------------------------------------- hook entry protocol

// Counts the caller in before it reads the enable flag. Disable clears the flag
// first and then waits for the count to drain, so either this call sees the
// cleared flag or Disable sees this count. IRQL: <= APC_LEVEL.
static BOOLEAN PryRegEnter(VOID)
{
    InterlockedIncrement(&PryRegInFlight);
    if (!PryRegEnabled) {
        InterlockedDecrement(&PryRegInFlight);
        return FALSE;
    }
    return TRUE;
}

static VOID PryRegLeave(VOID)
{
    InterlockedDecrement(&PryRegInFlight);
}

// ------------------------------------------------------------- name capture

// Copies Chars kernel-resident characters into Dst, truncated to Cap.
static UINT32 PryRegCopyChars(_Out_writes_(Cap) WCHAR* Dst, _In_ UINT32 Cap, _In_reads_(Chars) const WCHAR* Src,
                              _In_ UINT32 Chars, _Inout_ PUINT32 HdrFlags)
{
    if (Chars > Cap) {
        Chars = Cap;
        *HdrFlags |= PRY_TRACE_RF_TRUNCATED;
    }
    if (Chars) {
        RtlCopyMemory(Dst, Src, Chars * sizeof(WCHAR));
    }
    return Chars;
}

// Captures a caller-supplied UNICODE_STRING. The structure is kernel memory, but
// Buffer may point at user memory, so the copy is inside __try. *Readable is FALSE
// when the buffer could not be read; the result is then 0 characters.
static UINT32 PryRegCaptureName(_In_opt_ PUNICODE_STRING Name, _Out_writes_(Cap) WCHAR* Dst, _In_ UINT32 Cap,
                                _Inout_ PUINT32 HdrFlags, _Out_ PBOOLEAN Readable)
{
    UINT32 n = 0;

    *Readable = TRUE;
    if (!Name) {
        return 0;
    }
    __try {
        UINT32 chars = (UINT32)(Name->Length / sizeof(WCHAR));
        if (chars > Cap) {
            chars = Cap;
            *HdrFlags |= PRY_TRACE_RF_TRUNCATED;
        }
        if (chars) {
            RtlCopyMemory(Dst, Name->Buffer, chars * sizeof(WCHAR));
        }
        n = chars;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        n = 0;
        *Readable = FALSE;
    }
    return n;
}

// NT path of a key object into W->Key. Returns the character count; 0 means the
// name could not be resolved (the caller then drops the event and counts it).
// B1: the name comes only from CmCallbackGetKeyObjectIDEx, which allocates it and is released
// before return. There is no ObQueryNameString fallback: that call can wait on the key this
// callback is operating on, so an unresolved name is a counted drop, never a wait.
static UINT32 PryRegObjectPath(_Inout_ PRY_REG_WORK* W, _In_opt_ PVOID Object, _Inout_ PUINT32 HdrFlags)
{
    LARGE_INTEGER cookie;
    PCUNICODE_STRING name = NULL;
    NTSTATUS st;
    UINT32 n = 0;

    if (!Object) {
        return 0;
    }
    cookie = PryRegCookie;
    st = CmCallbackGetKeyObjectIDEx(&cookie, Object, NULL, &name, 0);
    if (NT_SUCCESS(st) && name) {
        if (name->Buffer) {
            n = PryRegCopyChars(W->Key, PRY_TRACE_REG_KEY_CCH, name->Buffer,
                                (UINT32)(name->Length / sizeof(WCHAR)), HdrFlags);
        }
        CmCallbackReleaseKeyObjectIDEx(name);
        if (n) {
            return n;
        }
    }
    return 0;                                  // B1: unresolved: the caller drops and counts
}

// Path of a create or open request whose key object is not in the post info
// (a failed create). A RootObject makes CompleteName relative: the root's path is
// joined with CompleteName. Without a root, CompleteName is the full path.
static UINT32 PryRegRequestPath(_Inout_ PRY_REG_WORK* W, _In_opt_ PVOID RootObject,
                                _In_opt_ PUNICODE_STRING Complete, _Inout_ PUINT32 HdrFlags)
{
    BOOLEAN readable = TRUE;
    UINT32 rootN, relN, sep, room;

    if (!Complete) {
        return 0;
    }
    if (!RootObject) {
        relN = PryRegCaptureName(Complete, W->Key, PRY_TRACE_REG_KEY_CCH, HdrFlags, &readable);
        return readable ? relN : 0;
    }
    rootN = PryRegObjectPath(W, RootObject, HdrFlags);
    if (!rootN) {
        return 0;
    }
    relN = PryRegCaptureName(Complete, W->NewName, PRY_TRACE_REG_NEWNAME_CCH, HdrFlags, &readable);
    if (!readable) {
        return 0;
    }
    if (!relN) {
        return rootN;
    }
    if (rootN >= PRY_TRACE_REG_KEY_CCH) {
        *HdrFlags |= PRY_TRACE_RF_TRUNCATED;
        return rootN;
    }
    sep = (W->NewName[0] == L'\\') ? 0u : 1u;
    room = PRY_TRACE_REG_KEY_CCH - rootN;
    if (sep) {
        W->Key[rootN] = L'\\';
        room -= 1;
    }
    if (relN > room) {
        relN = room;
        *HdrFlags |= PRY_TRACE_RF_TRUNCATED;
    }
    if (relN) {
        RtlCopyMemory(W->Key + rootN + sep, W->NewName, relN * sizeof(WCHAR));
    }
    return rootN + sep + relN;
}

// ------------------------------------------------------------ value data

// Copies min(Size, PRY_TRACE_REG_PREVIEW) bytes of value data (user memory) into the
// preview. On a fault the preview is empty and the event carries DATA_UNREADABLE.
static VOID PryRegPreviewFromUser(_In_opt_ const VOID* Src, _In_ ULONG Size, _Inout_ PRY_REG_EV* E)
{
    UINT32 want = (Size < PRY_TRACE_REG_PREVIEW) ? (UINT32)Size : PRY_TRACE_REG_PREVIEW;
    BOOLEAN ok = TRUE;

    E->PreviewLen = 0;
    if (want == 0) {
        return;
    }
    if (!Src) {
        ok = FALSE;
    } else {
        __try {
            RtlCopyMemory(E->W->Preview, Src, want);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ok = FALSE;
        }
    }
    if (ok) {
        E->PreviewLen = want;
    } else {
        E->Fixed.Flags |= PRY_TRACE_REG_F_DATA_UNREADABLE;
        InterlockedIncrement64(&PryRegUnreadable);
    }
}

// Copies the output buffer into W->Out, at most min(Length, *ResultLength, cap)
// bytes. *GotOut is what was copied, *TotalOut is the length the call reported.
// Returns FALSE when the buffer or ResultLength could not be read.
static BOOLEAN PryRegCopyOutput(_In_opt_ PVOID Buf, _In_ ULONG Length, _In_opt_ PULONG ResultLength,
                                _Out_writes_bytes_(Cap) UCHAR* Dst, _In_ UINT32 Cap, _Out_ PUINT32 GotOut,
                                _Out_ PUINT32 TotalOut)
{
    BOOLEAN ok = TRUE;

    *GotOut = 0;
    *TotalOut = 0;
    if (!Buf || Length == 0) {
        return TRUE;                // nothing was asked for: a size probe, or no buffer
    }
    __try {
        ULONG rl = ResultLength ? *ResultLength : Length;
        ULONG want = (Length < rl) ? Length : rl;
        if (want > Cap) {
            want = Cap;
        }
        if (want) {
            RtlCopyMemory(Dst, Buf, want);
        }
        *GotOut = (UINT32)want;
        *TotalOut = (UINT32)rl;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *GotOut = 0;
        *TotalOut = 0;
        ok = FALSE;
    }
    return ok;
}

// Parses a KEY_VALUE_*_INFORMATION header (kernel copy, Got bytes). Layouts: Basic
// {TitleIndex, Type, NameLength, Name}; Full {TitleIndex, Type, DataOffset,
// DataLength, NameLength, Name}; Partial {TitleIndex, Type, DataLength, Data};
// PartialAlign64 {Type, DataLength, Data}. FullAlign64 and unknown classes have no
// public layout: Ok stays FALSE.
static VOID PryRegParseValueInfo(_In_ UINT32 Class, _In_reads_bytes_(Got) const UCHAR* Buf, _In_ UINT32 Got,
                                 _Out_ PRY_REG_VI* V)
{
    RtlZeroMemory(V, sizeof(*V));
    switch (Class) {
    case PRY_REG_KVI_BASIC:
        if (Got < 12) return;
        V->Type = PryRegU32(Buf + 4);
        V->NameLen = PryRegU32(Buf + 8);
        V->NameOff = 12;
        V->HasName = TRUE;
        break;
    case PRY_REG_KVI_FULL:
        if (Got < 20) return;
        V->Type = PryRegU32(Buf + 4);
        V->DataOff = PryRegU32(Buf + 8);
        V->DataLen = PryRegU32(Buf + 12);
        V->NameLen = PryRegU32(Buf + 16);
        V->NameOff = 20;
        V->HasName = TRUE;
        V->HasData = TRUE;
        break;
    case PRY_REG_KVI_PARTIAL:
        if (Got < 12) return;
        V->Type = PryRegU32(Buf + 4);
        V->DataLen = PryRegU32(Buf + 8);
        V->DataOff = 12;
        V->HasData = TRUE;
        break;
    case PRY_REG_KVI_PARTIAL_ALIGN64:
        if (Got < 8) return;
        V->Type = PryRegU32(Buf + 0);
        V->DataLen = PryRegU32(Buf + 4);
        V->DataOff = 8;
        V->HasData = TRUE;
        break;
    default:
        return;
    }
    V->Ok = TRUE;
    if (V->HasName) {
        V->NameAvail = (Got > V->NameOff) ? (Got - V->NameOff) : 0;
    }
    if (V->HasData) {
        V->DataAvail = (Got > V->DataOff) ? (Got - V->DataOff) : 0;
    }
}

// Value output (query or enumerate). Copies the buffer, parses it, and fills the
// type, the data size and up to PRY_TRACE_REG_PREVIEW bytes of data. WantName
// takes the name from the output (value_enum); otherwise the caller set the name.
static VOID PryRegOutputValue(_Inout_ PRY_REG_EV* E, _In_opt_ PVOID Buf, _In_ ULONG Length,
                              _In_opt_ PULONG ResultLength, _In_ UINT32 Class, _In_ BOOLEAN WantName)
{
    PRY_REG_WORK* W = E->W;
    UINT32 got = 0, total = 0, n, want;
    PRY_REG_VI vi;

    if (!PryRegCopyOutput(Buf, Length, ResultLength, W->Out, sizeof(W->Out), &got, &total)) {
        E->Fixed.Flags |= PRY_TRACE_REG_F_DATA_UNREADABLE;
        InterlockedIncrement64(&PryRegUnreadable);
        return;
    }
    if (got == 0) {
        return;                     // size probe or no buffer: no data to describe
    }
    PryRegParseValueInfo(Class, W->Out, got, &vi);
    if (!vi.Ok) {
        E->Fixed.Flags |= PRY_TRACE_REG_F_DATA_UNREADABLE;
        InterlockedIncrement64(&PryRegUnreadable);
        return;
    }
    E->Fixed.DataType = vi.Type;
    E->Fixed.DataSize = vi.DataLen;
    if (WantName && vi.HasName) {
        UINT32 declared = vi.NameLen / (UINT32)sizeof(WCHAR);
        UINT32 avail = vi.NameAvail / (UINT32)sizeof(WCHAR);
        n = (declared < avail) ? declared : avail;
        if (n > PRY_TRACE_REG_VALUE_CCH) {
            n = PRY_TRACE_REG_VALUE_CCH;
            E->HdrFlags |= PRY_TRACE_RF_TRUNCATED;
        } else if (n < declared) {
            E->HdrFlags |= PRY_TRACE_RF_TRUNCATED;
        }
        if (n) {
            RtlCopyMemory(W->Value, W->Out + vi.NameOff, n * sizeof(WCHAR));
        }
        E->ValueChars = n;
    }
    if (vi.HasData) {
        // B4: the 1 KB kernel copy filled before the data ends. The data is truncated, which is not
        // the same as unreadable: only a fault or a layout that cannot be parsed is unreadable.
        BOOLEAN copyFilled = (got >= sizeof(W->Out)) && (total > got);
        if (copyFilled) {
            E->Fixed.Flags |= PRY_TRACE_REG_F_DATA_TRUNCATED;
        }
        if (vi.DataLen > 0 && vi.DataAvail == 0) {
            if (!copyFilled) {
                E->Fixed.Flags |= PRY_TRACE_REG_F_DATA_UNREADABLE;
                InterlockedIncrement64(&PryRegUnreadable);
            }
            return;
        }
        want = (vi.DataLen < vi.DataAvail) ? vi.DataLen : vi.DataAvail;
        if (want > PRY_TRACE_REG_PREVIEW) {
            want = PRY_TRACE_REG_PREVIEW;
        }
        if (want) {
            RtlCopyMemory(W->Preview, W->Out + vi.DataOff, want);
        }
        E->PreviewLen = want;
    }
}

// Key enumeration output: with KeyBasicInformation the child name is at offset 16
// (LastWriteTime, TitleIndex, NameLength, Name). Other classes carry no name.
static VOID PryRegOutputKeyName(_Inout_ PRY_REG_EV* E, _In_opt_ PVOID Buf, _In_ ULONG Length,
                                _In_opt_ PULONG ResultLength, _In_ UINT32 Class)
{
    PRY_REG_WORK* W = E->W;
    UINT32 got = 0, total = 0, declared, avail, n;

    if (!PryRegCopyOutput(Buf, Length, ResultLength, W->Out, sizeof(W->Out), &got, &total)) {
        InterlockedIncrement64(&PryRegUnreadable);
        return;
    }
    if (got == 0 || Class != PRY_REG_KI_BASIC || got < 16) {
        return;
    }
    declared = PryRegU32(W->Out + 12) / (UINT32)sizeof(WCHAR);
    avail = (got - 16) / (UINT32)sizeof(WCHAR);
    n = (declared < avail) ? declared : avail;
    if (n > PRY_TRACE_REG_VALUE_CCH) {
        n = PRY_TRACE_REG_VALUE_CCH;
        E->HdrFlags |= PRY_TRACE_RF_TRUNCATED;
    } else if (n < declared) {
        E->HdrFlags |= PRY_TRACE_RF_TRUNCATED;
    }
    if (n) {
        RtlCopyMemory(W->Value, W->Out + 16, n * sizeof(WCHAR));
    }
    E->ValueChars = n;
}

// ------------------------------------------------------------------ emit

// Builds the payload (fixed part, three strings, preview) and emits one record for
// each session bit in E->Mask. Always PRY_TRACE_RF_POST. The payload fits in the
// work block by construction: 32 + 3 length prefixes + the three caps + the preview cap.
static VOID PryRegEmit(_Inout_ PRY_REG_EV* E)
{
    PRY_REG_WORK* W = E->W;
    PRY_TRACE_REG_FIXED fixed = E->Fixed;
    UINT32 flags = E->HdrFlags;
    UINT32 n = (UINT32)sizeof(PRY_TRACE_REG_FIXED);
    HANDLE pid = PsGetCurrentProcessId();
    HANDLE tid = PsGetCurrentThreadId();

    fixed.PreviewBytes = E->PreviewLen;
    if (fixed.DataSize > E->PreviewLen) {
        fixed.Flags |= PRY_TRACE_REG_F_DATA_TRUNCATED;
        flags |= PRY_TRACE_RF_TRUNCATED;
    }
    RtlCopyMemory(W->Payload, &fixed, sizeof(fixed));
    n += PryTraceAppendStr(W->Payload + n, (UINT32)sizeof(W->Payload) - n, W->Key, E->KeyChars,
                           PRY_TRACE_REG_KEY_CCH, &flags);
    n += PryTraceAppendStr(W->Payload + n, (UINT32)sizeof(W->Payload) - n, W->Value, E->ValueChars,
                           PRY_TRACE_REG_VALUE_CCH, &flags);
    n += PryTraceAppendStr(W->Payload + n, (UINT32)sizeof(W->Payload) - n, W->NewName, E->NewChars,
                           PRY_TRACE_REG_NEWNAME_CCH, &flags);
    if (E->PreviewLen) {
        RtlCopyMemory(W->Payload + n, W->Preview, E->PreviewLen);
        n += E->PreviewLen;
    }
    (void)PryTraceEmit(PRY_TRC_REG, E->Op, E->Mask, (UINT32)(ULONG_PTR)pid, (UINT32)(ULONG_PTR)tid,
                       (INT32)E->Status, flags | PRY_TRACE_RF_POST, W->Payload, n);
    InterlockedIncrement64(&PryRegEmitted);
}

// ------------------------------------------------------------- per-op handlers

static VOID PryRegDrop(VOID)
{
    InterlockedIncrement64(&PryRegDroppedName);
}

// RegNtPostOpenKeyEx / RegNtPostCreateKeyEx. Pre-info: REG_CREATE_KEY_INFORMATION
// (the open and create variants share this layout up to Transaction).
static VOID PryRegOnOpenCreate(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post,
                               _In_ BOOLEAN Create, _In_ UINT32 Mask)
{
    PREG_CREATE_KEY_INFORMATION pre = (PREG_CREATE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    PryRegEvInit(&e, W, Create ? PRY_TRACE_OP_REG_KEY_CREATE : PRY_TRACE_OP_REG_KEY_OPEN, Post->ReturnStatus, Mask);
    if (pre) {
        e.Fixed.DesiredAccess = (UINT32)pre->DesiredAccess;
        e.Fixed.Options = Create ? (UINT32)pre->CreateOptions : 0;
    }
    n = PryRegObjectPath(W, Post->Object, &e.HdrFlags);
    if (!n && pre) {
        n = PryRegRequestPath(W, pre->RootObject, pre->CompleteName, &e.HdrFlags);
    }
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegEmit(&e);
}

// B4: the legacy RegNtPostCreateKey / RegNtPostOpenKey classes (XP-only) are not reported; the
// Ex classes are the only key open and create classes this informer handles.

// RegNtPostSetValueKey: REG_SET_VALUE_KEY_INFORMATION {Object, ValueName, TitleIndex,
// Type, Data, DataSize, ...}. Data is the input buffer.
static VOID PryRegOnSetValue(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_SET_VALUE_KEY_INFORMATION pre = (PREG_SET_VALUE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    BOOLEAN readable = TRUE;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_VALUE_SET, Post->ReturnStatus, Mask);
    e.Fixed.DataType = (UINT32)pre->Type;
    e.Fixed.DataSize = (UINT32)pre->DataSize;
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    e.ValueChars = PryRegCaptureName(pre->ValueName, W->Value, PRY_TRACE_REG_VALUE_CCH, &e.HdrFlags, &readable);
    if (!readable) {
        InterlockedIncrement64(&PryRegUnreadable);
    }
    PryRegPreviewFromUser(pre->Data, pre->DataSize, &e);
    PryRegEmit(&e);
}

// RegNtPostDeleteValueKey: REG_DELETE_VALUE_KEY_INFORMATION {Object, ValueName}.
static VOID PryRegOnDeleteValue(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_DELETE_VALUE_KEY_INFORMATION pre = (PREG_DELETE_VALUE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    BOOLEAN readable = TRUE;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_VALUE_DELETE, Post->ReturnStatus, Mask);
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    e.ValueChars = PryRegCaptureName(pre->ValueName, W->Value, PRY_TRACE_REG_VALUE_CCH, &e.HdrFlags, &readable);
    if (!readable) {
        InterlockedIncrement64(&PryRegUnreadable);
    }
    PryRegEmit(&e);
}

// RegNtPostDeleteKey: REG_DELETE_KEY_INFORMATION {Object, ...}. The name is taken
// from the object after the delete; see the report for the open risk here.
static VOID PryRegOnDeleteKey(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_DELETE_KEY_INFORMATION pre = (PREG_DELETE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_DELETE, Post->ReturnStatus, Mask);
    n = PryRegObjectPath(W, Post->Object ? Post->Object : (pre ? pre->Object : NULL), &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegEmit(&e);
}

// RegNtPostQueryValueKey: REG_QUERY_VALUE_KEY_INFORMATION {Object, ValueName,
// KeyValueInformationClass, KeyValueInformation, Length, ResultLength}. The data
// comes from the output buffer.
static VOID PryRegOnQueryValue(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_QUERY_VALUE_KEY_INFORMATION pre = (PREG_QUERY_VALUE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    BOOLEAN readable = TRUE;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_VALUE_QUERY, Post->ReturnStatus, Mask);
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    e.ValueChars = PryRegCaptureName(pre->ValueName, W->Value, PRY_TRACE_REG_VALUE_CCH, &e.HdrFlags, &readable);
    if (!readable) {
        InterlockedIncrement64(&PryRegUnreadable);
    }
    PryRegOutputValue(&e, pre->KeyValueInformation, pre->Length, pre->ResultLength,
                      (UINT32)pre->KeyValueInformationClass, FALSE);
    PryRegEmit(&e);
}

// RegNtPostEnumerateKey: REG_ENUMERATE_KEY_INFORMATION {Object, Index,
// KeyInformationClass, KeyInformation, Length, ResultLength}. The child name goes
// to ValueName.
static VOID PryRegOnEnumKey(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_ENUMERATE_KEY_INFORMATION pre = (PREG_ENUMERATE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_ENUM, Post->ReturnStatus, Mask);
    e.Fixed.Index = (UINT32)pre->Index;
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegOutputKeyName(&e, pre->KeyInformation, pre->Length, pre->ResultLength, (UINT32)pre->KeyInformationClass);
    PryRegEmit(&e);
}

// RegNtPostEnumerateValueKey: REG_ENUMERATE_VALUE_KEY_INFORMATION {Object, Index,
// KeyValueInformationClass, KeyValueInformation, Length, ResultLength}. The value
// name and data come from the output buffer.
static VOID PryRegOnEnumValue(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_ENUMERATE_VALUE_KEY_INFORMATION pre = (PREG_ENUMERATE_VALUE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_VALUE_ENUM, Post->ReturnStatus, Mask);
    e.Fixed.Index = (UINT32)pre->Index;
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegOutputValue(&e, pre->KeyValueInformation, pre->Length, pre->ResultLength,
                      (UINT32)pre->KeyValueInformationClass, TRUE);
    PryRegEmit(&e);
}

// RegNtPostRenameKey: REG_RENAME_KEY_INFORMATION {Object, NewName}. KeyPath is the
// object's path after the rename; NewName carries the new leaf name.
static VOID PryRegOnRename(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_RENAME_KEY_INFORMATION pre = (PREG_RENAME_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    BOOLEAN readable = TRUE;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_RENAME, Post->ReturnStatus, Mask);
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    e.NewChars = PryRegCaptureName(pre->NewName, W->NewName, PRY_TRACE_REG_NEWNAME_CCH, &e.HdrFlags, &readable);
    if (!readable) {
        InterlockedIncrement64(&PryRegUnreadable);
    }
    PryRegEmit(&e);
}

// RegNtPostQueryKey: REG_QUERY_KEY_INFORMATION {Object, ...}. Key path only.
static VOID PryRegOnQueryKey(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_QUERY_KEY_INFORMATION pre = (PREG_QUERY_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_QUERY, Post->ReturnStatus, Mask);
    n = PryRegObjectPath(W, Post->Object ? Post->Object : (pre ? pre->Object : NULL), &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegEmit(&e);
}

// RegNtPostLoadKey: REG_LOAD_KEY_INFORMATION {Object, KeyName, SourceFile, Flags, ...}.
// KeyPath is the loaded key (the object, or KeyName when no object); NewName is the
// hive source file; Options is the load flags.
static VOID PryRegOnLoad(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_LOAD_KEY_INFORMATION pre = (PREG_LOAD_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    BOOLEAN readable = TRUE;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_LOAD, Post->ReturnStatus, Mask);
    e.Fixed.Options = (UINT32)pre->Flags;
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        n = PryRegCaptureName(pre->KeyName, W->Key, PRY_TRACE_REG_KEY_CCH, &e.HdrFlags, &readable);
        if (!readable) {
            n = 0;
        }
    }
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    e.NewChars = PryRegCaptureName(pre->SourceFile, W->NewName, PRY_TRACE_REG_NEWNAME_CCH, &e.HdrFlags, &readable);
    if (!readable) {
        InterlockedIncrement64(&PryRegUnreadable);
    }
    PryRegEmit(&e);
}

// RegNtPostSaveKey: REG_SAVE_KEY_INFORMATION {Object, FileHandle, Format, ...}.
// Options is the format. The destination file is a handle; it is not named.
static VOID PryRegOnSave(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_SAVE_KEY_INFORMATION pre = (PREG_SAVE_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    if (!pre) {
        PryRegDrop();
        return;
    }
    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_SAVE, Post->ReturnStatus, Mask);
    e.Fixed.Options = (UINT32)pre->Format;
    n = PryRegObjectPath(W, Post->Object ? Post->Object : pre->Object, &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegEmit(&e);
}

// RegNtPostFlushKey: REG_FLUSH_KEY_INFORMATION {Object, ...} (same layout as
// REG_DELETE_KEY_INFORMATION). Key path only.
static VOID PryRegOnFlush(_Inout_ PRY_REG_WORK* W, _In_ PREG_POST_OPERATION_INFORMATION Post, _In_ UINT32 Mask)
{
    PREG_FLUSH_KEY_INFORMATION pre = (PREG_FLUSH_KEY_INFORMATION)Post->PreInformation;
    PRY_REG_EV e;
    UINT32 n;

    PryRegEvInit(&e, W, PRY_TRACE_OP_REG_KEY_FLUSH, Post->ReturnStatus, Mask);
    n = PryRegObjectPath(W, Post->Object ? Post->Object : (pre ? pre->Object : NULL), &e.HdrFlags);
    if (!n) {
        PryRegDrop();
        return;
    }
    e.KeyChars = n;
    PryRegEmit(&e);
}

// ------------------------------------------------------------ callback

// The classes this informer reports. Legacy create and open are reported only while
// no Ex create or open post has arrived in this Enable window.
static BOOLEAN PryRegReportable(_In_ REG_NOTIFY_CLASS Cls)
{
    switch (Cls) {
    case RegNtPostCreateKeyEx:
    case RegNtPostOpenKeyEx:
    case RegNtPostSetValueKey:
    case RegNtPostDeleteValueKey:
    case RegNtPostDeleteKey:
    case RegNtPostQueryValueKey:
    case RegNtPostEnumerateKey:
    case RegNtPostEnumerateValueKey:
    case RegNtPostRenameKey:
    case RegNtPostQueryKey:
    case RegNtPostLoadKey:
    case RegNtPostSaveKey:
    case RegNtPostFlushKey:
        return TRUE;
    default:
        return FALSE;
    }
}

// Tracked-ness first, then the session classes (B2: a session that does not select REG costs
// nothing more), then the token, then the allocation. Untracked callers are the common case.
static VOID PryRegDispatch(_In_ REG_NOTIFY_CLASS Cls, _In_ PVOID Info)
{
    PRY_REG_WORK* W;
    UINT32 mask = 0;

    if (!PryTraceIsTrackedProcess(PsGetCurrentProcess(), &mask) || mask == 0) {
        return;
    }
    mask = PryTraceSessionsWithClass(mask, PRY_TRC_REG);
    if (mask == 0) {
        return;
    }
    if (!PryRegBucketTake()) {
        InterlockedIncrement64(&PryRegDroppedRate);
        return;
    }
    W = (PRY_REG_WORK*)PryAlloc(sizeof(PRY_REG_WORK));
    if (!W) {
        InterlockedIncrement64(&PryRegDroppedAlloc);
        return;
    }
    switch (Cls) {
    case RegNtPostOpenKeyEx:
        PryRegOnOpenCreate(W, (PREG_POST_OPERATION_INFORMATION)Info, FALSE, mask);
        break;
    case RegNtPostCreateKeyEx:
        PryRegOnOpenCreate(W, (PREG_POST_OPERATION_INFORMATION)Info, TRUE, mask);
        break;
    case RegNtPostSetValueKey:
        PryRegOnSetValue(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostDeleteValueKey:
        PryRegOnDeleteValue(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostDeleteKey:
        PryRegOnDeleteKey(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostQueryValueKey:
        PryRegOnQueryValue(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostEnumerateKey:
        PryRegOnEnumKey(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostEnumerateValueKey:
        PryRegOnEnumValue(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostRenameKey:
        PryRegOnRename(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostQueryKey:
        PryRegOnQueryKey(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostLoadKey:
        PryRegOnLoad(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostSaveKey:
        PryRegOnSave(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    case RegNtPostFlushKey:
        PryRegOnFlush(W, (PREG_POST_OPERATION_INFORMATION)Info, mask);
        break;
    default:
        break;
    }
    PryFree(W);
}

// CmRegisterCallbackEx routine. Always STATUS_SUCCESS: the operation is never
// failed or altered, and PostInfo->ReturnStatus is left as the kernel set it.
static NTSTATUS PryRegCallback(_In_ PVOID CallbackContext, _In_opt_ PVOID Argument1, _In_opt_ PVOID Argument2)
{
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;

    UNREFERENCED_PARAMETER(CallbackContext);
    if (!PryTraceActive() || !Argument2) {
        return STATUS_SUCCESS;
    }
    // B2: the class test comes before the in-flight count, so an unreported notification costs
    // no interlocked operation.
    if (!PryRegReportable(cls)) {
        return STATUS_SUCCESS;
    }
    if (!PryRegEnter()) {
        return STATUS_SUCCESS;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&PryRegIrqlSkips);
    } else {
        PryRegDispatch(cls, Argument2);
    }
    PryRegLeave();
    return STATUS_SUCCESS;
}

// ------------------------------------------------------------ informer hooks

static NTSTATUS PryRegInformerEnable(VOID)
{
    static const WCHAR* const kAltitudes[PRY_REG_ALTITUDES_N] = {
        L"370000", L"370001", L"370002", L"370003", L"370004",
        L"370005", L"370006", L"370007", L"370008", L"370009",
    };
    UNICODE_STRING altitude;
    LARGE_INTEGER cookie;
    NTSTATUS st = STATUS_NOT_SUPPORTED;
    UINT32 i;

    if (PryRegEnabled) {
        return STATUS_SUCCESS;      // Trace.c counts references; this is defensive
    }
    if (!PryDriverObject) {
        // CmRegisterCallbackEx needs the driver object. The external-mapper route
        // (PryEntry with NULL, NULL) has none, so the class is refused there.
        PryLog("reg informer: no driver object (mapped route), not enabled");
        return STATUS_NOT_SUPPORTED;
    }
    // L13: an earlier Disable could not unregister, so the old registration and its cookie
    // are still live. A second registration would run both callbacks and overwrite the
    // cookie, so none is made. The unregister is retried once; if it still fails, START
    // reports STATUS_DEVICE_BUSY and nothing changes.
    if (PryRegRegistered) {
        st = CmUnRegisterCallback(PryRegCookie);
        if (!NT_SUCCESS(st)) {
            PryLog("reg informer: previous registration still live, unregister failed st=%x", st);
            return STATUS_DEVICE_BUSY;
        }
        PryRegRegistered = FALSE;
    }
    KeInitializeSpinLock(&PryRegBucketLock);
    PryRegBucketReset();
    RtlZeroMemory(&cookie, sizeof(cookie));

    for (i = 0; i < PRY_REG_ALTITUDES_N; i++) {
        RtlInitUnicodeString(&altitude, kAltitudes[i]);
        st = CmRegisterCallbackEx(PryRegCallback, &altitude, PryDriverObject, NULL, &cookie, NULL);
        if (st != STATUS_FLT_INSTANCE_ALTITUDE_COLLISION) {
            break;
        }
    }
    if (!NT_SUCCESS(st)) {
        PryLog("reg informer: CmRegisterCallbackEx failed st=%x", st);
        return st;
    }
    PryRegCookie = cookie;
    PryRegRegistered = TRUE;
    InterlockedExchange(&PryRegEnabled, 1);
    // Round 5 logging (PASSIVE, once per START of the REG class): the altitude that was taken and the number of
    // collision retries before it (370000 is the first, 370001..370009 the retries).
    PryLog("reg informer: registered at altitude 370000+%u (collision retries %u)", i, i);
    return STATUS_SUCCESS;
}

// B3: the drain is bounded (PRY_REG_DRAIN_BOUND_MS) except on the unload path, where it is not.
// Order: the enable flag goes first, so no callback dispatches from here on; then the drain; then
// the unregister. A drain that times out returns STATUS_TIMEOUT without unregistering: the
// registration and its cookie stay, PryRegEnabled stays 0, and the next Enable unregisters the old
// registration first (L13) before it registers again. The callbacks still in flight find the flag
// clear and return at once, and they touch no state that the registration would free.
static NTSTATUS PryRegInformerDisable(VOID)
{
    LARGE_INTEGER interval;
    NTSTATUS st = STATUS_SUCCESS;
    UINT32 waitedMs = 0;
    BOOLEAN unbounded = PryTraceUnloading();

    InterlockedExchange(&PryRegEnabled, 0);
    interval.QuadPart = -10 * 1000;     // 1 ms, relative
    while (PryRegInFlight != 0) {
        if (unbounded && waitedMs != 0 && (waitedMs % 5000u) == 0) {
            PryLog("reg informer: unload waiting for %ld callback(s) to leave (%u ms)", PryRegInFlight, waitedMs);
        }
        if (!unbounded && waitedMs >= PRY_REG_DRAIN_BOUND_MS) {
            PryLog("reg informer: %ld callback(s) still in flight after %u ms; registration kept",
                   PryRegInFlight, waitedMs);
            return STATUS_TIMEOUT;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        waitedMs++;
    }
    // B3: the epilogue of the last callback to leave may still be running: the same 5 ms tail the
    // Trace shutdown takes (see the Work item paragraph in Trace.c).
    interval.QuadPart = -10 * 1000 * 5;
    KeDelayExecutionThread(KernelMode, FALSE, &interval);

    // L13: the registration is released only when the unregister succeeds. A failure is reported
    // and the next Enable retries it.
    if (PryRegRegistered) {
        st = CmUnRegisterCallback(PryRegCookie);
        if (NT_SUCCESS(st)) {
            PryRegRegistered = FALSE;
            PryLog("reg informer: unregistered");
        } else {
            PryLog("reg informer: CmUnRegisterCallback failed st=%x (registration kept)", st);
        }
    }
    return st;
}

// Events this informer did not report: the rate limit, unresolved names (and
// events without a pre-info), pool exhaustion, and calls above APC_LEVEL.
UINT64 PryRegInformerDroppedCount(VOID)
{
    return (UINT64)PryRegDroppedRate + (UINT64)PryRegDroppedName + (UINT64)PryRegDroppedAlloc +
           (UINT64)PryRegIrqlSkips;
}

static const PRY_TRACE_INFORMER PryRegInformer = {
    PRY_TRC_REG, "reg", PryRegInformerEnable, PryRegInformerDisable, TRUE,
    PryRegInformerDroppedCount, FALSE
};

const PRY_TRACE_INFORMER* PryRegInformerDescriptor(VOID)
{
    return &PryRegInformer;
}
