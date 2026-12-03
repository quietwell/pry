// driver/src/FsPayload.c — proc_trace M5: payload ring for FILE write capture.
// Contract and layout: FsPayload.h, comm/abi/trace.h (PRY_TRACE_PAYLOAD_*).
//
// Ring invariants (all under PryFsp.Mutex):
//   * Virtual positions HeadV (write) and TailV (read) only grow. The physical
//     offset is V % Bytes. HeadV - TailV <= Bytes.
//   * A record never straddles the end of the buffer. When fewer than
//     PRY_FSP_HDR bytes remain, the writer skips them without writing; the reader
//     skips the same bytes. When the record fits in what remains but not at the
//     end, the writer writes a filler record (PRY_TRACE_PAYLOAD_F_FILLER) over the
//     remainder. Both forms are skipped by READ and never returned.
//   * Full ring: the new record is refused and counted. Nothing is overwritten,
//     so an accepted payload is never lost before it is read.
//   * A user-mode copy that faults turns the reserved record into a filler, so
//     the reader skips it.
//
// IRQL: Append runs in the FILE pre-operation callback (PASSIVE or APC_LEVEL);
// Configure, Read, Shutdown and SetEnabled run at PASSIVE_LEVEL. KMUTEX waits are
// legal at both levels, and a page fault on a user buffer is legal only at PASSIVE
// (Append enforces that).

#include "FsPayload.h"

#define PRY_FSP_RING_BYTES  (16u * 1024u * 1024u)
#define PRY_FSP_HDR         ((UINT32)sizeof(PRY_TRACE_PAYLOAD_REC))
#define PRY_FSP_ALIGN8(x)   (((x) + 7u) & ~7u)

C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_REC) == 32);
C_ASSERT(sizeof(PRY_TRACE_PAYLOAD_READ_HDR) == 56);
C_ASSERT(PRY_FSP_RING_BYTES % 8u == 0);
C_ASSERT(PRY_FSP_RING_BYTES >= 2u * PRY_TRACE_PAYLOAD_REC_MAX);

typedef struct _PRY_FSP_STATE {
    KMUTEX Mutex;
    PUCHAR Buf;                         // NULL = no ring
    UINT32 Bytes;                       // ring capacity (0 when Buf is NULL)
    UINT64 HeadV;
    UINT64 TailV;
    UINT64 NextId;                      // last id issued
    UINT64 Dropped;                     // refused captures (ring full, no ring, copy fault)
    UINT64 DroppedBytes;
    BOOLEAN Enabled;                    // FILE class held by a session
    volatile LONG64 Skipped;            // captures the callback could not make (interlocked)
    volatile LONG Cap[PRY_TRACE_MAX_SESSIONS];   // per-slot cap, bytes per event (interlocked writes)
} PRY_FSP_STATE;

static PRY_FSP_STATE PryFsp;

VOID PryFsPayloadInit(VOID)
{
    KeInitializeMutex(&PryFsp.Mutex, 0);
}

static __forceinline UINT32 PryFspPhys(_In_ UINT64 V)
{
    return (UINT32)(V % (UINT64)PryFsp.Bytes);
}

// Reserves Size bytes at the write position. Mutex held. Returns the physical
// offset (0 after a wrap), or -1 when the record does not fit (nothing changed
// except a skipped or filled tail, which both sides account for in HeadV).
static LONG PryFspReserve(_In_ UINT32 Size)
{
    UINT32 off, remain;
    UINT64 used;

    if (Size > PryFsp.Bytes || Size < PRY_FSP_HDR) {
        return -1;
    }
    off = PryFspPhys(PryFsp.HeadV);
    remain = PryFsp.Bytes - off;
    used = PryFsp.HeadV - PryFsp.TailV;

    if (remain < PRY_FSP_HDR) {
        // too small for a header: skipped without a filler, on both sides
        if (used + remain + Size > PryFsp.Bytes) {
            return -1;
        }
        PryFsp.HeadV += remain;
        return 0;
    }
    if (remain < Size) {
        PRY_TRACE_PAYLOAD_REC* f;
        if (used + remain + Size > PryFsp.Bytes) {
            return -1;
        }
        f = (PRY_TRACE_PAYLOAD_REC*)(PryFsp.Buf + off);
        f->Size = remain;
        f->Length = 0;
        f->PayloadId = 0;
        f->Pid = 0;
        f->Flags = PRY_TRACE_PAYLOAD_F_FILLER;
        f->Offset = 0;
        PryFsp.HeadV += remain;
        return 0;
    }
    if (used + Size > PryFsp.Bytes) {
        return -1;
    }
    return (LONG)off;
}

// C1: Src is kernel memory. The caller stages user-mode bytes (probe and copy at PASSIVE, before
// this call), so the mutex is never held across a user-mode access.
NTSTATUS PryFsPayloadAppend(_In_reads_bytes_(Length) const VOID* Src, _In_ UINT32 Length,
                            _In_ UINT32 Pid, _In_ UINT64 Offset, _In_ UINT32 RecFlags, _Out_ PUINT64 IdOut)
{
    NTSTATUS st = STATUS_SUCCESS;
    LONG off;
    UINT32 size;
    PRY_TRACE_PAYLOAD_REC* hdr;

    *IdOut = 0;
    if (Length == 0 || Length > PRY_TRACE_FILE_PAYLOAD_MAX || !Src) {
        return STATUS_INVALID_PARAMETER;
    }

    KeWaitForSingleObject(&PryFsp.Mutex, Executive, KernelMode, FALSE, NULL);
    if (!PryFsp.Buf) {
        PryFsp.Dropped++;
        PryFsp.DroppedBytes += Length;
        st = STATUS_DEVICE_NOT_READY;
        goto out;
    }
    size = PRY_FSP_ALIGN8(PRY_FSP_HDR + Length);
    off = PryFspReserve(size);
    if (off < 0) {
        PryFsp.Dropped++;
        PryFsp.DroppedBytes += Length;
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    hdr = (PRY_TRACE_PAYLOAD_REC*)(PryFsp.Buf + off);
    hdr->Size = size;
    hdr->Length = Length;
    hdr->PayloadId = ++PryFsp.NextId;
    hdr->Pid = Pid;
    hdr->Flags = RecFlags;
    hdr->Offset = Offset;
    if (size > PRY_FSP_HDR + Length) {
        RtlZeroMemory(PryFsp.Buf + off + PRY_FSP_HDR + Length, size - PRY_FSP_HDR - Length);
    }
    RtlCopyMemory(PryFsp.Buf + off + PRY_FSP_HDR, Src, Length);
    PryFsp.HeadV += size;
    *IdOut = hdr->PayloadId;

out:
    KeReleaseMutex(&PryFsp.Mutex, FALSE);
    return st;
}

VOID PryFsPayloadNoteSkipped(VOID)
{
    InterlockedIncrement64(&PryFsp.Skipped);
}

VOID PryFsPayloadSetEnabled(_In_ BOOLEAN Enabled)
{
    UINT32 i;

    KeWaitForSingleObject(&PryFsp.Mutex, Executive, KernelMode, FALSE, NULL);
    PryFsp.Enabled = Enabled;
    if (!Enabled) {
        // C3: the FILE class is off. Payloads still pending belong to the capture window that wrote
        // them and are discarded (their bytes are counted in DroppedBytes; the record count is not
        // tracked on this path), and every per-slot cap is cleared so no stale cap reaches a later
        // window. CONFIG sets the caps again for the next FILE session.
        if (PryFsp.Buf && PryFsp.HeadV > PryFsp.TailV) {
            PryFsp.DroppedBytes += PryFsp.HeadV - PryFsp.TailV;
            PryFsp.TailV = PryFsp.HeadV;
        }
        for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
            InterlockedExchange((volatile LONG*)&PryFsp.Cap[i], 0);
        }
    }
    KeReleaseMutex(&PryFsp.Mutex, FALSE);
}

UINT32 PryFsPayloadCapForMask(_In_ UINT32 SessionMask)
{
    UINT32 i, best = 0;

    for (i = 0; i < PRY_TRACE_MAX_SESSIONS; i++) {
        if (SessionMask & (1u << i)) {
            UINT32 v = (UINT32)PryFsp.Cap[i];
            if (v > best) {
                best = v;
            }
        }
    }
    return best;
}

NTSTATUS PryFsPayloadConfigure(_In_ UINT32 SessionId, _In_ UINT32 CaptureMax, _Out_ PRY_TRACE_PAYLOAD_CONFIG_OUT* Out)
{
    BOOLEAN need = FALSE, ok;
    PUCHAR fresh = NULL;

    RtlZeroMemory(Out, sizeof(*Out));
    if (SessionId < 1 || SessionId > PRY_TRACE_MAX_SESSIONS || CaptureMax > PRY_TRACE_FILE_PAYLOAD_MAX) {
        Out->Status = (UINT32)STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    // The ring is allocated outside the mutex (PASSIVE, may page). Only the install is inside it.
    if (CaptureMax) {
        KeWaitForSingleObject(&PryFsp.Mutex, Executive, KernelMode, FALSE, NULL);
        need = (PryFsp.Buf == NULL);
        KeReleaseMutex(&PryFsp.Mutex, FALSE);
        if (need) {
            fresh = (PUCHAR)PryAlloc(PRY_FSP_RING_BYTES);
            if (!fresh) {
                Out->Status = (UINT32)STATUS_INSUFFICIENT_RESOURCES;
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }
    }

    // C1-b: the enabled check, the ring install and the cap set are ONE mutex section. A FILE disable
    // that ran since the allocation makes CONFIG refuse, and the new ring is freed, so no ring or cap
    // outlives the class. CONFIG follows FILE START: with no FILE session (no ring) it is refused.
    // CaptureMax 0 always succeeds (it only clears the cap).
    KeWaitForSingleObject(&PryFsp.Mutex, Executive, KernelMode, FALSE, NULL);
    ok = (CaptureMax == 0) || (PryFsp.Enabled && (PryFsp.Buf != NULL || fresh != NULL));
    if (ok && CaptureMax && PryFsp.Buf == NULL) {
        PryFsp.Buf = fresh;
        PryFsp.Bytes = PRY_FSP_RING_BYTES;
        PryFsp.HeadV = 0;
        PryFsp.TailV = 0;
        fresh = NULL;           // installed: not freed below
    }
    if (ok) {
        InterlockedExchange((volatile LONG*)&PryFsp.Cap[SessionId - 1], (LONG)CaptureMax);
    }
    Out->RingBytes = PryFsp.Buf ? PryFsp.Bytes : 0;
    KeReleaseMutex(&PryFsp.Mutex, FALSE);
    PryFree(fresh);             // NULL when installed above; otherwise the unused allocation
    if (!ok) {
        Out->Status = (UINT32)STATUS_DEVICE_NOT_READY;
        return STATUS_DEVICE_NOT_READY;
    }
    Out->Status = (UINT32)STATUS_SUCCESS;
    Out->CaptureMaxEffective = CaptureMax;
    return STATUS_SUCCESS;
}

VOID PryFsPayloadRead(_In_ UINT32 MaxBytes, _Out_writes_bytes_(Cap) PUCHAR Out, _In_ SIZE_T Cap,
                      _Out_ PRY_TRACE_PAYLOAD_READ_HDR* Hdr, _Out_ PSIZE_T Used)
{
    SIZE_T limit;
    SIZE_T done = 0;
    UINT32 count = 0;
    UINT64 lastId = 0;
    PUCHAR freeBuf = NULL;
    UINT32 corruptAt = 0;
    BOOLEAN corruptHit = FALSE;

    // C3: a MaxBytes below one maximal record would return nothing for a record that is pending;
    // it is raised to PRY_TRACE_PAYLOAD_REC_MAX (documented in trace.h), as TRACE_READ does.
    if (MaxBytes != 0 && MaxBytes < PRY_TRACE_PAYLOAD_REC_MAX) {
        MaxBytes = PRY_TRACE_PAYLOAD_REC_MAX;
    }
    limit = (MaxBytes != 0 && (SIZE_T)MaxBytes < Cap) ? (SIZE_T)MaxBytes : Cap;

    RtlZeroMemory(Hdr, sizeof(*Hdr));
    *Used = 0;
    Hdr->Status = (UINT32)STATUS_SUCCESS;

    KeWaitForSingleObject(&PryFsp.Mutex, Executive, KernelMode, FALSE, NULL);
    while (PryFsp.Buf && PryFsp.TailV < PryFsp.HeadV) {
        UINT32 off = PryFspPhys(PryFsp.TailV);
        UINT32 remain = PryFsp.Bytes - off;
        PRY_TRACE_PAYLOAD_REC* h;
        UINT32 size;

        if (remain < PRY_FSP_HDR) {
            PryFsp.TailV += remain;
            continue;
        }
        h = (PRY_TRACE_PAYLOAD_REC*)(PryFsp.Buf + off);
        size = h->Size;
        if (h->Flags & PRY_TRACE_PAYLOAD_F_FILLER) {
            if (size < PRY_FSP_HDR || size > remain || (size & 7u)) {
                goto corrupt;
            }
            PryFsp.TailV += size;
            continue;
        }
        if (size < PRY_FSP_HDR || size > remain || (size & 7u) || h->Length > PRY_TRACE_FILE_PAYLOAD_MAX ||
            size != PRY_FSP_ALIGN8(PRY_FSP_HDR + h->Length)) {
            goto corrupt;
        }
        if (done + size > limit) {
            break;
        }
        RtlCopyMemory(Out + done, h, size);
        done += size;
        count++;
        lastId = h->PayloadId;
        PryFsp.TailV += size;
        continue;

    corrupt:
        // a damaged record: discard everything pending and count it as one loss
        corruptAt = off;                // C3: logged after the mutex is released
        corruptHit = TRUE;
        PryFsp.Dropped++;
        PryFsp.DroppedBytes += PryFsp.HeadV - PryFsp.TailV;
        PryFsp.TailV = PryFsp.HeadV;
        break;
    }

    Hdr->Count = count;
    Hdr->Bytes = (UINT32)done;
    Hdr->LastPayloadId = lastId;
    Hdr->DroppedPayloads = PryFsp.Dropped + (UINT64)PryFsp.Skipped;
    Hdr->DroppedBytes = PryFsp.DroppedBytes;
    Hdr->RingCapacityBytes = PryFsp.Bytes;
    Hdr->RingUsedBytes = PryFsp.Buf ? (PryFsp.HeadV - PryFsp.TailV) : 0;
    *Used = done;

    // the last read after the FILE class ended frees the ring
    if (PryFsp.Buf && !PryFsp.Enabled && PryFsp.TailV == PryFsp.HeadV) {
        freeBuf = PryFsp.Buf;
        PryFsp.Buf = NULL;
        PryFsp.Bytes = 0;
        PryFsp.HeadV = 0;
        PryFsp.TailV = 0;
        Hdr->RingCapacityBytes = 0;
        Hdr->RingUsedBytes = 0;
    }
    KeReleaseMutex(&PryFsp.Mutex, FALSE);
    if (corruptHit) {
        PryLog("TRACE payload ring: corrupt record at %x, resetting", corruptAt);
    }
    PryFree(freeBuf);
}

VOID PryFsPayloadShutdown(VOID)
{
    PUCHAR buf;

    KeWaitForSingleObject(&PryFsp.Mutex, Executive, KernelMode, FALSE, NULL);
    buf = PryFsp.Buf;
    PryFsp.Buf = NULL;
    PryFsp.Bytes = 0;
    PryFsp.HeadV = 0;
    PryFsp.TailV = 0;
    PryFsp.Enabled = FALSE;
    KeReleaseMutex(&PryFsp.Mutex, FALSE);
    PryFree(buf);
}
