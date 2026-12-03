/*
 * driver/src/FsPayload.h — proc_trace M5: payload ring for FILE write capture.
 *
 * The ring is separate from the event ring (Trace.c). It is FIFO: the FILE
 * informer appends one record per captured write (from the pre-operation
 * callback), and PAYLOAD_READ returns the oldest records first and removes them.
 * Lock: one KMUTEX (PASSIVE / APC_LEVEL waits only). Append and read are the only
 * users, and both hold it for the copy. The ring is allocated by PAYLOAD_CONFIG
 * (PASSIVE) and freed by the last read after the FILE class is disabled, or by
 * PryFsPayloadShutdown at unload.
 *
 * Wire layout: comm/abi/trace.h (PRY_TRACE_PAYLOAD_*).
 */

#ifndef PRY_FS_PAYLOAD_H
#define PRY_FS_PAYLOAD_H

#include "PryDriver.h"

// PASSIVE_LEVEL, PryTraceInit: sets up the mutex. No allocation.
VOID PryFsPayloadInit(VOID);

// PASSIVE_LEVEL, PryTraceShutdown after the FILE informer is disabled: frees the ring.
VOID PryFsPayloadShutdown(VOID);

// PASSIVE_LEVEL, PAYLOAD_CONFIG: sets the per-event capture cap of session slot
// SessionId (1..PRY_TRACE_MAX_SESSIONS). CaptureMax 0 turns capture off for the
// slot; a non-zero value allocates the ring on first use. Writes Out.
NTSTATUS PryFsPayloadConfigure(_In_ UINT32 SessionId, _In_ UINT32 CaptureMax,
                               _Out_ PRY_TRACE_PAYLOAD_CONFIG_OUT* Out);

// Largest per-event cap among the sessions in SessionMask. Lock-free read. IRQL <= DISPATCH.
UINT32 PryFsPayloadCapForMask(_In_ UINT32 SessionMask);

// Appends one record: Length bytes from Src (the first Length bytes of the write). Src is KERNEL
// memory. C1: user-mode bytes (fast-I/O and neither-I/O buffers) are probed and copied into a
// staging buffer by the caller at PASSIVE_LEVEL, before this call, so the payload mutex is never
// held across a user-mode access. On success *IdOut receives the payload id (monotonic, starts
// at 1). A refusal (no ring, ring full) is counted in the read header and returns an error status.
// IRQL <= APC_LEVEL.
NTSTATUS PryFsPayloadAppend(_In_reads_bytes_(Length) const VOID* Src, _In_ UINT32 Length,
                            _In_ UINT32 Pid, _In_ UINT64 Offset, _In_ UINT32 RecFlags, _Out_ PUINT64 IdOut);

// Counts a capture the callback wanted but could not make (no buffer address, or
// a user-mode buffer above PASSIVE_LEVEL). Lock-free. IRQL <= DISPATCH.
VOID PryFsPayloadNoteSkipped(VOID);

// FILE class state. Enabled: a FILE session holds the informer. Disabled: the ring
// may be freed by the read that empties it.
VOID PryFsPayloadSetEnabled(_In_ BOOLEAN Enabled);

// PASSIVE_LEVEL, PAYLOAD_READ. Fills Hdr and writes the records (oldest first) into
// Out, up to Cap bytes or MaxBytes (0 = Cap). Removes what it returned. Frees the
// ring when it is empty and the FILE class is disabled. Hdr.Status is set to
// STATUS_SUCCESS; the caller decides the buffer-size status before calling.
VOID PryFsPayloadRead(_In_ UINT32 MaxBytes, _Out_writes_bytes_(Cap) PUCHAR Out, _In_ SIZE_T Cap,
                      _Out_ PRY_TRACE_PAYLOAD_READ_HDR* Hdr, _Out_ PSIZE_T Used);

#endif // PRY_FS_PAYLOAD_H
