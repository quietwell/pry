#include "PryDriver.h"

// Request buffer helpers shared across the dispatch TUs. These are the WDM
// equivalents of the WdfRequestRetrieve* calls the handlers were written
// against, and they keep exactly the same contract:
//
//   PryInput  — METHOD_BUFFERED / METHOD_OUT_DIRECT input side. The input
//               always travels in Irp->AssociatedIrp.SystemBuffer.
//   PryOutput — METHOD_BUFFERED output side. Same system buffer (the I/O
//               manager allocates max(in,out) bytes and copies
//               IoStatus.Information bytes back on completion).
//   PryOutMdl — METHOD_OUT_DIRECT output side, via Irp->MdlAddress.
//
// Min is a minimum-size check: a buffer shorter than Min (or absent) is
// refused with STATUS_BUFFER_TOO_SMALL, which is what
// WdfRequestRetrieveInputBuffer/OutputBuffer returned. Min == 0 is the
// zero-length probe dispatch_mem.c's write path relies on: it always
// succeeds and reports the true length, which may be 0 with a NULL buffer.

static NTSTATUS PryRetrieveBuffer(_In_ PRY_REQ Request, _In_ SIZE_T Min, _In_ BOOLEAN Output,
                                  _Out_ PVOID* Buf, _Out_ SIZE_T* Len)
{
    PIO_STACK_LOCATION isl = IoGetCurrentIrpStackLocation(Request);
    PVOID b = Request->AssociatedIrp.SystemBuffer;
    SIZE_T l = Output ? isl->Parameters.DeviceIoControl.OutputBufferLength
                      : isl->Parameters.DeviceIoControl.InputBufferLength;

    if (Min != 0 && (!b || l < Min)) {
        *Buf = NULL;
        *Len = 0;
        return STATUS_BUFFER_TOO_SMALL;
    }
    *Buf = b;
    *Len = b ? l : 0;
    return STATUS_SUCCESS;
}

NTSTATUS PryInput(_In_ PRY_REQ Request, _In_ SIZE_T Min, _Out_ PVOID* Buf, _Out_ SIZE_T* Len)
{
    return PryRetrieveBuffer(Request, Min, FALSE, Buf, Len);
}

NTSTATUS PryOutput(_In_ PRY_REQ Request, _In_ SIZE_T Min, _Out_ PVOID* Buf, _Out_ SIZE_T* Len)
{
    return PryRetrieveBuffer(Request, Min, TRUE, Buf, Len);
}

NTSTATUS PryOutMdl(_In_ PRY_REQ Request, _Out_ PVOID* Sys, _Out_ SIZE_T* Len)
{
    PMDL mdl = Request->MdlAddress;
    PVOID sys;

    *Sys = NULL;
    *Len = 0;
    if (!mdl) {
        // No output MDL on a METHOD_OUT_DIRECT request: the caller passed a
        // zero-length (or absent) output buffer. Same status
        // WdfRequestRetrieveOutputWdmMdl returned for that case.
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    sys = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
    if (!sys) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    *Sys = sys;
    *Len = MmGetMdlByteCount(mdl);
    return STATUS_SUCCESS;
}
