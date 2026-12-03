#include "PryDriver.h"
#include "SysSrc.h"             // proc_trace M7: PrySysCtl* (syscall source IOCTLs)
#include "dispatch_internal.h"
#include "Trace.h"
#include "FsPayload.h"

// dispatch_trace.c — proc_trace M1 IOCTL glue (0x8D0-0x8D6). Buffer handling
// only; the behaviour lives in Trace.c. Every handler sizes its input and
// output through the shared PryInput / PryOutput / PryOutMdl helpers, which
// refuse short buffers with STATUS_BUFFER_TOO_SMALL. The handlers run at
// PASSIVE_LEVEL inside the dispatch lock (Device.c).

// METHOD_BUFFERED request with a fixed-size input and a fixed-size output. The
// input is copied out before the output pointer is returned, because both
// alias the same system buffer.
static NTSTATUS PryTraceInOut(_In_ PRY_REQ Request, _In_ SIZE_T InSize, _Out_writes_bytes_(InSize) PVOID In,
                              _In_ SIZE_T OutSize, _Out_ PVOID* Out)
{
    PVOID inBuf;
    SIZE_T inLen = 0;
    NTSTATUS st = PryInput(Request, InSize, &inBuf, &inLen);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    RtlCopyMemory(In, inBuf, InSize);
    return PryOutput(Request, OutSize, Out, &inLen);
}

SIZE_T PryHandleTraceStart(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_START_IN in;
    PVOID out;
    PPRY_TRACE_START_OUT res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_TRACE_START_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PPRY_TRACE_START_OUT)out;
    st = PryTraceCtlStart(&in, res);
    res->Status = (UINT32)st;
    PryLog("TRACE_START session=%u classes=%x flags=%x lease=%u globs=%u pids=%u -> st=%x adopted=%u",
           in.SessionId, in.ClassMask, in.Flags, in.LeaseMs, in.GlobCount, in.PidCount,
           res->Status, res->AdoptedExisting);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_START_OUT);
}

SIZE_T PryHandleTraceStop(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_STOP_IN in;
    PVOID out;
    PPRY_TRACE_STOP_OUT res;
    UINT32 tracked = 0;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_TRACE_STOP_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PPRY_TRACE_STOP_OUT)out;
    st = PryTraceCtlStop(in.SessionId, in.Flags, &tracked);
    res->Status = (UINT32)st;
    res->TrackedAtStop = tracked;
    PryLog("TRACE_STOP session=%u flags=%x -> st=%x tracked=%u", in.SessionId, in.Flags, st, tracked);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_STOP_OUT);
}

SIZE_T PryHandleTraceHeartbeat(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_HEARTBEAT_IN in;
    PVOID out;
    PPRY_TRACE_HEARTBEAT_OUT res;
    UINT32 remaining = 0;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_TRACE_HEARTBEAT_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PPRY_TRACE_HEARTBEAT_OUT)out;
    st = PryTraceCtlHeartbeat(in.SessionId, in.LeaseMs, &remaining);
    res->Status = (UINT32)st;
    res->RemainingMs = remaining;
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_HEARTBEAT_OUT);
}

SIZE_T PryHandleTraceAddPid(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_ADD_PID_IN in;
    PVOID out;
    PPRY_TRACE_ADD_PID_OUT res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_TRACE_ADD_PID_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PPRY_TRACE_ADD_PID_OUT)out;
    st = PryTraceCtlAddPid(in.SessionId, in.Pid, in.Flags);
    res->Status = (UINT32)st;
    PryLog("TRACE_ADD_PID session=%u pid=%u -> st=%x", in.SessionId, in.Pid, st);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_ADD_PID_OUT);
}

SIZE_T PryHandleTraceStats(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_STATS_IN in;
    PVOID out;
    PPRY_TRACE_STATS_OUT res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_TRACE_STATS_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    if (in.SessionId > PRY_TRACE_MAX_SESSIONS) {
        *Status = STATUS_INVALID_PARAMETER;
        return 0;
    }
    res = (PPRY_TRACE_STATS_OUT)out;
    PryTraceCtlStats(in.SessionId, res);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_STATS_OUT);
}

SIZE_T PryHandleTraceTracked(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_TRACKED_IN in;
    PVOID inBuf, out;
    SIZE_T inLen, outLen = 0;
    UINT32 count = 0;
    NTSTATUS st = PryInput(Request, sizeof(in), &inBuf, &inLen);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    RtlCopyMemory(&in, inBuf, sizeof(in));
    st = PryOutput(Request, sizeof(PRY_TRACE_TRACKED_HDR), &out, &outLen);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    st = PryTraceCtlTracked(in.SessionId, in.Max, out, outLen, &count);
    if (st == STATUS_INVALID_PARAMETER) {
        *Status = st;
        return 0;
    }
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_TRACKED_HDR) + (SIZE_T)count * sizeof(PRY_TRACE_TRACKED_ENTRY);
}

SIZE_T PryHandleTraceRead(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_READ_IN in;
    PVOID inBuf, sys;
    SIZE_T inLen, len = 0, total = 0;
    NTSTATUS st = PryInput(Request, sizeof(in), &inBuf, &inLen);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    RtlCopyMemory(&in, inBuf, sizeof(in));
    if (in.Flags != 0) {
        *Status = STATUS_INVALID_PARAMETER;
        return 0;
    }
    st = PryOutMdl(Request, &sys, &len);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    // B2: short output buffers. Below the header size nothing is written.
    // Between the header and the minimum size only the header is written, with
    // Status and the required size (Reserved, see trace.h). Only at or above the
    // minimum is the read performed.
    if (len < sizeof(PRY_TRACE_READ_HDR)) {
        *Status = STATUS_BUFFER_TOO_SMALL;
        return 0;
    }
    if (len < PRY_TRACE_READ_MIN_OUT) {
        PPRY_TRACE_READ_HDR hdr = (PPRY_TRACE_READ_HDR)sys;
        RtlZeroMemory(hdr, sizeof(*hdr));
        hdr->Status = (UINT32)STATUS_BUFFER_TOO_SMALL;
        hdr->Reserved = PRY_TRACE_READ_MIN_OUT;
        *Status = STATUS_BUFFER_TOO_SMALL;
        return sizeof(*hdr);
    }
    st = PryTraceCtlRead(in.MaxBytes, sys, len, &total);
    *Status = st;
    return NT_SUCCESS(st) ? total : 0;
}

// proc_trace M5 — PAYLOAD_READ (0x8D7, METHOD_OUT_DIRECT): drains the FILE payload
// ring, oldest first. Buffer rules as TRACE_READ (comm/abi/trace.h).
SIZE_T PryHandleTracePayloadRead(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_PAYLOAD_READ_IN in;
    PRY_TRACE_PAYLOAD_READ_HDR hdr;
    PVOID inBuf, sys;
    SIZE_T inLen, len = 0, used = 0;
    NTSTATUS st = PryInput(Request, sizeof(in), &inBuf, &inLen);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    RtlCopyMemory(&in, inBuf, sizeof(in));
    if (in.Flags != 0) {
        *Status = STATUS_INVALID_PARAMETER;
        return 0;
    }
    st = PryOutMdl(Request, &sys, &len);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    if (len < sizeof(PRY_TRACE_PAYLOAD_READ_HDR)) {
        *Status = STATUS_BUFFER_TOO_SMALL;
        return 0;
    }
    if (len < PRY_TRACE_PAYLOAD_READ_MIN_OUT) {
        PPRY_TRACE_PAYLOAD_READ_HDR small = (PPRY_TRACE_PAYLOAD_READ_HDR)sys;
        RtlZeroMemory(small, sizeof(*small));
        small->Status = (UINT32)STATUS_BUFFER_TOO_SMALL;
        small->Reserved = PRY_TRACE_PAYLOAD_READ_MIN_OUT;
        *Status = STATUS_BUFFER_TOO_SMALL;
        return sizeof(*small);
    }
    PryFsPayloadRead(in.MaxBytes, (PUCHAR)sys + sizeof(hdr), len - sizeof(hdr), &hdr, &used);
    RtlCopyMemory(sys, &hdr, sizeof(hdr));
    *Status = STATUS_SUCCESS;
    return sizeof(hdr) + used;
}

// proc_trace M5 — PAYLOAD_CONFIG (0x8D8, METHOD_BUFFERED): per-session capture cap.
SIZE_T PryHandleTracePayloadConfig(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_TRACE_PAYLOAD_CONFIG_IN in;
    PVOID out;
    PPRY_TRACE_PAYLOAD_CONFIG_OUT res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_TRACE_PAYLOAD_CONFIG_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PPRY_TRACE_PAYLOAD_CONFIG_OUT)out;
    st = PryFsPayloadConfigure(in.SessionId, in.CaptureMax, res);
    PryLog("TRACE_PAYLOAD_CONFIG session=%u cap=%u -> st=%x ring=%u", in.SessionId, in.CaptureMax, st,
           res->RingBytes);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_TRACE_PAYLOAD_CONFIG_OUT);
}

// ---- proc_trace M7: syscall source (0x8D9-0x8DE). Behaviour in SysSrcHal.c / SysDecode.c. ----

SIZE_T PryHandleSyscallArm(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_SYS_ARM_IN in;
    PVOID out;
    PRY_SYS_ARM_OUT* res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_SYS_ARM_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PRY_SYS_ARM_OUT*)out;
    st = PrySysCtlArm(&in, res);
    PryLog("SYSCALL_ARM phase=%u session=%u flags=%x -> st=%x reason=%u state=%u stage=%u sub=%u",
           in.Phase, in.SessionId, in.Flags, st, res->Reason, res->State,
           res->Stage & PRY_SYS_STAGE_MASK, res->Stage >> PRY_SYS_SUB_SHIFT);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_SYS_ARM_OUT);
}

SIZE_T PryHandleSyscallDisarm(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_SYS_DISARM_IN in;
    PVOID out;
    PRY_SYS_DISARM_OUT* res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_SYS_DISARM_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PRY_SYS_DISARM_OUT*)out;
    st = PrySysCtlDisarm(&in, res);
    PryLog("SYSCALL_DISARM session=%u -> st=%x reason=%u restored=%u", in.SessionId, st, res->Reason, res->Restored);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_SYS_DISARM_OUT);
}

SIZE_T PryHandleSyscallStats(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_SYS_STATS_IN in;
    PVOID out;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_SYS_STATS_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    PrySysCtlStats((PRY_SYS_STATS_OUT*)out);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_SYS_STATS_OUT);
}

SIZE_T PryHandleSyscallCounters(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_SYS_COUNTERS_IN in;
    PVOID out;
    PRY_SYS_COUNTERS_OUT* res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_SYS_COUNTERS_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PRY_SYS_COUNTERS_OUT*)out;
    st = PrySysCtlCounters(&in, res);
    res->Status = (UINT32)st;
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_SYS_COUNTERS_OUT);
}

// The input (header plus Count entries) is copied to pool before the 16-byte output is written, because
// both alias the same system buffer.
SIZE_T PryHandleSyscallConfig(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_SYS_CONFIG_IN* in;
    PVOID inBuf = NULL;
    PVOID out = NULL;
    PRY_SYS_CONFIG_OUT* res;
    SIZE_T inLen = 0;
    NTSTATUS st;

    st = PryInput(Request, sizeof(UINT32) * 2, &inBuf, &inLen);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    if (inLen < sizeof(UINT32) * 2 ||
        ((PRY_SYS_CONFIG_IN*)inBuf)->Count > PRY_SYS_CFG_MAX ||
        inLen < sizeof(UINT32) * 2 + ((PRY_SYS_CONFIG_IN*)inBuf)->Count * sizeof(PRY_SYS_CONFIG_ENTRY)) {
        *Status = STATUS_INVALID_PARAMETER;   // a short entry list must not be read as zero entries
        return 0;
    }
    in = (PRY_SYS_CONFIG_IN*)PryAlloc(sizeof(PRY_SYS_CONFIG_IN));
    if (in == NULL) {
        *Status = STATUS_INSUFFICIENT_RESOURCES;
        return 0;
    }
    RtlZeroMemory(in, sizeof(PRY_SYS_CONFIG_IN));
    RtlCopyMemory(in, inBuf, sizeof(UINT32) * 2 + ((PRY_SYS_CONFIG_IN*)inBuf)->Count * sizeof(PRY_SYS_CONFIG_ENTRY));
    st = PryOutput(Request, sizeof(PRY_SYS_CONFIG_OUT), &out, &inLen);
    if (!NT_SUCCESS(st)) {
        PryFree(in);
        *Status = st;
        return 0;
    }
    res = (PRY_SYS_CONFIG_OUT*)out;
    st = PrySysCtlConfig(in, res);
    res->Status = (UINT32)st;
    PryLog("SYSCALL_CONFIG count=%u flags=%x -> st=%x applied=%u store=%u", in->Count, in->Flags, st, res->Applied, res->PolicyStore);
    PryFree(in);
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_SYS_CONFIG_OUT);
}

SIZE_T PryHandleSyscallSsnMap(_In_ PRY_REQ Request, _Out_ NTSTATUS* Status)
{
    PRY_SYS_SSNMAP_IN in;
    PVOID out;
    PRY_SYS_SSNMAP_OUT* res;
    NTSTATUS st = PryTraceInOut(Request, sizeof(in), &in, sizeof(PRY_SYS_SSNMAP_OUT), &out);
    if (!NT_SUCCESS(st)) {
        *Status = st;
        return 0;
    }
    res = (PRY_SYS_SSNMAP_OUT*)out;
    st = PrySysCtlSsnMap(&in, res);
    res->Status = (UINT32)st;
    *Status = STATUS_SUCCESS;
    return sizeof(PRY_SYS_SSNMAP_OUT);
}
