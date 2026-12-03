// pry_comm trace: agent-side wrappers for the proc_trace M1 IOCTLs (ABI 18,
// function codes 0x8D0-0x8D6). Wire layout and semantics: comm/abi/trace.h and
// docs/plans/2026-12-01-proc-trace-contracts.md section 1. Split from the core
// TUs like pry_comm_notify.cpp; the driver side is not part of this file.
//
// Error mapping (shared with the other wrappers): an IOCTL failure leaves the
// Fail() text ("<op> DeviceIoControl gle=... nt=..."); a non-success NTSTATUS in
// the reply goes through FailNt("<op>", status) ("<op> nt=0x..."). Typed
// out-structs are copied out whenever the IOCTL completed, so callers can read
// Status even on the failure path.
#include "pry_comm_internal.hpp"
#include "pry_comm_limits.h"

#include <cstdint>
#include <cstring>
#include <vector>

namespace pry {

namespace {

// NTSTATUS values the trace reply can carry that comm treats specially.
constexpr UINT32 kTraceStatusBufferTooSmall = 0xC0000023u;  // STATUS_BUFFER_TOO_SMALL

// TRACKED replies are bounded: the driver table holds a few thousand entries.
constexpr UINT32 kTraceTrackedMaxEntries = 4096;

// STATS reply capacity. The driver's TRACE_STATS handler refuses an output buffer smaller than
// sizeof(PRY_TRACE_STATS_OUT) with STATUS_BUFFER_TOO_SMALL (312 bytes in ABI 19), so the buffer is the shared
// limit from pry_comm_limits.h. The 256-byte buffer this replaces made every STATS call fail on the round-3 driver.
constexpr ULONG kTraceStatsReplyCap = static_cast<ULONG>(pry::kTraceStatsReplyBytes);
static_assert(kTraceStatsReplyCap >= sizeof(PRY_TRACE_STATS_OUT),
              "TRACE_STATS reply buffer is smaller than PRY_TRACE_STATS_OUT (the driver refuses it)");

// Raw reply of the last TraceStats call on this thread (see TraceLastStatsReply).
thread_local std::vector<std::uint8_t> g_lastStatsReply;

} // namespace

bool Driver::TraceStart(const PRY_TRACE_START_IN& in, PRY_TRACE_START_OUT* out)
{
    PRY_TRACE_START_OUT scratch{};
    if (!Call(PRY_IOCTL_TRACE_START, const_cast<PRY_TRACE_START_IN*>(&in), sizeof(in),
              &scratch, sizeof(scratch), nullptr)) {
        return false;
    }
    if (out) *out = scratch;
    if (scratch.Status != 0) {
        return FailNt("TRACE_START", scratch.Status);
    }
    return true;
}

bool Driver::TraceStop(UINT32 sessionId, UINT32 flags, PRY_TRACE_STOP_OUT* out)
{
    PRY_TRACE_STOP_IN in{sessionId, flags};
    PRY_TRACE_STOP_OUT scratch{};
    if (!Call(PRY_IOCTL_TRACE_STOP, &in, sizeof(in), &scratch, sizeof(scratch), nullptr)) {
        return false;
    }
    if (out) *out = scratch;
    if (scratch.Status != 0) {
        return FailNt("TRACE_STOP", scratch.Status);
    }
    return true;
}

bool Driver::TraceHeartbeat(UINT32 sessionId, UINT32 leaseMs, PRY_TRACE_HEARTBEAT_OUT* out)
{
    PRY_TRACE_HEARTBEAT_IN in{sessionId, leaseMs};
    PRY_TRACE_HEARTBEAT_OUT scratch{};
    if (!Call(PRY_IOCTL_TRACE_HEARTBEAT, &in, sizeof(in), &scratch, sizeof(scratch), nullptr)) {
        return false;
    }
    if (out) *out = scratch;
    if (scratch.Status != 0) {
        return FailNt("TRACE_HEARTBEAT", scratch.Status);
    }
    return true;
}

bool Driver::TraceRead(UINT32 maxBytes, void* buf, size_t bufBytes,
                       PRY_TRACE_READ_HDR* hdr, ULONG* bytesReturned)
{
    // The driver refuses smaller output buffers outright (it cannot hold the
    // largest record); refuse them here too, before any IOCTL is issued.
    if (!buf || bufBytes < PRY_TRACE_READ_MIN_OUT || bufBytes > 0x7FFFFFFFu) {
        ErrSlot() = "TRACE_READ: output buffer below PRY_TRACE_READ_MIN_OUT (" +
                    std::to_string(PRY_TRACE_READ_MIN_OUT) + " bytes)";
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return false;
    }
    PRY_TRACE_READ_IN in{maxBytes, 0};
    ULONG ret = 0;
    if (!Call(PRY_IOCTL_TRACE_READ, &in, sizeof(in), buf, (ULONG)bufBytes, &ret)) {
        return false;
    }
    PRY_TRACE_READ_HDR h{};
    std::memcpy(&h, buf, sizeof(h));
    if (hdr) *hdr = h;
    if (bytesReturned) *bytesReturned = ret;
    if (h.Status != 0) {
        // On STATUS_BUFFER_TOO_SMALL the driver writes only the header and puts
        // the required size in Reserved; the text makes that visible to callers.
        if (h.Status == kTraceStatusBufferTooSmall) {
            ErrSlot() = "TRACE_READ: buffer too small, required " + std::to_string(h.Reserved) +
                        " bytes";
        }
        return FailNt("TRACE_READ", h.Status);
    }
    // Records follow the header; the byte count the driver returned must cover them.
    if ((unsigned long long)sizeof(h) + h.Bytes > ret) {
        ErrSlot() = "TRACE_READ: malformed reply (bytes=" + std::to_string(h.Bytes) +
                    " returned=" + std::to_string((unsigned long)ret) +
                    ") - driver/agent ABI drift?";
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

bool Driver::TracePayloadRead(UINT32 maxBytes, void* buf, size_t bufBytes,
                              PRY_TRACE_PAYLOAD_READ_HDR* hdr, ULONG* bytesReturned)
{
    if (!buf || bufBytes < PRY_TRACE_PAYLOAD_READ_MIN_OUT || bufBytes > 0x7FFFFFFFu) {
        ErrSlot() = "TRACE_PAYLOAD_READ: output buffer below PRY_TRACE_PAYLOAD_READ_MIN_OUT (" +
                    std::to_string(PRY_TRACE_PAYLOAD_READ_MIN_OUT) + " bytes)";
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return false;
    }
    PRY_TRACE_PAYLOAD_READ_IN in{maxBytes, 0};
    ULONG ret = 0;
    if (!Call(PRY_IOCTL_TRACE_PAYLOAD_READ, &in, sizeof(in), buf, (ULONG)bufBytes, &ret)) {
        return false;
    }
    PRY_TRACE_PAYLOAD_READ_HDR h{};
    std::memcpy(&h, buf, sizeof(h));
    if (hdr) *hdr = h;
    if (bytesReturned) *bytesReturned = ret;
    if (h.Status != 0) {
        if (h.Status == kTraceStatusBufferTooSmall) {
            ErrSlot() = "TRACE_PAYLOAD_READ: buffer too small, required " + std::to_string(h.Reserved) +
                        " bytes";
        }
        return FailNt("TRACE_PAYLOAD_READ", h.Status);
    }
    if ((unsigned long long)sizeof(h) + h.Bytes > ret) {
        ErrSlot() = "TRACE_PAYLOAD_READ: malformed reply (bytes=" + std::to_string(h.Bytes) +
                    " returned=" + std::to_string((unsigned long)ret) + ") - driver/agent ABI drift?";
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

bool Driver::TracePayloadConfig(UINT32 sessionId, UINT32 captureMax, PRY_TRACE_PAYLOAD_CONFIG_OUT* out)
{
    PRY_TRACE_PAYLOAD_CONFIG_IN in{sessionId, captureMax};
    PRY_TRACE_PAYLOAD_CONFIG_OUT o{};
    ULONG ret = 0;
    const bool ok = Call(PRY_IOCTL_TRACE_PAYLOAD_CONFIG, &in, sizeof(in), &o, sizeof(o), &ret);
    if (out) *out = o;
    if (!ok) return false;
    if (o.Status != 0) return FailNt("TRACE_PAYLOAD_CONFIG", o.Status);
    return true;
}

bool Driver::TraceStats(UINT32 sessionId, PRY_TRACE_STATS_OUT* out)
{
    // A newer driver appends a capability tail after PRY_TRACE_STATS_OUT's fields,
    // so the reply can be longer than the struct. Read into a wider buffer, keep the
    // whole reply for TraceLastStatsReply() (the agent reads the tail by offset), and
    // fill *out from its leading bytes. An older driver's 208-byte reply fills *out as before.
    PRY_TRACE_STATS_IN in{sessionId};
    std::uint8_t reply[kTraceStatsReplyCap] = {};
    ULONG ret = 0;
    g_lastStatsReply.clear();
    if (!Call(PRY_IOCTL_TRACE_STATS, &in, sizeof(in), reply, sizeof(reply), &ret)) {
        return false;
    }
    if (ret > sizeof(reply)) ret = sizeof(reply);
    g_lastStatsReply.assign(reply, reply + ret);
    PRY_TRACE_STATS_OUT scratch{};
    std::memcpy(&scratch, reply, ret < sizeof(scratch) ? ret : sizeof(scratch));
    if (out) *out = scratch;
    if (scratch.Status != 0) {
        return FailNt("TRACE_STATS", scratch.Status);
    }
    return true;
}

bool TraceLastStatsReply(std::vector<std::uint8_t>* out)
{
    if (g_lastStatsReply.empty()) return false;
    if (out) *out = g_lastStatsReply;
    return true;
}

bool Driver::TraceAddPid(UINT32 sessionId, UINT32 pid, UINT32 flags, PRY_TRACE_ADD_PID_OUT* out)
{
    PRY_TRACE_ADD_PID_IN in{sessionId, pid, flags};
    PRY_TRACE_ADD_PID_OUT scratch{};
    if (!Call(PRY_IOCTL_TRACE_ADD_PID, &in, sizeof(in), &scratch, sizeof(scratch), nullptr)) {
        return false;
    }
    if (out) *out = scratch;
    if (scratch.Status != 0) {
        return FailNt("TRACE_ADD_PID", scratch.Status);
    }
    return true;
}

bool Driver::TraceTracked(UINT32 sessionId, UINT32 max, std::vector<PRY_TRACE_TRACKED_ENTRY>& out,
                          bool* more)
{
    out.clear();
    if (more) *more = false;
    const UINT32 cap = max < kTraceTrackedMaxEntries ? max : kTraceTrackedMaxEntries;
    PRY_TRACE_TRACKED_IN in{sessionId, cap};
    std::vector<BYTE> buf(sizeof(PRY_TRACE_TRACKED_HDR) +
                          (size_t)cap * sizeof(PRY_TRACE_TRACKED_ENTRY), 0);
    ULONG ret = 0;
    if (!Call(PRY_IOCTL_TRACE_TRACKED, &in, sizeof(in), buf.data(), (ULONG)buf.size(), &ret)) {
        return false;
    }
    PRY_TRACE_TRACKED_HDR hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    if (hdr.Status != 0 && hdr.Status != PRY_STATUS_BUFFER_OVERFLOW) {
        return FailNt("TRACE_TRACKED", hdr.Status);
    }
    if (hdr.Status == PRY_STATUS_BUFFER_OVERFLOW && more) *more = true;
    if (!ReplyRowsFit(ret, buf.size(), sizeof(hdr), sizeof(PRY_TRACE_TRACKED_ENTRY), hdr.Count)) {
        ErrSlot() = "TRACE_TRACKED: malformed reply (count=" + std::to_string(hdr.Count) +
                    " returned=" + std::to_string((unsigned long)ret) + ") - driver/agent ABI drift?";
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    out.resize(hdr.Count);
    if (hdr.Count) {
        std::memcpy(out.data(), buf.data() + sizeof(hdr),
                    (size_t)hdr.Count * sizeof(PRY_TRACE_TRACKED_ENTRY));
    }
    return true;
}


// ---- proc_trace M7: syscall tier. The IOCTL result is passed through: a refusal is a completed
// IOCTL with the reply's Status / Reason set, so the caller can tell it from a transport failure.

bool Driver::TraceSyscallArm(const PRY_SYS_ARM_IN& in, PRY_SYS_ARM_OUT* out)
{
    PRY_SYS_ARM_OUT scratch{};
    const bool ok = Call(PRY_IOCTL_TRACE_SYSCALL_ARM, const_cast<PRY_SYS_ARM_IN*>(&in), sizeof(in), &scratch,
                         sizeof(scratch), nullptr);
    if (out) *out = scratch;
    return ok;
}

bool Driver::TraceSyscallDisarm(const PRY_SYS_DISARM_IN& in, PRY_SYS_DISARM_OUT* out)
{
    PRY_SYS_DISARM_OUT scratch{};
    const bool ok = Call(PRY_IOCTL_TRACE_SYSCALL_DISARM, const_cast<PRY_SYS_DISARM_IN*>(&in), sizeof(in), &scratch,
                         sizeof(scratch), nullptr);
    if (out) *out = scratch;
    return ok;
}

bool Driver::TraceSyscallStats(PRY_SYS_STATS_OUT* out)
{
    PRY_SYS_STATS_IN in{};
    PRY_SYS_STATS_OUT scratch{};
    const bool ok = Call(PRY_IOCTL_TRACE_SYSCALL_STATS, &in, sizeof(in), &scratch, sizeof(scratch), nullptr);
    if (out) *out = scratch;
    return ok;
}

bool Driver::TraceSyscallCounters(const PRY_SYS_COUNTERS_IN& in, PRY_SYS_COUNTERS_OUT* out)
{
    PRY_SYS_COUNTERS_OUT scratch{};
    const bool ok = Call(PRY_IOCTL_TRACE_SYSCALL_COUNTERS, const_cast<PRY_SYS_COUNTERS_IN*>(&in), sizeof(in),
                         &scratch, sizeof(scratch), nullptr);
    if (out) *out = scratch;
    return ok;
}

bool Driver::TraceSyscallConfig(const PRY_SYS_CONFIG_IN& in, PRY_SYS_CONFIG_OUT* out)
{
    PRY_SYS_CONFIG_OUT scratch{};
    const bool ok = Call(PRY_IOCTL_TRACE_SYSCALL_CONFIG, const_cast<PRY_SYS_CONFIG_IN*>(&in), sizeof(in), &scratch,
                         sizeof(scratch), nullptr);
    if (out) *out = scratch;
    return ok;
}

bool Driver::TraceSyscallSsnMap(const PRY_SYS_SSNMAP_IN& in, PRY_SYS_SSNMAP_OUT* out)
{
    PRY_SYS_SSNMAP_OUT scratch{};
    const bool ok = Call(PRY_IOCTL_TRACE_SYSCALL_SSNMAP, const_cast<PRY_SYS_SSNMAP_IN*>(&in), sizeof(in), &scratch,
                         sizeof(scratch), nullptr);
    if (out) *out = scratch;
    return ok;
}
} // namespace pry
