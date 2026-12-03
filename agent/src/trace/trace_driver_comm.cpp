// agent/src/trace/trace_driver_comm.cpp — CommTraceDriver (M2b). See the header.

#include "src/trace/trace_driver_comm.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <utility>

namespace pry::trace {

namespace {

// Default READ batch when the caller does not ask for one. Large enough that a
// busy ring drains in a few IOCTLs, small enough to keep the buffer cheap.
constexpr uint32_t kDefaultReadBytes = 512u * 1024u;
// Default PAYLOAD_READ batch (M5): payload records are up to 4 MiB each.
constexpr uint32_t kDefaultPayloadReadBytes = 8u * 1024u * 1024u;

// The driver answers a shorter TRACE_READ / PAYLOAD_READ buffer with a header only (STATUS_BUFFER_TOO_SMALL):
// the default batch must hold at least one whole record, or every drain fails.
static_assert(kDefaultReadBytes >= PRY_TRACE_READ_MIN_OUT, "default TRACE_READ buffer below the driver minimum");
static_assert(kDefaultPayloadReadBytes >= PRY_TRACE_PAYLOAD_READ_MIN_OUT,
              "default PAYLOAD_READ buffer below the driver minimum");

} // namespace

bool CommTraceDriver::Ensure(std::string* err)
{
    if (drv_.IsOpen()) return true;
    if (drv_.Open()) return true;
    if (err) *err = "driver_absent: " + drv_.LastError();
    return false;
}

void CommTraceDriver::Fail(std::string* err, const char* what)
{
    // comm already refuses IOCTLs with "driver_abi_mismatch: ..." text when the
    // loaded driver is not ABI 18; keep that text, otherwise name the operation.
    const std::string& last = drv_.LastError();
    if (err) {
        if (last.rfind("driver_abi_mismatch", 0) == 0 || last.rfind("driver_absent", 0) == 0) {
            *err = last;
        } else {
            *err = std::string(what) + ": " + last;
        }
    }
}

uint32_t CommTraceDriver::AbiVersion()
{
    if (!drv_.Open()) return 0;
    uint32_t have = drv_.DriverAbi();
    if (have == 0) {
        PingInfo p{};
        if (drv_.Ping(&p)) have = p.AbiVersion;
    }
    return have;
}

bool CommTraceDriver::Start(const PRY_TRACE_START_IN& in, PRY_TRACE_START_OUT* out, std::string* err)
{
    if (!Ensure(err)) return false;
    if (drv_.TraceStart(in, out)) return true;
    Fail(err, "TRACE_START");
    return false;
}

bool CommTraceDriver::Stop(uint32_t session, uint32_t flags, PRY_TRACE_STOP_OUT* out, std::string* err)
{
    if (!Ensure(err)) return false;
    if (drv_.TraceStop(session, flags, out)) return true;
    Fail(err, "TRACE_STOP");
    return false;
}

bool CommTraceDriver::Heartbeat(uint32_t session, uint32_t lease_ms, PRY_TRACE_HEARTBEAT_OUT* out,
                                std::string* err)
{
    if (!Ensure(err)) return false;
    if (drv_.TraceHeartbeat(session, lease_ms, out)) return true;
    Fail(err, "TRACE_HEARTBEAT");
    return false;
}

bool CommTraceDriver::ReadPayloads(uint32_t max_bytes, DriverPayloadBatch* out, std::string* err)
{
    if (!Ensure(err)) return false;
    const uint32_t want = max_bytes ? max_bytes : kDefaultPayloadReadBytes;
    const size_t total = PRY_TRACE_PAYLOAD_READ_MIN_OUT + want;
    if (payload_buf_.size() < total) payload_buf_.resize(total);

    PRY_TRACE_PAYLOAD_READ_HDR hdr{};
    ULONG ret = 0;
    if (!drv_.TracePayloadRead(want, payload_buf_.data(), total, &hdr, &ret)) {
        if (out) out->hdr = hdr;
        Fail(err, "TRACE_PAYLOAD_READ");
        return false;
    }
    if (out) {
        out->hdr = hdr;
        out->records.assign(payload_buf_.data() + sizeof(PRY_TRACE_PAYLOAD_READ_HDR),
                            payload_buf_.data() + sizeof(PRY_TRACE_PAYLOAD_READ_HDR) + hdr.Bytes);
    }
    return true;
}

bool CommTraceDriver::ConfigPayload(uint32_t session, uint32_t capture_max, PRY_TRACE_PAYLOAD_CONFIG_OUT* out,
                                    std::string* err)
{
    if (!Ensure(err)) return false;
    if (drv_.TracePayloadConfig(session, capture_max, out)) return true;
    Fail(err, "TRACE_PAYLOAD_CONFIG");
    return false;
}

bool CommTraceDriver::Read(uint32_t max_bytes, DriverReadBatch* out, std::string* err)
{
    if (!Ensure(err)) return false;
    uint32_t want = max_bytes ? max_bytes : kDefaultReadBytes;
    want = std::max<uint32_t>(want, PRY_TRACE_REC_MAX_BYTES);
    const size_t total = sizeof(PRY_TRACE_READ_HDR) + want;
    if (read_buf_.size() < total) read_buf_.resize(total);

    PRY_TRACE_READ_HDR hdr{};
    ULONG ret = 0;
    if (!drv_.TraceRead(want, read_buf_.data(), total, &hdr, &ret)) {
        // The header is in the buffer even on failure (STATUS_BUFFER_TOO_SMALL
        // and friends); surface it so the manager can count the drops.
        if (out) out->hdr = hdr;
        Fail(err, "TRACE_READ");
        return false;
    }
    if (out) {
        out->hdr = hdr;
        out->records.assign(read_buf_.data() + sizeof(PRY_TRACE_READ_HDR),
                             read_buf_.data() + sizeof(PRY_TRACE_READ_HDR) + hdr.Bytes);
    }
    return true;
}

bool CommTraceDriver::Stats(uint32_t session, PRY_TRACE_STATS_OUT* out, std::string* err)
{
    if (!Ensure(err)) return false;
    if (drv_.TraceStats(session, out)) return true;
    Fail(err, "TRACE_STATS");
    return false;
}

bool CommTraceDriver::StatsEx(uint32_t session, PRY_TRACE_STATS_OUT* out, TraceStatsTail* tail, std::string* err)
{
    // comm keeps the raw STATS reply of the last call on this thread (pry_comm_trace.cpp);
    // the tail is read from it by length, so 208-byte and 224-byte replies both work.
    const bool ok = Stats(session, out, err);
    if (tail) {
        std::vector<uint8_t> reply;
        if (pry::TraceLastStatsReply(&reply)) {
            *tail = ParseStatsTail(reply.data(), reply.size());
        } else {
            *tail = TraceStatsTail{};
        }
    }
    return ok;
}

bool CommTraceDriver::NotifyProcVariant(uint32_t* variant, std::string* err)
{
    // The notify informer's status (NOTIFY_STATS, the same call pry_agent uses for event_manage).
    if (!Ensure(err)) return false;
    PryNotifyStats ns{};
    if (!drv_.NotifyStats(&ns)) {
        Fail(err, "NOTIFY_STATS");
        return false;
    }
    if (variant) *variant = ns.ProcVariant;
    return true;
}

bool CommTraceDriver::AddPid(uint32_t session, uint32_t pid, uint32_t flags, std::string* err)
{
    if (!Ensure(err)) return false;
    PRY_TRACE_ADD_PID_OUT out{};
    if (drv_.TraceAddPid(session, pid, flags, &out)) return true;
    Fail(err, "TRACE_ADD_PID");
    return false;
}

bool CommTraceDriver::Tracked(uint32_t session, uint32_t max, std::vector<PRY_TRACE_TRACKED_ENTRY>* out,
                              std::string* err)
{
    if (!Ensure(err)) return false;
    std::vector<PRY_TRACE_TRACKED_ENTRY> rows;
    bool more = false;
    if (!drv_.TraceTracked(session, max, rows, &more)) {
        Fail(err, "TRACE_TRACKED");
        return false;
    }
    if (out) *out = std::move(rows);
    return true;
}

// ---- M7 syscall tier (SYSCALL_* IOCTLs, comm/abi/trace.h section "proc_trace M7") ----

namespace {

constexpr uint32_t kSysConfigChunk = PRY_SYS_CFG_MAX;
constexpr uint32_t kSysSsnMapChunk = PRY_SYS_SSNMAP_MAX;
constexpr uint32_t kSysPairsChunk = PRY_SYS_PAIRS_PER_REPLY;

// True when a transport error text names STATUS_DEVICE_BUSY (0x80000011): the driver is stuck.
bool MentionsDeviceBusy(const std::string& text)
{
    return text.find("80000011") != std::string::npos;
}

// A completed ARM with a refusal reason is an error for the caller; the reason is passed up.
bool ArmReplyOf(const PRY_SYS_ARM_OUT& out, SyscallArmReply* reply, std::string* err, const char* what)
{
    if (reply) {
        reply->status = out.Status;
        reply->reason = out.Reason;
        reply->state = out.State;
        // ARM_OUT.Stage packs the calibration stage (low 16 bits) and the COMMIT sub-stage (high 16 bits).
        SplitArmStage(out.Stage, &reply->stage, &reply->fail_sub);
        reply->nt_count = out.NtCount;
        reply->w32_count = out.W32Count;
        reply->learn_events = out.LearnEvents;
        reply->arg_unit = out.ArgUnit;
        reply->ki_service_rva = out.KiServiceRva;
        reply->orig_rva = out.OrigRva;
        reply->caller_ra_rva = out.CallerRaRva;
        reply->rip_off = out.RipOff;
        reply->rax_off = out.RaxOff;
        for (int i = 0; i < 5; ++i) reply->arg_off[i] = out.ArgOff[i];
        reply->stack_args_contig = out.StackArgsContig;
        reply->build = out.Build;
        reply->ubr = out.Ubr;
        reply->slot_offset = out.SlotOffset;
    }
    if (out.Status != 0 || out.Reason != 0) {
        if (err) {
            char st[16];
            std::snprintf(st, sizeof(st), "%08x", static_cast<unsigned>(out.Status));
            *err = std::string(what) + " refused: reason " + std::to_string(out.Reason) + " stage " +
                   std::to_string(out.Stage & PRY_SYS_STAGE_MASK) + " sub " +
                   std::to_string(out.Stage >> PRY_SYS_SUB_SHIFT) + " status 0x" + st;
        }
        return false;
    }
    return true;
}

} // namespace

bool CommTraceDriver::SyscallArmLearn(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err)
{
    if (!Ensure(err)) return false;
    PRY_SYS_ARM_IN in{};
    FillSyscallArmIn(req, &in);
    PRY_SYS_ARM_OUT out{};
    if (!drv_.TraceSyscallArm(in, &out)) {
        // A STUCK driver answers STATUS_DEVICE_BUSY: the transport error names it; the caller maps it to stuck.
        if (reply && MentionsDeviceBusy(drv_.LastError())) reply->status = kNtStatusDeviceBusy;
        Fail(err, "SYSCALL_ARM");
        return false;
    }
    return ArmReplyOf(out, reply, err, "SYSCALL_ARM LEARN");
}

bool CommTraceDriver::SyscallArmCommit(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err)
{
    if (!Ensure(err)) return false;
    PRY_SYS_ARM_IN in{};
    FillSyscallArmIn(req, &in);
    in.Phase = PRY_SYS_PHASE_COMMIT;
    PRY_SYS_ARM_OUT out{};
    if (!drv_.TraceSyscallArm(in, &out)) {
        // A STUCK driver answers STATUS_DEVICE_BUSY: the transport error names it; the caller maps it to stuck.
        if (reply && MentionsDeviceBusy(drv_.LastError())) reply->status = kNtStatusDeviceBusy;
        Fail(err, "SYSCALL_ARM");
        return false;
    }
    return ArmReplyOf(out, reply, err, "SYSCALL_ARM COMMIT");
}

bool CommTraceDriver::SyscallDisarm(uint32_t session, SyscallDisarmReply* reply, std::string* err)
{
    if (!Ensure(err)) return false;
    PRY_SYS_DISARM_IN in{session, 0};
    PRY_SYS_DISARM_OUT out{};
    if (!drv_.TraceSyscallDisarm(in, &out)) {
        Fail(err, "SYSCALL_DISARM");
        return false;
    }
    if (reply) {
        reply->status = out.Status;
        reply->reason = out.Reason;
        reply->state = out.State;
        reply->restored = out.Restored;
        reply->slot_matches_orig = out.SlotMatchesOrig;
        reply->inflight_at_restore = out.InflightAtRestore;
    }
    if (out.Status != 0 || out.Reason != 0) {
        if (err) *err = "SYSCALL_DISARM refused: reason " + std::to_string(out.Reason);
        return false;
    }
    return true;
}

bool CommTraceDriver::SyscallStats(SyscallStatsReply* out, std::string* err)
{
    if (!Ensure(err)) return false;
    PRY_SYS_STATS_OUT s{};
    if (!drv_.TraceSyscallStats(&s)) {
        Fail(err, "SYSCALL_STATS");
        return false;
    }
    if (!out) return true;
    out->armed = s.State != PRY_SYS_STATE_DISARMED;
    out->state = s.State;
    out->refuse = s.Reason;
    out->refs = s.Refs;
    out->policy_store = s.PolicyStore;
    out->calls = s.Calls;
    out->stored = s.Stored;
    out->emitted = s.Emitted;
    out->counted = s.Counted;
    out->kmode_dropped = s.KmodeExcluded;
    out->ring_dropped = s.RingDropped;
    out->toctou = s.Toctou;
    out->decoded = s.Decoded;
    out->arg_unit = s.ArgUnit;
    out->hook_live = s.HookLive;
    out->inflight = s.Inflight;
    out->tracked_with_block = s.TrackedWithBlock;
    out->caller_match = s.CallerMatch;
    out->filtered_out = s.FilteredOut;
    out->other_hook_ids = s.OtherHookIds;
    out->scan_miss = s.ScanMiss;
    out->block_overflow = s.BlockOverflow;
    out->learn_events = s.LearnEvents;
    out->ra_rejected = s.RaRejected;
    out->calib_fail_sub = s.CalibFailSub;
    out->calib_matched = s.CalibMatched;
    out->calib_outliers = s.CalibOutliers;
    return true;
}

bool CommTraceDriver::SyscallCounters(uint32_t session, std::vector<SyscallCounterRow>* out, std::string* err)
{
    if (!Ensure(err)) return false;
    if (!out) return true;
    out->clear();
    // The counter blocks belong to tracked processes: enumerate the session's tracked set first.
    std::vector<PRY_TRACE_TRACKED_ENTRY> tracked;
    bool more = false;
    if (!drv_.TraceTracked(session, 4096, tracked, &more)) {
        Fail(err, "SYSCALL_COUNTERS (tracked set)");
        return false;
    }
    for (const PRY_TRACE_TRACKED_ENTRY& e : tracked) {
        uint32_t start = 0;
        for (;;) {
            PRY_SYS_COUNTERS_IN in{e.Pid, start};
            PRY_SYS_COUNTERS_OUT co{};
            if (!drv_.TraceSyscallCounters(in, &co)) {
                Fail(err, "SYSCALL_COUNTERS");
                return false;
            }
            if (co.Found == 0) break;   // no counter block for this process (none armed yet, or released)
            const uint32_t n = std::min<uint32_t>(co.Returned, kSysPairsChunk);
            for (uint32_t i = 0; i < n; ++i) {
                SyscallCounterRow row;
                row.pid = e.Pid;
                row.create_time = co.CreateTime != 0 ? co.CreateTime : e.CreateTime;
                row.ssn = co.Pairs[i].Ssn;
                row.count = co.Pairs[i].Count;
                out->push_back(row);
            }
            if (n == 0) break;
            start += n;
            if (start >= co.TotalPairs) break;
        }
    }
    return true;
}

bool CommTraceDriver::SyscallConfig(const std::vector<SyscallSsnRule>& rules, std::string* err)
{
    if (!Ensure(err)) return false;
    // Only entries that differ from the driver's default (COUNT_ONLY, DK_NONE) are sent. The first
    // chunk carries the RESET flag, so a table left by an earlier session is cleared first.
    std::vector<PRY_SYS_CONFIG_ENTRY> entries;
    for (const SyscallSsnRule& r : rules) {
        if (r.policy == kSyscallPolicyCount && r.decode_kind == kDkNone && r.object_op == 0) continue;
        PRY_SYS_CONFIG_ENTRY e{};
        e.Ssn = r.ssn;
        e.Policy = r.policy;
        e.DecodeKind = r.decode_kind;
        e.ObjectOp = static_cast<UINT8>(r.object_op);
        e.ObjectVerb = r.object_verb;
        entries.push_back(e);
    }
    size_t pos = 0;
    bool first = true;
    do {
        PRY_SYS_CONFIG_IN in{};
        in.Flags = first ? PRY_SYS_CONFIG_F_RESET : 0u;
        const size_t n = std::min<size_t>(entries.size() - pos, kSysConfigChunk);
        in.Count = static_cast<UINT32>(n);
        if (n) std::memcpy(in.Entries, entries.data() + pos, n * sizeof(PRY_SYS_CONFIG_ENTRY));
        PRY_SYS_CONFIG_OUT out{};
        if (!drv_.TraceSyscallConfig(in, &out)) {
            Fail(err, "SYSCALL_CONFIG");
            return false;
        }
        if (out.Status != 0) {
            if (err) *err = "SYSCALL_CONFIG refused: status 0x" + std::to_string(out.Status);
            return false;
        }
        pos += n;
        first = false;
    } while (pos < entries.size());
    return true;
}

bool CommTraceDriver::SyscallSsnMap(SyscallSsnMapReply* out, std::string* err)
{
    if (!Ensure(err)) return false;
    if (!out) return true;
    *out = SyscallSsnMapReply{};
    for (uint32_t table = 0; table < 2; ++table) {
        uint32_t start = 0;
        uint32_t count_total = 0;
        std::vector<uint32_t>& dst = table == 0 ? out->nt_arg_bytes : out->w32_arg_bytes;
        for (;;) {
            PRY_SYS_SSNMAP_IN in{table, start, kSysSsnMapChunk, 0};
            PRY_SYS_SSNMAP_OUT so{};
            if (!drv_.TraceSyscallSsnMap(in, &so)) {
                Fail(err, "SYSCALL_SSNMAP");
                return false;
            }
            if (so.Status != 0) {
                if (err) *err = "SYSCALL_SSNMAP refused: status 0x" + std::to_string(so.Status);
                return false;
            }
            count_total = table == 0 ? so.NtCount : so.W32Count;
            out->arg_unit = so.ArgUnit;
            if (table == 0) {
                out->nt_count = so.NtCount;
            } else {
                out->w32_count = so.W32Count;
            }
            const uint32_t n = std::min<uint32_t>(so.Returned, kSysSsnMapChunk);
            for (uint32_t i = 0; i < n; ++i) dst.push_back(so.ArgBytes[i]);
            if (n == 0) break;
            start += n;
            if (start >= count_total) break;
        }
    }
    return true;
}

} // namespace pry::trace
