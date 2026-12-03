// agent/tests/trace_fake_driver.hpp — scripted ITraceDriver for the proc_trace M2b tests.
//
// Records are encoded exactly as comm/abi/trace.h lays them out: the 56-byte
// PRY_TRACE_REC header, the per-class payload structs, UTF-16LE strings prefixed
// with a UINT16 byte count, and zero padding to 8 bytes (Size includes padding).
// Sessions follow the driver contract the manager relies on: Seq is assigned at
// emit and gap-free, STOP emits META session_stop, a heartbeat on a disarmed
// slot returns STATUS_NOT_FOUND with the typed out-struct filled, STOP of an
// inactive slot succeeds, and READ prepends a synthesized META gap when records
// were dropped (see the injection helpers).
//
// Thread-safe: the drain pass reads from one thread while tests emit from another.

#pragma once

#include "src/trace/trace_driver.hpp"
#include "pry_comm_limits.h"

#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace pry::trace::fake {

// Little-endian payload builder.
class Encoder {
public:
    std::vector<uint8_t> bytes;

    void U16(uint16_t v) { Raw(&v, sizeof(v)); }
    void U32(uint32_t v) { Raw(&v, sizeof(v)); }
    void U64(uint64_t v) { Raw(&v, sizeof(v)); }
    // Length-prefixed UTF-16LE: the byte count, then the characters (no NUL).
    void Str(const std::wstring& s)
    {
        U16(static_cast<uint16_t>(s.size() * sizeof(wchar_t)));
        Raw(s.data(), s.size() * sizeof(wchar_t));
    }
    void Raw(const void* p, size_t n)
    {
        const uint8_t* b = static_cast<const uint8_t*>(p);
        bytes.insert(bytes.end(), b, b + n);
    }
};

// One complete record: header + payload, padded to 8 bytes.
inline std::vector<uint8_t> BuildRecord(uint16_t cls, uint16_t op, uint64_t seq, uint64_t t100ns, uint32_t pid,
                                        uint32_t tid, uint32_t session, int32_t status, uint32_t flags,
                                        uint64_t proc_create_time, const std::vector<uint8_t>& payload,
                                        uint32_t declared_payload_len = 0xFFFFFFFFu,
                                        uint32_t size_override = 0)
{
    const size_t body = sizeof(PRY_TRACE_REC) + payload.size();
    const size_t total = (body + 7u) & ~size_t{7};
    std::vector<uint8_t> rec(total, 0);
    const uint32_t size = size_override ? size_override : static_cast<uint32_t>(total);
    const uint32_t plen = declared_payload_len == 0xFFFFFFFFu ? static_cast<uint32_t>(payload.size())
                                                              : declared_payload_len;
    std::memcpy(rec.data() + 0, &size, 4);
    std::memcpy(rec.data() + 4, &cls, 2);
    std::memcpy(rec.data() + 6, &op, 2);
    std::memcpy(rec.data() + 8, &seq, 8);
    std::memcpy(rec.data() + 16, &t100ns, 8);
    std::memcpy(rec.data() + 24, &pid, 4);
    std::memcpy(rec.data() + 28, &tid, 4);
    std::memcpy(rec.data() + 32, &session, 4);
    std::memcpy(rec.data() + 36, &status, 4);
    std::memcpy(rec.data() + 40, &flags, 4);
    std::memcpy(rec.data() + 44, &plen, 4);
    std::memcpy(rec.data() + 48, &proc_create_time, 8);
    if (!payload.empty()) std::memcpy(rec.data() + sizeof(PRY_TRACE_REC), payload.data(), payload.size());
    return rec;
}

// One TLV of a SYSCALL record: {u16 kind, u16 len, bytes}.
inline std::vector<uint8_t> SyscallTlv(uint16_t kind, const std::vector<uint8_t>& value)
{
    Encoder e;
    e.U16(kind);
    e.U16(static_cast<uint16_t>(value.size()));
    e.Raw(value.data(), value.size());
    return e.bytes;
}
inline std::vector<uint8_t> WideTlvBytes(const std::wstring& s)
{
    std::vector<uint8_t> v(s.size() * sizeof(wchar_t));
    if (!v.empty()) std::memcpy(v.data(), s.data(), v.size());
    return v;
}
inline std::vector<uint8_t> U32Bytes(uint32_t x)
{
    std::vector<uint8_t> v(4);
    std::memcpy(v.data(), &x, 4);
    return v;
}
inline std::vector<uint8_t> U64Bytes(uint64_t x)
{
    std::vector<uint8_t> v(8);
    std::memcpy(v.data(), &x, 8);
    return v;
}

// SYSCALL op 1 payload (contracts section 7): fixed part, min(argc, 16) args, then TLVs.
inline std::vector<uint8_t> SyscallPayloadBytes(uint32_t ssn, uint32_t argc, uint32_t flags,
                                                const std::vector<uint64_t>& args,
                                                const std::vector<std::vector<uint8_t>>& tlvs,
                                                uint32_t decode_kind = 0, uint64_t rip = 0x7ff600001000ull,
                                                uint64_t rsp = 0x000000a0ff00ull)
{
    Encoder e;
    e.U32(ssn);
    e.U32(argc);
    e.U32(flags);
    e.U32(decode_kind);
    e.U64(rip);
    e.U64(rsp);
    const size_t stored = argc < 16 ? argc : 16;
    for (size_t i = 0; i < stored; ++i) e.U64(i < args.size() ? args[i] : 0);
    for (const auto& t : tlvs) e.Raw(t.data(), t.size());
    return e.bytes;
}

class FakeTraceDriver final : public ITraceDriver {
public:
    // The class bits the syscall source serves (SYSCALL | OBJECT): START takes them only while armed.
    static constexpr uint32_t kSysClassBits = PRY_TRACE_CLASS_BIT(PRY_TRC_SYSCALL) | PRY_TRACE_CLASS_BIT(PRY_TRC_OBJECT);

    // ---- configuration (set before the manager uses the driver) ----
    uint32_t abi = PRY_ABI_VERSION;   // 0 = no driver answers
    uint32_t fail_reads = 0;          // the next N READs fail
    bool fail_stop = false;           // STOP fails at the IOCTL level while set
    // Capability tail of the STATS reply. A driver with the tail reports
    // SupportedClassMask and ActiveInformerMask; report_tail = false models the
    // older 208-byte reply, which reports neither.
    uint32_t supported_mask = pry::trace::kFallbackClassMask;
    bool report_tail = true;
    // Size of the modelled STATS reply when report_tail is set: 224 = capability tail only,
    // 256 = capability tail plus InformerDropped[4] and the partial-coverage field.
    uint32_t stats_reply_bytes = 256;
    bool informer_override = false;   // true: ActiveInformerMask is informer_mask, not the active slots' classes
    uint32_t informer_mask = 0;
    uint64_t informer_dropped[4] = {};   // InformerDropped: FILE, REG, HANDLE, OBJECT (256-byte reply)
    uint32_t informer_partial_mask = 0;  // InformerPartialMask: PRY_TRACE_CLASS_BIT(c) per partial informer (every reply size from 184 bytes)
    bool detach_clears_partial = true;   // STOP of an active session clears informer_partial_mask (the informers detach)
    uint64_t irql_skips = 0;             // IrqlSkips (replies of 208+ bytes)
    uint64_t locked_fallbacks = 0;       // LockedFallbacks (replies of 216+ bytes)
    uint32_t proc_variant = 0;           // NOTIFY_STATS ProcVariant: 0 none, 1 Ex routine, 2 classic
    bool notify_unavailable = false;     // true: NOTIFY_STATS fails (a driver without the notify informer)

    // ---- M7 syscall tier (scripted) ----
    bool syscall_unavailable = false;    // true: every SYSCALL_* call fails "unavailable" (a driver without the tier)
    uint32_t syscall_arm_refuse = 0;     // ARM refuses with this driver reason (0 = arms)
    bool syscall_config_fail = false;    // SYSCALL_CONFIG fails
    bool syscall_counts_fail = false;    // SYSCALL_COUNTERS fails
    uint32_t syscall_arg_unit = 4;       // ArgUnit SSNMAP and STATS report once armed (PRY_SYS_ARG_UNIT)
    uint32_t syscall_learn_arg_unit = 0; // ArgUnit the LEARN reply reports (the real driver reports 0: it publishes at COMMIT)
    uint32_t syscall_commit_arg_unit = 4;// ArgUnit the COMMIT reply reports
    bool syscall_start_busy = false;     // START of a syscall-class session answers STATUS_DEVICE_BUSY (stuck)
    // The agent's TRACE_STATS output buffer. The driver refuses a buffer smaller than PRY_TRACE_STATS_OUT with
    // STATUS_BUFFER_TOO_SMALL; the fake enforces the same minimum, so a short buffer fails in tests too.
    unsigned long stats_capacity = pry::kTraceStatsReplyBytes;
    // The driver's real behaviour, modelled here (the agent's arm order depends on it):
    //  - SupportedClassMask (STATS) never carries SYSCALL or OBJECT; START accepts them only while armed (after COMMIT),
    //    and refuses them with NOT_SUPPORTED before that (PRY_SYS_R_NOT_ARMED).
    //  - the table counts and their argument bytes exist from the first LEARN on (sticky); before it SYSCALL_SSNMAP
    //    reports zero entries. The LEARN reply carries the counts and no ArgUnit.
    //  - the ArgUnit is published at COMMIT: SYSCALL_SSNMAP and STATS report it only while armed.
    uint32_t syscall_nt_count = 0;       // SYSCALL_SSNMAP table facts (once LEARN has loaded the table)
    uint32_t syscall_w32_count = 0;
    std::vector<uint32_t> syscall_nt_arg_bytes;
    std::vector<uint32_t> syscall_w32_arg_bytes;
    bool syscall_tables_loaded = false;  // LEARN has loaded the table (sticky, as the driver keeps it)
    bool syscall_start_refuse = false;   // START of a syscall-class session refuses after the arm (NOT_SUPPORTED)
    int syscall_start_calls = 0;
    uint32_t syscall_stats_refuse = 0;   // STATS: last refusal reason the driver recorded
    uint64_t syscall_kmode_dropped = 0;  // STATS
    uint64_t syscall_ring_dropped = 0;
    uint64_t syscall_toctou = 0;
    std::vector<SyscallArmRequest> syscall_arm_calls;     // every ARM (accepted or refused)
    int syscall_disarm_calls = 0;
    int syscall_config_calls = 0;
    std::vector<SyscallSsnRule> syscall_rules;            // the last CONFIG
    std::vector<SyscallCounterRow> syscall_counter_rows;  // returned by COUNTERS while armed
    int syscall_counter_calls = 0;
    bool syscall_armed = false;
    uint32_t syscall_armed_slot = 0;
    uint32_t syscall_held_slot = 0;      // a started syscall-class session holds the arm on this slot
    bool syscall_learning = false;       // LEARN opened the window; COMMIT closes it
    uint32_t syscall_commit_refuse = 0;  // COMMIT refuses with this reason (0 = installs)
    uint32_t syscall_learn_calls = 0;
    uint32_t syscall_commit_calls = 0;
    uint32_t syscall_disarm_refuse = 0;  // DISARM refuses with this reason (18 = STUCK) while set; the arm stays held
    std::vector<SyscallArmRequest> syscall_commit_requests;
    // The learn window of the real driver (opt-in, syscall_model_learn_window). While the window is open every
    // SysCallEnter of the calibration thread (CalibTid) is seen (syscall_learn_seen, any SSN); only the QIP and
    // CreateThreadEx events are kept, the first PRY_SYS_LEARN_WINDOW_MAX of them. A kept event holds kFakeLearnWin
    // qwords: argument j+1 at slot 3+j (args 1..4 are register-home, 5..11 come from the stack, contiguous), every
    // other slot is noise. COMMIT runs AnalyzeLearnLocked, which follows the driver's analysis (driver/src/SysSrcHal.c,
    // PrySysAnalyzeLearn) by value, with its sub-stage codes; see that function.
    static constexpr uint32_t kFakeLearnWin = 47;          // PRY_SYS_LEARN_WIN in the driver
    static constexpr uint32_t kFakeOtherSsn = 0xFFFFFFFEu;  // an SSN that is not QIP or CreateThreadEx
    static constexpr uint64_t kFakeCallerRa = 0x7FF612340000ull;
    struct LearnEvent {
        uint32_t ssn = 0;
        uint64_t ra = 0;
        uint64_t win[kFakeLearnWin] = {};
    };
    bool syscall_model_learn_window = false;
    uint32_t syscall_calib_tid = 0;
    uint32_t syscall_learn_qip = 0;       // SSNs the open window keeps (from LEARN)
    uint32_t syscall_learn_cte = 0;
    uint32_t syscall_learn_seen = 0;      // every SysCallEnter of CalibTid while the window is open (WinSeen)
    uint32_t syscall_learn_kept = 0;      // QIP/CTE events kept in the window
    std::vector<LearnEvent> syscall_learn_events;
    // The last COMMIT's calibration facts (STATS CalibFailSub / CalibMatched / CalibOutliers).
    uint32_t syscall_last_calib_sub = 0;
    uint32_t syscall_last_calib_matched = 0;
    uint32_t syscall_last_calib_outliers = 0;

    // One SysCallEnter of thread `tid` with its SSN and arguments (a test stub for the calibration thread's calls, or for
    // incidental ones). Other threads and the other SSNs never take a window slot.
    void NoteCalibCall(uint32_t tid, uint32_t ssn, const uint64_t* args, uint32_t nargs, uint64_t ra = kFakeCallerRa)
    {
        std::lock_guard<std::mutex> lk(mu_);
        NoteCallLocked(tid, ssn, args, nargs, ra);
    }

    void NoteCallLocked(uint32_t tid, uint32_t ssn, const uint64_t* args, uint32_t nargs, uint64_t ra)
    {
        if (!syscall_model_learn_window || !syscall_learning || tid != syscall_calib_tid) return;
        ++syscall_learn_seen;
        if (ssn != syscall_learn_qip && ssn != syscall_learn_cte) return;
        if (syscall_learn_events.size() >= PRY_SYS_LEARN_WINDOW_MAX) return;   // the window keeps the first ones
        LearnEvent e;
        e.ssn = ssn;
        e.ra = ra;
        for (uint32_t d = 0; d < kFakeLearnWin; ++d) {
            e.win[d] = 0xBAD0000000000000ull | (static_cast<uint64_t>(d) << 8) | 0x77u;   // noise: low byte 0x77
        }
        for (uint32_t j = 0; j < nargs && j < 11; ++j) e.win[3 + j] = args[j];
        syscall_learn_events.push_back(e);
        ++syscall_learn_kept;
    }

    // A driver call made by the calibration thread (table facts, CONFIG, STATS): a syscall of another SSN. It is seen by
    // the window but takes no slot.
    void NoteIoctlLocked()
    {
        const uint64_t none[1] = {0};
        NoteCallLocked(GetCurrentThreadId(), kFakeOtherSsn, none, 1, kFakeCallerRa);
    }

    // The driver's ArgMatch: args 1..4 (index 0..3) compare the full qword, args 5 and up the low dword.
    static bool ArgMatch(uint64_t observed, uint64_t expected, uint32_t arg)
    {
        if (arg < 4) return observed == expected;
        return static_cast<uint32_t>(observed) == static_cast<uint32_t>(expected);
    }

    struct LearnVerdict {
        uint32_t reason = 0;      // 0 = the window validates the samples
        uint32_t sub = 0;         // PRY_SYS_SUB_*
        uint32_t matched = 0;     // samples matched to a learned QIP event
        uint32_t outliers = 0;    // duplicates plus matched samples that disagree with the winning offsets
    };

    // The driver's PrySysAnalyzeLearn, by value, over the kept events and the request's magic. Reasons: 14 (BAD_ARG) for a
    // repeated low dword of args 1..5 (sub 11); 16 (LEARN_INCONSISTENT) with the sub-stage otherwise.
    LearnVerdict AnalyzeLearnLocked(const SyscallArmRequest& req) const
    {
        LearnVerdict v;
        const uint32_t n = req.magic_count;
        if (n == 0 || n > PRY_SYS_MAGIC_MAX) {
            v.reason = 14;
            return v;
        }
        const uint32_t tol = n / 8;
        for (uint32_t j = 0; j < 5; ++j) {
            for (uint32_t s = 0; s < n; ++s) {
                for (uint32_t i = s + 1; i < n; ++i) {
                    if (static_cast<uint32_t>(req.magic[s][j]) == static_cast<uint32_t>(req.magic[i][j])) {
                        v.reason = 14;
                        v.sub = PRY_SYS_SUB_MAGIC_NOT_UNIQUE;
                        return v;
                    }
                }
            }
        }
        const auto& ev = syscall_learn_events;
        auto fail = [&v](uint32_t sub) {
            v.reason = 16;
            v.sub = sub;
            return v;
        };
        if (ev.empty()) return fail(PRY_SYS_SUB_NO_EVENTS);
        // The return address that most kept events share; the rest are outliers.
        uint32_t best_votes = 0;
        uint64_t ra = 0;
        for (const LearnEvent& a : ev) {
            uint32_t votes = 0;
            for (const LearnEvent& b : ev) votes += b.ra == a.ra ? 1u : 0u;
            if (votes > best_votes) {
                best_votes = votes;
                ra = a.ra;
            }
        }
        if (best_votes + tol < ev.size()) return fail(PRY_SYS_SUB_RA_VOTE);
        std::vector<const LearnEvent*> usable;
        uint32_t nqip = 0;
        for (const LearnEvent& e : ev) {
            if (e.ra != ra) continue;
            usable.push_back(&e);
            nqip += e.ssn == syscall_learn_qip ? 1u : 0u;
        }
        if (nqip == 0) return fail(PRY_SYS_SUB_NO_QIP);
        // Samples to QIP events by value: a QIP event holds sample s when every one of its five magic arguments is in some
        // slot. A second event for a sample is a duplicate (an outlier), never a replacement.
        std::vector<const LearnEvent*> sample_ev(n, nullptr);
        uint32_t matched = 0, dup = 0;
        for (const LearnEvent* e : usable) {
            if (e->ssn != syscall_learn_qip) continue;
            for (uint32_t s = 0; s < n; ++s) {
                bool holds = true;
                for (uint32_t j = 0; j < 5 && holds; ++j) {
                    bool found = false;
                    for (uint32_t d = 0; d < kFakeLearnWin && !found; ++d) found = ArgMatch(e->win[d], req.magic[s][j], j);
                    holds = found;
                }
                if (!holds) continue;
                if (sample_ev[s] == nullptr) {
                    sample_ev[s] = e;
                    ++matched;
                } else {
                    ++dup;
                }
                break;
            }
        }
        v.matched = matched;
        v.outliers = dup;
        if (matched + tol < n) return fail(PRY_SYS_SUB_TOO_FEW_MATCHED);
        // Offsets: per argument, the slot that holds the sample's value in the most matched events.
        int64_t argd[5] = {-1, -1, -1, -1, -1};
        for (uint32_t j = 0; j < 5; ++j) {
            uint32_t best = 0;
            std::vector<uint32_t> votes(kFakeLearnWin, 0);
            for (uint32_t s = 0; s < n; ++s) {
                if (sample_ev[s] == nullptr) continue;
                for (uint32_t d = 0; d < kFakeLearnWin; ++d) {
                    votes[d] += ArgMatch(sample_ev[s]->win[d], req.magic[s][j], j) ? 1u : 0u;
                }
            }
            for (uint32_t d = 0; d < kFakeLearnWin; ++d) {
                if (votes[d] > best) {
                    best = votes[d];
                    argd[j] = d;
                }
            }
            if (argd[j] < 0 || best + tol < matched) return fail(PRY_SYS_SUB_ARG_NOT_FOUND);
        }
        // Consistency: the matched samples whose five arguments sit at the winning offsets.
        uint32_t consistent = 0;
        for (uint32_t s = 0; s < n; ++s) {
            if (sample_ev[s] == nullptr) continue;
            bool ok = true;
            for (uint32_t j = 0; j < 5 && ok; ++j) ok = ArgMatch(sample_ev[s]->win[argd[j]], req.magic[s][j], j);
            consistent += ok ? 1u : 0u;
        }
        v.outliers = (matched - consistent) + dup;
        if (consistent + tol < n) return fail(PRY_SYS_SUB_TOO_MANY_OUTLIERS);
        // The 11-argument NtCreateThreadEx call: args 1..4 at the learned slots, 5..11 contiguous after argument 5.
        uint32_t candidates = 0;
        bool found = false;
        for (const LearnEvent* e : usable) {
            if (e->ssn != syscall_learn_cte || e->ssn == syscall_learn_qip) continue;
            ++candidates;
            bool ok = true;
            for (uint32_t j = 0; j < 11 && ok; ++j) {
                const int64_t dk = j < 4 ? argd[j] : argd[4] + static_cast<int64_t>(j - 4);
                ok = dk >= 0 && dk < static_cast<int64_t>(kFakeLearnWin) && ArgMatch(e->win[dk], req.magic11[j], j);
            }
            if (ok) {
                found = true;
                break;
            }
        }
        if (!found) return fail(candidates == 0 ? PRY_SYS_SUB_NO_CTE : PRY_SYS_SUB_CTE_NOT_CONTIG);
        return v;
    }

    uint32_t AbiVersion() override
    {
        std::lock_guard<std::mutex> lk(mu_);
        return abi;
    }

    bool Start(const PRY_TRACE_START_IN& in, PRY_TRACE_START_OUT* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        *out = PRY_TRACE_START_OUT{};
        ++syscall_start_calls;
        if (syscall_start_busy && (in.ClassMask & PRY_TRACE_CLASS_BIT(PRY_TRC_SYSCALL)) != 0) {
            out->Status = 0x80000011u;   // STATUS_DEVICE_BUSY: the driver is stuck (reason 18)
            if (err) *err = "driver START refused: STATUS_DEVICE_BUSY (fake)";
            return false;
        }
        // The syscall and object classes need the arm (PRY_SYS_R_NOT_ARMED otherwise). A session that starts with
        // them holds the arm (syscall_held_slot) from its START on.
        if ((in.ClassMask & kSysClassBits) != 0 && !syscall_armed) {
            out->Status = 0xC00000BBu;   // STATUS_NOT_SUPPORTED; the refusal reason is PRY_SYS_R_NOT_ARMED (8)
            if (err) *err = "driver START refused: syscall classes without an armed hook (fake)";
            return false;
        }
        if (in.SessionId < 1 || in.SessionId > 4) {
            out->Status = 0xC000000Du;   // STATUS_INVALID_PARAMETER
            return false;
        }
        if ((in.ClassMask & ~(supported_mask | (syscall_armed ? kSysClassBits : 0u))) != 0) {
            // The driver refuses classes it cannot trace; the agent must never send them.
            out->Status = 0xC00000BBu;   // STATUS_NOT_SUPPORTED
            if (err) *err = "TRACE_START: ClassMask has classes the driver does not support";
            return false;
        }
        Slot& s = slots_[in.SessionId - 1];
        if (s.active) {
            out->Status = 0xC0000022u;   // STATUS_ACCESS_DENIED: slot busy
            return false;
        }
        if (syscall_start_refuse && (in.ClassMask & kSysClassBits) != 0) {
            out->Status = 0xC00000BBu;   // STATUS_NOT_SUPPORTED: refused after the arm (the agent must unwind it)
            if (err) *err = "driver START refused (fake: syscall start refused)";
            return false;
        }
        if ((in.ClassMask & PRY_TRACE_CLASS_BIT(PRY_TRC_SYSCALL)) != 0) syscall_held_slot = in.SessionId;
        s = Slot{};
        s.active = true;
        s.class_mask = in.ClassMask;
        s.lease_ms = in.LeaseMs;
        s.start_seq = next_seq_;
        last_start_ = in;
        out->Status = 0;
        out->RingBytes = 16u * 1024u * 1024u;
        out->AdoptedExisting = 0;
        out->StartSeq = next_seq_;
        return true;
    }

    bool Stop(uint32_t session, uint32_t flags, PRY_TRACE_STOP_OUT* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        *out = PRY_TRACE_STOP_OUT{};
        if (fail_stop) {
            if (err) *err = "TRACE_STOP injected failure";
            return false;
        }
        if (session == syscall_held_slot) syscall_held_slot = 0;   // the holding session released the arm
        if (session < 1 || session > 4) {
            out->Status = 0xC000000Du;
            return false;
        }
        Slot& s = slots_[session - 1];
        out->TrackedAtStop = s.tracked;
        if (s.active) {
            s.active = false;
            s.tracked = 0;
            // The informers detach at STOP: their partial coverage state goes with them.
            if (detach_clears_partial) informer_partial_mask = 0;
            EmitLocked(PRY_TRC_META, PRY_TRACE_OP_META_SESSION_STOP, session, 0, 0, 0, 0, 0, {});
        }
        (void)flags;   // the ring keeps pending records either way in this fake
        return true;
    }

    bool Heartbeat(uint32_t session, uint32_t lease_ms, PRY_TRACE_HEARTBEAT_OUT* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        *out = PRY_TRACE_HEARTBEAT_OUT{};
        if (session < 1 || session > 4) {
            out->Status = 0xC000000Du;
            if (err) *err = "TRACE_HEARTBEAT nt=0xc000000d";
            return false;
        }
        Slot& s = slots_[session - 1];
        if (!s.active) {
            out->Status = 0xC0000225u;   // STATUS_NOT_FOUND: disarmed
            if (err) *err = "TRACE_HEARTBEAT nt=0xc0000225";
            return false;
        }
        s.lease_ms = lease_ms;
        out->RemainingMs = lease_ms;
        return true;
    }

    bool Read(uint32_t max_bytes, DriverReadBatch* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        ++reads_;
        if (fail_reads > 0) {
            --fail_reads;
            if (err) *err = "TRACE_READ injected failure";
            return false;
        }
        const size_t budget = max_bytes ? max_bytes : size_t{512} * 1024;
        out->records.clear();
        out->hdr = PRY_TRACE_READ_HDR{};
        uint32_t count = 0;
        uint64_t last = 0;
        if (gap_pending_) {
            Encoder e;
            e.U64(gap_.dropped);
            e.U64(gap_.dropped * 64);
            e.U64(gap_.first);
            e.U64(gap_.last);
            const auto rec = BuildRecord(PRY_TRC_META, PRY_TRACE_OP_META_GAP, 0, 0, 0, 0, 0, 0, 0, 0, e.bytes);
            out->records.insert(out->records.end(), rec.begin(), rec.end());
            ++count;
            gap_pending_ = false;
            dropped_total_ += gap_.dropped;
            dropped_bytes_total_ += gap_.dropped * 64;
        }
        while (!queue_.empty()) {
            const Pending& p = queue_.front();
            if (out->records.size() + p.bytes.size() > budget) break;
            out->records.insert(out->records.end(), p.bytes.begin(), p.bytes.end());
            last = p.seq;
            queued_bytes_ -= p.bytes.size();
            queue_.pop_front();
            ++count;
        }
        out->hdr.Status = 0;
        out->hdr.Count = count;
        out->hdr.Bytes = static_cast<uint32_t>(out->records.size());
        out->hdr.LastSeq = last;
        out->hdr.DroppedRecordsTotal = dropped_total_;
        out->hdr.DroppedBytesTotal = dropped_bytes_total_;
        out->hdr.RingCapacityBytes = 16u * 1024u * 1024u;
        out->hdr.RingUsedBytes = queued_bytes_;
        return true;
    }

    bool Stats(uint32_t session, PRY_TRACE_STATS_OUT* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        *out = PRY_TRACE_STATS_OUT{};
        if (stats_capacity < sizeof(PRY_TRACE_STATS_OUT)) {
            out->Status = 0xC0000023u;   // STATUS_BUFFER_TOO_SMALL: the driver's own minimum, see trace.h
            if (err) {
                *err = "TRACE_STATS: nt=0xc0000023 (output buffer " + std::to_string(stats_capacity) +
                       " bytes, the driver needs " + std::to_string(sizeof(PRY_TRACE_STATS_OUT)) + ")";
            }
            return false;
        }
        for (uint32_t i = 0; i < 4; ++i) {
            if (session != 0 && session != i + 1) continue;
            const Slot& s = slots_[i];
            out->Session[i].Active = s.active ? 1u : 0u;
            out->Session[i].Tracked = s.tracked;
            out->Session[i].EventsEmitted = s.emitted;
            out->Session[i].LeaseRemainingMs = s.active ? s.lease_ms : 0u;
        }
        out->RingCapacity = 16u * 1024u * 1024u;
        out->RingUsed = queued_bytes_;
        out->DroppedRecords = dropped_total_;
        out->DroppedBytes = dropped_bytes_total_;
        out->NextSeq = next_seq_;
        return true;
    }

    bool StatsEx(uint32_t session, PRY_TRACE_STATS_OUT* out, pry::trace::TraceStatsTail* tail,
                 std::string* err) override
    {
        if (!Stats(session, out, err)) return false;
        if (!tail) return true;
        *tail = pry::trace::TraceStatsTail{};
        if (!report_tail) return true;      // a driver that answers with no tail at all
        std::lock_guard<std::mutex> lk(mu_);
        // The reply holds the tail fields it is long enough for, exactly as ParseStatsTail reads them.
        const uint32_t n = stats_reply_bytes;
        // IrqlSkips (200), InformerPartialMask (180) sit in the base struct; LockedFallbacks (208)
        // starts the capability tail. Each field is present only from its offset on.
        if (n >= 184) {
            tail->informer_partial_mask = informer_partial_mask;
            tail->file_partial = (informer_partial_mask & PRY_TRACE_CLASS_BIT(PRY_TRC_FILE)) != 0;
        }
        if (n >= 208) tail->irql_skips = irql_skips;
        if (n >= 216) tail->locked_fallbacks = locked_fallbacks;
        if (n < 220) return true;           // 208 bytes: no SupportedClassMask
        tail->supported_reported = true;
        tail->supported_class_mask = supported_mask;
        if (n < 224) return true;           // 220..223: SupportedClassMask only
        tail->informers_reported = true;
        if (informer_override) {
            tail->active_informer_mask = informer_mask;
        } else {
            uint32_t active = 0;
            for (const Slot& s : slots_) {
                if (s.active) active |= s.class_mask;
            }
            tail->active_informer_mask = active;
        }
        if (n >= 256) {
            tail->dropped_reported = true;
            std::memcpy(tail->informer_dropped, informer_dropped, sizeof(informer_dropped));
        }
        return true;
    }

    bool NotifyProcVariant(uint32_t* variant, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        if (notify_unavailable) {
            if (err) *err = "NOTIFY_STATS: no notify informer";
            return false;
        }
        if (variant) *variant = proc_variant;
        return true;
    }

    bool AddPid(uint32_t session, uint32_t pid, uint32_t flags, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        (void)pid;
        (void)flags;
        if (session < 1 || session > 4 || !slots_[session - 1].active) {
            if (err) *err = "TRACE_ADD_PID: session not active";
            return false;
        }
        ++slots_[session - 1].tracked;
        return true;
    }

    bool Tracked(uint32_t session, uint32_t max, std::vector<PRY_TRACE_TRACKED_ENTRY>* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!Present(err)) return false;
        (void)session;
        (void)max;
        if (out) out->clear();
        return true;
    }

    // ---- scripting: emit records as the driver would ----

    uint64_t ProcCreate(uint32_t slot, uint32_t pid, uint64_t proc_ct, uint32_t ppid, uint64_t parent_ct,
                        const std::wstring& image, const std::wstring& cmdline = L"", uint32_t flags = 0)
    {
        Encoder e;
        e.U32(ppid);
        e.U32(ppid ? 1000u : 0u);   // creator pid (any non-zero value)
        e.U32(7);                   // creator tid
        e.U32(0x3000);              // integrity RID (high)
        e.U32(1);                   // session of proc
        e.U32(0);                   // reserved
        e.U64(parent_ct);
        e.Str(image);
        e.Str(cmdline);
        return EmitLocked2(PRY_TRC_PROC, PRY_TRACE_OP_PROC_CREATE, slot, pid, 7, 0, flags, proc_ct, e.bytes);
    }

    uint64_t ProcExit(uint32_t slot, uint32_t pid, uint64_t proc_ct, uint32_t exit_status)
    {
        Encoder e;
        e.U32(exit_status);
        e.U32(0);
        return EmitLocked2(PRY_TRC_PROC, PRY_TRACE_OP_PROC_EXIT, slot, pid, 7, 0, 0, proc_ct, e.bytes);
    }

    uint64_t ThreadCreate(uint32_t slot, uint32_t pid, uint64_t proc_ct, uint32_t thread_id, uint32_t creator_pid,
                          uint32_t creator_tid)
    {
        Encoder e;
        e.U32(thread_id);
        e.U32(creator_pid);
        e.U32(creator_tid);
        e.U32(0);
        e.U64(0x7ff600001000ull);
        const uint32_t flags = creator_pid != pid ? PRY_TRACE_RF_REMOTE : 0u;
        return EmitLocked2(PRY_TRC_THREAD, PRY_TRACE_OP_THREAD_CREATE, slot, pid, creator_tid, 0, flags, proc_ct,
                           e.bytes);
    }

    uint64_t ThreadExit(uint32_t slot, uint32_t pid, uint64_t proc_ct, uint32_t thread_id)
    {
        Encoder e;
        e.U32(thread_id);
        e.U32(0);
        return EmitLocked2(PRY_TRC_THREAD, PRY_TRACE_OP_THREAD_EXIT, slot, pid, thread_id, 0, 0, proc_ct, e.bytes);
    }

    uint64_t ImageLoad(uint32_t slot, uint32_t pid, uint64_t proc_ct, const std::wstring& path, uint64_t base,
                       uint64_t size)
    {
        Encoder e;
        e.U64(base);
        e.U64(size);
        e.U32(0);
        e.U32(0);
        e.Str(path);
        return EmitLocked2(PRY_TRC_IMAGE, PRY_TRACE_OP_IMAGE_LOAD, slot, pid, 7, 0, 0, proc_ct, e.bytes);
    }

    uint64_t ProcAdopted(uint32_t slot, uint32_t pid, uint64_t proc_ct, uint32_t ppid, const std::wstring& image)
    {
        Encoder e;
        e.U32(ppid);
        e.U32(0);
        e.U32(0);
        e.U32(0x2000);
        e.U32(1);
        e.U32(0);
        e.U64(0);
        e.Str(image);
        return EmitLocked2(PRY_TRC_META, PRY_TRACE_OP_META_ADOPTED, slot, pid, 0, 0, PRY_TRACE_RF_INFERRED, proc_ct,
                           e.bytes);
    }

    // META without payload (session_start / session_stop / lease_expired).
    uint64_t Meta(uint32_t slot, uint16_t op)
    {
        return EmitLocked2(PRY_TRC_META, op, slot, 0, 0, 0, 0, 0, {});
    }

    // The driver disarmed the slot: lease_expired is emitted, the slot goes inactive.
    void ExpireLease(uint32_t slot)
    {
        Meta(slot, PRY_TRACE_OP_META_LEASE_EXPIRED);
        std::lock_guard<std::mutex> lk(mu_);
        if (slot >= 1 && slot <= 4) {
            slots_[slot - 1].active = false;
            slots_[slot - 1].tracked = 0;
        }
        if (syscall_held_slot == slot) syscall_held_slot = 0;   // lease expiry releases the session's hold
    }

    // A SYSCALL record (op 1) of `session` for process pid. `payload` is SyscallPayloadBytes output.
    uint64_t EmitSyscall(uint32_t session, uint32_t pid, uint64_t proc_ct, const std::vector<uint8_t>& payload,
                         uint32_t tid = 1)
    {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t seq = next_seq_;
        EmitLocked(PRY_TRC_SYSCALL, 1, session, pid, tid, 0, 0, proc_ct, payload);
        return seq;
    }

    // Records lost to ring overwrite: the next READ starts with a META gap (Seq 0).
    void InjectGap(uint64_t dropped, uint64_t first_lost, uint64_t last_lost)
    {
        std::lock_guard<std::mutex> lk(mu_);
        gap_ = Gap{dropped, first_lost, last_lost};
        gap_pending_ = true;
    }

    // Appends a pre-built record (parser tests).
    void PushRaw(std::vector<uint8_t> bytes, uint64_t seq)
    {
        std::lock_guard<std::mutex> lk(mu_);
        queued_bytes_ += bytes.size();
        queue_.push_back(Pending{seq, std::move(bytes)});
    }

    uint64_t NextSeq() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return next_seq_;
    }
    uint64_t ReadCount() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return reads_;
    }
    bool SlotActive(uint32_t slot) const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return slot >= 1 && slot <= 4 && slots_[slot - 1].active;
    }
    PRY_TRACE_START_IN LastStart() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return last_start_;
    }

    // ---- M7 syscall tier ----
    bool SyscallArmLearn(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++syscall_learn_calls;
        if (syscall_unavailable) {
            if (err) *err = "unavailable: driver has no syscall source (fake)";
            return false;
        }
        if (syscall_arm_refuse != 0) {
            if (reply) reply->reason = syscall_arm_refuse;
            if (err) *err = "driver refused the syscall ARM (fake)";
            return false;
        }
        // The driver's LEARN checks (SysSrcHal.c): a CalibTid, two distinct nonzero SSNs, zero Reserved (not modelled here).
        if (req.calib_tid == 0 || req.ssn_qip == 0 || req.ssn_create_thread_ex == 0 ||
            req.ssn_qip == req.ssn_create_thread_ex) {
            if (reply) reply->reason = 14;   // PRY_SYS_R_BAD_ARG
            if (err) *err = "driver refused the syscall ARM LEARN: bad argument (fake)";
            return false;
        }
        // The static stage loads the table; the counts go back in the reply. No ArgUnit before COMMIT.
        syscall_tables_loaded = true;
        if (reply) {
            reply->nt_count = syscall_nt_count;
            reply->w32_count = syscall_w32_count;
            reply->arg_unit = syscall_learn_arg_unit;
        }
        syscall_arm_calls.push_back(req);
        syscall_learning = true;
        syscall_calib_tid = req.calib_tid;
        syscall_learn_qip = req.ssn_qip;
        syscall_learn_cte = req.ssn_create_thread_ex;
        syscall_learn_events.clear();
        syscall_learn_seen = syscall_learn_kept = 0;
        syscall_armed_slot = req.session;
        if (reply) reply->state = 1;   // PRY_SYS_STATE_LEARNING
        return true;
    }
    bool SyscallArmCommit(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++syscall_commit_calls;
        syscall_commit_requests.push_back(req);
        if (syscall_unavailable || !syscall_learning) {
            if (err) *err = "unavailable: no learn window open (fake)";
            return false;
        }
        if (syscall_model_learn_window) {
            // No event of the calibration thread at all: reason 13 (trigger silent). Otherwise the driver's analysis, with
            // its reason (16 LEARN_INCONSISTENT, 14 BAD_ARG for a repeated magic low dword) and sub-stage.
            uint32_t reason = 0, sub = 0, matched = 0, outliers = 0;
            if (syscall_learn_seen == 0) {
                reason = 13;      // PRY_SYS_R_TRIGGER_SILENT
                sub = 1;          // PRY_SYS_SUB_NO_EVENTS
            } else {
                const LearnVerdict v = AnalyzeLearnLocked(req);
                reason = v.reason;
                sub = v.sub;
                matched = v.matched;
                outliers = v.outliers;
            }
            syscall_last_calib_sub = sub;
            syscall_last_calib_matched = matched;
            syscall_last_calib_outliers = outliers;
            if (reason != 0) {
                syscall_learning = false;
                syscall_armed = false;
                if (reply) {
                    reply->reason = reason;
                    reply->status = 0xC0000001u;
                    reply->stage = 3;                          // PRY_SYS_STAGE_COMMIT
                    reply->fail_sub = sub;                     // PRY_SYS_SUB_* (ARM_OUT.Stage high 16 bits)
                    reply->learn_events = syscall_learn_kept;
                }
                if (err) *err = "driver refused the syscall COMMIT: learned events (fake window)";
                return false;
            }
        }
        syscall_learning = false;
        if (syscall_commit_refuse != 0) {
            if (reply) reply->reason = syscall_commit_refuse;
            syscall_armed = false;
            if (err) *err = "driver refused the syscall COMMIT (fake)";
            return false;
        }
        syscall_armed = true;
        syscall_armed_slot = req.session;
        syscall_stats_refuse = 0;
        if (reply) {
            reply->state = 2;   // PRY_SYS_STATE_PENDING
            reply->arg_unit = syscall_commit_arg_unit;
        }
        return true;
    }
    bool SyscallDisarm(uint32_t session, SyscallDisarmReply* reply, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++syscall_disarm_calls;
        if (syscall_unavailable) {
            if (err) *err = "unavailable: driver has no syscall source (fake)";
            return false;
        }
        if (syscall_held_slot != 0) {
            if (reply) reply->reason = 10;   // PRY_SYS_R_SESSIONS_HOLD_ARM
            if (err) *err = "a syscall session holds the arm (fake)";
            return false;
        }
        if (syscall_disarm_refuse != 0) {
            if (reply) reply->reason = syscall_disarm_refuse;
            if (err) *err = "SYSCALL_DISARM refused (fake)";
            return false;   // the arm and the hook stay as they are
        }
        const bool was = syscall_armed && syscall_armed_slot == session;
        syscall_armed = false;
        syscall_learning = false;   // a DISARM also cancels an open learn window
        syscall_armed_slot = 0;
        if (reply) {
            reply->status = 0;
            reply->restored = was ? 1 : 0;
        }
        return true;
    }
    bool SyscallStats(SyscallStatsReply* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        NoteIoctlLocked();
        if (syscall_unavailable) {
            if (err) *err = "unavailable: driver has no syscall source (fake)";
            return false;
        }
        if (out) {
            out->armed = syscall_armed;
            out->refuse = syscall_stats_refuse;
            out->kmode_dropped = syscall_kmode_dropped;
            out->ring_dropped = syscall_ring_dropped;
            out->toctou = syscall_toctou;
            out->arg_unit = syscall_armed ? syscall_arg_unit : 0;   // published at COMMIT
            out->learn_events = syscall_learn_kept;
            out->calib_fail_sub = syscall_last_calib_sub;
            out->calib_matched = syscall_last_calib_matched;
            out->calib_outliers = syscall_last_calib_outliers;
        }
        return true;
    }
    bool SyscallCounters(uint32_t session, std::vector<SyscallCounterRow>* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++syscall_counter_calls;
        if (syscall_unavailable || syscall_counts_fail || !syscall_armed || syscall_armed_slot != session) {
            if (err) *err = "unavailable: no syscall hook armed on this slot (fake)";
            return false;
        }
        if (out) *out = syscall_counter_rows;
        return true;
    }
    bool SyscallConfig(const std::vector<SyscallSsnRule>& rules, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        NoteIoctlLocked();
        ++syscall_config_calls;
        if (syscall_unavailable) {
            if (err) *err = "unavailable: driver has no syscall source (fake)";
            return false;
        }
        if (syscall_config_fail) {
            if (err) *err = "driver rejected SYSCALL_CONFIG (fake)";
            return false;
        }
        syscall_rules = rules;
        return true;
    }
    bool SyscallSsnMap(SyscallSsnMapReply* out, std::string* err) override
    {
        std::lock_guard<std::mutex> lk(mu_);
        NoteIoctlLocked();
        if (syscall_unavailable) {
            if (err) *err = "unavailable: driver has no syscall source (fake)";
            return false;
        }
        if (out) {
            // Zero entries until LEARN has loaded the table; no ArgUnit until COMMIT (the driver's order).
            out->nt_count = syscall_tables_loaded ? syscall_nt_count : 0;
            out->w32_count = syscall_tables_loaded ? syscall_w32_count : 0;
            out->table_version = 0x3d;
            out->arg_unit = syscall_armed ? syscall_arg_unit : 0;
            if (syscall_tables_loaded) {
                out->nt_arg_bytes = syscall_nt_arg_bytes;
                out->w32_arg_bytes = syscall_w32_arg_bytes;
            }
        }
        return true;
    }

private:
    struct Slot {
        bool active = false;
        uint32_t class_mask = 0;
        uint32_t lease_ms = 0;
        uint64_t start_seq = 0;
        uint32_t tracked = 0;
        uint64_t emitted = 0;
    };
    struct Pending {
        uint64_t seq;
        std::vector<uint8_t> bytes;
    };
    struct Gap {
        uint64_t dropped = 0;
        uint64_t first = 0;
        uint64_t last = 0;
    };

    bool Present(std::string* err)
    {
        if (abi != 0) return true;
        if (err) *err = "driver_absent: no pry driver answers (fake)";
        return false;
    }

    // Caller holds mu_.
    void EmitLocked(uint16_t cls, uint16_t op, uint32_t session, uint32_t pid, uint32_t tid, int32_t status,
                    uint32_t flags, uint64_t proc_ct, const std::vector<uint8_t>& payload)
    {
        const uint64_t seq = next_seq_++;
        const uint64_t t = 133780000000000000ull + seq * 10000000ull;
        auto rec = BuildRecord(cls, op, seq, t, pid, tid, session, status, flags, proc_ct, payload);
        queued_bytes_ += rec.size();
        if (session >= 1 && session <= 4) ++slots_[session - 1].emitted;
        queue_.push_back(Pending{seq, std::move(rec)});
    }

    uint64_t EmitLocked2(uint16_t cls, uint16_t op, uint32_t session, uint32_t pid, uint32_t tid, int32_t status,
                         uint32_t flags, uint64_t proc_ct, const std::vector<uint8_t>& payload)
    {
        std::lock_guard<std::mutex> lk(mu_);
        const uint64_t seq = next_seq_;
        EmitLocked(cls, op, session, pid, tid, status, flags, proc_ct, payload);
        return seq;
    }

    mutable std::mutex mu_;
    Slot slots_[4];
    std::deque<Pending> queue_;
    uint64_t queued_bytes_ = 0;
    uint64_t next_seq_ = 1;
    uint64_t dropped_total_ = 0;
    uint64_t dropped_bytes_total_ = 0;
    uint64_t reads_ = 0;
    bool gap_pending_ = false;
    Gap gap_;
    PRY_TRACE_START_IN last_start_{};
};

} // namespace pry::trace::fake
