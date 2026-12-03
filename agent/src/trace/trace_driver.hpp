// agent/src/trace/trace_driver.hpp — proc_trace driver seam (M2b).
//
// ITraceDriver is the only way the session manager talks to the pry driver's
// trace IOCTLs (comm/abi/trace.h, ABI 18). CommTraceDriver (trace_driver_comm.hpp)
// wraps pry::Driver for the agent; tests use a scripted FakeTraceDriver.
//
// Error contract: a method returns false with *err set when the call did not
// complete. When the driver did answer, the typed out-struct is filled even on
// false (out->Status holds the NTSTATUS), so callers can tell "already disarmed"
// (STATUS_NOT_FOUND on heartbeat) from "driver unreachable". Error text starts
// with "driver_absent:" or "driver_abi_mismatch:" when that is the cause.
//
// Capability tail: a newer driver appends fields to the STATS reply after
// IrqlSkips (SupportedClassMask, ActiveInformerMask, InformerDropped[4]). The agent
// reads them by offset from the reply length, so 208-byte (older), 224-byte and
// 256-byte (current) replies all work. See ParseStatsTail below.

#pragma once

#include "pry_abi.h"

#include "src/trace/trace_syscall.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace pry::trace {

// NTSTATUS values the session manager reacts to.
constexpr uint32_t kNtStatusSuccess = 0x00000000u;
constexpr uint32_t kNtStatusNotFound = 0xC0000225u;
constexpr uint32_t kNtStatusBufferOverflow = 0x80000005u;

// Driver ABI this agent speaks (PRY_ABI_VERSION from comm/abi/version.h).
constexpr uint32_t kTraceAbiVersion = PRY_ABI_VERSION;

// Class bits this agent assumes when the driver does not report SupportedClassMask:
// PROC | THREAD | IMAGE | META (the M1 driver set).
constexpr uint32_t kFallbackClassMask = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 9);

// Byte offsets of the STATS reply tail (fields after IrqlSkips). Mirrored here
// on purpose: comm/abi/trace.h does not carry them yet.
constexpr size_t kStatsReplyBaseBytes = 208;          // PRY_TRACE_STATS_OUT as of ABI 18
constexpr size_t kStatsReplyLockedFallbacksOff = 208; // UINT64 LockedFallbacks
constexpr size_t kStatsReplySupportedMaskOff = 216;   // UINT32 SupportedClassMask
constexpr size_t kStatsReplyInformerMaskOff = 220;    // UINT32 ActiveInformerMask
constexpr size_t kStatsReplyExtBytes = 224;           // reply size with the capability tail
constexpr size_t kStatsReplyInformerDroppedOff = 224; // UINT64 InformerDropped[4] (FILE, REG, HANDLE, OBJECT)
constexpr size_t kStatsReplyCountersBytes = 256;      // reply size with the informer counters
constexpr size_t kStatsReplySyscallBytes = 312;       // reply size with the M7 syscall summary (ABI 19)
constexpr size_t kStatsReplySyscallStateOff = 256;    // UINT32 SyscallState; Reason at 260, then the UINT64 counters
constexpr size_t kStatsReplySyscallStoredOff = 264;   // UINT64 SyscallStored (Counted 272, KmodeExcluded 280,
                                                      // RingDropped 288, Toctou 296, Emitted 304)
constexpr size_t kStatsReplyPartialMaskOff = 180;     // UINT32 InformerPartialMask (in the base struct, ABI 18)
constexpr size_t kStatsReplyIrqlSkipsOff = 200;       // UINT64 IrqlSkips (in the base struct, ABI 18)
constexpr size_t kStatsInformerSlots = 4;

// Capability tail of one STATS reply. Fields absent from the reply keep their
// defaults: SupportedClassMask = kFallbackClassMask, no informer mask reported.
// The reply sizes are 208 (no tail, ABI 18 driver before the capability tail),
// 224 (capability tail) and 256 (capability tail plus the informer counters).
struct TraceStatsTail {
    bool supported_reported = false;     // reply carried SupportedClassMask
    uint32_t supported_class_mask = kFallbackClassMask;
    bool informers_reported = false;     // reply carried ActiveInformerMask
    uint32_t active_informer_mask = 0;
    uint64_t locked_fallbacks = 0;       // 0 when absent
    bool dropped_reported = false;       // reply carried InformerDropped[4]
    uint64_t informer_dropped[kStatsInformerSlots] = {};   // index 0=FILE 1=REG 2=HANDLE 3=OBJECT
    bool file_partial = false;           // FILE informer covers only the volumes present at START
    uint32_t informer_partial_mask = 0;  // PRY_TRACE_CLASS_BIT(c) per informer with partial coverage
    uint64_t irql_skips = 0;             // hook calls skipped above APC_LEVEL (expected 0); any reply of 208+ bytes
    // M7 syscall summary (ABI 19: appended after InformerDropped, reply of 312 bytes). Zero when absent.
    bool syscall_reported = false;
    uint32_t syscall_state = 0;          // PRY_SYS_STATE_* (0 disarmed, 1 learning, 2 pending, 3 held)
    uint32_t syscall_reason = 0;         // last typed refusal (PRY_SYS_R_*)
    uint64_t syscall_stored = 0;
    uint64_t syscall_counted = 0;
    uint64_t syscall_kmode_excluded = 0;
    uint64_t syscall_ring_dropped = 0;
    uint64_t syscall_toctou = 0;
    uint64_t syscall_emitted = 0;
};

// Reads the tail from the raw STATS reply (the bytes the driver returned). Every field is
// read only when the reply is long enough to hold it, so 208, 224 and 256-byte replies
// (and anything in between) all parse.
inline TraceStatsTail ParseStatsTail(const uint8_t* reply, size_t len)
{
    TraceStatsTail t;
    if (reply && len >= kStatsReplyLockedFallbacksOff + sizeof(uint64_t)) {
        std::memcpy(&t.locked_fallbacks, reply + kStatsReplyLockedFallbacksOff, sizeof(uint64_t));
    }
    if (reply && len >= kStatsReplySupportedMaskOff + sizeof(uint32_t)) {
        std::memcpy(&t.supported_class_mask, reply + kStatsReplySupportedMaskOff, sizeof(uint32_t));
        t.supported_reported = true;
    }
    if (reply && len >= kStatsReplyInformerMaskOff + sizeof(uint32_t)) {
        std::memcpy(&t.active_informer_mask, reply + kStatsReplyInformerMaskOff, sizeof(uint32_t));
        t.informers_reported = true;
    }
    if (reply && len >= kStatsReplyInformerDroppedOff + kStatsInformerSlots * sizeof(uint64_t)) {
        std::memcpy(t.informer_dropped, reply + kStatsReplyInformerDroppedOff,
                    kStatsInformerSlots * sizeof(uint64_t));
        t.dropped_reported = true;
    }
    // InformerPartialMask: a bit per informer whose coverage is partial. FILE partial means the
    // volumes mounted after START are not traced. Older replies carry a zero there (the old
    // reserved word), so the bit reads as "not partial".
    if (reply && len >= kStatsReplyPartialMaskOff + sizeof(uint32_t)) {
        std::memcpy(&t.informer_partial_mask, reply + kStatsReplyPartialMaskOff, sizeof(uint32_t));
        t.file_partial = (t.informer_partial_mask & PRY_TRACE_CLASS_BIT(PRY_TRC_FILE)) != 0;
    }
    if (reply && len >= kStatsReplyIrqlSkipsOff + sizeof(uint64_t)) {
        std::memcpy(&t.irql_skips, reply + kStatsReplyIrqlSkipsOff, sizeof(uint64_t));
    }
    // M7 (ABI 19): the syscall summary. SyscallState and SyscallReason are UINT32 at 256 and 260; the
    // counters are UINT64 from 264 (Stored, Counted, KmodeExcluded, RingDropped, Toctou, Emitted).
    if (reply && len >= kStatsReplySyscallBytes) {
        t.syscall_reported = true;
        std::memcpy(&t.syscall_state, reply + kStatsReplySyscallStateOff, sizeof(uint32_t));
        std::memcpy(&t.syscall_reason, reply + kStatsReplySyscallStateOff + 4, sizeof(uint32_t));
        std::memcpy(&t.syscall_stored, reply + kStatsReplySyscallStoredOff + 0, sizeof(uint64_t));
        std::memcpy(&t.syscall_counted, reply + kStatsReplySyscallStoredOff + 8, sizeof(uint64_t));
        std::memcpy(&t.syscall_kmode_excluded, reply + kStatsReplySyscallStoredOff + 16, sizeof(uint64_t));
        std::memcpy(&t.syscall_ring_dropped, reply + kStatsReplySyscallStoredOff + 24, sizeof(uint64_t));
        std::memcpy(&t.syscall_toctou, reply + kStatsReplySyscallStoredOff + 32, sizeof(uint64_t));
        std::memcpy(&t.syscall_emitted, reply + kStatsReplySyscallStoredOff + 40, sizeof(uint64_t));
    }
    return t;
}

// ---- M7 syscall tier (hal_etw): neutral shapes ----
// The driver side is the SYSCALL_* IOCTLs (0x8D9..0x8DE, comm/abi/trace.h above
// @@TRACE_ABI_SYSCALL_END). Arming is two-phase: LEARN opens a learn window for the calibration
// thread, the agent makes its calibration syscalls, then COMMIT verifies them and installs the hook.
// The arm holds a reference until a START of a syscall-class session takes it over. CommTraceDriver
// maps these shapes onto PRY_SYS_* (comm/abi/trace.h); the fake implements them in tests.
struct SyscallArmRequest {
    uint32_t session = 0;            // driver slot 1..4 that the START of the session will use
    uint32_t phase = 0;              // PRY_SYS_PHASE_LEARN (1) or PRY_SYS_PHASE_COMMIT (2)
    uint32_t flags = 0;              // PRY_SYS_ARMF_* (LEARN)
    uint32_t slot_offset = 0;        // 0 = PRY_SYS_SLOT_DEFAULT
    uint32_t table_version = 0;      // expected dword 0 of HalPrivateDispatchTable (0 = any)
    uint32_t build = 0;              // the agent's view (informative; the driver checks its own)
    uint32_t ubr = 0;                // the UBR read from the registry (the driver requires 9457)
    uint32_t calib_pid = 0;          // LEARN: the calibration process
    uint32_t calib_tid = 0;          // LEARN: the calibration thread (only its SysCallEnter events are learned)
    uint32_t ssn_qip = 0;            // SSN of NtQueryInformationProcess (magic samples)
    uint32_t ssn_create_thread_ex = 0;   // SSN of NtCreateThreadEx (the 11-argument check)
    uint32_t ssn_get_cpu = 0;        // SSN of NtGetCurrentProcessorNumber (learn filler, 0 = none)
    uint32_t magic_count = 0;        // COMMIT: samples in magic (1..32)
    uint64_t magic[32][5] = {};      // COMMIT: args 1..5 of sample i (the values the agent passed in LEARN)
    uint64_t magic11[11] = {};       // COMMIT: args 1..11 of the NtCreateThreadEx call
    bool vbs_running = false;        // LEARN: the agent's Win32_DeviceGuard / registry observation (PRY_SYS_ARMF_VBS_RUNNING)
};

// The SYSCALL_ARM input block of a request (LEARN or COMMIT). The block is zeroed first: Reserved[] must be zero (the
// driver refuses LEARN otherwise), and HookId / HeaderA / HeaderB 0 select the driver's defaults. Shared by the comm
// layer and the tests, so the fields the driver reads are checked where they are set.
inline void FillSyscallArmIn(const SyscallArmRequest& req, PRY_SYS_ARM_IN* in)
{
    std::memset(in, 0, sizeof(*in));
    in->SessionId = req.session;
    in->Phase = req.phase;
    in->Flags = req.flags | (req.vbs_running ? PRY_SYS_ARMF_VBS_RUNNING : 0u);
    in->SlotOffset = req.slot_offset;
    in->TableVersion = req.table_version;
    in->Build = req.build;
    in->Ubr = req.ubr;
    in->HookId = 0;
    in->HeaderA = 0;
    in->HeaderB = 0;
    in->CalibPid = req.calib_pid;
    in->CalibTid = req.calib_tid;
    in->SsnQip = req.ssn_qip;
    in->SsnCreateThreadEx = req.ssn_create_thread_ex;
    in->SsnGetCpu = req.ssn_get_cpu;
    in->MagicCount = req.magic_count;
    std::memcpy(in->Magic, req.magic, sizeof(in->Magic));
    std::memcpy(in->Magic11, req.magic11, sizeof(in->Magic11));
}

// ARM_OUT.Stage packs the calibration stage (low 16 bits, PRY_SYS_STAGE_*) and the COMMIT sub-stage (high 16 bits,
// PRY_SYS_SUB_*). The comm layer and the tests split it with this one rule.
inline void SplitArmStage(uint32_t packed, uint32_t* stage, uint32_t* fail_sub)
{
    *stage = packed & PRY_SYS_STAGE_MASK;
    *fail_sub = packed >> PRY_SYS_SUB_SHIFT;
}

struct SyscallArmReply {
    uint32_t status = 0;             // NTSTATUS of the call
    uint32_t reason = 0;             // PRY_SYS_R_* (0 = ok): the typed refusal
    uint32_t state = 0;              // PRY_SYS_STATE_* after the call
    uint32_t stage = 0;              // PRY_SYS_STAGE_* (low 16 bits of ARM_OUT.Stage) that failed (refusals)
    uint32_t fail_sub = 0;           // PRY_SYS_SUB_* (high 16 bits of ARM_OUT.Stage): the COMMIT sub-stage (0 = none)
    uint32_t nt_count = 0;           // KiServiceTable entries (static stage)
    uint32_t w32_count = 0;
    uint32_t learn_events = 0;       // learn events captured (LEARN)
    uint32_t arg_unit = 0;           // ARM_OUT.ArgUnit: bytes per KiArgumentTable unit (PRY_SYS_ARG_UNIT, 4); must be 4
    // The rest of ARM_OUT, for the calibration diagnostics (logged, never decided on).
    uint32_t ki_service_rva = 0;
    uint32_t orig_rva = 0;
    uint32_t caller_ra_rva = 0;
    uint32_t rip_off = 0;
    int32_t rax_off = 0;
    int32_t arg_off[5] = {};
    uint32_t stack_args_contig = 0;
    uint32_t build = 0;
    uint32_t ubr = 0;
    uint32_t slot_offset = 0;
    std::string extra;               // driver fields the agent does not model by name (e.g. a failure sub-stage), as text
};

struct SyscallDisarmReply {
    uint32_t status = 0;
    uint32_t reason = 0;             // PRY_SYS_R_SESSIONS_HOLD_ARM when a session still holds the arm
    uint32_t state = 0;              // PRY_SYS_STATE_* after the call
    uint32_t restored = 0;           // 1 = this call restored the slot
    uint32_t slot_matches_orig = 0;  // 1 = the slot holds the original value after the call
    uint32_t inflight_at_restore = 0;
};

// Driver-wide syscall counters and state (SYSCALL_STATS). `armed` is State != DISARMED.
struct SyscallStatsReply {
    bool armed = false;
    uint32_t state = 0;              // PRY_SYS_STATE_*
    uint32_t refuse = 0;             // last refusal reason the driver recorded (PRY_SYS_R_*)
    uint32_t refs = 0;               // syscall references (arm + sessions)
    uint32_t policy_store = 0;       // SSNs with the STORE policy
    uint64_t calls = 0;              // forwarder entries, any process
    uint64_t stored = 0;             // events staged for STORE
    uint64_t emitted = 0;            // SYSCALL / OBJECT records written by the decode thread
    uint64_t counted = 0;            // syscalls counted (COUNT_ONLY)
    uint64_t kmode_dropped = 0;      // nested kernel-mode calls: counted, never emitted as process syscalls
    uint64_t ring_dropped = 0;       // staging ring overwritten before decode
    uint64_t toctou = 0;             // records flagged TOCTOU_OR_UNRESOLVED
    uint64_t decoded = 0;            // records with decoded target or object fields
    uint32_t arg_unit = 0;           // STATS ArgUnit (PRY_SYS_ARG_UNIT; 0 when not armed)
    // Diagnostics (logged, never decided on).
    uint32_t hook_live = 0;
    uint32_t inflight = 0;
    uint32_t tracked_with_block = 0;
    uint64_t caller_match = 0;       // SysCallEnter from the committed return address (or the learn TID)
    uint64_t filtered_out = 0;
    uint64_t other_hook_ids = 0;
    uint64_t scan_miss = 0;
    uint64_t block_overflow = 0;
    uint64_t learn_events = 0;       // learn events captured
    uint64_t ra_rejected = 0;        // learn events dropped for another return address
    // The last COMMIT's calibration facts (STATS CalibFailSub / CalibMatched / CalibOutliers).
    uint32_t calib_fail_sub = 0;     // PRY_SYS_SUB_* of the last COMMIT refusal (0 = none or no COMMIT yet)
    uint32_t calib_matched = 0;      // magic samples matched to a learned event at the last COMMIT
    uint32_t calib_outliers = 0;     // matched samples that disagreed with the winning offsets, plus duplicates
};

// One per-(process, SSN) counter row (SYSCALL_COUNTERS, per tracked process). pid + create_time is the
// process identity (the create time comes from the tracked set).
struct SyscallCounterRow {
    uint32_t pid = 0;
    uint64_t create_time = 0;
    uint32_t ssn = 0;
    uint64_t count = 0;
};

// Table facts (SYSCALL_SSNMAP): entry counts and the per-entry stack-argument byte counts
// (KiArgumentTable for nt, the win32k table for 0x1000|i). nargs = 4 + bytes / 4.
struct SyscallSsnMapReply {
    uint32_t nt_count = 0;
    uint32_t w32_count = 0;
    uint32_t table_version = 0;
    std::vector<uint32_t> nt_arg_bytes;
    std::vector<uint32_t> w32_arg_bytes;
    uint32_t arg_unit = 0;           // SSNMAP ArgUnit: the unit of the ArgBytes division (must be PRY_SYS_ARG_UNIT)
};

// NTSTATUS STATUS_DEVICE_BUSY: a syscall START (and an ARM) while the driver is STUCK returns it, with reason 18.
constexpr uint32_t kNtStatusDeviceBusy = 0x80000011u;

// One TRACE_READ batch: the header plus the packed records that followed it.
struct DriverReadBatch {
    PRY_TRACE_READ_HDR hdr{};
    std::vector<uint8_t> records;   // hdr.Bytes bytes, oldest first, 8-byte padded records
};

// One PAYLOAD_READ batch (M5): the header plus the packed payload records.
struct DriverPayloadBatch {
    PRY_TRACE_PAYLOAD_READ_HDR hdr{};
    std::vector<uint8_t> records;   // hdr.Bytes bytes: PRY_TRACE_PAYLOAD_REC + data, 8-byte padded
};

class ITraceDriver {
public:
    virtual ~ITraceDriver() = default;

    // ABI reported by the driver's PING, or 0 when no driver answers.
    virtual uint32_t AbiVersion() = 0;

    virtual bool Start(const PRY_TRACE_START_IN& in, PRY_TRACE_START_OUT* out, std::string* err) = 0;
    // flags bit0 = keep ring contents for READ (PRY_TRACE_STOP_F_KEEP).
    virtual bool Stop(uint32_t session, uint32_t flags, PRY_TRACE_STOP_OUT* out, std::string* err) = 0;
    virtual bool Heartbeat(uint32_t session, uint32_t lease_ms, PRY_TRACE_HEARTBEAT_OUT* out,
                           std::string* err) = 0;
    // max_bytes = 0 lets the driver fill the whole batch buffer.
    virtual bool Read(uint32_t max_bytes, DriverReadBatch* out, std::string* err) = 0;
    // session 0 = global block only; 1..4 = that session's block is filled too.
    virtual bool Stats(uint32_t session, PRY_TRACE_STATS_OUT* out, std::string* err) = 0;
    // Driver notify-informer status: ProcVariant from NOTIFY_STATS (0 none, 1 Ex routine,
    // 2 classic). The default reports "unavailable", which is what a driver without the
    // notify informer looks like.
    virtual bool NotifyProcVariant(uint32_t* variant, std::string* err)
    {
        (void)variant;
        if (err) *err = "unavailable: driver has no notify stats";
        return false;
    }
    // Stats plus the capability tail. The default reports no tail, which is what
    // a driver without the extension looks like; implementations that can read
    // the full reply override it.
    virtual bool StatsEx(uint32_t session, PRY_TRACE_STATS_OUT* out, TraceStatsTail* tail, std::string* err)
    {
        if (tail) *tail = TraceStatsTail{};
        return Stats(session, out, err);
    }
    virtual bool AddPid(uint32_t session, uint32_t pid, uint32_t flags, std::string* err) = 0;
    virtual bool Tracked(uint32_t session, uint32_t max, std::vector<PRY_TRACE_TRACKED_ENTRY>* out,
                         std::string* err) = 0;

    // FILE payload ring (M5). The defaults report "unavailable", which is what a driver
    // without the capture extension (ABI 18 without 0x8D7/0x8D8) looks like.
    virtual bool ReadPayloads(uint32_t max_bytes, DriverPayloadBatch* out, std::string* err)
    {
        (void)max_bytes;
        (void)out;
        if (err) *err = "unavailable: driver has no payload ring";
        return false;
    }
    // capture_max 0 = off. *out receives the driver's effective cap and ring size.
    virtual bool ConfigPayload(uint32_t session, uint32_t capture_max, PRY_TRACE_PAYLOAD_CONFIG_OUT* out,
                               std::string* err)
    {
        (void)session;
        (void)capture_max;
        (void)out;
        if (err) *err = "unavailable: driver has no payload ring";
        return false;
    }

    // M7 syscall tier. The defaults report "unavailable": a driver without SYSCALL_* IOCTLs.
    // A refusal returns false with reply->reason set (PRY_SYS_R_*).
    virtual bool SyscallArmLearn(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err)
    {
        (void)req;
        (void)reply;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
    virtual bool SyscallArmCommit(const SyscallArmRequest& req, SyscallArmReply* reply, std::string* err)
    {
        (void)req;
        (void)reply;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
    virtual bool SyscallDisarm(uint32_t session, SyscallDisarmReply* reply, std::string* err)
    {
        (void)session;
        (void)reply;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
    virtual bool SyscallStats(SyscallStatsReply* out, std::string* err)
    {
        (void)out;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
    // Per-(process, SSN) counters of the processes the session tracks (every nonzero pair).
    virtual bool SyscallCounters(uint32_t session, std::vector<SyscallCounterRow>* out, std::string* err)
    {
        (void)session;
        (void)out;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
    // Per-SSN policy table (SYSCALL_CONFIG). Sent after LEARN (the table facts decide the entries) and before COMMIT,
    // which installs the hook that reads it; the driver's LEARN does not read the policy.
    virtual bool SyscallConfig(const std::vector<SyscallSsnRule>& rules, std::string* err)
    {
        (void)rules;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
    virtual bool SyscallSsnMap(SyscallSsnMapReply* out, std::string* err)
    {
        (void)out;
        if (err) *err = "unavailable: driver has no syscall source";
        return false;
    }
};

} // namespace pry::trace
