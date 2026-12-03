// agent/src/trace/trace_syscall_source.hpp — proc_trace M7: the hal_etw source, agent side.
//
// SyscallSourceManager is the one object the session manager talks to for the syscall tier. The
// order is fixed by the driver (comm/abi/trace.h, SYSCALL_ARM): the arm comes BEFORE the START of a
// syscall-class session, and the disarm comes AFTER that session's driver STOP.
//
// Arm (Arm):
//   1. names, with NO driver call and NO trigger: the SSN names of the build (the per-build cache
//      under the trace root when it names the calibration calls, else the on-disk ntdll and win32u
//      stubs). An unknown syscall name is a bad_arg that lists every unknown name, whatever the gates say;
//   2. agent gates: hal_etw_disabled (--allow-hal-etw), cost_not_accepted, build_not_allowlisted
//      (CurrentBuild.UBR against the allow-list), VBS (before anything is touched), one syscall
//      session at a time;
//   3. ETW trigger: the SYSCALL + PMC system logger (logger_or_pmc_busy / pmc_source_missing);
//   4. SYSCALL_ARM LEARN: the driver runs its refuse-to-start checks and fills its table (the table
//      counts and the ArgUnit exist only from this call on: before LEARN the driver reports zero);
//   5. the driver's table facts (SYSCALL_SSNMAP) decide the map: counts, argument counts at the
//      pinned unit, coverage and probes (calibration_failed). A stale cache is rebuilt from the stubs;
//   6. policy compile and SYSCALL_CONFIG (before COMMIT, which installs the hook);
//   7. the calibration calls (magic NtQueryInformationProcess and one NtCreateThreadEx, all with
//      arguments that fail before any side effect), then SYSCALL_ARM COMMIT (the driver publishes
//      its ArgUnit and installs the hook).
//   Every refusal maps to a typed reason. A refusal after LEARN cancels the learn window by DISARM;
//   every refusal releases the trigger. Nothing is left armed or running.
// Disarm (Disarm, after the session's driver STOP): SYSCALL_DISARM and the trigger is released.
// Snapshot reads the counters while the hook is armed; the session manager reads them before a STOP.
//
// Threads: every method is serialised by an internal mutex.

#pragma once

#include "src/trace/trace_driver.hpp"
#include "src/trace/trace_syscall.hpp"
#include "src/trace/trace_syscall_etw.hpp"
#include "src/trace/trace_syscall_ssnmap.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace pry::trace {

// The driver has four trace slots; a syscall session uses one of them.
constexpr uint32_t kMaxDriverSlotsForSyscall = 4;

// The failing step of the post-START smoke check: the "sub=" code of its refusal (the same role
// PRY_SYS_SUB_* plays for a COMMIT refusal; the driver's own sub-stage rides along in the stats line
// the refusal carries). 0 = no failure.
enum SmokeSub : uint32_t {
    kSmokeSubNone = 0,
    kSmokeSubSsnMissing = 1,    // NtGetCurrentProcessorNumber is not in the armed SSN map
    kSmokeSubAddPid = 2,        // the agent process could not be tracked for the session (ADD_PID)
    kSmokeSubCounters = 3,      // SYSCALL_COUNTERS did not answer
    kSmokeSubMismatch = 4,      // the counter moved by anything but exactly N
};
const char* SmokeSubName(uint32_t sub);

// Driver reason codes (PRY_SYS_R_*) mapped to the agent's refusal kinds. Reasons 9 and 10 mean the
// hook or the logger is held by someone else (logger_or_pmc_busy); 8 and 11 to 17 are calibration
// or state failures (calibration_failed); 14 (bad IN block) is an agent bug and maps to unknown.
SyscallRefuse SyscallRefuseFromDriverReason(uint32_t reason);

// One calibration call as made: the diagnostic record (logged after COMMIT).
struct SyscallCalibrationCall {
    uint32_t index = 0;          // 0..31 NtQueryInformationProcess, 32 NtCreateThreadEx
    uint32_t ssn = 0;
    uint32_t arg_count = 0;      // 5 or 11
    uint64_t args[11] = {};      // the values passed (register / stack qwords, unchanged)
    uint32_t status = 0;         // NTSTATUS returned
    uint64_t ticks = 0;          // TSC ticks from before the call to after it
};

// The calibration calls of the LEARN/COMMIT exchange: magic arguments and the values passed.
struct SyscallCalibrationSamples {
    uint32_t count = 0;
    uint64_t magic[32][5] = {};
    uint64_t magic11[11] = {};
    uint32_t tid = 0;                              // the thread that made the calls
    double wall_ms = 0.0;                          // release to done
    std::vector<SyscallCalibrationCall> calls;     // diagnostics (may stay empty in a test stub)
};
// The calibration magic of the COMMIT samples: 32 five-argument NtQueryInformationProcess samples and one 11-argument
// NtCreateThreadEx call. The driver compares args 1..4 as full 64-bit values and args 5..11 on their low dword, and it
// refuses a repeated low dword of args 1..5 across the samples (BAD_ARG, sub-stage magic_not_unique). Fills count,
// magic and magic11; every value is generated here, nothing is passed through unchanged from a caller.
void FillCalibrationMagic(SyscallCalibrationSamples* out);
// True when the samples meet the driver's rule: the low dwords of args 1..5 are distinct across the samples, and the
// low dwords of the 11 values of the NtCreateThreadEx call are distinct. `why` names the first repeat.
bool CalibrationMagicDistinct(const SyscallCalibrationSamples& s, std::string* why);
// Makes the calibration calls while the learn window is open. Returns false when they could not be made.
// When `calibrate_prepare` is not set it runs on the arming thread (tests); the default calibrator is a dedicated,
// parked thread (SyscallCalibThread) and this function is not used.
using SyscallCalibrateFn = std::function<bool(const SyscallArmRequest& learn, SyscallCalibrationSamples* out,
                                             std::string* err)>;

// The default calibration thread. The driver's learn window records EVERY syscall of the calibration thread (first
// PRY_SYS_LEARN_WINDOW_MAX events, QIP/CreateThreadEx only), so the thread that makes the magic calls must make nothing else: this one is
// created and parked BEFORE the LEARN (it spins on an atomic: no syscall), is released by Run() after LEARN, the table
// facts and SYSCALL_CONFIG, makes exactly 32 NtQueryInformationProcess + 1 NtCreateThreadEx calls back to back through
// ntdll function pointers resolved beforehand (arguments pre-computed, all passed as 64-bit values, results and TSC
// stamps stored in pre-allocated arrays), then parks again (no thread exit, no wait) until Finish() after COMMIT.
class SyscallCalibThread {
public:
    SyscallCalibThread(uint32_t ssn_qip, uint32_t ssn_create_thread_ex);
    ~SyscallCalibThread();
    SyscallCalibThread(const SyscallCalibThread&) = delete;
    SyscallCalibThread& operator=(const SyscallCalibThread&) = delete;
    bool Start(std::string* err);                                      // creates and parks the thread
    uint32_t Tid() const;                                              // valid after Start
    bool Run(SyscallCalibrationSamples* out, std::string* err);        // releases it, waits for the 33 calls
    void Finish();                                                     // lets it exit and joins it (idempotent)

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct SyscallSourceOptions {
    bool hal_etw_enabled = false;                       // agent flag --allow-hal-etw
    std::vector<std::string> build_allowlist;           // empty = DefaultSyscallBuildAllowlist()
    std::wstring cache_dir;                             // SSN map cache directory ("" = no cache)
    std::wstring system_dir;                            // "" = GetSystemDirectoryW()
    // Test seams. Defaults: the registry (CurrentBuild + UBR), the files under system_dir, and the
    // calibration calls against this process's ntdll.
    std::function<bool(uint32_t* build, uint32_t* ubr)> read_build;
    std::function<bool(const std::wstring& path, std::vector<uint8_t>* bytes)> read_file;
    SyscallCalibrateFn calibrate;
    // Optional, with `calibrate` (tests): called before LEARN to name the calibration thread (LEARN's CalibTid). Unset
    // with `calibrate` set: the arming thread is the calibration thread (the legacy shape). Both unset: the default
    // dedicated SyscallCalibThread.
    std::function<bool(uint32_t* tid, std::string* err)> calibrate_prepare;
    // Optional, with calibrate_prepare: called when the arm ends (success or refusal) to release what it prepared.
    std::function<void()> calibrate_finish;
    // This agent's process id: the calibration process of the smoke check, and the rows it filters out of
    // the counts (its own syscalls are not the session's). 0 = this process.
    uint32_t agent_pid = 0;
    // The smoke check's NtGetCurrentProcessorNumber calls (n of them, on the calling thread). Default: the
    // real calls; tests inject a stub that moves the counter.
    std::function<void(uint32_t n)> smoke_calls;
    // The agent-side VBS check, before the trigger starts: true = refuse, with the reason in *why. Default: the
    // Win32_DeviceGuard decision (VbsRefuseFromWmi: VirtualizationBasedSecurityStatus, SecurityServicesRunning). A WMI
    // failure refuses (fail closed). The registry is not an input (configured is not running).
    std::function<bool(std::string* why)> vbs_configured;
    // The Win32_DeviceGuard reader under the default decision (vbs_configured unset): fills the facts and returns
    // true, or returns false with *err when WMI gave no answer (then the arm is refused, fail closed). Default: WMI.
    std::function<bool(VbsWmiFacts* facts, std::string* err)> read_vbs_wmi;
    // The agent log (one line per call). The SSN map validation failures are logged here with the unmapped SSNs and
    // their stub bytes. Default: none (the agent wires its log file).
    std::function<void(const std::string& line)> log;
};

struct SyscallArmSpec {
    std::string session_id;
    uint32_t driver_slot = 0;
    SyscallPreset preset = SyscallPreset::kStandard;
    bool accept_cost = false;
    bool file_informer = false;                         // the FILE class is registered for this session
    bool reg_informer = false;                          // the REG class is registered for this session
    bool object_class = false;                          // the OBJECT class is registered for this session
    std::vector<std::string> custom_names;              // kCustom only
};

struct SyscallArmOutcome {
    bool ok = false;
    SyscallRefuse refuse = SyscallRefuse::kNone;        // typed refusal when !ok
    uint32_t driver_reason = 0;                         // PRY_SYS_R_* when the driver refused
    std::string error_kind;                             // "bad_arg" for a malformed spec, else ""
    std::string detail;                                 // one sentence for the operator
    uint32_t store_rules = 0;
    uint32_t count_only_rules = 0;
    std::string map_source;                             // "cache" | "built"
    std::vector<uint32_t> unnamed_ssns;                 // unnamed SSNs of the armed map: labelled ssn_0x<hex>, count-only
    double nt_coverage = 0.0;
    double w32_coverage = 0.0;
    uint32_t nt_count = 0;
    uint32_t w32_count = 0;
    std::string build_key;
};

struct SyscallDisarmOutcome {
    bool ok = false;                                    // the driver answered and the hook is restored
    std::string error;
    // When !ok and the arm is still held: kStuck (the driver could not restore in time) or kDisarmRefused (any other
    // refusal or a transport failure). kNone for a session-held refusal (the caller stops the session first).
    SyscallRefuse refuse = SyscallRefuse::kNone;
};

class SyscallSourceManager {
public:
    SyscallSourceManager(ITraceDriver& driver, IEtwSystemLogger& etw, SyscallSourceOptions opts);

    SyscallArmOutcome Arm(const SyscallArmSpec& spec);
    // Restores the hook for the armed session (after its driver STOP). "" session = whatever is armed.
    // A refused restore keeps the arm and the trigger (the hook may still be installed) and records the typed
    // reason (PendingRefuse); a later Disarm retries it. Only a restore the driver confirms releases them.
    SyscallDisarmOutcome Disarm(const std::string& session_id);
    // The typed reason of a refused restore that is still pending (kNone when none).
    SyscallRefuse PendingRefuse() const;
    // True when `session_id`'s restore was refused earlier and a later Disarm confirmed it (its stored state "stuck" /
    // "disarm_refused" is then history: the hook is restored and the trigger released). Per agent process.
    bool RestoredAfterRefusal(const std::string& session_id) const;
    // Reads the counters and the driver stats of the armed hook. False when nothing is armed or the
    // driver did not answer; `err` (optional) says why.
    bool Snapshot(std::vector<SyscallCounterRow>* out, SyscallStatsReply* stats, std::string* err);
    // Post-START smoke check (the agent's exact-count check, contracts section 7). Call after the driver START
    // of the armed session on `slot`: tracks the agent process for the session (ADD_PID), then requires that
    // exactly N NtGetCurrentProcessorNumber calls move the counter by exactly N. False with *err otherwise.
    // Every refusal names its failing step (sub=, SmokeSub) and carries the SYSCALL_STATS counters of the hook's
    // hot-path stages (calls, caller_match, filtered_out, kmode, scan_miss, other_hook_ids) before and after the
    // calls plus the counter rows of the agent process; the same lines go to the agent log, pass or fail.
    bool Verify(uint32_t slot, std::string* err);
    // Stops every PryTrace* logger that no session holds (agent start).
    size_t CleanOrphans();
    // Disarms and releases everything (agent shutdown). Idempotent.
    void ShutdownAll();

    bool Armed() const;
    std::string ArmedSession() const;
    uint32_t ArmedSlot() const;
    // Map of the armed build (empty before the first Arm).
    uint32_t MapNtCount() const;
    uint32_t MapW32Count() const;

private:
    // Pre-arm: the names of the build, from the cache (names that include the calibration calls) or the stubs.
    bool PreArmNames(uint32_t build, uint32_t ubr, SsnMap* out, bool* from_cache, std::string* err);
    // Post-LEARN: applies the driver's table facts to `names`, validates the map and writes the cache when the
    // map was built from the stubs. A cache that the driver's facts disagree with is rebuilt from the stubs.
    // `required`: the SSNs the session needs named (calibration calls), with the reason shown when one is unnamed.
    bool FinishMap(SsnMap names, bool names_from_cache, const SyscallSsnMapReply& facts, uint32_t build,
                   uint32_t ubr, const std::map<uint32_t, std::string>& required, SsnMap* map,
                   SyscallArmOutcome* out, SyscallRefuse* refuse, std::vector<std::string>* plog,
                   SsnValidation* accepted, bool* write_cache);
    // A refused map: the detail with the unmapped SSNs and up to 16 stub bytes each, also written to the agent log.
    std::string UnmappedDetail(const SsnValidation& v) const;
    uint32_t AgentPid() const;
    bool VbsRefusal(std::string* why) const;   // the default decision over opts_.read_vbs_wmi
    bool ReadModules(SsnMap* map, std::string* err);
    void WriteCache(const SsnMap& map);
    std::wstring CachePathFor(const SsnMap& map) const;

    ITraceDriver& driver_;
    SyscallTrigger trigger_;
    SyscallSourceOptions opts_;
    mutable std::mutex mu_;
    std::string armed_session_;
    uint32_t armed_slot_ = 0;
    SsnMap map_;
    bool map_ready_ = false;
    uint32_t smoke_ssn_ = 0;       // NtGetCurrentProcessorNumber SSN of the armed map (smoke check)
    SyscallRefuse pending_refuse_ = SyscallRefuse::kNone;   // a refused restore (kStuck / kDisarmRefused) (mu_)
    std::set<std::string> restored_after_refusal_;          // sessions whose refused restore was later confirmed (mu_)
};

}  // namespace pry::trace
