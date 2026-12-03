// agent/src/trace/trace_syscall.hpp — proc_trace M7: syscall tier, agent-side policy (pure).
//
// Owns everything the agent decides about the hal_etw syscall source and nothing the driver
// decides: syscall names and their categories, the store presets (injection | standard | all |
// custom) compiled into per-SSN STORE / COUNT_ONLY rules, the decode plan that tells the driver
// which argument carries which handle or pointer, the object-op mapping for the OBJECT class,
// the refusal kinds, the build allow-list, and a process-wide SSN name table that the record
// decoder reads. No Windows headers, no SQLite, no driver calls.
//
// Contracts: docs/plans/2026-12-01-proc-trace-contracts.md section 7.

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pry::trace {

// SSN space: nt (KiServiceTable) entries are 0..nt_count-1; win32k entries are 0x1000 | index.
constexpr uint32_t kWin32kSsnBase = 0x1000;
inline bool IsWin32kSsn(uint32_t ssn) { return ssn >= kWin32kSsnBase; }

// Build pin of the hal_etw source (contracts section 7). The allow-list is the default of
// TraceManagerOptions::syscall_build_allowlist; a test or a future config may replace it.
constexpr const char* kSyscallPinnedBuildMajor = "26200";
std::vector<std::string> DefaultSyscallBuildAllowlist();   // {"26200.9457"}

// The ETW trigger: system logger name prefix (orphans are found by this prefix) and the PMC
// source used for the SysCallEnter trigger (TotalCycles on the spike hardware).
constexpr const char* kSyscallLoggerName = "PryTraceSyscall";
constexpr const char* kSyscallLoggerPrefix = "PryTrace";
constexpr uint32_t kSyscallPmcSourceDefault = 19;

// Options of the syscall source (the START options map: syscall_source, syscall_profile,
// syscall_accept_cost, syscall_ssn_store).
enum class SyscallPreset : uint8_t { kInjection = 0, kStandard = 1, kAll = 2, kCustom = 3 };
const char* SyscallPresetName(SyscallPreset p);
std::optional<SyscallPreset> SyscallPresetFromName(std::string_view name);   // case-insensitive

// Refusal kinds. The first seven mirror the driver's reason codes (names are the wire kinds);
// kPmcSourceMissing is agent-only (the trigger's PMC source is not listed by the OS).
enum class SyscallRefuse : uint8_t {
    kNone = 0,
    kVbsHvciOn,
    kKernelDebugger,
    kBuildNotAllowlisted,
    kCalibrationFailed,
    kLoggerOrPmcBusy,
    kCostNotAccepted,
    kHalEtwDisabled,
    kPmcSourceMissing,
    kStuck,       // the driver could not restore a hook in time (PRY_SYS_R_STUCK): arms are refused until it drains
    kDisarmRefused, // the driver refused SYSCALL_DISARM for another reason: the hook may still be installed (agent-only)
    kUnknown,
};
const char* SyscallRefuseKind(SyscallRefuse r);                  // "vbs_hvci_on", ...
std::optional<SyscallRefuse> SyscallRefuseFromKind(std::string_view kind);
// Operator hint for a refusal, one sentence.
std::string SyscallRefuseHint(SyscallRefuse r);

// The VBS state that Win32_DeviceGuard reports, as the agent reads it (trace_syscall_source.cpp).
struct VbsWmiFacts {
    bool status_read = false;          // VirtualizationBasedSecurityStatus was read (0 off, 1 configured, 2 running)
    uint32_t status = 0;
    bool running_read = false;         // SecurityServicesRunning was read (an array; an empty array is an answer)
    std::vector<uint32_t> running;     // its element values: 0 = no entry, any other = a running service id
};
// The hal_etw refusal decision from the WMI facts. True = refuse, with the reason in *why. VBS "runs" when the status
// is non-zero or any SecurityServicesRunning element is non-zero (1 Credential Guard, 2 HVCI). An array with only zeros
// does not run; an empty array does not run. The configured state (the registry, SecurityServicesConfigured) is not an
// input: the driver's code-integrity check at LEARN decides HVCI. A property that cannot be read fails closed.
bool VbsRefuseFromWmi(const VbsWmiFacts& facts, std::string* why);

// Up to `max` syscall names nearest to `raw`, for a bad_arg message: names that contain `raw`, names that `raw`
// contains, then the closest by edit distance (distance at most 3 + length/3). Case-insensitive; deterministic.
std::vector<std::string> NearestSyscallNames(std::string_view raw, const std::vector<std::string>& valid, size_t max);

// Coarse classes of syscalls. Drive the presets and the built-in profiles (by name).
enum class SyscallCategory : uint8_t {
    kProcess = 0,
    kThread,
    kMemory,
    kSection,
    kHandleDup,
    kToken,
    kJob,
    kObject,      // mutant, named pipe, ALPC port
    kDriver,      // driver and service loading
    kDebug,
    kFile,        // informer territory (FILE)
    kReg,         // informer territory (REG)
    kWaitNoise,   // spike-2 hot-noise list: wait, yield, event, completion, callback return
    kOther,
};
const char* SyscallCategoryName(SyscallCategory c);
SyscallCategory SyscallCategoryOf(std::string_view name);

// OBJECT-class op for a syscall, or 0 when it has none (PRY_TRACE_OP_OBJECT_* values:
// 1 mutant, 2 section, 3 named_pipe, 4 alpc_port, 5 token, 6 job).
uint16_t SyscallObjectOp(std::string_view name);

// Decode kinds: which argument of a syscall the driver reads for its handle or pointer fields
// (PRY_SYS_DK_* in comm/abi/trace.h). The driver owns the reads; the agent only names the kind.
enum SyscallDecodeKind : uint8_t {
    kDkNone = 0,
    kDkProcA1 = 1,         // arg1 = process handle (target pid)
    kDkVmAlloc = 2,        // arg1 process; arg2 *BaseAddress; arg4 *RegionSize
    kDkVmProtect = 3,      // arg1 process; arg2 *BaseAddress; arg3 *RegionSize; arg4 NewProtect
    kDkVmWrite = 4,        // arg1 process; arg2 target address; arg4 size
    kDkThreadA1 = 5,       // arg1 = thread handle (target tid and pid)
    kDkThreadCtx = 6,      // arg1 thread; arg2 *CONTEXT
    kDkCreateThread = 7,   // arg4 process; arg5 start routine
    kDkApc = 8,            // arg1 thread; arg2 APC routine
    kDkSectionCreate = 9,  // arg3 *OBJECT_ATTRIBUTES; stack arg 7 = file handle
    kDkMapView = 10,       // arg1 section; arg2 process; arg3 *BaseAddress; stack arg 7 *ViewSize
    kDkOaA3 = 11,          // arg3 *OBJECT_ATTRIBUTES (name only)
    kDkDup = 12,           // arg1 source process; arg2 source handle; arg3 target process
    kDkTokenA1 = 13,       // arg1 = token or process handle
};
// The decode kind of a syscall name (kDkNone when the driver reads nothing for it).
uint8_t SyscallDecodeKindOf(std::string_view name);
// Object verb of an OBJECT record (PRY_TRACE_OBJECT_OP_*): 1 create, 2 open, 0 none.
uint8_t SyscallObjectVerbOf(std::string_view name);

// Policy per SSN on the wire (PRY_SYS_POLICY_*).
constexpr uint8_t kSyscallPolicyCount = 0;    // per-(pid, SSN) counter only
constexpr uint8_t kSyscallPolicyStore = 1;    // SYSCALL record
constexpr uint8_t kSyscallPolicyObject = 2;   // OBJECT record (object class registered and an object syscall)

constexpr uint8_t kTlvTargetPid = 1;
constexpr uint8_t kTlvTargetTid = 2;
constexpr uint8_t kTlvObjectType = 3;
constexpr uint8_t kTlvNameUtf16 = 4;
constexpr uint8_t kTlvRegionBase = 5;
constexpr uint8_t kTlvRegionSize = 6;
constexpr uint8_t kTlvProtection = 7;
constexpr uint8_t kTlvAccess = 8;
constexpr uint8_t kTlvSectionAttrs = 9;
constexpr uint8_t kTlvFileNameUtf16 = 10;
constexpr uint8_t kTlvApcRoutine = 11;
constexpr uint8_t kTlvContextReg = 12;
constexpr uint8_t kTlvToctou = 13;          // PRY_SYS_TLV_TOCTOU: which fields may be stale (16 bytes)

// One SSN of the target: the name from the SSN map and the argument count from the driver's table.
struct SsnEntry {
    uint32_t ssn = 0;
    std::string name;     // "" = unnamed
    uint8_t nargs = 0;
};

// One compiled rule, sent to the driver as one SYSCALL_CONFIG entry.
struct SyscallSsnRule {
    uint32_t ssn = 0;
    bool store = false;            // the preset stores this SSN as a SYSCALL row (count-only otherwise)
    uint16_t object_op = 0;        // OBJECT op (1 mutant, 2 section, 3 named_pipe, 4 alpc_port, 5 token, 6 job), 0 = none
    uint8_t policy = kSyscallPolicyCount;   // wire policy: OBJECT when the object class is registered, else STORE/COUNT
    uint8_t decode_kind = kDkNone;
    uint8_t object_verb = 0;       // PRY_TRACE_OBJECT_OP_* for an OBJECT record
};

struct SyscallPolicy {
    SyscallPreset preset = SyscallPreset::kStandard;
    std::vector<SyscallSsnRule> rules;             // one per SSN in the table, sorted by ssn
    uint32_t store_count = 0;
    uint32_t count_only_count = 0;
    std::vector<std::string> unknown_names;        // custom names not in the table (refused by the caller)
};

// Compiles a preset into per-SSN rules. `file_informer` / `reg_informer`: the FILE and REG classes are
// registered for this session (standard: file and registry syscalls are COUNT_ONLY then, STORE otherwise).
// `object_class`: the OBJECT class is registered, so object syscalls emit OBJECT records (policy OBJECT).
// `custom_names` is used by kCustom only; names are matched case-insensitively against `table`.
SyscallPolicy CompileSyscallPolicy(const std::vector<SsnEntry>& table, SyscallPreset preset,
                                   bool file_informer, bool reg_informer, bool object_class,
                                   const std::vector<std::string>& custom_names);

// Build allow-list check. `build` is "26200", `ubr` 9457. True when "<build>.<ubr>" is listed.
bool SyscallBuildAllowed(uint32_t build, uint32_t ubr, const std::vector<std::string>& allowlist);
std::string SyscallBuildKey(uint32_t build, uint32_t ubr);

// Process-wide table of SSN -> name, filled from the SSN map of the current build. The record
// decoder reads it (dec/dec_syscall.cpp). Thread-safe.
void SetSyscallNames(const std::map<uint32_t, std::string>& names);
void ClearSyscallNames();
std::string SyscallNameFor(uint32_t ssn);        // "ssn_0x<hex>" when unknown

}  // namespace pry::trace
