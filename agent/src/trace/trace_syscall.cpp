// agent/src/trace/trace_syscall.cpp — proc_trace M7 syscall tier: names, categories, presets (pure).

#include "src/trace/trace_syscall.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <mutex>
#include <unordered_map>

namespace pry::trace {

namespace {

std::string Lower(std::string_view s)
{
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

struct NameCategory {
    const char* name;
    SyscallCategory cat;
};

// Category by name. Names not listed are kOther. Spike-2 (docs/plans/2026-12-01-syscall-spike-2-report.md)
// measured this set as the hot wait/yield/event noise; it is COUNT_ONLY in every preset.
const NameCategory kCategories[] = {
    {"NtCreateProcess", SyscallCategory::kProcess},
    {"NtCreateProcessEx", SyscallCategory::kProcess},
    {"NtCreateUserProcess", SyscallCategory::kProcess},
    {"NtTerminateProcess", SyscallCategory::kProcess},
    {"NtOpenProcess", SyscallCategory::kProcess},
    {"NtSuspendProcess", SyscallCategory::kProcess},
    {"NtResumeProcess", SyscallCategory::kProcess},
    {"NtSetInformationProcess", SyscallCategory::kProcess},
    {"NtCreateThread", SyscallCategory::kThread},
    {"NtCreateThreadEx", SyscallCategory::kThread},
    {"NtTerminateThread", SyscallCategory::kThread},
    {"NtOpenThread", SyscallCategory::kThread},
    {"NtSuspendThread", SyscallCategory::kThread},
    {"NtResumeThread", SyscallCategory::kThread},
    {"NtAlertResumeThread", SyscallCategory::kThread},
    {"NtSetContextThread", SyscallCategory::kThread},
    {"NtGetContextThread", SyscallCategory::kThread},
    {"NtQueueApcThread", SyscallCategory::kThread},
    {"NtQueueApcThreadEx", SyscallCategory::kThread},
    {"NtQueueApcThreadEx2", SyscallCategory::kThread},
    {"NtSetInformationThread", SyscallCategory::kThread},
    {"NtAllocateVirtualMemory", SyscallCategory::kMemory},
    {"NtAllocateVirtualMemoryEx", SyscallCategory::kMemory},
    {"NtFreeVirtualMemory", SyscallCategory::kMemory},
    {"NtProtectVirtualMemory", SyscallCategory::kMemory},
    {"NtWriteVirtualMemory", SyscallCategory::kMemory},
    {"NtReadVirtualMemory", SyscallCategory::kMemory},
    {"NtQueryVirtualMemory", SyscallCategory::kMemory},
    {"NtFlushVirtualMemory", SyscallCategory::kMemory},
    {"NtLockVirtualMemory", SyscallCategory::kMemory},
    {"NtMapViewOfSection", SyscallCategory::kMemory},
    {"NtMapViewOfSectionEx", SyscallCategory::kMemory},
    {"NtUnmapViewOfSection", SyscallCategory::kMemory},
    {"NtUnmapViewOfSectionEx", SyscallCategory::kMemory},
    {"NtCreateSection", SyscallCategory::kSection},
    {"NtCreateSectionEx", SyscallCategory::kSection},
    {"NtOpenSection", SyscallCategory::kSection},
    {"NtExtendSection", SyscallCategory::kSection},
    {"NtDuplicateObject", SyscallCategory::kHandleDup},
    {"NtDuplicateToken", SyscallCategory::kToken},
    {"NtOpenProcessToken", SyscallCategory::kToken},
    {"NtOpenProcessTokenEx", SyscallCategory::kToken},
    {"NtOpenThreadToken", SyscallCategory::kToken},
    {"NtOpenThreadTokenEx", SyscallCategory::kToken},
    {"NtAdjustPrivilegesToken", SyscallCategory::kToken},
    {"NtAdjustGroupsToken", SyscallCategory::kToken},
    {"NtSetInformationToken", SyscallCategory::kToken},
    {"NtImpersonateThread", SyscallCategory::kToken},
    {"NtImpersonateAnonymousToken", SyscallCategory::kToken},
    {"NtCreateToken", SyscallCategory::kToken},
    {"NtCreateTokenEx", SyscallCategory::kToken},
    {"NtFilterToken", SyscallCategory::kToken},
    {"NtFilterTokenEx", SyscallCategory::kToken},
    {"NtCreateJobObject", SyscallCategory::kJob},
    {"NtOpenJobObject", SyscallCategory::kJob},
    {"NtAssignProcessToJobObject", SyscallCategory::kJob},
    {"NtSetInformationJobObject", SyscallCategory::kJob},
    {"NtTerminateJobObject", SyscallCategory::kJob},
    {"NtCreateMutant", SyscallCategory::kObject},
    {"NtOpenMutant", SyscallCategory::kObject},
    {"NtCreateNamedPipeFile", SyscallCategory::kObject},
    {"NtAlpcCreatePort", SyscallCategory::kObject},
    {"NtAlpcConnectPort", SyscallCategory::kObject},
    {"NtAlpcConnectPortEx", SyscallCategory::kObject},
    {"NtLoadDriver", SyscallCategory::kDriver},
    {"NtUnloadDriver", SyscallCategory::kDriver},
    {"NtDebugActiveProcess", SyscallCategory::kDebug},
    {"NtRemoveProcessDebug", SyscallCategory::kDebug},
    {"NtCreateDebugObject", SyscallCategory::kDebug},
    {"NtDebugContinue", SyscallCategory::kDebug},
    {"NtWaitForDebugEvent", SyscallCategory::kDebug},
    {"NtSetInformationDebugObject", SyscallCategory::kDebug},
    {"NtSystemDebugControl", SyscallCategory::kDebug},
    {"NtCreateFile", SyscallCategory::kFile},
    {"NtOpenFile", SyscallCategory::kFile},
    {"NtReadFile", SyscallCategory::kFile},
    {"NtWriteFile", SyscallCategory::kFile},
    {"NtDeleteFile", SyscallCategory::kFile},
    {"NtSetInformationFile", SyscallCategory::kFile},
    {"NtQueryInformationFile", SyscallCategory::kFile},
    {"NtQueryDirectoryFile", SyscallCategory::kFile},
    {"NtQueryDirectoryFileEx", SyscallCategory::kFile},
    {"NtDeviceIoControlFile", SyscallCategory::kFile},
    {"NtFsControlFile", SyscallCategory::kFile},
    {"NtFlushBuffersFile", SyscallCategory::kFile},
    {"NtQueryAttributesFile", SyscallCategory::kFile},
    {"NtQueryFullAttributesFile", SyscallCategory::kFile},
    {"NtQueryVolumeInformationFile", SyscallCategory::kFile},
    {"NtSetVolumeInformationFile", SyscallCategory::kFile},
    {"NtLockFile", SyscallCategory::kFile},
    {"NtUnlockFile", SyscallCategory::kFile},
    {"NtOpenKey", SyscallCategory::kReg},
    {"NtOpenKeyEx", SyscallCategory::kReg},
    {"NtOpenKeyTransacted", SyscallCategory::kReg},
    {"NtOpenKeyTransactedEx", SyscallCategory::kReg},
    {"NtCreateKey", SyscallCategory::kReg},
    {"NtCreateKeyTransacted", SyscallCategory::kReg},
    {"NtSetValueKey", SyscallCategory::kReg},
    {"NtDeleteValueKey", SyscallCategory::kReg},
    {"NtDeleteKey", SyscallCategory::kReg},
    {"NtQueryValueKey", SyscallCategory::kReg},
    {"NtEnumerateKey", SyscallCategory::kReg},
    {"NtEnumerateValueKey", SyscallCategory::kReg},
    {"NtQueryKey", SyscallCategory::kReg},
    {"NtRenameKey", SyscallCategory::kReg},
    {"NtLoadKey", SyscallCategory::kReg},
    {"NtLoadKey2", SyscallCategory::kReg},
    {"NtLoadKeyEx", SyscallCategory::kReg},
    {"NtSaveKey", SyscallCategory::kReg},
    {"NtSaveKeyEx", SyscallCategory::kReg},
    {"NtFlushKey", SyscallCategory::kReg},
    {"NtNotifyChangeKey", SyscallCategory::kReg},
    {"NtNotifyChangeMultipleKeys", SyscallCategory::kReg},
    {"NtYieldExecution", SyscallCategory::kWaitNoise},
    {"NtDelayExecution", SyscallCategory::kWaitNoise},
    {"NtWaitForSingleObject", SyscallCategory::kWaitNoise},
    {"NtWaitForMultipleObjects", SyscallCategory::kWaitNoise},
    {"NtWaitForAlertByThreadId", SyscallCategory::kWaitNoise},
    {"NtAlertThreadByThreadId", SyscallCategory::kWaitNoise},
    {"NtQueryPerformanceCounter", SyscallCategory::kWaitNoise},
    {"NtGetCurrentProcessorNumber", SyscallCategory::kWaitNoise},
    {"NtGetCurrentProcessorNumberEx", SyscallCategory::kWaitNoise},
    {"NtReleaseSemaphore", SyscallCategory::kWaitNoise},
    {"NtSetEvent", SyscallCategory::kWaitNoise},
    {"NtResetEvent", SyscallCategory::kWaitNoise},
    {"NtClearEvent", SyscallCategory::kWaitNoise},
    {"NtRemoveIoCompletion", SyscallCategory::kWaitNoise},
    {"NtRemoveIoCompletionEx", SyscallCategory::kWaitNoise},
    {"NtSetIoCompletion", SyscallCategory::kWaitNoise},
    {"NtWaitForWorkViaWorkerFactory", SyscallCategory::kWaitNoise},
    {"NtReleaseWorkerFactoryWorker", SyscallCategory::kWaitNoise},
    {"NtCallbackReturn", SyscallCategory::kWaitNoise},
    {"NtUserPeekMessage", SyscallCategory::kWaitNoise},
};

struct NameObjectOp {
    const char* name;
    uint16_t op;
};

// OBJECT-class ops (comm/abi/trace.h PRY_TRACE_OP_OBJECT_*).
const NameObjectOp kObjectOps[] = {
    {"NtCreateMutant", 1},
    {"NtOpenMutant", 1},
    {"NtCreateSection", 2},
    {"NtCreateSectionEx", 2},
    {"NtOpenSection", 2},
    {"NtCreateNamedPipeFile", 3},
    {"NtAlpcCreatePort", 4},
    {"NtAlpcConnectPort", 4},
    {"NtAlpcConnectPortEx", 4},
    {"NtDuplicateToken", 5},
    {"NtOpenProcessToken", 5},
    {"NtOpenProcessTokenEx", 5},
    {"NtOpenThreadToken", 5},
    {"NtOpenThreadTokenEx", 5},
    {"NtCreateToken", 5},
    {"NtCreateTokenEx", 5},
    {"NtImpersonateAnonymousToken", 5},
    {"NtCreateJobObject", 6},
    {"NtOpenJobObject", 6},
};

// Decode kind per syscall name (the driver reads the arguments of the kind; see SyscallDecodeKind).
struct DecodeKindDef {
    const char* name;
    uint8_t kind;
};
const DecodeKindDef kDecodeKinds[] = {
    {"NtAllocateVirtualMemory", kDkVmAlloc},
    {"NtAllocateVirtualMemoryEx", kDkVmAlloc},
    {"NtFreeVirtualMemory", kDkProcA1},
    {"NtProtectVirtualMemory", kDkVmProtect},
    {"NtWriteVirtualMemory", kDkVmWrite},
    {"NtReadVirtualMemory", kDkVmWrite},
    {"NtQueryVirtualMemory", kDkProcA1},
    {"NtMapViewOfSection", kDkMapView},
    {"NtMapViewOfSectionEx", kDkMapView},
    {"NtUnmapViewOfSection", kDkProcA1},
    {"NtCreateThreadEx", kDkCreateThread},
    {"NtTerminateProcess", kDkProcA1},
    {"NtSuspendProcess", kDkProcA1},
    {"NtResumeProcess", kDkProcA1},
    {"NtDebugActiveProcess", kDkProcA1},
    {"NtSuspendThread", kDkThreadA1},
    {"NtResumeThread", kDkThreadA1},
    {"NtQueueApcThread", kDkApc},
    {"NtQueueApcThreadEx", kDkApc},
    {"NtSetContextThread", kDkThreadCtx},
    {"NtGetContextThread", kDkThreadCtx},
    {"NtCreateSection", kDkSectionCreate},
    {"NtCreateSectionEx", kDkSectionCreate},
    {"NtDuplicateObject", kDkDup},
    {"NtDuplicateToken", kDkTokenA1},
    {"NtOpenProcessToken", kDkProcA1},
    {"NtOpenProcessTokenEx", kDkProcA1},
    {"NtOpenThreadToken", kDkThreadA1},
    {"NtOpenThreadTokenEx", kDkThreadA1},
    {"NtImpersonateThread", kDkThreadA1},
    {"NtCreateMutant", kDkOaA3},
    {"NtOpenMutant", kDkOaA3},
    {"NtCreateNamedPipeFile", kDkOaA3},
    {"NtCreateJobObject", kDkOaA3},
    {"NtOpenJobObject", kDkOaA3},
    {"NtCreateFile", kDkOaA3},
    {"NtOpenFile", kDkOaA3},
};

const std::unordered_map<std::string, SyscallCategory>& CategoryIndex()
{
    static const std::unordered_map<std::string, SyscallCategory> index = [] {
        std::unordered_map<std::string, SyscallCategory> m;
        for (const auto& e : kCategories) m.emplace(Lower(e.name), e.cat);
        return m;
    }();
    return index;
}

}  // namespace

std::vector<std::string> DefaultSyscallBuildAllowlist()
{
    return {"26200.9457"};
}

const char* SyscallPresetName(SyscallPreset p)
{
    switch (p) {
    case SyscallPreset::kInjection: return "injection";
    case SyscallPreset::kStandard: return "standard";
    case SyscallPreset::kAll: return "all";
    case SyscallPreset::kCustom: return "custom";
    }
    return "standard";
}

std::optional<SyscallPreset> SyscallPresetFromName(std::string_view name)
{
    const std::string n = Lower(name);
    if (n == "injection") return SyscallPreset::kInjection;
    if (n == "standard") return SyscallPreset::kStandard;
    if (n == "all") return SyscallPreset::kAll;
    if (n == "custom") return SyscallPreset::kCustom;
    return std::nullopt;
}

const char* SyscallRefuseKind(SyscallRefuse r)
{
    switch (r) {
    case SyscallRefuse::kNone: return "";
    case SyscallRefuse::kVbsHvciOn: return "vbs_hvci_on";
    case SyscallRefuse::kKernelDebugger: return "kernel_debugger";
    case SyscallRefuse::kBuildNotAllowlisted: return "build_not_allowlisted";
    case SyscallRefuse::kCalibrationFailed: return "calibration_failed";
    case SyscallRefuse::kLoggerOrPmcBusy: return "logger_or_pmc_busy";
    case SyscallRefuse::kCostNotAccepted: return "cost_not_accepted";
    case SyscallRefuse::kHalEtwDisabled: return "hal_etw_disabled";
    case SyscallRefuse::kPmcSourceMissing: return "pmc_source_missing";
    case SyscallRefuse::kStuck: return "stuck";
    case SyscallRefuse::kDisarmRefused: return "disarm_refused";
    case SyscallRefuse::kUnknown: return "unknown";
    }
    return "unknown";
}

std::optional<SyscallRefuse> SyscallRefuseFromKind(std::string_view kind)
{
    for (SyscallRefuse r : {SyscallRefuse::kVbsHvciOn, SyscallRefuse::kKernelDebugger,
                            SyscallRefuse::kBuildNotAllowlisted, SyscallRefuse::kCalibrationFailed,
                            SyscallRefuse::kLoggerOrPmcBusy, SyscallRefuse::kCostNotAccepted,
                            SyscallRefuse::kHalEtwDisabled, SyscallRefuse::kPmcSourceMissing,
                            SyscallRefuse::kStuck, SyscallRefuse::kDisarmRefused}) {
        if (kind == SyscallRefuseKind(r)) return r;
    }
    return std::nullopt;
}

std::string SyscallRefuseHint(SyscallRefuse r)
{
    switch (r) {
    case SyscallRefuse::kVbsHvciOn:
        return "virtualization-based security or HVCI is on; the hal_etw source needs it off (lab machines only)";
    case SyscallRefuse::kKernelDebugger:
        return "a kernel debugger is attached; detach it, the PatchGuard state cannot be judged while it is";
    case SyscallRefuse::kBuildNotAllowlisted:
        return "this Windows build (UBR) is not on the hal_etw allow-list (trace.syscall_build_allowlist)";
    case SyscallRefuse::kCalibrationFailed:
        return "the driver could not verify the hook offsets on this build; the source refuses to arm";
    case SyscallRefuse::kLoggerOrPmcBusy:
        return "the ETW system logger or the PMC counter is in use by another session or tool; stop it and retry";
    case SyscallRefuse::kCostNotAccepted:
        return "the system-wide cost (about +240 ns per syscall while on) was not accepted: set syscall_accept_cost=true";
    case SyscallRefuse::kHalEtwDisabled:
        return "the hal_etw source is disabled on this agent (start the agent with --allow-hal-etw)";
    case SyscallRefuse::kPmcSourceMissing:
        return "the PMC profile source used by the trigger is not listed on this machine";
    case SyscallRefuse::kStuck:
        return "the driver could not restore an earlier hook in time and refuses new arms until it drains (reboot if it persists)";
    case SyscallRefuse::kDisarmRefused:
        return "the driver refused to restore the hook (SYSCALL_DISARM) and the syscall arm is still held; the agent retries "
               "while it is armed, or stop the session again";
    case SyscallRefuse::kUnknown:
    case SyscallRefuse::kNone:
        return "";
    }
    return "";
}

bool VbsRefuseFromWmi(const VbsWmiFacts& facts, std::string* why)
{
    auto set = [why](const std::string& text) {
        if (why) *why = text;
    };
    if (!facts.status_read) {
        set("Win32_DeviceGuard VirtualizationBasedSecurityStatus could not be read: the VBS state is unknown");
        return true;
    }
    if (!facts.running_read) {
        set("Win32_DeviceGuard SecurityServicesRunning could not be read: the VBS state is unknown");
        return true;
    }
    if (facts.status != 0) {
        set("Win32_DeviceGuard VirtualizationBasedSecurityStatus is " + std::to_string(facts.status) +
            " (virtualization-based security is on or configured)");
        return true;
    }
    for (uint32_t id : facts.running) {
        if (id != 0) {
            set("Win32_DeviceGuard SecurityServicesRunning reports service " + std::to_string(id) +
                " running (1 Credential Guard, 2 HVCI)");
            return true;
        }
    }
    return false;
}

namespace {

// Edit distance, case-folded inputs. Small inputs only (syscall names).
size_t EditDistance(const std::string& a, const std::string& b)
{
    std::vector<size_t> prev(b.size() + 1), cur(b.size() + 1);
    for (size_t j = 0; j <= b.size(); ++j) prev[j] = j;
    for (size_t i = 1; i <= a.size(); ++i) {
        cur[0] = i;
        for (size_t j = 1; j <= b.size(); ++j) {
            const size_t sub = prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1);
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, sub});
        }
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

std::string FoldCase(std::string_view s)
{
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

}  // namespace

std::vector<std::string> NearestSyscallNames(std::string_view raw, const std::vector<std::string>& valid, size_t max)
{
    const std::string want = FoldCase(raw);
    // score: 0 contains the raw name, 1 the raw name contains it, 2 + distance otherwise (within the bound).
    std::vector<std::pair<size_t, std::string>> scored;
    const size_t bound = 3 + want.size() / 3;
    for (const std::string& v : valid) {
        const std::string lv = FoldCase(v);
        if (lv.empty()) continue;
        if (lv.find(want) != std::string::npos) {
            scored.emplace_back(0, v);
        } else if (!want.empty() && want.find(lv) != std::string::npos) {
            scored.emplace_back(1, v);
        } else {
            const size_t d = EditDistance(want, lv);
            if (d <= bound) scored.emplace_back(2 + d, v);
        }
    }
    std::sort(scored.begin(), scored.end(), [](const auto& x, const auto& y) {
        return x.first != y.first ? x.first < y.first : x.second < y.second;
    });
    std::vector<std::string> out;
    for (const auto& s : scored) {
        if (out.size() >= max) break;
        out.push_back(s.second);
    }
    return out;
}

const char* SyscallCategoryName(SyscallCategory c)
{
    switch (c) {
    case SyscallCategory::kProcess: return "process";
    case SyscallCategory::kThread: return "thread";
    case SyscallCategory::kMemory: return "memory";
    case SyscallCategory::kSection: return "section";
    case SyscallCategory::kHandleDup: return "handle_dup";
    case SyscallCategory::kToken: return "token";
    case SyscallCategory::kJob: return "job";
    case SyscallCategory::kObject: return "object";
    case SyscallCategory::kDriver: return "driver";
    case SyscallCategory::kDebug: return "debug";
    case SyscallCategory::kFile: return "file";
    case SyscallCategory::kReg: return "reg";
    case SyscallCategory::kWaitNoise: return "wait_noise";
    case SyscallCategory::kOther: return "other";
    }
    return "other";
}

SyscallCategory SyscallCategoryOf(std::string_view name)
{
    const auto& idx = CategoryIndex();
    const auto it = idx.find(Lower(name));
    return it == idx.end() ? SyscallCategory::kOther : it->second;
}

uint16_t SyscallObjectOp(std::string_view name)
{
    const std::string n = Lower(name);
    for (const auto& e : kObjectOps) {
        if (Lower(e.name) == n) return e.op;
    }
    return 0;
}

uint8_t SyscallDecodeKindOf(std::string_view name)
{
    const std::string n = Lower(name);
    for (const auto& e : kDecodeKinds) {
        if (Lower(e.name) == n) return e.kind;
    }
    return kDkNone;
}

uint8_t SyscallObjectVerbOf(std::string_view name)
{
    const std::string n = Lower(name);
    if (n.find("create") != std::string::npos) return 1;   // PRY_TRACE_OBJECT_OP_CREATE
    if (n.find("open") != std::string::npos) return 2;     // PRY_TRACE_OBJECT_OP_OPEN
    return 0;
}

SyscallPolicy CompileSyscallPolicy(const std::vector<SsnEntry>& table, SyscallPreset preset, bool file_informer,
                                   bool reg_informer, bool object_class, const std::vector<std::string>& custom_names)
{
    SyscallPolicy pol;
    pol.preset = preset;

    // Custom names resolve against the table of the build (the SSN map), not the category list: a name
    // that the build exports is valid even when this agent does not categorise it.
    std::vector<std::string> wanted;
    for (const auto& raw : custom_names) {
        const SsnEntry* found = nullptr;
        for (const auto& e : table) {
            if (!e.name.empty() && Lower(e.name) == Lower(raw)) {
                found = &e;
                break;
            }
        }
        if (found == nullptr) {
            pol.unknown_names.push_back(raw);
        } else {
            wanted.push_back(found->name);
        }
    }
    auto in_wanted = [&wanted](const std::string& name) {
        for (const auto& w : wanted) {
            if (Lower(w) == Lower(name)) return true;
        }
        return false;
    };

    std::vector<SsnEntry> sorted = table;
    std::sort(sorted.begin(), sorted.end(), [](const SsnEntry& a, const SsnEntry& b) { return a.ssn < b.ssn; });
    for (const auto& e : sorted) {
        SyscallSsnRule rule;
        rule.ssn = e.ssn;
        rule.object_op = SyscallObjectOp(e.name);
        const bool named = !e.name.empty();
        const SyscallCategory cat = named ? SyscallCategoryOf(e.name) : SyscallCategory::kOther;
        bool store = false;
        switch (preset) {
        case SyscallPreset::kAll:
            store = named;
            break;
        case SyscallPreset::kInjection:
            store = named && (cat == SyscallCategory::kProcess || cat == SyscallCategory::kThread ||
                              cat == SyscallCategory::kMemory || cat == SyscallCategory::kSection ||
                              cat == SyscallCategory::kHandleDup);
            break;
        case SyscallPreset::kStandard:
            if (cat == SyscallCategory::kFile) {
                store = named && !file_informer;
            } else if (cat == SyscallCategory::kReg) {
                store = named && !reg_informer;
            } else {
                store = named && (cat == SyscallCategory::kProcess || cat == SyscallCategory::kThread ||
                                  cat == SyscallCategory::kMemory || cat == SyscallCategory::kSection ||
                                  cat == SyscallCategory::kHandleDup || cat == SyscallCategory::kToken ||
                                  cat == SyscallCategory::kJob || cat == SyscallCategory::kObject ||
                                  cat == SyscallCategory::kDriver || cat == SyscallCategory::kDebug);
            }
            break;
        case SyscallPreset::kCustom:
            store = named && in_wanted(e.name);
            break;
        }
        rule.store = store;
        rule.decode_kind = named ? SyscallDecodeKindOf(e.name) : kDkNone;
        rule.object_verb = rule.object_op != 0 ? SyscallObjectVerbOf(e.name) : 0;
        // An object syscall emits its OBJECT record when the OBJECT class is registered (the driver then
        // does not emit the SYSCALL row for it); otherwise the preset decides.
        if (rule.object_op != 0 && object_class) {
            rule.policy = kSyscallPolicyObject;
        } else {
            rule.policy = store ? kSyscallPolicyStore : kSyscallPolicyCount;
        }
        if (store) {
            ++pol.store_count;
        } else {
            ++pol.count_only_count;
        }
        pol.rules.push_back(rule);
    }
    return pol;
}

std::string SyscallBuildKey(uint32_t build, uint32_t ubr)
{
    return std::to_string(build) + "." + std::to_string(ubr);
}

bool SyscallBuildAllowed(uint32_t build, uint32_t ubr, const std::vector<std::string>& allowlist)
{
    const std::string key = SyscallBuildKey(build, ubr);
    return std::find(allowlist.begin(), allowlist.end(), key) != allowlist.end();
}

namespace {
std::mutex& NameMu()
{
    static std::mutex mu;
    return mu;
}
std::map<uint32_t, std::string>& NameTable()
{
    static std::map<uint32_t, std::string> t;
    return t;
}
}  // namespace

void SetSyscallNames(const std::map<uint32_t, std::string>& names)
{
    std::lock_guard<std::mutex> lk(NameMu());
    NameTable() = names;
}

void ClearSyscallNames()
{
    std::lock_guard<std::mutex> lk(NameMu());
    NameTable().clear();
}

std::string SyscallNameFor(uint32_t ssn)
{
    {
        std::lock_guard<std::mutex> lk(NameMu());
        const auto it = NameTable().find(ssn);
        if (it != NameTable().end()) return it->second;
    }
    char buf[24];
    std::snprintf(buf, sizeof(buf), "ssn_0x%x", static_cast<unsigned>(ssn));
    return buf;
}

}  // namespace pry::trace
