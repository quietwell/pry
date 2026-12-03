// agent/src/trace/trace_syscall_etw.cpp — proc_trace M7: SyscallTrigger ownership and refusals (pure logic).

#include "src/trace/trace_syscall_etw.hpp"

#include <algorithm>

namespace pry::trace {

namespace {

constexpr uint32_t kErrorAlreadyExists = 183;   // ERROR_ALREADY_EXISTS
constexpr uint32_t kPerfInfoSysCallEnterType = 51;

bool HasPrefixW(const std::wstring& s, const char* prefix)
{
    size_t i = 0;
    for (; prefix[i] != '\0'; ++i) {
        if (i >= s.size() || s[i] != static_cast<wchar_t>(prefix[i])) return false;
    }
    return true;
}

}  // namespace

SyscallTrigger::SyscallTrigger(IEtwSystemLogger& etw, std::wstring name, uint32_t pmc_source)
    : etw_(etw), name_(std::move(name)), pmc_source_(pmc_source)
{
}

SyscallRefuse SyscallTrigger::Acquire(const std::string& owner, std::string* detail)
{
    std::lock_guard<std::mutex> lk(mu_);
    auto set = [detail](const std::string& text) {
        if (detail) *detail = text;
    };
    if (!owner_.empty()) {
        if (owner_ == owner && running_) return SyscallRefuse::kNone;
        set("another syscall session (" + owner_ + ") holds the ETW trigger");
        return SyscallRefuse::kLoggerOrPmcBusy;
    }
    std::string pmc_err;
    if (!etw_.PmcSourceListed(pmc_source_, &pmc_err)) {
        if (!pmc_err.empty()) {
            set("the PMC source list could not be read (" + pmc_err + "): the trigger cannot be judged");
            return SyscallRefuse::kUnknown;
        }
        set("PMC source " + std::to_string(pmc_source_) + " is not listed on this machine");
        return SyscallRefuse::kPmcSourceMissing;
    }

    IEtwSystemLogger::StartResult r = etw_.Start(name_, pmc_source_, kPerfInfoSysCallEnterType);
    if (r.error == kErrorAlreadyExists) {
        // The name is ours (PryTrace prefix): a logger of that name with no owner is an orphan.
        etw_.Stop(name_);
        r = etw_.Start(name_, pmc_source_, kPerfInfoSysCallEnterType);
    }
    if (r.error != 0) {
        // A PMC failure leaves the logger started; never keep it without an owner.
        if (r.step >= 2) etw_.Stop(name_);
        set("ETW trigger failed at step " + std::to_string(r.step) + " (Win32 error " + std::to_string(r.error) +
            "): the logger or the PMC counter is in use");
        return SyscallRefuse::kLoggerOrPmcBusy;
    }
    owner_ = owner;
    running_ = true;
    return SyscallRefuse::kNone;
}

void SyscallTrigger::Release(const std::string& owner)
{
    std::lock_guard<std::mutex> lk(mu_);
    if (owner.empty() || owner != owner_) return;
    etw_.Stop(name_);
    owner_.clear();
    running_ = false;
}

bool SyscallTrigger::Running() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return running_;
}

std::string SyscallTrigger::Owner() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return owner_;
}

size_t SyscallTrigger::CleanOrphans()
{
    std::lock_guard<std::mutex> lk(mu_);
    size_t stopped = 0;
    for (const std::wstring& n : etw_.RunningPryLoggers()) {
        if (!HasPrefixW(n, kSyscallLoggerPrefix)) continue;
        if (running_ && n == name_) continue;   // ours, held by an owner
        etw_.Stop(n);
        ++stopped;
    }
    return stopped;
}

void SyscallTrigger::ReleaseAll()
{
    std::lock_guard<std::mutex> lk(mu_);
    if (running_ || !owner_.empty()) etw_.Stop(name_);
    owner_.clear();
    running_ = false;
}

}  // namespace pry::trace
