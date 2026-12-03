// agent/src/trace/trace_syscall_etw.hpp — proc_trace M7: the ETW SYSCALL + PMC trigger (agent-owned).
//
// The hal_etw source needs a system logger with the SYSCALL flag and a PMC event list naming
// SysCallEnter: only then does ETW call the HAL PMC collector on every syscall, which is the
// call the driver hooks (spike report, "ETW syscall + PMC trigger"). The agent starts and stops
// that logger; the driver verifies it fires during calibration and treats silence as idle.
//
// Invariants (contracts section 7):
//   * the logger runs only while one syscall session owns it; Release() stops it when that
//     session stops, is capped, loses its lease, or the agent shuts down;
//   * PryTrace* loggers left by an earlier agent are stopped at startup (CleanOrphans);
//   * a logger slot or PMC configuration held by someone else is a typed refusal
//     (logger_or_pmc_busy), never a silent fallback.
//
// IEtwSystemLogger is the seam: the Windows implementation (trace_syscall_etw_win.cpp) makes the
// documented calls; tests use FakeEtwSystemLogger (agent/tests/trace_syscall_tests.cpp).

#pragma once

#include "src/trace/trace_syscall.hpp"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pry::trace {

class IEtwSystemLogger {
public:
    virtual ~IEtwSystemLogger() = default;

    // Result of Start. step: 0 none, 1 StartTrace, 2 PMC counter source, 3 PMC event list.
    struct StartResult {
        uint32_t error = 0;       // Win32 error, 0 = started
        int step = 0;
    };
    // Starts system logger `name` with the SYSCALL flag, then the PMC source and the SysCallEnter event
    // (`event_type` is the classic PERFINFO event type, 51 on 26200). On a PMC failure the logger is left
    // running for the caller to stop.
    virtual StartResult Start(const std::wstring& name, uint32_t pmc_source, uint32_t event_type) = 0;
    // Stops `name`. 0 when it was stopped or was not running.
    virtual uint32_t Stop(const std::wstring& name) = 0;
    // Running loggers whose names carry kSyscallLoggerPrefix.
    virtual std::vector<std::wstring> RunningPryLoggers() = 0;
    // True when the OS lists `source` as a PMC profile source (TraceQueryInformation TraceProfileSourceListInfo).
    // False with *err empty: listed as absent. False with *err set: the list could not be read (not the same answer).
    virtual bool PmcSourceListed(uint32_t source, std::string* err) = 0;
};

// The real logger (trace_syscall_etw_win.cpp).
std::unique_ptr<IEtwSystemLogger> MakeWindowsEtwSystemLogger();

// Owns the single syscall logger. Thread-safe.
class SyscallTrigger {
public:
    explicit SyscallTrigger(IEtwSystemLogger& etw, std::wstring name = L"PryTraceSyscall",
                            uint32_t pmc_source = kSyscallPmcSourceDefault);

    // Starts the logger for `owner` (a syscall session id). Idempotent for the current owner.
    // Returns kNone when the logger runs for `owner`; otherwise the refusal, with a sentence in *detail.
    SyscallRefuse Acquire(const std::string& owner, std::string* detail);
    // Stops the logger when `owner` holds it. Other owners are ignored.
    void Release(const std::string& owner);
    bool Running() const;
    std::string Owner() const;
    // Stops every PryTrace* logger that no owner holds. Returns how many it stopped.
    size_t CleanOrphans();
    // Releases the owner and stops the logger (agent shutdown).
    void ReleaseAll();

private:
    IEtwSystemLogger& etw_;
    const std::wstring name_;
    const uint32_t pmc_source_;
    mutable std::mutex mu_;
    std::string owner_;
    bool running_ = false;
};

}  // namespace pry::trace
