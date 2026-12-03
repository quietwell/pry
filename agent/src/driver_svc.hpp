// agent/src/driver_svc.hpp — stopping and deleting the PryDrv service, behind an interface.
//
// UnloadPryService is the one place where the agent decides the driver is gone. It
// releases this process's device handles BEFORE it asks the SCM to stop the service,
// because an open handle keeps the device referenced and the I/O manager will not
// unload the image while one is open. It reports success only once the service reads
// SERVICE_STOPPED. A stop that does not finish in time is an error, never a success.
//
// Everything Win32 sits behind IPryService, so the unload logic runs under test with
// a fake SCM (agent/tests/unit_tests.cpp).
#pragma once

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace pry {

// Driver unload deadlines (config constants: DriverUnloadRequest has no timeout field).
// The stop wait is kUnloadStopTimeoutMs; the whole unload RPC is bounded by kUnloadRpcBudgetMs,
// which is larger, so a stop that pends returns its own typed error before the budget expires.
constexpr uint32_t kUnloadStopTimeoutMs = 10000;
constexpr uint32_t kUnloadRpcBudgetMs = 15000;

// Refusal for an unload while trace sessions are armed (running on the driver): the driver
// would be torn down under live hooks. "" when no session is armed. The typed prefix
// "unload_blocked_trace_active:" becomes OpStatus.kind in the RPC layer.
std::string TraceActiveRefusal(size_t armed_sessions);

// Runs `work` on a helper thread and waits at most budget_ms for its result. A work item that
// outlives the budget is abandoned, not cancelled: its thread finishes on its own, and the
// caller gets "unload_timeout: ..." within the budget. `busy` is held from the start of the work
// until it finishes, so a second unload is refused ("unload_in_progress: ...") while an
// abandoned one still runs.
std::string RunUnloadBounded(std::function<std::string()> work, uint32_t budget_ms,
                             std::shared_ptr<std::atomic<bool>> busy);

class IPryService {
public:
    virtual ~IPryService() = default;
    // dwCurrentState of PryDrv. false with *gle set when it cannot be queried
    // (ERROR_SERVICE_DOES_NOT_EXIST when there is no such service entry).
    virtual bool QueryState(DWORD* state, DWORD* gle) = 0;
    // ControlService(SERVICE_CONTROL_STOP). false with *gle set when the request is refused.
    virtual bool RequestStop(DWORD* gle) = 0;
    // DeleteService. false with *gle set when it is refused.
    virtual bool Delete(DWORD* gle) = 0;
};

// The real service control manager. Every call opens and closes its own handles.
class WinPryService final : public IPryService {
public:
    bool QueryState(DWORD* state, DWORD* gle) override;
    bool RequestStop(DWORD* gle) override;
    bool Delete(DWORD* gle) override;
};

struct UnloadOptions {
    bool delete_service = true;
    uint32_t timeout_ms = kUnloadStopTimeoutMs;   // how long the stop may take to reach SERVICE_STOPPED
    uint32_t poll_ms = 250;                       // state poll interval while the stop is pending
};

// Stops PryDrv and waits for SERVICE_STOPPED. Returns "" only when the service is
// stopped (and deleted when opt.delete_service). Otherwise the error text. A stop that
// is still pending after opt.timeout_ms returns the typed error "unload_pending_handles: ..."
// (the RPC layer turns that prefix into OpStatus.kind).
//
// release_handles runs first: the caller closes its own device handles there.
// sleep_ms is injected, so tests run without wall-clock waits.
std::string UnloadPryService(IPryService& svc, const std::function<void()>& release_handles,
                             const UnloadOptions& opt, const std::function<void(uint32_t)>& sleep_ms);

// Name of an SERVICE_* dwCurrentState value: "stopped", "start_pending", "stop_pending",
// "running", ...; "unknown(N)" for anything else.
std::string ServiceStateName(DWORD state);

} // namespace pry
