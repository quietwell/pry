// agent/src/driver_svc.cpp — PryDrv service stop and delete (see driver_svc.hpp).

#include "driver_svc.hpp"

#include <winsvc.h>

#include <algorithm>
#include <chrono>
#include <exception>
#include <future>
#include <thread>

namespace pry {

namespace {

std::string GleText(DWORD gle)
{
    char buf[512] = {};
    const DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, gle, 0,
                                   buf, sizeof(buf), nullptr);
    std::string text(buf, n);
    while (!text.empty() && (text.back() == '\r' || text.back() == '\n' || text.back() == ' ')) {
        text.pop_back();
    }
    return "error " + std::to_string(gle) + (text.empty() ? std::string() : " (" + text + ")");
}

} // namespace

bool WinPryService::QueryState(DWORD* state, DWORD* gle)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        *gle = GetLastError();
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"PryDrv", SERVICE_QUERY_STATUS);
    if (!svc) {
        *gle = GetLastError();
        CloseServiceHandle(scm);
        return false;
    }
    CloseServiceHandle(scm);
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    const BOOL ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                         sizeof(ssp), &needed);
    if (ok) {
        *state = ssp.dwCurrentState;
    } else {
        *gle = GetLastError();
    }
    CloseServiceHandle(svc);
    return ok != FALSE;
}

bool WinPryService::RequestStop(DWORD* gle)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        *gle = GetLastError();
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"PryDrv", SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        *gle = GetLastError();
        CloseServiceHandle(scm);
        return false;
    }
    CloseServiceHandle(scm);
    SERVICE_STATUS st{};
    const BOOL ok = ControlService(svc, SERVICE_CONTROL_STOP, &st);
    if (!ok) {
        *gle = GetLastError();
    }
    CloseServiceHandle(svc);
    return ok != FALSE;
}

bool WinPryService::Delete(DWORD* gle)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        *gle = GetLastError();
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"PryDrv", DELETE);
    if (!svc) {
        *gle = GetLastError();
        CloseServiceHandle(scm);
        return false;
    }
    CloseServiceHandle(scm);
    const BOOL ok = DeleteService(svc);
    if (!ok) {
        *gle = GetLastError();
    }
    CloseServiceHandle(svc);
    return ok != FALSE;
}

std::string UnloadPryService(IPryService& svc, const std::function<void()>& release_handles,
                             const UnloadOptions& opt, const std::function<void(uint32_t)>& sleep_ms)
{
    // Our own device handles first: nothing this process holds may keep the image referenced.
    if (release_handles) release_handles();

    DWORD state = 0;
    DWORD gle = 0;
    if (!svc.QueryState(&state, &gle)) {
        if (gle == ERROR_SERVICE_DOES_NOT_EXIST) return "PryDrv service not found";
        return "PryDrv service query failed: " + GleText(gle);
    }
    if (state != SERVICE_STOPPED) {
        DWORD sgle = 0;
        if (!svc.RequestStop(&sgle)) {
            // Already stopping or already stopped: the wait below decides. Anything else is a refusal.
            if (sgle != ERROR_SERVICE_NOT_ACTIVE && sgle != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
                return "ControlService(PryDrv, STOP) failed: " + GleText(sgle);
            }
        }
    }

    // Wait for SERVICE_STOPPED. The driver's DriverUnload runs only once its last reference
    // is gone, so a stop can stay STOP_PENDING for as long as another handle is open.
    uint32_t waited = 0;
    for (;;) {
        DWORD cur = 0;
        DWORD qgle = 0;
        if (!svc.QueryState(&cur, &qgle)) {
            // The entry is gone: nothing is running the driver any more.
            if (qgle == ERROR_SERVICE_DOES_NOT_EXIST) break;
            return "PryDrv service query failed while stopping: " + GleText(qgle);
        }
        if (cur == SERVICE_STOPPED) break;
        if (waited >= opt.timeout_ms) {
            return "unload_pending_handles: PryDrv is still " + ServiceStateName(cur) + " after " +
                   std::to_string(opt.timeout_ms) +
                   " ms; the driver image stays loaded while another handle references \\\\.\\PryDrv. "
                   "Likely cause: another pry client or agent holds the device open (a second agent, a "
                   "driver tool, or an earlier handle in this process). Close those clients, or reboot "
                   "the target to finish the removal.";
        }
        const uint32_t step = std::min(opt.poll_ms == 0 ? 1u : opt.poll_ms, opt.timeout_ms - waited);
        if (sleep_ms) sleep_ms(step);
        waited += step;
    }

    if (opt.delete_service) {
        DWORD dgle = 0;
        if (!svc.Delete(&dgle) && dgle != ERROR_SERVICE_MARKED_FOR_DELETE) {
            // Deleted only when the last handle closes; a reboot clears a held entry.
            return "DeleteService(PryDrv) failed: " + GleText(dgle) + "; reboot to complete removal";
        }
    }
    return "";
}

std::string TraceActiveRefusal(size_t armed_sessions)
{
    if (armed_sessions == 0) return "";
    return "unload_blocked_trace_active: " + std::to_string(armed_sessions) +
           " trace session(s) are running on the driver. Stop them (pry.Trace Stop) before unloading "
           "PryDrv; an unload under live hooks would tear them down.";
}

std::string RunUnloadBounded(std::function<std::string()> work, uint32_t budget_ms,
                             std::shared_ptr<std::atomic<bool>> busy)
{
    bool expected = false;
    if (!busy->compare_exchange_strong(expected, true)) {
        return "unload_in_progress: an earlier driver unload has not finished yet; wait for it, then retry";
    }
    auto done = std::make_shared<std::promise<std::string>>();
    std::future<std::string> result = done->get_future();
    try {
        std::thread([work = std::move(work), done, busy]() mutable {
            std::string text;
            try {
                text = work();
            } catch (const std::exception& e) {
                text = std::string("driver unload failed: ") + e.what();
            } catch (...) {
                text = "driver unload failed: unknown exception";
            }
            busy->store(false);   // before the value: a caller that sees the result may retry at once
            done->set_value(std::move(text));
        }).detach();
    } catch (const std::exception&) {
        busy->store(false);
        return "driver unload failed: could not start the unload thread";
    }
    if (result.wait_for(std::chrono::milliseconds(budget_ms)) == std::future_status::ready) {
        return result.get();
    }
    return "unload_timeout: the driver unload did not finish within " + std::to_string(budget_ms / 1000) +
           " s. It continues in the background; query the driver state, and retry only after it settles "
           "(a second unload is refused until then).";
}

std::string ServiceStateName(DWORD state)
{
    switch (state) {
    case SERVICE_STOPPED: return "stopped";
    case SERVICE_START_PENDING: return "start_pending";
    case SERVICE_STOP_PENDING: return "stop_pending";
    case SERVICE_RUNNING: return "running";
    case SERVICE_CONTINUE_PENDING: return "continue_pending";
    case SERVICE_PAUSE_PENDING: return "pause_pending";
    case SERVICE_PAUSED: return "paused";
    default: return "unknown(" + std::to_string(state) + ")";
    }
}

} // namespace pry
