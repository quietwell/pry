#pragma once

#include "../src/config.hpp"
#include "../../comm/pry_comm.h"

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace pry {

// broker between gRPC services and the driver; also owns service-load and
// manual-map launch paths
class DriverMgr {
public:
    explicit DriverMgr(const AgentConfig& cfg) : cfg_(cfg) {}

    struct SysInfo {
        PingInfo ping{};
        bool loaded = false;
        bool service = false;           // PryDrv is RUNNING under the SCM
        // PRY_FLAG_MANUAL_MAPPED as the device reported it (meaningful when loaded).
        bool manual_mapped = false;
        // The PryDrv service state, read on every probe: "running", "stopped", "stop_pending",
        // ..., "absent" (no service entry, e.g. a manually mapped image), "unknown" (query failed).
        std::string service_state;
    };

    SysInfo Query();
    std::string LoadService();       // returns error or "" on success
    // --load-driver-on-start: called once from a startup thread. "" when
    // the driver is up afterwards; otherwise why it was skipped or failed
    // (logged by the caller). No-op ("disabled") without the option.
    std::string AutoLoadOnStart();
    // Drop the crash-loop marker (driver unloaded / start failed).
    void ClearAutoLoadMarker();
    // Clean agent stop: drop the marker UNLESS this boot's auto-load was
    // skipped because of it — that marker stays until the driver is loaded
    // by hand (LoadService) or unloaded, so a crash loop is never retried
    // on the boot after a clean-but-driverless one.
    void ClearAutoLoadMarkerOnCleanStop();
    std::string UnloadService(bool delete_service = true);
    // Cold-map pry_driver.sys through the standalone driver_mapper.exe.
    // No already-loaded driver, no target process, no APC host: the image's
    // (NULL, NULL) entry brings up \Driver\PryDrv itself. Refuses when a
    // driver is already up; requires PING + ABI + the mapped flag after.
    std::string ManualMap();

    Driver& Comm() { return drv_; }

    // The trace layer reports how many of its sessions are armed on the driver (running). An
    // unload is refused while that is non-zero. Set once at startup, before the RPCs run.
    void SetTraceGuard(std::function<size_t()> armed_sessions) { trace_armed_ = std::move(armed_sessions); }

private:
    std::string GateAfterLoad();
    void WriteAutoLoadMarker();
    bool AutoLoadMarkerPresent() const;
    // The unload itself (service stop and delete). Runs on the helper thread of UnloadService.
    std::string UnloadServiceNow(bool delete_service);

    const AgentConfig& cfg_;
    Driver drv_;
    std::function<size_t()> trace_armed_;
    // Held while an unload runs, including one the RPC has stopped waiting for (see RunUnloadBounded).
    std::shared_ptr<std::atomic<bool>> unload_busy_ = std::make_shared<std::atomic<bool>>(false);
    // Set when AutoLoadOnStart skipped because the marker was present.
    std::atomic<bool> autoLoadSuppressed_{false};
};

// executes the driver exerciser's selftest + ping matrix against the freshly
// loaded driver before the agent reports it ready
std::string RunDriverGate(DriverMgr& mgr);

// Offline symbol directory convention for the manual-map route: when a
// `symbols` directory exists beside driver_mapper.exe, ManualMap appends
// `--symbol-path <that-dir>` to the mapper command (correctly quoted), so
// a pre-populated local PDB directory works with no environment change
// and no agent restart. The directory must contain the PDB that matches
// the TARGET's running ntoskrnl (see driver_mapper/README.md "Offline
// symbol directory"). When the directory is absent - or the mapper path
// has no directory component - nothing is appended and the mapper keeps
// its documented _PRY_SYMBOL_PATH / _NT_SYMBOL_PATH / default behavior.
// Returns the argument suffix (" --symbol-path \"...\"") or "".
std::wstring MapperSymbolPathArgs(const std::wstring& mapperPath);

} // namespace pry
