#include "driver_mgr.hpp"
#include "common.h"
#include "driver_svc.hpp"
#include "exec.hpp"
#include "exec/cmdline_quote.hpp"

#include <sddl.h>

namespace pry {

DriverMgr::SysInfo DriverMgr::Query()
{
    SysInfo info;
    if (drv_.Open()) {
        info.loaded = drv_.Ping(&info.ping);
    }
    // A probe keeps nothing referenced: an open handle blocks an SCM stop of PryDrv (see
    // UnloadService). The next driver call reopens lazily.
    drv_.Close();
    info.manual_mapped = info.loaded && (info.ping.Flags & PRY_FLAG_MANUAL_MAPPED) != 0;

    // The service state is read alongside the device's flag, so the two views can be compared.
    WinPryService svc;
    DWORD state = 0;
    DWORD gle = 0;
    if (svc.QueryState(&state, &gle)) {
        info.service_state = ServiceStateName(state);
        info.service = state == SERVICE_RUNNING;
    } else {
        info.service_state = gle == ERROR_SERVICE_DOES_NOT_EXIST ? "absent" : "unknown";
    }
    if (info.loaded) {
        // The device and the SCM disagree when a mapped image answers while a service entry is
        // running, or a service-route image answers with the mapped flag. Say so; never pick silently.
        const bool serviceRoute = !info.manual_mapped;
        if ((info.manual_mapped && info.service_state != "absent") ||
            (serviceRoute && info.service_state != "running")) {
            OutputDebugStringA(("pry_agent: driver views disagree: device manual_mapped=" +
                                std::string(info.manual_mapped ? "1" : "0") +
                                " service_state=" + info.service_state + "\n")
                                   .c_str());
        }
    }
    return info;
}

std::string DriverMgr::LoadService()
{
    if (!cfg_.allowDriverLoad) {
        return "driver ops disabled by agent config";
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        return Win32ErrorString("OpenSCManager", GetLastError());
    }
    std::wstring cmd = L"\\??\\" + cfg_.driverPath;
    SC_HANDLE svc = OpenServiceW(scm, L"PryDrv", SERVICE_START | SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        svc = CreateServiceW(scm, L"PryDrv", L"Pry kernel driver", SERVICE_START,
                             SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                             cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc) {
            std::string err = Win32ErrorString("CreateService", GetLastError());
            CloseServiceHandle(scm);
            return err;
        }
    }
    // Crash-loop guard: the marker goes down BEFORE the start, so a
    // bugcheck inside DriverEntry is remembered too. A load (by hand, or
    // the auto-load) ends any suppression from an earlier skip.
    autoLoadSuppressed_.store(false);
    WriteAutoLoadMarker();
    BOOL ok = StartServiceW(svc, 0, nullptr);
    DWORD gle = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok && gle != ERROR_SERVICE_ALREADY_RUNNING) {
        ClearAutoLoadMarker();   // nothing was loaded, nothing to guard
        return Win32ErrorString("StartService(PryDrv)", gle);
    }
    // Fresh handle + fresh ABI probe against the (possibly new) driver.
    drv_.Close();
    return GateAfterLoad();
}

void DriverMgr::WriteAutoLoadMarker()
{
    if (!cfg_.loadDriverOnStart || cfg_.driverLoadMarker.empty()) {
        return;
    }
    HANDLE h = CreateFileW(cfg_.driverLoadMarker.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    static const char kText[] = "PryDrv loaded under --load-driver-on-start; removed on a clean "
                                "agent stop. Present at agent start => auto-load skipped.\r\n";
    DWORD n = 0;
    WriteFile(h, kText, (DWORD)(sizeof(kText) - 1), &n, nullptr);
    FlushFileBuffers(h);   // must survive the bugcheck it guards against
    CloseHandle(h);
}

bool DriverMgr::AutoLoadMarkerPresent() const
{
    return !cfg_.driverLoadMarker.empty() &&
           GetFileAttributesW(cfg_.driverLoadMarker.c_str()) != INVALID_FILE_ATTRIBUTES;
}

void DriverMgr::ClearAutoLoadMarker()
{
    if (!cfg_.driverLoadMarker.empty()) {
        DeleteFileW(cfg_.driverLoadMarker.c_str());
    }
}

void DriverMgr::ClearAutoLoadMarkerOnCleanStop()
{
    if (autoLoadSuppressed_.load()) {
        return;   // skipped boot: keep guarding until a load by hand
    }
    ClearAutoLoadMarker();
}

std::string DriverMgr::AutoLoadOnStart()
{
    if (!cfg_.loadDriverOnStart) {
        return "disabled";
    }
    if (!cfg_.allowDriverLoad) {
        return "skipped: --no-driver-ops forbids driver loads";
    }
    SysInfo si = Query();
    if (si.loaded) {
        // Agent restart with the driver still up: keep guarding it.
        WriteAutoLoadMarker();
        return "";
    }
    if (AutoLoadMarkerPresent()) {
        autoLoadSuppressed_.store(true);
        return "skipped: the previous boot ended with PryDrv loaded and no clean agent stop "
               "(bugcheck or power loss?) — load it by hand (target_manage "
               "action='driver_load') after checking crash_state; auto-load stays off until "
               "the driver has been loaded by hand";
    }
    return LoadService();
}

// the ABI gate re-runs after every load.
// A mismatch is reported as the DriverLoad error (the driver IS loaded, but
// every driver-backed RPC answers FAILED_PRECONDITION until a matching one
// is); "not reachable" right after a successful start is only logged, as
// before, so a slow device-object creation can't fail an otherwise good
// load.
std::string DriverMgr::GateAfterLoad()
{
    std::string gate = RunDriverGate(*this);
    if (gate.empty()) {
        return "";
    }
    OutputDebugStringA(("pry_agent: " + gate + "\n").c_str());
    if (drv_.DriverAbi() != 0) {
        return "driver loaded but refused by the ABI gate (" + gate +
               "); driver-backed RPCs answer FAILED_PRECONDITION until a matching driver is "
               "loaded";
    }
    return "";
}

std::string DriverMgr::UnloadService(bool delete_service)
{
    if (!cfg_.allowDriverUnload) {
        return "driver ops disabled by agent config";
    }
    // Refused while a trace session is armed: the driver would be torn down under live hooks.
    if (trace_armed_) {
        const std::string refusal = TraceActiveRefusal(trace_armed_());
        if (!refusal.empty()) return refusal;
    }
    // The whole unload runs within kUnloadRpcBudgetMs, so this RPC returns in bounded time even
    // when a driver call inside it (the PING, the device close) blocks. An unload that outlives
    // the budget keeps running in the background; a second one is refused until it settles.
    return RunUnloadBounded([this, delete_service] { return UnloadServiceNow(delete_service); },
                            kUnloadRpcBudgetMs, unload_busy_);
}

std::string DriverMgr::UnloadServiceNow(bool delete_service)
{
    if (!cfg_.allowDriverUnload) {
        return "driver ops disabled by agent config";
    }
    // A manually mapped image has no SCM service and is never unloaded -
    // it stays resident until reboot (see driver/PryDriver.h PRY_LOAD_MODE
    // and the mapper's cleanup contract). Report that explicitly instead
    // of failing against a service that does not exist. The "mapped_resident:"
    // prefix is the typed-error contract services_agent.cpp turns into
    // OpStatus.kind = "mapped_resident".
    // Query() leaves no handle open, so the stop below is not blocked by this process.
    SysInfo mappedInfo = Query();
    if (mappedInfo.manual_mapped) {
        drv_.Close();
        return "mapped_resident: the manually mapped driver is resident until "
               "reboot and has no SCM service to stop; reboot the target to remove it";
    }
    // Release our handles, request the stop, and wait for SERVICE_STOPPED (10 s). A stop
    // still pending after that is "unload_pending_handles", never a success. With
    // delete_service false the entry stays registered: the update flow replaces the .sys and
    // reloads through it (a deleted-but-lingering entry makes StartService fail with
    // ERROR_SERVICE_DISABLED).
    // A session may have armed while the probe ran: check again before the stop begins.
    if (trace_armed_) {
        const std::string refusal = TraceActiveRefusal(trace_armed_());
        if (!refusal.empty()) {
            drv_.Close();
            return refusal;
        }
    }
    WinPryService svc;
    UnloadOptions opt;
    opt.delete_service = delete_service;
    std::string err = UnloadPryService(svc, [this] { drv_.Close(); }, opt,
                                       [](uint32_t ms) { Sleep(ms); });
    if (err.empty()) {
        autoLoadSuppressed_.store(false);
        ClearAutoLoadMarker();   // an unloaded driver cannot take the box down
    }
    return err;
}

// The mapper cleans up its helper on all of its own exit paths, but the
// agent KILLS the process on timeout and a crash skips destructors too -
// in-process cleanup then never runs. driver_mapper.exe --cleanup sweeps
// the deterministic PryMapHelper service/temp copy after the fact (it
// refuses to touch a service whose ImagePath it cannot verify). Run it for
// every ambiguous exit: timeout, launch failure, or a crash-style exit
// code. Failures are surfaced, never hidden.
static std::string TailText(const std::vector<BYTE>& v)
{
    const size_t kMax = 2048;
    size_t off = v.size() > kMax ? v.size() - kMax : 0;
    return std::string(v.begin() + (ptrdiff_t)off, v.end());
}

// Persistent mapper diagnostics: the mapper's stdout only exists inside
// this RPC's response - a DEADLINE_EXCEEDED or a target bugcheck loses
// it. Every mapper launch therefore also gets --log pointing at a
// deterministic file beside driver_mapper.exe. The mapper appends and
// flushes each record to disk, so the post-mortem --cleanup run adds its
// record instead of clobbering the map run's log.
static std::wstring MapperLogPath(const std::wstring& mapperPath)
{
    size_t slash = mapperPath.find_last_of(L"\\/");
    const std::wstring dir =
        slash == std::wstring::npos ? L"" : mapperPath.substr(0, slash + 1);
    return dir + L"driver_mapper.log";
}

// Offline symbol directory: a `symbols` directory beside
// driver_mapper.exe is handed to the mapper as --symbol-path, so a
// pre-populated PDB directory resolves without any environment change or
// agent restart (re-probed on every ManualMap - drop the directory in at
// any time). It must hold the PDB matching the TARGET's running
// ntoskrnl. Absent that directory nothing is appended and the mapper
// keeps its _PRY_SYMBOL_PATH / _NT_SYMBOL_PATH / default behavior. The
// value is quoted like any argument; the mapper logs only the symbol
// path's source, never its value.
std::wstring MapperSymbolPathArgs(const std::wstring& mapperPath)
{
    size_t slash = mapperPath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return L""; // no directory component: no "beside the exe" to look in
    }
    const std::wstring dir = mapperPath.substr(0, slash + 1) + L"symbols";
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return L"";
    }
    return L" --symbol-path " + QuoteArg(dir);
}

static std::string RunMapperCleanup(const std::wstring& mapperPath)
{
    RunResult c = RunCommandLine(QuoteExe(mapperPath) + L" --cleanup --log " +
                                     QuoteArg(MapperLogPath(mapperPath)),
                                 L"", 30000);
    std::string detail;
    if (!c.error.empty()) {
        detail = c.error;
    } else if (c.timedOut) {
        detail = "cleanup timed out";
    } else if (c.exitCode != 0) {
        detail = "cleanup exit=" + std::to_string(c.exitCode) + ": " +
                 TailText(c.out) + TailText(c.err);
    }
    if (detail.empty()) {
        return "";
    }
    OutputDebugStringA(("pry_agent: driver_mapper helper cleanup failed: " + detail + "\n")
                           .c_str());
    return " (helper cleanup failed: " + detail + ")";
}

std::string DriverMgr::ManualMap()
{
    if (!cfg_.allowDriverLoad) {
        return "driver ops disabled by agent config";
    }
    // Repeat-load safety: refuse before launching anything when a driver
    // is already up (the mapper refuses too, but fail fast and clearly).
    SysInfo info = Query();
    if (info.loaded) {
        drv_.Close();
        return std::string("driver already loaded (route=") +
               ((info.ping.Flags & PRY_FLAG_MANUAL_MAPPED) ? "mapped" : "service") +
               "); manual map refused - unload (service route) or reboot "
               "(mapped route) first";
    }
    // Cold map: driver_mapper.exe needs no Pry driver, no target process
    // and no APC host. It stages the configured image and calls its
    // (NULL, NULL) entry; the driver brings up \Driver\PryDrv itself and
    // stays resident until reboot. stdout/stderr are drained while the
    // mapper runs; on timeout its whole job is killed, not left running.
    // The same diagnostics also land in driver_mapper.log beside the exe
    // (MapperLogPath) - the RPC response is not the only copy.
    // The image is always the agent-configured driver path - the mapper
    // has no image discovery and the agent never passes anything else.
    // A `symbols` directory beside the mapper exe becomes
    // --symbol-path (MapperSymbolPathArgs); without one the mapper keeps
    // its env/default symbol-path behavior.
    std::wstring cmdLine = QuoteExe(cfg_.mapperPath) + L" --image " +
                           QuoteArg(cfg_.driverPath) + L" --log " +
                           QuoteArg(MapperLogPath(cfg_.mapperPath)) +
                           MapperSymbolPathArgs(cfg_.mapperPath);
    RunResult r = RunCommandLine(cmdLine, L"", 120000);
    // Ambiguous exits: the process may have loaded the helper and then
    // died without cleaning up (timeout kill, crash, launch failure).
    const bool ambiguous = r.timedOut || !r.error.empty() || r.exitCode >= 0x80000000u;
    const std::string cleanup = ambiguous ? RunMapperCleanup(cfg_.mapperPath) : std::string();
    if (!r.error.empty()) {
        return r.error + " (driver_mapper)" + cleanup;
    }
    if (r.timedOut) {
        return "driver_mapper timed out after 120 s (killed): " + TailText(r.out) +
               TailText(r.err) + cleanup;
    }
    if (r.exitCode == 3) {
        return "manual map refused: HVCI/KMCI is enabled - disable VBS on this target" +
               TailText(r.out) + TailText(r.err);
    }
    if (r.exitCode == 4) {
        return "manual map refused: a Pry driver is already loaded" + TailText(r.out) +
               TailText(r.err);
    }
    if (r.exitCode != 0) {
        return std::string("driver_mapper exit=") + std::to_string(r.exitCode) + ": " +
               TailText(r.out) + TailText(r.err) + cleanup;
    }
    // A freshly mapped image may answer with a different ABI: re-probe.
    drv_.InvalidateAbi();
    std::string gate = GateAfterLoad();
    if (!gate.empty()) {
        return gate;
    }
    // Post-map validation: PING must answer with the mapped-mode flag (the
    // mapper verified this too; a mismatch here means the image that came
    // up is not the one we mapped).
    PingInfo p{};
    if (!drv_.Ping(&p)) {
        return "mapped driver did not answer PING: " + drv_.LastError();
    }
    if (!(p.Flags & PRY_FLAG_MANUAL_MAPPED)) {
        return "driver is up but did not report PRY_FLAG_MANUAL_MAPPED "
               "(unexpected load route or stale image)";
    }
    return "";
}

std::string RunDriverGate(DriverMgr& mgr)
{
    Driver& d = mgr.Comm();
    PingInfo p{};
    if (!d.Open() || !d.Ping(&p)) {
        return "gate: driver not reachable: " + d.LastError();
    }
    if (p.AbiVersion != PRY_ABI_VERSION) {
        return "gate: driver ABI " + std::to_string(p.AbiVersion) + " != agent ABI " +
               std::to_string(PRY_ABI_VERSION);
    }
    return "";
}

} // namespace pry
