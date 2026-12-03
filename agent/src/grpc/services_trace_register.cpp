// agent/src/grpc/services_trace_register.cpp — registers pry.Trace on the agent (M2b).
//
// The session manager lives for the whole process: it owns the drain thread and
// the open session stores, and main.cpp rebuilds the gRPC server on rebind, so
// it is created once here and deliberately never destroyed (no exit-time join
// against a driver that may already be gone).

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_context.h>
#include "pry.grpc.pb.h"

#include "services.hpp"
#include "services_trace.hpp"

#include "src/srv_log.hpp"

#include "src/trace/trace_driver_comm.hpp"
#include "src/trace/trace_session_mgr.hpp"

#include <memory>

namespace pry {

void RegisterTraceService(grpc::ServerBuilder& builder, const AgentConfig& cfg, DriverMgr& drv)
{
    // The syscall tier is opt-in per agent (--allow-hal-etw); its build allow-list keeps the default
    // (contracts section 7: 26200.9457 only).
    trace::TraceManagerOptions topts;
    topts.syscall.hal_etw_enabled = cfg.allowHalEtw;
    topts.syscall.log = [](const std::string& line) { srvlog::Logf("trace: %s", line.c_str()); };
    static trace::TraceSessionManager* mgr = new trace::TraceSessionManager(
        std::make_unique<trace::CommTraceDriver>(drv.Comm()), topts);
    static TraceService svc(*mgr, cfg.token);
    // An unload is refused while a trace session is armed on the driver (see DriverMgr::UnloadService).
    drv.SetTraceGuard([] { return mgr->ArmedSessionCount(); });
    builder.RegisterService(&svc);
}

} // namespace pry
