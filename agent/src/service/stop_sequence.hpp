#pragma once

#include <chrono>

#include "../driver_mgr.hpp"

namespace pry {

// How long open calls may finish once a stop is requested. At system
// shutdown Windows ends a service WaitToKillServiceTimeout ms (often 2000)
// after the signal, however long the service asked for, and the rest of the
// unwind has to fit into that too.
inline std::chrono::milliseconds StopGrace(bool system_shutdown)
{
    return std::chrono::milliseconds(system_shutdown ? 500 : 3000);
}

// Runs on the SCM handler thread when a stop or a system shutdown is
// signalled. The clean stop is recorded BEFORE the wait for open calls: a
// process killed during that wait would leave the crash-loop marker behind,
// and the next boot would skip the driver auto-load as if this one had
// crashed. Server is grpc::Server (a fake in the tests).
template <class Server>
void StopServer(DriverMgr& drv, Server& server, bool system_shutdown)
{
    drv.ClearAutoLoadMarkerOnCleanStop();
    server.Shutdown(std::chrono::system_clock::now() + StopGrace(system_shutdown));
}

} // namespace pry
