// comm/pry_comm_idle.h — idle-close policy for the Driver's device handle.
//
// The Driver keeps its \\.\PryDrv handle open between requests so a burst of
// IOCTLs does not pay a CreateFile each time. A handle left open keeps the
// driver's device referenced, and the I/O manager will not unload the image
// while a handle is open (a stopped PryDrv then stays STOP_PENDING). The
// policy below closes the handle once it has been unused for idle_ms. The
// next request reopens it lazily (and re-probes the ABI), so callers see no
// difference beyond one CreateFile and one PING on the first call after an
// idle gap.
//
// Header-only and free of Win32 types, so the unit tests can drive it with a
// fake clock. The Driver (pry_comm_core.cpp) feeds it GetTickCount64() values.
#pragma once

#include <cstdint>

namespace pry {

struct IdlePolicy {
    // ~2 s without a request closes the handle.
    static constexpr uint64_t kDefaultIdleMs = 2000;

    uint64_t idle_ms = kDefaultIdleMs;

    // True when a handle last used at last_use_ms is idle for at least idle_ms at now_ms.
    bool Due(uint64_t last_use_ms, uint64_t now_ms) const
    {
        return now_ms >= last_use_ms && now_ms - last_use_ms >= idle_ms;
    }

    // Milliseconds from now_ms until the handle last used at last_use_ms becomes due
    // (0 when it already is).
    uint64_t RemainingMs(uint64_t last_use_ms, uint64_t now_ms) const
    {
        if (now_ms < last_use_ms) return idle_ms;
        const uint64_t idle = now_ms - last_use_ms;
        return idle >= idle_ms ? 0 : idle_ms - idle;
    }
};

} // namespace pry
