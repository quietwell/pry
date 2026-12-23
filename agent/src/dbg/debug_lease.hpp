#pragma once

// agent/src/dbg/debug_lease.hpp — what the agent holds on the orchestrator's
// behalf (debugger session, hardware watchpoints) is given back when the
// orchestrator stops renewing its lease (Debug.KeepAlive).

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace pry {

// lease_ms as KeepAlive honours it: 0 = no lease, else 5 s to 10 min.
uint32_t ClampLeaseMs(uint32_t ms);

// A countdown that runs the clean-up once when nobody renews it. The clean-up
// runs on the timer thread with no lock held, so renewing never waits for it.
class DebugLease {
public:
    explicit DebugLease(std::function<void()> onLapse = {}) : onLapse_(std::move(onLapse)) {}
    ~DebugLease() { Shutdown(); }
    DebugLease(const DebugLease&) = delete;
    DebugLease& operator=(const DebugLease&) = delete;

    void OnLapse(std::function<void()> onLapse);
    void Renew(std::chrono::milliseconds lease);  // (re)start the countdown
    void Drop();                                  // stop it, clean nothing up
    // Stops for good: waits for a clean-up already running, starts none.
    void Shutdown();

private:
    void Run();

    std::function<void()> onLapse_;
    std::mutex m_;
    std::condition_variable cv_;
    std::chrono::steady_clock::time_point deadline_{};
    bool armed_ = false;
    bool stop_ = false;
    std::thread thread_;
};

// The hardware watchpoints armed through the WatchHw service.
struct HwWatch {
    uint32_t cookie = 0;  // the driver's breakpoint id
    uint32_t pid = 0;
    uint64_t address = 0;
};

class HwWatchList {
public:
    void Add(const HwWatch& w);
    void Remove(uint32_t cookie);
    // Forgets those the predicate rejects (gone on the driver's side).
    void Retain(const std::function<bool(const HwWatch&)>& alive);
    size_t Count() const;
    std::vector<HwWatch> Take();  // all of them; the list is left empty

private:
    mutable std::mutex m_;
    std::vector<HwWatch> watches_;
};

// The agent's lease and watch list. DebugSvc installs the clean-up; main()
// shuts the lease down before the driver and the debug session go away.
DebugLease& AgentDebugLease();
HwWatchList& AgentHwWatches();

}  // namespace pry
