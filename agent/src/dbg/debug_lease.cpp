#include "debug_lease.hpp"

#include <algorithm>

namespace pry {

uint32_t ClampLeaseMs(uint32_t ms)
{
    return ms == 0 ? 0u : std::clamp(ms, 5000u, 600000u);
}

void DebugLease::OnLapse(std::function<void()> onLapse)
{
    std::lock_guard<std::mutex> lk(m_);
    onLapse_ = std::move(onLapse);
}

void DebugLease::Renew(std::chrono::milliseconds lease)
{
    std::lock_guard<std::mutex> lk(m_);
    if (stop_) {
        return;
    }
    deadline_ = std::chrono::steady_clock::now() + lease;
    armed_ = true;
    if (!thread_.joinable()) {
        thread_ = std::thread([this] { Run(); });
    }
    cv_.notify_all();
}

void DebugLease::Drop()
{
    std::lock_guard<std::mutex> lk(m_);
    armed_ = false;
    cv_.notify_all();
}

void DebugLease::Shutdown()
{
    std::thread timer;
    {
        std::lock_guard<std::mutex> lk(m_);
        stop_ = true;
        armed_ = false;
        timer.swap(thread_);
        cv_.notify_all();
    }
    if (timer.joinable()) {
        timer.join();
    }
}

void DebugLease::Run()
{
    std::unique_lock<std::mutex> lk(m_);
    while (!stop_) {
        if (!armed_) {
            cv_.wait(lk);
        } else if (std::chrono::steady_clock::now() < deadline_) {
            // a copy: a renewal moves deadline_ while this thread is asleep
            const auto until = deadline_;
            cv_.wait_until(lk, until);
        } else {
            armed_ = false;  // decided under the lock: one lease, one clean-up
            const auto onLapse = onLapse_;
            lk.unlock();
            if (onLapse) {
                onLapse();
            }
            lk.lock();
        }
    }
}

void HwWatchList::Add(const HwWatch& w)
{
    std::lock_guard<std::mutex> lk(m_);
    watches_.push_back(w);
}

void HwWatchList::Remove(uint32_t cookie)
{
    std::lock_guard<std::mutex> lk(m_);
    std::erase_if(watches_, [&](const HwWatch& w) { return w.cookie == cookie; });
}

void HwWatchList::Retain(const std::function<bool(const HwWatch&)>& alive)
{
    std::lock_guard<std::mutex> lk(m_);
    std::erase_if(watches_, [&](const HwWatch& w) { return !alive(w); });
}

size_t HwWatchList::Count() const
{
    std::lock_guard<std::mutex> lk(m_);
    return watches_.size();
}

std::vector<HwWatch> HwWatchList::Take()
{
    std::lock_guard<std::mutex> lk(m_);
    std::vector<HwWatch> out;
    out.swap(watches_);
    return out;
}

DebugLease& AgentDebugLease()
{
    static DebugLease lease;
    return lease;
}

HwWatchList& AgentHwWatches()
{
    static HwWatchList watches;
    return watches;
}

}  // namespace pry
