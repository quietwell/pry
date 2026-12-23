// agent/tests/etw_ring_tests.cpp — framework-free C++ tests for the ETW
// SPSC ring: what a drain does not return stays for the next one, and
// every event is either returned or counted in dropped(). No ETW session.
//
// Exit code 0 = all passed. Each failed CHECK prints file:line.

#include "src/etw/etw_consumer.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

using pry::etw::EtwEvent;
using pry::etw::SpscRing;
using Seqs = std::vector<std::uint64_t>;

void Push(SpscRing& ring, int n)
{
    for (int i = 0; i < n; ++i) ring.Push(EtwEvent{});
}

Seqs Drain(SpscRing& ring, std::uint32_t limit, std::uint64_t since = 0,
           std::uint64_t* last = nullptr)
{
    Seqs out;
    for (const EtwEvent& e : ring.Drain(limit, since, last)) out.push_back(e.seq);
    return out;
}

Seqs Range(std::uint64_t first, std::uint64_t final)
{
    Seqs out;
    for (std::uint64_t s = first; s <= final; ++s) out.push_back(s);
    return out;
}

void LimitKeepsTheRest()
{
    SpscRing ring(128);
    Push(ring, 10);
    std::uint64_t last = 0;
    CHECK(Drain(ring, 4, 0, &last) == Range(1, 4));
    CHECK(last == 4);
    CHECK(ring.used() == 6);
    CHECK(Drain(ring, 4) == Range(5, 8));
    CHECK(Drain(ring, 0) == Range(9, 10));
    CHECK(ring.used() == 0);
    CHECK(ring.dropped() == 0);
    CHECK(Drain(ring, 4, 0, &last).empty());
    CHECK(last == 0);
}

void SinceSeqConsumesOnlyWhatWasSeen()
{
    SpscRing ring(128);
    Push(ring, 10);
    CHECK(Drain(ring, 2, 5) == Range(6, 7));
    CHECK(ring.used() == 3);
    CHECK(Drain(ring, 0) == Range(8, 10));

    Push(ring, 3);
    CHECK(Drain(ring, 2, 100).empty());  // all already seen
    CHECK(ring.used() == 0);
    CHECK(ring.dropped() == 0);
}

void OverflowAfterAPartialDrain()
{
    SpscRing ring(128);
    CHECK(ring.capacity() == 128);
    Push(ring, 128);
    CHECK(Drain(ring, 10) == Range(1, 10));
    Push(ring, 20);  // 10 fit, 10 overwrite the oldest
    CHECK(ring.dropped() == 10);
    CHECK(ring.used() == 128);
    CHECK(Drain(ring, 0) == Range(21, 148));
}

// A small ring, a small limit and a producer that never waits.
void NothingIsLostUncounted()
{
    constexpr int kEvents = 200000;
    SpscRing ring(128);
    std::atomic<bool> done{false};
    std::thread producer([&] {
        Push(ring, kEvents);
        done.store(true);
    });
    std::uint64_t received = 0, previous = 0;
    bool ordered = true;
    while (!done.load() || ring.used() != 0) {
        for (std::uint64_t seq : Drain(ring, 7)) {
            ordered = ordered && seq > previous;
            previous = seq;
            ++received;
        }
    }
    producer.join();
    CHECK(ordered);
    CHECK(previous == kEvents);
    CHECK(ring.total() == kEvents);
    CHECK(received + ring.dropped() == kEvents);
}

}  // namespace

int main()
{
    LimitKeepsTheRest();
    SinceSeqConsumesOnlyWhatWasSeen();
    OverflowAfterAPartialDrain();
    NothingIsLostUncounted();
    std::printf("etw ring: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
