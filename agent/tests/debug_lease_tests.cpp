// agent/tests/debug_lease_tests.cpp — framework-free tests for the debug lease:
// the countdown, the watchpoint list, and a lapse against a real DbgEng
// session on a child process (this exe with --child). No driver.
//
// The child must survive every lapse: not debugged, still running, and able to
// run the code and write the data the breakpoints were on. A leftover int3 or
// debug register would kill it there.
//
// Exit code 0 = all passed. Each failed CHECK prints file:line.

#include "src/dbg/dbg_session.hpp"
#include "src/dbg/debug_lease.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <thread>

namespace {

std::atomic<int> g_failures{0};
std::atomic<int> g_checks{0};

#define CHECK(cond)                                                                   \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

using namespace std::chrono_literals;
using pry::ClampLeaseMs;
using pry::DebugLease;
using pry::DbgSession;
using pry::HwWatchList;
using pry::StopInfoRec;

bool Eventually(const std::function<bool()>& what, std::chrono::milliseconds within = 20s)
{
    const auto until = std::chrono::steady_clock::now() + within;
    while (!what()) {
        if (std::chrono::steady_clock::now() > until) return false;
        Sleep(10);
    }
    return true;
}

// ------------------------------------------------------------- countdown ----

void TestClamp()
{
    CHECK(ClampLeaseMs(0) == 0);
    CHECK(ClampLeaseMs(1) == 5000);
    CHECK(ClampLeaseMs(5000) == 5000);
    CHECK(ClampLeaseMs(30000) == 30000);
    CHECK(ClampLeaseMs(600001) == 600000);
    CHECK(ClampLeaseMs(0xFFFFFFFFu) == 600000);
}

void TestLapseFiresOnce()
{
    std::atomic<int> fired{0};
    DebugLease lease([&] { ++fired; });
    Sleep(100);
    CHECK(fired == 0);  // never renewed: nothing happens
    lease.Renew(50ms);
    CHECK(Eventually([&] { return fired == 1; }, 3s));
    Sleep(300);
    CHECK(fired == 1);
    lease.Renew(50ms);  // a new lease lapses again
    CHECK(Eventually([&] { return fired == 2; }, 3s));
}

void TestRenewalHoldsAndDropCancels()
{
    std::atomic<int> fired{0};
    DebugLease lease([&] { ++fired; });
    for (int i = 0; i < 12; ++i) {
        lease.Renew(400ms);
        Sleep(50);
    }
    CHECK(fired == 0);
    CHECK(Eventually([&] { return fired == 1; }, 3s));
    lease.Renew(100ms);
    lease.Drop();
    Sleep(400);
    CHECK(fired == 1);
}

void TestRenewalRacingTheLapse()
{
    std::atomic<int> fired{0};
    DebugLease lease([&] { ++fired; });
    int twice = 0;
    for (int i = 0; i < 200; ++i) {
        const int before = fired;
        lease.Renew(1ms);
        if (i % 2) Sleep(1);
        lease.Renew(10s);  // wins or loses, but the old lease fires at most once
        Sleep(2);
        if (fired - before > 1) ++twice;
    }
    CHECK(twice == 0);
    const int settled = fired;
    Sleep(100);
    CHECK(fired == settled);  // the long lease is the one that counts
}

void TestRenewNeverWaitsForTheCleanup()
{
    std::atomic<int> started{0}, finished{0};
    DebugLease lease([&] {
        ++started;
        Sleep(500);
        ++finished;
    });
    lease.Renew(20ms);
    CHECK(Eventually([&] { return started == 1; }, 3s));
    const auto t0 = std::chrono::steady_clock::now();
    lease.Renew(20ms);
    lease.Drop();
    lease.Renew(20ms);
    CHECK(std::chrono::steady_clock::now() - t0 < 200ms);
    CHECK(finished == 0);
    CHECK(Eventually([&] { return finished == 2; }, 5s));
}

void TestShutdown()
{
    std::atomic<int> fired{0};
    {
        DebugLease lease([&] { ++fired; });
        lease.Renew(10min);
        const auto t0 = std::chrono::steady_clock::now();
        lease.Shutdown();
        CHECK(std::chrono::steady_clock::now() - t0 < 2s);
        lease.Renew(10ms);  // dead: no clean-up after the driver is gone
        Sleep(200);
        CHECK(fired == 0);
    }
    // shutting down while the clean-up runs waits for it
    std::atomic<bool> done{false};
    std::atomic<bool> started{false};
    DebugLease lease([&] {
        started = true;
        Sleep(200);
        done = true;
    });
    lease.Renew(10ms);
    CHECK(Eventually([&] { return started.load(); }, 3s));
    lease.Shutdown();
    CHECK(done);
}

void TestWatchList()
{
    HwWatchList list;
    CHECK(list.Count() == 0);
    list.Add({1, 100, 0x1000});
    list.Add({2, 100, 0x2000});
    list.Add({3, 200, 0x3000});
    list.Remove(2);
    list.Remove(99);
    CHECK(list.Count() == 2);
    list.Retain([](const pry::HwWatch& w) { return w.pid == 200; });
    CHECK(list.Count() == 1);
    const auto taken = list.Take();
    CHECK(taken.size() == 1 && taken[0].cookie == 3 && taken[0].address == 0x3000);
    CHECK(list.Count() == 0);
}

// ------------------------------------------------------------- the child ----

volatile LONG64 g_ticks = 0;
volatile LONG64 g_busy = 0;  // written on every tick
volatile LONG64 g_late = 0;  // written only once the parent says go
volatile LONG g_go = 0;
volatile LONG g_slow = 0;  // one long wait, when the parent asks for it

__declspec(noinline) void TickFn() { g_busy = g_busy + 1; }
__declspec(noinline) void LateFn() { g_late = g_late + 2; }

int RunChild()
{
    const HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::printf("%p %p %p %p %p %p %p\n", reinterpret_cast<void*>(&TickFn),
                reinterpret_cast<void*>(&LateFn), const_cast<LONG64*>(&g_busy),
                const_cast<LONG64*>(&g_late), const_cast<LONG64*>(&g_ticks),
                const_cast<LONG*>(&g_go), const_cast<LONG*>(&g_slow));
    std::fflush(stdout);
    for (;;) {
        TickFn();
        g_ticks = g_ticks + 1;
        if (g_go) LateFn();
        if (g_slow) {
            g_slow = 0;
            WaitForMultipleObjects(1, &never, FALSE, 15000);
        }
        Sleep(10);
    }
}

struct Child {
    PROCESS_INFORMATION pi{};
    UINT64 tickFn = 0, lateFn = 0, busy = 0, late = 0, ticks = 0, go = 0, slow = 0;

    bool Start()
    {
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        HANDLE read = nullptr, write = nullptr;
        if (!CreatePipe(&read, &write, &sa, 0)) return false;
        SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0);
        wchar_t self[MAX_PATH]{};
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        std::wstring cmd = L"\"" + std::wstring(self) + L"\" --child";
        STARTUPINFOW si{sizeof(si)};
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = write;
        const BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr,
                                       nullptr, &si, &pi);
        CloseHandle(write);
        std::string line;
        char c = 0;
        DWORD n = 0;
        while (ok && ReadFile(read, &c, 1, &n, nullptr) && n == 1 && c != '\n') line += c;
        CloseHandle(read);
        unsigned long long v[7]{};
        if (sscanf_s(line.c_str(), "%llx %llx %llx %llx %llx %llx %llx", &v[0], &v[1], &v[2], &v[3],
                     &v[4], &v[5], &v[6]) != 7) {
            return false;
        }
        tickFn = v[0], lateFn = v[1], busy = v[2], late = v[3], ticks = v[4], go = v[5], slow = v[6];
        return true;
    }

    LONG64 Read(UINT64 at) const
    {
        LONG64 v = -1;
        SIZE_T n = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<void*>(at), &v, sizeof(v), &n);
        return v;
    }
    bool Alive() const { return WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT; }
    bool Debugged() const
    {
        BOOL d = FALSE;
        CheckRemoteDebuggerPresent(pi.hProcess, &d);
        return d != FALSE;
    }
    bool Advances(UINT64 at) const
    {
        const LONG64 before = Read(at);
        return Eventually([&] { return Read(at) > before; }, 3s);
    }

    // What every lapse must leave behind.
    void CheckSurvived(const char* scenario) const
    {
        const int before = g_failures;
        CHECK(!DbgSession::Instance().IsActive());
        CHECK(Alive());
        CHECK(!Debugged());
        CHECK(Advances(ticks));
        const LONG yes = 1;
        CHECK(WriteProcessMemory(pi.hProcess, reinterpret_cast<void*>(go), &yes, sizeof(yes),
                                 nullptr));
        CHECK(Advances(late));  // runs LateFn and writes g_late
        Sleep(200);
        CHECK(Alive());
        CHECK(Advances(ticks));
        if (g_failures != before) {
            DWORD code = 0;
            GetExitCodeProcess(pi.hProcess, &code);
            std::fprintf(stderr, "  in scenario '%s' (child exit code %08lX)\n", scenario, code);
        }
    }

    ~Child()
    {
        if (pi.hProcess) {
            TerminateProcess(pi.hProcess, 0);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
};

// ------------------------------------------------------- a lapse for real ----

// Lets a short lease run out with the agent's clean-up of the debugger.
void Lapse()
{
    std::atomic<bool> done{false};
    std::string err;
    DebugLease lease([&] {
        err = DbgSession::Instance().Release();
        done = true;
    });
    const auto t0 = std::chrono::steady_clock::now();
    lease.Renew(50ms);
    CHECK(Eventually([&] { return done.load(); }, 45s));
    lease.Shutdown();
    if (!err.empty()) std::fprintf(stderr, "release said: %s\n", err.c_str());
    CHECK(err.empty());
    CHECK(std::chrono::steady_clock::now() - t0 < 10s);
}

bool Attach(const Child& child, bool monitor)
{
    const std::string err = DbgSession::Instance().Attach(child.pi.dwProcessId, monitor);
    if (!err.empty()) std::fprintf(stderr, "DbgEng cannot attach here: %s\n", err.c_str());
    CHECK(err.empty());
    return err.empty();
}

void Arm(bool hw, UINT64 address, const char* what)
{
    UINT32 id = 0;
    const std::string err = DbgSession::Instance().BpAdd(hw, address, hw ? 8u : 0u,
                                                         hw ? "write" : "", &id);
    if (!err.empty()) std::fprintf(stderr, "bp on %s: %s\n", what, err.c_str());
    CHECK(err.empty());
}

StopInfoRec RunToStop()
{
    StopInfoRec stop;
    CHECK(DbgSession::Instance().Run(10000, &stop).empty());
    return stop;
}

void TestLapseStoppedAtBreakpoint(bool hw)
{
    Child child;
    CHECK(child.Start());
    if (!Attach(child, false)) return;
    Arm(false, child.lateFn, "LateFn");
    Arm(true, child.late, "g_late");
    Arm(hw, hw ? child.busy : child.tickFn, "the busy one");
    const StopInfoRec stop = RunToStop();
    CHECK(stop.stopped && stop.stop_reason == (hw ? "bp_hw" : "bp_sw"));
    CHECK(child.Debugged());
    Lapse();
    child.CheckSurvived(hw ? "stopped at a hardware bp" : "stopped at a software bp");
}

void TestLapseWhileRunning()
{
    Child child;
    CHECK(child.Start());
    if (!Attach(child, false)) return;
    Arm(false, child.lateFn, "LateFn");
    Arm(true, child.late, "g_late");
    StopInfoRec stop;
    CHECK(DbgSession::Instance().Continue(&stop).empty());
    CHECK(!DbgSession::Instance().IsStopped());
    CHECK(child.Advances(child.ticks));
    Lapse();
    child.CheckSurvived("running with breakpoints armed");
}

// An access trace: monitor mode, hits streaming in all the time.
void TestLapseDuringMonitor()
{
    Child child;
    CHECK(child.Start());
    if (!Attach(child, true)) return;
    Arm(false, child.lateFn, "LateFn");
    Arm(true, child.late, "g_late");
    Arm(true, child.busy, "g_busy");
    Sleep(500);
    Lapse();
    child.CheckSurvived("monitor mode with hits");
}

void TestLapseWithACallInFlight()
{
    Child child;
    CHECK(child.Start());
    if (!Attach(child, false)) return;
    Arm(false, child.lateFn, "LateFn");  // not reached: Run waits its full time
    Arm(true, child.late, "g_late");
    std::atomic<bool> returned{false};
    std::thread waiter([&] {
        StopInfoRec stop;
        DbgSession::Instance().Run(30000, &stop);
        returned = true;
    });
    CHECK(Eventually([&] { return DbgSession::Instance().IsActive() && !DbgSession::Instance().IsStopped(); }, 5s));
    Sleep(300);
    CHECK(!returned);
    Lapse();
    CHECK(Eventually([&] { return returned.load(); }, 40s));
    waiter.join();
    child.CheckSurvived("a waiting call in flight");
}

// The service is stopped or updated with the target at a breakpoint. Last of
// the tests that debug from here: the session does not start again.
void TestAgentStops()
{
    Child child;
    CHECK(child.Start());
    if (!Attach(child, false)) return;
    Arm(false, child.lateFn, "LateFn");
    Arm(false, child.tickFn, "the busy one");
    CHECK(RunToStop().stopped);
    DbgSession::Instance().Shutdown();
    child.CheckSurvived("the agent stopped");
}

// The agent dies without any clean-up. A second process debugs the child, so
// that it can be the one to die. The target is not killed with it, though it
// can be left suspended and need a resume.
void TestAgentDies()
{
    Child child;
    CHECK(child.Start());
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring cmd = L"\"" + std::wstring(self) + L"\" --attach-and-die " +
                       std::to_wstring(child.pi.dwProcessId);
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION dbg{};
    CHECK(CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si,
                         &dbg));
    CHECK(WaitForSingleObject(dbg.hProcess, 30000) == WAIT_OBJECT_0);
    DWORD code = 0;
    GetExitCodeProcess(dbg.hProcess, &code);
    CHECK(code == 77);  // it did attach
    CloseHandle(dbg.hProcess);
    CloseHandle(dbg.hThread);
    Sleep(200);
    CHECK(child.Alive());
    CHECK(!child.Debugged());
    CHECK(Eventually([&] { return static_cast<int>(ResumeThread(child.pi.hThread)) <= 0; }, 3s));
    CHECK(child.Advances(child.ticks));
}

// A single step over a system call that does not come back for seconds: the
// engine is inside one WaitForEvent, and the thread has the trap flag set.
void TestLapseDuringABlockingStep()
{
    Child child;
    CHECK(child.Start());
    // the `syscall` instruction of the wait the child makes only when asked
    const BYTE* stub = reinterpret_cast<const BYTE*>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtWaitForMultipleObjects"));
    UINT64 syscall = 0;
    for (int i = 0; stub && i < 32 && !syscall; ++i) {
        if (stub[i] == 0x0F && stub[i + 1] == 0x05) syscall = reinterpret_cast<UINT64>(stub + i);
    }
    CHECK(syscall != 0);
    if (!syscall || !Attach(child, false)) return;
    Arm(false, child.lateFn, "LateFn");
    Arm(false, syscall, "the syscall");
    const LONG yes = 1;
    CHECK(WriteProcessMemory(child.pi.hProcess, reinterpret_cast<void*>(child.slow), &yes,
                             sizeof(yes), nullptr));
    const StopInfoRec at = RunToStop();
    CHECK(at.stop_reason == "bp_sw" && at.rip == syscall);
    std::atomic<bool> returned{false};
    std::thread stepper([&] {
        StopInfoRec stop;
        DbgSession::Instance().Step(true, 1, &stop);
        returned = true;
    });
    Sleep(500);
    CHECK(!returned);
    Lapse();
    CHECK(Eventually([&] { return returned.load(); }, 40s));
    stepper.join();
    Sleep(16000);  // the wait ends; a leftover trap flag would fire here
    child.CheckSurvived("a blocking step in flight");
}

// The target ends while the session sits at a stop: the lapse must still let go
// (and the next attach must work, which every later scenario would show).
void TestLapseAfterTheTargetDied()
{
    Child child;
    CHECK(child.Start());
    if (!Attach(child, false)) return;
    Arm(false, child.tickFn, "TickFn");
    CHECK(RunToStop().stopped);
    TerminateProcess(child.pi.hProcess, 3);
    Lapse();
    CHECK(!DbgSession::Instance().IsActive());
    CHECK(WaitForSingleObject(child.pi.hProcess, 5000) == WAIT_OBJECT_0);
}

}  // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && !std::strcmp(argv[1], "--child")) return RunChild();
    if (argc > 2 && !std::strcmp(argv[1], "--attach-and-die")) {
        const bool ok = DbgSession::Instance().Attach(std::strtoul(argv[2], nullptr, 10), false)
                            .empty();
        TerminateProcess(GetCurrentProcess(), ok ? 77 : 1);
    }
    setvbuf(stderr, nullptr, _IONBF, 0);

    TestClamp();
    TestLapseFiresOnce();
    TestRenewalHoldsAndDropCancels();
    TestRenewalRacingTheLapse();
    TestRenewNeverWaitsForTheCleanup();
    TestShutdown();
    TestWatchList();

    TestLapseStoppedAtBreakpoint(false);
    TestLapseStoppedAtBreakpoint(true);
    TestLapseWhileRunning();
    TestLapseDuringMonitor();
    TestLapseWithACallInFlight();
    TestLapseAfterTheTargetDied();
    TestLapseDuringABlockingStep();
    TestAgentDies();
    TestAgentStops();

    std::printf("debug lease tests: %d checks, %d failures\n", g_checks.load(), g_failures.load());
    return g_failures == 0 ? 0 : 1;
}
