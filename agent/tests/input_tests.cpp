// agent/tests/input_tests.cpp — framework-free tests for the umagent's desktop
// input: the events each request turns into, the release of held keys after a
// failed send, and the pipe protocol to the helper process (this exe plays the
// helper). Nothing here injects input on the machine running the tests.
//
// Exit code 0 = all passed. Each failed CHECK prints file:line.

#include "src/input_inject.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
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

#define CHECK_HAS(text, part)                                                         \
    do {                                                                              \
        ++g_checks;                                                                   \
        const std::string t_ = (text);                                                \
        if (t_.find(part) == std::string::npos) {                                     \
            std::fprintf(stderr, "FAIL %s:%d: \"%s\" lacks \"%s\"\n", __FILE__,       \
                         __LINE__, t_.c_str(), part);                                 \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

using namespace um::input;

const Screen kScreen{-1920, -200, 1920 + 2560, 1440};

void TestAbsoluteLandsExactly()
{
    // Windows takes dx * extent / 65536, rounding down, as the pixel.
    const int extents[] = {1, 2, 800, 1366, 1920, 2560, 3000, 3840, 4480, 7680, 30000, 65535};
    const int origins[] = {0, -1, -1920, -2560, 300};
    for (int w : extents) {
        for (int origin : origins) {
            int wrong = 0;
            for (int pos = origin; pos < origin + w; ++pos) {
                const long long d = ToAbsolute(pos, origin, w);
                if (d < 0 || d > 65535 || origin + static_cast<int>((d * w) / 65536) != pos) {
                    ++wrong;
                }
            }
            CHECK(wrong == 0);
        }
    }
}

bool IsMove(const INPUT& in)
{
    return in.type == INPUT_MOUSE && (in.mi.dwFlags & MOUSEEVENTF_MOVE);
}

pry::InputClickRequest Click(int x, int y)
{
    pry::InputClickRequest req;
    req.set_x(x);
    req.set_y(y);
    req.set_button(pry::INPUT_LEFT);
    req.set_action(pry::INPUT_CLICK);
    return req;
}

void TestClickPosition()
{
    std::vector<INPUT> ev;
    CHECK(BuildClick(Click(-1, -1), kScreen, &ev).empty());
    CHECK(ev.size() == 2 && !IsMove(ev[0]));

    // left of and above the primary monitor, and the one coordinate that is -1
    for (const auto& p : {std::pair<int, int>{-100, -5}, {-1, 5}, {5, -1}}) {
        ev.clear();
        CHECK(BuildClick(Click(p.first, p.second), kScreen, &ev).empty());
        CHECK(ev.size() == 3 && IsMove(ev[0]));
    }

    ev.clear();
    CHECK_HAS(BuildClick(Click(5000, 10), kScreen, &ev), "outside the screen");
    CHECK(ev.empty());

    auto bad = Click(10, 10);
    bad.set_button(static_cast<pry::InputButton>(9));
    ev.clear();
    CHECK_HAS(BuildClick(bad, kScreen, &ev), "unknown button");
}

pry::InputScrollRequest Scroll(int dy, int dx)
{
    pry::InputScrollRequest req;
    req.set_x(-1);
    req.set_y(-1);
    req.set_dy(dy);
    req.set_dx(dx);
    return req;
}

int Count(const std::vector<INPUT>& ev, DWORD flag, int delta)
{
    return static_cast<int>(std::count_if(ev.begin(), ev.end(), [&](const INPUT& in) {
        return in.type == INPUT_MOUSE && in.mi.dwFlags == flag &&
               static_cast<int>(in.mi.mouseData) == delta;
    }));
}

void TestScroll()
{
    std::vector<INPUT> ev;
    // dy > 0 is down, which Windows spells as a negative wheel delta
    CHECK(BuildScroll(Scroll(3, 0), kScreen, &ev).empty());
    CHECK(ev.size() == 3 && Count(ev, MOUSEEVENTF_WHEEL, -WHEEL_DELTA) == 3);
    ev.clear();
    CHECK(BuildScroll(Scroll(-2, 1), kScreen, &ev).empty());
    CHECK(ev.size() == 3 && Count(ev, MOUSEEVENTF_WHEEL, WHEEL_DELTA) == 2 &&
          Count(ev, MOUSEEVENTF_HWHEEL, WHEEL_DELTA) == 1);
    ev.clear();
    CHECK(BuildScroll(Scroll(0, -1000), kScreen, &ev).empty());
    CHECK(ev.size() == 100 && Count(ev, MOUSEEVENTF_HWHEEL, -WHEEL_DELTA) == 100);
    ev.clear();
    CHECK(BuildScroll(Scroll(100000, 0), kScreen, &ev).empty());
    CHECK(ev.size() == 100);
    ev.clear();
    CHECK_HAS(BuildScroll(Scroll(0, 0), kScreen, &ev), "dx or dy");
    CHECK(ev.empty());

    auto at = Scroll(1, 0);
    at.set_x(-100);
    at.set_y(50);
    at.set_modifiers(0x02);
    ev.clear();
    CHECK(BuildScroll(at, kScreen, &ev).empty());
    CHECK(ev.size() == 4);
    if (ev.size() == 4) {
        CHECK(ev[0].type == INPUT_KEYBOARD && ev[0].ki.wVk == VK_CONTROL);
        CHECK(IsMove(ev[1]));
        CHECK(ev[2].mi.dwFlags == MOUSEEVENTF_WHEEL);
        CHECK(ev[3].type == INPUT_KEYBOARD && (ev[3].ki.dwFlags & KEYEVENTF_KEYUP));
    }
}

void TestKey()
{
    pry::InputKeyRequest req;
    req.set_key("Ctrl+C");
    req.set_action(pry::INPUT_CLICK);
    std::vector<INPUT> ev;
    CHECK(BuildKey(req, &ev).empty());
    CHECK(ev.size() == 4);
    if (ev.size() == 4) {
        CHECK(ev[0].ki.wVk == VK_CONTROL && ev[1].ki.wVk == 'C');
        CHECK((ev[2].ki.dwFlags & KEYEVENTF_KEYUP) && (ev[3].ki.dwFlags & KEYEVENTF_KEYUP));
    }
    req.set_key("Ctrl+nosuchkey");
    ev.clear();
    CHECK_HAS(BuildKey(req, &ev), "unknown key");
}

void TestTypeBatches()
{
    const HKL layout = GetKeyboardLayout(0);
    CHECK(TypeBatches(L"ab", layout).size() == 2);
    // a newline is Enter, not Ctrl+Enter, and CR LF is one of them
    for (const wchar_t* text : {L"\n", L"\r\n", L"\r"}) {
        const auto batches = TypeBatches(text, layout);
        CHECK(batches.size() == 1);
        if (batches.size() == 1) {
            CHECK(batches[0].size() == 2 && batches[0][0].ki.wVk == VK_RETURN);
        }
    }
    // a surrogate pair stays in one batch
    const auto pair = TypeBatches(L"\xD83D\xDE00", layout);
    CHECK(pair.size() == 1 && pair[0].size() == 4);
}

std::vector<std::vector<INPUT>> g_sends;
UINT g_accept = 0;

UINT WINAPI PartialSender(UINT n, LPINPUT events, int)
{
    g_sends.emplace_back(events, events + n);
    return g_sends.size() == 1 ? (std::min)(n, g_accept) : n;
}

UINT WINAPI RefuseSecond(UINT n, LPINPUT events, int)
{
    g_sends.emplace_back(events, events + n);
    return g_sends.size() == 2 ? 0 : n;
}

bool IsUp(const INPUT& in)
{
    if (in.type == INPUT_KEYBOARD) return (in.ki.dwFlags & KEYEVENTF_KEYUP) != 0;
    return (in.mi.dwFlags &
            (MOUSEEVENTF_LEFTUP | MOUSEEVENTF_RIGHTUP | MOUSEEVENTF_MIDDLEUP | MOUSEEVENTF_XUP)) != 0;
}

void TestPartialSendReleases()
{
    auto req = Click(10, 10);
    req.set_modifiers(0x01 | 0x02);
    std::vector<INPUT> ev;
    CHECK(BuildClick(req, kScreen, &ev).empty());
    CHECK(ev.size() == 7);  // shift, ctrl, move, down, up, ctrl up, shift up

    // cut off after the button went down
    g_sends.clear();
    g_accept = 4;
    auto copy = ev;
    CHECK_HAS(Send(copy, &PartialSender), "4/7");
    CHECK(g_sends.size() == 2);
    if (g_sends.size() == 2) {
        const auto& up = g_sends[1];
        CHECK(up.size() == 3);
        if (up.size() == 3) {
            CHECK(up[0].type == INPUT_MOUSE && up[0].mi.dwFlags == MOUSEEVENTF_LEFTUP);
            CHECK(up[1].ki.wVk == VK_CONTROL && IsUp(up[1]));
            CHECK(up[2].ki.wVk == VK_SHIFT && IsUp(up[2]));
        }
    }

    // nothing went in: nothing to release
    g_sends.clear();
    g_accept = 0;
    copy = ev;
    CHECK(!Send(copy, &PartialSender).empty());
    CHECK(g_sends.size() == 1);

    g_sends.clear();
    g_accept = 7;
    copy = ev;
    CHECK(Send(copy, &PartialSender).empty());
    CHECK(g_sends.size() == 1);
}

void TestNotchesGoOneByOne()
{
    pry::InputScrollRequest req = Scroll(3, 0);
    req.set_modifiers(0x02);
    std::vector<INPUT> ev;
    CHECK(BuildScroll(req, kScreen, &ev).empty());
    g_sends.clear();
    g_accept = 100;
    std::vector<INPUT> copy = ev;
    CHECK(Send(copy, &PartialSender).empty());
    CHECK(g_sends.size() == 4);  // up to notch 1, notch 2, notch 3, Ctrl up
    size_t events = 0;
    for (const auto& call : g_sends) {
        events += call.size();
        CHECK(std::count_if(call.begin(), call.end(), [](const INPUT& e) {
                  return e.type == INPUT_MOUSE && e.mi.dwFlags == MOUSEEVENTF_WHEEL;
              }) <= 1);
    }
    CHECK(events == ev.size());

    // refused at the second notch: Ctrl is let go
    g_sends.clear();
    g_accept = 100;
    copy = ev;
    CHECK_HAS(Send(copy, &RefuseSecond), "2/5");
    CHECK(g_sends.size() == 3 && g_sends.back().size() == 1 && IsUp(g_sends.back()[0]));
}

void TestTimeBudget()
{
    pry::InputTypeRequest type;
    type.set_text(std::string(100, 'a'));
    type.set_delay_ms(100);
    DWORD ms = 0;
    CHECK(TimeBudget(Kind::Type, type.SerializeAsString(), &ms).empty());
    CHECK(ms >= 20000 && ms <= 60000);
    type.set_delay_ms(60000);
    CHECK_HAS(TimeBudget(Kind::Type, type.SerializeAsString(), &ms), "delay_ms");
    CHECK(TimeBudget(Kind::Click, Click(1, 1).SerializeAsString(), &ms).empty());
    CHECK(ms >= 5000 && ms <= 30000);
}

pry::session::Token OwnToken()
{
    pry::session::Token t;
    HANDLE src = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &src)) {
        DuplicateTokenEx(src, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary,
                         &t.handle);
        CloseHandle(src);
    }
    return t;
}

std::wstring Self()
{
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    return path;
}

double Seconds(std::chrono::steady_clock::time_point since)
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - since).count();
}

void TestHelper()
{
    const auto token = OwnToken();
    CHECK(token.handle != nullptr);
    const std::wstring self = Self();
    const Cancelled never = [] { return false; };
    auto run = [&](const wchar_t* sw, Kind kind, const std::string& request, DWORD ms,
                   const Cancelled& cancelled) {
        return RunInHelper(token, self, sw, kind, request, ms, cancelled);
    };

    // the helper's own answer comes back
    pry::InputKeyRequest key;
    key.set_key("nosuchkey");
    CHECK_HAS(run(L"--input-helper", Kind::Key, key.SerializeAsString(), 15000, never),
              "unknown key 'nosuchkey'");
    CHECK_HAS(run(L"--input-helper", Kind::Scroll, Scroll(0, 0).SerializeAsString(), 15000, never),
              "dx or dy");
    // and success is the empty string (no text, so nothing is injected)
    const std::string ok = run(L"--input-helper", Kind::Type, pry::InputTypeRequest{}.SerializeAsString(),
                               15000, never);
    CHECK(ok.empty() || ok.find("locked") != std::string::npos);
    if (!ok.empty()) std::fprintf(stderr, "note: helper said: %s\n", ok.c_str());

    // a helper that never answers is killed at the deadline, even while the
    // request is still being written to it
    pry::InputTypeRequest big;
    big.set_text(std::string(4 << 20, 'x'));
    for (const std::string& request : {key.SerializeAsString(), big.SerializeAsString()}) {
        const auto t0 = std::chrono::steady_clock::now();
        CHECK_HAS(run(L"--hang", Kind::Type, request, 1500, never), "did not finish");
        CHECK(Seconds(t0) >= 1.4 && Seconds(t0) < 6);
    }

    // RPC cancel kills it at once
    const auto t0 = std::chrono::steady_clock::now();
    CHECK_HAS(run(L"--hang", Kind::Key, key.SerializeAsString(), 30000,
                  [&] { return Seconds(t0) > 0.3; }),
              "cancelled");
    CHECK(Seconds(t0) < 6);

    // one that dies without answering
    CHECK_HAS(run(L"--die", Kind::Key, key.SerializeAsString(), 15000, never), "exit code 7");
}

void TestHelperNeedsItsPipes()
{
    char a0[] = "0", a1[] = "1234567";
    char* none[] = {a0};
    CHECK(HelperMain(0, none) != 0);
    char* bogus[] = {a1, a1};
    CHECK(HelperMain(2, bogus) != 0);
}

}  // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && !std::strcmp(argv[1], "--input-helper")) return HelperMain(argc - 2, argv + 2);
    if (argc > 1 && !std::strcmp(argv[1], "--hang")) {
        Sleep(60000);
        return 0;
    }
    if (argc > 1 && !std::strcmp(argv[1], "--die")) return 7;

    TestAbsoluteLandsExactly();
    TestClickPosition();
    TestScroll();
    TestKey();
    TestTypeBatches();
    TestPartialSendReleases();
    TestNotchesGoOneByOne();
    TestTimeBudget();
    TestHelper();
    TestHelperNeedsItsPipes();

    std::printf("input tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
