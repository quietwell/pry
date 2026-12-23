// umagent/src/input_inject.cpp — see input_inject.hpp.

#include "input_inject.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <unordered_map>

#pragma comment(lib, "user32.lib")

namespace um {
namespace input {

namespace {

constexpr int kMaxNotches = 100;
constexpr DWORD kBaseBudgetMs = 15000;
constexpr DWORD kMaxBudgetMs = 300000;
constexpr uint32_t kMaxRequestBytes = 128u << 20;  // the server's message cap

// ------------------------------------------------------------- events ----

INPUT Mouse(DWORD flags, DWORD data = 0)
{
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dwFlags = flags;
    in.mi.mouseData = data;
    return in;
}

INPUT VirtualKey(WORD vk, bool down, bool extended = false, HKL layout = GetKeyboardLayout(0))
{
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.wScan = static_cast<WORD>(MapVirtualKeyExW(vk, MAPVK_VK_TO_VSC, layout));
    in.ki.dwFlags = (down ? 0 : KEYEVENTF_KEYUP) | (extended ? KEYEVENTF_EXTENDEDKEY : 0);
    return in;
}

INPUT UnicodeKey(wchar_t ch, bool down)
{
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wScan = static_cast<WORD>(ch);
    in.ki.dwFlags = KEYEVENTF_UNICODE | (down ? 0 : KEYEVENTF_KEYUP);
    return in;
}

// Modifier bitfield: bit 0 = shift, 1 = ctrl, 2 = alt, 3 = win.
void Modifiers(uint32_t modifiers, bool down, std::vector<INPUT>* out)
{
    const std::pair<uint32_t, WORD> keys[] = {
        {0x01, VK_SHIFT}, {0x02, VK_CONTROL}, {0x04, VK_MENU}, {0x08, VK_LWIN}};
    for (int i = 0; i < 4; ++i) {
        const auto& k = keys[down ? i : 3 - i];
        if (modifiers & k.first) out->push_back(VirtualKey(k.second, down));
    }
}

// The move to (x, y), or nothing for (-1, -1) = "where the cursor is".
std::string Move(int x, int y, const Screen& s, std::vector<INPUT>* out)
{
    if (x == -1 && y == -1) return {};
    // Windows would clamp to the edge and click there instead
    if (x < s.x || y < s.y || x >= s.x + s.w || y >= s.y + s.h) {
        return "input: (" + std::to_string(x) + "," + std::to_string(y) +
               ") is outside the screen, which starts at (" + std::to_string(s.x) + "," +
               std::to_string(s.y) + ") and is " + std::to_string(s.w) + "x" +
               std::to_string(s.h) + "; take coordinates from desktop_manage windows or capture";
    }
    INPUT in = Mouse(MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE | MOUSEEVENTF_VIRTUALDESK);
    in.mi.dx = ToAbsolute(x, s.x, s.w);
    in.mi.dy = ToAbsolute(y, s.y, s.h);
    out->push_back(in);
    return {};
}

// ----------------------------------------------------------- key names ----

// Multi-character key names ("Escape", "F5", "PageUp") and single ASCII
// letters / digits. Returns 0 on unknown names.
WORD VkFromKeyName(const std::string& name, bool* extendedOut)
{
    *extendedOut = false;
    if (name.empty()) return 0;
    std::string n;
    n.reserve(name.size());
    for (char c : name) {
        n.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }

    if (n.size() == 1) {
        char c = n[0];
        if (c >= 'a' && c <= 'z') return static_cast<WORD>('A' + (c - 'a'));
        if (c >= '0' && c <= '9') return static_cast<WORD>(c);
    }

    // F1 .. F24.
    if (n.size() >= 2 && n[0] == 'f' &&
        std::all_of(n.begin() + 1, n.end(),
                    [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) {
        const int num = std::atoi(n.c_str() + 1);
        if (num >= 1 && num <= 24) return static_cast<WORD>(VK_F1 + (num - 1));
    }

    static const std::unordered_map<std::string, std::pair<WORD, bool>> table = {
        {"escape", {VK_ESCAPE, false}},    {"esc", {VK_ESCAPE, false}},
        {"enter", {VK_RETURN, false}},     {"return", {VK_RETURN, false}},
        {"tab", {VK_TAB, false}},          {"backspace", {VK_BACK, false}},
        {"bs", {VK_BACK, false}},          {"delete", {VK_DELETE, true}},
        {"del", {VK_DELETE, true}},        {"insert", {VK_INSERT, true}},
        {"ins", {VK_INSERT, true}},        {"home", {VK_HOME, true}},
        {"end", {VK_END, true}},           {"pageup", {VK_PRIOR, true}},
        {"pgup", {VK_PRIOR, true}},        {"pagedown", {VK_NEXT, true}},
        {"pgdn", {VK_NEXT, true}},         {"up", {VK_UP, true}},
        {"down", {VK_DOWN, true}},         {"left", {VK_LEFT, true}},
        {"right", {VK_RIGHT, true}},       {"space", {VK_SPACE, false}},
        {"capslock", {VK_CAPITAL, false}}, {"numlock", {VK_NUMLOCK, false}},
        {"scrolllock", {VK_SCROLL, false}}, {"printscreen", {VK_SNAPSHOT, true}},
        {"prtsc", {VK_SNAPSHOT, true}},    {"pause", {VK_PAUSE, false}},
    };
    auto it = table.find(n);
    if (it != table.end()) {
        *extendedOut = it->second.second;
        return it->second.first;
    }
    return 0;
}

// "Ctrl+Shift+F5" -> (modifiers, keyVk, extended).
std::string ParseKeyString(const std::string& key, uint32_t* modifiers, WORD* vk, bool* extended)
{
    *modifiers = 0;
    std::vector<std::string> tokens;
    std::string cur;
    for (char c : key) {
        if (c == '+') {
            if (!cur.empty()) tokens.push_back(std::move(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) tokens.push_back(std::move(cur));
    if (tokens.empty()) return "input: empty key string";

    // Strip whitespace, lowercase for modifier matching.
    auto lower = [](const std::string& s) {
        std::string out;
        out.reserve(s.size());
        for (char c : s) {
            if (std::isspace(static_cast<unsigned char>(c))) continue;
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        return out;
    };

    for (size_t i = 0; i + 1 < tokens.size(); ++i) {
        const std::string m = lower(tokens[i]);
        if (m == "ctrl" || m == "control") *modifiers |= 0x02;
        else if (m == "shift") *modifiers |= 0x01;
        else if (m == "alt" || m == "menu") *modifiers |= 0x04;
        else if (m == "win" || m == "super" || m == "meta") *modifiers |= 0x08;
        else return "input: unknown modifier '" + tokens[i] + "'; use ctrl, shift, alt or win";
    }

    *vk = VkFromKeyName(tokens.back(), extended);
    if (*vk == 0) {
        return "input: unknown key '" + tokens.back() +
               "'; use a letter, a digit, F1-F24 or a name like Enter, Escape, Tab, PageDown "
               "(use type for other characters)";
    }
    return {};
}

// proto strings are UTF-8; Windows input needs UTF-16.
std::wstring Utf8ToUtf16(const std::string& s)
{
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

// ------------------------------------------------------------- desktop ----

bool SessionLocked()
{
    LPWSTR raw = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                                     WTSSessionInfoEx, &raw, &bytes)) {
        return false;
    }
    const auto* info = reinterpret_cast<const WTSINFOEXW*>(raw);
    const bool locked = info->Level == 1 &&
                        info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK;
    WTSFreeMemory(raw);
    return locked;
}

// SendInput reports success on a locked machine or behind a UAC prompt, where
// nothing the caller can see receives it.
std::string CheckInputDesktop()
{
    bool ordinary = false;
    if (HDESK desk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS)) {
        wchar_t name[64]{};
        DWORD n = 0;
        ordinary = GetUserObjectInformationW(desk, UOI_NAME, name, sizeof(name), &n) &&
                   _wcsicmp(name, L"Default") == 0;
        CloseDesktop(desk);
    }
    // the lock screen can be up while the input desktop still reads Default
    if (ordinary && !SessionLocked()) return {};
    return "input: the desktop is locked or shows a secure prompt; unlock it or answer the "
           "prompt at the machine, then retry";
}

// ---------------------------------------------------------------- run ----

std::string Build(Kind kind, const std::string& request,
                  std::vector<std::vector<INPUT>>* batches, DWORD* delayMs)
{
    const Screen screen{GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN),
                        GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN)};
    const char* bad = "input: the request does not parse";
    std::vector<INPUT> events;
    std::string err;
    switch (kind) {
    case Kind::Click: {
        pry::InputClickRequest req;
        err = req.ParseFromString(request) ? BuildClick(req, screen, &events) : bad;
        break;
    }
    case Kind::Key: {
        pry::InputKeyRequest req;
        err = req.ParseFromString(request) ? BuildKey(req, &events) : bad;
        break;
    }
    case Kind::Scroll: {
        pry::InputScrollRequest req;
        err = req.ParseFromString(request) ? BuildScroll(req, screen, &events) : bad;
        break;
    }
    case Kind::Type: {
        pry::InputTypeRequest req;
        if (!req.ParseFromString(request)) return bad;
        // the layout of the window that receives the keys, not of this process
        const HKL layout =
            GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), nullptr));
        *batches = TypeBatches(Utf8ToUtf16(req.text()), layout);
        *delayMs = req.delay_ms();
        if (*delayMs == 0) {
            for (const auto& b : *batches) events.insert(events.end(), b.begin(), b.end());
            batches->clear();
        }
        break;
    }
    default:
        err = bad;
    }
    if (!events.empty()) batches->push_back(std::move(events));
    return err;
}

std::string SendAll(std::vector<std::vector<INPUT>>& batches, DWORD delayMs,
                    const Cancelled& cancelled)
{
    for (size_t i = 0; i < batches.size(); ++i) {
        const std::string done =
            batches.size() == 1
                ? std::string()
                : " (after " + std::to_string(i) + " of " + std::to_string(batches.size()) +
                      " characters)";
        if (cancelled()) return "input: cancelled" + done;
        if (const std::string err = Send(batches[i]); !err.empty()) return err + done;
        if (i + 1 < batches.size()) {
            const ULONGLONG until = GetTickCount64() + delayMs;
            for (ULONGLONG now = GetTickCount64(); now < until && !cancelled();
                 now = GetTickCount64()) {
                Sleep(static_cast<DWORD>((std::min)(until - now, 50ull)));
            }
        }
    }
    return {};
}

// --------------------------------------------------------------- pipes ----

struct Handle {
    HANDLE h = nullptr;
    ~Handle() { Close(); }
    void Close()
    {
        if (h) CloseHandle(h);
        h = nullptr;
    }
};

bool ReadAll(HANDLE pipe, void* dst, size_t len)
{
    auto* p = static_cast<char*>(dst);
    while (len) {
        DWORD n = 0;
        if (!ReadFile(pipe, p, static_cast<DWORD>(len), &n, nullptr) || !n) return false;
        p += n;
        len -= n;
    }
    return true;
}

bool WriteAll(HANDLE pipe, const void* src, size_t len)
{
    auto* p = static_cast<const char*>(src);
    while (len) {
        DWORD n = 0;
        if (!WriteFile(pipe, p, static_cast<DWORD>(len), &n, nullptr) || !n) return false;
        p += n;
        len -= n;
    }
    return true;
}

}  // namespace

LONG ToAbsolute(int pos, int origin, int extent)
{
    // Windows takes dx * extent / 65536, rounded down, as the pixel: round up
    // here so that lands on `pos` and not on the pixel before it.
    const long long off = static_cast<long long>(pos) - origin;
    return static_cast<LONG>((off * 65536 + extent - 1) / extent);
}

std::string BuildClick(const pry::InputClickRequest& req, const Screen& screen,
                       std::vector<INPUT>* out)
{
    DWORD down = 0, up = 0, data = 0;
    switch (req.button()) {
    case pry::INPUT_LEFT: down = MOUSEEVENTF_LEFTDOWN, up = MOUSEEVENTF_LEFTUP; break;
    case pry::INPUT_RIGHT: down = MOUSEEVENTF_RIGHTDOWN, up = MOUSEEVENTF_RIGHTUP; break;
    case pry::INPUT_MIDDLE: down = MOUSEEVENTF_MIDDLEDOWN, up = MOUSEEVENTF_MIDDLEUP; break;
    case pry::INPUT_X1: down = MOUSEEVENTF_XDOWN, up = MOUSEEVENTF_XUP, data = XBUTTON1; break;
    case pry::INPUT_X2: down = MOUSEEVENTF_XDOWN, up = MOUSEEVENTF_XUP, data = XBUTTON2; break;
    default:
        return "input: unknown button " + std::to_string(req.button()) +
               "; use left, right, middle, x1 or x2";
    }
    std::vector<INPUT> move;
    if (std::string err = Move(req.x(), req.y(), screen, &move); !err.empty()) return err;

    Modifiers(req.modifiers(), true, out);
    out->insert(out->end(), move.begin(), move.end());
    const uint32_t count = std::clamp<uint32_t>(req.click_count(), 1, 8);
    for (uint32_t i = 0; i < count; ++i) {
        if (req.action() != pry::INPUT_UP) out->push_back(Mouse(down, data));
        if (req.action() != pry::INPUT_DOWN) out->push_back(Mouse(up, data));
    }
    Modifiers(req.modifiers(), false, out);
    return {};
}

std::string BuildKey(const pry::InputKeyRequest& req, std::vector<INPUT>* out)
{
    uint32_t mods = 0;
    WORD vk = 0;
    bool extended = false;
    if (std::string err = ParseKeyString(req.key(), &mods, &vk, &extended); !err.empty()) {
        return err;
    }
    const uint32_t repeat = std::clamp<uint32_t>(req.repeat(), 1, 1024);
    for (uint32_t i = 0; i < repeat; ++i) {
        Modifiers(mods, true, out);
        if (req.action() != pry::INPUT_UP) out->push_back(VirtualKey(vk, true, extended));
        if (req.action() != pry::INPUT_DOWN) out->push_back(VirtualKey(vk, false, extended));
        Modifiers(mods, false, out);
    }
    return {};
}

std::string BuildScroll(const pry::InputScrollRequest& req, const Screen& screen,
                        std::vector<INPUT>* out)
{
    const int dy = std::clamp(req.dy(), -kMaxNotches, kMaxNotches);
    const int dx = std::clamp(req.dx(), -kMaxNotches, kMaxNotches);
    if (dy == 0 && dx == 0) return "input: scroll needs dx or dy other than 0";
    std::vector<INPUT> move;
    if (std::string err = Move(req.x(), req.y(), screen, &move); !err.empty()) return err;

    Modifiers(req.modifiers(), true, out);
    out->insert(out->end(), move.begin(), move.end());
    // one event per notch, as a wheel sends them. Windows counts "away from
    // the user" (up) as positive; dy > 0 means down here.
    for (int i = 0; i < std::abs(dy); ++i) {
        out->push_back(Mouse(MOUSEEVENTF_WHEEL,
                             static_cast<DWORD>(dy > 0 ? -WHEEL_DELTA : WHEEL_DELTA)));
    }
    for (int i = 0; i < std::abs(dx); ++i) {
        out->push_back(Mouse(MOUSEEVENTF_HWHEEL,
                             static_cast<DWORD>(dx > 0 ? WHEEL_DELTA : -WHEEL_DELTA)));
    }
    Modifiers(req.modifiers(), false, out);
    return {};
}

std::vector<std::vector<INPUT>> TypeBatches(const std::wstring& text, HKL layout)
{
    std::vector<std::vector<INPUT>> out;
    for (size_t i = 0; i < text.size(); ++i) {
        wchar_t ch = text[i];
        std::vector<INPUT> keys;
        if (ch == L'\r' && i + 1 < text.size() && text[i + 1] == L'\n') continue;
        if (ch == L'\r' || ch == L'\n') {
            // VkKeyScanW turns '\n' into Ctrl+Enter, which sends chat messages
            keys = {VirtualKey(VK_RETURN, true, false, layout),
                    VirtualKey(VK_RETURN, false, false, layout)};
        } else if (IS_HIGH_SURROGATE(ch) && i + 1 < text.size() && IS_LOW_SURROGATE(text[i + 1])) {
            const wchar_t low = text[++i];
            keys = {UnicodeKey(ch, true), UnicodeKey(ch, false), UnicodeKey(low, true),
                    UnicodeKey(low, false)};
        } else if (const SHORT scan = VkKeyScanExW(ch, layout);
                   scan == -1 || (HIBYTE(scan) & ~7)) {
            keys = {UnicodeKey(ch, true), UnicodeKey(ch, false)};
        } else {
            const std::pair<int, WORD> held[] = {{1, VK_SHIFT}, {2, VK_CONTROL}, {4, VK_MENU}};
            for (const auto& m : held) {
                if (HIBYTE(scan) & m.first) keys.push_back(VirtualKey(m.second, true, false, layout));
            }
            keys.push_back(VirtualKey(LOBYTE(scan), true, false, layout));
            keys.push_back(VirtualKey(LOBYTE(scan), false, false, layout));
            for (int m = 2; m >= 0; --m) {
                if (HIBYTE(scan) & held[m].first) {
                    keys.push_back(VirtualKey(held[m].second, false, false, layout));
                }
            }
        }
        out.push_back(std::move(keys));
    }
    return out;
}

std::string TimeBudget(Kind kind, const std::string& request, DWORD* ms)
{
    *ms = kBaseBudgetMs;
    if (kind != Kind::Type) return {};
    pry::InputTypeRequest req;
    if (!req.ParseFromString(request)) return "input: the request does not parse";
    const uint64_t total =
        kBaseBudgetMs + static_cast<uint64_t>(Utf8ToUtf16(req.text()).size()) * req.delay_ms();
    if (total > kMaxBudgetMs) {
        return "input: typing this text with delay_ms=" + std::to_string(req.delay_ms()) +
               " takes more than 5 minutes; split the text or lower delay_ms";
    }
    *ms = static_cast<DWORD>(total);
    return {};
}

// Sleep rounds it up to a timer tick, so 100 notches take 1.6 s at most.
constexpr DWORD kNotchGapMs = 5;

std::string Send(std::vector<INPUT>& events, Sender send)
{
    if (events.empty()) return {};
    const UINT want = static_cast<UINT>(events.size());
    const auto isWheel = [](const INPUT& e) {
        return e.type == INPUT_MOUSE && (e.mi.dwFlags & (MOUSEEVENTF_WHEEL | MOUSEEVENTF_HWHEEL));
    };
    UINT sent = 0;
    while (sent < want) {
        // One notch per call and a pause in between, as a wheel turns: of
        // notches sent back to back, some never reach the window.
        if (sent && isWheel(events[sent - 1])) Sleep(kNotchGapMs);
        UINT n = 1;
        while (sent + n < want && !isWheel(events[sent + n - 1])) ++n;
        const UINT took = send(n, events.data() + sent, sizeof(INPUT));
        sent += (std::min)(took, n);
        if (took < n) break;
    }
    if (sent == want) return {};
    const DWORD gle = GetLastError();

    // an up for every key or button that went down without coming up again
    std::vector<INPUT> held;
    const std::pair<DWORD, DWORD> buttons[] = {{MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP},
                                               {MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP},
                                               {MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP},
                                               {MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP}};
    for (UINT i = 0; i < (std::min)(sent, want); ++i) {
        const INPUT& e = events[i];
        if (e.type == INPUT_KEYBOARD) {
            if (!(e.ki.dwFlags & KEYEVENTF_KEYUP)) {
                held.push_back(e);
                held.back().ki.dwFlags |= KEYEVENTF_KEYUP;
            } else {
                std::erase_if(held, [&](const INPUT& h) {
                    return h.type == INPUT_KEYBOARD && h.ki.wVk == e.ki.wVk &&
                           h.ki.wScan == e.ki.wScan;
                });
            }
            continue;
        }
        for (const auto& b : buttons) {
            if (e.mi.dwFlags & b.first) held.push_back(Mouse(b.second, e.mi.mouseData));
            if (e.mi.dwFlags & b.second) {
                std::erase_if(held, [&](const INPUT& h) {
                    return h.type == INPUT_MOUSE && h.mi.dwFlags == b.second &&
                           h.mi.mouseData == e.mi.mouseData;
                });
            }
        }
    }
    std::reverse(held.begin(), held.end());
    const bool released =
        held.empty() ||
        send(static_cast<UINT>(held.size()), held.data(), sizeof(INPUT)) == held.size();
    return "input: SendInput took only " + std::to_string(sent) + "/" + std::to_string(want) +
           " events (gle=" + std::to_string(gle) + ")" +
           (released ? "" : "; a key or button may still be held, release it at the machine");
}

std::string Perform(Kind kind, const std::string& request, const Cancelled& cancelled)
{
    // coordinates are physical pixels, as desktop_manage reports windows and
    // captures; without this a scaled display hands out virtualized ones
    const DPI_AWARENESS_CONTEXT before =
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    std::vector<std::vector<INPUT>> batches;
    DWORD delayMs = 0;
    std::string err = Build(kind, request, &batches, &delayMs);
    if (err.empty()) err = CheckInputDesktop();
    if (err.empty()) err = SendAll(batches, delayMs, cancelled);
    SetThreadDpiAwarenessContext(before);
    return err;
}

std::string RunInHelper(const pry::session::Token& token, const std::wstring& exe,
                        const wchar_t* helperSwitch, Kind kind, const std::string& request,
                        DWORD timeoutMs, const Cancelled& cancelled)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    Handle childIn, toChild, fromChild, childOut;
    if (!CreatePipe(&childIn.h, &toChild.h, &sa, 0) ||
        !CreatePipe(&fromChild.h, &childOut.h, &sa, 0)) {
        return "input: " + pry::session::Failure("CreatePipe");
    }
    SetHandleInformation(toChild.h, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(fromChild.h, HANDLE_FLAG_INHERIT, 0);

    const std::wstring cmd = L"\"" + exe + L"\" " + helperSwitch + L" " +
                             std::to_wstring(reinterpret_cast<uintptr_t>(childIn.h)) + L" " +
                             std::to_wstring(reinterpret_cast<uintptr_t>(childOut.h));
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_FORCEOFFFEEDBACK;  // no busy cursor for a click
    PROCESS_INFORMATION pi{};
    // no window: a console would take the focus and receive the typed text
    const std::string why = pry::session::Launch(token, cmd, L"", {}, CREATE_NO_WINDOW, si,
                                                 {childIn.h, childOut.h}, &pi);
    childIn.Close();
    childOut.Close();
    if (!why.empty()) return "input: cannot start the input helper: " + why;
    CloseHandle(pi.hThread);
    Handle process{pi.hProcess};

    std::string frame(1, static_cast<char>(kind));
    const uint32_t len = static_cast<uint32_t>(request.size());
    frame.append(reinterpret_cast<const char*>(&len), sizeof(len));
    frame += request;
    // on its own thread: a helper that does not read must not outlast the deadline
    std::thread writer([&] { WriteAll(toChild.h, frame.data(), frame.size()); });

    std::string reply, err;
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        // exit is sampled before the pipe, so the last write is not missed
        const bool exited = WaitForSingleObject(process.h, 10) == WAIT_OBJECT_0;
        DWORD avail = 0;
        const bool open = PeekNamedPipe(fromChild.h, nullptr, 0, nullptr, &avail, nullptr) != 0;
        if (open && avail) {
            std::string chunk(avail, '\0');
            DWORD n = 0;
            if (ReadFile(fromChild.h, chunk.data(), avail, &n, nullptr)) reply.append(chunk, 0, n);
            uint32_t size = 0;
            if (reply.size() >= sizeof(size)) {
                std::memcpy(&size, reply.data(), sizeof(size));
                if (reply.size() >= sizeof(size) + size) break;
            }
        } else if (exited || !open) {
            DWORD code = 0;
            WaitForSingleObject(process.h, 1000);
            GetExitCodeProcess(process.h, &code);
            err = "input: the input helper ended without an answer (exit code " +
                  std::to_string(code) + ")";
            break;
        }
        if (cancelled()) {
            err = "input: cancelled and the input helper stopped; part of the input may have "
                  "reached the desktop";
            break;
        }
        if (GetTickCount64() >= deadline) {
            err = "input: the input helper did not finish within " + std::to_string(timeoutMs) +
                  " ms and was stopped; part of the input may have reached the desktop, look "
                  "before retrying";
            break;
        }
    }
    if (WaitForSingleObject(process.h, err.empty() ? 2000 : 0) != WAIT_OBJECT_0) {
        TerminateProcess(process.h, 1);
        WaitForSingleObject(process.h, 5000);
    }
    writer.join();  // the helper is gone, so a blocked write has failed
    return err.empty() ? reply.substr(sizeof(uint32_t)) : err;
}

int HelperMain(int argc, char** argv)
{
    if (argc != 2) return 2;
    const HANDLE in = reinterpret_cast<HANDLE>(
        static_cast<uintptr_t>(std::strtoull(argv[0], nullptr, 10)));
    const HANDLE out = reinterpret_cast<HANDLE>(
        static_cast<uintptr_t>(std::strtoull(argv[1], nullptr, 10)));
    // does nothing for anyone who did not hand us both pipe ends
    if (GetFileType(in) != FILE_TYPE_PIPE || GetFileType(out) != FILE_TYPE_PIPE) return 2;

    char kind = 0;
    uint32_t len = 0;
    if (!ReadAll(in, &kind, 1) || !ReadAll(in, &len, sizeof(len)) || len > kMaxRequestBytes) {
        return 3;
    }
    std::string request(len, '\0');
    if (len && !ReadAll(in, request.data(), len)) return 3;

    // the parent keeps its end open while it waits: a broken pipe means it is gone
    const std::string err = Perform(static_cast<Kind>(kind), request, [in] {
        return !PeekNamedPipe(in, nullptr, 0, nullptr, nullptr, nullptr);
    });
    const uint32_t n = static_cast<uint32_t>(err.size());
    return WriteAll(out, &n, sizeof(n)) && WriteAll(out, err.data(), n) ? 0 : 3;
}

}  // namespace input
}  // namespace um
