// The --screenshot child: re-launch of pry_agent.exe inside the active
// console session (the Session-0 service cannot see the user desktop).
// Parses the CLI, runs the requested capture/enumeration, and ships one
// ScreenIpcHeader + payload down the inherited pipe.
#include "screen_common.hpp"

#include <dwmapi.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace pry {
namespace screen {

bool CaptureDesktopDxgi(const std::string& displayArg, std::vector<uint8_t>& outPng,
                        uint32_t& outW, uint32_t& outH);
bool CaptureWindowWgc(HWND hwnd, std::vector<uint8_t>& outPng,
                      uint32_t& outW, uint32_t& outH);
bool CaptureDisplaysJson(std::string& outJson);
std::string EnumerateWindowsJson(DWORD filterPid, const std::wstring& filterName,
                                 const std::wstring& query,
                                 bool includeHidden, bool includeDetails,
                                 bool includeChildren, bool includeProps, int maxDepth);
std::string WindowPropsProto(HWND hwnd, bool includeValues);
std::string WindowTreeProto(HWND root, DWORD pidFilter, int maxDepth, bool includeProps,
                            bool includeValues);

namespace {

// Resolve a capture target when only a filter was given.
// Precedence: exact pid > title substring > process image name, without case;
// picks the topmost visible, non-cloaked, non-zero-size match (top-level walk
// order), and a minimized one only when no other matches.
struct ResolveCtx {
    const wchar_t* title = nullptr;   // substring or nullptr
    const wchar_t* proc = nullptr;    // substring or nullptr
    DWORD pid = 0;
    HWND found = nullptr;
    HWND minimized = nullptr;
};

// A matching window: true to keep looking.
BOOL Take(ResolveCtx* r, HWND hwnd)
{
    if (IsIconic(hwnd)) {
        if (!r->minimized) r->minimized = hwnd;
        return TRUE;
    }
    r->found = hwnd;
    return FALSE;
}

BOOL CALLBACK ResolveWndProc(HWND hwnd, LPARAM lp)
{
    auto* r = reinterpret_cast<ResolveCtx*>(lp);
    if (!IsWindowVisible(hwnd)) {
        return TRUE;
    }
    int cloaked = 0;
    DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
    if (cloaked) {
        return TRUE;
    }
    RECT rc{};
    if (!GetWindowRect(hwnd, &rc) || rc.right <= rc.left || rc.bottom <= rc.top) {
        return TRUE;
    }
    if (r->pid) {
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid != r->pid) {
            return TRUE;
        }
        return Take(r, hwnd);
    }
    wchar_t title[512]{};
    GetWindowTextW(hwnd, title, 512);
    if (r->title && !ContainsNoCase(title, r->title)) {
        return TRUE;
    }
    if (r->proc) {
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        std::wstring name, full;
        if (!QueryProcessImage(pid, name, full)) {
            return TRUE;
        }
        if (!ContainsNoCase(name, r->proc) && !ContainsNoCase(full, r->proc)) {
            return TRUE;
        }
    }
    if (!r->title && !r->proc) {
        return TRUE;
    }
    return Take(r, hwnd);
}

} // namespace

int RunScreenWorkerCli(int argc, char** argv)
{
    // Opt into per-monitor-v2 so GetDpiForWindow reports real DPIs instead of
    // virtualized system DPI.
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    HANDLE hPipe = nullptr;
    std::string mode = "desktop";
    std::string displayArg;     // index ("1") or device name ("DISPLAY1"); "" = primary
    HWND targetHwnd = nullptr;
    DWORD targetPid = 0;
    std::wstring titleSubstr, procSubstr, query;
    bool includeHidden = false; // default = visible windows only
    bool includeDetails = true; // default = full metadata block
    bool includeChildren = false;
    bool includeProps = false;
    bool includeValues = true;
    int maxDepth = 0;           // 0 = window_enum's default (12)

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--pipe") && i + 1 < argc) {
            hPipe = (HANDLE)(uintptr_t)_strtoui64(argv[++i], nullptr, 10);
        } else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            mode = argv[++i];
        } else if (!strcmp(argv[i], "--hwnd") && i + 1 < argc) {
            targetHwnd = (HWND)(uintptr_t)_strtoui64(argv[++i], nullptr, 0);
        } else if (!strcmp(argv[i], "--pid") && i + 1 < argc) {
            targetPid = (DWORD)strtoul(argv[++i], nullptr, 10);
        } else if (!strcmp(argv[i], "--display") && i + 1 < argc) {
            displayArg = argv[++i];
        } else if (!strcmp(argv[i], "--title-hex") && i + 1 < argc) {
            titleSubstr = HexArgToWs(argv[++i]);
        } else if (!strcmp(argv[i], "--proc-hex") && i + 1 < argc) {
            procSubstr = HexArgToWs(argv[++i]);
        } else if (!strcmp(argv[i], "--query-hex") && i + 1 < argc) {
            query = HexArgToWs(argv[++i]);
        } else if (!strcmp(argv[i], "--include-hidden")) {
            includeHidden = true;
        } else if (!strcmp(argv[i], "--no-details")) {
            includeDetails = false;
        } else if (!strcmp(argv[i], "--include-children")) {
            includeChildren = true;
        } else if (!strcmp(argv[i], "--include-props")) {
            includeProps = true;
        } else if (!strcmp(argv[i], "--no-values")) {
            includeValues = false;
        } else if (!strcmp(argv[i], "--max-depth") && i + 1 < argc) {
            // Clamped: the walk recurses once per level.
            maxDepth = (int)(std::min)(strtoul(argv[++i], nullptr, 10), 64ul);
        }
    }

    if (!hPipe || hPipe == INVALID_HANDLE_VALUE) {
        hPipe = GetStdHandle(STD_OUTPUT_HANDLE);
    }

    // Resolve the window target by pid > title > process name.
    if (mode == "window" && !targetHwnd) {
        ResolveCtx r;
        r.title = titleSubstr.empty() ? nullptr : titleSubstr.c_str();
        r.proc = procSubstr.empty() ? nullptr : procSubstr.c_str();
        r.pid = targetPid;
        // The two-walk union, so an immersive (UWP) app's window resolves
        // too; EnumWindows alone never offers it.
        for (const auto& t : CollectTopLevelWindows().windows) {
            if (!ResolveWndProc(t.hwnd, (LPARAM)&r)) {
                break;
            }
        }
        targetHwnd = r.found ? r.found : r.minimized;
    }

    std::vector<uint8_t> pngBytes;
    std::string jsonMeta;
    uint32_t w = 0, h = 0;
    bool ok = false;
    uint32_t failure = SCREEN_FAILED;   // what to report when !ok

    if (mode == "window") {
        if (!targetHwnd || !IsWindow(targetHwnd)) {
            failure = SCREEN_NO_MATCH;
        } else if (IsIconic(targetHwnd)) {
            failure = SCREEN_MINIMIZED;   // it would give a stale or black frame
        } else {
            failure = SCREEN_CAPTURE_FAILED;
            ok = CaptureWindowWgc(targetHwnd, pngBytes, w, h);
        }
    } else if (mode == "list") {
        ok = true;   // window listing only
    } else if (mode == "props") {
        // window_walk_version=1: the payload slot carries a serialized
        // ListWindowPropsResponse, not JSON (the agent parses it back).
        jsonMeta = WindowPropsProto(targetHwnd, includeValues);
        ok = true;
    } else if (mode == "tree") {
        // Serialized GetWindowTreeResponse; hwnd 0 roots at the desktop.
        jsonMeta = WindowTreeProto(targetHwnd, targetPid, maxDepth, includeProps,
                                   includeValues);
        ok = true;
    } else if (mode == "displays") {
        ok = CaptureDisplaysJson(jsonMeta);   // no pixels, topology JSON
    } else {
        ok = CaptureDesktopDxgi(displayArg, pngBytes, w, h);
    }

    if (mode != "displays" && mode != "props" && mode != "tree") {
        // pid filters the listing in list mode too (it used to be forced
        // to 0 there, so desktop_manage(windows, pid=…) returned every
        // process's windows); a desktop capture still lists everything.
        DWORD listPid = (mode == "window" || mode == "list") ? targetPid : 0;
        std::wstring listProc = procSubstr, listQuery = query;
        if (mode == "window" && !ok) {
            // nothing captured: list everything there is to pick from
            listPid = 0;
            listProc.clear();
            listQuery.clear();
        }
        const bool walk = mode == "list";
        jsonMeta = EnumerateWindowsJson(listPid, listProc, listQuery,
                                        includeHidden, includeDetails,
                                        walk && includeChildren, walk && includeProps,
                                        maxDepth);
    }

    ScreenIpcHeader hdr{};
    hdr.magic = SCREEN_IPC_MAGIC;
    hdr.status = ok ? SCREEN_OK : failure;
    hdr.width = w;
    hdr.height = h;
    hdr.png_len = (uint32_t)pngBytes.size();
    hdr.json_len = (uint32_t)jsonMeta.size();

    DWORD written = 0;
    WriteFile(hPipe, &hdr, sizeof(hdr), &written, nullptr);
    if (hdr.png_len > 0 && !pngBytes.empty()) {
        WriteFile(hPipe, pngBytes.data(), hdr.png_len, &written, nullptr);
    }
    if (hdr.json_len > 0 && !jsonMeta.empty()) {
        WriteFile(hPipe, jsonMeta.data(), hdr.json_len, &written, nullptr);
    }
    FlushFileBuffers(hPipe);
    return ok ? 0 : 1;
}

} // namespace screen
} // namespace pry
