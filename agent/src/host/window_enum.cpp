// Window enumeration with full per-window metadata, grouped by process.
//
// Runs ONLY in the session-1 worker (--screenshot child): a Session-0 service
// enumerates its own (non-interactive) window station and cannot see user
// desktop windows.
//
// All per-window getters (GetWindowTextW, GetClassNameW, GetWindowInfo,
// GetWindowPlacement, GetWindowLongPtrW, GetDpiForWindow) are message-free
// against other-process windows (kernel-side caption cache / non-sending
// getters), so enumerating hidden windows cannot hang on a wedged app. Do NOT
// swap GetWindowTextW for SendMessageTimeout(WM_GETTEXT) — that WOULD hang.
//
// window_walk_version=1: the child tree is walked with GetWindow(GW_CHILD /
// GW_HWNDNEXT) and properties with EnumPropsExW — both read kernel-side
// window state without sending a message, so the same hang-safety holds.
// Both walks are capped (depth, nodes, props per window) because a busy
// desktop with include_hidden has tens of thousands of child HWNDs.
#include "screen_common.hpp"
#include "pry.pb.h"

#include <dwmapi.h>
#include <psapi.h>

#include <algorithm>
#include <sstream>
#include <unordered_map>
#include <vector>

namespace pry {
namespace screen {

namespace {

constexpr int kDefaultMaxDepth = 12;
constexpr int kMaxWalkNodes = 20000;         // per request, all depths
constexpr size_t kMaxPropsPerWindow = 256;
constexpr size_t kMaxChildrenPerWindow = 4096;

// Node budget for one request. `truncated` is set only when a node was
// actually skipped (budget spent with children still to visit, or a
// window with more than kMaxChildrenPerWindow children) — a walk that
// ends exactly on the budget is complete.
struct WalkState {
    int budget = kMaxWalkNodes;
    bool truncated = false;
};

struct PropRow {
    std::wstring name;
    uint32_t atom = 0;      // 0 when the prop was set by string name
    uint64_t data = 0;
};

BOOL CALLBACK PropEnumCb(HWND, LPWSTR str, HANDLE data, ULONG_PTR lp)
{
    auto* out = reinterpret_cast<std::vector<PropRow>*>(lp);
    if (out->size() >= kMaxPropsPerWindow) {
        return FALSE;
    }
    PropRow r;
    if (IS_INTRESOURCE(str)) {
        r.atom = (uint32_t)(ULONG_PTR)str;
        wchar_t buf[256]{};
        const UINT n = GlobalGetAtomNameW((ATOM)r.atom, buf, 256);
        if (n) {
            r.name.assign(buf, n);
        }
    } else if (str) {
        r.name = str;
    }
    r.data = (uint64_t)(ULONG_PTR)data;
    out->push_back(std::move(r));
    return TRUE;
}

std::vector<PropRow> CollectProps(HWND hwnd)
{
    std::vector<PropRow> out;
    EnumPropsExW(hwnd, PropEnumCb, reinterpret_cast<LPARAM>(&out));
    return out;
}

// Direct children in Z order. GetWindow can loop if the tree mutates under
// us — the cap bounds that.
std::vector<HWND> DirectChildren(HWND parent, WalkState* w)
{
    std::vector<HWND> out;
    HWND c = GetWindow(parent, GW_CHILD);
    while (c && out.size() < kMaxChildrenPerWindow) {
        out.push_back(c);
        c = GetWindow(c, GW_HWNDNEXT);
    }
    if (c) {
        w->truncated = true;   // more siblings than the per-window cap
    }
    return out;
}

void AppendPropsJson(std::ostringstream& ss, HWND hwnd, bool includeValues)
{
    ss << ",\"props\":[";
    bool first = true;
    for (const auto& p : CollectProps(hwnd)) {
        if (!first) ss << ",";
        first = false;
        ss << "{\"name\":\"" << JsonEscape(p.name) << "\",\"atom\":" << p.atom;
        if (includeValues) {
            ss << ",\"data\":\"0x" << std::hex << p.data << "\"" << std::dec;
        }
        ss << "}";
    }
    ss << "]";
}

// Lean child node: identity + geometry + visibility, then the optional
// props and grandchildren. Children of a hidden top-level window are
// listed whatever their own visibility (the caller asked for the tree).
void AppendChildrenJson(std::ostringstream& ss, HWND parent, int depth, int maxDepth,
                        bool includeProps, WalkState* w)
{
    ss << ",\"children\":[";
    if (depth < maxDepth) {
        bool first = true;
        for (HWND c : DirectChildren(parent, w)) {
            if (w->budget <= 0) {
                w->truncated = true;   // a node is being skipped
                break;
            }
            --w->budget;
            if (!first) ss << ",";
            first = false;
            wchar_t title[512]{};
            GetWindowTextW(c, title, 512);
            wchar_t cls[256]{};
            GetClassNameW(c, cls, 256);
            RECT rc{};
            GetWindowRect(c, &rc);
            DWORD pid = 0;
            const DWORD tid = GetWindowThreadProcessId(c, &pid);
            ss << "{\"hwnd\":\"0x" << std::hex << (unsigned long long)c << "\"" << std::dec
               << ",\"title\":\"" << JsonEscape(title) << "\""
               << ",\"class_name\":\"" << JsonEscape(cls) << "\""
               << ",\"rect\":{\"x\":" << rc.left << ",\"y\":" << rc.top
               << ",\"width\":" << (rc.right - rc.left)
               << ",\"height\":" << (rc.bottom - rc.top) << "}"
               << ",\"visible\":" << (IsWindowVisible(c) ? "true" : "false")
               << ",\"pid\":" << pid << ",\"tid\":" << tid;
            if (includeProps) {
                AppendPropsJson(ss, c, true);
            }
            AppendChildrenJson(ss, c, depth + 1, maxDepth, includeProps, w);
            ss << "}";
        }
    }
    ss << "]";
}

void SetProtoRect(pry::WindowRect* r, const RECT& rc)
{
    r->set_x(rc.left);
    r->set_y(rc.top);
    r->set_width(rc.right - rc.left);
    r->set_height(rc.bottom - rc.top);
}

void FillProps(google::protobuf::RepeatedPtrField<pry::WindowProp>* out, HWND hwnd,
               bool includeValues)
{
    for (const auto& p : CollectProps(hwnd)) {
        auto* wp = out->Add();
        wp->set_name(ToUtf8(p.name));
        wp->set_atom(p.atom);
        if (includeValues) {
            wp->set_data(p.data);
        }
    }
}

void FillDetail(pry::WindowDetail* d, HWND hwnd)
{
    d->set_hwnd((uint64_t)(ULONG_PTR)hwnd);
    wchar_t title[512]{};
    GetWindowTextW(hwnd, title, 512);
    d->set_title(ToUtf8(title));
    wchar_t cls[256]{};
    GetClassNameW(hwnd, cls, 256);
    d->set_class_name(ToUtf8(cls));
    WINDOWINFO wi{ sizeof(wi) };
    if (GetWindowInfo(hwnd, &wi)) {
        SetProtoRect(d->mutable_rect(), wi.rcWindow);
        SetProtoRect(d->mutable_client_rect(), wi.rcClient);
        d->set_style(wi.dwStyle);
        d->set_exstyle(wi.dwExStyle);
        d->set_window_status(wi.dwWindowStatus);
        d->set_window_type_atom(wi.atomWindowType);
        d->set_topmost((wi.dwExStyle & WS_EX_TOPMOST) != 0);
        d->set_layered((wi.dwExStyle & WS_EX_LAYERED) != 0);
        d->set_tool_window((wi.dwExStyle & WS_EX_TOOLWINDOW) != 0);
    }
    d->set_parent((uint64_t)(ULONG_PTR)GetAncestor(hwnd, GA_PARENT));
    d->set_owner((uint64_t)(ULONG_PTR)GetWindow(hwnd, GW_OWNER));
    DWORD pid = 0;
    d->set_tid(GetWindowThreadProcessId(hwnd, &pid));
    d->set_pid(pid);
    d->set_visible(IsWindowVisible(hwnd) != 0);
    d->set_enabled(IsWindowEnabled(hwnd) != 0);
    d->set_is_minimized(IsIconic(hwnd) != 0);
    d->set_maximized(IsZoomed(hwnd) != 0);
    int cloaked = 0;
    DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
    d->set_cloaked(cloaked != 0);
    d->set_dpi(GetDpiForWindow(hwnd));
    d->set_is_foreground(hwnd == GetForegroundWindow());
}

void FillTree(pry::WindowDetail* d, HWND hwnd, DWORD pidFilter, int depth, int maxDepth,
              bool includeProps, bool includeValues, WalkState* w)
{
    FillDetail(d, hwnd);
    if (includeProps) {
        FillProps(d->mutable_props(), hwnd, includeValues);
    }
    if (depth >= maxDepth) {
        return;
    }
    int z = 0;
    for (HWND c : DirectChildren(hwnd, w)) {
        // pid narrows the first level under the root (top-level windows
        // when rooted at the desktop); below that the subtree belongs to
        // the window the caller selected. Filtered windows are not
        // "skipped", so this runs before the budget check.
        if (pidFilter && depth == 0) {
            DWORD pid = 0;
            GetWindowThreadProcessId(c, &pid);
            if (pid != pidFilter) {
                continue;
            }
        }
        if (w->budget <= 0) {
            w->truncated = true;   // a node is being skipped
            return;
        }
        --w->budget;
        auto* child = d->add_children();
        FillTree(child, c, pidFilter, depth + 1, maxDepth, includeProps, includeValues, w);
        child->set_z_order(z++);
    }
}

} // namespace

// props mode: serialized ListWindowPropsResponse.
std::string WindowPropsProto(HWND hwnd, bool includeValues)
{
    pry::ListWindowPropsResponse resp;
    resp.set_hwnd((uint64_t)(ULONG_PTR)hwnd);
    if (!IsWindow(hwnd)) {
        resp.mutable_status()->set_ok(false);
        resp.mutable_status()->set_error("no_window: hwnd is not a window");
        return resp.SerializeAsString();
    }
    FillProps(resp.mutable_props(), hwnd, includeValues);
    resp.mutable_status()->set_ok(true);
    return resp.SerializeAsString();
}

// tree mode: serialized GetWindowTreeResponse. hwnd=0 roots at the desktop.
std::string WindowTreeProto(HWND root, DWORD pidFilter, int maxDepth, bool includeProps,
                            bool includeValues)
{
    pry::GetWindowTreeResponse resp;
    if (!root) {
        root = GetDesktopWindow();
    }
    if (!IsWindow(root)) {
        resp.mutable_status()->set_ok(false);
        resp.mutable_status()->set_error("no_window: hwnd is not a window");
        return resp.SerializeAsString();
    }
    WalkState w;
    FillTree(resp.mutable_root(), root, pidFilter, 0,
             maxDepth > 0 ? maxDepth : kDefaultMaxDepth, includeProps, includeValues, &w);
    resp.mutable_status()->set_ok(true);
    // ok stays clean (no error text); a skipped node is reported through
    // OpStatus.kind so the caller can mark coverage partial.
    if (w.truncated) {
        resp.mutable_status()->set_kind("truncated");
    }
    return resp.SerializeAsString();
}

struct RawWindowEntry {
    HWND hwnd = nullptr;
    DWORD pid = 0, tid = 0;
    std::wstring process_name, process_path, title, cls;
    RECT rcWindow{}, rcClient{}, rcNormal{};
    DWORD style = 0, exstyle = 0, winStatus = 0, borderCX = 0, borderCY = 0;
    DWORD showCmd = 0, atomType = 0, dpi = 0;
    ULONG_PTR hinstance = 0;
    HWND parent = nullptr, owner = nullptr;
    bool fg = false, iconic = false, zoomed = false, visible = false;
    bool enabled = false, cloaked = false;
    int z_order = 0;   // EnumWindows order, 0 = top-most
};

struct EnumCtx {
    std::vector<RawWindowEntry> list;   // insertion order = Z order
    bool include_hidden = false;        // false = visible-only behavior
    bool include_details = true;        // full metadata block
    HWND fgHwnd = nullptr;              // cached once per enum
};

static BOOL CALLBACK EnumWindowsCallback(HWND hwnd, LPARAM lParam)
{
    auto* c = reinterpret_cast<EnumCtx*>(lParam);

    const bool visible = IsWindowVisible(hwnd) != 0;
    if (!visible && !c->include_hidden) {
        return TRUE;    // default: visible only
    }

    int cloaked = 0;
    DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
    if (cloaked != 0 && !c->include_hidden) {
        return TRUE;    // UWP suspended / explorer-hosted previews
    }

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) {
        return TRUE;
    }
    if (!c->include_hidden &&
        ((rc.right - rc.left) <= 0 || (rc.bottom - rc.top) <= 0)) {
        return TRUE;
    }

    wchar_t title[512]{};
    GetWindowTextW(hwnd, title, 512);
    if (!c->include_hidden && title[0] == L'\0') {
        return TRUE;    // keeps the visible-mode untitled filter
    }

    RawWindowEntry e;
    e.hwnd = hwnd;
    e.visible = visible;
    e.cloaked = cloaked != 0;
    e.title = title;
    e.rcWindow = rc;
    e.fg = (hwnd == c->fgHwnd);
    e.iconic = IsIconic(hwnd) != 0;
    e.zoomed = IsZoomed(hwnd) != 0;
    e.enabled = IsWindowEnabled(hwnd) != 0;
    e.z_order = (int)c->list.size();    // EnumWindows is top-to-bottom Z order
    e.tid = GetWindowThreadProcessId(hwnd, &e.pid);
    QueryProcessImage(e.pid, e.process_name, e.process_path);

    if (c->include_details) {
        WINDOWINFO wi{ sizeof(wi) };
        if (GetWindowInfo(hwnd, &wi)) {
            e.style = wi.dwStyle;
            e.exstyle = wi.dwExStyle;
            e.winStatus = wi.dwWindowStatus;
            e.rcClient = wi.rcClient;
            e.borderCX = wi.cxWindowBorders;
            e.borderCY = wi.cyWindowBorders;
            e.atomType = wi.atomWindowType;
        }
        WINDOWPLACEMENT wp{ sizeof(wp) };
        if (GetWindowPlacement(hwnd, &wp)) {
            e.showCmd = wp.showCmd;
            e.rcNormal = wp.rcNormalPosition;
        }
        wchar_t cls[256]{};
        GetClassNameW(hwnd, cls, 256);
        e.cls = cls;
        e.owner = GetWindow(hwnd, GW_OWNER);
        // WINDOWINFO carries no parent; GA_PARENT is the nearest ancestor.
        e.parent = GetAncestor(hwnd, GA_PARENT);
        e.hinstance = (ULONG_PTR)GetWindowLongPtrW(hwnd, GWLP_HINSTANCE);
        // Real DPI only because the worker opted into per-monitor-v2 first.
        e.dpi = GetDpiForWindow(hwnd);
    }

    c->list.push_back(std::move(e));
    return TRUE;
}

std::string EnumerateWindowsJson(DWORD filterPid, const std::wstring& filterName,
                                 const std::wstring& query,
                                 bool includeHidden, bool includeDetails,
                                 bool includeChildren, bool includeProps, int maxDepth)
{
    WalkState walk;
    if (maxDepth <= 0) {
        maxDepth = kDefaultMaxDepth;
    }
    EnumCtx c;
    c.include_hidden = includeHidden;
    c.include_details = includeDetails;
    c.fgHwnd = GetForegroundWindow();
    EnumWindows(EnumWindowsCallback, reinterpret_cast<LPARAM>(&c));

    // Group by pid; pidOrder keeps first-seen (top-most z) order so output is
    // deterministic across calls (unordered_map iteration is not).
    std::unordered_map<DWORD, std::vector<const RawWindowEntry*>> groups;
    std::vector<DWORD> pidOrder;
    for (const auto& w : c.list) {
        if (filterPid != 0 && w.pid != filterPid) {
            continue;
        }
        if (!filterName.empty() &&
            w.process_name.find(filterName) == std::wstring::npos &&
            w.process_path.find(filterName) == std::wstring::npos) {
            continue;
        }
        if (!query.empty() &&
            w.title.find(query) == std::wstring::npos &&
            w.cls.find(query) == std::wstring::npos) {
            continue;
        }
        if (groups.find(w.pid) == groups.end()) {
            pidOrder.push_back(w.pid);
        }
        groups[w.pid].push_back(&w);
    }

    std::ostringstream ss;
    ss << "{\"include_hidden\":" << (includeHidden ? "true" : "false")
       << ",\"include_details\":" << (includeDetails ? "true" : "false")
       << ",\"include_children\":" << (includeChildren ? "true" : "false")
       << ",\"include_props\":" << (includeProps ? "true" : "false")
       << ",\"processes\":[";
    bool firstProc = true;
    for (DWORD pid : pidOrder) {
        if (!firstProc) ss << ",";
        firstProc = false;
        const auto& list = groups[pid];
        ss << "{\"pid\":" << pid
           << ",\"process_name\":\"" << JsonEscape(list[0]->process_name) << "\""
           << ",\"windows\":[";
        bool firstWin = true;
        for (const auto* w : list) {
            if (!firstWin) ss << ",";
            firstWin = false;

            ss << "{\"hwnd\":\"0x" << std::hex << (unsigned long long)w->hwnd
               << "\"" << std::dec
               << ",\"z_order\":" << w->z_order
               << ",\"title\":\"" << JsonEscape(w->title) << "\""
               << ",\"rect\":{\"x\":" << w->rcWindow.left
               << ",\"y\":" << w->rcWindow.top
               << ",\"width\":" << (w->rcWindow.right - w->rcWindow.left)
               << ",\"height\":" << (w->rcWindow.bottom - w->rcWindow.top) << "}"
               << ",\"is_foreground\":" << (w->fg ? "true" : "false")
               << ",\"is_minimized\":" << (w->iconic ? "true" : "false");

            if (includeDetails) {
                ss << ",\"class_name\":\"" << JsonEscape(w->cls) << "\""
                   << ",\"client_rect\":{\"x\":" << w->rcClient.left
                   << ",\"y\":" << w->rcClient.top
                   << ",\"width\":" << (w->rcClient.right - w->rcClient.left)
                   << ",\"height\":" << (w->rcClient.bottom - w->rcClient.top) << "}"
                   << ",\"style\":\"0x" << std::hex << w->style << "\""
                   << ",\"exstyle\":\"0x" << w->exstyle << "\"" << std::dec
                   << ",\"window_status\":" << w->winStatus
                   << ",\"border\":{\"cx\":" << w->borderCX
                   << ",\"cy\":" << w->borderCY << "}"
                   << ",\"show_cmd\":" << w->showCmd
                   << ",\"normal_pos\":{\"x\":" << w->rcNormal.left
                   << ",\"y\":" << w->rcNormal.top
                   << ",\"width\":" << (w->rcNormal.right - w->rcNormal.left)
                   << ",\"height\":" << (w->rcNormal.bottom - w->rcNormal.top) << "}"
                   << ",\"parent\":\"0x" << std::hex
                   << (unsigned long long)w->parent << "\""
                   << ",\"owner\":\"0x" << (unsigned long long)w->owner
                   << "\"" << std::dec
                   << ",\"pid\":" << w->pid
                   << ",\"tid\":" << w->tid
                   << ",\"process_path\":\"" << JsonEscape(w->process_path) << "\""
                   << ",\"hinstance\":\"0x" << std::hex << w->hinstance
                   << "\"" << std::dec
                   << ",\"visible\":" << (w->visible ? "true" : "false")
                   << ",\"enabled\":" << (w->enabled ? "true" : "false")
                   << ",\"minimized\":" << (w->iconic ? "true" : "false")
                   << ",\"maximized\":" << (w->zoomed ? "true" : "false")
                   << ",\"topmost\":" << ((w->exstyle & WS_EX_TOPMOST) ? "true" : "false")
                   << ",\"layered\":" << ((w->exstyle & WS_EX_LAYERED) ? "true" : "false")
                   << ",\"tool_window\":" << ((w->exstyle & WS_EX_TOOLWINDOW) ? "true" : "false")
                   << ",\"cloaked\":" << (w->cloaked ? "true" : "false")
                   << ",\"dpi\":" << w->dpi
                   << ",\"window_type_atom\":" << w->atomType;
            }
            if (includeProps) {
                AppendPropsJson(ss, w->hwnd, true);
            }
            if (includeChildren) {
                AppendChildrenJson(ss, w->hwnd, 0, maxDepth, includeProps, &walk);
            }
            ss << "}";
        }
        ss << "]}";
    }
    ss << "]";
    if (walk.truncated) {
        ss << ",\"children_truncated\":true";
    }
    ss << "}";
    return ss.str();
}

} // namespace screen
} // namespace pry
