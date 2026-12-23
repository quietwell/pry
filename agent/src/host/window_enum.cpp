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
//
// window_walk_version=2: top-level windows are the union of EnumWindows and a
// FindWindowExW(NULL, prev) walk (CollectTopLevelWindows). EnumWindows skips
// the top-level windows of immersive (UWP) apps for a desktop caller, so a
// GameBar.exe / StartMenuExperienceHost.exe CoreWindow was missing from every
// list. Each top-level window carries found_by; the list also reports the
// per-walk counts so a caller can see what EnumWindows alone would have
// missed. FindWindowExW reads kernel-side state without sending a message,
// so the hang-safety above still holds.
//
// window_walk_version=3: a window's direct children are the union of the
// GetWindow chain, a FindWindowExW(parent, prev) walk and EnumChildWindows
// narrowed to direct children (GetAncestor(GA_PARENT) == parent). GetWindow
// alone skipped a child owned by another process: GameBar.exe's full-screen
// CoreWindow is a child of an explorer.exe ApplicationFrameWindow and never
// appeared under it. A child the GetWindow chain missed carries found_by
// naming the walk(s) that saw it. GetAncestor and EnumChildWindows are
// message-free too.
#include "screen_common.hpp"
#include "pry.pb.h"

#include <dwmapi.h>
#include <psapi.h>

#include <algorithm>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace pry {
namespace screen {

namespace {

constexpr int kDefaultMaxDepth = 12;
constexpr int kMaxWalkNodes = 20000;         // per request, all depths
constexpr size_t kMaxPropsPerWindow = 256;
constexpr size_t kMaxChildrenPerWindow = 4096;
constexpr size_t kMaxTopLevel = 65536;       // per walk
constexpr int kMaxFindRestarts = 4;
// EnumChildWindows visits every descendant, not just direct children;
// this bounds one call on a window with a huge subtree.
constexpr size_t kMaxEnumDescendants = 65536;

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

// Found-by tags for a child the GetWindow chain missed.
constexpr const char* kChildByFind = "find_window_ex";
constexpr const char* kChildByEnum = "enum_child_windows";
constexpr const char* kChildByBoth = "find_window_ex+enum_child_windows";

struct ChildWindow {
    HWND hwnd = nullptr;
    const char* found_by = nullptr;   // null: the GetWindow chain saw it
};

struct EnumChildCtx {
    HWND parent = nullptr;
    std::vector<HWND>* out = nullptr;
    size_t visited = 0;
    bool capped = false;
};

BOOL CALLBACK DirectChildEnumCb(HWND hwnd, LPARAM lp)
{
    auto* ctx = reinterpret_cast<EnumChildCtx*>(lp);
    if (++ctx->visited > kMaxEnumDescendants) {
        ctx->capped = true;
        return FALSE;
    }
    if (GetAncestor(hwnd, GA_PARENT) == ctx->parent) {
        ctx->out->push_back(hwnd);
    }
    return TRUE;
}

// Direct children: the GetWindow chain in Z order, then any child only
// FindWindowExW or EnumChildWindows returned (see window_walk_version=3
// above). Every walk is capped; a cap hit, or a FindWindowExW walk the Z
// order changed under, marks the request truncated.
std::vector<ChildWindow> DirectChildren(HWND parent, WalkState* w)
{
    std::vector<HWND> byGet;
    HWND c = GetWindow(parent, GW_CHILD);
    while (c && byGet.size() < kMaxChildrenPerWindow) {
        byGet.push_back(c);
        c = GetWindow(c, GW_HWNDNEXT);
    }
    if (c) {
        w->truncated = true;   // more siblings than the per-window cap
    }

    std::vector<HWND> byFind;
    {
        std::unordered_set<HWND> seen;
        HWND prev = nullptr;
        for (;;) {
            HWND n = FindWindowExW(parent, prev, nullptr, nullptr);
            if (!n) {
                if (prev && !IsWindow(prev)) {
                    w->truncated = true;   // prev destroyed mid-walk
                }
                break;
            }
            if (!seen.insert(n).second) {
                w->truncated = true;       // Z order changed: a cycle
                break;
            }
            if (byFind.size() >= kMaxChildrenPerWindow) {
                w->truncated = true;
                break;
            }
            byFind.push_back(n);
            prev = n;
        }
    }

    std::vector<HWND> byEnum;
    {
        EnumChildCtx ctx;
        ctx.parent = parent;
        ctx.out = &byEnum;
        EnumChildWindows(parent, DirectChildEnumCb, reinterpret_cast<LPARAM>(&ctx));
        if (ctx.capped) {
            w->truncated = true;
        }
    }

    std::vector<ChildWindow> out;
    out.reserve(byGet.size());
    std::unordered_set<HWND> listed;
    for (HWND h : byGet) {
        if (listed.insert(h).second) {
            out.push_back({h, nullptr});
        }
    }
    const std::unordered_set<HWND> enumSet(byEnum.begin(), byEnum.end());
    for (HWND h : byFind) {
        if (listed.insert(h).second) {
            out.push_back({h, enumSet.count(h) ? kChildByBoth : kChildByFind});
        }
    }
    for (HWND h : byEnum) {
        if (listed.insert(h).second) {
            out.push_back({h, kChildByEnum});
        }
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
        for (const ChildWindow& cw : DirectChildren(parent, w)) {
            const HWND c = cw.hwnd;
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
            if (cw.found_by) {
                ss << ",\"found_by\":\"" << cw.found_by << "\"";
            }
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
    // Under the desktop the first level is the two-walk top-level union
    // (GetWindow GW_CHILD misses immersive windows there); below it the
    // three-walk child union (DirectChildren).
    std::vector<HWND> kids;
    std::unordered_map<HWND, const char*> foundBy;
    if (depth == 0 && hwnd == GetDesktopWindow()) {
        const TopLevelWalk top = CollectTopLevelWindows();
        kids.reserve(top.windows.size());
        for (const auto& t : top.windows) {
            kids.push_back(t.hwnd);
            foundBy[t.hwnd] = FoundBy(t);
        }
        if (top.find_incomplete) {
            w->truncated = true;
        }
    } else {
        for (const ChildWindow& cw : DirectChildren(hwnd, w)) {
            kids.push_back(cw.hwnd);
            if (cw.found_by) {
                foundBy[cw.hwnd] = cw.found_by;
            }
        }
    }
    int z = 0;
    for (HWND c : kids) {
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
        const auto fb = foundBy.find(c);
        if (fb != foundBy.end()) {
            child->set_found_by(fb->second);
        }
    }
}

BOOL CALLBACK CollectEnumCb(HWND hwnd, LPARAM lp)
{
    auto* out = reinterpret_cast<std::vector<HWND>*>(lp);
    if (out->size() >= kMaxTopLevel) {
        return FALSE;
    }
    out->push_back(hwnd);
    return TRUE;
}

} // namespace

TopLevelWalk CollectTopLevelWindows()
{
    TopLevelWalk walk;

    // FindWindowExW(NULL, prev) steps through the desktop's children in Z
    // order, immersive windows included. It cannot continue from a window
    // that was destroyed between two calls (it returns NULL), so restart
    // from the top a few times and skip what is already held.
    std::vector<HWND> found;
    std::unordered_set<HWND> seen;
    HWND prev = nullptr;
    int restarts = 0;
    size_t steps = 0;
    const size_t maxSteps = kMaxTopLevel * (kMaxFindRestarts + 1);
    for (;;) {
        if (++steps > maxSteps) {
            walk.find_incomplete = true;
            break;
        }
        HWND h = FindWindowExW(nullptr, prev, nullptr, nullptr);
        if (!h) {
            if (prev && !IsWindow(prev)) {
                if (restarts < kMaxFindRestarts) {
                    ++restarts;
                    prev = nullptr;
                    continue;
                }
                walk.find_incomplete = true;
            }
            break;
        }
        if (seen.insert(h).second) {
            if (found.size() >= kMaxTopLevel) {
                walk.find_incomplete = true;
                break;
            }
            found.push_back(h);
        } else if (restarts == 0) {
            // A repeat without a restart is a cycle in a mutating Z order.
            walk.find_incomplete = true;
            break;
        }
        prev = h;
    }
    walk.find_count = found.size();

    std::vector<HWND> enumerated;
    EnumWindows(CollectEnumCb, reinterpret_cast<LPARAM>(&enumerated));
    walk.enum_count = enumerated.size();

    std::unordered_map<HWND, size_t> index;
    walk.windows.reserve(found.size() + enumerated.size());
    for (HWND h : found) {
        index.emplace(h, walk.windows.size());
        walk.windows.push_back({ h, false, true });
    }
    for (HWND h : enumerated) {
        const auto it = index.find(h);
        if (it != index.end()) {
            walk.windows[it->second].by_enum = true;
        } else {
            index.emplace(h, walk.windows.size());
            walk.windows.push_back({ h, true, false });
        }
    }
    return walk;
}

const char* FoundBy(const TopLevelWindow& w)
{
    if (w.by_enum && w.by_find) {
        return "both";
    }
    return w.by_enum ? "enum_windows" : "find_window_ex";
}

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
    int z_order = 0;   // top-level walk order, 0 = top-most
    const char* found_by = "";
};

struct EnumCtx {
    std::vector<RawWindowEntry> list;   // insertion order = Z order
    bool include_hidden = false;        // false = visible-only behavior
    bool include_details = true;        // full metadata block
    HWND fgHwnd = nullptr;              // cached once per enum
};

// One top-level window: apply the visible-mode filters, then collect.
static void CollectWindowEntry(EnumCtx* c, HWND hwnd, const char* foundBy)
{
    const bool visible = IsWindowVisible(hwnd) != 0;
    if (!visible && !c->include_hidden) {
        return;    // default: visible only
    }

    int cloaked = 0;
    DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
    if (cloaked != 0 && !c->include_hidden) {
        return;    // UWP suspended / explorer-hosted previews
    }

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) {
        return;    // destroyed since the walk
    }
    if (!c->include_hidden &&
        ((rc.right - rc.left) <= 0 || (rc.bottom - rc.top) <= 0)) {
        return;
    }

    wchar_t title[512]{};
    GetWindowTextW(hwnd, title, 512);
    if (!c->include_hidden && title[0] == L'\0') {
        return;    // keeps the visible-mode untitled filter
    }

    RawWindowEntry e;
    e.hwnd = hwnd;
    e.found_by = foundBy;
    e.visible = visible;
    e.cloaked = cloaked != 0;
    e.title = title;
    e.rcWindow = rc;
    e.fg = (hwnd == c->fgHwnd);
    e.iconic = IsIconic(hwnd) != 0;
    e.zoomed = IsZoomed(hwnd) != 0;
    e.enabled = IsWindowEnabled(hwnd) != 0;
    e.z_order = (int)c->list.size();    // the walk is top-to-bottom Z order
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
    const TopLevelWalk top = CollectTopLevelWindows();
    for (const auto& t : top.windows) {
        CollectWindowEntry(&c, t.hwnd, FoundBy(t));
    }

    // Group by pid; pidOrder keeps first-seen (top-most z) order so output is
    // deterministic across calls (unordered_map iteration is not).
    std::unordered_map<DWORD, std::vector<const RawWindowEntry*>> groups;
    std::vector<DWORD> pidOrder;
    for (const auto& w : c.list) {
        if (filterPid != 0 && w.pid != filterPid) {
            continue;
        }
        if (!filterName.empty() &&
            !ContainsNoCase(w.process_name, filterName) &&
            !ContainsNoCase(w.process_path, filterName)) {
            continue;
        }
        if (!query.empty() &&
            !ContainsNoCase(w.title, query) &&
            !ContainsNoCase(w.cls, query)) {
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
               << ",\"is_minimized\":" << (w->iconic ? "true" : "false")
               << ",\"found_by\":\"" << w->found_by << "\"";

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
    // Counts of the raw walks, before any filter: union - enum_windows is
    // what EnumWindows alone would have left out.
    ss << ",\"top_level_walk\":{\"enum_windows\":" << top.enum_count
       << ",\"find_window_ex\":" << top.find_count
       << ",\"union\":" << top.windows.size()
       << ",\"find_window_ex_incomplete\":" << (top.find_incomplete ? "true" : "false")
       << "}";
    ss << "}";
    return ss.str();
}

} // namespace screen
} // namespace pry
