// comm/session_launch.hpp — start a process in the active desktop session.
//
// Both services run as SYSTEM in session 0, which has no user desktop. A
// child that must show a window, see the user's environment or inject input
// has to be created in the session somebody is logged on to. Shared by the
// agent (Exec run_as) and the umagent (Input helper).
#pragma once

#include <windows.h>

#include <sddl.h>
#include <userenv.h>
#include <wtsapi32.h>

#include <map>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace pry {
namespace session {

enum class Who {
    User,          // the logged-in user, as Explorer runs
    UserElevated,  // the same user with their administrator token
    System,        // our own account, moved into the user's session
};

// A primary token for CreateProcessAsUserW. Move-only owner of the handle.
struct Token {
    HANDLE handle = nullptr;
    DWORD session = 0xFFFFFFFF;
    std::string account;  // DOMAIN\user, UTF-8

    Token() = default;
    Token(Token&& o) noexcept { *this = std::move(o); }
    Token& operator=(Token&& o) noexcept
    {
        std::swap(handle, o.handle);
        std::swap(session, o.session);
        account.swap(o.account);
        return *this;
    }
    Token(const Token&) = delete;
    Token& operator=(const Token&) = delete;
    ~Token()
    {
        if (handle) CloseHandle(handle);
    }
};

inline std::string ToUtf8(const std::wstring& w)
{
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr,
                                      nullptr);
    std::string s((size_t)(n > 0 ? n : 0), '\0');
    if (n > 0) {
        WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    }
    return s;
}

inline std::string Failure(const char* what, DWORD gle = GetLastError())
{
    return std::string(what) + " failed (" + std::to_string(gle) + ")";
}

// The session at the physical console when someone is logged on there, else
// the first active (RDP) session with a user. 0xFFFFFFFF = nobody.
inline DWORD ActiveSession()
{
    auto hasUser = [](DWORD id) {
        LPWSTR name = nullptr;
        DWORD bytes = 0;
        const bool ok = WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, WTSUserName,
                                                    &name, &bytes) &&
                        name && name[0];
        if (name) WTSFreeMemory(name);
        return ok;
    };
    const DWORD console = WTSGetActiveConsoleSessionId();
    if (console != 0xFFFFFFFF && hasUser(console)) return console;
    DWORD found = 0xFFFFFFFF, count = 0;
    PWTS_SESSION_INFOW rows = nullptr;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &rows, &count)) {
        for (DWORD i = 0; i < count && found == 0xFFFFFFFF; ++i) {
            if (rows[i].State == WTSActive && rows[i].SessionId != 0 &&
                hasUser(rows[i].SessionId)) {
                found = rows[i].SessionId;
            }
        }
        WTSFreeMemory(rows);
    }
    return found;
}

inline std::string AccountOf(HANDLE token)
{
    BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD n = 0;
    if (!GetTokenInformation(token, TokenUser, buf, sizeof(buf), &n)) return {};
    wchar_t name[256], domain[256];
    DWORD nameLen = 256, domainLen = 256;
    SID_NAME_USE use;
    PSID sid = reinterpret_cast<TOKEN_USER*>(buf)->User.Sid;
    if (LookupAccountSidW(nullptr, sid, name, &nameLen, domain, &domainLen, &use)) {
        return ToUtf8(std::wstring(domain) + L"\\" + name);
    }
    LPWSTR text = nullptr;
    std::string out;
    if (ConvertSidToStringSidW(sid, &text)) {
        out = ToUtf8(text);
        LocalFree(text);
    }
    return out;
}

// "" on success, else why not, in words the caller can act on.
inline std::string OpenToken(Who who, Token* out)
{
    Token t;
    t.session = ActiveSession();
    if (t.session == 0xFFFFFFFF) {
        return "nobody is logged on at the target, so there is no user session to run in";
    }
    HANDLE src = nullptr;
    if (who == Who::System) {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &src)) {
            return Failure("OpenProcessToken");
        }
    } else if (!WTSQueryUserToken(t.session, &src)) {
        const DWORD gle = GetLastError();
        if (gle == ERROR_PRIVILEGE_NOT_HELD) {
            return "the agent does not run as SYSTEM, so it cannot start a process as the "
                   "logged-in user";
        }
        return Failure("WTSQueryUserToken", gle);
    }
    if (who == Who::UserElevated) {
        TOKEN_ELEVATION elev{};
        DWORD n = 0;
        if (!GetTokenInformation(src, TokenElevation, &elev, sizeof(elev), &n)) {
            const std::string err = Failure("GetTokenInformation(TokenElevation)");
            CloseHandle(src);
            return err;
        }
        if (!elev.TokenIsElevated) {
            TOKEN_LINKED_TOKEN linked{};
            const bool ok =
                GetTokenInformation(src, TokenLinkedToken, &linked, sizeof(linked), &n) != 0;
            CloseHandle(src);
            if (!ok) {
                return "the logged-in user is not an administrator, so there is no elevated "
                       "token to run with";
            }
            src = linked.LinkedToken;
        }
    }
    const bool dup = DuplicateTokenEx(src, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                                      TokenPrimary, &t.handle) != 0;
    const DWORD gle = GetLastError();
    CloseHandle(src);
    if (!dup) {
        t.handle = nullptr;
        return Failure("DuplicateTokenEx", gle);
    }
    if (who == Who::System &&
        !SetTokenInformation(t.handle, TokenSessionId, &t.session, sizeof(t.session))) {
        return Failure("SetTokenInformation(TokenSessionId)");
    }
    t.account = AccountOf(t.handle);
    *out = std::move(t);
    return {};
}

// The user's own environment block (their PATH, TEMP, USERPROFILE), with
// `extra` on top. Double-NUL terminated, for CREATE_UNICODE_ENVIRONMENT.
inline std::vector<wchar_t> EnvironmentFor(HANDLE token,
                                           const std::map<std::wstring, std::wstring>& extra = {})
{
    struct NoCase {
        bool operator()(const std::wstring& a, const std::wstring& b) const
        {
            return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
        }
    };
    std::map<std::wstring, std::wstring, NoCase> vars;  // Windows wants it sorted
    LPVOID block = nullptr;
    if (CreateEnvironmentBlock(&block, token, FALSE)) {
        for (const wchar_t* p = static_cast<const wchar_t*>(block); *p; p += wcslen(p) + 1) {
            const std::wstring kv = p;
            const size_t eq = kv.find(L'=', 1);  // "=C:=C:\dir" entries start with '='
            if (eq != std::wstring::npos) vars[kv.substr(0, eq)] = kv.substr(eq + 1);
        }
        DestroyEnvironmentBlock(block);
    }
    for (const auto& kv : extra) vars[kv.first] = kv.second;
    std::vector<wchar_t> out;
    for (const auto& kv : vars) {
        const std::wstring line = kv.first + L"=" + kv.second;
        out.insert(out.end(), line.begin(), line.end());
        out.push_back(L'\0');
    }
    if (out.empty()) out.push_back(L'\0');
    out.push_back(L'\0');
    return out;
}

inline std::wstring ProfileDirOf(HANDLE token)
{
    DWORD n = 0;
    GetUserProfileDirectoryW(token, nullptr, &n);
    std::wstring dir(n, L'\0');
    if (!n || !GetUserProfileDirectoryW(token, dir.data(), &n)) return {};
    dir.resize(wcslen(dir.c_str()));
    return dir;
}

// CreateProcessAsUserW on the user's desktop. Only `inherit` crosses into
// the child: it runs with fewer rights than we do and must not receive our
// other inheritable handles. `flags` need not name the environment or
// startup-info bits. "" on success, else the reason.
inline std::string Launch(const Token& token, std::wstring cmdline, const std::wstring& workdir,
                          const std::map<std::wstring, std::wstring>& extraEnv, DWORD flags,
                          STARTUPINFOW si, std::vector<HANDLE> inherit, PROCESS_INFORMATION* pi)
{
    static wchar_t desktop[] = L"WinSta0\\Default";
    STARTUPINFOEXW six{};
    six.StartupInfo = si;
    six.StartupInfo.cb = sizeof(six);
    six.StartupInfo.lpDesktop = desktop;

    std::vector<BYTE> attrs;
    if (!inherit.empty()) {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        attrs.resize(bytes);
        six.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrs.data());
        if (!InitializeProcThreadAttributeList(six.lpAttributeList, 1, 0, &bytes)) {
            return Failure("InitializeProcThreadAttributeList");
        }
        if (!UpdateProcThreadAttribute(six.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       inherit.data(), inherit.size() * sizeof(HANDLE), nullptr,
                                       nullptr)) {
            const std::string err = Failure("UpdateProcThreadAttribute");
            DeleteProcThreadAttributeList(six.lpAttributeList);
            return err;
        }
    }
    std::vector<wchar_t> env = EnvironmentFor(token.handle, extraEnv);
    const std::wstring dir = workdir.empty() ? ProfileDirOf(token.handle) : workdir;
    const BOOL ok = CreateProcessAsUserW(
        token.handle, nullptr, cmdline.data(), nullptr, nullptr, !inherit.empty(),
        flags | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, env.data(),
        dir.empty() ? nullptr : dir.c_str(), &six.StartupInfo, pi);
    const DWORD gle = GetLastError();
    if (six.lpAttributeList) DeleteProcThreadAttributeList(six.lpAttributeList);
    return ok ? std::string() : Failure("CreateProcessAsUser", gle);
}

} // namespace session
} // namespace pry
