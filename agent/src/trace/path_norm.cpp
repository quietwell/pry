// agent/src/trace/path_norm.cpp — NT to DOS path normalisation (see path_norm.hpp).

#include "src/trace/path_norm.hpp"

#include <windows.h>

namespace pry::trace {

namespace {

wchar_t LowerW(wchar_t c)
{
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

bool StartsWithCI(std::wstring_view s, std::wstring_view prefix)
{
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (LowerW(s[i]) != LowerW(prefix[i])) return false;
    }
    return true;
}

// True when `prefix` is the whole first segment of `s` (equal, or followed by '\').
bool MatchSegment(std::wstring_view s, std::wstring_view prefix)
{
    if (!StartsWithCI(s, prefix)) return false;
    return s.size() == prefix.size() || s[prefix.size()] == L'\\';
}

// "\\Device\\Mup\\srv\\share" with prefix "\\Device\\Mup" -> "\\\\srv\\share".
std::wstring UncFromRemainder(std::wstring_view rest)
{
    std::wstring out = L"\\\\";
    if (!rest.empty()) out.append(rest.substr(1));
    return out;
}

}  // namespace

std::wstring NormalizeNtPathWith(std::wstring_view nt,
                                 const std::vector<DeviceMapping>& devices,
                                 std::wstring_view system_root)
{
    if (StartsWithCI(nt, L"\\??\\UNC\\")) {
        return L"\\\\" + std::wstring(nt.substr(8));
    }
    if (StartsWithCI(nt, L"\\??\\")) {
        return std::wstring(nt.substr(4));
    }
    if (MatchSegment(nt, L"\\SystemRoot")) {
        std::wstring out(system_root);
        out.append(nt.substr(11));
        return out;
    }
    if (MatchSegment(nt, L"\\Device\\Mup")) {
        return UncFromRemainder(nt.substr(11));
    }
    if (MatchSegment(nt, L"\\Device\\LanmanRedirector")) {
        return UncFromRemainder(nt.substr(24));
    }
    if (MatchSegment(nt, L"\\Device\\NamedPipe")) {
        std::wstring out = L"\\\\.\\pipe";
        out.append(nt.substr(17));
        return out;
    }
    if (MatchSegment(nt, L"\\Registry\\Machine")) {
        std::wstring out = L"HKLM";
        out.append(nt.substr(17));
        return out;
    }
    if (MatchSegment(nt, L"\\Registry\\User")) {
        std::wstring out = L"HKU";
        out.append(nt.substr(14));
        return out;
    }

    // Longest matching device prefix wins (defensive: prefixes are unique in practice).
    const DeviceMapping* best = nullptr;
    for (const auto& d : devices) {
        if (!MatchSegment(nt, d.nt_prefix)) continue;
        if (!best || d.nt_prefix.size() > best->nt_prefix.size()) best = &d;
    }
    if (best) {
        std::wstring_view rest = nt.substr(best->nt_prefix.size());
        std::wstring out = best->dos_prefix;
        if (rest.empty()) {
            out.push_back(L'\\');
        } else {
            out.append(rest);
        }
        return out;
    }
    return std::wstring(nt);
}

const std::vector<DeviceMapping>& LiveDeviceMap()
{
    static const std::vector<DeviceMapping> map = [] {
        std::vector<DeviceMapping> out;
        for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
            std::wstring drive;
            drive.push_back(letter);
            drive.push_back(L':');
            std::vector<wchar_t> buf(1024);
            const DWORD n = QueryDosDeviceW(drive.c_str(), buf.data(), static_cast<DWORD>(buf.size()));
            if (n == 0) continue;
            // The buffer is a double-NUL-terminated list; the first entry is the primary target.
            std::wstring target(buf.data());
            if (target.empty() || StartsWithCI(target, L"\\??\\")) continue;
            out.push_back(DeviceMapping{target, drive});
        }
        return out;
    }();
    return map;
}

const std::wstring& LiveSystemRoot()
{
    static const std::wstring root = [] {
        wchar_t buf[MAX_PATH] = {};
        const UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return std::wstring(L"C:\\Windows");
        return std::wstring(buf, n);
    }();
    return root;
}

std::wstring NormalizeNtPath(std::wstring_view nt)
{
    return NormalizeNtPathWith(nt, LiveDeviceMap(), LiveSystemRoot());
}

std::string NormalizeNtPathUtf8(std::string_view nt_utf8)
{
    return Utf8FromWide(NormalizeNtPath(WideFromUtf8(nt_utf8)));
}

std::string Utf8FromWide(std::wstring_view wide)
{
    if (wide.empty()) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                        out.data(), need, nullptr, nullptr);
    return out;
}

std::wstring WideFromUtf8(std::string_view utf8)
{
    if (utf8.empty()) return {};
    const int need = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                                         nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                        out.data(), need);
    return out;
}

}  // namespace pry::trace
