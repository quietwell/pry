// agent/src/trace/trace_enrich.cpp — SHA-256 of images and token identity (M2b).

#include "src/trace/trace_enrich.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>

#include <string>
#include <utility>
#include <vector>

namespace pry::trace {

namespace {

std::string Win32Text(const char* what, DWORD code)
{
    return std::string(what) + " win32=" + std::to_string(static_cast<unsigned long>(code));
}

} // namespace

bool Sha256File(const std::wstring& path, uint64_t max_bytes, std::string* hex, std::string* err)
{
    if (path.empty()) {
        if (err) *err = "empty path";
        return false;
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (err) *err = Win32Text("open", GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size)) {
        if (err) *err = Win32Text("size", GetLastError());
        CloseHandle(file);
        return false;
    }
    if (static_cast<uint64_t>(size.QuadPart) > max_bytes) {
        if (err) *err = "file larger than the hashing limit";
        CloseHandle(file);
        return false;
    }

    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status < 0) {
        if (err) *err = "BCryptOpenAlgorithmProvider nt=" + std::to_string(static_cast<long>(status));
        CloseHandle(file);
        return false;
    }
    DWORD object_len = 0;
    DWORD cb = 0;
    status = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_len),
                               sizeof(object_len), &cb, 0);
    std::vector<UCHAR> object(status < 0 ? 0 : object_len);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (status >= 0) {
        status = BCryptCreateHash(alg, &hash, object.data(), static_cast<ULONG>(object.size()),
                                  nullptr, 0, 0);
    }
    if (status < 0) {
        if (err) *err = "BCrypt hash setup nt=" + std::to_string(static_cast<long>(status));
        BCryptCloseAlgorithmProvider(alg, 0);
        CloseHandle(file);
        return false;
    }

    std::vector<UCHAR> chunk(64 * 1024);
    bool ok = true;
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(file, chunk.data(), static_cast<DWORD>(chunk.size()), &got, nullptr)) {
            if (err) *err = Win32Text("read", GetLastError());
            ok = false;
            break;
        }
        if (got == 0) break;
        status = BCryptHashData(hash, chunk.data(), got, 0);
        if (status < 0) {
            if (err) *err = "BCryptHashData nt=" + std::to_string(static_cast<long>(status));
            ok = false;
            break;
        }
    }

    UCHAR digest[32] = {};
    if (ok) {
        status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
        if (status < 0) {
            if (err) *err = "BCryptFinishHash nt=" + std::to_string(static_cast<long>(status));
            ok = false;
        }
    }
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    if (!ok) return false;

    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(sizeof(digest) * 2);
    for (UCHAR b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    if (hex) *hex = std::move(out);
    return true;
}

ProcessIdentity QueryProcessIdentity(uint32_t pid)
{
    ProcessIdentity out;
    if (pid == 0) return out;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return out;
    HANDLE token = nullptr;
    if (OpenProcessToken(process, TOKEN_QUERY, &token)) {
        DWORD need = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &need);
        if (need) {
            std::vector<BYTE> buf(need);
            if (GetTokenInformation(token, TokenUser, buf.data(), need, &need)) {
                const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
                LPSTR text = nullptr;
                if (ConvertSidToStringSidA(user->User.Sid, &text)) {
                    out.user_sid = text;
                    LocalFree(text);
                    out.ok = true;
                }
            }
        }
        need = 0;
        GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &need);
        if (need) {
            std::vector<BYTE> buf(need);
            if (GetTokenInformation(token, TokenIntegrityLevel, buf.data(), need, &need)) {
                const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buf.data());
                const PUCHAR count = GetSidSubAuthorityCount(label->Label.Sid);
                if (count && *count > 0) {
                    const PDWORD rid = GetSidSubAuthority(label->Label.Sid, *count - 1);
                    if (rid) out.integrity_rid = *rid;
                }
            }
        }
        CloseHandle(token);
    }
    CloseHandle(process);
    return out;
}

} // namespace pry::trace
