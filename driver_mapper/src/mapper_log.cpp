#include "mapper_log.hpp"

#include <cstdio>
#include <vector>

namespace prymap {

MapperLog::~MapperLog()
{
    Close();
}

bool MapperLog::Open(const std::wstring& path, std::string* err)
{
    Close();
    // FILE_APPEND_DATA + OPEN_ALWAYS: every WriteFile lands at the end of
    // the file whatever else is going on, and an existing log is kept -
    // a post-mortem --cleanup run must not clobber the map run's records.
    file_ = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file_ == INVALID_HANDLE_VALUE) {
        *err = "cannot open log (gle=" + std::to_string(GetLastError()) + ")";
        return false;
    }
    return true;
}

void MapperLog::Close()
{
    if (file_ != INVALID_HANDLE_VALUE) {
        CloseHandle(file_);
        file_ = INVALID_HANDLE_VALUE;
    }
}

void MapperLog::Log(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    LogV(fmt, ap);
    va_end(ap);
}

void MapperLog::Log(const wchar_t* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    LogV(fmt, ap);
    va_end(ap);
}

void MapperLog::LogV(const char* fmt, va_list ap)
{
    if (!IsOpen()) {
        return;
    }
    va_list cp;
    va_copy(cp, ap);
    int n = _vscprintf(fmt, cp);
    va_end(cp);
    if (n < 0) {
        return;
    }
    std::vector<char> buf((size_t)n + 1);
    va_copy(cp, ap);
    vsnprintf(buf.data(), buf.size(), fmt, cp);
    va_end(cp);
    WriteRecord(buf.data(), (size_t)n);
}

void MapperLog::LogV(const wchar_t* fmt, va_list ap)
{
    if (!IsOpen()) {
        return;
    }
    va_list cp;
    va_copy(cp, ap);
    int n = _vscwprintf(fmt, cp);
    va_end(cp);
    if (n < 0) {
        return;
    }
    std::vector<wchar_t> wbuf((size_t)n + 1);
    va_copy(cp, ap);
    _vsnwprintf_s(wbuf.data(), wbuf.size(), _TRUNCATE, fmt, cp);
    va_end(cp);
    // UTF-8 on disk: wide paths keep every character, unlike a narrow
    // %ls conversion under the C locale.
    int bytes = WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), n, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) {
        return;
    }
    std::vector<char> buf((size_t)bytes);
    WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), n, buf.data(), bytes, nullptr, nullptr);
    WriteRecord(buf.data(), (size_t)bytes);
}

void MapperLog::WriteRecord(const char* utf8, size_t len)
{
    if (!IsOpen()) {
        return;
    }
    DWORD written = 0;
    WriteFile(file_, utf8, (DWORD)len, &written, nullptr);
    if (len == 0 || utf8[len - 1] != '\n') {
        WriteFile(file_, "\n", 1, &written, nullptr);
    }
    // Per-record flush: the record must reach the disk even if the
    // process is killed or the box bugchecks right after it is written.
    FlushFileBuffers(file_);
}

} // namespace prymap
