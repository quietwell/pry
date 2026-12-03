#pragma once

// driver_mapper's persistent diagnostic log (--log).
//
// The mapper's stdout/stderr only exists inside the launching RPC's
// response: a DEADLINE_EXCEEDED or a target bugcheck loses it entirely.
// This log is the target-side copy that outlives both. Design points:
//
//   * records are written through a Win32 file handle, not a FILE
//     stream - narrow and wide sources can never clobber each other's
//     stream orientation, and everything lands on disk as UTF-8;
//   * every record ends with WriteFile + FlushFileBuffers, so the file
//     survives losing the process (RPC kill, bugcheck) as far as Windows
//     buffering allows;
//   * the file is APPENDED, never truncated: a --cleanup run after a
//     killed map run adds its record instead of clobbering the map run's
//     diagnostics;
//   * callers pass paths and status text only - no image contents, no
//     tokens, no unrelated data.

#include <windows.h>

#include <cstdarg>
#include <string>

namespace prymap {

class MapperLog {
public:
    MapperLog() = default;
    ~MapperLog();
    MapperLog(const MapperLog&) = delete;
    MapperLog& operator=(const MapperLog&) = delete;

    // Open (create or append). On failure returns false with *err set and
    // the log stays closed: every record call below becomes a no-op.
    bool Open(const std::wstring& path, std::string* err);
    void Close();
    bool IsOpen() const { return file_ != INVALID_HANDLE_VALUE; }

    // One flushed record per call: printf-style (narrow) and wprintf-style
    // (wide, converted to UTF-8) overloads. A trailing newline is appended
    // when the formatted text lacks one. No-ops when the log is closed.
    void Log(const char* fmt, ...);
    void Log(const wchar_t* fmt, ...);

    // va_list forms so printf-style console wrappers can forward a record
    // to the log without reformatting it.
    void LogV(const char* fmt, va_list ap);
    void LogV(const wchar_t* fmt, va_list ap);

private:
    void WriteRecord(const char* utf8, size_t len);

    HANDLE file_ = INVALID_HANDLE_VALUE;
};

} // namespace prymap
