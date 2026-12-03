// agent/src/grpc/upload_temp.hpp — fix #8: open the Files.Upload temp file
// (<path>.pry_tmp) with optional parent-folder creation.
//
// The upload handler used to std::ofstream::open the temp file directly and
// fail with a fixed "cannot open temp file for write" — no path, no reason —
// whenever a parent folder was missing. This helper:
//   * creates missing parents when createParents is set (the wire-level
//     UploadHeader.create_parents; an existing parent is accepted, and a
//     create_directories error that still left the directory behind — the
//     ERROR_ALREADY_EXISTS race — is success);
//   * opens the temp file with CreateFileW so a failure carries a real
//     GetLastError() for the refusal message (std::ofstream sets none);
//   * reports which step failed ("parent" | "open") and the parent path so
//     the service can name both in the error.
//
// Header-only so the open/parent path is unit-testable in
// agent/tests/unit_tests.cpp without dragging the gRPC service TU in.
#pragma once

#include <windows.h>

#include <filesystem>
#include <string>

namespace pry {

struct UploadTempOpen {
    HANDLE handle = INVALID_HANDLE_VALUE; // open temp file; INVALID on failure
    std::wstring tmp;                     // <path>.pry_tmp
    std::wstring parent;                  // parent folder of the target path
    DWORD gle = 0;                        // Win32 error of the failing step
    const char* stage = nullptr;          // "parent" | "open" on failure
};

// Open `<path>.pry_tmp` for the upload stream, creating the parent folders
// of `path` first when createParents is set. On failure the result names the
// step ("parent"/"open") and carries the Win32 error; the caller formats the
// refusal text with Win32ErrorString.
inline UploadTempOpen OpenUploadTemp(const std::wstring& path, bool createParents)
{
    UploadTempOpen r;
    r.tmp = path + L".pry_tmp";
    std::filesystem::path parent = std::filesystem::path(path).parent_path();
    r.parent = parent.wstring();
    if (createParents && !r.parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
        if (ec && !std::filesystem::is_directory(parent)) {
            r.stage = "parent";
            r.gle = (DWORD)ec.value();
            return r;
        }
    }
    r.handle = CreateFileW(r.tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (r.handle == INVALID_HANDLE_VALUE) {
        r.stage = "open";
        r.gle = GetLastError();
    }
    return r;
}

} // namespace pry
