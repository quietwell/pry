// comm/region_query.hpp - header-only VirtualQueryEx region walker shared by
// the kernel-view agent (Memory.QueryRegions + pattern-scan region planning)
// and the driver-free umagent. No driver dependency, no gRPC/proto types.
//
// Row semantics follow MEMORY_BASIC_INFORMATION: `protect` is the CURRENT
// protection of the first page of the run, `alloc_protect` the protection the
// allocation was created with (the VAD-equivalent value).

#pragma once

#include <windows.h>
#include <psapi.h>

#include <cstdint>
#include <string>
#include <vector>

namespace pry::regionq {

struct QRegion {
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    std::uint64_t alloc_base = 0;
    std::uint32_t alloc_protect = 0;
    std::uint32_t protect = 0; // 0 for MEM_RESERVE / MEM_FREE
    std::uint32_t state = 0;   // MEM_COMMIT / MEM_RESERVE / MEM_FREE
    std::uint32_t type = 0;    // MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE (0 for free)
    std::string mapped_file;   // NT device path (only when names were requested)
};

struct WalkOptions {
    std::uint64_t window_start = 0; // 0 + window_size 0 = the whole space
    std::uint64_t window_size = 0;  // 0 = to the top of the user space
    bool include_free = false;
    bool include_reserve = false;
    bool want_names = false;
};

inline std::string WideToUtf8(const wchar_t* w, int n)
{
    if (!w || n <= 0) {
        return {};
    }
    int len = WideCharToMultiByte(CP_UTF8, 0, w, n, nullptr, 0, nullptr, nullptr);
    std::string s((size_t)(len > 0 ? len : 0), '\0');
    if (len > 0) {
        WideCharToMultiByte(CP_UTF8, 0, w, n, s.data(), len, nullptr, nullptr);
    }
    return s;
}

// Walks `h` (needs PROCESS_QUERY_INFORMATION; PROCESS_QUERY_LIMITED_INFORMATION
// is not enough for GetMappedFileNameW). Appends rows to *out. Returns false
// only when the very first VirtualQueryEx fails (*gle then holds the error);
// the walk otherwise ends at the first failing query past the window/top.
// Callers that need only committed rows leave include_free/include_reserve off.
inline bool WalkRegions(HANDLE h, const WalkOptions& opt, std::vector<QRegion>* out,
                        DWORD* gle = nullptr)
{
    const std::uint64_t kTop = 0x7FFFFFFEFFFFull; // highest user VA (x64)
    std::uint64_t addr = opt.window_start;
    std::uint64_t limit = kTop + 1;
    if (opt.window_size) {
        std::uint64_t end = opt.window_start + opt.window_size;
        if (end > opt.window_start && end < limit) {
            limit = end;
        }
    }
    bool queried = false;
    while (addr < limit) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(h, (LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
            if (!queried && gle) {
                *gle = GetLastError();
            }
            break;
        }
        queried = true;
        const std::uint64_t base = (std::uint64_t)(uintptr_t)mbi.BaseAddress;
        const std::uint64_t size = (std::uint64_t)mbi.RegionSize;
        const bool want = mbi.State == MEM_COMMIT ||
                          (mbi.State == MEM_RESERVE && opt.include_reserve) ||
                          (mbi.State == MEM_FREE && opt.include_free);
        if (want) {
            QRegion r;
            r.base = base;
            r.size = size;
            r.alloc_base = (std::uint64_t)(uintptr_t)mbi.AllocationBase;
            r.alloc_protect = mbi.AllocationProtect;
            r.protect = mbi.State == MEM_COMMIT ? mbi.Protect : 0;
            r.state = mbi.State;
            r.type = mbi.State == MEM_FREE ? 0 : mbi.Type;
            if (opt.want_names && mbi.State == MEM_COMMIT &&
                (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED)) {
                wchar_t name[MAX_PATH * 2] = {};
                DWORD n = GetMappedFileNameW(h, (LPVOID)(uintptr_t)base, name,
                                             (DWORD)(sizeof(name) / sizeof(name[0])));
                if (n) {
                    r.mapped_file = WideToUtf8(name, (int)n);
                }
            }
            out->push_back(std::move(r));
        }
        const std::uint64_t next = base + size;
        if (next <= addr) {
            break; // region-size overflow guard
        }
        addr = next;
    }
    return queried;
}

} // namespace pry::regionq
