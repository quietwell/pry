#pragma once

// Cross-process heap enumeration via ntdll's RtlQueryProcessDebugInformation
// (the same undocumented-but-stable path !heap uses). Falls back to a
// PEB->ProcessHeaps walk via a caller-supplied user-mode reader when the
// debug-info API refuses (some system pids do).

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace pry::pe {

using UserReadFn = std::function<bool(uint32_t pid, uint64_t addr, void* dst, size_t len)>;

struct HeapRow {
    uint64_t handle;      // HEAP* (target VA); equal to base for user heaps
    uint32_t flags;
    uint64_t base;
    uint64_t committed;
    uint64_t allocated;   // bytes in use, of those committed
};

// pid == GetCurrentProcessId() is fine; caller must pass a valid user_read
// only when the debug-info fallback is needed.
bool WalkHeaps(uint32_t pid, UserReadFn user_read, std::vector<HeapRow>& out,
               std::string& err);

} // namespace pry::pe
