// agent/src/trace/trace_enrich.hpp — off-drain-path enrichment for proc_trace (M2b).
//
// Both helpers are best effort. They run on the manager's enrichment thread,
// never on the drain pass, and every failure is reported to the caller as a
// plain false / ok=false (the process may already have exited, the file may be
// locked, the token may be unreadable).

#pragma once

#include <cstdint>
#include <string>

namespace pry::trace {

// SHA-256 (BCrypt) of the file at a DOS path, lowercase hex. Files larger than
// max_bytes are refused rather than hashed.
bool Sha256File(const std::wstring& path, uint64_t max_bytes, std::string* hex, std::string* err);

struct ProcessIdentity {
    bool ok = false;                 // false when the process is gone or not readable
    std::string user_sid;            // S-1-... of the token user
    uint32_t integrity_rid = 0;      // mandatory label RID (e.g. 0x3000 = high)
};

// Token facts for a live process (PROCESS_QUERY_LIMITED_INFORMATION).
ProcessIdentity QueryProcessIdentity(uint32_t pid);

} // namespace pry::trace
