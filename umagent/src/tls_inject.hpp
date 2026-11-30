#pragma once

// umagent/src/tls_inject.hpp — TLS plaintext capture: DLL injection, ring
// allocation and polling for the TlsInspect gRPC service (services_tls.cpp).
// Capture DLL: umagent/tlscap/tlscap.cpp (pry_tlscap.dll). ABI:
// comm/tlscap_abi.h. Only usermode, 64-bit targets are supported.

#include <cstdint>
#include <string>
#include <vector>

namespace um::tls {

// Pack bitmask values, mirroring PRY_TLSCAP_PACK_* in comm/tlscap_abi.h.
constexpr uint32_t kPackSchannel = 0x1u;
constexpr uint32_t kPackOpenssl = 0x2u;
constexpr uint32_t kPackNss = 0x4u;
constexpr uint32_t kPackAllKnown = kPackSchannel | kPackOpenssl | kPackNss;

constexpr uint32_t kDefaultCapBytes = 4096;
constexpr uint32_t kMaxCapBytes = 16384;
constexpr uint32_t kRingCapacity = 1024;        // record slots per hook
constexpr uint32_t kDefaultPollLimit = 256;
constexpr uint32_t kMaxPollLimit = 1024;

struct InstallOut {
    bool ok = false;
    uint32_t hook_id = 0;
    uint32_t hooks_armed = 0;
    std::string error;
};

struct HookRow {
    uint32_t hook_id = 0;
    uint32_t pid = 0;
    uint32_t pack_mask = 0;
    uint32_t cap_bytes = 0;
    uint64_t captures = 0;   // ring slots observed at the last poll
    bool active = true;
};

struct CaptureRow {
    uint64_t seq = 0;
    uint32_t hook_id = 0;
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint32_t direction = 0;  // PRY_TLSCAP_DIR_*
    uint32_t byte_len = 0;
    bool truncated = false;
    std::vector<uint8_t> captured;
};

struct PollOut {
    std::vector<CaptureRow> records;
    // Cursor for the next poll. Only meaningful when polling one hook_id;
    // with hook_id == 0 it is the largest per-hook cursor.
    uint64_t last_seq = 0;
    uint64_t dropped = 0;
};

// Injects pry_tlscap.dll into `pid`, allocates the ring inside the target and
// installs the hooks for `pack_mask`. `cap_bytes` 0 selects kDefaultCapBytes.
// One active hook per pid is allowed (the DLL keeps a single ring).
InstallOut Install(uint32_t pid, uint32_t pack_mask, uint32_t cap_bytes);

// Shuts the hooks down and frees the ring. The ring is kept if shutdown
// cannot be confirmed, because detours may still be writing into it.
bool Remove(uint32_t hook_id, std::string* err);

// Rows for `pid` (0 = all hooks).
std::vector<HookRow> List(uint32_t pid);

// Drains committed records at or after the cursor `since`, up to `limit`
// per hook. hook_id 0 polls every hook.
bool Poll(uint32_t hook_id, uint64_t since, uint32_t limit, PollOut* out,
          std::string* err);

}  // namespace um::tls
