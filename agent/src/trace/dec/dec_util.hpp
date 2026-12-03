// agent/src/trace/dec/dec_util.hpp — bounds-checked readers shared by the class decoders (M2c).
//
// Header only: the build globs dec/*.cpp, so this file is not compiled on its own.
// Every reader works inside the payload the dispatcher handed in (rec.payload,
// rec.payload_len). Callers check the fixed part's size before reading it.

#pragma once

#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_syscall.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace pry::trace::dec {

// Hard cap on one decoded string. The driver caps image at 520 and cmdline at
// 2048 characters; anything longer is damage and is clamped here.
constexpr size_t kMaxStringBytes = 2 * 8192;

inline uint16_t RdU16(const uint8_t* p)
{
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t RdU32(const uint8_t* p)
{
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t RdU64(const uint8_t* p)
{
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// Reads one length-prefixed UTF-16LE string (UINT16 byte count, then the code
// units, no NUL) at p[*cur] within plen. The declared length is trusted only up
// to the bytes that remain in the payload. Sets *cut when the string was shortened
// (also counted in out->string_cuts) and advances *cur by the bytes the writer used.
inline std::wstring ReadLpString(const uint8_t* p, size_t plen, size_t* cur, bool* cut, DecodedEvent* out)
{
    std::wstring s;
    if (*cur + 2 > plen) {
        *cut = true;
        ++out->string_cuts;
        *cur = plen;
        return s;
    }
    const size_t declared = RdU16(p + *cur);
    *cur += 2;
    const size_t avail = plen - *cur;
    const size_t used = declared < avail ? declared : avail;
    size_t take = used;
    if (take > kMaxStringBytes) {
        take = kMaxStringBytes;
        *cut = true;
        ++out->string_cuts;
    }
    if (used < declared) {
        *cut = true;
        ++out->string_cuts;
    }
    if (take & 1u) {
        // UTF-16 code units are two bytes; an odd count is writer damage.
        take -= 1;
        ++out->odd_strings;
    }
    s.resize(take / sizeof(wchar_t));
    if (take) std::memcpy(s.data(), p + *cur, take);
    *cur += used;
    return s;
}

// detail_json of a process record. A PROC create record and a META adopted record carry the
// same PROC-create layout (comm/abi/trace.h: the adopted payload is that layout with an
// empty CmdLine), so both decoders build their detail here with the same keys. That keeps
// "session", "integrity" and the creator ids visible for adopted processes too. The adopted
// form leads with "adopted":true. The router appends "parent_known" for create rows.
inline std::string ProcDetailJson(bool adopted, uint32_t parent_pid, uint32_t creator_pid,
                                  uint32_t creator_tid, uint32_t session, uint32_t integrity,
                                  uint32_t flags, const std::string& cmdline_u8)
{
    std::string json = "{";
    if (adopted) json += "\"adopted\":true,";
    json += "\"ppid\":" + std::to_string(parent_pid) + ",\"creator_pid\":" + std::to_string(creator_pid) +
            ",\"creator_tid\":" + std::to_string(creator_tid) + ",\"session\":" + std::to_string(session) +
            ",\"integrity\":" + std::to_string(integrity) + ",\"flags\":" + std::to_string(flags) +
            ",\"cmdline\":" + JsonQuote(cmdline_u8) + "}";
    return json;
}

// The TOCTOU TLV (kind 13, PRY_SYS_TOCTOU_TLV, 16 bytes) of a SYSCALL or OBJECT record. Walks the TLV list
// from `cur` and returns the first kind-13 entry; `present` is false when the record carries none.
struct ToctouTlv {
    bool present = false;
    uint32_t field_mask = 0;
    uint32_t reason = 0;
    uint32_t latency_us = 0;
};

inline ToctouTlv ReadToctouTlv(const uint8_t* p, size_t plen, size_t cur)
{
    ToctouTlv t;
    while (cur <= plen && plen - cur >= 4) {
        const uint16_t kind = RdU16(p + cur);
        const uint16_t len = RdU16(p + cur + 2);
        cur += 4;
        if (static_cast<size_t>(len) > plen - cur) break;   // cut by the payload: stop, nothing more is trusted
        if (kind == kTlvToctou && len == 16) {
            t.present = true;
            t.field_mask = RdU32(p + cur);
            t.reason = RdU32(p + cur + 4);
            t.latency_us = RdU32(p + cur + 8);
            return t;
        }
        cur += len;
    }
    return t;
}

// PRY_SYS_TR_PARTIAL_NAME: the file name is relative to the open's root (FileObject->FileName), not a full path.
constexpr uint32_t kToctouReasonPartialName = 0x00000008u;

// The detail_json member of a decoded TOCTOU TLV (leading comma, empty when absent). A partial name carries
// the hint that tells a reader how to take the name.
inline std::string ToctouJsonMember(const ToctouTlv& t)
{
    if (!t.present) return std::string();
    std::string json = ",\"toctou\":{\"field_mask\":" + std::to_string(t.field_mask) + ",\"reason\":" +
                       std::to_string(t.reason) + ",\"latency_us\":" + std::to_string(t.latency_us);
    if (t.reason & kToctouReasonPartialName) {
        json += ",\"partial_name\":true,\"hint\":\"name relative to open root\"";
    }
    return json + "}";
}

// The row flags of a record carrying a TOCTOU TLV: the TOCTOU bit, plus the partial-name bit when set.
inline uint32_t ToctouRecordFlags(const ToctouTlv& t)
{
    if (!t.present) return 0;
    uint32_t f = kRecSyscallToctou;
    if (t.reason & kToctouReasonPartialName) f |= kRecSyscallPartialName;
    return f;
}

} // namespace pry::trace::dec
