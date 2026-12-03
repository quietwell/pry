// agent/src/trace/dec/dec_syscall.cpp — SYSCALL (class 8) decoder (M7). Layout: docs/plans/2026-12-01-proc-trace-contracts.md section 7.
//
// Op 1 "call": one stored syscall of a tracked process. The fixed part is
//   u32 Ssn; u32 ArgCount; u32 Flags; u32 DecodeKind; u64 UserRip; u64 UserRsp;
// then min(ArgCount, kSyscallArgCap) u64 arguments (args 1..N, taken from the kernel's own copy at
// hook time), then a TLV list of {u16 kind; u16 len; bytes} records (kinds: SyscallTlvKind in
// trace_syscall.hpp). Flags: 1 DECODED, 2 TOCTOU_OR_UNRESOLVED, 4 KMODE_EXCLUDED_COUNTED.
//
// path = the syscall name (the SSN map of the build, or "ssn_0x...")
// path2 = the decoded name: the UTF-16 name TLV, else the file name TLV
// detail_json = the arguments, the user RIP/RSP and every decoded TLV.
// A TOCTOU_OR_UNRESOLVED row carries kRecSyscallToctou: its args are exact, its handle and buffer
// fields are not. Kernel-mode (nested Zw*) rows are never emitted by the driver; if one shows up it is
// labelled "kmode_excluded" rather than attributed to the process.
//
// The driver's ABI for this record is bound at the end of M7 (see the header comment of
// comm/abi/trace.h); until then the constants below mirror the contract.

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_syscall.hpp"
#include "src/trace/trace_ops.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace pry::trace {

namespace {

constexpr size_t kSyscallFixedBytes = 32;     // Ssn, ArgCount, Flags, DecodeKind, UserRip, UserRsp
constexpr uint32_t kSyscallArgCap = 16;       // args carried in the record (win32k calls may have more; ArgCount says how many)
constexpr uint32_t kSyscallArgCountMax = 64;  // above this the record is damage
constexpr uint32_t kSyscallFlagDecoded = 0x1;
constexpr uint32_t kSyscallFlagToctou = 0x2;
constexpr uint32_t kSyscallFlagKmodeExcluded = 0x4;
constexpr uint32_t kSyscallFlagArgsCapped = 0x80;   // PRY_SYS_EF_ARGS_CAPPED: args beyond 11 were not captured

std::string Hex(uint64_t v)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

// UTF-16LE bytes (no NUL, length from the TLV header) to UTF-8. Odd byte counts drop the last byte.
std::string Utf16TlvToUtf8(const uint8_t* p, size_t len, DecodedEvent* out)
{
    if (len & 1u) {
        ++out->odd_strings;
        --len;
    }
    std::wstring w(len / sizeof(wchar_t), L'\0');
    if (len) std::memcpy(w.data(), p, len);
    return Utf8FromWide(w);
}

DecodeStatus DecodeSyscall(const RecordView& rec, DecodedEvent* out)
{
    if (rec.op != ops::kSyscallCall) return DecodeStatus::kUnknownOp;
    if (rec.payload_len < kSyscallFixedBytes) return DecodeStatus::kMalformed;
    const uint8_t* p = rec.payload;
    const uint32_t ssn = dec::RdU32(p + 0);
    const uint32_t arg_count = dec::RdU32(p + 4);
    const uint32_t flags = dec::RdU32(p + 8);
    const uint32_t decode_kind = dec::RdU32(p + 12);
    const uint64_t user_rip = dec::RdU64(p + 16);
    const uint64_t user_rsp = dec::RdU64(p + 24);
    if (arg_count > kSyscallArgCountMax) return DecodeStatus::kMalformed;

    const uint32_t stored = arg_count < kSyscallArgCap ? arg_count : kSyscallArgCap;
    size_t cur = kSyscallFixedBytes;
    if (cur + size_t{8} * stored > rec.payload_len) return DecodeStatus::kMalformed;
    std::string args = "[";
    for (uint32_t i = 0; i < stored; ++i) {
        if (i) args += ",";
        args += JsonQuote(Hex(dec::RdU64(p + cur)));
        cur += 8;
    }
    args += "]";

    out->path = SyscallNameFor(ssn);
    std::string name_u8, file_u8;
    std::string tlv_json;
    dec::ToctouTlv toctou;
    while (cur < rec.payload_len) {
        if (rec.payload_len - cur < 4) {
            ++out->string_cuts;
            break;
        }
        const uint16_t kind = dec::RdU16(p + cur);
        const uint16_t len = dec::RdU16(p + cur + 2);
        cur += 4;
        if (static_cast<size_t>(len) > rec.payload_len - cur) {
            ++out->string_cuts;   // a TLV cut by the ring or the payload cap
            break;
        }
        const uint8_t* v = p + cur;
        cur += len;
        std::string field;
        switch (kind) {
        case kTlvTargetPid:
            if (len == 4) field = "\"target_pid\":" + std::to_string(dec::RdU32(v));
            break;
        case kTlvTargetTid:
            if (len == 4) field = "\"target_tid\":" + std::to_string(dec::RdU32(v));
            break;
        case kTlvObjectType:
            if (len == 4) field = "\"object_type\":" + std::to_string(dec::RdU32(v));
            break;
        case kTlvNameUtf16:
            name_u8 = Utf16TlvToUtf8(v, len, out);
            field = "\"name\":" + JsonQuote(name_u8);
            break;
        case kTlvRegionBase:
            if (len == 8) field = "\"region_base\":" + JsonQuote(Hex(dec::RdU64(v)));
            break;
        case kTlvRegionSize:
            if (len == 8) field = "\"region_size\":" + JsonQuote(Hex(dec::RdU64(v)));
            break;
        case kTlvProtection:
            if (len == 4) field = "\"protection\":" + JsonQuote(Hex(dec::RdU32(v)));
            break;
        case kTlvAccess:
            if (len == 4) field = "\"access\":" + JsonQuote(Hex(dec::RdU32(v)));
            break;
        case kTlvSectionAttrs:
            if (len == 4) field = "\"section_attrs\":" + JsonQuote(Hex(dec::RdU32(v)));
            break;
        case kTlvFileNameUtf16:
            file_u8 = Utf16TlvToUtf8(v, len, out);
            field = "\"file_name\":" + JsonQuote(file_u8);
            break;
        case kTlvApcRoutine:
            if (len == 8) field = "\"apc_routine\":" + JsonQuote(Hex(dec::RdU64(v)));
            break;
        case kTlvContextReg:
            if (len == 8) field = "\"context_reg\":" + JsonQuote(Hex(dec::RdU64(v)));
            break;
        case kTlvToctou:
            // The driver's TOCTOU TLV: the record is flagged, and the fields and reasons are kept.
            if (len == 16) {
                toctou.present = true;
                toctou.field_mask = dec::RdU32(v);
                toctou.reason = dec::RdU32(v + 4);
                toctou.latency_us = dec::RdU32(v + 8);
                field = dec::ToctouJsonMember(toctou).substr(1);   // drop the leading comma
                out->flags |= dec::ToctouRecordFlags(toctou);
            }
            break;
        default: {
            // Unknown TLV kind: keep a hex preview so a newer driver's fields are visible, not lost.
            std::string hex;
            const size_t show = len < 32 ? len : 32;
            char b[3];
            for (size_t k = 0; k < show; ++k) {
                std::snprintf(b, sizeof(b), "%02x", static_cast<unsigned>(v[k]));
                hex += b;
            }
            field = "\"tlv" + std::to_string(kind) + "\":" + JsonQuote(hex);
            break;
        }
        }
        if (!field.empty()) {
            if (!tlv_json.empty()) tlv_json += ",";
            tlv_json += field;
        }
    }

    out->path2 = !name_u8.empty() ? name_u8 : file_u8;
    std::string json = "{\"ssn\":" + JsonQuote(Hex(ssn)) + ",\"arg_count\":" + std::to_string(arg_count) +
                       ",\"args\":" + args + ",\"decode_kind\":" + std::to_string(decode_kind) +
                       ",\"user_rip\":" + JsonQuote(Hex(user_rip)) + ",\"user_rsp\":" + JsonQuote(Hex(user_rsp)) +
                       ",\"decoded\":" + ((flags & kSyscallFlagDecoded) ? "true" : "false");
    if (flags & kSyscallFlagKmodeExcluded) json += ",\"kmode_excluded\":true";
    if (flags & kSyscallFlagArgsCapped) json += ",\"args_capped\":true";
    if (!tlv_json.empty()) json += "," + tlv_json;
    json += "}";
    out->detail_json = json;

    if (flags & kSyscallFlagToctou) out->flags |= kRecSyscallToctou;
    out->proc.kind = ProcUpdate::Kind::kNone;
    return DecodeStatus::kOk;
}

// Op names of the SYSCALL class. The seed in trace_ops.cpp already names op 1 "call"; this keeps the
// decoder the owner of its names, like the other class decoders.
[[maybe_unused]] const bool kSyscallOpNames = RegisterOpNames(PRY_TRC_SYSCALL, {{ops::kSyscallCall, "call"}});

}  // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_SYSCALL, DecodeSyscall);

}  // namespace pry::trace
