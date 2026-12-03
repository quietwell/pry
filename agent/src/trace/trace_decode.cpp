// agent/src/trace/trace_decode.cpp — class-decoder registry and fallback (M2c). See the header.

#include "src/trace/trace_decode.hpp"

#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace pry::trace {

namespace {

// Driver classes are 1..9 today; the table covers the 5-bit ClassMask range.
constexpr uint16_t kMaxClassCode = 31;

// Constant-initialised (zero), so registrations made by static initialisers in
// other translation units cannot race with this table's construction.
ClassDecodeFn g_decoders[kMaxClassCode + 1] = {};

} // namespace

void RegisterClassDecoder(uint16_t cls, ClassDecodeFn fn)
{
    if (cls > kMaxClassCode) return;
    g_decoders[cls] = fn;
}

ClassDecodeFn FindClassDecoder(uint16_t cls)
{
    if (cls > kMaxClassCode) return nullptr;
    return g_decoders[cls];
}

void FillFallbackEvent(const RecordView& rec, const char* reason, DecodedEvent* out)
{
    static const char kHex[] = "0123456789abcdef";
    *out = DecodedEvent{};
    out->cls = rec.cls;
    out->op = rec.op;
    out->seq = rec.seq;
    out->time_100ns = rec.time_100ns;
    out->pid = rec.pid;
    out->tid = rec.tid;
    out->session = rec.session;
    out->status = rec.status;
    out->flags = rec.flags | kRecUnknown;
    out->proc_create_time = rec.proc_create_time;
    out->unknown = true;
    out->malformed = std::strcmp(reason, "malformed") == 0;

    const size_t total = rec.payload_len;
    const size_t shown = total < kFallbackPreviewBytes ? total : kFallbackPreviewBytes;
    std::string hex;
    hex.reserve(shown * 2);
    for (size_t i = 0; i < shown; ++i) {
        const uint8_t b = rec.payload[i];
        hex.push_back(kHex[b >> 4]);
        hex.push_back(kHex[b & 0xF]);
    }
    out->detail_json = std::string("{\"unknown\":true,\"reason\":\"") + reason + "\",\"payload_len\":" +
                       std::to_string(total) + ",\"payload_hex\":\"" + hex + "\"" +
                       (total > shown ? ",\"payload_truncated\":true" : "") + "}";
    out->payload.len = total;
}

DecodeStatus DecodeRecord(const RecordView& rec, DecodedEvent* out)
{
    const ClassDecodeFn fn = FindClassDecoder(rec.cls);
    if (!fn) {
        FillFallbackEvent(rec, "no_decoder", out);
        return DecodeStatus::kNoDecoder;
    }

    DecodedEvent ev;
    ev.cls = rec.cls;
    ev.op = rec.op;
    ev.seq = rec.seq;
    ev.time_100ns = rec.time_100ns;
    ev.pid = rec.pid;
    ev.tid = rec.tid;
    ev.session = rec.session;
    ev.status = rec.status;
    ev.flags = rec.flags;
    ev.proc_create_time = rec.proc_create_time;

    const DecodeStatus st = fn(rec, &ev);
    if (st == DecodeStatus::kOk) {
        *out = std::move(ev);
        return st;
    }
    FillFallbackEvent(rec, st == DecodeStatus::kUnknownOp ? "unknown_op" : "malformed", out);
    return st;
}

std::string JsonWithField(const std::string& object, const std::string& key, const std::string& value_json)
{
    const size_t end = object.rfind('}');
    if (end == std::string::npos) return object;
    std::string out = object;
    size_t last = end;
    while (last > 0 && (out[last - 1] == ' ')) --last;
    const bool empty = last > 0 && out[last - 1] == '{';
    out.insert(end, std::string(empty ? "" : ",") + "\"" + key + "\":" + value_json);
    return out;
}

std::string JsonQuote(std::string_view s)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out.push_back(kHex[(c >> 4) & 0xF]);
                out.push_back(kHex[c & 0xF]);
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    out.push_back('"');
    return out;
}

std::string HexU64(uint64_t value)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out = "0x";
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        const unsigned nibble = static_cast<unsigned>((value >> shift) & 0xF);
        if (nibble || started || shift == 0) {
            out.push_back(kHex[nibble]);
            started = true;
        }
    }
    return out;
}

} // namespace pry::trace
