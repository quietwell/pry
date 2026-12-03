// agent/src/trace/dec/dec_reg.cpp — REG class decoder (M4). Layout: comm/abi/trace.h.
//
// Payload: PRY_TRACE_REG_FIXED (32 bytes), then KeyPath, ValueName and NewName as
// length-prefixed UTF-16LE strings, then PreviewBytes raw bytes of value data. The
// key path is converted from NT form (\REGISTRY\MACHINE, \REGISTRY\USER) to the
// registry form (HKLM, HKU) by the shared path normaliser. HKCU is not derived
// here: the decoder has no per-process user SID, so a user hive stays HKU\<sid>.

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_ops.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace pry::trace {

namespace {

constexpr size_t kRegFixedBytes = 32;                       // PRY_TRACE_REG_FIXED
constexpr uint32_t kRegDataTruncatedFlag = PRY_TRACE_REG_F_DATA_TRUNCATED;
constexpr uint32_t kRegDataUnreadableFlag = PRY_TRACE_REG_F_DATA_UNREADABLE;

// winnt.h REG_* value types. Unknown codes are named "REG_<n>".
std::string RegTypeName(uint32_t type)
{
    switch (type) {
    case 0: return "REG_NONE";
    case 1: return "REG_SZ";
    case 2: return "REG_EXPAND_SZ";
    case 3: return "REG_BINARY";
    case 4: return "REG_DWORD";
    case 5: return "REG_DWORD_BIG_ENDIAN";
    case 6: return "REG_LINK";
    case 7: return "REG_MULTI_SZ";
    case 8: return "REG_RESOURCE_LIST";
    case 9: return "REG_FULL_RESOURCE_DESCRIPTOR";
    case 10: return "REG_RESOURCE_REQUIREMENTS_LIST";
    case 11: return "REG_QWORD";
    default: return "REG_" + std::to_string(type);
    }
}

bool IsTextType(uint32_t type)
{
    return type == 1 || type == 2 || type == 7;     // REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ
}

std::string HexBytes(const std::vector<uint8_t>& bytes)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

void AppendUtf8(std::string* out, uint32_t cp)
{
    if (cp < 0x80) {
        out->push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out->push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

// Text view of value data (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ). Returns false when the
// bytes are not text: an embedded NUL in a single string, or a control character other
// than tab, CR and LF. An odd trailing byte is dropped (a preview can end mid-unit).
// Trailing NULs are dropped; in REG_MULTI_SZ a NUL between entries becomes a newline.
// Unpaired surrogates become U+FFFD.
bool DecodeText(const std::vector<uint8_t>& raw, uint32_t type, std::string* out)
{
    const size_t unit_count = raw.size() / 2;
    std::vector<uint16_t> units(unit_count);
    for (size_t i = 0; i < unit_count; ++i) {
        units[i] = dec::RdU16(&raw[2 * i]);
    }
    size_t end = unit_count;
    while (end > 0 && units[end - 1] == 0) {
        --end;
    }
    const bool multi = type == 7;
    std::string text;
    for (size_t i = 0; i < end; ++i) {
        const uint16_t u = units[i];
        if (u == 0) {
            if (!multi) return false;               // embedded NUL in a single string
            text.push_back('\n');
            continue;
        }
        if (u < 0x20 && u != '\t' && u != '\r' && u != '\n') return false;
        uint32_t cp = u;
        if (u >= 0xD800 && u <= 0xDBFF) {
            if (i + 1 < end && units[i + 1] >= 0xDC00 && units[i + 1] <= 0xDFFF) {
                cp = 0x10000u + ((static_cast<uint32_t>(u) - 0xD800u) << 10) +
                     (static_cast<uint32_t>(units[i + 1]) - 0xDC00u);
                ++i;
            } else {
                cp = 0xFFFD;
            }
        } else if (u >= 0xDC00 && u <= 0xDFFF) {
            cp = 0xFFFD;
        }
        AppendUtf8(&text, cp);
    }
    *out = std::move(text);
    return true;
}

// The detail object of a value op (value_set, value_query, value_enum).
std::string ValueDetail(uint32_t type, uint32_t size, uint32_t reg_flags, const std::vector<uint8_t>& preview)
{
    const bool truncated = size > preview.size();
    std::string j = "{\"type\":" + JsonQuote(RegTypeName(type)) + ",\"type_code\":" + std::to_string(type) +
                    ",\"size\":" + std::to_string(size) + ",\"preview_hex\":" + JsonQuote(HexBytes(preview)) +
                    ",\"flags\":" + std::to_string(reg_flags) +
                    ",\"data_truncated\":" + ((truncated || (reg_flags & kRegDataTruncatedFlag)) ? "true" : "false") +
                    ",\"data_unreadable\":" + ((reg_flags & kRegDataUnreadableFlag) ? "true" : "false");
    std::string text;
    if (IsTextType(type) && DecodeText(preview, type, &text)) {
        j += ",\"preview_text\":" + JsonQuote(text);
    }
    j += "}";
    return j;
}

bool IsValueOp(uint16_t op)
{
    return op == PRY_TRACE_OP_REG_VALUE_SET || op == PRY_TRACE_OP_REG_VALUE_DELETE ||
           op == PRY_TRACE_OP_REG_VALUE_QUERY || op == PRY_TRACE_OP_REG_VALUE_ENUM;
}

DecodeStatus DecodeReg(const RecordView& rec, DecodedEvent* out)
{
    if (rec.op < PRY_TRACE_OP_REG_KEY_OPEN || rec.op > PRY_TRACE_OP_REG_KEY_FLUSH) {
        return DecodeStatus::kUnknownOp;
    }
    if (rec.payload_len < kRegFixedBytes) {
        return DecodeStatus::kMalformed;
    }
    const uint8_t* p = rec.payload;
    const uint32_t data_type = dec::RdU32(p + 0);
    const uint32_t data_size = dec::RdU32(p + 4);
    const uint32_t preview_bytes = dec::RdU32(p + 8);
    const uint32_t reg_flags = dec::RdU32(p + 12);
    const uint32_t index = dec::RdU32(p + 16);
    const uint32_t access = dec::RdU32(p + 20);
    const uint32_t options = dec::RdU32(p + 24);
    if (preview_bytes > PRY_TRACE_REG_PREVIEW) {
        return DecodeStatus::kMalformed;           // the driver never writes more than the cap
    }

    size_t cur = kRegFixedBytes;
    bool cut = false;
    const std::wstring key = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    const std::wstring value = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    const std::wstring newname = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);

    const size_t avail = rec.payload_len > cur ? rec.payload_len - cur : 0;
    const size_t take = preview_bytes < avail ? preview_bytes : avail;
    if (take < preview_bytes) {
        cut = true;                                // the record ends before the preview does
    }
    out->preview.assign(p + cur, p + cur + take);
    if (cut) {
        out->flags |= kRecTruncated;
    }

    const std::wstring key_dos = NormalizeNtPath(key);
    out->path_w = key_dos;
    out->path = Utf8FromWide(key_dos);

    const uint16_t op = rec.op;
    if (IsValueOp(op)) {
        out->path2 = Utf8FromWide(value);
        if (op == PRY_TRACE_OP_REG_VALUE_DELETE) {
            out->detail_json = "{}";                // no data travels with a delete
            return DecodeStatus::kOk;
        }
        // value_set: type and size of the input data. value_query and value_enum: the
        // type and size the driver read from the output buffer.
        out->detail_json = ValueDetail(data_type, data_size, reg_flags, out->preview);
        if (op == PRY_TRACE_OP_REG_VALUE_ENUM) {
            out->detail_json = JsonWithField(out->detail_json, "index", std::to_string(index));
        }
        return DecodeStatus::kOk;
    }

    switch (op) {
    case PRY_TRACE_OP_REG_KEY_OPEN:
        out->detail_json = "{\"desired_access\":" + JsonQuote(HexU64(access)) + "}";
        break;
    case PRY_TRACE_OP_REG_KEY_CREATE:
        out->detail_json = "{\"desired_access\":" + JsonQuote(HexU64(access)) +
                           ",\"options\":" + std::to_string(options) + "}";
        break;
    case PRY_TRACE_OP_REG_KEY_ENUM:
        out->path2 = Utf8FromWide(value);
        out->detail_json = "{\"index\":" + std::to_string(index) + "}";
        break;
    case PRY_TRACE_OP_REG_KEY_RENAME:
        out->path2 = Utf8FromWide(newname);
        out->detail_json = "{\"new_name\":" + JsonQuote(Utf8FromWide(newname)) + "}";
        break;
    case PRY_TRACE_OP_REG_KEY_LOAD: {
        const std::wstring source = NormalizeNtPath(newname);
        out->path2 = Utf8FromWide(source);
        out->detail_json = "{\"source_file\":" + JsonQuote(Utf8FromWide(source)) +
                           ",\"load_flags\":" + std::to_string(options) + "}";
        break;
    }
    case PRY_TRACE_OP_REG_KEY_SAVE:
        out->detail_json = "{\"format\":" + std::to_string(options) + "}";
        break;
    default:
        out->detail_json = "{}";
        break;
    }
    return DecodeStatus::kOk;
}

// Op names of class REG: the final ABI names (comm/abi/trace.h). The same names are
// seeded in trace_ops.cpp; this registration keeps the decoder file the owner of them.
[[maybe_unused]] const bool kRegOpNamesRegistered = RegisterOpNames(PRY_TRC_REG, {
    {PRY_TRACE_OP_REG_KEY_OPEN, "open_key"},       {PRY_TRACE_OP_REG_KEY_CREATE, "create_key"},
    {PRY_TRACE_OP_REG_VALUE_SET, "set_value"},     {PRY_TRACE_OP_REG_VALUE_DELETE, "delete_value"},
    {PRY_TRACE_OP_REG_KEY_DELETE, "delete_key"},   {PRY_TRACE_OP_REG_VALUE_QUERY, "query_value"},
    {PRY_TRACE_OP_REG_KEY_ENUM, "enum_key"},       {PRY_TRACE_OP_REG_VALUE_ENUM, "enum_value"},
    {PRY_TRACE_OP_REG_KEY_RENAME, "rename_key"},   {PRY_TRACE_OP_REG_KEY_QUERY, "query_key"},
    {PRY_TRACE_OP_REG_KEY_LOAD, "load_key"},       {PRY_TRACE_OP_REG_KEY_SAVE, "save_key"},
    {PRY_TRACE_OP_REG_KEY_FLUSH, "flush_key"},
});

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_REG, DecodeReg);

} // namespace pry::trace
