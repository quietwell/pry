// agent/src/trace/dec/dec_file.cpp — FILE class decoder (M5). Layout: comm/abi/trace.h
// (PRY_TRACE_FILE_FIXED, then Path, Path2 and the raw preview).

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_ops.hpp"

#include <string>

namespace pry::trace {

namespace {

constexpr size_t kFileFixedBytes = 80;          // PRY_TRACE_FILE_FIXED
constexpr size_t kFilePreviewMax = 256;         // PRY_TRACE_FILE_PREVIEW_MAX

// Information classes that change a file's disposition or name (wdm.h values).
constexpr uint32_t kInfoDisposition = 13;       // FileDispositionInformation
constexpr uint32_t kInfoDispositionEx = 64;     // FileDispositionInformationEx
constexpr uint32_t kInfoRename = 10;            // FileRenameInformation
constexpr uint32_t kInfoRenameEx = 65;          // FileRenameInformationEx

// Raw write preview as text: printable ASCII plus tab, CR and LF only.
bool PrintableText(const std::vector<uint8_t>& bytes, std::string* out)
{
    if (bytes.empty()) return false;
    out->clear();
    out->reserve(bytes.size());
    for (uint8_t b : bytes) {
        if (b == '\t' || b == '\r' || b == '\n' || (b >= 0x20 && b < 0x7f)) {
            out->push_back(static_cast<char>(b));
        } else {
            return false;
        }
    }
    return true;
}

std::string HexBytes(const std::vector<uint8_t>& bytes)
{
    static const char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        s.push_back(kHex[b >> 4]);
        s.push_back(kHex[b & 0xF]);
    }
    return s;
}

DecodeStatus DecodeFile(const RecordView& rec, DecodedEvent* out)
{
    if (rec.op < ops::kFileCreate || rec.op > ops::kFileFlush) return DecodeStatus::kUnknownOp;
    const uint8_t* p = rec.payload;
    if (rec.payload_len < kFileFixedBytes) return DecodeStatus::kMalformed;

    const uint32_t options = dec::RdU32(p + 0);
    const uint32_t desired_access = dec::RdU32(p + 4);
    const uint32_t share_access = dec::RdU32(p + 8);
    const uint32_t file_attributes = dec::RdU32(p + 12);
    const uint64_t offset = dec::RdU64(p + 16);
    const uint64_t length = dec::RdU64(p + 24);
    const uint64_t information = dec::RdU64(p + 32);
    const uint64_t file_id = dec::RdU64(p + 40);
    const uint32_t info_class = dec::RdU32(p + 48);
    const uint32_t pflags = dec::RdU32(p + 52);
    const uint64_t duration_ns = dec::RdU64(p + 56);
    const uint64_t payload_id = dec::RdU64(p + 64);
    const uint32_t payload_len = dec::RdU32(p + 72);
    const uint32_t preview_bytes = dec::RdU32(p + 76);

    size_t cur = kFileFixedBytes;
    bool cut = false;
    std::wstring path = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    std::wstring path2 = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    // the driver caps both strings at PRY_TRACE_FILE_PATH_CCH characters; a longer one is damage
    if (path.size() > PRY_TRACE_FILE_PATH_CCH) {
        path.resize(PRY_TRACE_FILE_PATH_CCH);
        cut = true;
    }
    if (path2.size() > PRY_TRACE_FILE_PATH_CCH) {
        path2.resize(PRY_TRACE_FILE_PATH_CCH);
        cut = true;
    }

    // raw preview: the declared count is trusted only up to the bytes that remain
    size_t pv = preview_bytes;
    const size_t avail = rec.payload_len > cur ? rec.payload_len - cur : 0;
    if (pv > avail) {
        pv = avail;
        cut = true;
    }
    if (pv > kFilePreviewMax) {
        pv = kFilePreviewMax;
        cut = true;
    }
    out->preview.assign(p + cur, p + cur + pv);
    if (cut) out->flags |= kRecTruncated;

    const std::wstring path_dos = NormalizeNtPath(path);
    out->path = Utf8FromWide(path_dos);
    out->path_w = path_dos;
    // File events under the trace store are the store's own writes (any process): the router drops them.
    out->skip_under_root = true;
    out->path2 = Utf8FromWide(NormalizeNtPath(path2));

    if (rec.op == ops::kFileSetInfo) {
        if (info_class == kInfoDisposition || info_class == kInfoDispositionEx) out->flags |= kRecFileDispose;
        if (info_class == kInfoRename || info_class == kInfoRenameEx) out->flags |= kRecFileRename;
    }

    // A captured payload is linked by the drain pass when its bytes arrive (PAYLOAD_READ).
    if (payload_id != 0) {
        out->payload.wanted = true;
        out->payload.id = payload_id;
        out->payload.offset = offset;
        out->payload.len = payload_len;
    }

    std::string text;
    std::string json = "{";
    json += "\"offset\":" + std::to_string(offset);
    json += ",\"length\":" + std::to_string(length);
    json += ",\"info\":" + std::to_string(information);
    json += ",\"flags\":" + std::to_string(pflags);
    json += ",\"duration_ns\":" + std::to_string(duration_ns);
    json += ",\"options\":" + std::to_string(options & 0x00FFFFFFu);
    json += ",\"disposition\":" + std::to_string(options >> 24);
    json += ",\"desired_access\":" + std::to_string(desired_access);
    json += ",\"share_access\":" + std::to_string(share_access);
    json += ",\"attributes\":" + std::to_string(file_attributes);
    json += ",\"info_class\":" + std::to_string(info_class);
    json += ",\"file_id\":" + std::to_string(file_id);
    json += ",\"payload_id\":" + std::to_string(payload_id);
    json += ",\"payload_len\":" + std::to_string(payload_len);
    json += ",\"preview_len\":" + std::to_string(out->preview.size());
    json += ",\"preview_hex\":\"" + HexBytes(out->preview) + "\"";
    if (PrintableText(out->preview, &text)) {
        json += ",\"preview_text\":" + JsonQuote(text);
    }
    json += "}";
    out->detail_json = json;
    return DecodeStatus::kOk;
}

// The names are the same as the seeds in trace_ops.cpp; registering them here keeps the
// decoder file the owner of its op names.
[[maybe_unused]] const bool kFileOpNames = RegisterOpNames(
    PRY_TRC_FILE,
    {
        {ops::kFileCreate, "create"},
        {ops::kFileRead, "read"},
        {ops::kFileWrite, "write"},
        {ops::kFileSetInfo, "set_information"},
        {ops::kFileCleanup, "cleanup"},
        {ops::kFileClose, "close"},
        {ops::kFileQueryInfo, "query_information"},
        {ops::kFileDirControl, "dir_control"},
        {ops::kFileFsctl, "fsctl"},
        {ops::kFileSecurity, "security"},
        {ops::kFileFlush, "flush"},
    });

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_FILE, DecodeFile);

} // namespace pry::trace
