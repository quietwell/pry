// agent/src/trace/dec/dec_image.cpp — IMAGE class decoder (M2c). Layout: comm/abi/trace.h.

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_records.hpp"

#include <string>

namespace pry::trace {

namespace {

constexpr size_t kImageFixedBytes = 24;       // PRY_TRACE_IMAGE_FIXED

DecodeStatus DecodeImage(const RecordView& rec, DecodedEvent* out)
{
    if (rec.op != PRY_TRACE_OP_IMAGE_LOAD) return DecodeStatus::kUnknownOp;
    if (rec.payload_len < kImageFixedBytes) return DecodeStatus::kMalformed;

    const uint8_t* p = rec.payload;
    const uint64_t image_base = dec::RdU64(p + 0);
    const uint64_t image_size = dec::RdU64(p + 8);
    const uint32_t image_flags = dec::RdU32(p + 16);

    size_t cur = kImageFixedBytes;
    bool cut = false;
    const std::wstring path = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
    if (cut) out->flags |= kRecTruncated;

    const std::wstring path_dos = NormalizeNtPath(path);
    out->path = Utf8FromWide(path_dos);
    out->path_w = path_dos;
    out->skip_under_root = true;
    out->detail_json = "{\"base\":" + JsonQuote(HexU64(image_base)) + ",\"size\":" + std::to_string(image_size) +
                       ",\"kernel\":" + ((image_flags & 1u) ? "true" : "false") + "}";
    return DecodeStatus::kOk;
}

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_IMAGE, DecodeImage);

} // namespace pry::trace
