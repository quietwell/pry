// agent/src/trace/dec/dec_thread.cpp — THREAD class decoder (M2c). Layout: comm/abi/trace.h.

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/trace_records.hpp"

#include <string>

namespace pry::trace {

namespace {

constexpr size_t kThreadCreateBytes = 24;      // PRY_TRACE_THREAD_CREATE_PAYLOAD
constexpr size_t kThreadExitBytes = 8;         // PRY_TRACE_THREAD_EXIT_PAYLOAD

DecodeStatus DecodeThread(const RecordView& rec, DecodedEvent* out)
{
    const uint8_t* p = rec.payload;
    if (rec.op == PRY_TRACE_OP_THREAD_CREATE) {
        if (rec.payload_len < kThreadCreateBytes) return DecodeStatus::kMalformed;
        const uint32_t thread_id = dec::RdU32(p + 0);
        const uint32_t creator_pid = dec::RdU32(p + 4);
        const uint32_t creator_tid = dec::RdU32(p + 8);
        const uint64_t start_address = dec::RdU64(p + 16);
        out->detail_json = "{\"thread_id\":" + std::to_string(thread_id) + ",\"creator_pid\":" +
                           std::to_string(creator_pid) + ",\"creator_tid\":" + std::to_string(creator_tid) +
                           ",\"start_address\":" + JsonQuote(HexU64(start_address)) + ",\"remote\":" +
                           ((out->flags & kRecRemote) ? "true" : "false") + "}";
        return DecodeStatus::kOk;
    }
    if (rec.op == PRY_TRACE_OP_THREAD_EXIT) {
        if (rec.payload_len < kThreadExitBytes) return DecodeStatus::kMalformed;
        const uint32_t thread_id = dec::RdU32(p + 0);
        out->detail_json = "{\"thread_id\":" + std::to_string(thread_id) + "}";
        return DecodeStatus::kOk;
    }
    return DecodeStatus::kUnknownOp;
}

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_THREAD, DecodeThread);

} // namespace pry::trace
