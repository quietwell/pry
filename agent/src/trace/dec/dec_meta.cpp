// agent/src/trace/dec/dec_meta.cpp — META class decoder (M2c). Layout: comm/abi/trace.h.
//
// META ops: gap (carries the loss, not stored as an event), session_start,
// session_stop, lease_expired (no payload), adopted (PROC layout plus Image).

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_records.hpp"

#include <string>

namespace pry::trace {

namespace {

constexpr size_t kGapBytes = 32;                // PRY_TRACE_GAP_PAYLOAD
constexpr size_t kProcCreateFixedBytes = 32;    // PRY_TRACE_PROC_CREATE_FIXED (adopted uses it)

DecodeStatus DecodeMeta(const RecordView& rec, DecodedEvent* out)
{
    const uint8_t* p = rec.payload;
    switch (rec.op) {
    case PRY_TRACE_OP_META_GAP:
        if (rec.payload_len < kGapBytes) return DecodeStatus::kMalformed;
        out->gap.present = true;
        out->gap.dropped_records = dec::RdU64(p + 0);
        out->gap.dropped_bytes = dec::RdU64(p + 8);
        out->gap.first_lost_seq = dec::RdU64(p + 16);
        out->gap.last_lost_seq = dec::RdU64(p + 24);
        return DecodeStatus::kOk;

    case PRY_TRACE_OP_META_SESSION_START:
    case PRY_TRACE_OP_META_SESSION_STOP:
    case PRY_TRACE_OP_META_LEASE_EXPIRED:
        // The header session is the driver slot the record belongs to.
        out->detail_json = "{\"driver_session\":" + std::to_string(rec.session) + "}";
        return DecodeStatus::kOk;

    case PRY_TRACE_OP_META_ADOPTED: {
        // The PROC-create layout with an empty CmdLine (comm/abi/trace.h): the same fixed part,
        // so the same detail keys as a PROC create row (session, integrity, creator ids).
        if (rec.payload_len < kProcCreateFixedBytes) return DecodeStatus::kMalformed;
        const uint32_t parent_pid = dec::RdU32(p + 0);
        const uint32_t creator_pid = dec::RdU32(p + 4);
        const uint32_t creator_tid = dec::RdU32(p + 8);
        const uint32_t integrity = dec::RdU32(p + 12);
        const uint32_t session_of_proc = dec::RdU32(p + 16);
        const uint64_t parent_create_time = dec::RdU64(p + 24);
        size_t cur = kProcCreateFixedBytes;
        bool cut = false;
        const std::wstring image = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
        if (cut) out->flags |= kRecTruncated;

        const std::wstring image_dos = NormalizeNtPath(image);
        const std::string image_u8 = Utf8FromWide(image_dos);
        out->path = image_u8;
        out->path_w = image_dos;

        out->proc.kind = ProcUpdate::Kind::kAdopted;
        out->proc.row.pid = rec.pid;
        out->proc.row.create_time = rec.proc_create_time;
        out->proc.row.parent_pid = parent_pid;
        out->proc.row.parent_create_time = parent_create_time;
        out->proc.row.image = image_u8;
        out->proc.row.integrity = integrity;
        out->detail_json = dec::ProcDetailJson(true, parent_pid, creator_pid, creator_tid, session_of_proc,
                                               integrity, out->flags, std::string());
        return DecodeStatus::kOk;
    }
    default:
        return DecodeStatus::kUnknownOp;
    }
}

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_META, DecodeMeta);

} // namespace pry::trace
