// agent/src/trace/dec/dec_proc.cpp — PROC class decoder (M2c). Layout: comm/abi/trace.h.

#include "src/trace/dec/dec_util.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_records.hpp"

#include <string>

namespace pry::trace {

namespace {

constexpr size_t kProcCreateFixedBytes = 32;   // PRY_TRACE_PROC_CREATE_FIXED
constexpr size_t kProcExitBytes = 8;           // PRY_TRACE_PROC_EXIT_PAYLOAD

DecodeStatus DecodeProc(const RecordView& rec, DecodedEvent* out)
{
    const uint8_t* p = rec.payload;
    if (rec.op == PRY_TRACE_OP_PROC_CREATE) {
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
        const std::wstring cmdline = dec::ReadLpString(p, rec.payload_len, &cur, &cut, out);
        if (cut) out->flags |= kRecTruncated;

        const std::wstring image_dos = NormalizeNtPath(image);
        const std::string image_u8 = Utf8FromWide(image_dos);
        const std::string cmdline_u8 = Utf8FromWide(cmdline);
        out->path = image_u8;
        out->path_w = image_dos;
        out->skip_under_root = true;

        out->proc.kind = ProcUpdate::Kind::kCreate;
        out->proc.row.pid = rec.pid;
        out->proc.row.create_time = rec.proc_create_time;
        out->proc.row.parent_pid = parent_pid;
        out->proc.row.parent_create_time = parent_create_time;
        out->proc.row.image = image_u8;
        out->proc.row.cmdline = cmdline_u8;
        out->proc.row.integrity = integrity;

        // The router appends "parent_known" (session state the decoder does not see). The same
        // keys as an adopted record (dec_meta.cpp): see dec::ProcDetailJson.
        out->detail_json = dec::ProcDetailJson(false, parent_pid, creator_pid, creator_tid, session_of_proc,
                                               integrity, out->flags, cmdline_u8);
        return DecodeStatus::kOk;
    }
    if (rec.op == PRY_TRACE_OP_PROC_EXIT) {
        if (rec.payload_len < kProcExitBytes) return DecodeStatus::kMalformed;
        const uint32_t exit_status = dec::RdU32(p + 0);
        out->proc.kind = ProcUpdate::Kind::kExit;
        out->proc.exit_status = static_cast<int32_t>(exit_status);
        out->status = static_cast<int32_t>(exit_status);
        out->detail_json = "{\"exit_status\":" + std::to_string(exit_status) + "}";
        return DecodeStatus::kOk;
    }
    return DecodeStatus::kUnknownOp;
}

} // namespace

PRY_TRACE_REGISTER_DECODER(PRY_TRC_PROC, DecodeProc);

} // namespace pry::trace
