// agent/src/trace/trace_records.cpp — TRACE_READ record framing (M2b, M2c). See the header.

#include "src/trace/trace_records.hpp"

#include "src/trace/trace_types.hpp"

#include <cstring>
#include <utility>

namespace pry::trace {

namespace {

constexpr size_t kRecHeaderBytes = sizeof(PRY_TRACE_REC);     // 56

uint16_t RdU16(const uint8_t* p)
{
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t RdU32(const uint8_t* p)
{
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint64_t RdU64(const uint8_t* p)
{
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

} // namespace

bool ParseTraceRecords(const uint8_t* data, size_t len, uint32_t count,
                       std::vector<DecodedEvent>* out, ParseStats* stats)
{
    ParseStats local;
    ParseStats* st = stats ? stats : &local;
    if (!out) return false;

    size_t off = 0;
    for (uint32_t i = 0; i < count; ++i) {
        // The size field is the only way to find the next record, so it must be
        // sane before anything else is trusted.
        if (len < off || len - off < kRecHeaderBytes) {
            ++st->malformed;
            return false;
        }
        const uint8_t* rec = data + off;
        const uint32_t size = RdU32(rec + 0);
        if (size < kRecHeaderBytes || (size % 8u) != 0 || size > len - off) {
            ++st->malformed;
            return false;
        }
        off += size;

        const uint16_t cls = RdU16(rec + 4);
        const uint16_t op = RdU16(rec + 6);
        const uint64_t seq = RdU64(rec + 8);

        const uint8_t* payload = rec + kRecHeaderBytes;
        size_t plen = RdU32(rec + 44);
        const size_t body = size - kRecHeaderBytes;
        uint32_t flags = RdU32(rec + 40);
        if (plen > body) {
            // PayloadLen larger than the record: clamp and keep the record.
            plen = body;
            flags |= PRY_TRACE_RF_TRUNCATED;
            ++st->malformed;
        }

        if (cls == 0) {                       // ring wrap filler, never a real record
            ++st->skipped_filler;
            continue;
        }
        const bool is_gap = cls == PRY_TRC_META && op == PRY_TRACE_OP_META_GAP;
        if (seq == 0 && !is_gap) {
            ++st->bad_seq;
            continue;
        }

        RecordView view;
        view.cls = cls;
        view.op = op;
        view.seq = seq;
        view.time_100ns = RdU64(rec + 16);
        view.pid = RdU32(rec + 24);
        view.tid = RdU32(rec + 28);
        view.session = RdU32(rec + 32);
        view.status = static_cast<int32_t>(RdU32(rec + 36));
        view.flags = flags;
        view.proc_create_time = RdU64(rec + 48);
        view.payload = payload;
        view.payload_len = plen;

        DecodedEvent ev;
        const DecodeStatus status = DecodeRecord(view, &ev);
        switch (status) {
        case DecodeStatus::kOk:
            break;
        case DecodeStatus::kNoDecoder:
        case DecodeStatus::kUnknownOp:
            ++st->unknown_records;
            break;
        case DecodeStatus::kMalformed:
            ++st->malformed_payloads;
            break;
        }
        st->truncated_strings += ev.string_cuts;
        st->odd_strings += ev.odd_strings;
        ++st->records;
        out->push_back(std::move(ev));
    }
    return true;
}

} // namespace pry::trace
