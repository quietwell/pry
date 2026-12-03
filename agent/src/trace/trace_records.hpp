// agent/src/trace/trace_records.hpp — TRACE_READ record framing (M2b, M2c).
//
// Pure: no driver, no SQLite, no gRPC. Framing is here: record sizes, the
// ring-wrap filler, the gap-free Seq rule. Each record is then decoded by the
// class decoder registered for its class (trace_decode.hpp, dec/*.cpp); records
// with no decoder, an unknown op or a damaged payload come back as fallback
// events, so every framed record yields one event (see ParseStats).
// Layout and op codes: comm/abi/trace.h. Hostile or damaged input never reads past
// the record it came from: sizes are validated first, string lengths are clamped
// to the payload, and every cut is counted.

#pragma once

#include "pry_abi.h"

#include "src/trace/trace_decode.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pry::trace {

struct ParseStats {
    uint64_t records = 0;            // events returned (decoded or fallback)
    uint64_t skipped_filler = 0;     // class 0 ring wrap filler (never returned by a real READ)
    uint64_t unknown_records = 0;    // no decoder for the class, or an op the decoder does not know (stored as fallback)
    uint64_t malformed_payloads = 0; // known op, damaged payload (stored as fallback)
    uint64_t malformed = 0;          // framing damage: impossible sizes, PayloadLen larger than the record
    uint64_t bad_seq = 0;            // non-gap record with Seq 0 (refused)
    uint64_t truncated_strings = 0;  // a string ran past the payload or the cap; clamped
    uint64_t odd_strings = 0;        // odd byte count in a UTF-16 string; last byte dropped
};

// Frames and decodes `count` records from `data` (the bytes after PRY_TRACE_READ_HDR).
// Returns false when the batch ends early on a record whose size is impossible;
// the events decoded before that point are kept in *out.
bool ParseTraceRecords(const uint8_t* data, size_t len, uint32_t count,
                       std::vector<DecodedEvent>* out, ParseStats* stats);

} // namespace pry::trace
