// agent/src/trace/trace_decode.hpp — class-decoder registry for TRACE_READ records (M2c).
//
// Each driver class (PRY_TRC_*) has at most one decoder. A decoder turns one
// record (header fields plus payload bytes) into a neutral DecodedEvent; the
// session manager routes the event (process table, self filter, store rows).
// Decoders live in agent/src/trace/dec/, one file per class, and register
// themselves with PRY_TRACE_REGISTER_DECODER. The build globs that directory, so
// a new class adds one file and no CMake or dispatch edit.
//
// Fallback: a record whose class has no decoder, whose op the decoder does not
// know, or whose payload is malformed is still returned as an event: cls/op are
// numeric ("cls<N>", "op<N>" in rows), flags carry kRecUnknown, and detail_json
// holds the payload as a hex preview (at most kFallbackPreviewBytes bytes). The
// record is counted in ParseStats and in the session counters, never dropped.
//
// Pure: no driver, no SQLite, no gRPC.

#pragma once

#include "pry_abi.h"

#include "src/trace/trace_types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pry::trace {

// Payload bytes of a fallback record shown in detail_json.
constexpr size_t kFallbackPreviewBytes = 256;

// Header fields of one record plus a view of its payload. `payload_len` is the
// PayloadLen accepted by the framing layer (clamped to the record body).
struct RecordView {
    uint16_t cls = 0;
    uint16_t op = 0;
    uint64_t seq = 0;                 // 0 only for the synthesized META gap
    uint64_t time_100ns = 0;
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint32_t session = 0;             // driver slot 1..4; 0 = global
    int32_t status = 0;
    uint32_t flags = 0;               // PRY_TRACE_RF_* (framing sets kRecTruncated when it clamped)
    uint64_t proc_create_time = 0;    // identity of pid
    const uint8_t* payload = nullptr;
    size_t payload_len = 0;
};

// Process-table effect of a record. kCreate and kAdopted upsert a processes row
// (the router fills reason and start_seq); kExit stamps the exit.
struct ProcUpdate {
    enum class Kind : uint8_t { kNone = 0, kCreate, kAdopted, kExit };
    Kind kind = Kind::kNone;
    ProcessRow row;                   // kCreate / kAdopted: image (DOS), cmdline, parent, integrity
    int32_t exit_status = 0;          // kExit
};

// META gap payload: records the driver dropped. Gap records are not stored as
// events; the router records them against the session.
struct GapInfo {
    bool present = false;
    uint64_t dropped_records = 0;
    uint64_t dropped_bytes = 0;
    uint64_t first_lost_seq = 0;
    uint64_t last_lost_seq = 0;
};

// Payload blob request. `wanted` is set by a decoder whose record names a captured
// payload (FILE write, M5): `id` is the driver's PayloadId and `offset` the write offset.
// The bytes arrive from PAYLOAD_READ, and the session manager links them to the event
// (events.payload_sha / payload_len, payload_map) once both sides are known.
struct PayloadRequest {
    bool wanted = false;
    std::string sha256;               // lowercase hex, "" until stored
    uint64_t len = 0;
    std::vector<uint8_t> bytes;       // raw bytes to store (filled by the drain pass)
    uint64_t id = 0;                  // driver PayloadId (0 = none)
    uint64_t offset = 0;              // write offset of the captured bytes
};

// Neutral event: what a class decoder (or the fallback) produces.
struct DecodedEvent {
    // Header, copied from the record.
    uint16_t cls = 0;
    uint16_t op = 0;
    uint64_t seq = 0;
    uint64_t time_100ns = 0;
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint32_t session = 0;
    int32_t status = 0;
    uint32_t flags = 0;               // header flags plus kRec* bits set while decoding
    uint64_t proc_create_time = 0;

    // Decoded content.
    std::string path;                 // UTF-8; NT paths normalised to DOS form by the decoder
    std::wstring path_w;              // the same path, wide (router path checks, enrichment)
    std::string path2;
    std::string detail_json;          // compact JSON object
    std::vector<uint8_t> preview;
    PayloadRequest payload;
    ProcUpdate proc;
    GapInfo gap;
    uint32_t string_cuts = 0;         // strings cut to their cap or to the payload
    uint32_t odd_strings = 0;         // odd UTF-16 byte counts (last byte dropped)

    // Routing hints set by the decoder.
    bool skip_under_root = false;     // the router drops the event when path_w is under the trace root

    // Fallback bookkeeping.
    bool unknown = false;             // stored by the fallback path
    bool malformed = false;           // the fallback reason was a damaged payload
};

// Result of a class decoder, and of the dispatcher.
enum class DecodeStatus : uint8_t {
    kOk = 0,
    kUnknownOp,       // the class has a decoder, the op is not one of its ops
    kMalformed,       // the payload is too short or otherwise damaged for this op
    kNoDecoder,       // dispatcher only: no decoder registered for the class
};

// A class decoder. Must not allocate beyond the event it fills, must not read past
// rec.payload + rec.payload_len, and must return kUnknownOp or kMalformed instead
// of guessing. Only the dispatcher calls it.
using ClassDecodeFn = DecodeStatus (*)(const RecordView& rec, DecodedEvent* out);

// Registers the decoder of `cls` (replaces an earlier one). Called from the static
// registrar below, so registration happens before main(). Storage is constant-
// initialised, so the order of static initialisation does not matter.
void RegisterClassDecoder(uint16_t cls, ClassDecodeFn fn);
ClassDecodeFn FindClassDecoder(uint16_t cls);

struct DecoderRegistrar {
    DecoderRegistrar(uint16_t cls, ClassDecodeFn fn) { RegisterClassDecoder(cls, fn); }
};

// Put one per decoder file, at file scope, e.g. PRY_TRACE_REGISTER_DECODER(PRY_TRC_PROC, DecodeProc);
// The registrar object is static, so the class is linked in only with its object file;
// the pry_trace_decode_tests linkage test fails when a decoder file is left out.
#define PRY_TRACE_REGISTER_DECODER(cls, fn) \
    static const ::pry::trace::DecoderRegistrar pry_trace_dec_registrar_##fn((cls), &(fn))

// Decodes one record. Always fills `out` (header fields included) and always
// returns an event: the class decoder's output on kOk, the fallback otherwise.
// The return value is the reason for the fallback (kOk = no fallback).
DecodeStatus DecodeRecord(const RecordView& rec, DecodedEvent* out);

// Builds the fallback event for `rec` (header fields, hex preview, kRecUnknown).
// `reason` is a short token written to detail_json: "no_decoder", "unknown_op"
// or "malformed".
void FillFallbackEvent(const RecordView& rec, const char* reason, DecodedEvent* out);

// Appends a field to a compact JSON object produced by the decoders ("{...}").
// `value_json` must already be valid JSON. Used by the router, which knows
// session state the decoders do not (e.g. parent_known).
std::string JsonWithField(const std::string& object, const std::string& key, const std::string& value_json);

// Compact JSON string literal (quotes and escapes; control characters as \u00XX).
std::string JsonQuote(std::string_view utf8);
// "0x" + lowercase hex, for addresses in detail_json.
std::string HexU64(uint64_t value);

} // namespace pry::trace
