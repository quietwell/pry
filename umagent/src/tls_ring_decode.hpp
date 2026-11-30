#pragma once

// umagent/src/tls_ring_decode.hpp — decoding of the TLS capture ring
// (layout in comm/tlscap_abi.h). Header-only and free of Win32 calls so the
// same code runs over a ReadProcessMemory snapshot (tls_inject.cpp) and over
// a local buffer in the agent unit tests (agent/tests/unit_tests.cpp).
//
// Cursor semantics: `since` is a slot index. Record i carries seq == i + 1.
// A reader returns committed records in order and stops at the first slot
// whose seq is still 0 (reserved but not yet published). `next_index` is
// the cursor to pass back as since_seq; it never skips an unpublished slot.

#include "tlscap_abi.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace um::tls {

struct RingHeaderView {
    uint32_t magic = 0;
    uint32_t version = 0;
    uint32_t header_size = 0;
    uint32_t record_stride = 0;
    uint32_t capacity = 0;
    uint32_t cap_bytes = 0;
    uint64_t write_index = 0;
    uint64_t dropped = 0;
};

struct DecodedRecord {
    uint64_t index = 0;   // slot index; seq == index + 1
    uint64_t seq = 0;
    uint32_t tid = 0;
    uint32_t direction = 0;   // PRY_TLSCAP_DIR_*
    uint32_t byte_len = 0;    // original plaintext length
    uint32_t flags = 0;       // PRY_TLSCAP_FLAG_*
    uint32_t pack = 0;        // PRY_TLSCAP_PACK_*
    std::vector<uint8_t> captured;   // min(byte_len, cap_bytes) bytes

    bool truncated() const { return (flags & PRY_TLSCAP_FLAG_TRUNCATED) != 0; }
};

// Byte offset of the inline payload within a record slot.
constexpr size_t kRecPayloadOff = offsetof(PryTlscapRecord, payload);
constexpr size_t kRingHeaderBytes = sizeof(PryTlscapRingHeader);

inline uint64_t align8(uint64_t v) { return (v + 7u) & ~uint64_t(7u); }

// Parses and validates a ring header from `len` bytes at `bytes`.
inline bool parse_ring_header(const uint8_t* bytes, size_t len, RingHeaderView* out,
                              std::string* err)
{
    if (len < kRingHeaderBytes) {
        if (err) *err = "ring header truncated";
        return false;
    }
    PryTlscapRingHeader raw;
    std::memcpy(&raw, bytes, sizeof(raw));
    if (raw.magic != PRY_TLSCAP_RING_MAGIC) {
        if (err) *err = "ring magic mismatch";
        return false;
    }
    if (raw.version != PRY_TLSCAP_VERSION) {
        if (err) *err = "ring version mismatch";
        return false;
    }
    if (raw.cap_bytes == 0 || raw.capacity == 0 || raw.capacity > (1u << 20)) {
        if (err) *err = "ring geometry invalid";
        return false;
    }
    if (raw.header_size < kRingHeaderBytes ||
        raw.record_stride < kRecPayloadOff + raw.cap_bytes) {
        if (err) *err = "ring stride/header size invalid";
        return false;
    }
    out->magic = raw.magic;
    out->version = raw.version;
    out->header_size = raw.header_size;
    out->record_stride = raw.record_stride;
    out->capacity = raw.capacity;
    out->cap_bytes = raw.cap_bytes;
    out->write_index = raw.write_index;
    out->dropped = raw.dropped;
    return true;
}

// Number of committed-or-reserved slots a reader may look at.
inline uint64_t ring_count(const RingHeaderView& h)
{
    return h.write_index < h.capacity ? h.write_index : h.capacity;
}

// Decodes up to `n_slots` records starting at slot `first_index`. `block`
// holds those slots back to back, `record_stride` bytes apart, starting at
// the first slot. Stops early at the first unpublished slot (seq == 0).
// On success `*next_index` is the first slot not consumed.
inline bool decode_record_block(const uint8_t* block, size_t block_len,
                                const RingHeaderView& h, uint64_t first_index,
                                uint64_t n_slots, std::vector<DecodedRecord>* out,
                                uint64_t* next_index, std::string* err)
{
    uint64_t next = first_index;
    for (uint64_t i = 0; i < n_slots; ++i) {
        const uint64_t off = i * uint64_t(h.record_stride);
        if (off + kRecPayloadOff > block_len) {
            if (err) *err = "record block truncated";
            return false;
        }
        const uint8_t* rec = block + off;
        uint64_t seq = 0;
        std::memcpy(&seq, rec + offsetof(PryTlscapRecord, seq), sizeof(seq));
        if (seq == 0) {
            break;   // reserved, not yet published: retry from here next poll
        }
        const uint64_t index = first_index + i;
        if (seq != index + 1) {
            // Slot holds a record for a different reservation; not ours.
            next = index + 1;
            continue;
        }

        DecodedRecord d;
        d.index = index;
        d.seq = seq;
        std::memcpy(&d.tid, rec + offsetof(PryTlscapRecord, tid), sizeof(uint32_t));
        std::memcpy(&d.direction, rec + offsetof(PryTlscapRecord, direction), sizeof(uint32_t));
        std::memcpy(&d.byte_len, rec + offsetof(PryTlscapRecord, byte_len), sizeof(uint32_t));
        std::memcpy(&d.flags, rec + offsetof(PryTlscapRecord, flags), sizeof(uint32_t));
        std::memcpy(&d.pack, rec + offsetof(PryTlscapRecord, pack), sizeof(uint32_t));

        const uint64_t n = d.byte_len < h.cap_bytes ? d.byte_len : h.cap_bytes;
        if (off + kRecPayloadOff + n > block_len) {
            if (err) *err = "record payload truncated";
            return false;
        }
        d.captured.assign(rec + kRecPayloadOff, rec + kRecPayloadOff + n);
        out->push_back(std::move(d));
        next = index + 1;
    }
    *next_index = next;
    return true;
}

// Decodes a whole ring held in a local buffer (header at offset 0).
// Reads records from `since` up to `limit` (0 = no limit). `dropped` and
// `count` are copied from the header for the caller's bookkeeping.
struct RingDecodeResult {
    uint64_t next_index = 0;
    uint64_t count = 0;
    uint64_t dropped = 0;
};

inline bool decode_ring(const uint8_t* base, size_t len, uint64_t since, uint32_t limit,
                        std::vector<DecodedRecord>* out, RingDecodeResult* res,
                        std::string* err)
{
    RingHeaderView h;
    if (!parse_ring_header(base, len, &h, err)) return false;

    const uint64_t count = ring_count(h);
    res->count = count;
    res->dropped = h.dropped;
    res->next_index = since;
    if (since >= count) return true;

    uint64_t n = count - since;
    if (limit && n > limit) n = limit;

    const uint64_t start = h.header_size + since * uint64_t(h.record_stride);
    const uint64_t need = n * uint64_t(h.record_stride);
    if (start + need > len) {
        if (err) *err = "ring buffer shorter than its header claims";
        return false;
    }
    return decode_record_block(base + start, static_cast<size_t>(need), h, since, n, out,
                               &res->next_index, err);
}

}  // namespace um::tls
