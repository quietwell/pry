// agent/src/trace/trace_store_payload.hpp — payload blobs and per-path reconstruction (proc_trace M5).
//
// Blobs: <session dir>\blobs\<sha256 lowercase hex>, content addressed. Two writes of the same
// bytes store one file (dedupe). Writes go through a temp file and a rename, so a reader never sees
// a partial blob. The Payload RPC (services_trace.cpp) reads the same files.
//
// Reconstruction: payload_map rows (seq, payload_id, path, offset, len, sha) for one path are
// stitched in seq order into a byte image of the file. A later write overwrites an earlier one where
// they overlap. Bytes no captured write covers are reported as holes; a missing blob is a hole and is
// counted. The image is limited to max_bytes (default 1 MiB, hard cap 16 MiB); size is always the
// highest end offset seen, so a capped image says so.
//
// Pure file and SQLite code: no gRPC, no driver. SHA-256 is implemented here (no extra link deps).

#pragma once

#include "src/trace/trace_store.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pry::trace {

// Lowercase hex SHA-256 of a buffer.
std::string PayloadSha256Hex(const uint8_t* data, size_t len);

// Stores one blob under <session_dir>\blobs. *created = true when this call wrote the file,
// false when an identical blob was already there (dedupe). False with err on I/O failure.
bool WriteBlob(const std::wstring& session_dir, const std::string& sha256_hex, const uint8_t* data, size_t len,
               bool* created, std::string* err);

// Reads a whole blob into *out. False when it is absent or unreadable.
bool ReadBlob(const std::wstring& session_dir, const std::string& sha256_hex, std::vector<uint8_t>* out);

constexpr uint64_t kReconstructDefaultMaxBytes = 1024ull * 1024ull;
constexpr uint64_t kReconstructHardMaxBytes = 16ull * 1024ull * 1024ull;
constexpr uint32_t kReconstructDefaultMaxSegments = 4096;
constexpr size_t kReconstructMaxHoles = 4096;

struct ReconstructOptions {
    uint64_t max_bytes = kReconstructDefaultMaxBytes;     // 0 = default; clamped to the hard cap
    uint32_t max_segments = kReconstructDefaultMaxSegments;
    bool include_bytes = true;                            // false: segments and holes only
};

struct ReconstructSegment {
    uint64_t seq = 0;
    uint64_t offset = 0;
    uint64_t length = 0;          // captured bytes of that write
    std::string sha256;
    bool blob_missing = false;
};

struct ReconstructHole {
    uint64_t offset = 0;
    uint64_t length = 0;
};

struct ReconstructResult {
    bool found = false;                     // at least one payload_map row names the path
    uint64_t writes = 0;                    // rows for the path
    uint64_t size = 0;                      // highest end offset over all rows (not capped)
    bool size_capped = false;               // size > max_bytes: bytes cover only the first max_bytes
    uint64_t max_bytes = 0;                 // the effective image limit
    std::vector<uint8_t> bytes;             // image of [0, min(size, max_bytes)) when include_bytes
    std::vector<ReconstructSegment> segments;   // seq order
    bool segments_truncated = false;
    std::vector<ReconstructHole> holes;     // uncovered ranges inside the image (at most kReconstructMaxHoles)
    bool holes_truncated = false;
    uint64_t missing_blobs = 0;
    uint64_t invalid_rows = 0;              // rows whose offset + length overflows (skipped)
    std::string coverage = "complete";      // complete | partial
};

// Reads payload_map for `path` (case-insensitive, the DOS path the decoder stores) from `reader` and
// stitches the blobs of `session_dir`. found = false (no error) when the table is absent (no payload
// was ever linked in this session) or the path has no rows. False with err on a database error.
bool ReconstructFile(const Reader& reader, const std::wstring& session_dir, const std::string& path,
                     const ReconstructOptions& opts, ReconstructResult* out, std::string* err);

}  // namespace pry::trace
