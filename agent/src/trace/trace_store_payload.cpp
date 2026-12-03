// agent/src/trace/trace_store_payload.cpp — payload blobs and per-path reconstruction (M5).
// See trace_store_payload.hpp for the contract.

#include "src/trace/trace_store_payload.hpp"

#include "src/trace/path_norm.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <utility>

namespace pry::trace {

namespace {

// ------------------------------------------------------------ SHA-256 ----

constexpr uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

inline uint32_t Rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

void Sha256Compress(uint32_t h[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t{block[4 * i]} << 24) | (uint32_t{block[4 * i + 1]} << 16) |
               (uint32_t{block[4 * i + 2]} << 8) | uint32_t{block[4 * i + 3]};
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = hh + S1 + ch + kSha256K[i] + w[i];
        const uint32_t S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

// ------------------------------------------------------------- helpers ----

bool IsLowerHex64(const std::string& s)
{
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

std::wstring BlobPath(const std::wstring& session_dir, const std::string& sha256_hex)
{
    return session_dir + L"\\blobs\\" + WideFromUtf8(sha256_hex);
}

struct PayloadRow {
    uint64_t seq = 0;
    uint64_t payload_id = 0;
    uint64_t offset = 0;
    uint64_t len = 0;
    std::string sha;
};

bool TableExists(sqlite3* db, const char* name)
{
    sqlite3_stmt* s = nullptr;
    bool found = false;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", -1, &s, nullptr) ==
        SQLITE_OK) {
        sqlite3_bind_text(s, 1, name, -1, SQLITE_STATIC);
        found = sqlite3_step(s) == SQLITE_ROW;
    }
    sqlite3_finalize(s);
    return found;
}

}  // namespace

std::string PayloadSha256Hex(const uint8_t* data, size_t len)
{
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    size_t off = 0;
    while (len - off >= 64) {
        Sha256Compress(h, data + off);
        off += 64;
    }
    uint8_t tail[128] = {};
    const size_t rest = len - off;
    if (rest) std::memcpy(tail, data + off, rest);
    tail[rest] = 0x80;
    const size_t padded = rest + 1 + 8 <= 64 ? 64 : 128;
    const uint64_t bits = static_cast<uint64_t>(len) * 8u;
    for (int i = 0; i < 8; ++i) {
        tail[padded - 1 - i] = static_cast<uint8_t>(bits >> (8 * i));
    }
    Sha256Compress(h, tail);
    if (padded == 128) Sha256Compress(h, tail + 64);

    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint32_t word : h) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            out.push_back(kHex[(word >> shift) & 0xF]);
        }
    }
    return out;
}

bool WriteBlob(const std::wstring& session_dir, const std::string& sha256_hex, const uint8_t* data, size_t len,
               bool* created, std::string* err)
{
    if (created) *created = false;
    if (!IsLowerHex64(sha256_hex)) {
        if (err) *err = "blob name is not a lowercase sha256";
        return false;
    }
    if (PayloadSha256Hex(data, len) != sha256_hex) {
        if (err) *err = "blob bytes do not match their sha256";
        return false;
    }
    std::error_code ec;
    const std::filesystem::path dir = std::filesystem::path(session_dir) / L"blobs";
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        if (err) *err = "create blobs directory: " + ec.message();
        return false;
    }
    const std::filesystem::path final_path = BlobPath(session_dir, sha256_hex);
    if (std::filesystem::exists(final_path, ec)) return true;   // dedupe

    const std::filesystem::path tmp = final_path.wstring() + L".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (err) *err = "open blob temp file";
            return false;
        }
        if (len) out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        out.flush();
        if (!out) {
            out.close();
            std::filesystem::remove(tmp, ec);
            if (err) *err = "write blob";
            return false;
        }
    }
    std::filesystem::rename(tmp, final_path, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        if (err) *err = "rename blob: " + ec.message();
        return false;
    }
    if (created) *created = true;
    return true;
}

bool ReadBlob(const std::wstring& session_dir, const std::string& sha256_hex, std::vector<uint8_t>* out)
{
    out->clear();
    if (!IsLowerHex64(sha256_hex)) return false;
    std::ifstream in(BlobPath(session_dir, sha256_hex), std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size < 0) return false;
    in.seekg(0, std::ios::beg);
    out->resize(static_cast<size_t>(size));
    if (size) in.read(reinterpret_cast<char*>(out->data()), size);
    return in.gcount() == size;
}

bool ReconstructFile(const Reader& reader, const std::wstring& session_dir, const std::string& path,
                     const ReconstructOptions& opts, ReconstructResult* out, std::string* err)
{
    *out = ReconstructResult{};
    out->max_bytes = opts.max_bytes == 0 ? kReconstructDefaultMaxBytes
                                         : std::min<uint64_t>(opts.max_bytes, kReconstructHardMaxBytes);
    sqlite3* db = reader.db();
    if (!db) {
        if (err) *err = "reader is not open";
        return false;
    }
    if (!TableExists(db, "payload_map")) return true;   // no payload was linked in this session

    std::vector<PayloadRow> rows;
    sqlite3_stmt* s = nullptr;
    if (sqlite3_prepare_v2(db,
                           "SELECT seq, payload_id, offset, len, sha FROM payload_map "
                           "WHERE path = ? COLLATE NOCASE ORDER BY seq",
                           -1, &s, nullptr) != SQLITE_OK) {
        if (err) *err = sqlite3_errmsg(db);
        sqlite3_finalize(s);
        return false;
    }
    sqlite3_bind_text(s, 1, path.data(), static_cast<int>(path.size()), SQLITE_TRANSIENT);
    int rc = SQLITE_ROW;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        PayloadRow r;
        r.seq = static_cast<uint64_t>(sqlite3_column_int64(s, 0));
        r.payload_id = static_cast<uint64_t>(sqlite3_column_int64(s, 1));
        r.offset = static_cast<uint64_t>(sqlite3_column_int64(s, 2));
        r.len = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
        const unsigned char* sha = sqlite3_column_text(s, 4);
        r.sha = sha ? reinterpret_cast<const char*>(sha) : std::string();
        rows.push_back(std::move(r));
    }
    if (rc != SQLITE_DONE) {
        if (err) *err = sqlite3_errmsg(db);
        sqlite3_finalize(s);
        return false;
    }
    sqlite3_finalize(s);
    if (rows.empty()) return true;

    out->found = true;
    out->writes = rows.size();
    uint64_t size = 0;
    std::vector<bool> valid(rows.size(), false);
    for (size_t i = 0; i < rows.size(); ++i) {
        const PayloadRow& r = rows[i];
        if (r.len > UINT64_MAX - r.offset) {
            ++out->invalid_rows;
            continue;
        }
        valid[i] = true;
        size = std::max<uint64_t>(size, r.offset + r.len);
    }
    out->size = size;
    out->size_capped = size > out->max_bytes;
    const uint64_t window = std::min<uint64_t>(size, out->max_bytes);

    std::vector<uint8_t> image(static_cast<size_t>(window), 0);
    std::vector<uint8_t> covered(static_cast<size_t>(window), 0);
    for (size_t i = 0; i < rows.size(); ++i) {
        if (!valid[i]) continue;
        const PayloadRow& r = rows[i];
        ReconstructSegment seg;
        seg.seq = r.seq;
        seg.offset = r.offset;
        seg.length = r.len;
        seg.sha256 = r.sha;
        std::vector<uint8_t> data;
        if (!ReadBlob(session_dir, r.sha, &data)) {
            seg.blob_missing = true;
            ++out->missing_blobs;
        } else {
            const uint64_t n = std::min<uint64_t>(data.size(), r.len);
            // later writes (higher seq) overwrite earlier bytes: rows are applied in seq order
            for (uint64_t k = 0; k < n; ++k) {
                const uint64_t pos = r.offset + k;
                if (pos >= window) break;
                image[static_cast<size_t>(pos)] = data[static_cast<size_t>(k)];
                covered[static_cast<size_t>(pos)] = 1;
            }
        }
        if (out->segments.size() < opts.max_segments) {
            out->segments.push_back(std::move(seg));
        } else {
            out->segments_truncated = true;
        }
    }

    // holes: uncovered runs inside the image
    for (uint64_t pos = 0; pos < window;) {
        if (covered[static_cast<size_t>(pos)]) {
            ++pos;
            continue;
        }
        uint64_t end = pos;
        while (end < window && !covered[static_cast<size_t>(end)]) ++end;
        if (out->holes.size() < kReconstructMaxHoles) {
            out->holes.push_back(ReconstructHole{pos, end - pos});
        } else {
            out->holes_truncated = true;
        }
        pos = end;
    }

    if (opts.include_bytes) out->bytes = std::move(image);
    const bool partial = !out->holes.empty() || out->holes_truncated || out->missing_blobs != 0 ||
                         out->size_capped || out->invalid_rows != 0;
    out->coverage = partial ? "partial" : "complete";
    return true;
}

}  // namespace pry::trace
