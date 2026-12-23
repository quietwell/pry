// agent/src/scan/scan_service.cpp
//
// v16 (Memory scanner wave 1): on-target typed scanner implementation.
//
// See scan_service.hpp for the architecture + plan references. This
// translation unit is compiled into the agent and (via link) the
// umagent; the two processes bring their own MemReadFn.
//
// Status: full implementation of Create/Refine/Undo/Fetch/Cancel/
// Destroy/List/Status + first-scan match loop + next_scan refine
// + undo stack + disk spill (write to <scan_dir>/<view>/<scan_id>/
// raw.bin when snapshot > SCAN_RAM_BUDGET) + orphan GC thread.
// Phase C–J scope in one TU.
//
// SCAFFOLDING NOTE: StatusResponse.scan_service_version is currently
// 0 for both agents (services_agent.cpp / um_services.cpp). The
// orchestrator keeps using the v15 fallback until those are flipped
// to 1 after build-verification. Flipping is a one-line edit — the
// code here handles real traffic the moment it fires.

#include "scan_service.hpp"

#include "disk_spill.hpp"
#include "scan_ids.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <mutex>
#include <numeric>  // std::iota (review M6)
#include <optional>
#include <random>
#include <sstream>

#include <windows.h>

namespace pry::scan {

namespace {

std::uint64_t NowMs()
{
    using namespace std::chrono;
    return (std::uint64_t)duration_cast<milliseconds>(
        system_clock::now().time_since_epoch()).count();
}

// ---------------- typed probe + refine helpers -------------------------

template <typename T>
bool EqNumeric(const std::uint8_t* buf, const std::uint8_t* needle)
{
    T a, b;
    std::memcpy(&a, buf, sizeof(T));
    std::memcpy(&b, needle, sizeof(T));
    return a == b;
}

template <typename T>
bool LtNumeric(const std::uint8_t* buf, const std::uint8_t* needle)
{
    T a, b;
    std::memcpy(&a, buf, sizeof(T));
    std::memcpy(&b, needle, sizeof(T));
    return a < b;
}

template <typename T>
bool GtNumeric(const std::uint8_t* buf, const std::uint8_t* needle)
{
    T a, b;
    std::memcpy(&a, buf, sizeof(T));
    std::memcpy(&b, needle, sizeof(T));
    return a > b;
}

template <typename T>
bool BetweenNumeric(const std::uint8_t* buf, const std::uint8_t* lo,
                    const std::uint8_t* hi)
{
    T a, l, h;
    std::memcpy(&a, buf, sizeof(T));
    std::memcpy(&l, lo, sizeof(T));
    std::memcpy(&h, hi, sizeof(T));
    if (l > h) std::swap(l, h);
    return a >= l && a <= h;
}

bool EqFloat(const std::uint8_t* buf, const std::uint8_t* needle,
             double tol)
{
    float a, b;
    std::memcpy(&a, buf, 4);
    std::memcpy(&b, needle, 4);
    return std::abs((double)a - (double)b) <= tol;
}

bool EqDouble(const std::uint8_t* buf, const std::uint8_t* needle,
              double tol)
{
    double a, b;
    std::memcpy(&a, buf, 8);
    std::memcpy(&b, needle, 8);
    return std::abs(a - b) <= tol;
}

bool EqBytes(const std::uint8_t* buf, const std::uint8_t* needle,
             std::size_t n)
{
    return std::memcmp(buf, needle, n) == 0;
}

double TolFromBits(std::uint64_t bits, const std::string& value_type)
{
    if (value_type == "float") {
        float f;
        std::uint32_t low = (std::uint32_t)(bits & 0xffffffffULL);
        std::memcpy(&f, &low, 4);
        return (double)f;
    }
    if (value_type == "double") {
        double d;
        std::memcpy(&d, &bits, 8);
        return d;
    }
    return 0.0;
}

// ---------------- request operands --------------------------------------

constexpr std::size_t MAX_STRING_BYTES = 32;  // proto: values are max 32 bytes

bool IsStringType(const std::string& value_type)
{
    return value_type == "string" || value_type == "utf16";
}

// The probes and refine predicates read ``width`` bytes of every operand
// their op uses: a shorter one is read past its end, an empty one through a
// null pointer. Returns why to refuse the request, or "".
std::string CheckOperands(const std::string& value_type, const std::string& op,
                          std::size_t width, std::size_t value_size,
                          std::size_t value_hi_size, std::size_t delta_size)
{
    auto bad = [&](const char* name, std::size_t got) {
        return std::string("bad_operand: ") + name + " must be " +
               std::to_string(width) + " bytes for this " + value_type +
               " scan, got " + std::to_string(got);
    };
    if ((op == "eq" || op == "lt" || op == "gt" || op == "between") &&
            value_size != width)
        return bad("value", value_size);
    if (op == "between" && value_hi_size != width)
        return bad("value_hi", value_hi_size);
    if ((op == "increased_by" || op == "decreased_by") && delta_size != width)
        return bad("delta", delta_size);
    return {};
}

// Returns a predicate over (buf, off) that evaluates the first-scan op.
// The returned closure captures value_le/value_hi_le by reference, so the
// caller keeps them alive for the duration of the scan.
using InnerProbe = std::function<bool(const std::uint8_t*)>;

InnerProbe BuildFirstScanProbe(const std::string& value_type,
                                const std::string& op,
                                const std::vector<std::uint8_t>& value_le,
                                const std::vector<std::uint8_t>& value_hi_le,
                                std::uint64_t tolerance_bits,
                                std::string* err)
{
    auto fail = [&](const char* m) -> InnerProbe {
        if (err) *err = m;
        return {};
    };
    if (op == "unknown") {
        return [](const std::uint8_t*) { return true; };
    }
    if (value_type == "string" || value_type == "utf16") {
        if (op != "eq") return fail("string op must be eq");
        auto needle = value_le;  // captured
        auto n = needle.size();
        return [needle = std::move(needle), n](const std::uint8_t* p) {
            return std::memcmp(p, needle.data(), n) == 0;
        };
    }
    auto needle = value_le;
    auto needle_hi = value_hi_le;
    double tol = TolFromBits(tolerance_bits, value_type);
    const bool is_float = (value_type == "float");
    const bool is_double = (value_type == "double");

    if (op == "eq") {
        if (is_float) return [n = std::move(needle), tol](const std::uint8_t* p) {
            return EqFloat(p, n.data(), tol);
        };
        if (is_double) return [n = std::move(needle), tol](const std::uint8_t* p) {
            return EqDouble(p, n.data(), tol);
        };
        auto sz = needle.size();
        return [n = std::move(needle), sz](const std::uint8_t* p) {
            return std::memcmp(p, n.data(), sz) == 0;
        };
    }

#define CMP_BRANCH(FUNC)                                                    \
    do {                                                                    \
        if (value_type == "int8")   return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::int8_t>(p, n.data()); };   \
        if (value_type == "uint8")  return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::uint8_t>(p, n.data()); };  \
        if (value_type == "int16")  return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::int16_t>(p, n.data()); };  \
        if (value_type == "uint16") return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::uint16_t>(p, n.data()); }; \
        if (value_type == "int32")  return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::int32_t>(p, n.data()); };  \
        if (value_type == "uint32") return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::uint32_t>(p, n.data()); }; \
        if (value_type == "int64")  return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::int64_t>(p, n.data()); };  \
        if (value_type == "uint64") return [n = std::move(needle)](const std::uint8_t* p) { return FUNC<std::uint64_t>(p, n.data()); }; \
        if (value_type == "float")  return [n = std::move(needle)](const std::uint8_t* p) { float a, b; std::memcpy(&a, p, 4); std::memcpy(&b, n.data(), 4); return FUNC<float>((const std::uint8_t*)&a, (const std::uint8_t*)&b); }; \
        if (value_type == "double") return [n = std::move(needle)](const std::uint8_t* p) { double a, b; std::memcpy(&a, p, 8); std::memcpy(&b, n.data(), 8); return FUNC<double>((const std::uint8_t*)&a, (const std::uint8_t*)&b); }; \
        return fail("unsupported value_type for cmp");                       \
    } while (0)

    if (op == "lt") { CMP_BRANCH(LtNumeric); }
    if (op == "gt") { CMP_BRANCH(GtNumeric); }
    if (op == "between") {
        auto nhi = needle_hi;
        if (value_type == "int32") return [n = std::move(needle), nhi = std::move(nhi)](const std::uint8_t* p) { return BetweenNumeric<std::int32_t>(p, n.data(), nhi.data()); };
        if (value_type == "uint32") return [n = std::move(needle), nhi = std::move(nhi)](const std::uint8_t* p) { return BetweenNumeric<std::uint32_t>(p, n.data(), nhi.data()); };
        if (value_type == "int64") return [n = std::move(needle), nhi = std::move(nhi)](const std::uint8_t* p) { return BetweenNumeric<std::int64_t>(p, n.data(), nhi.data()); };
        if (value_type == "uint64") return [n = std::move(needle), nhi = std::move(nhi)](const std::uint8_t* p) { return BetweenNumeric<std::uint64_t>(p, n.data(), nhi.data()); };
        if (value_type == "float") return [n = std::move(needle), nhi = std::move(nhi)](const std::uint8_t* p) { return BetweenNumeric<float>(p, n.data(), nhi.data()); };
        if (value_type == "double") return [n = std::move(needle), nhi = std::move(nhi)](const std::uint8_t* p) { return BetweenNumeric<double>(p, n.data(), nhi.data()); };
        return fail("unsupported value_type for between");
    }
#undef CMP_BRANCH
    return fail("unsupported first-scan op");
}

// --------------------------- disk spill helpers ------------------------
//
// Wave 2 (v17): WriteRawToDisk moved to disk_spill.hpp so
// pointer_map_service.cpp shares the same atomic-rename discipline.
// This TU just uses the header-inlined version.

}  // namespace

// ------------------------- WidthOf / DefaultScanRoot --------------------

std::uint32_t WidthOf(const std::string& value_type,
                      std::size_t value_le_size)
{
    if (value_type == "int8" || value_type == "uint8") return 1;
    if (value_type == "int16" || value_type == "uint16") return 2;
    if (value_type == "int32" || value_type == "uint32" ||
        value_type == "float") return 4;
    if (value_type == "int64" || value_type == "uint64" ||
        value_type == "double") return 8;
    if (value_type == "string" || value_type == "utf16")
        return (std::uint32_t)value_le_size;
    return 0;
}

std::filesystem::path DefaultScanRoot()
{
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (!n || n == MAX_PATH) {
        // fall back to %SystemRoot%\Temp
        wchar_t sr[MAX_PATH]{};
        DWORD got = GetEnvironmentVariableW(L"SystemRoot", sr, MAX_PATH);
        auto base = (got && got < MAX_PATH)
            ? std::filesystem::path(sr) / L"Temp"
            : std::filesystem::path(L"C:\\Windows\\Temp");
        return base / L"pry-scans";
    }
    return std::filesystem::path(buf).parent_path() / L"scans";
}

// ------------------------- ScanRegistry ---------------------------------

ScanRegistry::ScanRegistry() = default;

ScanRegistry::~ScanRegistry()
{
    StopGc();
}

void ScanRegistry::StopGc()
{
    gc_stop_.store(true);
    gc_cv_.notify_all();
    if (gc_thread_.joinable()) gc_thread_.join();
}

void ScanRegistry::Configure(std::filesystem::path scan_root,
                              std::string view,
                              MemReadFn reader)
{
    std::lock_guard<std::mutex> lk(m_);
    scan_root_ = std::move(scan_root);
    view_ = std::move(view);
    reader_ = std::move(reader);
    if (!gc_thread_.joinable()) {
        gc_thread_ = std::thread([this] { this->GcLoop(); });
    }
}

std::shared_ptr<ScanEntry> ScanRegistry::Create(
    const pry::ScanCreateRequest& req, std::string& err)
{
    if (req.scan_id().empty()) {
        err = "scan_id empty";
        return nullptr;
    }
    // The id becomes a directory under scan_root_/view_ and Destroy
    // remove_all()s it as SYSTEM: no separators, dots, drive letters or
    // absolute paths (path / "C:\\x" REPLACES the whole path).
    if (!ValidId(req.scan_id())) {
        err = "invalid scan_id: must match [A-Za-z0-9_-]{1,64}";
        return nullptr;
    }
    auto e = std::make_shared<ScanEntry>();
    e->scan_id = req.scan_id();
    e->owner_client_id = req.owner_client_id();
    e->pid = req.pid();
    e->space = req.space();
    e->value_type = req.value_type();
    e->endian = req.endian().empty() ? "le" : req.endian();
    e->encoding = req.encoding();
    e->align = std::max<std::uint32_t>(1, req.align());
    e->op = req.op();
    e->value_le.assign(req.value_le().begin(), req.value_le().end());
    e->value_hi_le.assign(req.value_hi_le().begin(), req.value_hi_le().end());
    e->tolerance_bits = req.tolerance_bits();
    e->max_results = req.max_results() ? req.max_results() : 4096;
    e->width = WidthOf(e->value_type, e->value_le.size());
    // A string value sets the width itself, so it is bounded here.
    if (IsStringType(e->value_type) &&
            (e->value_le.empty() || e->value_le.size() > MAX_STRING_BYTES)) {
        err = "bad_operand: value must be 1.." +
              std::to_string(MAX_STRING_BYTES) + " bytes for a " +
              e->value_type + " scan, got " +
              std::to_string(e->value_le.size());
        return nullptr;
    }
    if (!e->width) {
        err = "value_scan: unknown value_type";
        return nullptr;
    }
    // Create has no delta: its probe builder refuses the delta ops.
    err = CheckOperands(e->value_type, e->op, e->width, e->value_le.size(),
                        e->value_hi_le.size(), e->width);
    if (!err.empty()) return nullptr;
    e->spans.reserve(req.spans_size());
    std::uint64_t total = 0;
    for (const auto& s : req.spans()) {
        // Ending exactly at 2^64 is fine; past it the range wraps.
        if (s.va() && s.size() > 0 - s.va()) {
            err = "bad_span: va + size wraps the address space";
            return nullptr;
        }
        e->spans.emplace_back(s.va(), s.size());
        total += s.size();
    }
    e->progress.bytes_total = total;
    e->created_ts_ms = e->touched_ts_ms = NowMs();
    e->view = view_;
    e->spill_dir = scan_root_ / view_ / e->scan_id;

    {
        std::lock_guard<std::mutex> lk(m_);
        if (scans_.find(e->scan_id) != scans_.end()) {
            err = "scan_id already exists";
            return nullptr;
        }
        if (scans_.size() >= SCAN_COUNT_PER_MACHINE) {
            err = "per-machine scan cap reached";
            return nullptr;
        }
        scans_[e->scan_id] = e;
    }

    // Launch the first-scan match loop on a detached worker. The entry
    // carries its own cancel atomic; destruction blocks until the thread
    // observes it.
    std::weak_ptr<ScanEntry> weak_e = e;
    MemReadFn reader = reader_;
    std::thread([weak_e, reader] {
        if (auto s = weak_e.lock()) {
            // An exception leaving this thread ends the process, and the
            // request sizes the hit vectors: fail the scan instead.
            try {
                RunFirstScan(s, reader);
            } catch (const std::exception& ex) {
                std::lock_guard<std::mutex> elk(s->m);
                // Free the memory; never leave vas and raw uneven.
                std::vector<std::uint64_t>().swap(s->vas);
                std::vector<std::uint8_t>().swap(s->raw);
                s->progress.hits_so_far = 0;
                s->error = std::string("first scan aborted: ") + ex.what();
                s->status = ScanStatus::Error;
                s->touched_ts_ms = NowMs();
            }
        }
    }).detach();
    return e;
}

std::shared_ptr<ScanEntry> ScanRegistry::Lookup(const std::string& scan_id) const
{
    std::lock_guard<std::mutex> lk(m_);
    auto it = scans_.find(scan_id);
    if (it == scans_.end()) return nullptr;
    return it->second;
}

bool ScanRegistry::Destroy(const std::string& scan_id,
                            std::uint64_t* ram_freed,
                            std::uint64_t* disk_freed)
{
    std::shared_ptr<ScanEntry> e;
    std::filesystem::path root;
    {
        std::lock_guard<std::mutex> lk(m_);
        root = scan_root_ / view_;
        auto it = scans_.find(scan_id);
        if (it == scans_.end()) return false;
        e = it->second;
        if (e->status == ScanStatus::Running) {
            // signal cancel; caller may retry Destroy after Cancel
            e->cancel.store(true);
            return false;
        }
        scans_.erase(it);
    }
    std::uint64_t ram = e->vas.size() * sizeof(std::uint64_t) + e->raw.size();
    for (const auto& f : e->undo) ram += f.vas.size() * sizeof(std::uint64_t) + f.raw.size();
    std::uint64_t disk = e->disk_bytes;
    std::error_code ec;
    // Only ever delete inside this registry's own spill root.
    if (std::filesystem::exists(e->spill_dir, ec))
        RemoveAllUnder(root, e->spill_dir, ec);
    if (ram_freed) *ram_freed = ram;
    if (disk_freed) *disk_freed = disk;
    return true;
}

std::vector<std::shared_ptr<ScanEntry>> ScanRegistry::Snapshot() const
{
    std::lock_guard<std::mutex> lk(m_);
    std::vector<std::shared_ptr<ScanEntry>> out;
    out.reserve(scans_.size());
    for (const auto& kv : scans_) out.push_back(kv.second);
    return out;
}

std::uint64_t ScanRegistry::TotalDiskBytes() const
{
    std::lock_guard<std::mutex> lk(m_);
    std::uint64_t sum = 0;
    for (const auto& kv : scans_) sum += kv.second->disk_bytes;
    return sum;
}

void ScanRegistry::Cancel(const std::shared_ptr<ScanEntry>& e)
{
    e->cancel.store(true);
}

void ScanRegistry::GcLoop()
{
    // Sleep 10 min, then nuke scans whose touched_ts_ms is >24 h old.
    while (!gc_stop_.load()) {
        std::unique_lock<std::mutex> lk(gc_m_);
        gc_cv_.wait_for(lk, std::chrono::minutes(10),
                        [&] { return gc_stop_.load(); });
        if (gc_stop_.load()) break;
        auto now = NowMs();
        std::vector<std::string> to_drop;
        {
            std::lock_guard<std::mutex> rlk(m_);
            for (const auto& kv : scans_) {
                if (kv.second->status == ScanStatus::Running) continue;
                auto age_ms = now - kv.second->touched_ts_ms;
                if (age_ms > 24ULL * 60 * 60 * 1000) {
                    to_drop.push_back(kv.first);
                }
            }
        }
        for (const auto& sid : to_drop) {
            std::uint64_t ram{}, disk{};
            Destroy(sid, &ram, &disk);
        }
    }
}

// ------------------------- RunFirstScan ---------------------------------

void RunFirstScan(std::shared_ptr<ScanEntry> e, const MemReadFn& reader)
{
    // Review H2: don't hold ``e->m`` across the whole scan. Scanning a
    // 64 MiB span blocks Status / Fetch / Cancel pollers for seconds
    // at a time. We build hits into local vectors, take a short lock
    // per chunk to merge them into the entry, and let other RPCs
    // interleave between chunks.
    std::string err;
    auto probe = BuildFirstScanProbe(
        e->value_type, e->op, e->value_le, e->value_hi_le,
        e->tolerance_bits, &err);
    if (!probe) {
        std::lock_guard<std::mutex> elk(e->m);
        e->status = ScanStatus::Error;
        e->error = err.empty() ? "probe build failed" : err;
        e->touched_ts_ms = NowMs();
        return;
    }

    constexpr std::size_t CHUNK = 0x100000;  // 1 MiB
    constexpr std::size_t PAGE = 0x1000;     // smallest read around a hole
    const std::uint32_t align = std::max<std::uint32_t>(1, e->align);
    const std::uint32_t width = e->width;
    const std::uint32_t overlap = width > 1 ? (width - 1) : 0;
    const std::uint64_t max_results = e->max_results;

    // One chunk plus the bytes carried over from the previous read.
    std::vector<std::uint8_t> buf(CHUNK + overlap);

    // Local accumulators merged into the entry per-chunk.
    std::vector<std::uint64_t> local_vas;
    std::vector<std::uint8_t>  local_raw;
    std::uint64_t cur_hit_count = 0;
    std::uint64_t cur_chunks_read = 0;
    std::uint64_t cur_chunks_skipped = 0;
    std::uint64_t cur_bytes_scanned = 0;
    bool spilled_once = false;  // review H3: spill once, not per hit
    bool capped = false;        // max_results left memory or matches over

    auto flush_chunk = [&](bool mark_spill_this_pass) {
        std::lock_guard<std::mutex> elk(e->m);
        if (!local_vas.empty()) {
            e->vas.insert(e->vas.end(), local_vas.begin(), local_vas.end());
            e->raw.insert(e->raw.end(), local_raw.begin(), local_raw.end());
            local_vas.clear();
            local_raw.clear();
        }
        e->progress.chunks_read     = cur_chunks_read;
        e->progress.chunks_skipped  = cur_chunks_skipped;
        e->progress.bytes_scanned   = cur_bytes_scanned;
        e->progress.hits_so_far     = e->vas.size();
        if (mark_spill_this_pass && !e->spilled) {
            // First crossing of SCAN_RAM_BUDGET — snapshot to disk
            // once and mark the entry spilled. Subsequent appends go
            // straight into the in-memory vectors; the final
            // post-scan flush writes the full file.
            WriteRawToDisk(e->spill_dir, e->vas, e->raw, 0);
            e->disk_bytes = e->vas.size() * sizeof(std::uint64_t)
                           + e->raw.size();
            e->spilled = true;
        }
    };

    auto bail_cancelled = [&] {
        std::lock_guard<std::mutex> elk(e->m);
        e->status = ScanStatus::Cancelled;
        e->touched_ts_ms = NowMs();
    };

    for (const auto& [sstart, ssize] : e->spans) {
        if (e->cancel.load()) { bail_cancelled(); return; }
        // Positions are offsets from the span start: alignment is relative
        // to it, and with len clamped at 2^64, sstart + pos cannot wrap.
        const std::uint64_t len =
            (sstart && ssize > 0 - sstart) ? 0 - sstart : ssize;
        std::uint64_t pos = 0;     // next byte to read
        std::size_t carry = 0;     // readable bytes kept from just below pos
        std::size_t want = CHUNK;  // shrinks at a hole, grows back after it
        while (pos < len) {
            if (e->cancel.load()) { bail_cancelled(); return; }
            if (cur_hit_count >= max_results) {
                // Capped only if a candidate is still unexamined.
                std::uint64_t next = pos - carry;
                next += (align - next % align) % align;
                if (next <= len && len - next >= width) { capped = true; break; }
            }
            const std::uint64_t va = sstart + pos;
            const std::size_t to_page = PAGE - (std::size_t)(va % PAGE);
            std::size_t n = (std::size_t)std::min<std::uint64_t>(want, len - pos);
            // A one-page read never crosses into the next page; a larger one
            // ends on a page boundary.
            if (want == PAGE) n = std::min(n, to_page);
            else if (n < len - pos) n -= (std::size_t)((va + n) % PAGE);
            std::size_t got = 0;
            bool ok = reader ? reader(e->pid, va, buf.data() + carry, n, e->space, &got)
                              : false;
            if (!ok || got == 0) {
                // The readers are all-or-nothing: one unreadable page fails
                // the whole read. Halve until that page is isolated, then
                // skip only that one.
                if (n > to_page) {
                    want = std::max<std::size_t>(PAGE, (n / 2) & ~(PAGE - 1));
                } else {
                    cur_chunks_skipped++;  // one per unreadable page
                    pos += n;
                    carry = 0;             // never match across a hole
                    want = PAGE;
                    flush_chunk(false);
                }
                continue;
            }
            got = std::min(got, n);
            cur_chunks_read++;
            cur_bytes_scanned += got;  // bytes really read; holes don't count
            want = std::min(CHUNK, want * 2);
            // Iterate the aligned offsets not tried yet. The carry is shorter
            // than a value, so a value spanning two reads matches exactly once.
            const std::size_t total = carry + got;
            const std::uint64_t base = pos - carry;  // span offset of buf[0]
            std::size_t off = (std::size_t)((align - base % align) % align);
            for (; off + width <= total; off += align) {
                if (!probe(buf.data() + off)) continue;
                if (cur_hit_count >= max_results) { capped = true; break; }
                std::uint64_t hit = sstart + base + off;
                local_vas.push_back(hit);
                const std::uint8_t* p = buf.data() + off;
                local_raw.insert(local_raw.end(), p, p + width);
                cur_hit_count++;
                if (!spilled_once &&
                        (cur_hit_count * sizeof(std::uint64_t)
                         + cur_hit_count * width
                         > SCAN_RAM_BUDGET)) {
                    spilled_once = true;  // trigger single disk snapshot
                }
            }
            pos += got;
            carry = std::min<std::size_t>(overlap, total);
            std::memmove(buf.data(), buf.data() + total - carry, carry);
            flush_chunk(spilled_once && !e->spilled);
            if (capped) break;
        }
        if (capped) break;
    }

    // Final flush, spill mirror, then Done, or Capped when the cap cut it
    // short.
    bool need_final_spill = false;
    {
        std::lock_guard<std::mutex> elk(e->m);
        if (!local_vas.empty()) {
            e->vas.insert(e->vas.end(), local_vas.begin(), local_vas.end());
            e->raw.insert(e->raw.end(), local_raw.begin(), local_raw.end());
        }
        e->progress.chunks_read     = cur_chunks_read;
        e->progress.chunks_skipped  = cur_chunks_skipped;
        e->progress.bytes_scanned   = cur_bytes_scanned;
        e->progress.hits_so_far     = e->vas.size();
        need_final_spill = e->spilled;
    }
    // Written unlocked, so it must finish while the status is still Running:
    // refine, which replaces vas / raw, is refused until then.
    bool wrote = true;
    if (need_final_spill) {
        // Review M8: capture the disk write status so a failing spill
        // surfaces instead of silently dropping the on-disk mirror.
        wrote = WriteRawToDisk(e->spill_dir, e->vas, e->raw, e->generation);
    }
    std::lock_guard<std::mutex> elk(e->m);
    // A failed write leaves the status alone — the snapshot is still in RAM;
    // the operator loses disk durability, nothing else.
    if (!wrote) e->error = "final spill WriteRawToDisk failed";
    e->status = capped ? ScanStatus::Capped : ScanStatus::Done;
    e->touched_ts_ms = NowMs();
}

// ------------------------- RunRefine ------------------------------------

namespace {

// Comparison predicate for refine. Captures prev_raw, curr_raw and
// the saved value_type/op.
using RefineFn = std::function<bool(const std::uint8_t* prev,
                                     const std::uint8_t* curr)>;

RefineFn BuildRefine(const std::string& value_type, const std::string& op,
                     const std::vector<std::uint8_t>& value_le,
                     const std::vector<std::uint8_t>& value_hi_le,
                     const std::vector<std::uint8_t>& delta_le,
                     std::uint64_t tolerance_bits, std::uint32_t width,
                     std::string* err)
{
    double tol = TolFromBits(tolerance_bits, value_type);
    const bool is_float = (value_type == "float");
    const bool is_double = (value_type == "double");
    if (value_type == "string" || value_type == "utf16") {
        if (op == "eq") {
            auto needle = value_le;
            return [needle = std::move(needle)](const std::uint8_t* /*prev*/,
                                                 const std::uint8_t* curr) {
                return std::memcmp(curr, needle.data(), needle.size()) == 0;
            };
        }
        if (op == "changed") return [width](const std::uint8_t* prev, const std::uint8_t* curr) {
            return std::memcmp(prev, curr, width) != 0;
        };
        if (op == "unchanged") return [width](const std::uint8_t* prev, const std::uint8_t* curr) {
            return std::memcmp(prev, curr, width) == 0;
        };
        if (err) *err = "string refine: unsupported op";
        return {};
    }

    auto needle = value_le;
    auto needle_hi = value_hi_le;
    auto delta = delta_le;

    // Typed decoders captured BY VALUE so the returned RefineFn can
    // safely outlive this frame (review M3). ``vt`` holds a copy of
    // ``value_type`` because the raw reference captured by [&] would
    // dangle after BuildRefine returns.
    const std::string vt = value_type;
    auto as_int64 = [vt](const std::uint8_t* p) -> std::int64_t {
        if (vt == "int8") { std::int8_t v; std::memcpy(&v, p, 1); return v; }
        if (vt == "uint8") { std::uint8_t v; std::memcpy(&v, p, 1); return v; }
        if (vt == "int16") { std::int16_t v; std::memcpy(&v, p, 2); return v; }
        if (vt == "uint16") { std::uint16_t v; std::memcpy(&v, p, 2); return v; }
        if (vt == "int32") { std::int32_t v; std::memcpy(&v, p, 4); return v; }
        if (vt == "uint32") { std::uint32_t v; std::memcpy(&v, p, 4); return (std::int64_t)v; }
        if (vt == "int64") { std::int64_t v; std::memcpy(&v, p, 8); return v; }
        if (vt == "uint64") { std::uint64_t v; std::memcpy(&v, p, 8); return (std::int64_t)v; }
        return 0;
    };
    auto as_double = [vt, is_float, is_double, as_int64](const std::uint8_t* p) -> double {
        if (is_float) { float v; std::memcpy(&v, p, 4); return (double)v; }
        if (is_double) { double v; std::memcpy(&v, p, 8); return v; }
        return (double)as_int64(p);
    };

    // Numeric 64-bit paths route through integer compares to avoid
    // the 52-bit double mantissa loss at the high end of int64 /
    // uint64 (review H4). Everything else promotes to double.
    const bool is_u64 = (vt == "uint64");
    const bool is_i64 = (vt == "int64");

    if (op == "eq") {
        if (is_float || is_double) return [needle = std::move(needle), tol, is_float](const std::uint8_t*, const std::uint8_t* c) {
            double a, b;
            if (is_float) { float af, bf; std::memcpy(&af, c, 4); std::memcpy(&bf, needle.data(), 4); a = af; b = bf; }
            else          { std::memcpy(&a, c, 8); std::memcpy(&b, needle.data(), 8); }
            return std::abs(a - b) <= tol;
        };
        return [needle = std::move(needle), width](const std::uint8_t*, const std::uint8_t* c) {
            return std::memcmp(c, needle.data(), width) == 0;
        };
    }
    // lt / gt / between — decode both operands through the typed path
    // (review C1). The old implementation memcpy'd the LE needle bytes
    // directly into a double, which treated e.g. int32(50) as
    // ~2.47e-322 and compared every curr value as "greater than"
    // garbage-tiny.
    if (op == "lt" || op == "gt" || op == "between") {
        if (is_u64) {
            auto u_from = [](const std::vector<std::uint8_t>& b) -> std::uint64_t {
                std::uint64_t v = 0; std::memcpy(&v, b.data(), std::min<std::size_t>(8, b.size())); return v;
            };
            std::uint64_t b_val = u_from(needle);
            std::uint64_t h_val = op == "between" ? u_from(needle_hi) : 0;
            if (op == "between" && b_val > h_val) std::swap(b_val, h_val);
            return [op, b_val, h_val](const std::uint8_t*, const std::uint8_t* c) {
                std::uint64_t a; std::memcpy(&a, c, 8);
                if (op == "lt") return a < b_val;
                if (op == "gt") return a > b_val;
                return a >= b_val && a <= h_val;
            };
        }
        if (is_i64) {
            auto i_from = [](const std::vector<std::uint8_t>& b) -> std::int64_t {
                std::int64_t v = 0; std::memcpy(&v, b.data(), std::min<std::size_t>(8, b.size())); return v;
            };
            std::int64_t b_val = i_from(needle);
            std::int64_t h_val = op == "between" ? i_from(needle_hi) : 0;
            if (op == "between" && b_val > h_val) std::swap(b_val, h_val);
            return [op, b_val, h_val](const std::uint8_t*, const std::uint8_t* c) {
                std::int64_t a; std::memcpy(&a, c, 8);
                if (op == "lt") return a < b_val;
                if (op == "gt") return a > b_val;
                return a >= b_val && a <= h_val;
            };
        }
        // Everything <= 32-bit + float/double: promote to double via the typed decoder.
        double b = as_double(needle.data());
        double h = op == "between" ? as_double(needle_hi.data()) : 0.0;
        if (op == "between" && b > h) std::swap(b, h);
        return [op, b, h, as_double](const std::uint8_t*, const std::uint8_t* c) {
            double a = as_double(c);
            if (op == "lt") return a < b;
            if (op == "gt") return a > b;
            return a >= b && a <= h;
        };
    }
    if (op == "changed") return [width, tol, is_float, is_double](const std::uint8_t* prev, const std::uint8_t* curr) {
        if (is_float || is_double) {
            double a, b;
            if (is_float) { float af, bf; std::memcpy(&af, prev, 4); std::memcpy(&bf, curr, 4); a = af; b = bf; }
            else          { std::memcpy(&a, prev, 8); std::memcpy(&b, curr, 8); }
            return std::abs(a - b) > tol;
        }
        return std::memcmp(prev, curr, width) != 0;
    };
    if (op == "unchanged") return [width, tol, is_float, is_double](const std::uint8_t* prev, const std::uint8_t* curr) {
        if (is_float || is_double) {
            double a, b;
            if (is_float) { float af, bf; std::memcpy(&af, prev, 4); std::memcpy(&bf, curr, 4); a = af; b = bf; }
            else          { std::memcpy(&a, prev, 8); std::memcpy(&b, curr, 8); }
            return std::abs(a - b) <= tol;
        }
        return std::memcmp(prev, curr, width) == 0;
    };
    if (op == "increased") {
        if (is_u64) return [](const std::uint8_t* prev, const std::uint8_t* curr) {
            std::uint64_t a, b; std::memcpy(&a, curr, 8); std::memcpy(&b, prev, 8); return a > b;
        };
        if (is_i64) return [](const std::uint8_t* prev, const std::uint8_t* curr) {
            std::int64_t a, b; std::memcpy(&a, curr, 8); std::memcpy(&b, prev, 8); return a > b;
        };
        return [as_double](const std::uint8_t* prev, const std::uint8_t* curr) {
            return as_double(curr) > as_double(prev);
        };
    }
    if (op == "decreased") {
        if (is_u64) return [](const std::uint8_t* prev, const std::uint8_t* curr) {
            std::uint64_t a, b; std::memcpy(&a, curr, 8); std::memcpy(&b, prev, 8); return a < b;
        };
        if (is_i64) return [](const std::uint8_t* prev, const std::uint8_t* curr) {
            std::int64_t a, b; std::memcpy(&a, curr, 8); std::memcpy(&b, prev, 8); return a < b;
        };
        return [as_double](const std::uint8_t* prev, const std::uint8_t* curr) {
            return as_double(curr) < as_double(prev);
        };
    }
    // increased_by / decreased_by — delta decodes through the typed
    // path as well (review C2). Integer paths kept in 64-bit integer
    // arithmetic for int64 / uint64 precision.
    if (op == "increased_by" || op == "decreased_by") {
        const bool inc = (op == "increased_by");
        if (is_u64) {
            std::uint64_t dv = 0;
            std::memcpy(&dv, delta.data(), std::min<std::size_t>(8, delta.size()));
            return [inc, dv](const std::uint8_t* prev, const std::uint8_t* curr) {
                std::uint64_t a, b; std::memcpy(&a, curr, 8); std::memcpy(&b, prev, 8);
                std::uint64_t diff = inc ? (a - b) : (b - a);
                return diff == dv;
            };
        }
        if (is_i64) {
            std::int64_t dv = 0;
            std::memcpy(&dv, delta.data(), std::min<std::size_t>(8, delta.size()));
            return [inc, dv](const std::uint8_t* prev, const std::uint8_t* curr) {
                std::int64_t a, b; std::memcpy(&a, curr, 8); std::memcpy(&b, prev, 8);
                std::int64_t diff = inc ? (a - b) : (b - a);
                return diff == dv;
            };
        }
        double dv = as_double(delta.data());
        return [inc, dv, as_double, tol](const std::uint8_t* prev, const std::uint8_t* curr) {
            double a = as_double(curr), b = as_double(prev);
            double diff = inc ? (a - b) : (b - a);
            return std::abs(diff - dv) <= tol;
        };
    }
    if (err) *err = "unsupported refine op";
    return {};
}

}  // namespace

void RunRefine(std::shared_ptr<ScanEntry> e,
               const pry::ScanRefineRequest& req,
               const MemReadFn& reader,
               std::uint64_t* dropped_out,
               std::uint64_t* reads_failed_out,
               std::string* err)
{
    std::lock_guard<std::mutex> elk(e->m);
    if (e->status == ScanStatus::Error) {  // no hits or previous values
        if (err) *err = "scan failed: " + e->error;
        return;
    }
    const std::uint32_t width = e->width;
    std::vector<std::uint8_t> value_le(req.value_le().begin(), req.value_le().end());
    std::vector<std::uint8_t> value_hi_le(req.value_hi_le().begin(), req.value_hi_le().end());
    std::vector<std::uint8_t> delta_le(req.delta_le().begin(), req.delta_le().end());

    const std::string problem = CheckOperands(
        e->value_type, req.op(), width, value_le.size(), value_hi_le.size(),
        delta_le.size());
    if (!problem.empty()) {
        if (err) *err = problem;
        return;
    }

    auto pred = BuildRefine(e->value_type, req.op(), value_le, value_hi_le,
                            delta_le, req.tolerance_bits(), width, err);
    if (!pred) {
        return;
    }

    // Cancel stops the operation in flight. One left over from the first
    // scan, or sent after it finished, must not stop this refine at once.
    e->cancel.store(false);

    // Save undo frame
    UndoFrame frame;
    frame.vas = e->vas;
    frame.raw = e->raw;
    e->undo_bytes += frame.vas.size() * sizeof(std::uint64_t) + frame.raw.size();
    e->undo.push_back(std::move(frame));
    while (e->undo.size() > SCAN_UNDO_DEPTH ||
           e->undo_bytes > SCAN_UNDO_DISK_TOTAL) {
        const auto& f = e->undo.front();
        e->undo_bytes -= f.vas.size() * sizeof(std::uint64_t) + f.raw.size();
        e->undo.erase(e->undo.begin());
    }

    // Sort + coalesce into ~256 KiB windows
    constexpr std::size_t BATCH = 0x40000;
    std::vector<std::size_t> order(e->vas.size());
    std::iota(order.begin(), order.end(), 0);
    std::sort(order.begin(), order.end(),
              [&](std::size_t a, std::size_t b) { return e->vas[a] < e->vas[b]; });

    std::vector<std::uint64_t> new_vas;
    std::vector<std::uint8_t>  new_raw;
    new_vas.reserve(e->vas.size());
    new_raw.reserve(e->raw.size());

    std::vector<std::uint8_t> buf(BATCH + width);
    std::vector<std::uint8_t> one(width);  // a hit re-read on its own
    std::uint64_t reads_failed = 0;
    auto bail_cancelled = [&] {
        if (err) *err = "cancelled";
        // Roll back undo push
        const auto& f = e->undo.back();
        e->undo_bytes -= f.vas.size() * sizeof(std::uint64_t) + f.raw.size();
        e->undo.pop_back();
    };
    std::size_t i = 0;
    while (i < order.size()) {
        if (e->cancel.load()) { bail_cancelled(); return; }
        std::uint64_t win_start = e->vas[order[i]];
        std::uint64_t win_end = win_start + width;
        std::size_t j = i;
        while (j < order.size() &&
               e->vas[order[j]] + width - win_start <= BATCH) {
            win_end = std::max(win_end, e->vas[order[j]] + width);
            ++j;
        }
        std::size_t n = (std::size_t)(win_end - win_start);
        std::size_t got = 0;
        bool ok = reader ? reader(e->pid, win_start, buf.data(), n, e->space, &got)
                          : false;
        if (!ok) got = 0;  // covers no hit: each is re-read below
        for (std::size_t k = i; k < j; ++k) {
            std::size_t idx = order[k];
            std::uint64_t va = e->vas[idx];
            std::size_t inner = (std::size_t)(va - win_start);
            const std::uint8_t* curr = buf.data() + inner;
            if (inner + width > got) {
                // The window also covers the gaps between hits, and one
                // unreadable page fails all of it, so only the hit's own
                // read decides whether it is dropped.
                if (e->cancel.load()) { bail_cancelled(); return; }
                std::size_t one_got = 0;
                if (!reader || !reader(e->pid, va, one.data(), width, e->space, &one_got)
                        || one_got < width) {
                    reads_failed++;
                    continue;
                }
                curr = one.data();
            }
            const std::uint8_t* prev = e->raw.data() + idx * width;
            if (pred(prev, curr)) {
                new_vas.push_back(va);
                new_raw.insert(new_raw.end(), curr, curr + width);
            }
        }
        i = j;
    }

    std::uint64_t dropped = e->vas.size() - new_vas.size();
    e->vas = std::move(new_vas);
    e->raw = std::move(new_raw);
    e->generation++;
    e->touched_ts_ms = NowMs();
    if (dropped_out) *dropped_out = dropped;
    if (reads_failed_out) *reads_failed_out = reads_failed;
}

// ------------------------- ScanServiceImpl ------------------------------

ScanServiceImpl::ScanServiceImpl(std::string view) : view_(std::move(view)) {}

void ScanServiceImpl::Configure(std::filesystem::path scan_root,
                                 MemReadFn reader)
{
    reader_ = reader;
    registry_.Configure(std::move(scan_root), view_, std::move(reader));
}

namespace {
const char* StatusToString(ScanStatus s)
{
    switch (s) {
        case ScanStatus::Running:     return "running";
        case ScanStatus::Done:        return "done";
        case ScanStatus::Cancelled:   return "cancelled";
        case ScanStatus::Error:       return "error";
        case ScanStatus::Interrupted: return "interrupted";
        case ScanStatus::Capped:      return "capped";
        case ScanStatus::TimedOut:    return "timed_out";
    }
    return "unknown";
}

void FillProgress(pry::ScanProgress* out, const ScanProgressSnapshot& p)
{
    out->set_bytes_scanned(p.bytes_scanned);
    out->set_bytes_total(p.bytes_total);
    out->set_chunks_read(p.chunks_read);
    out->set_chunks_skipped(p.chunks_skipped);
    out->set_hits_so_far(p.hits_so_far);
    out->set_reads_failed(p.reads_failed);
}

bool OwnerMatches(const ScanEntry& e, const std::string& want)
{
    return want.empty() || want == e.owner_client_id;
}
}  // namespace

grpc::Status ScanServiceImpl::Create(grpc::ServerContext*,
                                      const pry::ScanCreateRequest* req,
                                      pry::ScanCreateResponse* resp)
{
    std::string err;
    auto e = registry_.Create(*req, err);
    if (!e) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error(err);
        return grpc::Status::OK;
    }
    resp->mutable_status()->set_ok(true);
    resp->set_scan_id(e->scan_id);
    resp->set_status_s(StatusToString(e->status));
    resp->set_generation(e->generation);
    FillProgress(resp->mutable_progress(), e->progress);
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::Refine(grpc::ServerContext*,
                                      const pry::ScanRefineRequest* req,
                                      pry::ScanRefineResponse* resp)
{
    auto e = registry_.Lookup(req->scan_id());
    if (!e) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("unknown_scan");
        return grpc::Status::OK;
    }
    if (e->status == ScanStatus::Running) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("not_ready");
        return grpc::Status::OK;
    }
    std::uint64_t dropped = 0, reads_failed = 0;
    std::string err;
    RunRefine(e, *req, reader_, &dropped, &reads_failed, &err);
    if (!err.empty()) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error(err);
        return grpc::Status::OK;
    }
    resp->mutable_status()->set_ok(true);
    resp->set_scan_id(e->scan_id);
    resp->set_generation(e->generation);
    resp->set_hit_count(e->vas.size());
    resp->set_dropped(dropped);
    resp->set_reads_failed(reads_failed);
    // Refine never brings back what the first scan did not reach, so a
    // "capped" scan stays "capped".
    resp->set_status_s(StatusToString(e->status));
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::Undo(grpc::ServerContext*,
                                    const pry::ScanUndoRequest* req,
                                    pry::ScanUndoResponse* resp)
{
    auto e = registry_.Lookup(req->scan_id());
    if (!e) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("unknown_scan");
        return grpc::Status::OK;
    }
    std::lock_guard<std::mutex> elk(e->m);
    if (e->undo.empty()) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("no_undo");
        return grpc::Status::OK;
    }
    auto frame = std::move(e->undo.back());
    e->undo.pop_back();
    e->undo_bytes -= frame.vas.size() * sizeof(std::uint64_t) + frame.raw.size();
    e->vas = std::move(frame.vas);
    e->raw = std::move(frame.raw);
    if (e->generation) e->generation--;
    resp->mutable_status()->set_ok(true);
    resp->set_scan_id(e->scan_id);
    resp->set_generation(e->generation);
    resp->set_hit_count(e->vas.size());
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::Fetch(grpc::ServerContext*,
                                     const pry::ScanFetchRequest* req,
                                     grpc::ServerWriter<pry::ScanFetchChunk>* writer)
{
    auto e = registry_.Lookup(req->scan_id());
    if (!e) {
        pry::ScanFetchChunk chunk;
        chunk.mutable_status()->set_ok(false);
        chunk.mutable_status()->set_error("unknown_scan");
        chunk.set_eof(true);
        writer->Write(chunk);
        return grpc::Status::OK;
    }

    // Review H7: don't hold ``e->m`` across writer->Write() calls — a
    // slow / blocked client would pin Refine / Undo / Destroy on this
    // scan for the entire stream. Snapshot VAs + raw under a short
    // lock, confirm the generation, then stream from the locals.
    std::vector<std::uint64_t> vas;
    std::vector<std::uint8_t>  raw;
    std::uint32_t gen = 0;
    std::uint32_t width = 0;
    ScanStatus status_at_fetch;
    {
        std::lock_guard<std::mutex> elk(e->m);
        if (req->generation() != 0 && req->generation() != e->generation) {
            pry::ScanFetchChunk chunk;
            chunk.mutable_status()->set_ok(false);
            chunk.mutable_status()->set_error("stale_generation");
            chunk.set_generation(e->generation);
            chunk.set_eof(true);
            writer->Write(chunk);
            return grpc::Status::OK;
        }
        status_at_fetch = e->status;
        if (status_at_fetch == ScanStatus::Running) {
            pry::ScanFetchChunk chunk;
            chunk.mutable_status()->set_ok(false);
            chunk.mutable_status()->set_error("not_ready");
            chunk.set_generation(e->generation);
            chunk.set_eof(true);
            writer->Write(chunk);
            return grpc::Status::OK;
        }
        vas = e->vas;   // copies current generation out
        raw = e->raw;
        gen = e->generation;
        width = e->width;
    }

    std::uint64_t off = req->offset();
    std::uint64_t limit = req->limit() ? req->limit() : 1024;
    std::uint64_t total = vas.size();
    while (off < total) {
        pry::ScanFetchChunk chunk;
        chunk.mutable_status()->set_ok(true);
        chunk.set_generation(gen);
        std::uint64_t end = off + std::min<std::uint64_t>(limit, total - off);
        for (std::uint64_t i = off; i < end; ++i) {
            auto* row = chunk.add_rows();
            row->set_va(vas[i]);
            row->set_raw_value(raw.data() + i * width, width);
        }
        chunk.set_total_remaining(total - end);
        chunk.set_eof(end == total);
        if (!writer->Write(chunk)) return grpc::Status::OK;
        off = end;
    }
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::Cancel(grpc::ServerContext*,
                                      const pry::ScanCancelRequest* req,
                                      pry::ScanCancelResponse* resp)
{
    auto e = registry_.Lookup(req->scan_id());
    if (!e) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("unknown_scan");
        return grpc::Status::OK;
    }
    registry_.Cancel(e);
    resp->mutable_status()->set_ok(true);
    resp->set_scan_id(e->scan_id);
    resp->set_status_s(StatusToString(e->status));
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::Destroy(grpc::ServerContext*,
                                       const pry::ScanDestroyRequest* req,
                                       pry::ScanDestroyResponse* resp)
{
    std::uint64_t ram = 0, disk = 0;
    bool ok = registry_.Destroy(req->scan_id(), &ram, &disk);
    if (!ok) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("unknown_or_busy");
        return grpc::Status::OK;
    }
    resp->mutable_status()->set_ok(true);
    resp->set_scan_id(req->scan_id());
    resp->set_ram_bytes_freed(ram);
    resp->set_disk_bytes_freed(disk);
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::List(grpc::ServerContext*,
                                    const pry::ScanListRequest*,
                                    pry::ScanListResponse* resp)
{
    auto snap = registry_.Snapshot();
    resp->mutable_status()->set_ok(true);
    for (const auto& e : snap) {
        std::lock_guard<std::mutex> elk(e->m);
        auto* row = resp->add_entries();
        row->set_scan_id(e->scan_id);
        row->set_pid(e->pid);
        row->set_space(e->space);
        row->set_value_type(e->value_type);
        row->set_width(e->width);
        row->set_status(StatusToString(e->status));
        row->set_generation(e->generation);
        row->set_hit_count(e->vas.size());
        row->set_created_ts_ms(e->created_ts_ms);
        row->set_owner_client_id(e->owner_client_id);
        row->set_disk_bytes(e->disk_bytes);
        row->set_ram_bytes(e->vas.size() * sizeof(std::uint64_t) + e->raw.size());
    }
    return grpc::Status::OK;
}

grpc::Status ScanServiceImpl::Status(grpc::ServerContext*,
                                      const pry::ScanStatusRequest* req,
                                      pry::ScanStatusResponse* resp)
{
    auto e = registry_.Lookup(req->scan_id());
    if (!e) {
        resp->mutable_status()->set_ok(false);
        resp->mutable_status()->set_error("unknown_scan");
        return grpc::Status::OK;
    }
    std::lock_guard<std::mutex> elk(e->m);
    resp->mutable_status()->set_ok(true);
    resp->set_scan_id(e->scan_id);
    resp->set_status_s(StatusToString(e->status));
    resp->set_generation(e->generation);
    resp->set_hit_count(e->vas.size());
    FillProgress(resp->mutable_progress(), e->progress);
    resp->set_error(e->error);
    return grpc::Status::OK;
}

// ------------------------- registration ---------------------------------

void RegisterScanService(grpc::ServerBuilder& builder,
                         std::string view,
                         MemReadFn reader)
{
    // Function-static: C++17 guarantees single-init + thread-safe. The
    // service outlives the server by design (registry state must survive
    // the rebind loop in main.cpp).
    static ScanServiceImpl svc(view);
    static std::once_flag configured;
    std::call_once(configured, [&] {
        svc.Configure(DefaultScanRoot(), std::move(reader));
    });
    builder.RegisterService(&svc);
}

}  // namespace pry::scan
