// agent/tests/scan_service_tests.cpp — framework-free C++ tests for the
// on-target typed scanner: the real first-scan and refine loops (and the
// ScanService handlers, over an in-process channel) against a fake paged
// reader. No driver, no target process.
//
// Covers: max_results -> "capped", salvage of readable pages around holes,
// exactly-once matching across read boundaries, refine across gaps, and the
// status reported for a refined / undone capped scan.
//
// Exit code 0 = all passed. Each failed CHECK prints file:line.

#include <grpcpp/grpcpp.h>
#include "pry.grpc.pb.h"

#include "src/scan/scan_service.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <random>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace {

std::atomic<int> g_failures{0};  // atomic: reader callbacks CHECK from the worker
std::atomic<int> g_checks{0};

#define CHECK(cond)                                                                   \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

using pry::scan::ScanEntry;
using pry::scan::ScanStatus;
using Spans = std::vector<std::pair<std::uint64_t, std::uint64_t>>;
using Vas = std::vector<std::uint64_t>;

constexpr std::uint64_t PAGE = 0x1000;
constexpr std::uint64_t MIB = 0x100000;
constexpr std::uint64_t BASE = 0x10000000;
constexpr std::uint32_t NEEDLE = 0xC0FFEE42;

// ------------------------------------------------------- fake memory ----

// Sparse paged memory: a page that was never mapped is a hole.
struct FakeMem {
    // AllOrNothing = the kernel agent reader. PartialPrefix = umagent's
    // (false, with the prefix length). ShortOk = a successful short read.
    enum class Mode { AllOrNothing, PartialPrefix, ShortOk };

    std::map<std::uint64_t, std::vector<std::uint8_t>> pages;  // key: va / PAGE
    Mode mode = Mode::AllOrNothing;
    std::size_t short_cap = 0x1800;
    std::size_t calls = 0;
    std::function<void()> on_read;

    void Map(std::uint64_t va, std::uint64_t size)
    {
        for (std::uint64_t p = va / PAGE; p <= (va + (size - 1)) / PAGE; ++p)
            pages[p].resize(PAGE, 0);
    }
    void Unmap(std::uint64_t va) { pages.erase(va / PAGE); }
    void Poke(std::uint64_t va, const void* src, std::size_t n)
    {
        auto* s = static_cast<const std::uint8_t*>(src);
        for (std::size_t i = 0; i < n; ++i)
            pages.at((va + i) / PAGE)[(va + i) % PAGE] = s[i];
    }
    void Put(std::uint64_t va, std::uint32_t v = NEEDLE) { Poke(va, &v, 4); }

    bool Read(std::uint64_t va, void* buf, std::size_t size, std::size_t* got)
    {
        ++calls;
        if (on_read) on_read();
        const std::size_t want = mode == Mode::ShortOk ? std::min(size, short_cap) : size;
        std::size_t n = 0;
        while (n < want) {
            auto it = pages.find((va + n) / PAGE);
            if (it == pages.end()) break;
            const std::size_t in = (std::size_t)((va + n) % PAGE);
            const std::size_t take = std::min<std::size_t>(want - n, PAGE - in);
            std::memcpy(static_cast<std::uint8_t*>(buf) + n, it->second.data() + in, take);
            n += take;
        }
        const bool ok = n == want && n > 0;
        if (got) *got = (ok || mode == Mode::PartialPrefix) ? n : 0;
        return ok;
    }

    pry::scan::MemReadFn Reader()
    {
        return [this](std::uint32_t, std::uint64_t va, void* buf, std::size_t size,
                      pry::MemSpace, std::size_t* got) { return Read(va, buf, size, got); };
    }
};

// ----------------------------------------------------------- helpers ----

std::shared_ptr<ScanEntry> MakeEntry(const Spans& spans, std::uint64_t max_results = 4096,
                                     std::uint32_t align = 4)
{
    auto e = std::make_shared<ScanEntry>();
    e->scan_id = "t";
    e->value_type = "uint32";
    e->op = "eq";
    e->width = 4;
    e->align = align;
    e->value_le.resize(4);
    std::memcpy(e->value_le.data(), &NEEDLE, 4);
    e->spans = spans;
    e->max_results = max_results;
    for (const auto& s : spans) e->progress.bytes_total += s.second;
    return e;
}

std::shared_ptr<ScanEntry> Scan(FakeMem& m, const Spans& spans, std::uint64_t max_results = 4096,
                                std::uint32_t align = 4)
{
    auto e = MakeEntry(spans, max_results, align);
    pry::scan::RunFirstScan(e, m.Reader());
    return e;
}

struct RefineResult {
    std::uint64_t dropped = 0;
    std::uint64_t reads_failed = 0;
    std::string err;
};

RefineResult Refine(const std::shared_ptr<ScanEntry>& e, FakeMem& m, const char* op = "unchanged")
{
    pry::ScanRefineRequest req;
    req.set_op(op);
    RefineResult r;
    pry::scan::RunRefine(e, req, m.Reader(), &r.dropped, &r.reads_failed, &r.err);
    return r;
}

// --------------------------------------------------------------- cap ----

void TestCap()
{
    FakeMem m;
    m.Map(BASE, 3 * MIB);
    const Vas three = {BASE + 0x100, BASE + 0x200, BASE + 0x300};
    for (auto va : three) m.Put(va);

    auto e = Scan(m, {{BASE, PAGE}}, 8);
    CHECK(e->status == ScanStatus::Done && e->vas == three);

    // cap == match count and the whole range was examined: not capped
    e = Scan(m, {{BASE, PAGE}}, 3);
    CHECK(e->status == ScanStatus::Done && e->vas == three);
    CHECK(e->progress.bytes_scanned == PAGE);

    // a further match exists
    e = Scan(m, {{BASE, PAGE}}, 2);
    CHECK(e->status == ScanStatus::Capped && e->vas == Vas(three.begin(), three.begin() + 2));
    CHECK(e->progress.hits_so_far == 2 && e->raw.size() == 8);

    // cap reached with memory never read
    e = Scan(m, {{BASE, 3 * MIB}}, 3);
    CHECK(e->status == ScanStatus::Capped && e->vas == three);
    CHECK(e->progress.bytes_scanned == MIB);

    // the cap-th hit is the last candidate of the range
    e = Scan(m, {{BASE, 0x304}}, 3);
    CHECK(e->status == ScanStatus::Done && e->vas == three);

    // ... but another span is still unscanned
    e = Scan(m, {{BASE, 0x304}, {BASE + PAGE, PAGE}}, 3);
    CHECK(e->status == ScanStatus::Capped && e->vas == three);

    // later spans too small to hold a value leave nothing unexamined
    e = Scan(m, {{BASE, 0x304}, {BASE + PAGE, 3}, {BASE + 2 * PAGE, 0}}, 3);
    CHECK(e->status == ScanStatus::Done && e->vas == three);
}

// ------------------------------------------------------------- holes ----

void TestHoleInsideChunk(FakeMem::Mode mode)
{
    FakeMem m;
    m.mode = mode;
    m.Map(BASE, MIB);
    const Vas want = {BASE + 0x10, BASE + 0x80 * PAGE - 8, BASE + 0x81 * PAGE, BASE + MIB - 4};
    for (auto va : want) m.Put(va);
    m.Unmap(BASE + 0x80 * PAGE);

    auto e = Scan(m, {{BASE, MIB}});
    CHECK(e->status == ScanStatus::Done);
    CHECK(e->vas == want);
    CHECK(e->progress.chunks_skipped == 1);
    CHECK(e->progress.bytes_scanned == MIB - PAGE);
    if (mode != FakeMem::Mode::ShortOk) CHECK(m.calls < 40);
}

void TestUnalignedSpan()
{
    FakeMem m;
    m.Map(BASE, 4 * PAGE);
    const std::uint64_t start = BASE + 0x123;
    // start, a value straddling pages 0/1, and one past the hole
    const Vas want = {start, BASE + 0xFFF, BASE + 3 * PAGE + 3};
    for (auto va : want) m.Put(va);
    m.Unmap(BASE + 2 * PAGE);

    auto e = Scan(m, {{start, 4 * PAGE - 0x123}});
    CHECK(e->status == ScanStatus::Done);
    CHECK(e->vas == want);
    CHECK(e->progress.chunks_skipped == 1);
}

void TestNothingAcrossAHole()
{
    FakeMem m;
    m.Map(BASE, 3 * PAGE);
    std::uint8_t n[4];
    std::memcpy(n, &NEEDLE, 4);
    m.Poke(BASE + PAGE - 2, n, 2);    // first half: end of page 0
    m.Poke(BASE + 2 * PAGE, n + 2, 2);  // second half: start of page 2
    m.Unmap(BASE + PAGE);

    auto e = Scan(m, {{BASE, 3 * PAGE}}, 4096, 1);
    CHECK(e->status == ScanStatus::Done);
    CHECK(e->vas.empty());
}

void TestAcrossChunkBoundary()
{
    FakeMem m;
    m.Map(BASE, 3 * MIB);
    const Vas want = {BASE + MIB - 2, BASE + 2 * MIB - 1};
    for (auto va : want) m.Put(va);

    auto e = Scan(m, {{BASE, 3 * MIB}}, 4096, 1);
    CHECK(e->status == ScanStatus::Done);
    CHECK(e->vas == want);
    CHECK(e->progress.bytes_scanned == 3 * MIB);
}

void TestLargeHole()
{
    FakeMem m;
    const std::uint64_t size = 64 * MIB;
    m.Map(BASE, PAGE);
    m.Map(BASE + size - PAGE, PAGE);
    const Vas want = {BASE + 8, BASE + size - 8};
    for (auto va : want) m.Put(va);

    auto e = Scan(m, {{BASE, size}});
    CHECK(e->status == ScanStatus::Done);
    CHECK(e->vas == want);
    CHECK(e->progress.chunks_skipped == size / PAGE - 2);
    // one read per hole page plus a handful around the edges
    CHECK(m.calls <= size / PAGE + 32);
}

void TestTopOfAddressSpace()
{
    const std::uint64_t top = 0ULL - 2 * PAGE;
    FakeMem m;
    m.Map(top, 2 * PAGE);
    const Vas want = {top + 0x10, top + 2 * PAGE - 4};
    for (auto va : want) m.Put(va);

    auto e = Scan(m, {{top, 2 * PAGE}});
    CHECK(e->status == ScanStatus::Done && e->vas == want);
    // a span reaching past 2^64 is clamped, not wrapped
    e = Scan(m, {{top, 5 * PAGE}});
    CHECK(e->status == ScanStatus::Done && e->vas == want);
}

void TestCancelInHole()
{
    FakeMem m;  // nothing mapped
    auto e = MakeEntry({{BASE, 4096 * MIB}});
    m.on_read = [&] { if (m.calls == 100) e->cancel.store(true); };
    pry::scan::RunFirstScan(e, m.Reader());
    CHECK(e->status == ScanStatus::Cancelled);
    CHECK(m.calls == 100);
}

// Random page maps, spans, alignments, widths, caps and reader behaviours,
// compared with a byte-by-byte oracle.
void TestRandom()
{
    std::mt19937_64 rng(20261222);
    auto pick = [&](std::uint64_t lo, std::uint64_t hi) { return lo + rng() % (hi - lo + 1); };
    int bad = 0;
    for (int it = 0; it < 600; ++it) {
        const std::uint64_t npages = it % 50 == 0 ? 600 : pick(1, 24);  // 600: > 2 chunks
        const std::uint64_t density = it % 50 == 0 ? 99 : pick(10, 100);
        const std::uint32_t width = (std::uint32_t)pick(1, 9);
        const std::uint32_t align = std::vector<std::uint32_t>{1, 1, 2, 3, 4, 8}[pick(0, 5)];
        const std::vector<std::uint8_t> needle(width, 1);

        FakeMem m;
        m.mode = static_cast<FakeMem::Mode>(pick(0, 2));
        m.short_cap = (std::size_t)pick(7, 0x3000);
        for (std::uint64_t p = 0; p < npages; ++p) {
            if (pick(1, 100) > density) continue;
            m.Map(BASE + p * PAGE, PAGE);
            for (auto& b : m.pages[(BASE + p * PAGE) / PAGE]) b = (rng() % 8) != 0;
        }

        Spans spans;
        for (std::uint64_t s = pick(1, 3); s; --s) {
            const std::uint64_t off = pick(0, npages * PAGE - 1);
            const std::uint64_t len = pick(0, 1) ? npages * PAGE - off : pick(0, npages * PAGE - off);
            spans.emplace_back(BASE + off, len);
        }

        // oracle
        Vas all;
        std::uint64_t holes = 0, hole_bytes = 0, total = 0;
        for (const auto& [start, len] : spans) {
            total += len;
            for (std::uint64_t va = start; va < start + len;) {
                const std::uint64_t next = std::min(start + len, (va / PAGE + 1) * PAGE);
                if (!m.pages.count(va / PAGE)) { ++holes; hole_bytes += next - va; }
                va = next;
            }
            for (std::uint64_t c = 0; c + width <= len; c += align) {
                bool hit = true;
                for (std::uint32_t k = 0; k < width && hit; ++k) {
                    const std::uint64_t va = start + c + k;
                    auto pg = m.pages.find(va / PAGE);
                    hit = pg != m.pages.end() && pg->second[va % PAGE] == 1;
                }
                if (hit) all.push_back(start + c);
            }
        }

        const std::uint64_t n = all.size();
        std::uint64_t cap = 1ULL << 40;
        if (it % 3 == 1) cap = pick(1, n + 2);
        if (it % 3 == 2 && n) cap = n;

        auto e = std::make_shared<ScanEntry>();
        e->value_type = "string";
        e->op = "eq";
        e->value_le = needle;
        e->width = width;
        e->align = align;
        e->spans = spans;
        e->max_results = cap;
        e->progress.bytes_total = total;
        pry::scan::RunFirstScan(e, m.Reader());

        const Vas want(all.begin(), all.begin() + (std::size_t)std::min(n, cap));
        bool ok = e->vas == want && e->raw.size() == want.size() * width &&
                  std::all_of(e->raw.begin(), e->raw.end(), [](std::uint8_t b) { return b == 1; });
        if (n > cap) ok = ok && e->status == ScanStatus::Capped;
        if (n < cap) ok = ok && e->status == ScanStatus::Done;
        if (e->status == ScanStatus::Done) {
            ok = ok && e->progress.chunks_skipped == holes &&
                 e->progress.bytes_scanned == total - hole_bytes;
        } else {
            ok = ok && e->status == ScanStatus::Capped && e->vas.size() == cap;
        }
        if (!ok && ++bad <= 5)
            std::fprintf(stderr,
                         "  random case %d: mode=%d width=%u align=%u want=%zu got=%zu status=%d "
                         "skipped=%llu/%llu\n",
                         it, (int)m.mode, width, align, want.size(), e->vas.size(), (int)e->status,
                         (unsigned long long)e->progress.chunks_skipped, (unsigned long long)holes);
    }
    CHECK(bad == 0);
}

// ------------------------------------------------------------ refine ----

void TestRefineAcrossGap(FakeMem::Mode mode)
{
    FakeMem m;
    m.mode = mode;
    m.Map(BASE, 3 * PAGE);
    const Vas both = {BASE + 0x10, BASE + 2 * PAGE + 0x10};
    for (auto va : both) m.Put(va);
    auto e = Scan(m, {{BASE, 3 * PAGE}});
    CHECK(e->vas == both);

    m.Unmap(BASE + PAGE);  // a gap between two readable hits
    auto r = Refine(e, m);
    CHECK(r.err.empty() && r.dropped == 0 && r.reads_failed == 0);
    CHECK(e->vas == both && e->raw.size() == 8);

    m.Unmap(BASE + 2 * PAGE);  // now one hit really is gone
    r = Refine(e, m);
    CHECK(r.err.empty() && r.dropped == 1 && r.reads_failed == 1);
    CHECK(e->vas == Vas{BASE + 0x10} && e->raw.size() == 4);
}

void TestRefineCancelDuringRereads()
{
    FakeMem m;
    m.Map(BASE, 3 * PAGE);
    for (auto va : {BASE + 0x10, BASE + 2 * PAGE + 0x10}) m.Put(va);
    auto e = Scan(m, {{BASE, 3 * PAGE}});
    m.Unmap(BASE + PAGE);
    m.calls = 0;
    m.on_read = [&] { if (m.calls == 2) e->cancel.store(true); };  // first single re-read
    auto r = Refine(e, m);
    CHECK(r.err == "cancelled");
    CHECK(e->vas.size() == 2 && e->undo.empty() && e->undo_bytes == 0 && e->generation == 0);
}

// ------------------------------------------------------- RPC fixture ----

bool Has(const std::string& s, const char* part) { return s.find(part) != std::string::npos; }

std::string Bytes(std::uint64_t v, std::size_t n)  // n <= 8 low bytes, little-endian
{
    return std::string(reinterpret_cast<const char*>(&v), n);
}

// A uint32-aligned create over the three pages at BASE.
pry::ScanCreateRequest CreateReq(const char* id, const char* type, const char* op,
                                 const std::string& value = {})
{
    pry::ScanCreateRequest req;
    req.set_scan_id(id);
    req.set_value_type(type);
    req.set_op(op);
    req.set_align(4);
    req.set_value_le(value);
    auto* span = req.add_spans();
    span->set_va(BASE);
    span->set_size(3 * PAGE);
    return req;
}

// The service over an in-process channel, reading from its own FakeMem.
struct Rpc {
    FakeMem mem;
    pry::scan::ScanServiceImpl svc{"test"};
    std::unique_ptr<grpc::Server> server;
    std::unique_ptr<pry::ScanService::Stub> stub;

    Rpc()
    {
        svc.Configure(std::filesystem::temp_directory_path() / "pry-scan-tests", mem.Reader());
        grpc::ServerBuilder builder;
        builder.RegisterService(&svc);
        server = builder.BuildAndStart();
        stub = pry::ScanService::NewStub(server->InProcessChannel(grpc::ChannelArguments()));
    }

    // Three pages with three hits. Only call while no scan is running.
    void Reset()
    {
        mem.on_read = nullptr;
        mem.pages.clear();
        mem.Map(BASE, 3 * PAGE);
        for (auto va : {BASE + 0x100, BASE + 0x200, BASE + 2 * PAGE}) mem.Put(va);
    }

    pry::ScanCreateResponse Create(const pry::ScanCreateRequest& req)
    {
        grpc::ClientContext ctx;
        pry::ScanCreateResponse resp;
        CHECK(stub->Create(&ctx, req, &resp).ok());
        return resp;
    }

    pry::ScanStatusResponse Status(const std::string& id)
    {
        grpc::ClientContext ctx;
        pry::ScanStatusRequest req;
        pry::ScanStatusResponse resp;
        req.set_scan_id(id);
        CHECK(stub->Status(&ctx, req, &resp).ok());
        return resp;
    }

    std::string Wait(const std::string& id)
    {
        for (int i = 0; i < 1000 && Status(id).status_s() == "running"; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return Status(id).status_s();
    }

    pry::ScanRefineResponse Refine(const std::string& id, const char* op,
                                   const std::string& value = {}, const std::string& hi = {},
                                   const std::string& delta = {})
    {
        grpc::ClientContext ctx;
        pry::ScanRefineRequest req;
        pry::ScanRefineResponse resp;
        req.set_scan_id(id);
        req.set_op(op);
        req.set_value_le(value);
        req.set_value_hi_le(hi);
        req.set_delta_le(delta);
        CHECK(stub->Refine(&ctx, req, &resp).ok());
        return resp;
    }

    pry::ScanUndoResponse Undo(const std::string& id)
    {
        grpc::ClientContext ctx;
        pry::ScanUndoRequest req;
        pry::ScanUndoResponse resp;
        req.set_scan_id(id);
        CHECK(stub->Undo(&ctx, req, &resp).ok());
        return resp;
    }

    void Cancel(const std::string& id)
    {
        grpc::ClientContext ctx;
        pry::ScanCancelRequest req;
        pry::ScanCancelResponse resp;
        req.set_scan_id(id);
        CHECK(stub->Cancel(&ctx, req, &resp).ok() && resp.status().ok());
    }

    std::uint64_t FetchRows(const std::string& id, std::uint64_t offset = 0,
                            std::uint64_t limit = 0)
    {
        grpc::ClientContext ctx;
        pry::ScanFetchRequest req;
        req.set_scan_id(id);
        req.set_offset(offset);
        req.set_limit(limit);
        auto reader = stub->Fetch(&ctx, req);
        pry::ScanFetchChunk chunk;
        std::uint64_t rows = 0;
        while (reader->Read(&chunk)) {
            CHECK(chunk.status().ok());
            rows += chunk.rows_size();
        }
        CHECK(reader->Finish().ok());
        return rows;
    }

    // Frees the scan slot, stopping the scan first if it is still running.
    void Drop(const std::string& id)
    {
        Cancel(id);
        Wait(id);
        grpc::ClientContext ctx;
        pry::ScanDestroyRequest req;
        pry::ScanDestroyResponse resp;
        req.set_scan_id(id);
        CHECK(stub->Destroy(&ctx, req, &resp).ok() && resp.status().ok());
    }

    // A refused refine names what is wrong and leaves hits and undo alone.
    void CheckRefused(const std::string& id, const pry::ScanRefineResponse& resp,
                      const char* why, std::uint64_t hits)
    {
        CHECK(!resp.status().ok());
        CHECK(Has(resp.status().error(), why));
        const auto st = Status(id);
        CHECK(st.hit_count() == hits && st.generation() == 0);
        CHECK(Undo(id).status().error() == "no_undo");
    }
};

// ------------------------------------------------------- RPC statuses ----

void TestServiceStatus(Rpc& rpc)
{
    rpc.Reset();
    for (const auto& [id, cap, want, hits] :
         {std::tuple<const char*, std::uint64_t, const char*, std::uint64_t>{"c", 2, "capped", 2},
          {"d", 8, "done", 3}}) {
        auto req = CreateReq(id, "uint32", "eq", Bytes(NEEDLE, 4));
        req.set_max_results(cap);
        CHECK(rpc.Create(req).status().ok());
        CHECK(rpc.Wait(id) == want);
        CHECK(rpc.FetchRows(id) == hits);
        const auto resp = rpc.Refine(id, "unchanged");
        CHECK(resp.status().ok() && resp.status_s() == want);
        CHECK(resp.hit_count() == hits && resp.generation() == 1);
        CHECK(rpc.Status(id).status_s() == want);
        const auto undo = rpc.Undo(id);
        CHECK(undo.status().ok() && undo.generation() == 0 && undo.hit_count() == hits);
        CHECK(rpc.Status(id).status_s() == want);
        rpc.Drop(id);
    }
}

// --------------------------------------------------- request operands ----

// Every operand an op reads must be exactly the scan width; a string or
// utf16 value sets the width itself and must be 1..32 bytes.
void TestCreateOperands(Rpc& rpc)
{
    rpc.Reset();
    struct Case {
        const char* type;
        const char* op;
        std::size_t value, hi;
        const char* refused;  // nullptr = accepted
    };
    const Case cases[] = {
        {"int32", "eq", 0, 0, "value must"},
        {"int32", "eq", 2, 0, "value must"},
        {"int32", "eq", 8, 0, "value must"},
        {"int32", "gt", 1, 0, "value must"},
        {"uint64", "lt", 4, 0, "value must"},
        {"float", "eq", 8, 0, "value must"},
        {"int32", "between", 4, 1, "value_hi must"},
        {"string", "eq", 0, 0, "value must"},
        {"string", "eq", 33, 0, "value must"},
        {"utf16", "eq", 300 * 1024, 0, "value must"},  // made a later refine loop forever
        {"int32", "eq", 4, 0, nullptr},
        {"int8", "eq", 1, 0, nullptr},
        {"int32", "between", 4, 4, nullptr},
        {"int32", "unknown", 0, 0, nullptr},
        {"string", "eq", 32, 0, nullptr},
    };
    for (const auto& c : cases) {
        auto req = CreateReq("op", c.type, c.op, std::string(c.value, 'a'));
        req.set_value_hi_le(std::string(c.hi, 'b'));
        const auto resp = rpc.Create(req);
        const bool ok = c.refused ? !resp.status().ok() && Has(resp.status().error(), c.refused)
                                  : resp.status().ok();
        CHECK(ok);
        if (!ok)
            std::fprintf(stderr, "  case %s %s value=%zu hi=%zu\n", c.type, c.op, c.value, c.hi);
        if (resp.status().ok()) {
            rpc.Wait("op");  // let an accepted scan run its probe
            rpc.Drop("op");
        }
    }
}

// Read from a null pointer before the check existed.
void TestCreateEmptyOperand(Rpc& rpc)
{
    rpc.Reset();
    for (const char* type : {"int32", "double"}) {
        const auto resp = rpc.Create(CreateReq("em", type, "lt"));
        CHECK(!resp.status().ok() && Has(resp.status().error(), "value must"));
        if (resp.status().ok()) {
            rpc.Wait("em");
            rpc.Drop("em");
        }
    }
}

void TestRefineOperands(Rpc& rpc)
{
    rpc.Reset();
    CHECK(rpc.Create(CreateReq("r", "uint32", "eq", Bytes(NEEDLE, 4))).status().ok());
    CHECK(rpc.Wait("r") == "done");
    const std::string four = Bytes(NEEDLE, 4), two = Bytes(NEEDLE, 2), eight = Bytes(NEEDLE, 8);
    rpc.CheckRefused("r", rpc.Refine("r", "eq", two), "value must", 3);
    rpc.CheckRefused("r", rpc.Refine("r", "eq", eight), "value must", 3);
    rpc.CheckRefused("r", rpc.Refine("r", "gt", Bytes(1, 1)), "value must", 3);
    rpc.CheckRefused("r", rpc.Refine("r", "between", four, two), "value_hi must", 3);
    rpc.CheckRefused("r", rpc.Refine("r", "increased_by", {}, {}, Bytes(0, 2)), "delta must", 3);
    rpc.CheckRefused("r", rpc.Refine("r", "decreased_by", {}, {}, Bytes(0, 8)), "delta must", 3);
    // an operand the op does not read is ignored
    auto resp = rpc.Refine("r", "unchanged", two);
    CHECK(resp.status().ok() && resp.hit_count() == 3);
    resp = rpc.Refine("r", "increased_by", {}, {}, Bytes(0, 4));
    CHECK(resp.status().ok() && resp.hit_count() == 3);
    rpc.Drop("r");
}

// Read from a null pointer before the check existed.
void TestRefineEmptyOperand(Rpc& rpc)
{
    rpc.Reset();
    CHECK(rpc.Create(CreateReq("re", "int32", "eq", Bytes(NEEDLE, 4))).status().ok());
    CHECK(rpc.Wait("re") == "done");
    rpc.CheckRefused("re", rpc.Refine("re", "increased_by"), "delta must", 3);
    rpc.CheckRefused("re", rpc.Refine("re", "eq"), "value must", 3);
    rpc.Drop("re");
}

// A string refine must use the first scan's length: the stored hits hold
// that many bytes.
void TestRefineStringOperands(Rpc& rpc)
{
    rpc.Reset();
    rpc.mem.Poke(BASE + 0x301, "abcd", 4);
    rpc.mem.Poke(BASE + PAGE + 7, "abcd", 4);
    auto req = CreateReq("s", "string", "eq", "abcd");
    req.set_align(1);
    CHECK(rpc.Create(req).status().ok());
    CHECK(rpc.Wait("s") == "done");
    rpc.CheckRefused("s", rpc.Refine("s", "eq", "ab"), "value must", 2);
    rpc.CheckRefused("s", rpc.Refine("s", "eq", "abcdef"), "value must", 2);
    rpc.CheckRefused("s", rpc.Refine("s", "eq"), "value must", 2);
    auto resp = rpc.Refine("s", "eq", "abcd");
    CHECK(resp.status().ok() && resp.hit_count() == 2);
    resp = rpc.Refine("s", "changed");
    CHECK(resp.status().ok() && resp.hit_count() == 0);
    rpc.Drop("s");
}

void TestSpanWrap(Rpc& rpc)
{
    rpc.Reset();
    auto with_span = [](std::uint64_t va, std::uint64_t size) {
        auto req = CreateReq("sp", "uint32", "eq", Bytes(NEEDLE, 4));
        req.mutable_spans(0)->set_va(va);
        req.mutable_spans(0)->set_size(size);
        return req;
    };
    for (const auto& req : {with_span(0ULL - PAGE, 2 * PAGE), with_span(PAGE, ~0ULL)}) {
        const auto resp = rpc.Create(req);
        CHECK(!resp.status().ok() && Has(resp.status().error(), "span"));
        if (resp.status().ok()) rpc.Drop("sp");
    }
    // ending exactly at 2^64 is not a wrap
    CHECK(rpc.Create(with_span(0ULL - PAGE, PAGE)).status().ok());
    CHECK(rpc.Wait("sp") == "done");
    rpc.Drop("sp");
}

void TestZeroDefaults(Rpc& rpc)
{
    rpc.Reset();
    auto req = CreateReq("z", "uint32", "eq", Bytes(NEEDLE, 4));
    req.set_align(0);
    req.set_max_results(0);
    CHECK(rpc.Create(req).status().ok());
    CHECK(rpc.Wait("z") == "done");
    CHECK(rpc.Status("z").hit_count() == 3);
    rpc.Drop("z");
}

// A first scan that failed has no hits or previous values to refine.
void TestRefineFailedScan(Rpc& rpc)
{
    rpc.Reset();
    auto req = CreateReq("f", "int8", "between", Bytes(1, 1));
    req.set_value_hi_le(Bytes(2, 1));
    CHECK(rpc.Create(req).status().ok());
    CHECK(rpc.Wait("f") == "error");
    rpc.CheckRefused("f", rpc.Refine("f", "changed"), "failed", 0);
    rpc.Drop("f");
}

void TestRefineAfterCancel(Rpc& rpc)
{
    // Cancel that arrives after the scan has finished
    rpc.Reset();
    CHECK(rpc.Create(CreateReq("x", "uint32", "eq", Bytes(NEEDLE, 4))).status().ok());
    CHECK(rpc.Wait("x") == "done");
    rpc.Cancel("x");
    auto resp = rpc.Refine("x", "unchanged");
    CHECK(resp.status().ok() && resp.hit_count() == 3 && resp.status_s() == "done");
    rpc.Drop("x");

    // cancel during the first scan, then refine what it had found
    rpc.Reset();
    const std::size_t before = rpc.mem.calls;
    rpc.mem.on_read = [&] { if (rpc.mem.calls == before + 50) rpc.Cancel("y"); };
    auto req = CreateReq("y", "uint32", "eq", Bytes(NEEDLE, 4));
    req.mutable_spans(0)->set_size(4096 * MIB);
    CHECK(rpc.Create(req).status().ok());
    CHECK(rpc.Wait("y") == "cancelled");
    rpc.mem.on_read = nullptr;
    CHECK(rpc.Status("y").hit_count() == 3);
    resp = rpc.Refine("y", "unchanged");
    CHECK(resp.status().ok() && resp.hit_count() == 3 && resp.status_s() == "cancelled");
    rpc.Drop("y");
}

void TestFetchPaging(Rpc& rpc)
{
    rpc.Reset();
    CHECK(rpc.Create(CreateReq("p", "uint32", "eq", Bytes(NEEDLE, 4))).status().ok());
    CHECK(rpc.Wait("p") == "done");
    CHECK(rpc.FetchRows("p", 1, 1) == 2);
    CHECK(rpc.FetchRows("p", 1, ~0ULL) == 2);  // offset + limit overflows
    rpc.Drop("p");
}

// An exception in the detached worker (in practice bad_alloc, from a large
// max_results) must fail the scan, not end the process.
void TestWorkerException(Rpc& rpc)
{
    rpc.Reset();
    rpc.mem.Map(BASE, 2 * MIB);
    const std::size_t before = rpc.mem.calls;
    rpc.mem.on_read = [&] { if (rpc.mem.calls == before + 2) throw std::bad_alloc(); };
    auto req = CreateReq("w", "uint32", "unknown");
    req.mutable_spans(0)->set_size(2 * MIB);
    req.set_max_results(1ULL << 30);
    CHECK(rpc.Create(req).status().ok());
    CHECK(rpc.Wait("w") == "error");
    const auto st = rpc.Status("w");
    CHECK(st.hit_count() == 0 && !st.error().empty());
    CHECK(rpc.FetchRows("w") == 0);
    rpc.Drop("w");
    rpc.mem.on_read = nullptr;
}

// The final write of a spilled snapshot, and its failure.
void TestFinalSpill()
{
    FakeMem m;
    m.Map(BASE, PAGE);
    m.Put(BASE);
    m.Put(BASE + 8);
    const auto dir = std::filesystem::temp_directory_path() / "pry-scan-tests" / "spill";
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);

    auto e = MakeEntry({{BASE, PAGE}});
    e->spilled = true;
    e->spill_dir = dir;
    pry::scan::RunFirstScan(e, m.Reader());
    CHECK(e->status == ScanStatus::Done && e->error.empty());
    CHECK(std::filesystem::file_size(dir / "raw.gen00.bin", ec) == 8);

    e = MakeEntry({{BASE, PAGE}});
    e->spilled = true;
    e->spill_dir = dir / "raw.gen00.bin" / "sub";  // below a file: cannot be created
    pry::scan::RunFirstScan(e, m.Reader());
    CHECK(e->status == ScanStatus::Done && Has(e->error, "spill"));
    std::filesystem::remove_all(dir, ec);
}

}  // namespace

// An argument runs only the test of that name.
int main(int argc, char** argv)
{
    Rpc rpc;
    const std::pair<const char*, std::function<void()>> tests[] = {
        {"cap", TestCap},
        {"hole", [] { TestHoleInsideChunk(FakeMem::Mode::AllOrNothing); }},
        {"hole-partial", [] { TestHoleInsideChunk(FakeMem::Mode::PartialPrefix); }},
        {"hole-short", [] { TestHoleInsideChunk(FakeMem::Mode::ShortOk); }},
        {"unaligned", TestUnalignedSpan},
        {"across-hole", TestNothingAcrossAHole},
        {"across-chunk", TestAcrossChunkBoundary},
        {"large-hole", TestLargeHole},
        {"top", TestTopOfAddressSpace},
        {"cancel-hole", TestCancelInHole},
        {"random", TestRandom},
        {"refine-gap", [] { TestRefineAcrossGap(FakeMem::Mode::AllOrNothing); }},
        {"refine-gap-partial", [] { TestRefineAcrossGap(FakeMem::Mode::PartialPrefix); }},
        {"refine-cancel", TestRefineCancelDuringRereads},
        {"final-spill", TestFinalSpill},
        {"rpc-status", [&] { TestServiceStatus(rpc); }},
        {"create-operands", [&] { TestCreateOperands(rpc); }},
        {"create-empty", [&] { TestCreateEmptyOperand(rpc); }},
        {"refine-operands", [&] { TestRefineOperands(rpc); }},
        {"refine-empty", [&] { TestRefineEmptyOperand(rpc); }},
        {"refine-string", [&] { TestRefineStringOperands(rpc); }},
        {"span-wrap", [&] { TestSpanWrap(rpc); }},
        {"zero-defaults", [&] { TestZeroDefaults(rpc); }},
        {"refine-failed-scan", [&] { TestRefineFailedScan(rpc); }},
        {"refine-after-cancel", [&] { TestRefineAfterCancel(rpc); }},
        {"fetch-paging", [&] { TestFetchPaging(rpc); }},
        {"worker-exception", [&] { TestWorkerException(rpc); }},
    };
    for (const auto& [name, run] : tests)
        if (argc < 2 || std::strcmp(argv[1], name) == 0) run();
    std::printf("%d checks, %d failures\n", g_checks.load(), g_failures.load());
    return g_failures ? 1 : 0;
}
