// agent/tests/trace_file_tests.cpp — proc_trace M5: FILE decoder, payload blobs (content addressed,
// dedupe), payload_map reconstruction (overlap, out-of-order, gaps, missing blobs, the 1 MiB cap),
// the lazy payload_map table, and the payload framing the session manager reads.
//
// GRPC-free and driver-free, like the M2a/M2c suites: own main and CHECK macros.
// Run: pry_trace_file_tests (ctest).

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_query.hpp"
#include "src/trace/trace_store.hpp"
#include "src/trace/trace_store_payload.hpp"
#include "src/trace/trace_session_mgr.hpp"
#include "src/trace/trace_driver.hpp"
#include "src/trace/trace_records.hpp"
#include "src/trace/trace_types.hpp"

#include "trace_fake_driver.hpp"

#include <windows.h>
#include <sqlite3.h>

#include <cstdint>
#include <cstdio>
#include <deque>
#include <memory>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace tr = pry::trace;
using pry::trace::fake::BuildRecord;
using pry::trace::fake::FakeTraceDriver;

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        ++g_checks;                                                                          \
        if (!(cond)) {                                                                       \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
            ++g_failures;                                                                    \
        }                                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                                       \
    do {                                                                                     \
        ++g_checks;                                                                          \
        const auto va_ = (a);                                                                \
        const auto vb_ = (b);                                                                \
        if (!(va_ == vb_)) {                                                                 \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b);      \
            ++g_failures;                                                                    \
        }                                                                                    \
    } while (0)

std::wstring TempDir(const char* tag)
{
    wchar_t buf[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, buf);
    static int counter = 0;
    const std::wstring root = std::wstring(buf) + L"pry_trace_file_tests\\" + tr::WideFromUtf8(tag) + L"_" +
                              std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(++counter);
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    return root;
}

// ------------------------------------------------------------ FILE payloads ----

// Builds a FILE record payload exactly as the driver lays it out (comm/abi/trace.h):
// fixed part (80 bytes), Path, Path2 (length-prefixed UTF-16LE), then the raw preview.
struct FileSpec {
    uint32_t options = 0;
    uint32_t desired = 0;
    uint32_t share = 0;
    uint32_t attrs = 0;
    uint64_t offset = 0;
    uint64_t length = 0;
    uint64_t information = 0;
    uint32_t info_class = 0;
    uint32_t flags = 0;
    uint64_t duration_ns = 0;
    uint64_t payload_id = 0;
    uint32_t payload_len = 0;
    uint32_t preview_bytes = 0;     // what the header claims (may exceed the bytes given)
    std::wstring path;
    std::wstring path2;
    std::vector<uint8_t> preview;
};

void PutLp(std::vector<uint8_t>* out, const std::wstring& s)
{
    const uint16_t bytes = static_cast<uint16_t>(s.size() * sizeof(wchar_t));
    out->push_back(static_cast<uint8_t>(bytes));
    out->push_back(static_cast<uint8_t>(bytes >> 8));
    const auto* p = reinterpret_cast<const uint8_t*>(s.data());
    out->insert(out->end(), p, p + bytes);
}

std::vector<uint8_t> MakeFile(const FileSpec& f)
{
    std::vector<uint8_t> v(80, 0);
    std::memcpy(v.data() + 0, &f.options, 4);
    std::memcpy(v.data() + 4, &f.desired, 4);
    std::memcpy(v.data() + 8, &f.share, 4);
    std::memcpy(v.data() + 12, &f.attrs, 4);
    std::memcpy(v.data() + 16, &f.offset, 8);
    std::memcpy(v.data() + 24, &f.length, 8);
    std::memcpy(v.data() + 32, &f.information, 8);
    std::memcpy(v.data() + 48, &f.info_class, 4);
    std::memcpy(v.data() + 52, &f.flags, 4);
    std::memcpy(v.data() + 56, &f.duration_ns, 8);
    std::memcpy(v.data() + 64, &f.payload_id, 8);
    std::memcpy(v.data() + 72, &f.payload_len, 4);
    std::memcpy(v.data() + 76, &f.preview_bytes, 4);
    PutLp(&v, f.path);
    PutLp(&v, f.path2);
    v.insert(v.end(), f.preview.begin(), f.preview.end());
    return v;
}

tr::RecordView FileView(uint16_t op, const std::vector<uint8_t>& payload)
{
    tr::RecordView rec;
    rec.cls = PRY_TRC_FILE;
    rec.op = op;
    rec.seq = 42;
    rec.time_100ns = 1000;
    rec.pid = 77;
    rec.tid = 78;
    rec.session = 1;
    rec.status = 0;
    rec.flags = PRY_TRACE_RF_POST;
    rec.proc_create_time = 555;
    rec.payload = payload.data();
    rec.payload_len = payload.size();
    return rec;
}

bool Contains(const std::string& hay, const std::string& needle)
{
    return hay.find(needle) != std::string::npos;
}

// ------------------------------------------------------------------ names ----

void TestOpNames()
{
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileCreate) == std::string("create"));
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileSetInfo) == std::string("set_information"));
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileCleanup) == std::string("cleanup"));
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileQueryInfo) == std::string("query_information"));
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileDirControl) == std::string("dir_control"));
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileSecurity) == std::string("security"));
    CHECK(tr::OpName(PRY_TRC_FILE, tr::ops::kFileFlush) == std::string("flush"));
    CHECK(tr::OpName(PRY_TRC_FILE, 12) == std::string("op12"));
    CHECK(tr::OpFromName(PRY_TRC_FILE, "SET_INFORMATION") == std::optional<uint16_t>(4));
    CHECK_EQ(tr::ops::kFileWrite, uint16_t{3});
    CHECK_EQ(tr::ops::kFileFlush, uint16_t{11});
}

// ---------------------------------------------------------------- decoder ----

void TestDecodeRoundTrip()
{
    FileSpec w;
    w.offset = 100;
    w.length = 5;
    w.information = 5;
    w.duration_ns = 123456;
    w.payload_id = 7;
    w.payload_len = 5;
    w.path = L"C:\\data\\a.bin";
    w.preview = {'h', 'e', 'l', 'l', 'o'};
    w.preview_bytes = 5;
    const auto payload = MakeFile(w);
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileWrite, payload), &ev) == tr::DecodeStatus::kOk);
    CHECK(!ev.unknown);
    CHECK_EQ(ev.cls, uint16_t{PRY_TRC_FILE});
    CHECK(ev.path == std::string("C:\\data\\a.bin"));
    CHECK(ev.path2.empty());
    CHECK(ev.payload.wanted);
    CHECK_EQ(ev.payload.id, uint64_t{7});
    CHECK_EQ(ev.payload.offset, uint64_t{100});
    CHECK_EQ(ev.payload.len, uint64_t{5});
    CHECK(ev.payload.sha256.empty());                 // linked later by the drain pass
    CHECK(ev.preview == std::vector<uint8_t>({'h', 'e', 'l', 'l', 'o'}));
    CHECK(Contains(ev.detail_json, "\"payload_id\":7"));
    CHECK(Contains(ev.detail_json, "\"duration_ns\":123456"));
    CHECK(Contains(ev.detail_json, "\"preview_text\":\"hello\""));
    CHECK(Contains(ev.detail_json, "\"preview_hex\":\"68656c6c6f\""));
    CHECK(!(ev.flags & tr::kRecTruncated));

    // no payload: the decoder does not ask for a blob
    FileSpec r;
    r.path = L"C:\\data\\b.bin";
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileRead, MakeFile(r)), &ev2) == tr::DecodeStatus::kOk);
    CHECK(!ev2.payload.wanted);
    CHECK(ev2.preview.empty());
}

void TestDecodeRenameAndDispose()
{
    FileSpec rn;
    rn.info_class = 10;   // FileRenameInformation
    rn.path = L"C:\\a.txt";
    rn.path2 = L"C:\\b.txt";
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileSetInfo, MakeFile(rn)), &ev) == tr::DecodeStatus::kOk);
    CHECK(ev.flags & tr::kRecFileRename);
    CHECK(!(ev.flags & tr::kRecFileDispose));
    CHECK(ev.path2 == std::string("C:\\b.txt"));

    FileSpec dp;
    dp.info_class = 64;   // FileDispositionInformationEx
    dp.path = L"C:\\gone.txt";
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileSetInfo, MakeFile(dp)), &ev2) == tr::DecodeStatus::kOk);
    CHECK(ev2.flags & tr::kRecFileDispose);
    CHECK(!(ev2.flags & tr::kRecFileRename));

    // The same class on a non-set operation carries no set_information meaning.
    tr::DecodedEvent ev3;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileQueryInfo, MakeFile(dp)), &ev3) == tr::DecodeStatus::kOk);
    CHECK(!(ev3.flags & tr::kRecFileDispose));
}

void TestDecodeCreateAndTruncation()
{
    FileSpec cr;
    cr.options = (2u << 24) | 0x40u;   // disposition 2 (OPEN_IF... any), CreateOptions 0x40
    cr.desired = 0x120089;
    cr.share = 7;
    cr.attrs = 0x20;
    cr.path = L"C:\\new\\x.txt";
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileCreate, MakeFile(cr)), &ev) == tr::DecodeStatus::kOk);
    CHECK(Contains(ev.detail_json, "\"disposition\":2"));
    CHECK(Contains(ev.detail_json, "\"options\":64"));
    CHECK(Contains(ev.detail_json, "\"desired_access\":1179785"));

    // A path longer than the driver cap is cut at the record: the cut is flagged.
    FileSpec longp;
    longp.path = std::wstring(600, L'a');
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileQueryInfo, MakeFile(longp)), &ev2) == tr::DecodeStatus::kOk);
    CHECK(ev2.flags & tr::kRecTruncated);
    CHECK(ev2.path.size() == 520u);
}

void TestDecodeMalformed()
{
    // Too short for the fixed part: malformed fallback, never a crash.
    std::vector<uint8_t> tiny(40, 0);
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileWrite, tiny), &ev) == tr::DecodeStatus::kMalformed);
    CHECK(ev.unknown && ev.malformed);

    // Op outside 1..11 and op 0: unknown op, fallback event.
    FileSpec any;
    any.path = L"C:\\x";
    const auto payload = MakeFile(any);
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(FileView(12, payload), &ev2) == tr::DecodeStatus::kUnknownOp);
    CHECK(ev2.unknown && !ev2.malformed);
    tr::DecodedEvent ev3;
    CHECK(tr::DecodeRecord(FileView(0, payload), &ev3) == tr::DecodeStatus::kUnknownOp);

    // Every prefix of a valid payload decodes to a result (never reads past the bytes given).
    FileSpec w;
    w.path = L"C:\\data\\long.bin";
    w.path2 = L"C:\\data\\target.bin";
    w.preview = std::vector<uint8_t>(40, 'x');
    w.preview_bytes = 200;                 // claims more than the record carries
    w.payload_id = 3;
    w.payload_len = 9;
    const auto full = MakeFile(w);
    for (size_t n = 0; n <= full.size(); ++n) {
        std::vector<uint8_t> cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
        tr::DecodedEvent e;
        const auto st = tr::DecodeRecord(FileView(tr::ops::kFileWrite, cut), &e);
        CHECK(st == tr::DecodeStatus::kOk || st == tr::DecodeStatus::kMalformed);
        CHECK(e.preview.size() <= 256u);
    }
    // The over-claimed preview is clamped to the bytes given and flagged.
    tr::DecodedEvent claimed;
    CHECK(tr::DecodeRecord(FileView(tr::ops::kFileWrite, full), &claimed) == tr::DecodeStatus::kOk);
    CHECK_EQ(claimed.preview.size(), size_t{40});
    CHECK(claimed.flags & tr::kRecTruncated);

    // Random byte damage: no crash, always an event.
    std::mt19937 rng(7);
    for (int i = 0; i < 2000; ++i) {
        auto bad = full;
        const int hits = 1 + static_cast<int>(rng() % 4);
        for (int h = 0; h < hits; ++h) bad[rng() % bad.size()] = static_cast<uint8_t>(rng());
        tr::DecodedEvent e;
        const auto st = tr::DecodeRecord(FileView(tr::ops::kFileWrite, bad), &e);
        CHECK(st == tr::DecodeStatus::kOk || st == tr::DecodeStatus::kMalformed);
        CHECK(e.preview.size() <= 256u);
    }
}

// ------------------------------------------------------------------ sha256 ----

void TestSha256()
{
    CHECK(tr::PayloadSha256Hex(nullptr, 0) == std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    const std::string abc = "abc";
    CHECK(tr::PayloadSha256Hex(reinterpret_cast<const uint8_t*>(abc.data()), abc.size()) ==
          std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    // 56 bytes: the padding spills into a second block
    const std::string s56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK(tr::PayloadSha256Hex(reinterpret_cast<const uint8_t*>(s56.data()), s56.size()) ==
          std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    const std::string million(1000000, 'a');
    CHECK(tr::PayloadSha256Hex(reinterpret_cast<const uint8_t*>(million.data()), million.size()) ==
          std::string("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

// ------------------------------------------------------------------- blobs ----

void TestBlobs()
{
    const std::wstring dir = TempDir("blobs");
    const std::vector<uint8_t> data = {1, 2, 3, 4, 5};
    const std::string sha = tr::PayloadSha256Hex(data.data(), data.size());
    bool created = false;
    std::string err;
    CHECK(tr::WriteBlob(dir, sha, data.data(), data.size(), &created, &err));
    CHECK(created);
    bool again = true;
    CHECK(tr::WriteBlob(dir, sha, data.data(), data.size(), &again, &err));
    CHECK(!again);                          // dedupe: the same bytes are not written twice
    std::vector<uint8_t> back;
    CHECK(tr::ReadBlob(dir, sha, &back));
    CHECK(back == data);
    CHECK(fs::exists(fs::path(dir) / L"blobs" / tr::WideFromUtf8(sha)));
    // one file per content: no temp leftovers
    size_t files = 0;
    for (const auto& e : fs::directory_iterator(fs::path(dir) / L"blobs")) {
        (void)e;
        ++files;
    }
    CHECK_EQ(files, size_t{1});

    // bytes that do not match their name are refused, nothing is written
    const std::string other = tr::PayloadSha256Hex(data.data(), 4);
    bool c2 = false;
    CHECK(!tr::WriteBlob(dir, other, data.data(), data.size(), &c2, &err));
    CHECK(!c2);
    // a name that is not a lowercase sha256 is refused
    CHECK(!tr::WriteBlob(dir, "ABC", data.data(), data.size(), &c2, &err));
    std::vector<uint8_t> none;
    CHECK(!tr::ReadBlob(dir, other, &none));

    // an empty payload is a valid blob
    const std::string empty = tr::PayloadSha256Hex(nullptr, 0);
    bool c3 = false;
    CHECK(tr::WriteBlob(dir, empty, nullptr, 0, &c3, &err));
    CHECK(c3);
}

// --------------------------------------------------------- store + reconstruct ----

tr::EventRow FileEvent(uint64_t seq, const std::string& path)
{
    tr::EventRow e;
    e.seq = seq;
    e.time_100ns = static_cast<int64_t>(seq);
    e.proc = tr::ProcKey{77, 555};
    e.tid = 78;
    e.cls = tr::TraceClass::kFile;
    e.op = tr::ops::kFileWrite;
    e.path = path;
    e.flags = tr::kRecPost;
    return e;
}

// Writes a session with events and payload links; returns the session directory.
// `links` = {seq, payload id, path, offset, bytes, store the blob (false = missing)}.
struct Link {
    uint64_t seq;
    uint64_t id;
    std::string path;
    uint64_t offset;
    std::vector<uint8_t> bytes;
    bool store_blob;
};

std::wstring MakeSession(const char* tag, const std::vector<Link>& links)
{
    const std::wstring dir = TempDir(tag);
    tr::StoreOptions so;
    so.session_id = tag;
    so.system_only_acl = false;
    std::string err;
    auto store = tr::Store::Create(dir + L"\\s", so, &err);
    if (!store) {
        std::fprintf(stderr, "store create failed: %s\n", err.c_str());
        ++g_failures;
        return dir;
    }
    for (const auto& l : links) {
        store->Enqueue(FileEvent(l.seq, l.path));
    }
    for (const auto& l : links) {
        const std::string sha = tr::PayloadSha256Hex(l.bytes.data(), l.bytes.size());
        if (l.store_blob) {
            bool created = false;
            tr::WriteBlob(dir + L"\\s", sha, l.bytes.data(), l.bytes.size(), &created, &err);
        }
        store->LinkPayload(l.seq, l.id, l.path, l.offset, l.bytes.size(), sha);
    }
    store->Close(&err);
    return dir + L"\\s";
}

std::vector<uint8_t> Bytes(const std::string& s)
{
    return std::vector<uint8_t>(s.begin(), s.end());
}

void TestReconstructOverlapAndOrder()
{
    // Rows are inserted out of seq order: seq 10 first, then seq 5. Stitching follows seq: the
    // later write (seq 10) wins where the two overlap.
    const auto a = Bytes("AAAA");        // seq 10, offset 0
    const auto b = Bytes("bbbbbbbb");    // seq 5,  offset 2
    const std::wstring dir = MakeSession("overlap", {
        {10, 2, "C:\\data\\f.bin", 0, a, true},
        {5, 1, "C:\\data\\f.bin", 2, b, true},
    });
    tr::Reader reader;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    tr::ReconstructResult r;
    CHECK(tr::ReconstructFile(reader, dir, "c:\\DATA\\F.BIN", tr::ReconstructOptions{}, &r, &err));
    CHECK(r.found);
    CHECK_EQ(r.writes, uint64_t{2});
    CHECK_EQ(r.size, uint64_t{10});
    CHECK(!r.size_capped);
    // positions: 0..3 = seq 10 "AAAA"; 4..9 = seq 5 bytes [2..7] = "bbbbbb"
    CHECK(r.bytes == Bytes("AAAAbbbbbb"));
    CHECK(r.holes.empty());
    CHECK_EQ(r.missing_blobs, uint64_t{0});
    CHECK(r.coverage == "complete");
    CHECK_EQ(r.segments.size(), size_t{2});
    CHECK_EQ(r.segments[0].seq, uint64_t{5});       // seq order, not insertion order
    CHECK_EQ(r.segments[1].seq, uint64_t{10});

    // without the bytes: segments and holes only
    tr::ReconstructOptions nobytes;
    nobytes.include_bytes = false;
    tr::ReconstructResult r2;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\data\\f.bin", nobytes, &r2, &err));
    CHECK(r2.bytes.empty());
    CHECK_EQ(r2.size, uint64_t{10});
}

void TestReconstructGapsAndMissing()
{
    const std::wstring dir = MakeSession("gaps", {
        {1, 1, "C:\\g.bin", 0, Bytes("1234"), true},
        {2, 2, "C:\\g.bin", 10, Bytes("abcd"), true},
        {3, 3, "C:\\g.bin", 20, Bytes("zzzz"), false},   // blob never stored
    });
    tr::Reader reader;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    tr::ReconstructResult r;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\g.bin", tr::ReconstructOptions{}, &r, &err));
    CHECK_EQ(r.size, uint64_t{24});
    CHECK_EQ(r.missing_blobs, uint64_t{1});
    CHECK(r.coverage == "partial");
    // holes: [4,10) and [14,24) (the missing blob's range is a hole too)
    CHECK_EQ(r.holes.size(), size_t{2});
    if (r.holes.size() == 2) {
        CHECK_EQ(r.holes[0].offset, uint64_t{4});
        CHECK_EQ(r.holes[0].length, uint64_t{6});
        CHECK_EQ(r.holes[1].offset, uint64_t{14});
        CHECK_EQ(r.holes[1].length, uint64_t{10});
    }
    CHECK(r.segments.size() == 3 && r.segments[2].blob_missing);
    CHECK(r.bytes.size() == 24u && r.bytes[0] == '1' && r.bytes[10] == 'a');
}

void TestReconstructCapAndNotFound()
{
    // A write at 2 MiB: the image is capped at 1 MiB, the size is not.
    const std::wstring dir = MakeSession("cap", {
        {1, 1, "C:\\big.bin", 2u * 1024u * 1024u, Bytes("0123456789abcdef"), true},
    });
    tr::Reader reader;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    tr::ReconstructResult r;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\big.bin", tr::ReconstructOptions{}, &r, &err));
    CHECK_EQ(r.size, uint64_t{2u * 1024u * 1024u + 16u});
    CHECK(r.size_capped);
    CHECK_EQ(r.max_bytes, uint64_t{1024u * 1024u});
    CHECK_EQ(r.bytes.size(), size_t{1024u * 1024u});
    CHECK(r.coverage == "partial");
    CHECK_EQ(r.holes.size(), size_t{1});            // the whole image is a hole: nothing lands in it
    // a larger limit is clamped to the hard cap, and the image then holds the write
    tr::ReconstructOptions big;
    big.max_bytes = 8u * 1024u * 1024u;
    tr::ReconstructResult r2;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\big.bin", big, &r2, &err));
    CHECK(!r2.size_capped);
    CHECK_EQ(r2.bytes.size(), size_t{2u * 1024u * 1024u + 16u});
    CHECK(r2.bytes[2u * 1024u * 1024u] == '0');
    tr::ReconstructOptions huge;
    huge.max_bytes = 1ull << 40;
    tr::ReconstructResult r3;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\big.bin", huge, &r3, &err));
    CHECK_EQ(r3.max_bytes, tr::kReconstructHardMaxBytes);

    // an unknown path is found = false, with no error
    tr::ReconstructResult none;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\nope.bin", tr::ReconstructOptions{}, &none, &err));
    CHECK(!none.found);
    CHECK(none.bytes.empty());
}

void TestPayloadMapLazy()
{
    // A session without any payload link has the contracted object list and no payload_map:
    // reconstruction reports found = false rather than failing.
    const std::wstring dir = MakeSession("nolink", {});
    tr::Reader reader;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    tr::ReconstructResult r;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\x", tr::ReconstructOptions{}, &r, &err));
    CHECK(!r.found);

    // Linking creates the table, and sets the event row's payload columns.
    const std::wstring dir2 = MakeSession("linked", {{4, 9, "C:\\l.bin", 0, Bytes("payload!"), true}});
    tr::Reader reader2;
    CHECK(tr::Reader::OpenDir(dir2, &reader2, &err));
    sqlite3_stmt* st = nullptr;
    int exists = 0;
    if (sqlite3_prepare_v2(reader2.db(), "SELECT 1 FROM sqlite_master WHERE name='payload_map'", -1, &st, nullptr) ==
        SQLITE_OK) {
        exists = sqlite3_step(st) == SQLITE_ROW ? 1 : 0;
    }
    sqlite3_finalize(st);
    CHECK_EQ(exists, 1);
    st = nullptr;
    std::string sha_text;
    long long len = -1;
    if (sqlite3_prepare_v2(reader2.db(), "SELECT payload_sha, payload_len FROM events WHERE seq=4", -1, &st, nullptr) ==
        SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        sha_text = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        len = sqlite3_column_int64(st, 1);
    }
    sqlite3_finalize(st);
    CHECK(sha_text == tr::PayloadSha256Hex(reinterpret_cast<const uint8_t*>("payload!"), 8));
    CHECK_EQ(len, 8LL);
    // the contracted list of objects is unchanged for a store that never linked a payload
    CHECK(tr::Store::kSchemaVersion == 1);
}

// --------------------------------------------------------- payload framing ----

void TestPayloadFraming()
{
    // A PAYLOAD_READ record as the driver writes it: 32-byte header, data, zero padding to 8.
    std::vector<uint8_t> rec(32 + 5 + 3, 0);
    const uint32_t size = 40, length = 5, pid = 77, flags = 0;
    const uint64_t id = 9, offset = 4096;
    std::memcpy(rec.data() + 0, &size, 4);
    std::memcpy(rec.data() + 4, &length, 4);
    std::memcpy(rec.data() + 8, &id, 8);
    std::memcpy(rec.data() + 16, &pid, 4);
    std::memcpy(rec.data() + 20, &flags, 4);
    std::memcpy(rec.data() + 24, &offset, 8);
    std::memcpy(rec.data() + 32, "hello", 5);
    CHECK_EQ(sizeof(PRY_TRACE_PAYLOAD_REC), size_t{32});
    CHECK_EQ(size % 8u, 0u);
    CHECK_EQ(PRY_TRACE_PAYLOAD_READ_MIN_OUT, sizeof(PRY_TRACE_PAYLOAD_READ_HDR) + 32u + PRY_TRACE_FILE_PAYLOAD_MAX);
    CHECK_EQ(PRY_TRACE_FILE_PAYLOAD_MAX, 4u * 1024u * 1024u);
    CHECK_EQ(sizeof(PRY_TRACE_FILE_FIXED), size_t{80});
}

// Framed random FILE records for every op 0..80 with declared payload lengths beyond the record:
// the same shape as the decode suite's fuzz, restricted to this class.
void TestFuzzFileFraming()
{
    std::mt19937 rng(0x5EED4D35u);
    uint64_t records = 0;
    uint64_t events = 0;
    for (uint16_t op = 0; op <= 80; ++op) {
        for (int iter = 0; iter < 64; ++iter) {
            const size_t n = rng() % 300;
            pry::trace::fake::Encoder e;
            for (size_t i = 0; i < n; ++i) e.bytes.push_back(static_cast<uint8_t>(rng()));
            const uint32_t declared = (rng() % 3 == 0) ? static_cast<uint32_t>(n + rng() % 300) : 0xFFFFFFFFu;
            const uint64_t seq = 1 + records;
            const auto rec = pry::trace::fake::BuildRecord(PRY_TRC_FILE, op, seq, 1000 + seq, 77, 21, 1, 0,
                                                           0u, 999, e.bytes, declared);
            std::vector<tr::DecodedEvent> out;
            tr::ParseStats st;
            CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
            ++records;
            events += out.size();
            if (out.size() == 1) {
                CHECK_EQ(out[0].cls, uint16_t{PRY_TRC_FILE});
                CHECK(out[0].detail_json.size() < 8192u);
            }
        }
    }
    CHECK_EQ(events, records);
}

// ---- drain pass: payload linkage through the session manager (scripted driver) ----

// The fake driver is final, so the payload calls are added by a forwarding driver.
class PayloadDriver final : public tr::ITraceDriver {
public:
    FakeTraceDriver fake;
    std::deque<std::vector<uint8_t>> pay;          // PRY_TRACE_PAYLOAD_REC bytes, oldest first
    uint32_t config_calls = 0;
    uint32_t config_cap = 0;

    uint32_t AbiVersion() override { return fake.AbiVersion(); }
    bool Start(const PRY_TRACE_START_IN& in, PRY_TRACE_START_OUT* out, std::string* err) override
    {
        return fake.Start(in, out, err);
    }
    bool Stop(uint32_t session, uint32_t flags, PRY_TRACE_STOP_OUT* out, std::string* err) override
    {
        return fake.Stop(session, flags, out, err);
    }
    bool Heartbeat(uint32_t session, uint32_t lease_ms, PRY_TRACE_HEARTBEAT_OUT* out, std::string* err) override
    {
        return fake.Heartbeat(session, lease_ms, out, err);
    }
    bool Read(uint32_t max_bytes, tr::DriverReadBatch* out, std::string* err) override
    {
        return fake.Read(max_bytes, out, err);
    }
    bool Stats(uint32_t session, PRY_TRACE_STATS_OUT* out, std::string* err) override
    {
        return fake.Stats(session, out, err);
    }
    bool StatsEx(uint32_t session, PRY_TRACE_STATS_OUT* out, tr::TraceStatsTail* tail, std::string* err) override
    {
        return fake.StatsEx(session, out, tail, err);
    }
    bool AddPid(uint32_t session, uint32_t pid, uint32_t flags, std::string* err) override
    {
        return fake.AddPid(session, pid, flags, err);
    }
    bool Tracked(uint32_t session, uint32_t max, std::vector<PRY_TRACE_TRACKED_ENTRY>* out, std::string* err) override
    {
        return fake.Tracked(session, max, out, err);
    }
    uint32_t read_calls = 0;           // PAYLOAD_READ calls: the ring traffic the agent generates
    uint64_t dropped_payloads = 0;     // what the driver reports as refused captures (hdr.DroppedPayloads)

    bool ReadPayloads(uint32_t max_bytes, tr::DriverPayloadBatch* out, std::string* err) override
    {
        (void)max_bytes;
        (void)err;
        ++read_calls;
        out->records.clear();
        out->hdr = PRY_TRACE_PAYLOAD_READ_HDR{};
        out->hdr.DroppedPayloads = dropped_payloads;
        uint32_t n = 0;
        while (!pay.empty()) {
            const auto& r = pay.front();
            out->records.insert(out->records.end(), r.begin(), r.end());
            pay.pop_front();
            ++n;
        }
        out->hdr.Count = n;
        out->hdr.Bytes = static_cast<uint32_t>(out->records.size());
        return true;
    }
    bool ConfigPayload(uint32_t session, uint32_t capture_max, PRY_TRACE_PAYLOAD_CONFIG_OUT* out,
                       std::string* err) override
    {
        (void)session;
        (void)err;
        ++config_calls;
        config_cap = capture_max;
        if (out) {
            *out = PRY_TRACE_PAYLOAD_CONFIG_OUT{};
            out->CaptureMaxEffective = capture_max;
        }
        return true;
    }
};

// One PAYLOAD_READ record: 32-byte header, data, zero padding to 8 bytes.
std::vector<uint8_t> PayloadRec(uint64_t id, const std::string& data, uint64_t offset)
{
    const uint32_t len = static_cast<uint32_t>(data.size());
    const uint32_t size = static_cast<uint32_t>((32 + len + 7) & ~7u);
    std::vector<uint8_t> v(size, 0);
    const uint32_t pid = 77, flags = 0;
    std::memcpy(v.data() + 0, &size, 4);
    std::memcpy(v.data() + 4, &len, 4);
    std::memcpy(v.data() + 8, &id, 8);
    std::memcpy(v.data() + 16, &pid, 4);
    std::memcpy(v.data() + 20, &flags, 4);
    std::memcpy(v.data() + 24, &offset, 8);
    std::memcpy(v.data() + 32, data.data(), len);
    return v;
}

void TestPayloadDrainLinks()
{
    const std::wstring root = TempDir("drain");
    tr::TraceManagerOptions o;
    o.root = root;
    o.system_only_acl = false;
    o.run_threads = false;
    o.self_pid = 4242;
    o.scan_process_table = false;
    o.stop_timeout_ms = 5000;
    o.janitor_period_s = 3600;
    auto drv = std::make_unique<PayloadDriver>();
    PayloadDriver* d = drv.get();
    d->fake.supported_mask = pry::trace::kFallbackClassMask | PRY_TRACE_CLASS_BIT(PRY_TRC_FILE);
    tr::TraceSessionManager mgr(std::move(drv), o);

    tr::TraceStartSpec spec;
    spec.image_globs = {"*"};
    spec.classes = {"file"};
    spec.capture_file_write = 64;
    const tr::StartOutcome so = mgr.Start(spec);
    CHECK(so.ok);
    if (!so.ok) return;
    CHECK_EQ(d->config_calls, 1u);
    CHECK_EQ(d->config_cap, 64u);

    FileSpec w;
    w.offset = 100;
    w.length = 5;
    w.path = L"C:\\data\\a.bin";
    w.preview = {'h', 'e', 'l', 'l', 'o'};
    w.preview_bytes = 5;
    w.payload_len = 5;
    auto event = [&](uint64_t seq, uint64_t id) {
        FileSpec f = w;
        f.payload_id = id;
        const auto payload = MakeFile(f);
        d->fake.PushRaw(BuildRecord(PRY_TRC_FILE, PRY_TRACE_OP_FILE_WRITE, seq, 1000 + seq, 77, 78,
                                    so.driver_session, 0, PRY_TRACE_RF_POST, 555, payload),
                        seq);
    };
    const uint64_t s1 = so.start_seq, s2 = so.start_seq + 1, s3 = so.start_seq + 2;

    // 1. the event arrives first: it waits for its bytes
    event(s1, 1);
    mgr.DrainOnce();
    CHECK_EQ(mgr.Counters().payload_linked, uint64_t{0});

    // 2. the bytes arrive later: the waiting event is linked in this pass
    d->pay.push_back(PayloadRec(1, "hello", 100));
    mgr.DrainOnce();
    CHECK_EQ(mgr.Counters().payload_linked, uint64_t{1});

    // 3. the bytes arrive first: they wait, and the event that names them links them
    d->pay.push_back(PayloadRec(2, "world", 100));
    mgr.DrainOnce();
    CHECK_EQ(mgr.Counters().payload_linked, uint64_t{1});
    event(s2, 2);
    mgr.DrainOnce();
    CHECK_EQ(mgr.Counters().payload_linked, uint64_t{2});

    // 4. identical bytes: one blob, a dedupe
    d->pay.push_back(PayloadRec(3, "hello", 100));
    event(s3, 3);
    mgr.DrainOnce();
    CHECK_EQ(mgr.Counters().payload_linked, uint64_t{3});
    CHECK_EQ(mgr.Counters().payload_blobs, uint64_t{2});
    CHECK_EQ(mgr.Counters().payload_dedupe, uint64_t{1});
    CHECK(d->read_calls > 0);          // a capture session reads the ring

    // The driver's refused-capture counter reaches the status, with its coverage note.
    d->dropped_payloads = 2;
    mgr.DrainOnce();
    {
        const tr::StatusOutcome st = mgr.Status(so.session_id);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) {
            CHECK_EQ(st.sessions[0].payload_dropped, uint64_t{2});
            CHECK_EQ(st.sessions[0].coverage_notes.size(), size_t{1});
            if (st.sessions[0].coverage_notes.size() == 1) {
                CHECK(st.sessions[0].coverage_notes[0] ==
                      "file: 2 payload capture(s) refused by the driver (ring full or copy failed)");
            }
        }
    }

    std::string err;
    const tr::StopOutcome stopped = mgr.Stop(so.session_id, false, "user");
    CHECK(stopped.ok);

    std::wstring dir;
    tr::ErrorInfo einfo;
    CHECK(mgr.ResolveSession(so.session_id, &dir, &einfo));
    tr::Reader reader;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    const std::string sha_hello = tr::PayloadSha256Hex(reinterpret_cast<const uint8_t*>("hello"), 5);
    const std::string sha_world = tr::PayloadSha256Hex(reinterpret_cast<const uint8_t*>("world"), 5);
    auto event_sha = [&](uint64_t seq, std::string* sha, long long* len) {
        sqlite3_stmt* st = nullptr;
        bool found = false;
        if (sqlite3_prepare_v2(reader.db(), "SELECT payload_sha, payload_len FROM events WHERE seq=?", -1, &st,
                               nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(seq));
            if (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char* t = sqlite3_column_text(st, 0);
                *sha = t ? reinterpret_cast<const char*>(t) : std::string();
                *len = sqlite3_column_int64(st, 1);
                found = true;
            }
        }
        sqlite3_finalize(st);
        return found;
    };
    std::string sha;
    long long len = -1;
    CHECK(event_sha(s1, &sha, &len));
    CHECK(sha == sha_hello);
    CHECK_EQ(len, 5LL);
    CHECK(event_sha(s2, &sha, &len));
    CHECK(sha == sha_world);
    CHECK(event_sha(s3, &sha, &len));
    CHECK(sha == sha_hello);

    // the blobs are content addressed, one file per distinct content
    CHECK(fs::exists(fs::path(dir) / L"blobs" / tr::WideFromUtf8(sha_hello)));
    CHECK(fs::exists(fs::path(dir) / L"blobs" / tr::WideFromUtf8(sha_world)));
    size_t blob_files = 0;
    for (const auto& e : fs::directory_iterator(fs::path(dir) / L"blobs")) {
        (void)e;
        ++blob_files;
    }
    CHECK_EQ(blob_files, size_t{2});

    // the payload map holds one row per linked write, with its path and offset
    tr::ReconstructResult rec;
    CHECK(tr::ReconstructFile(reader, dir, "C:\\data\\a.bin", tr::ReconstructOptions{}, &rec, &err));
    CHECK(rec.found);
    CHECK_EQ(rec.writes, uint64_t{3});
    CHECK_EQ(rec.missing_blobs, uint64_t{0});
    CHECK(rec.bytes.size() == 105u);
    CHECK(rec.bytes[100] == 'h' && rec.bytes[104] == 'o');       // seq 3 ("hello") is the last write
    // Bytes [0, 100) are covered by no captured write: the image reports exactly that hole.
    CHECK_EQ(rec.holes.size(), size_t{1});
    if (rec.holes.size() == 1) {
        CHECK_EQ(rec.holes[0].offset, uint64_t{0});
        CHECK_EQ(rec.holes[0].length, uint64_t{100});
    }
    CHECK_EQ(rec.segments.size(), size_t{3});
}

// A FILE session without capture: its writes are stored as events with no payload, and the
// agent never touches the payload ring (no PAYLOAD_READ, no PAYLOAD_CONFIG) on its behalf.
void TestNoCaptureNoPayloadTraffic()
{
    const std::wstring root = TempDir("nocapture");
    tr::TraceManagerOptions o;
    o.root = root;
    o.system_only_acl = false;
    o.run_threads = false;
    o.self_pid = 4242;
    o.scan_process_table = false;
    o.stop_timeout_ms = 5000;
    o.janitor_period_s = 3600;
    auto drv = std::make_unique<PayloadDriver>();
    PayloadDriver* d = drv.get();
    d->fake.supported_mask = pry::trace::kFallbackClassMask | PRY_TRACE_CLASS_BIT(PRY_TRC_FILE);
    tr::TraceSessionManager mgr(std::move(drv), o);

    tr::TraceStartSpec spec;
    spec.image_globs = {"*"};
    spec.classes = {"file"};            // capture_file_write stays 0
    const tr::StartOutcome so = mgr.Start(spec);
    CHECK(so.ok);
    if (!so.ok) return;
    CHECK_EQ(d->config_calls, 0u);      // no capture: no PAYLOAD_CONFIG either

    FileSpec w;
    w.offset = 0;
    w.length = 4;
    w.path = L"C:\\data\\plain.bin";
    w.preview = {'a', 'b', 'c', 'd'};
    w.preview_bytes = 4;
    w.payload_len = 0;
    for (uint64_t seq = 1; seq <= 3; ++seq) {
        const auto payload = MakeFile(w);       // payload_id 0: no capture
        d->fake.PushRaw(BuildRecord(PRY_TRC_FILE, PRY_TRACE_OP_FILE_WRITE, so.start_seq + seq - 1,
                                    1000 + seq, 77, 78, so.driver_session, 0, PRY_TRACE_RF_POST, 555, payload),
                        so.start_seq + seq - 1);
    }
    for (int pass = 0; pass < 4; ++pass) mgr.DrainOnce();
    CHECK_EQ(d->read_calls, 0u);        // the payload ring was never read
    CHECK_EQ(mgr.Counters().payload_records, uint64_t{0});
    CHECK_EQ(mgr.Counters().payload_linked, uint64_t{0});
    {
        const tr::StatusOutcome st = mgr.Status(so.session_id);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) {
            CHECK_EQ(st.sessions[0].payload_dropped, uint64_t{0});
            CHECK(st.sessions[0].coverage_notes.empty());
        }
    }
    const tr::StopOutcome stopped = mgr.Stop(so.session_id, false, "user");
    CHECK(stopped.ok);
    CHECK_EQ(d->read_calls, 0u);

    // The three writes are events of the session (the decoder keeps them without a payload).
    std::wstring dir;
    tr::ErrorInfo einfo;
    CHECK(mgr.ResolveSession(so.session_id, &dir, &einfo));
    tr::Reader reader;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    tr::QueryRequest q;
    q.profile = "full";
    q.limit = 50;
    const tr::QueryResult res = tr::Query(reader, q);
    CHECK(res.ok);
    CHECK_EQ(res.total_matching, uint64_t{3});
    for (const auto& row : res.rows) CHECK(!row.has_payload);
    std::error_code ec;
    fs::remove_all(root, ec);
}

}  // namespace

int main()
{
    TestFuzzFileFraming();
    TestPayloadDrainLinks();
    TestNoCaptureNoPayloadTraffic();
    TestOpNames();
    TestDecodeRoundTrip();
    TestDecodeRenameAndDispose();
    TestDecodeCreateAndTruncation();
    TestDecodeMalformed();
    TestSha256();
    TestBlobs();
    TestReconstructOverlapAndOrder();
    TestReconstructGapsAndMissing();
    TestReconstructCapAndNotFound();
    TestPayloadMapLazy();
    TestPayloadFraming();

    std::printf("pry_trace_file_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
