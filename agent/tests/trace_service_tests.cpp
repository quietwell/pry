// agent/tests/trace_service_tests.cpp — proc_trace M2b: record decoding, the session
// manager (fake driver), enrichment, store concurrency, and the Trace gRPC service
// served in-process on 127.0.0.1 and called with a generated stub.
//
// No driver is loaded and no lab machine is touched. Framework-free, like the M2a
// suite: own main and CHECK macros. Run: pry_trace_service_tests (ctest).

#include "src/grpc/services_trace.hpp"

#include "src/grpc/abi_gate.hpp"
#include "src/trace/path_norm.hpp"
#include "src/trace/trace_enrich.hpp"
#include "src/trace/trace_profile.hpp"
#include "src/trace/trace_query.hpp"
#include "src/trace/trace_records.hpp"
#include "src/trace/trace_session_mgr.hpp"
#include "src/trace/trace_store.hpp"

#include "trace_fake_driver.hpp"

#include <sqlite3.h>

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
namespace tr = pry::trace;
using pry::trace::fake::BuildRecord;
using pry::trace::fake::Encoder;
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
            std::ostringstream os_;                                                          \
            os_ << va_ << " != " << vb_;                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s : %s\n", __FILE__, __LINE__, #a, #b,  \
                         os_.str().c_str());                                                 \
            ++g_failures;                                                                    \
        }                                                                                    \
    } while (0)

std::wstring Wide(const std::string& s) { return tr::WideFromUtf8(s); }

std::wstring NewRoot(const char* tag)
{
    static int counter = 0;
    wchar_t buf[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, buf);
    std::wstring root = std::wstring(buf) + L"pry_trace_service_tests\\" + Wide(tag) + L"_" +
                        std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(++counter);
    std::error_code ec;
    fs::create_directories(root, ec);
    return root;
}

void RemoveTree(const std::wstring& root)
{
    std::error_code ec;
    fs::remove_all(root, ec);
}

tr::TraceManagerOptions Opts(const std::wstring& root, bool threads, uint32_t self_pid = 4242)
{
    tr::TraceManagerOptions o;
    o.root = root;
    o.system_only_acl = false;     // the SYSTEM-only DACL has its own check in the M2a suite
    o.run_threads = threads;
    o.self_pid = self_pid;
    o.scan_process_table = false;
    o.stop_timeout_ms = 5000;
    o.janitor_period_s = 3600;
    return o;
}

struct Rig {
    std::wstring root;
    FakeTraceDriver* fake = nullptr;             // owned by mgr
    std::unique_ptr<tr::TraceSessionManager> mgr;
};

Rig MakeRig(const char* tag, bool threads, uint32_t self_pid = 4242)
{
    Rig rig;
    rig.root = NewRoot(tag);
    auto fake = std::make_unique<FakeTraceDriver>();
    rig.fake = fake.get();
    rig.mgr = std::make_unique<tr::TraceSessionManager>(std::move(fake), Opts(rig.root, threads, self_pid));
    return rig;
}

tr::TraceStartSpec SpecAll(const char* label = "t")
{
    tr::TraceStartSpec s;
    s.image_globs = {"*"};
    s.label = label;
    return s;
}

std::wstring SessionDir(const std::wstring& root, const std::string& sid)
{
    return root + L"\\" + Wide(sid);
}

uint64_t CountRows(const std::wstring& dir, const char* profile = "full")
{
    tr::Reader r;
    std::string err;
    if (!tr::Reader::OpenDir(dir, &r, &err)) return ~uint64_t{0};
    tr::QueryRequest q;
    q.profile = profile;
    q.summary_only = true;
    const tr::QueryResult res = tr::Query(r, q);
    return res.ok ? res.total_matching : ~uint64_t{0};
}

// Commits are asynchronous (the store's writer thread): poll until the count settles.
bool WaitRows(const std::wstring& dir, uint64_t want, int timeout_ms = 5000)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        if (CountRows(dir) == want) return true;
        if (std::chrono::steady_clock::now() >= end) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

// Runs drain passes so that a stopping, lease-lapsed or capped session has time to
// reach its boundary and finalise. A fixed budget: a live session can report
// 'capped' or 'lease_expired' before its store is closed, so the state alone does
// not say when finalisation is done. Two passes are enough in these scenarios.
void PumpUntilGone(tr::TraceSessionManager& mgr, const std::string& sid, int budget = 30)
{
    (void)sid;
    for (int i = 0; i < budget; ++i) {
        mgr.DrainOnce();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

// ----------------------------------------------------------------- parser ----

const tr::TreeNode* FindTreeNode(const std::vector<tr::TreeNode>& nodes, uint32_t pid);

void TestParserKinds()
{
    // PROC create: fixed part then image and cmdline strings.
    {
        Encoder e;
        e.U32(10);            // parent pid
        e.U32(20);            // creator pid
        e.U32(21);            // creator tid
        e.U32(0x3000);        // integrity RID
        e.U32(1);             // session of proc
        e.U32(0);             // reserved
        e.U64(555);           // parent create time
        e.Str(L"\\Device\\HarddiskVolume3\\x.exe");
        e.Str(L"x.exe -a");
        const auto rec = BuildRecord(PRY_TRC_PROC, 1, 42, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK_EQ(out.size(), size_t{1});
        if (out.size() == 1) {
            const tr::DecodedEvent& d = out[0];
            CHECK_EQ(d.cls, 1);
            CHECK_EQ(d.op, 1);
            CHECK_EQ(d.seq, uint64_t{42});
            CHECK_EQ(d.pid, 77u);
            CHECK_EQ(d.tid, 21u);
            CHECK_EQ(d.session, 1u);
            CHECK_EQ(d.proc_create_time, uint64_t{999});
            CHECK(d.proc.kind == tr::ProcUpdate::Kind::kCreate);
            CHECK_EQ(d.proc.row.parent_pid, 10u);
            CHECK_EQ(d.proc.row.integrity, 0x3000u);
            CHECK_EQ(d.proc.row.parent_create_time, uint64_t{555});
            CHECK(d.path.size() >= 5 && d.path.compare(d.path.size() - 5, 5, "x.exe") == 0);
            CHECK(d.detail_json.find("\"cmdline\":\"x.exe -a\"") != std::string::npos);
            CHECK_EQ(d.flags, 0u);
            CHECK(!d.unknown);
        }
        CHECK_EQ(st.records, uint64_t{1});
        CHECK_EQ(st.truncated_strings, uint64_t{0});
        CHECK_EQ(st.unknown_records, uint64_t{0});
    }
    // PROC exit
    {
        Encoder e;
        e.U32(0xC0000005u);
        e.U32(0);
        const auto rec = BuildRecord(1, 2, 5, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, nullptr));
        CHECK(out.size() == 1 && out[0].op == 2 && out[0].seq == 5);
        CHECK(out.size() == 1 && out[0].proc.kind == tr::ProcUpdate::Kind::kExit);
        CHECK(out.size() == 1 && out[0].proc.exit_status == static_cast<int32_t>(0xC0000005u));
    }
    // THREAD create from another process: the driver sets REMOTE, the decoder keeps it.
    {
        Encoder e;
        e.U32(9001);          // thread id
        e.U32(300);           // creator pid (not the owner)
        e.U32(8);             // creator tid
        e.U32(0);
        e.U64(0x7ff600001000ull);
        const auto rec = BuildRecord(2, 1, 6, 1000, 77, 8, 1, 0, PRY_TRACE_RF_REMOTE, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, nullptr));
        CHECK(out.size() == 1);
        if (out.size() == 1) {
            CHECK(out[0].detail_json.find("\"thread_id\":9001") != std::string::npos);
            CHECK(out[0].detail_json.find("\"creator_pid\":300") != std::string::npos);
            CHECK(out[0].detail_json.find("\"start_address\":\"0x7ff600001000\"") != std::string::npos);
            CHECK(out[0].detail_json.find("\"remote\":true") != std::string::npos);
            CHECK((out[0].flags & PRY_TRACE_RF_REMOTE) != 0);
            CHECK(out[0].proc.kind == tr::ProcUpdate::Kind::kNone);
        }
    }
    // THREAD exit
    {
        Encoder e;
        e.U32(9001);
        e.U32(0);
        const auto rec = BuildRecord(2, 2, 7, 1000, 77, 9001, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, nullptr));
        CHECK(out.size() == 1 && out[0].op == 2 && out[0].detail_json == "{\"thread_id\":9001}");
    }
    // IMAGE load with the kernel flag
    {
        Encoder e;
        e.U64(0x7ff800000000ull);
        e.U64(0x200000ull);
        e.U32(1);             // kernel-mode image
        e.U32(0);
        e.Str(L"\\??\\C:\\Windows\\System32\\ntdll.dll");
        const auto rec = BuildRecord(3, 1, 8, 1000, 77, 9001, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, nullptr));
        CHECK(out.size() == 1);
        if (out.size() == 1) {
            CHECK(out[0].detail_json.find("\"base\":\"0x7ff800000000\"") != std::string::npos);
            CHECK(out[0].detail_json.find("\"size\":2097152") != std::string::npos);
            CHECK(out[0].detail_json.find("\"kernel\":true") != std::string::npos);
            CHECK(out[0].path.size() >= 9 && out[0].path.compare(out[0].path.size() - 9, 9, "ntdll.dll") == 0);
            CHECK(out[0].skip_under_root);
        }
    }
    // META gap: seq 0 is allowed (synthesized); the payload carries the loss.
    {
        Encoder e;
        e.U64(5);
        e.U64(320);
        e.U64(10);
        e.U64(14);
        const auto rec = BuildRecord(9, 1, 0, 0, 0, 0, 0, 0, 0, 0, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK(out.size() == 1);
        if (out.size() == 1) {
            CHECK(out[0].gap.present);
            CHECK_EQ(out[0].gap.dropped_records, 5u);
            CHECK_EQ(out[0].gap.dropped_bytes, 320u);
            CHECK_EQ(out[0].gap.first_lost_seq, 10u);
            CHECK_EQ(out[0].gap.last_lost_seq, 14u);
        }
        CHECK_EQ(st.bad_seq, uint64_t{0});
    }
    // META session start / stop / lease expiry: no payload, decoded as-is.
    for (uint16_t op : {uint16_t{2}, uint16_t{3}, uint16_t{4}}) {
        const auto rec = BuildRecord(9, op, 11 + op, 1000, 0, 0, 2, 0, 0, 0, {});
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, nullptr));
        CHECK(out.size() == 1 && out[0].op == op && out[0].session == 2u);
        CHECK(out.size() == 1 && out[0].detail_json == "{\"driver_session\":2}");
        CHECK(out.size() == 1 && !out[0].unknown);
    }
    // META adopted: PROC layout with the INFERRED flag.
    {
        Encoder e;
        e.U32(4);
        e.U32(0);
        e.U32(0);
        e.U32(0x2000);
        e.U32(1);
        e.U32(0);
        e.U64(0);
        e.Str(L"\\??\\C:\\old\\svc.exe");
        const auto rec = BuildRecord(9, 5, 20, 1000, 880, 0, 1, 0, PRY_TRACE_RF_INFERRED, 777, e.bytes);
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, nullptr));
        CHECK(out.size() == 1);
        if (out.size() == 1) {
            CHECK_EQ(out[0].op, 5);
            CHECK(out[0].proc.kind == tr::ProcUpdate::Kind::kAdopted);
            CHECK_EQ(out[0].proc.row.parent_pid, 4u);
            CHECK(out[0].path.size() >= 7 && out[0].path.compare(out[0].path.size() - 7, 7, "svc.exe") == 0);
            CHECK((out[0].flags & PRY_TRACE_RF_INFERRED) != 0);
        }
    }
    // A class with no decoder is not dropped: it comes back as a fallback event with its
    // payload as hex, flagged unknown, and counted. Class 12 is unassigned, so it has no decoder;
    // FILE, REG, HANDLE, OBJECT and SYSCALL have decoders now.
    {
        Encoder e;
        e.U64(1);
        const auto sys_rec = BuildRecord(12, 1, 30, 1000, 77, 9, 1, 0, 0, 999, e.bytes);
        const auto filler = BuildRecord(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, {});
        std::vector<uint8_t> both = filler;
        both.insert(both.end(), sys_rec.begin(), sys_rec.end());
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(both.data(), both.size(), 2, &out, &st));
        CHECK_EQ(out.size(), size_t{1});
        if (out.size() == 1) {
            CHECK(out[0].unknown);
            CHECK((out[0].flags & tr::kRecUnknown) != 0);
            CHECK(out[0].detail_json.find("\"reason\":\"no_decoder\"") != std::string::npos);
            CHECK(out[0].detail_json.find("\"payload_hex\":\"0100000000000000\"") != std::string::npos);
            CHECK_EQ(out[0].op, 1);
            CHECK_EQ(out[0].cls, 12);
        }
        CHECK_EQ(st.skipped_filler, uint64_t{1});
        CHECK_EQ(st.unknown_records, uint64_t{1});
    }
}

void TestParserDamage()
{
    // Truncated string: declared 200 bytes, only 10 remain in the payload.
    {
        Encoder e;
        for (int i = 0; i < 6; ++i) e.U32(0);   // 24 bytes of fixed fields
        e.U64(0);                               // 32-byte fixed part complete
        e.U16(200);
        for (int i = 0; i < 10; ++i) e.bytes.push_back(static_cast<uint8_t>('A' + i));
        const auto rec = BuildRecord(1, 1, 50, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK(out.size() == 1);
        if (out.size() == 1) {
            CHECK((out[0].flags & PRY_TRACE_RF_TRUNCATED) != 0);
            CHECK(out[0].detail_json.find("\"cmdline\":\"\"") != std::string::npos);   // the cmdline length itself was cut
            CHECK(!out[0].unknown);
        }
        CHECK(st.truncated_strings >= 1);
    }
    // Odd-padded string: an odd byte count is writer damage; the last byte is dropped.
    {
        Encoder e;
        for (int i = 0; i < 6; ++i) e.U32(0);
        e.U64(0);
        e.U16(5);
        e.bytes.insert(e.bytes.end(), {'a', 0, 'b', 0, 'c'});
        e.U16(0);                               // empty cmdline
        const auto rec = BuildRecord(1, 1, 51, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK(out.size() == 1);
        if (out.size() == 1) {
            CHECK(out[0].path.find("ab") != std::string::npos && out[0].path.find('c') == std::string::npos);
            CHECK(out[0].detail_json.find("\"cmdline\":\"\"") != std::string::npos);
        }
        CHECK(st.odd_strings >= 1);
    }
    // Fixed part too short for PROC create: a malformed payload is stored as a fallback.
    {
        Encoder e;
        e.U64(1);
        const auto rec = BuildRecord(1, 1, 52, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK_EQ(out.size(), size_t{1});
        if (out.size() == 1) {
            CHECK(out[0].unknown && out[0].malformed);
            CHECK(out[0].detail_json.find("\"reason\":\"malformed\"") != std::string::npos);
        }
        CHECK_EQ(st.malformed_payloads, uint64_t{1});
        CHECK_EQ(st.unknown_records, uint64_t{0});
    }
    // Unknown op of a known class: stored as a fallback and counted.
    {
        Encoder e;
        e.U32(1);
        const auto rec = BuildRecord(2, 9, 53, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK_EQ(out.size(), size_t{1});
        CHECK(out.size() == 1 && out[0].unknown && out[0].detail_json.find("\"reason\":\"unknown_op\"") != std::string::npos);
        CHECK_EQ(st.unknown_records, uint64_t{1});
    }
    // Impossible record size (not a multiple of 8): the batch stops, nothing decodes.
    {
        Encoder e;
        e.U64(1);
        const auto rec = BuildRecord(9, 1, 60, 1000, 0, 0, 1, 0, 0, 0, e.bytes, 0xFFFFFFFFu, 61);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(!tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK(out.empty());
        CHECK_EQ(st.malformed, uint64_t{1});
    }
    // Size larger than the buffer: refused before anything is read past the end.
    {
        const auto rec = BuildRecord(9, 2, 61, 1000, 0, 0, 1, 0, 0, 0, {}, 0xFFFFFFFFu, 4096);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(!tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK_EQ(st.malformed, uint64_t{1});
    }
    // Non-gap record with Seq 0 is refused and counted.
    {
        Encoder e;
        e.U32(1);
        e.U32(2);
        e.U32(3);
        e.U32(0);
        e.U32(0);
        e.U32(0);
        e.U64(0);
        e.Str(L"x");
        e.U16(0);
        const auto rec = BuildRecord(1, 1, 0, 1000, 77, 21, 1, 0, 0, 999, e.bytes);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK(out.empty());
        CHECK_EQ(st.bad_seq, uint64_t{1});
    }
    // PayloadLen larger than the record: clamped, flagged, still decoded.
    {
        Encoder e;
        e.U32(0);
        e.U32(0);
        e.U32(0);
        e.U32(0);
        e.U32(0);
        e.U32(0);
        e.U64(0);
        e.U16(0);
        e.U16(0);
        const auto rec = BuildRecord(1, 1, 70, 1000, 77, 21, 1, 0, 0, 999, e.bytes, 4000);
        std::vector<tr::DecodedEvent> out;
        tr::ParseStats st;
        CHECK(tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st));
        CHECK(out.size() == 1);
        if (out.size() == 1) CHECK((out[0].flags & PRY_TRACE_RF_TRUNCATED) != 0);
        CHECK(st.malformed >= 1);
    }
    // Two records back to back with padding; the second starts on the next 8-byte boundary.
    {
        Encoder e;
        e.U64(3);
        e.U64(0);
        e.U64(0);
        e.U64(0);
        e.U64(0);
        const auto a = BuildRecord(9, 1, 0, 0, 0, 0, 0, 0, 0, 0, e.bytes);   // gap, 32 payload
        const auto b = BuildRecord(9, 2, 90, 0, 0, 0, 2, 0, 0, 0, {});
        std::vector<uint8_t> both = a;
        both.insert(both.end(), b.begin(), b.end());
        std::vector<tr::DecodedEvent> out;
        CHECK(tr::ParseTraceRecords(both.data(), both.size(), 2, &out, nullptr));
        CHECK_EQ(out.size(), size_t{2});
    }
    // JSON and hex helpers used in detail_json.
    CHECK(tr::JsonQuote("a\"b\\c\n\x01") == std::string("\"a\\\"b\\\\c\\n\\u0001\""));
    CHECK(tr::HexU64(0) == "0x0");
    CHECK(tr::HexU64(0x7ff600001000ull) == "0x7ff600001000");
}

// ----------------------------------------------------------------- manager ----

void TestStartValidation()
{
    Rig rig = MakeRig("start_valid", false);
    tr::TraceStartSpec none;
    tr::StartOutcome o = rig.mgr->Start(none);
    CHECK(!o.ok && o.error.kind == "bad_arg");

    tr::TraceStartSpec file_only = SpecAll();
    file_only.classes = {"file"};
    o = rig.mgr->Start(file_only);
    CHECK(!o.ok && o.error.kind == "classes_unavailable");
    CHECK_EQ(o.classes_unavailable.size(), size_t{1});

    tr::TraceStartSpec bogus = SpecAll();
    bogus.classes = {"bogus"};
    o = rig.mgr->Start(bogus);
    CHECK(!o.ok && o.error.kind == "bad_arg");

    tr::TraceStartSpec opts = SpecAll();
    opts.option_keys = {"stacks"};
    o = rig.mgr->Start(opts);
    CHECK(!o.ok && o.error.kind == "bad_arg");

    // Partly unavailable: the supported class starts, the other is reported.
    tr::TraceStartSpec mixed = SpecAll();
    mixed.classes = {"proc", "reg"};
    o = rig.mgr->Start(mixed);
    CHECK(o.ok);
    CHECK_EQ(o.classes_registered.size(), size_t{1});
    CHECK_EQ(o.classes_unavailable.size(), size_t{1});
    const auto start_in = rig.fake->LastStart();
    CHECK_EQ(start_in.ClassMask, PRY_TRACE_CLASS_BIT(PRY_TRC_PROC));
    CHECK_EQ(start_in.Flags, PRY_TRACE_F_FOLLOW_CHILDREN | PRY_TRACE_F_MATCH_EXISTING);
    CHECK_EQ(start_in.LeaseMs, 30000u);
    CHECK_EQ(start_in.GlobCount, 1u);
    CHECK(std::wstring(start_in.Glob[0]) == L"*");
    if (o.ok) rig.mgr->Stop(o.session_id, true, "test");

    // Defaults: proc, thread, image; lease and ring defaults; follow/match off when asked.
    tr::TraceStartSpec def = SpecAll();
    def.follow_children = false;
    def.lease_ms = 100;          // clamped up to the driver minimum
    def.pids = {77};
    o = rig.mgr->Start(def);
    CHECK(o.ok);
    CHECK_EQ(o.classes_registered.size(), size_t{3});
    const auto in2 = rig.fake->LastStart();
    CHECK_EQ(in2.ClassMask, PRY_TRACE_CLASS_BIT(PRY_TRC_PROC) | PRY_TRACE_CLASS_BIT(PRY_TRC_THREAD) |
                                PRY_TRACE_CLASS_BIT(PRY_TRC_IMAGE));
    CHECK_EQ(in2.Flags, PRY_TRACE_F_MATCH_EXISTING);
    CHECK_EQ(in2.LeaseMs, 2000u);
    CHECK_EQ(in2.RingMiB, 16u);
    CHECK_EQ(in2.PidCount, 1u);
    CHECK_EQ(in2.Pid[0], 77u);
    if (o.ok) rig.mgr->Stop(o.session_id, false, "test");

    // Driver absent and ABI mismatch are refused before anything is created.
    rig.fake->abi = 0;
    o = rig.mgr->Start(SpecAll());
    CHECK(!o.ok && o.error.kind == "unavailable");
    rig.fake->abi = 17;
    o = rig.mgr->Start(SpecAll());
    CHECK(!o.ok && o.error.kind == "abi");
    rig.fake->abi = PRY_ABI_VERSION;
    RemoveTree(rig.root);
}

void TestSessionLimitAndSlots()
{
    Rig rig = MakeRig("limit", false);
    std::vector<std::string> ids;
    std::vector<uint32_t> slots;
    for (int i = 0; i < 4; ++i) {
        tr::TraceStartSpec s = SpecAll();
        s.image_globs = {"app" + std::to_string(i) + ".exe"};
        const tr::StartOutcome o = rig.mgr->Start(s);
        CHECK(o.ok);
        ids.push_back(o.session_id);
        slots.push_back(o.driver_session);
    }
    CHECK_EQ(slots.size(), size_t{4});
    CHECK(slots.size() == 4 && slots[0] == 1 && slots[3] == 4);
    const tr::StartOutcome full = rig.mgr->Start(SpecAll());
    CHECK(!full.ok && full.error.kind == "session_limit");

    // Stopping one frees its slot; the next start reuses the lowest free slot.
    const tr::StopOutcome s2 = rig.mgr->Stop(ids[1], true, "user");
    CHECK(s2.ok);
    const tr::StartOutcome again = rig.mgr->Start(SpecAll());
    CHECK(again.ok && again.driver_session == 2);
    for (const auto& id : ids) {
        if (id != ids[1]) rig.mgr->Stop(id, true, "user");
    }
    if (again.ok) rig.mgr->Stop(again.session_id, true, "user");
    RemoveTree(rig.root);
}

void TestDemuxTwoSessions()
{
    Rig rig = MakeRig("demux", false);
    const tr::StartOutcome a = rig.mgr->Start(SpecAll("a"));
    const tr::StartOutcome b = rig.mgr->Start(SpecAll("b"));
    CHECK(a.ok && b.ok);
    if (!a.ok || !b.ok) {
        RemoveTree(rig.root);
        return;
    }
    rig.fake->ProcCreate(1, 100, 5000, 4, 4000, L"C:\\one\\a.exe");
    rig.fake->ProcCreate(2, 200, 5001, 4, 4000, L"C:\\two\\b.exe");
    rig.fake->ProcCreate(1, 101, 5002, 100, 5000, L"C:\\one\\c.exe");
    rig.fake->ProcCreate(2, 201, 5003, 200, 5001, L"C:\\two\\d.exe");
    rig.fake->ProcCreate(1, 102, 5004, 100, 5000, L"C:\\one\\e.exe");
    CHECK(rig.mgr->DrainOnce());
    CHECK(WaitRows(SessionDir(rig.root, a.session_id), 3));
    CHECK(WaitRows(SessionDir(rig.root, b.session_id), 2));
    const tr::TraceDrainCounters c = rig.mgr->Counters();
    CHECK_EQ(c.routed, uint64_t{5});
    CHECK_EQ(c.unrouted, uint64_t{0});
    rig.mgr->Stop(a.session_id, true, "user");
    rig.mgr->Stop(b.session_id, true, "user");
    RemoveTree(rig.root);
}

void TestProcessLifecycleAndTree()
{
    Rig rig = MakeRig("lifecycle", false);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    const std::wstring dir = SessionDir(rig.root, o.session_id);
    const uint64_t create_seq = rig.fake->ProcCreate(1, 300, 9000, 4, 8000, L"\\??\\C:\\app\\x.exe", L"x.exe /quiet");
    rig.fake->ThreadCreate(1, 300, 9000, 301, 300, 301);
    rig.fake->ImageLoad(1, 300, 9000, L"\\??\\C:\\Windows\\System32\\ntdll.dll", 0x7ff800000000ull, 0x200000);
    rig.fake->ProcExit(1, 300, 9000, 0);
    rig.mgr->DrainOnce();
    CHECK(WaitRows(dir, 4));

    tr::Reader r;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &r, &err));
    tr::EventResult ev = tr::Event(r, create_seq);
    CHECK(ev.found);
    CHECK(ev.row.cls == "proc" && ev.row.op == "create");
    CHECK(ev.row.path == "C:\\app\\x.exe");                       // NT path normalised
    CHECK(ev.image == "C:\\app\\x.exe" && ev.cmdline == "x.exe /quiet");
    CHECK(ev.row.detail_json.find("\"integrity\":12288") != std::string::npos);

    tr::TreeRequest treq;
    treq.root_pid = 0;
    const tr::TreeResult t = tr::Tree(r, treq);
    // The parent (pid 4) is a stub row, so pid 300 is a child of it.
    const tr::TreeNode* proc = FindTreeNode(t.roots, 300);
    CHECK(proc != nullptr);
    if (proc) CHECK(proc->exited && proc->exit_seq != 0 && proc->reason == "root");

    const tr::SummaryResult s = tr::Summary(r, tr::SummaryRequest{});
    CHECK(s.ok);
    bool image_seen = false;
    for (const auto& item : s.modules_loaded) {
        if (item.key == "C:\\Windows\\System32\\ntdll.dll") image_seen = item.count == 1;
    }
    CHECK(image_seen);
    r.Close();

    rig.mgr->Stop(o.session_id, true, "user");
    RemoveTree(rig.root);
}

void TestRemoteThreadDetail()
{
    Rig rig = MakeRig("remote", false);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    const std::wstring dir = SessionDir(rig.root, o.session_id);
    rig.fake->ProcCreate(1, 310, 9100, 4, 8000, L"C:\\victim.exe");
    rig.fake->ThreadCreate(1, 310, 9100, 311, 999, 42);   // created by pid 999
    rig.mgr->DrainOnce();
    CHECK(WaitRows(dir, 2));
    tr::Reader r;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &r, &err));
    tr::QueryRequest q;
    q.profile = "full";
    q.fields = {"all"};          // detail_json is outside the default projection
    const tr::QueryResult res = tr::Query(r, q);
    bool remote = false;
    for (const auto& row : res.rows) {
        if (row.cls == "thread" && row.op == "create") {
            remote = row.detail_json.find("\"remote\":true") != std::string::npos;
        }
    }
    CHECK(remote);
    r.Close();
    rig.mgr->Stop(o.session_id, true, "user");
    RemoveTree(rig.root);
}

void TestSelfFilter()
{
    Rig rig = MakeRig("selffilter", false, /*self_pid=*/4242);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    const std::wstring dir = SessionDir(rig.root, o.session_id);
    // The agent's own process and the pry images are agent-owned, by identity (pid and create
    // time). Their children are not: an ordinary process started by an agent process is traced.
    rig.fake->ProcCreate(1, 4242, 100, 4, 50, L"C:\\pry\\pry_agent.exe");          // the agent itself: dropped
    rig.fake->ImageLoad(1, 4242, 100, L"C:\\data\\agent_own.dll", 0x2000, 0x1000); // the agent's own I/O: dropped
    rig.fake->ProcCreate(1, 4300, 101, 4242, 100, L"C:\\Windows\\System32\\cmd.exe");   // exec-style child: kept
    rig.fake->ImageLoad(1, 4300, 101, L"C:\\Windows\\System32\\ntdll.dll", 0x1000, 0x1000);  // its rows are stored
    rig.fake->ProcCreate(1, 4310, 106, 4300, 101, L"C:\\Windows\\System32\\whoami.exe");     // grandchild of the agent: kept
    rig.fake->ProcCreate(1, 4400, 102, 4, 50, L"C:\\pry\\pry_umagent.exe");        // umagent: dropped
    rig.fake->ProcCreate(1, 4402, 105, 4242, 100, L"C:\\pry\\pry_umagent.exe");    // umagent started by the agent: dropped
    rig.fake->ProcCreate(1, 4401, 103, 4400, 102, L"C:\\Windows\\System32\\conhost.exe");  // grandchild of umagent: kept
    rig.fake->ProcCreate(1, 4402, 999, 4242, 100, L"C:\\Windows\\notepad.exe");    // pid 4402 reused by another process: kept
    rig.fake->ProcCreate(1, 500, 104, 4, 50, L"C:\\Users\\me\\tool.exe");          // kept
    rig.fake->ImageLoad(1, 500, 104, rig.root + L"\\store\\evil.dll", 0x1000, 0x1000);   // about the trace root: dropped
    rig.mgr->DrainOnce();
    CHECK(WaitRows(dir, 6));
    const tr::TraceDrainCounters c = rig.mgr->Counters();
    CHECK_EQ(c.self_filtered, uint64_t{4});     // 4242 create, 4242 image, 4400, 4402 (create time 105)
    CHECK_EQ(c.path_filtered, uint64_t{1});
    tr::Reader r;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &r, &err));
    tr::QueryRequest q;
    q.profile = "full";
    const tr::QueryResult res = tr::Query(r, q);
    CHECK_EQ(res.rows.size(), size_t{6});
    auto rows_of = [&](uint32_t pid) {
        size_t n = 0;
        for (const auto& row : res.rows) n += row.pid == pid;
        return n;
    };
    CHECK_EQ(rows_of(4300), size_t{2});     // the exec-style child: its create and its image load
    CHECK_EQ(rows_of(4310), size_t{1});     // its grandchild
    CHECK_EQ(rows_of(4401), size_t{1});     // the grandchild of umagent
    CHECK_EQ(rows_of(4402), size_t{1});     // the reused pid only (the umagent-named one is dropped)
    CHECK_EQ(rows_of(500), size_t{1});
    CHECK_EQ(rows_of(4242), size_t{0});     // the agent's own activity
    CHECK_EQ(rows_of(4400), size_t{0});     // pry_umagent.exe
    r.Close();
    rig.mgr->Stop(o.session_id, true, "user");
    RemoveTree(rig.root);
}

void TestGapAndCoverage()
{
    Rig rig = MakeRig("gaps", false);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    const std::wstring dir = SessionDir(rig.root, o.session_id);
    rig.fake->ProcCreate(1, 600, 200, 4, 50, L"C:\\a.exe");
    rig.fake->InjectGap(5, 2, 6);
    rig.fake->ProcCreate(1, 601, 201, 4, 50, L"C:\\b.exe");
    rig.mgr->DrainOnce();
    CHECK(WaitRows(dir, 2));
    tr::Reader r;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &r, &err));
    tr::QueryRequest q;
    q.profile = "full";
    const tr::QueryResult res = tr::Query(r, q);
    CHECK_EQ(res.dropped, uint64_t{5});
    CHECK_EQ(res.gaps.size(), size_t{1});
    CHECK_EQ(res.coverage, std::string("partial"));
    r.Close();
    CHECK_EQ(rig.mgr->Counters().gap_records, uint64_t{1});
    rig.mgr->Stop(o.session_id, true, "user");
    RemoveTree(rig.root);
}

void TestLeaseExpiry()
{
    Rig rig = MakeRig("lease", false);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    rig.fake->ProcCreate(1, 700, 300, 4, 50, L"C:\\lease.exe");
    rig.fake->ExpireLease(1);
    CHECK(!rig.fake->SlotActive(1));
    PumpUntilGone(*rig.mgr, o.session_id);
    const tr::StatusOutcome st = rig.mgr->Status(o.session_id);
    CHECK(st.ok && st.sessions.size() == 1);
    if (st.ok && st.sessions.size() == 1) {
        CHECK_EQ(st.sessions[0].state, std::string("lease_expired"));
        CHECK_EQ(st.sessions[0].reason_stopped, std::string("lease_expired"));
    }
    const tr::HeartbeatOutcome hb = rig.mgr->Heartbeat(o.session_id, 0);
    CHECK(!hb.ok && hb.error.kind == "not_running");
    RemoveTree(rig.root);
}

// The ActiveInformerMask is live only. A running session reports the fresh driver mask; an
// ended session (stopped, or ended by lease expiry) reports 0 even though its STOP-time
// snapshot had the FILE informer attached. The START class list is still reported separately.
void TestActiveInformersAreLive()
{
    const uint32_t file_bit = PRY_TRACE_CLASS_BIT(PRY_TRC_FILE);
    {
        Rig rig = MakeRig("active_stop", false);
        rig.fake->supported_mask = tr::kFallbackClassMask | file_bit;
        rig.fake->informer_partial_mask = file_bit;
        tr::TraceStartSpec spec = SpecAll();
        spec.classes = {"proc", "file"};
        const tr::StartOutcome o = rig.mgr->Start(spec);
        CHECK(o.ok);
        if (o.ok) {
            const tr::StatusOutcome live = rig.mgr->Status(o.session_id);
            CHECK(live.ok && live.sessions.size() == 1);
            CHECK((live.active_informer_mask & file_bit) != 0);                    // driver-wide, fresh
            if (live.sessions.size() == 1) {
                CHECK((live.sessions[0].active_informer_mask & file_bit) != 0);    // running: fresh
                CHECK(live.sessions[0].classes_registered == (std::vector<std::string>{"proc", "file"}));
            }
            const tr::StopOutcome so = rig.mgr->Stop(o.session_id, false, "test");
            CHECK(so.ok);
            const tr::StatusOutcome ended = rig.mgr->Status(o.session_id);     // read back from disk
            CHECK(ended.ok && ended.sessions.size() == 1);
            CHECK(ended.active_informer_mask == 0);                            // driver detached
            if (ended.sessions.size() == 1) {
                CHECK(ended.sessions[0].active_informer_mask == 0);            // ended: 0, not the snapshot
                CHECK(ended.sessions[0].classes_registered == (std::vector<std::string>{"proc", "file"}));
                // The persisted counters are kept: the STOP-time partial mask still says FILE.
                CHECK(ended.sessions[0].informer_partial_mask == file_bit);
            }
        }
        RemoveTree(rig.root);
    }
    {
        Rig rig = MakeRig("active_lease", false);
        rig.fake->supported_mask = tr::kFallbackClassMask | file_bit;
        rig.fake->informer_partial_mask = file_bit;
        tr::TraceStartSpec spec = SpecAll();
        spec.classes = {"proc", "file"};
        const tr::StartOutcome o = rig.mgr->Start(spec);
        CHECK(o.ok);
        if (o.ok) {
            rig.fake->ExpireLease(1);                     // the driver disarms the session itself
            PumpUntilGone(*rig.mgr, o.session_id);
            const tr::StatusOutcome st = rig.mgr->Status(o.session_id);
            CHECK(st.ok && st.sessions.size() == 1);
            CHECK(st.active_informer_mask == 0);          // no informer attached any more
            if (st.sessions.size() == 1) {
                CHECK_EQ(st.sessions[0].state, std::string("lease_expired"));
                CHECK(st.sessions[0].active_informer_mask == 0);
                CHECK(st.sessions[0].classes_registered == (std::vector<std::string>{"proc", "file"}));
            }
        }
        RemoveTree(rig.root);
    }
}

void TestCapStopsDriverSession()
{
    Rig rig = MakeRig("cap", false);
    tr::TraceStartSpec s = SpecAll();
    s.max_events = 5;
    const tr::StartOutcome o = rig.mgr->Start(s);
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    for (uint32_t i = 0; i < 12; ++i) rig.fake->ProcCreate(1, 800 + i, 400 + i, 4, 50, L"C:\\cap.exe");
    PumpUntilGone(*rig.mgr, o.session_id);
    CHECK(!rig.fake->SlotActive(1));                       // the manager stopped the driver slot
    const tr::StatusOutcome st = rig.mgr->Status(o.session_id);
    CHECK(st.ok && st.sessions.size() == 1);
    if (st.ok && st.sessions.size() == 1) {
        CHECK_EQ(st.sessions[0].state, std::string("capped"));
        CHECK_EQ(st.sessions[0].reason_stopped, std::string("cap"));
        CHECK_EQ(st.sessions[0].events_stored, uint64_t{5});
    }
    CHECK(rig.mgr->Counters().cap_stops == 1);
    RemoveTree(rig.root);
}

void TestRestartRecovery()
{
    const std::wstring root = NewRoot("recover");
    const std::string sid = "trc-0badf00d";
    const std::wstring dir = SessionDir(root, sid);
    {
        tr::StoreOptions so;
        so.session_id = sid;
        so.system_only_acl = false;
        std::string err;
        auto st = tr::Store::Create(dir, so, &err);
        CHECK(st != nullptr);
        if (st) {
            st->Flush();
            st->Close(nullptr);
        }
        // A crash leaves the state at 'running': rewrite it the way the writer would have left it.
        sqlite3* db = nullptr;
        CHECK(sqlite3_open_v2(tr::Utf8FromWide(dir + L"\\trace.db").c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) ==
              SQLITE_OK);
        CHECK(sqlite3_exec(db, "UPDATE meta SET v='running' WHERE k='state'", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(db);
    }
    {
        auto fake = std::make_unique<FakeTraceDriver>();
        auto mgr = std::make_unique<tr::TraceSessionManager>(std::move(fake), Opts(root, false));
        CHECK_EQ(mgr->Counters().recovered_on_start, uint64_t{1});
        const tr::StatusOutcome st = mgr->Status(sid);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) CHECK_EQ(st.sessions[0].state, std::string("interrupted"));
    }
    RemoveTree(root);
}

void TestStopHeartbeatPurge()
{
    Rig rig = MakeRig("stop", false);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    const std::wstring dir = SessionDir(rig.root, o.session_id);
    const tr::HeartbeatOutcome hb = rig.mgr->Heartbeat(o.session_id, 60000);
    CHECK(hb.ok && hb.remaining_ms == 60000);

    rig.fake->ProcCreate(1, 900, 500, 4, 50, L"C:\\s.exe");
    rig.fake->ProcCreate(1, 901, 501, 900, 500, L"C:\\c.exe");
    // An active session cannot be purged.
    const tr::PurgeOutcome busy = rig.mgr->Purge(o.session_id, false);
    CHECK(!busy.ok && busy.error.kind == "active_session");

    const tr::StopOutcome stop = rig.mgr->Stop(o.session_id, true, "");
    CHECK(stop.ok);
    CHECK(stop.reason_stopped == "user");
    CHECK(stop.events_stored >= 2);
    CHECK_EQ(CountRows(dir), stop.events_stored);
    CHECK(!rig.fake->SlotActive(1));

    // Second stop, heartbeat after stop, and unknown ids.
    CHECK(!rig.mgr->Stop(o.session_id, true, "").ok);
    CHECK(rig.mgr->Stop(o.session_id, true, "").error.kind == "not_running");
    CHECK(rig.mgr->Heartbeat(o.session_id, 0).error.kind == "not_running");
    CHECK(rig.mgr->Stop("trc-deadbeef", true, "").error.kind == "not_found");

    // Retention-based purge (empty id) leaves a fresh stopped session alone.
    const tr::PurgeOutcome sweep = rig.mgr->Purge("", true);
    CHECK(sweep.ok && sweep.session_ids.empty() && sweep.dry_run);
    CHECK(fs::exists(dir));

    // Dry run reports and keeps; a real purge removes.
    const tr::PurgeOutcome dry = rig.mgr->Purge(o.session_id, true);
    CHECK(dry.ok && dry.session_ids.size() == 1 && dry.dry_run);
    CHECK(fs::exists(dir));
    const tr::PurgeOutcome real = rig.mgr->Purge(o.session_id, false);
    CHECK(real.ok && real.session_ids.size() == 1 && real.bytes_freed > 0);
    CHECK(!fs::exists(dir));
    CHECK(rig.mgr->Purge(o.session_id, false).error.kind == "not_found");
    RemoveTree(rig.root);
}

void TestDriverFailures()
{
    Rig rig = MakeRig("failures", false);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (!o.ok) {
        RemoveTree(rig.root);
        return;
    }
    // Reads that fail are counted and do not produce records.
    rig.fake->fail_reads = 2;
    CHECK(!rig.mgr->DrainOnce());
    CHECK(!rig.mgr->DrainOnce());
    CHECK_EQ(rig.mgr->Counters().read_failures, uint64_t{2});

    // A failed driver STOP leaves the session running; retrying succeeds.
    rig.fake->fail_stop = true;
    const tr::StopOutcome bad = rig.mgr->Stop(o.session_id, true, "user");
    CHECK(!bad.ok);
    CHECK(rig.mgr->Status(o.session_id).sessions[0].state == "running");
    rig.fake->fail_stop = false;
    const tr::StopOutcome good = rig.mgr->Stop(o.session_id, true, "user");
    CHECK(good.ok);
    RemoveTree(rig.root);
}

void TestProfileLibrary()
{
    Rig rig = MakeRig("profiles", false);
    tr::TraceProfile p;
    p.name = "noisy";
    tr::ProfileRule rule;
    rule.action = tr::RuleAction::kExclude;
    rule.cls = "proc";
    rule.reason = "quiet";
    p.rules.push_back(rule);
    tr::ErrorInfo err;
    CHECK(rig.mgr->SaveProfile(p, &err));

    tr::TraceProfile builtin;
    builtin.name = "overview";
    CHECK(!rig.mgr->SaveProfile(builtin, &err) && err.kind == "builtin");

    tr::TraceProfile bad;
    bad.name = "../escape";
    CHECK(!rig.mgr->SaveProfile(bad, &err));

    const auto all = rig.mgr->ListProfiles(&err);
    bool listed = false;
    for (const auto& q : all) listed = listed || q.name == "noisy";
    CHECK(listed);
    tr::TraceProfile loaded;
    CHECK(rig.mgr->LoadProfile("noisy", &loaded) && loaded.rules.size() == 1 && loaded.rules[0].reason == "quiet");

    CHECK(rig.mgr->DeleteProfile("noisy", &err));
    CHECK(!rig.mgr->DeleteProfile("noisy", &err) && err.kind == "not_found");
    CHECK(!rig.mgr->DeleteProfile("overview", &err) && err.kind == "builtin");
    RemoveTree(rig.root);
}

// Writer thread and query threads on the same store: no crash, no torn reads,
// monotone totals, exact final count.
void TestConcurrentWriterAndQueries()
{
    const std::wstring root = NewRoot("concurrency");
    const std::wstring dir = root + L"\\trc-c0ffee00";
    tr::StoreOptions so;
    so.session_id = "trc-c0ffee00";
    so.system_only_acl = false;
    so.batch_rows = 500;
    so.batch_ms = 20;
    std::string err;
    auto store = tr::Store::Create(dir, so, &err);
    CHECK(store != nullptr);
    if (!store) {
        RemoveTree(root);
        return;
    }
    constexpr uint64_t kEvents = 20000;
    std::thread writer([&] {
        for (uint64_t i = 1; i <= kEvents; ++i) {
            tr::EventRow e;
            e.seq = i;
            e.time_100ns = static_cast<int64_t>(i);
            e.proc = tr::ProcKey{100 + static_cast<uint32_t>(i % 7), 5000};
            e.cls = tr::TraceClass::kFile;
            e.op = 1;
            e.path = "C:\\data\\f" + std::to_string(i % 100) + ".bin";
            store->Enqueue(std::move(e));
        }
    });
    bool monotone = true;
    bool bounded = true;
    uint64_t last = 0;
    std::thread reader_thread([&] {
        for (int round = 0; round < 60; ++round) {
            tr::Reader r;
            std::string rerr;
            if (!tr::Reader::OpenDir(dir, &r, &rerr)) continue;
            tr::QueryRequest q;
            q.profile = "full";
            q.summary_only = true;
            const tr::QueryResult res = tr::Query(r, q);
            if (res.total_matching < last) monotone = false;
            if (res.total_matching > kEvents) bounded = false;
            last = res.total_matching;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });
    writer.join();
    reader_thread.join();
    store->Flush();
    CHECK(monotone);
    CHECK(bounded);
    CHECK(store->Stats().events_stored == kEvents);
    CHECK(store->Close(nullptr));
    CHECK_EQ(CountRows(dir), kEvents);
    RemoveTree(root);
}

void TestEnrichment()
{
    // Known content: SHA-256("abc").
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    const std::wstring image = std::wstring(tmp) + L"pry_enrich_" + std::to_wstring(GetCurrentProcessId()) + L".bin";
    {
        std::ofstream f(fs::path(image), std::ios::binary);
        f << "abc";
    }
    std::string hex;
    std::string herr;
    CHECK(tr::Sha256File(image, 1u << 20, &hex, &herr));
    CHECK(hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::string too_big;
    CHECK(!tr::Sha256File(image, 2, &too_big, &herr));

    // Through the manager: the enrichment thread fills image_sha256 off the drain path.
    Rig rig = MakeRig("enrich", true, 4242);
    const tr::StartOutcome o = rig.mgr->Start(SpecAll());
    CHECK(o.ok);
    if (o.ok) {
        rig.fake->ProcCreate(1, 9001, 777, 4, 50, L"\\??\\" + image);
        const std::wstring dir = SessionDir(rig.root, o.session_id);
        bool filled = false;
        for (int i = 0; i < 500 && !filled; ++i) {
            tr::Reader r;
            std::string rerr;
            if (tr::Reader::OpenDir(dir, &r, &rerr)) {
                sqlite3_stmt* st = nullptr;
                if (sqlite3_prepare_v2(r.db(), "SELECT image_sha256 FROM processes WHERE pid=9001", -1, &st,
                                       nullptr) == SQLITE_OK) {
                    if (sqlite3_step(st) == SQLITE_ROW) {
                        const unsigned char* v = sqlite3_column_text(st, 0);
                        filled = v && std::string(reinterpret_cast<const char*>(v)) ==
                                          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
                    }
                }
                sqlite3_finalize(st);
            }
            if (!filled) std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        CHECK(filled);
        rig.mgr->Stop(o.session_id, true, "user");
    }
    RemoveTree(rig.root);
    DeleteFileW(image.c_str());
}

// ----------------------------------------------------------- gRPC service ----

struct ServedTrace {
    std::unique_ptr<pry::TraceService> svc;
    std::unique_ptr<grpc::Server> server;
    std::unique_ptr<pry::Trace::Stub> stub;
};

ServedTrace Serve(tr::TraceSessionManager& mgr)
{
    ServedTrace s;
    s.svc = std::make_unique<pry::TraceService>(mgr, std::string());
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
    builder.RegisterService(s.svc.get());
    s.server = builder.BuildAndStart();
    if (!s.server || port == 0) return s;
    auto channel = grpc::CreateChannel("127.0.0.1:" + std::to_string(port), grpc::InsecureChannelCredentials());
    s.stub = pry::Trace::NewStub(channel);
    return s;
}

struct StreamResult {
    std::string data;
    std::string name;
    bool first_has_status = false;
    bool first_ok = false;
    bool eof_seen = false;
    bool offsets_contiguous = true;
    bool error_chunk = false;
    std::string error_kind;
    int chunks = 0;
};

// Drains a chunk stream: checks offsets, status placement and eof.
StreamResult Drain(std::unique_ptr<grpc::ClientReader<pry::TracePayloadChunk>> reader)
{
    StreamResult out;
    pry::TracePayloadChunk c;
    uint64_t expect = 0;
    bool first = true;
    while (reader->Read(&c)) {
        ++out.chunks;
        if (first) {
            out.first_has_status = c.has_status();
            out.first_ok = c.has_status() && c.status().ok();
            first = false;
        }
        if (c.has_status() && !c.status().ok()) {
            out.error_chunk = true;
            out.error_kind = c.status().kind();
        }
        if (c.offset() != expect) out.offsets_contiguous = false;
        expect = c.offset() + c.data().size();
        out.data += c.data();
        if (!c.name().empty()) out.name = c.name();
        if (c.eof()) out.eof_seen = true;
    }
    reader->Finish();
    return out;
}

StreamResult ReadPayloadStream(pry::Trace::Stub* stub, const pry::TracePayloadRequest& req)
{
    grpc::ClientContext ctx;
    return Drain(stub->Payload(&ctx, req));
}

StreamResult ReadExportStream(pry::Trace::Stub* stub, const pry::TraceExportRequest& req)
{
    grpc::ClientContext ctx;
    return Drain(stub->Export(&ctx, req));
}

const tr::TreeNode* FindTreeNode(const std::vector<tr::TreeNode>& nodes, uint32_t pid)
{
    for (const auto& n : nodes) {
        if (n.pid == pid) return &n;
        if (const tr::TreeNode* c = FindTreeNode(n.children, pid)) return c;
    }
    return nullptr;
}

const pry::TraceProcNode* FindProc(const pry::TraceProcNode& n, uint32_t pid)
{
    if (n.pid() == pid) return &n;
    for (const auto& c : n.children()) {
        if (const pry::TraceProcNode* f = FindProc(c, pid)) return f;
    }
    return nullptr;
}

std::vector<std::string> Lines(const std::string& s)
{
    std::vector<std::string> out;
    std::istringstream is(s);
    std::string line;
    while (std::getline(is, line)) out.push_back(line);
    return out;
}

void TestGrpcService()
{
    Rig rig = MakeRig("grpc", false);
    ServedTrace srv = Serve(*rig.mgr);
    CHECK(srv.server != nullptr && srv.stub != nullptr);
    if (!srv.stub) {
        RemoveTree(rig.root);
        return;
    }
    pry::Trace::Stub* stub = srv.stub.get();

    // Start: the driver answers, the session comes back with an agent id.
    pry::TraceStartRequest sreq;
    sreq.add_image_globs("*");
    sreq.set_label("grpc-test");
    grpc::ClientContext c1;
    pry::TraceStartResponse sresp;
    CHECK(stub->Start(&c1, sreq, &sresp).ok());
    CHECK(sresp.status().ok());
    const std::string sid = sresp.session_id();
    CHECK(sid.rfind("trc-", 0) == 0);
    CHECK_EQ(sresp.driver_session(), 1u);
    CHECK_EQ(sresp.classes_registered_size(), 3);
    if (!sresp.status().ok() || sid.empty()) {
        srv.server->Shutdown();
        RemoveTree(rig.root);
        return;
    }
    const std::wstring dir = SessionDir(rig.root, sid);

    // Events from the driver, then the drain pass.
    const uint64_t proc_seq = rig.fake->ProcCreate(1, 700, 1000, 4, 50, L"\\??\\C:\\tools\\app.exe", L"app.exe -x");
    rig.fake->ThreadCreate(1, 700, 1000, 701, 700, 701);
    rig.fake->ImageLoad(1, 700, 1000, L"\\??\\C:\\tools\\helper.dll", 0x10000, 0x4000);
    rig.fake->ProcExit(1, 700, 1000, 0);
    rig.mgr->DrainOnce();
    CHECK(WaitRows(dir, 4));

    // Query (default overview) and an inline profile that drops the thread class.
    pry::TraceQueryRequest qreq;
    qreq.set_session_id(sid);
    qreq.set_profile("full");
    qreq.set_limit(2);
    pry::TraceQueryResponse qresp;
    grpc::ClientContext c2;
    CHECK(stub->Query(&c2, qreq, &qresp).ok());
    CHECK(qresp.status().ok());
    CHECK_EQ(qresp.total_matching(), uint64_t{4});
    CHECK_EQ(qresp.rows_size(), 2);
    CHECK(!qresp.next_cursor().empty());
    CHECK_EQ(qresp.coverage(), std::string("complete"));

    pry::TraceQueryRequest inl;
    inl.set_session_id(sid);
    inl.mutable_inline_profile()->set_name("no-threads");
    auto* rule = inl.mutable_inline_profile()->add_rules();
    rule->set_action("exclude");
    rule->set_cls("thread");
    rule->set_reason("threads-hidden");
    pry::TraceQueryResponse iresp;
    grpc::ClientContext c3;
    CHECK(stub->Query(&c3, inl, &iresp).ok());
    CHECK(iresp.status().ok());
    CHECK_EQ(iresp.profile_applied(), std::string("no-threads"));
    CHECK_EQ(iresp.total_matching(), uint64_t{4});    // raw events matching the filter
    bool reason_seen = false;
    for (const auto& s : iresp.suppressed()) {
        if (s.reason() == "threads-hidden" && s.count() == 1) reason_seen = true;
    }
    CHECK(reason_seen);
    CHECK_EQ(iresp.rows_size(), 3);

    // Empty profile means the default (overview); the session's classes are echoed.
    pry::TraceQueryRequest ov;
    ov.set_session_id(sid);
    pry::TraceQueryResponse ovresp;
    grpc::ClientContext cov;
    CHECK(stub->Query(&cov, ov, &ovresp).ok());
    CHECK(ovresp.status().ok() && ovresp.profile_applied() == "overview");
    CHECK_EQ(ovresp.classes_registered_size(), 3);

    // Bad input is an OpStatus error, not a transport failure.
    pry::TraceQueryRequest bad;
    bad.set_session_id(sid);
    bad.set_profile("no-such-profile");
    pry::TraceQueryResponse bresp;
    grpc::ClientContext c4;
    CHECK(stub->Query(&c4, bad, &bresp).ok());
    CHECK(!bresp.status().ok() && bresp.status().kind() == "not_found");

    // Tree, Summary, Event, Timeline, Find.
    pry::TraceTreeRequest treq;
    treq.set_session_id(sid);
    pry::TraceTreeResponse tresp;
    grpc::ClientContext c5;
    CHECK(stub->Tree(&c5, treq, &tresp).ok());
    CHECK(tresp.status().ok());
    CHECK_EQ(tresp.roots_size(), 1);                  // the parent stub row (pid 4) is the only root
    const pry::TraceProcNode* app = nullptr;
    for (const auto& root : tresp.roots()) {
        if (!app) app = FindProc(root, 700);
    }
    CHECK(app != nullptr);
    if (app) {
        CHECK(app->exited());
        CHECK_EQ(app->image(), std::string("C:\\tools\\app.exe"));
    }
    CHECK_EQ(tresp.total_processes(), uint64_t{2});   // app plus the parent stub

    pry::TraceSummaryRequest sumreq;
    sumreq.set_session_id(sid);
    pry::TraceSummaryResponse sumresp;
    grpc::ClientContext c6;
    CHECK(stub->Summary(&c6, sumreq, &sumresp).ok());
    CHECK(sumresp.status().ok());
    CHECK_EQ(sumresp.total_events(), uint64_t{4});
    CHECK_EQ(sumresp.processes_total(), uint64_t{2});

    pry::TraceEventRequest ereq;
    ereq.set_session_id(sid);
    ereq.set_seq(proc_seq);
    pry::TraceEventResponse eresp;
    grpc::ClientContext c7;
    CHECK(stub->Event(&c7, ereq, &eresp).ok());
    CHECK(eresp.status().ok());
    CHECK_EQ(eresp.row().cls(), std::string("proc"));
    CHECK_EQ(eresp.process().pid(), 700u);
    CHECK_EQ(eresp.process().cmdline(), std::string("app.exe -x"));
    CHECK_EQ(eresp.coverage(), std::string("complete"));

    pry::TraceEventRequest missing;
    missing.set_session_id(sid);
    missing.set_seq(999999);
    pry::TraceEventResponse mresp;
    grpc::ClientContext c8;
    CHECK(stub->Event(&c8, missing, &mresp).ok());
    CHECK(!mresp.status().ok() && mresp.status().kind() == "not_found");

    pry::TraceTimelineRequest tlreq;
    tlreq.set_session_id(sid);
    pry::TraceTimelineResponse tlresp;
    grpc::ClientContext c9;
    CHECK(stub->Timeline(&c9, tlreq, &tlresp).ok());
    CHECK(tlresp.status().ok() && tlresp.buckets_size() >= 1 && tlresp.total_events() == 4);

    pry::TraceFindRequest freq;
    freq.set_session_id(sid);
    freq.set_text("helper.dll");
    pry::TraceQueryResponse fresp;
    grpc::ClientContext c10;
    CHECK(stub->Find(&c10, freq, &fresp).ok());
    CHECK(fresp.status().ok());
    CHECK_EQ(fresp.total_matching(), uint64_t{1});
    CHECK_EQ(fresp.profile_applied(), std::string("full"));

    // Stop keeps the ring data and the stored events stay queryable.
    pry::TraceStopRequest stopreq;
    stopreq.set_session_id(sid);
    stopreq.set_keep_ring(true);
    pry::TraceStopResponse stopresp;
    grpc::ClientContext c11;
    CHECK(stub->Stop(&c11, stopreq, &stopresp).ok());
    CHECK(stopresp.status().ok());
    CHECK(stopresp.events_stored() >= 4);
    CHECK_EQ(stopresp.reason_stopped(), std::string("user"));

    pry::TraceQueryRequest after;
    after.set_session_id(sid);
    after.set_profile("full");
    after.set_summary_only(true);
    pry::TraceQueryResponse afterresp;
    grpc::ClientContext c12;
    CHECK(stub->Query(&c12, after, &afterresp).ok());
    CHECK_EQ(afterresp.total_matching(), stopresp.events_stored());

    pry::TraceStatusRequest streq;
    pry::TraceStatusResponse stresp;
    grpc::ClientContext c13;
    CHECK(stub->Status(&c13, streq, &stresp).ok());
    bool listed = false;
    for (const auto& s : stresp.sessions()) {
        if (s.session_id() == sid) {
            listed = true;
            CHECK_EQ(s.state(), std::string("stopped"));
            CHECK_EQ(s.reason_stopped(), std::string("user"));
        }
    }
    CHECK(listed);

    // Exports. jsonl: one line per matching row, streamed in offset order.
    pry::TraceExportRequest xreq;
    xreq.set_session_id(sid);
    xreq.set_format("jsonl");
    xreq.set_profile("full");
    const StreamResult jsonl = ReadExportStream(stub, xreq);
    CHECK(jsonl.first_has_status && jsonl.first_ok);
    CHECK(jsonl.eof_seen && jsonl.offsets_contiguous);
    CHECK_EQ(jsonl.name, std::string("events.jsonl"));
    const std::vector<std::string> jlines = Lines(jsonl.data);
    CHECK_EQ(jlines.size(), static_cast<size_t>(afterresp.total_matching()));
    CHECK(!jlines.empty() && jlines.front().find("\"cls\":\"proc\"") != std::string::npos);

    xreq.set_format("csv");
    const StreamResult csv = ReadExportStream(stub, xreq);
    CHECK(csv.first_ok && csv.eof_seen);
    const std::vector<std::string> clines = Lines(csv.data);
    CHECK_EQ(clines.size(), static_cast<size_t>(afterresp.total_matching()) + 1);
    CHECK(!clines.empty() && clines.front().rfind("id,time_100ns", 0) == 0);

    // sqlite: the streamed bytes are a valid, consistent copy of the store.
    xreq.set_format("sqlite");
    const StreamResult db = ReadExportStream(stub, xreq);
    CHECK(db.first_ok && db.eof_seen && db.offsets_contiguous);
    CHECK(db.data.size() > 100);
    const std::wstring copy_path = rig.root + L"\\copy_check.db";
    {
        std::ofstream f(fs::path(copy_path), std::ios::binary);
        f.write(db.data.data(), static_cast<std::streamsize>(db.data.size()));
    }
    sqlite3* copy = nullptr;
    CHECK(sqlite3_open_v2(tr::Utf8FromWide(copy_path).c_str(), &copy, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    if (copy) {
        sqlite3_stmt* st = nullptr;
        std::string integrity;
        if (sqlite3_prepare_v2(copy, "PRAGMA integrity_check", -1, &st, nullptr) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW) {
            integrity = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        }
        sqlite3_finalize(st);
        CHECK_EQ(integrity, std::string("ok"));
        st = nullptr;
        int64_t events = -1;
        if (sqlite3_prepare_v2(copy, "SELECT COUNT(*) FROM events", -1, &st, nullptr) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW) {
            events = sqlite3_column_int64(st, 0);
        }
        sqlite3_finalize(st);
        CHECK_EQ(events, static_cast<int64_t>(afterresp.total_matching()));
        sqlite3_close(copy);
    }
    std::error_code ec;
    fs::remove(fs::path(copy_path), ec);

    xreq.set_format("payloads");
    const StreamResult pay = ReadExportStream(stub, xreq);
    CHECK(pay.first_ok && pay.eof_seen);
    CHECK(pay.data.find("M5") != std::string::npos);

    xreq.set_format("xml");
    const StreamResult badfmt = ReadExportStream(stub, xreq);
    CHECK(badfmt.error_chunk && badfmt.error_kind == "bad_arg");

    // Payload: put a blob and point one event at it, then stream it back in two ranges.
    {
        const std::string blob_text = "0123456789abcdef0123456789abcdef-PAYLOAD";
        // sha256 of the blob is not checked here: the service only requires a well-formed id.
        const std::string sha = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        fs::create_directories(fs::path(dir) / L"blobs");
        {
            std::ofstream f(fs::path(dir) / L"blobs" / Wide(sha), std::ios::binary);
            f << blob_text;
        }
        sqlite3* db = nullptr;
        CHECK(sqlite3_open_v2(tr::Utf8FromWide(dir + L"\\trace.db").c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) ==
              SQLITE_OK);
        std::string upd = "UPDATE events SET payload_sha='" + sha + "', payload_len=" +
                          std::to_string(blob_text.size()) + " WHERE seq=" + std::to_string(proc_seq);
        CHECK(sqlite3_exec(db, upd.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(db);

        pry::TracePayloadRequest preq;
        preq.set_session_id(sid);
        preq.set_seq(proc_seq);
        const StreamResult whole = ReadPayloadStream(stub,preq);
        CHECK(whole.first_ok && whole.eof_seen && whole.data == blob_text);
        CHECK_EQ(whole.name, sha);

        pry::TracePayloadRequest part;
        part.set_session_id(sid);
        part.set_seq(proc_seq);
        part.set_offset(10);
        part.set_length(6);
        const StreamResult slice = ReadPayloadStream(stub,part);
        CHECK(slice.first_ok && slice.data == blob_text.substr(10, 6) && slice.eof_seen);

        pry::TracePayloadRequest none;
        none.set_session_id(sid);
        none.set_seq(proc_seq + 1000);
        const StreamResult absent = ReadPayloadStream(stub,none);
        CHECK(absent.error_chunk && absent.error_kind == "not_found");
    }

    // Profile library: set, list, use, delete. Builtin names refused.
    pry::TraceProfileSetRequest pset;
    pset.mutable_profile()->set_name("gprof");
    auto* prule = pset.mutable_profile()->add_rules();
    prule->set_action("exclude");
    prule->set_cls("image");
    prule->set_reason("images-off");
    pry::OpStatus pstat;
    grpc::ClientContext c14;
    CHECK(stub->ProfileSet(&c14, pset, &pstat).ok() && pstat.ok());
    pry::TraceProfileSetRequest pbuiltin;
    pbuiltin.mutable_profile()->set_name("overview");
    pry::OpStatus bstat;
    grpc::ClientContext c15;
    CHECK(stub->ProfileSet(&c15, pbuiltin, &bstat).ok() && !bstat.ok() && bstat.kind() == "builtin");

    pry::TraceProfileListResponse plist;
    grpc::ClientContext c16;
    CHECK(stub->ProfileList(&c16, pry::TraceProfileListRequest(), &plist).ok());
    bool gprof_listed = false;
    int builtin_listed = 0;
    for (const auto& p : plist.profiles()) {
        if (p.name() == "gprof") gprof_listed = !p.builtin();
        if (p.builtin()) ++builtin_listed;
    }
    CHECK(gprof_listed);
    CHECK_EQ(builtin_listed, 5);

    pry::TraceQueryRequest useq;
    useq.set_session_id(sid);
    useq.set_profile("gprof");
    pry::TraceQueryResponse uresp;
    grpc::ClientContext c17;
    CHECK(stub->Query(&c17, useq, &uresp).ok());
    CHECK(uresp.status().ok() && uresp.profile_applied() == "gprof");
    // Five stored events (four driver events and the session_stop record); the
    // library profile hides the image load.
    CHECK_EQ(uresp.total_matching(), uint64_t{5});
    CHECK_EQ(uresp.rows_size(), 4);

    pry::TraceProfileDeleteRequest pdel;
    pdel.set_name("gprof");
    pry::OpStatus dstat;
    grpc::ClientContext c18;
    CHECK(stub->ProfileDelete(&c18, pdel, &dstat).ok() && dstat.ok());

    // Driver-less start is refused with kind unavailable (the read RPCs above still worked).
    rig.fake->abi = 0;
    pry::TraceStartRequest noreq;
    noreq.add_image_globs("*");
    grpc::ClientContext c19;
    pry::TraceStartResponse noresp;
    CHECK(stub->Start(&c19, noreq, &noresp).ok());
    CHECK(!noresp.status().ok() && noresp.status().kind() == "unavailable");
    rig.fake->abi = PRY_ABI_VERSION;

    // Purge the stopped session through the service.
    pry::TracePurgeRequest preq2;
    preq2.set_session_id(sid);
    pry::TracePurgeResponse presp;
    grpc::ClientContext c20;
    CHECK(stub->Purge(&c20, preq2, &presp).ok());
    CHECK(presp.status().ok() && presp.session_ids_size() == 1);
    CHECK(!fs::exists(dir));

    srv.server->Shutdown();
    RemoveTree(rig.root);
}

} // namespace

// The startup process-table scan runs against the live table and keeps the agent
// itself out of the trace.
void TestProcessTableScanAndGateList()
{
    const std::wstring root = NewRoot("scan");
    tr::TraceManagerOptions o = Opts(root, false, GetCurrentProcessId());
    o.scan_process_table = true;
    auto fake = std::make_unique<FakeTraceDriver>();
    FakeTraceDriver* raw = fake.get();
    auto mgr = std::make_unique<tr::TraceSessionManager>(std::move(fake), o);
    const tr::StartOutcome s = mgr->Start(SpecAll());
    CHECK(s.ok);
    if (s.ok) {
        raw->ProcCreate(1, GetCurrentProcessId(), 1, 4, 1, L"C:\\pry\\pry_agent.exe");   // this process
        mgr->DrainOnce();
        CHECK_EQ(mgr->Counters().self_filtered, uint64_t{1});
        mgr->Stop(s.session_id, true, "user");
    }
    mgr.reset();
    RemoveTree(root);

    // The driver-touching RPCs are in the ABI gate; the read and admin RPCs are not.
    CHECK(pry::IsDriverBackedMethod("/pry.Trace/Start"));
    CHECK(pry::IsDriverBackedMethod("/pry.Trace/Stop"));
    CHECK(pry::IsDriverBackedMethod("/pry.Trace/Heartbeat"));
    CHECK(!pry::IsDriverBackedMethod("/pry.Trace/Query"));
    CHECK(!pry::IsDriverBackedMethod("/pry.Trace/Status"));
    CHECK(!pry::IsDriverBackedMethod("/pry.Trace/Purge"));
    CHECK(!pry::IsDriverBackedMethod("/pry.Trace/ProfileSet"));
}

// ------------------------------------------------- class mapping and capability tail ----

namespace {

constexpr uint32_t kFullMask = PRY_TRACE_CLASS_BIT(PRY_TRC_PROC) | PRY_TRACE_CLASS_BIT(PRY_TRC_THREAD) |
                               PRY_TRACE_CLASS_BIT(PRY_TRC_IMAGE) | PRY_TRACE_CLASS_BIT(PRY_TRC_FILE) |
                               PRY_TRACE_CLASS_BIT(PRY_TRC_META);

} // namespace

void TestClassMapping()
{
    // A driver whose SupportedClassMask includes FILE: FILE is sent, REG is reported unavailable.
    {
        Rig rig = MakeRig("class_map", false);
        rig.fake->supported_mask = kFullMask;
        tr::TraceStartSpec spec = SpecAll();
        spec.classes = {"PROC", "file", "reg"};   // names are case-insensitive
        tr::StartOutcome o = rig.mgr->Start(spec);
        CHECK(o.ok);
        CHECK(o.classes_registered == (std::vector<std::string>{"proc", "file"}));
        CHECK(o.classes_unavailable == (std::vector<std::string>{"reg"}));
        CHECK_EQ(rig.fake->LastStart().ClassMask, PRY_TRACE_CLASS_BIT(PRY_TRC_PROC) | PRY_TRACE_CLASS_BIT(PRY_TRC_FILE));
        if (o.ok) rig.mgr->Stop(o.session_id, false, "test");

        tr::TraceStartSpec meta = SpecAll();
        meta.classes = {"meta"};                  // META is always on in the driver, never requested
        o = rig.mgr->Start(meta);
        CHECK(!o.ok && o.error.kind == "bad_arg");
        RemoveTree(rig.root);
    }
    // A driver with the 208-byte STATS reply reports no mask: the M1 set is what it supports.
    {
        Rig rig = MakeRig("class_208", false);
        rig.fake->report_tail = false;
        rig.fake->supported_mask = kFullMask;     // not reported, so not used
        tr::TraceStartSpec file_only = SpecAll();
        file_only.classes = {"file"};
        tr::StartOutcome o = rig.mgr->Start(file_only);
        CHECK(!o.ok && o.error.kind == "classes_unavailable");
        CHECK(o.error.message.find("proc, thread, image") != std::string::npos);
        o = rig.mgr->Start(SpecAll());
        CHECK(o.ok);
        CHECK_EQ(o.classes_registered.size(), size_t{3});
        CHECK_EQ(rig.fake->LastStart().ClassMask, PRY_TRACE_CLASS_BIT(PRY_TRC_PROC) | PRY_TRACE_CLASS_BIT(PRY_TRC_THREAD) |
                                                   PRY_TRACE_CLASS_BIT(PRY_TRC_IMAGE));
        if (o.ok) rig.mgr->Stop(o.session_id, false, "test");
        RemoveTree(rig.root);
    }
    // ActiveInformerMask filters the registered classes of a live session (Status and the
    // effective list Query uses); without the report the recorded list stands.
    {
        Rig rig = MakeRig("informers", false);
        rig.fake->supported_mask = kFullMask;
        tr::TraceStartSpec spec = SpecAll();
        spec.classes = {"proc", "thread", "image", "file"};
        tr::StartOutcome o = rig.mgr->Start(spec);
        CHECK(o.ok);
        rig.fake->informer_override = true;
        rig.fake->informer_mask = PRY_TRACE_CLASS_BIT(PRY_TRC_PROC) | PRY_TRACE_CLASS_BIT(PRY_TRC_META);
        const std::vector<std::string> recorded = {"proc", "thread", "image", "file"};
        tr::StatusOutcome st = rig.mgr->Status(o.session_id);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) {
            CHECK(st.sessions[0].classes_registered == (std::vector<std::string>{"proc"}));
        }
        CHECK(rig.mgr->EffectiveClasses(o.session_id, recorded) == (std::vector<std::string>{"proc"}));
        rig.fake->informer_override = false;
        rig.fake->report_tail = false;
        CHECK(rig.mgr->EffectiveClasses(o.session_id, recorded) == recorded);
        rig.fake->report_tail = true;
        // Stopped sessions keep what START recorded.
        if (o.ok) rig.mgr->Stop(o.session_id, false, "test");
        CHECK(rig.mgr->EffectiveClasses(o.session_id, recorded) == recorded);
        RemoveTree(rig.root);
    }
    // Records the router cannot decode are stored and counted per session (live and on disk).
    {
        Rig rig = MakeRig("unknown_stat", false);
        tr::StartOutcome o = rig.mgr->Start(SpecAll());
        CHECK(o.ok);
        Encoder e;
        e.U32(7);
        const auto rec = BuildRecord(PRY_TRC_SYSCALL, 1, 500, 133780000000000000ull, 77, 9,
                                     o.driver_session, 0, 0, 999, e.bytes);
        rig.fake->PushRaw(rec, 500);
        rig.mgr->DrainOnce();
        tr::StatusOutcome st = rig.mgr->Status(o.session_id);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) CHECK_EQ(st.sessions[0].unknown_records, uint64_t{1});
        // A SYSCALL payload shorter than its fixed part is malformed (the decoder exists since M7): it is
        // counted under malformed_payloads, not unknown_records.
        CHECK_EQ(rig.mgr->Counters().malformed_payloads, uint64_t{1});
        CHECK_EQ(rig.mgr->Counters().unknown_records, uint64_t{0});
        if (o.ok) rig.mgr->Stop(o.session_id, false, "test");
        st = rig.mgr->Status(o.session_id);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) CHECK_EQ(st.sessions[0].unknown_records, uint64_t{1});
        RemoveTree(rig.root);
    }
}

// The STATS reply comes in three sizes: 208 (no capability tail), 224 (capability tail) and
// 256 (plus InformerDropped[4] and the partial-coverage field). Raw replies parse to the fields
// they carry, and the manager reports the informer counters and the coverage note only from
// a 256-byte reply.
void TestStatsReplySizes()
{
    auto make = [](size_t n) {
        std::vector<uint8_t> v(n, 0);
        const uint64_t locked = 0x1122334455667788ull;
        const uint32_t supported = 0x2Au;
        const uint32_t active = 0x08u;
        const uint32_t partial = PRY_TRACE_CLASS_BIT(PRY_TRC_FILE);
        const uint64_t dropped[4] = {7, 0, 3, 0};
        const uint64_t irql = 0x0BAD0BADull;
        if (n >= 184) std::memcpy(v.data() + 180, &partial, sizeof(partial));
        if (n >= 208) std::memcpy(v.data() + 200, &irql, sizeof(irql));
        if (n >= 216) std::memcpy(v.data() + 208, &locked, sizeof(locked));
        if (n >= 220) std::memcpy(v.data() + 216, &supported, sizeof(supported));
        if (n >= 224) std::memcpy(v.data() + 220, &active, sizeof(active));
        if (n >= 256) std::memcpy(v.data() + 224, dropped, sizeof(dropped));
        return v;
    };
    // InformerPartialMask (offset 180) is in the base struct: every reply size reports it.
    const auto t208 = tr::ParseStatsTail(make(208).data(), 208);
    CHECK(!t208.supported_reported && !t208.informers_reported && !t208.dropped_reported);
    CHECK_EQ(t208.locked_fallbacks, uint64_t{0});
    CHECK(t208.supported_class_mask == tr::kFallbackClassMask);
    CHECK(t208.file_partial);
    CHECK(t208.irql_skips == 0x0BAD0BADull);                  // IrqlSkips at 200: present from 208 bytes

    const auto t224 = tr::ParseStatsTail(make(224).data(), 224);
    CHECK(t224.supported_reported && t224.informers_reported);
    CHECK(!t224.dropped_reported);
    CHECK(t224.locked_fallbacks == 0x1122334455667788ull);
    CHECK_EQ(t224.supported_class_mask, uint32_t{0x2A});
    CHECK_EQ(t224.active_informer_mask, uint32_t{0x08});
    CHECK_EQ(t224.informer_dropped[0], uint64_t{0});          // not read from a 224-byte reply
    CHECK(t224.file_partial);
    CHECK(t224.irql_skips == 0x0BAD0BADull);
    CHECK_EQ(t224.informer_partial_mask, PRY_TRACE_CLASS_BIT(PRY_TRC_FILE));

    const auto t256 = tr::ParseStatsTail(make(256).data(), 256);
    CHECK(t256.supported_reported && t256.informers_reported && t256.dropped_reported);
    CHECK_EQ(t256.active_informer_mask, uint32_t{0x08});
    CHECK_EQ(t256.informer_dropped[0], uint64_t{7});
    CHECK_EQ(t256.informer_dropped[2], uint64_t{3});
    CHECK(t256.file_partial);
    CHECK(t256.irql_skips == 0x0BAD0BADull);

    // A reply whose partial mask holds only REG is not FILE-partial.
    std::vector<uint8_t> reg_only = make(256);
    const uint32_t reg_bit = PRY_TRACE_CLASS_BIT(PRY_TRC_REG);
    std::memcpy(reg_only.data() + 180, &reg_bit, sizeof(reg_bit));
    CHECK(!tr::ParseStatsTail(reg_only.data(), reg_only.size()).file_partial);

    // Through the manager, with the fake modelling each reply size. FILE partial coverage is
    // reported by every size; the informer counters only by the 256-byte reply.
    for (uint32_t n : {208u, 224u, 256u}) {
        Rig rig = MakeRig("reply_size", false);
        rig.fake->supported_mask = kFullMask;
        rig.fake->stats_reply_bytes = n;
        rig.fake->informer_dropped[0] = 4;
        rig.fake->informer_dropped[1] = 9;
        rig.fake->informer_partial_mask = PRY_TRACE_CLASS_BIT(PRY_TRC_FILE);
        rig.fake->irql_skips = 0x55;
        rig.fake->locked_fallbacks = 0x66;
        rig.fake->proc_variant = 2;
        tr::TraceStartSpec spec = SpecAll();
        spec.classes = {"proc", "file"};
        tr::StartOutcome o = rig.mgr->Start(spec);
        CHECK(o.ok);
        tr::StatusOutcome st = rig.mgr->Status(o.session_id);
        CHECK(st.ok && st.sessions.size() == 1);
        if (st.ok && st.sessions.size() == 1) {
            const tr::SessionInfo& s = st.sessions[0];
            if (n == 256) {
                CHECK(s.informer_dropped == (std::vector<uint64_t>{4, 9, 0, 0}));
                CHECK_EQ(s.coverage_notes.size(), size_t{3});
                if (s.coverage_notes.size() == 3) {
                    CHECK(s.coverage_notes[0] == "file: volumes mounted after session start are not traced");
                    CHECK(s.coverage_notes[1] == "file: 4 record(s) dropped by the driver informer");
                    CHECK(s.coverage_notes[2] == "reg: 9 record(s) dropped by the driver informer");
                }
            } else {
                CHECK(s.informer_dropped.empty());        // not reported before the 256-byte reply
                CHECK_EQ(s.coverage_notes.size(), size_t{1});
                if (s.coverage_notes.size() == 1) {
                    CHECK(s.coverage_notes[0] == "file: volumes mounted after session start are not traced");
                }
            }
            CHECK_EQ(s.payload_dropped, uint64_t{0});   // no PAYLOAD_READ on this fake
            // Driver counters by reply size: IrqlSkips (from 208), InformerPartialMask (from 184),
            // ProcVariant (NOTIFY_STATS, every size), LockedFallbacks (from 216), SupportedClassMask
            // (from 220), ActiveInformerMask (from 224). A value the reply did not carry is 0.
            CHECK_EQ(s.irql_skips, uint64_t{0x55});
            CHECK_EQ(s.informer_partial_mask, PRY_TRACE_CLASS_BIT(PRY_TRC_FILE));
            CHECK_EQ(s.proc_variant, uint32_t{2});
            CHECK_EQ(s.locked_fallbacks, n >= 216 ? uint64_t{0x66} : uint64_t{0});
            CHECK_EQ(s.supported_class_mask, n >= 220 ? kFullMask : uint32_t{0});
            CHECK_EQ(s.active_informer_mask != 0, n >= 224);
        }
        if (o.ok) rig.mgr->Stop(o.session_id, false, "test");
        RemoveTree(rig.root);
    }

    // A stopped session reads its counters back from disk. The fake clears the partial mask at
    // STOP (the informers detach), so only a snapshot taken before the STOP still shows FILE.
    {
        Rig rig = MakeRig("reply_stop", false);
        rig.fake->supported_mask = kFullMask;
        rig.fake->stats_reply_bytes = 256;
        rig.fake->informer_partial_mask = PRY_TRACE_CLASS_BIT(PRY_TRC_FILE);
        rig.fake->irql_skips = 0x77;
        rig.fake->proc_variant = 1;
        rig.fake->informer_dropped[0] = 4;
        tr::TraceStartSpec spec = SpecAll();
        spec.classes = {"proc", "file"};
        tr::StartOutcome o = rig.mgr->Start(spec);
        CHECK(o.ok);
        if (o.ok) {
            tr::StopOutcome so = rig.mgr->Stop(o.session_id, false, "test");
            CHECK(so.ok);
            CHECK(rig.fake->informer_partial_mask == 0);   // the fake's informers are detached now
            tr::StatusOutcome st = rig.mgr->Status(o.session_id);
            CHECK(st.ok && st.sessions.size() == 1);
            if (st.ok && st.sessions.size() == 1) {
                const tr::SessionInfo& s = st.sessions[0];
                CHECK(s.state == "stopped");
                CHECK_EQ(s.irql_skips, uint64_t{0x77});
                CHECK_EQ(s.informer_partial_mask, PRY_TRACE_CLASS_BIT(PRY_TRC_FILE));
                CHECK_EQ(s.proc_variant, uint32_t{1});
                CHECK_EQ(s.locked_fallbacks, uint64_t{0});     // the fake's default
                CHECK(s.informer_dropped == (std::vector<uint64_t>{4, 0, 0, 0}));
                CHECK_EQ(s.coverage_notes.size(), size_t{2});  // FILE partial + FILE drops
                if (s.coverage_notes.size() == 2) {
                    CHECK(s.coverage_notes[0] == "file: volumes mounted after session start are not traced");
                    CHECK(s.coverage_notes[1] == "file: 4 record(s) dropped by the driver informer");
                }
            }
        }
        RemoveTree(rig.root);
    }
}

int main()
{
    struct Case {
        const char* name;
        void (*fn)();
    };
    const Case cases[] = {
        {"parser: every record kind", TestParserKinds},
        {"parser: damaged records", TestParserDamage},
        {"start validation and classes", TestStartValidation},
        {"session limit and slot reuse", TestSessionLimitAndSlots},
        {"demux across two sessions", TestDemuxTwoSessions},
        {"process lifecycle, tree, normalisation", TestProcessLifecycleAndTree},
        {"remote thread detail", TestRemoteThreadDetail},
        {"self filter", TestSelfFilter},
        {"gap handling and coverage", TestGapAndCoverage},
        {"lease expiry finalises", TestLeaseExpiry},
        {"active informer mask is live only", TestActiveInformersAreLive},
        {"cap stops the driver slot", TestCapStopsDriverSession},
        {"restart recovery marks interrupted", TestRestartRecovery},
        {"stop, heartbeat, purge", TestStopHeartbeatPurge},
        {"driver read and stop failures", TestDriverFailures},
        {"profile library", TestProfileLibrary},
        {"concurrent writer and queries", TestConcurrentWriterAndQueries},
        {"enrichment (sha256 off the drain path)", TestEnrichment},
        {"grpc service end to end", TestGrpcService},
        {"process table scan and ABI gate list", TestProcessTableScanAndGateList},
        {"class mapping and capability tail", TestClassMapping},
        {"stats reply sizes 208, 224, 256", TestStatsReplySizes},
    };
    for (const auto& c : cases) {
        const int before = g_failures;
        try {
            c.fn();
        } catch (const std::exception& e) {
            std::fprintf(stderr, "FAIL %s: exception: %s\n", c.name, e.what());
            ++g_failures;
        }
        std::printf("%-44s %s\n", c.name, g_failures == before ? "ok" : "FAILED");
    }
    std::printf("pry_trace_service_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
