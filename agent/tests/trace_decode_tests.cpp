// agent/tests/trace_decode_tests.cpp — proc_trace M2c: class-decoder registry, fallback
// events, the decoder fuzz run, decoder linkage, and op-name resolution in queries.
//
// GRPC-free and driver-free, like the M2a suite: own main and CHECK macros.
// Run: pry_trace_decode_tests (ctest).

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_query.hpp"
#include "src/trace/trace_records.hpp"
#include "src/trace/trace_store.hpp"

#include "trace_fake_driver.hpp"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

// Absolute path of agent/src/trace/dec, passed by CMake (agent/CMakeLists.txt).
#ifndef PRY_TRACE_DEC_DIR
#define PRY_TRACE_DEC_DIR ""
#endif

namespace fs = std::filesystem;
namespace tr = pry::trace;
using pry::trace::fake::BuildRecord;
using pry::trace::fake::Encoder;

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

// A decoder that never runs for real records: used to prove registration replaces and clears.
tr::DecodeStatus ProbeDecoder(const tr::RecordView& rec, tr::DecodedEvent* out)
{
    (void)rec;
    out->detail_json = "{\"probe\":true}";
    return tr::DecodeStatus::kOk;
}

std::wstring TempDir(const char* tag)
{
    wchar_t buf[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, buf);
    static int counter = 0;
    const std::wstring root = std::wstring(buf) + L"pry_trace_decode_tests\\" + tr::WideFromUtf8(tag) + L"_" +
                              std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(++counter);
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    return root;
}

// ------------------------------------------------------------------ registry ----

void TestRegistry()
{
    // Every class the M1 decoders own is registered when this binary links them.
    CHECK(tr::FindClassDecoder(PRY_TRC_PROC) != nullptr);
    CHECK(tr::FindClassDecoder(PRY_TRC_THREAD) != nullptr);
    CHECK(tr::FindClassDecoder(PRY_TRC_IMAGE) != nullptr);
    CHECK(tr::FindClassDecoder(PRY_TRC_META) != nullptr);

    // Class 31 is outside the driver's classes: it stays decoder-less for these tests.
    CHECK(tr::FindClassDecoder(31) == nullptr);
    CHECK(tr::FindClassDecoder(64) == nullptr);   // out of range: nullptr, no crash

    // Registration replaces, and nullptr clears.
    tr::RegisterClassDecoder(30, &ProbeDecoder);
    CHECK(tr::FindClassDecoder(30) == &ProbeDecoder);
    tr::RegisterClassDecoder(30, nullptr);
    CHECK(tr::FindClassDecoder(30) == nullptr);

    // Dispatch through a registered decoder: its output is the event, unchanged.
    tr::RegisterClassDecoder(30, &ProbeDecoder);
    tr::RecordView rec;
    rec.cls = 30;
    rec.op = 1;
    rec.seq = 9;
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(rec, &ev) == tr::DecodeStatus::kOk);
    CHECK(ev.detail_json == "{\"probe\":true}");
    CHECK(!ev.unknown);
    CHECK_EQ(ev.seq, uint64_t{9});
    tr::RegisterClassDecoder(30, nullptr);

    // Op names: a registered name is what OpName and OpFromName use; a name cannot
    // be shared by two ops of one class; an empty batch changes nothing.
    CHECK(tr::RegisterOpNames(8, {{77, "probe_call"}}));
    CHECK_EQ(tr::OpName(8, 77), std::string("probe_call"));
    CHECK(tr::OpFromName(8, "PROBE_CALL") == std::optional<uint16_t>(77));
    CHECK(!tr::RegisterOpNames(8, {{78, "probe_call"}}));          // name taken by op 77
    CHECK_EQ(tr::OpName(8, 78), std::string("op78"));
    CHECK(!tr::RegisterOpNames(8, {{79, ""}}));                    // empty name refused
    CHECK(tr::RegisterOpNames(8, {{77, "probe_call"}}));           // re-register same name: fine
    CHECK(tr::RegisterOpNames(8, {}));

    // Class names and bits come from the one table.
    CHECK(tr::ClassName(8) == std::string_view("syscall"));
    CHECK(tr::ClassFromName("Thread") == std::optional<uint16_t>(2));
    CHECK(!tr::ClassFromName("nope").has_value());
    CHECK_EQ(tr::ClassBit(1), 0x2u);
    CHECK_EQ(tr::ClassBit(9), 0x200u);
    CHECK_EQ(tr::ClassBit(0), 0u);
    CHECK_EQ(tr::ClassBit(32), 0u);
}

// ------------------------------------------------------------------ fallback ----

void TestFallback()
{
    // Class without a decoder: the payload comes back as a hex preview, capped at 256 bytes.
    std::vector<uint8_t> big(300);
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i & 0xFF);
    tr::RecordView rec;
    rec.cls = 31;
    rec.op = 50;
    rec.seq = 4;
    rec.flags = 0;
    rec.payload = big.data();
    rec.payload_len = big.size();
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(rec, &ev) == tr::DecodeStatus::kNoDecoder);
    CHECK(ev.unknown);
    CHECK(!ev.malformed);
    CHECK((ev.flags & tr::kRecUnknown) != 0);
    CHECK(ev.detail_json.find("\"reason\":\"no_decoder\"") != std::string::npos);
    CHECK(ev.detail_json.find("\"payload_len\":300") != std::string::npos);
    CHECK(ev.detail_json.find("\"payload_truncated\":true") != std::string::npos);
    // 256 bytes = 512 hex digits, nothing beyond.
    const size_t hex_at = ev.detail_json.find("\"payload_hex\":\"") + std::string("\"payload_hex\":\"").size();
    const size_t hex_end = ev.detail_json.find('"', hex_at);
    CHECK_EQ(hex_end - hex_at, size_t{512});
    CHECK(ev.detail_json.compare(hex_at, 6, "000102") == 0);
    CHECK_EQ(ev.payload.len, uint64_t{300});
    CHECK(ev.path.empty());

    // Known class, unknown op: still an event, reason unknown_op, counted as unknown (not malformed).
    tr::RecordView t;
    t.cls = PRY_TRC_THREAD;
    t.op = 40;
    t.seq = 5;
    t.payload = big.data();
    t.payload_len = 8;
    tr::DecodedEvent tev;
    CHECK(tr::DecodeRecord(t, &tev) == tr::DecodeStatus::kUnknownOp);
    CHECK(tev.unknown && !tev.malformed);
    CHECK(tev.detail_json.find("\"reason\":\"unknown_op\"") != std::string::npos);
    CHECK(tev.detail_json.find("\"payload_truncated\"") == std::string::npos);

    // Known op, damaged payload: malformed, with the same fallback shape.
    t.op = PRY_TRACE_OP_PROC_EXIT;
    t.cls = PRY_TRC_PROC;
    t.payload_len = 3;
    tr::DecodedEvent mev;
    CHECK(tr::DecodeRecord(t, &mev) == tr::DecodeStatus::kMalformed);
    CHECK(mev.unknown && mev.malformed);
    CHECK(mev.detail_json.find("\"reason\":\"malformed\"") != std::string::npos);
    CHECK(mev.detail_json.find("\"payload_hex\":\"" + std::string("000102") + "\"") != std::string::npos);

    // JsonWithField keeps the object valid for empty and non-empty objects.
    CHECK(tr::JsonWithField("{}", "k", "true") == "{\"k\":true}");
    CHECK(tr::JsonWithField("{\"a\":1}", "k", "2") == "{\"a\":1,\"k\":2}");
}

// ---------------------------------------------------------------------- fuzz ----

void TestFuzzEveryClassAndOp()
{
    // Random payloads for classes 1..9 and ops 0..80, including declared PayloadLen values
    // larger than the record. Every framed record must come back as exactly one event, with
    // no crash and no read past the record.
    std::mt19937 rng(0x5EED2026u);
    uint64_t records = 0;
    uint64_t events = 0;
    uint64_t unknown = 0;
    uint64_t malformed = 0;
    uint64_t decoded = 0;
    bool framing_ok = true;
    for (uint16_t cls = 1; cls <= 9; ++cls) {
        for (uint16_t op = 0; op <= 80; ++op) {
            for (int iter = 0; iter < 24; ++iter) {
                const size_t n = rng() % 200;
                Encoder e;
                for (size_t i = 0; i < n; ++i) e.bytes.push_back(static_cast<uint8_t>(rng()));
                const uint32_t declared = (rng() % 4 == 0) ? static_cast<uint32_t>(n + rng() % 300) : 0xFFFFFFFFu;
                const uint64_t seq = 1 + records;
                const auto rec = BuildRecord(cls, op, seq, 1000 + seq, 77, 21, 1 + (iter % 4),
                                             static_cast<int32_t>(rng()), (rng() % 2) ? tr::kRecRemote : 0u,
                                             999, e.bytes, declared);
                std::vector<tr::DecodedEvent> out;
                tr::ParseStats st;
                if (!tr::ParseTraceRecords(rec.data(), rec.size(), 1, &out, &st)) framing_ok = false;
                ++records;
                events += out.size();
                if (out.size() == 1) {
                    const tr::DecodedEvent& ev = out[0];
                    if (ev.unknown) ++unknown;
                    if (ev.malformed) ++malformed;
                    if (!ev.unknown) ++decoded;
                    CHECK_EQ(ev.cls, cls);
                    CHECK_EQ(ev.op, op);
                    CHECK(ev.detail_json.size() < 2048);
                    if (ev.unknown) {
                        CHECK(ev.detail_json.compare(0, 16, "{\"unknown\":true,") == 0);
                        CHECK(ev.detail_json.find("\"payload_hex\":\"") != std::string::npos);
                    }
                }
            }
        }
    }
    CHECK(framing_ok);
    CHECK_EQ(events, records);                 // never dropped
    CHECK(unknown > 0 && decoded > 0 && malformed > 0);
    std::printf("  fuzz: %llu records, %llu decoded, %llu unknown, %llu malformed\n",
                static_cast<unsigned long long>(records), static_cast<unsigned long long>(decoded),
                static_cast<unsigned long long>(unknown), static_cast<unsigned long long>(malformed));
}

// ------------------------------------------------------------------- linkage ----

// The class argument of PRY_TRACE_REGISTER_DECODER, resolved to its numeric code. Accepts an
// enumerator (PRY_TRC_FILE), a plain integer (4), and either wrapped in a cast or parentheses:
// static_cast<uint16_t>(4), static_cast<std::uint16_t>(PRY_TRC_FILE), uint16_t(4), (uint16_t)4.
bool ResolveRegistrarClass(std::string arg, uint16_t* cls)
{
    auto trim = [](const std::string& s) {
        const size_t a = s.find_first_not_of(" \t\r\n");
        if (a == std::string::npos) return std::string();
        const size_t b = s.find_last_not_of(" \t\r\n");
        return s.substr(a, b - a + 1);
    };
    // True when the parenthesis opened at `open` closes at the last character of `s`.
    auto closes_at_end = [](const std::string& s, size_t open) {
        int depth = 0;
        for (size_t i = open; i < s.size(); ++i) {
            if (s[i] == '(') ++depth;
            else if (s[i] == ')' && --depth == 0) return i + 1 == s.size();
        }
        return false;
    };
    arg = trim(arg);
    for (bool changed = true; changed;) {
        changed = false;
        // C-style cast of a value: (uint16_t)5
        for (const char* cast : {"(uint16_t)", "(std::uint16_t)"}) {
            const std::string p = cast;
            if (arg.compare(0, p.size(), p) == 0) {
                arg = trim(arg.substr(p.size()));
                changed = true;
            }
        }
        // Function-style cast or parentheses around the whole argument: static_cast<uint16_t>(X),
        // uint16_t(X), (X). Unwrapped only when the opening parenthesis closes at the end.
        for (const char* open : {"static_cast<uint16_t>(", "static_cast<std::uint16_t>(", "uint16_t(",
                                 "std::uint16_t(", "("}) {
            const std::string p = open;
            if (arg.size() > p.size() && arg.compare(0, p.size(), p) == 0 && arg.back() == ')' &&
                closes_at_end(arg, p.size() - 1)) {
                arg = trim(arg.substr(p.size(), arg.size() - p.size() - 1));
                changed = true;
                break;
            }
        }
    }
    if (arg.empty()) return false;
    if (arg.find_first_not_of("0123456789") == std::string::npos) {
        const unsigned long v = std::strtoul(arg.c_str(), nullptr, 10);
        if (v == 0 || v > 31) return false;
        *cls = static_cast<uint16_t>(v);
        return true;
    }
    static const std::pair<const char*, uint16_t> kClassTokens[] = {
        {"PRY_TRC_PROC", 1},   {"PRY_TRC_THREAD", 2}, {"PRY_TRC_IMAGE", 3},   {"PRY_TRC_FILE", 4},
        {"PRY_TRC_REG", 5},    {"PRY_TRC_HANDLE", 6}, {"PRY_TRC_OBJECT", 7},  {"PRY_TRC_SYSCALL", 8},
        {"PRY_TRC_META", 9},
    };
    for (const auto& ct : kClassTokens) {
        if (arg == ct.first) {
            *cls = ct.second;
            return true;
        }
    }
    return false;
}

// Every PRY_TRACE_REGISTER_DECODER use in `text`, in order. Returns false when a use has a
// class argument that ResolveRegistrarClass cannot resolve.
bool ScanRegistrations(const std::string& text, std::vector<uint16_t>* classes)
{
    const std::string marker = "PRY_TRACE_REGISTER_DECODER(";
    bool all_resolved = true;
    size_t at = 0;
    while ((at = text.find(marker, at)) != std::string::npos) {
        // The text before the use on its line: a #define of the macro itself, or a // comment,
        // is not a registration.
        const size_t line_start = text.rfind('\n', at);
        const size_t from = line_start == std::string::npos ? 0 : line_start + 1;
        const std::string prefix = text.substr(from, at - from);
        at += marker.size();
        if (prefix.find("#define") != std::string::npos || prefix.find("//") != std::string::npos) continue;
        // The class argument ends at the first comma outside nested parentheses.
        int depth = 0;
        size_t end = at;
        for (; end < text.size(); ++end) {
            const char c = text[end];
            if (c == '(') ++depth;
            else if (c == ')') {
                if (depth == 0) break;
                --depth;
            } else if (c == ',' && depth == 0) break;
        }
        uint16_t cls = 0;
        if (end < text.size() && ResolveRegistrarClass(text.substr(at, end - at), &cls)) {
            classes->push_back(cls);
        } else {
            all_resolved = false;
        }
        at = end;
    }
    return all_resolved;
}

// True when the class has a decoder linked into this binary.
bool ClassLinked(uint16_t cls)
{
    return tr::FindClassDecoder(cls) != nullptr;
}

// The scanner resolves every spelling the decoder files may use, and the linkage check
// has a negative case: class 8 (SYSCALL) has no decoder, so it must read as not linked.
void TestRegistrationScanner()
{
    struct Case {
        const char* text;
        std::vector<uint16_t> want;
    };
    const Case cases[] = {
        {"PRY_TRACE_REGISTER_DECODER(PRY_TRC_FILE, DecodeFile);", {4}},
        {"PRY_TRACE_REGISTER_DECODER(static_cast<uint16_t>(4), DecodeFile);", {4}},
        {"PRY_TRACE_REGISTER_DECODER( static_cast<std::uint16_t>( PRY_TRC_HANDLE ) , DecodeHandle);", {6}},
        {"PRY_TRACE_REGISTER_DECODER(uint16_t(PRY_TRC_REG), DecodeReg);", {5}},
        {"PRY_TRACE_REGISTER_DECODER((uint16_t)5, DecodeReg);", {5}},
        {"PRY_TRACE_REGISTER_DECODER(PRY_TRC_OBJECT, DecodeObject);\n"
         "// PRY_TRACE_REGISTER_DECODER(PRY_TRC_THREAD, Commented);\n",
         {7}},
        {"#define PRY_TRACE_REGISTER_DECODER(cls, fn) \\\n    static int x_##fn((cls), &(fn))\n", {}},
    };
    for (const Case& c : cases) {
        std::vector<uint16_t> got;
        const bool ok = ScanRegistrations(c.text, &got);
        CHECK(ok);
        CHECK(got == c.want);
        if (!(got == c.want)) std::fprintf(stderr, "  scanned: %s\n", c.text);
    }
    // Unresolvable class arguments are reported, not skipped.
    std::vector<uint16_t> got;
    CHECK(!ScanRegistrations("PRY_TRACE_REGISTER_DECODER(cls_var, Foo);", &got));
    CHECK(!ScanRegistrations("PRY_TRACE_REGISTER_DECODER(static_cast<uint16_t>(0), Foo);", &got));
    // Negative case: class 12 is unassigned and has no decoder in this binary, so the check must say so.
    CHECK(!ClassLinked(12));
    CHECK(ClassLinked(4) && ClassLinked(5) && ClassLinked(6) && ClassLinked(7) && ClassLinked(8));
}

// Every decoder file under src/trace/dec must have registered its class in this binary.
// A file left out of the build (or a registrar dropped by the linker) fails here.
void TestDecoderLinkage()
{
    const fs::path dec_dir(PRY_TRACE_DEC_DIR);
    std::error_code ec;
    CHECK(fs::is_directory(dec_dir, ec));

    int files = 0;
    int registrations = 0;
    for (const auto& entry : fs::directory_iterator(dec_dir, ec)) {
        if (!entry.is_regular_file(ec) || entry.path().extension() != ".cpp") continue;
        ++files;
        std::ifstream in(entry.path());
        std::stringstream buf;
        buf << in.rdbuf();
        std::vector<uint16_t> classes;
        const bool resolved = ScanRegistrations(buf.str(), &classes);
        if (!resolved) std::fprintf(stderr, "  unresolved registrar class in %s\n", entry.path().string().c_str());
        CHECK(resolved);
        CHECK(!classes.empty());   // every decoder file declares at least one registration
        for (uint16_t cls : classes) {
            ++registrations;
            if (!ClassLinked(cls)) std::fprintf(stderr, "  not linked: %s (class %u)\n", entry.path().string().c_str(), cls);
            CHECK(ClassLinked(cls));
        }
    }
    CHECK(files >= 4);          // dec_proc, dec_thread, dec_image, dec_meta
    CHECK(registrations >= 4);
}

// --------------------------------------------------------- op names in queries ----

void TestOpNameQueryAndRow()
{
    // A registered op name is queryable by name in Filter.ops and shows as the row op.
    CHECK(tr::RegisterOpNames(8, {{77, "probe_call"}}));
    const std::wstring dir = TempDir("opname");
    tr::StoreOptions so;
    so.session_id = "probe";
    so.max_events = 1000000;
    so.max_bytes = uint64_t{1} << 30;
    so.retention_days = 1;
    so.system_only_acl = false;
    std::string err;
    std::unique_ptr<tr::Store> store = tr::Store::Create(dir, so, &err);
    CHECK(store != nullptr);
    if (store) {
        for (uint64_t seq = 1; seq <= 3; ++seq) {
            tr::EventRow e;
            e.seq = seq;
            e.time_100ns = static_cast<int64_t>(1000 + seq);
            e.proc = tr::ProcKey{77, 999};
            e.cls = tr::TraceClass::kSyscall;
            e.op = seq == 2 ? 78 : 77;     // 78 has no name: row shows op78
            e.detail_json = "{}";
            store->Enqueue(e);
        }
        CHECK(store->Close(&err));
    }
    tr::Reader reader;
    CHECK(tr::Reader::OpenDir(dir, &reader, &err));
    tr::QueryRequest q;
    q.profile = "full";
    q.filter.ops = {"probe_call"};
    const tr::QueryResult res = tr::Query(reader, q);
    CHECK(res.ok);
    CHECK_EQ(res.total_matching, uint64_t{2});
    if (res.rows.size() == 2) {
        CHECK(res.rows[0].cls == "syscall" && res.rows[0].op == "probe_call");
        CHECK(res.rows[1].op == "probe_call");
    }
    tr::QueryRequest all;
    all.profile = "full";
    all.filter.classes = {"syscall"};
    const tr::QueryResult every = tr::Query(reader, all);
    CHECK(every.ok && every.rows.size() == 3);
    if (every.rows.size() == 3) CHECK(every.rows[1].op == "op78");
    reader.Close();
    std::error_code ec;
    fs::remove_all(dir, ec);
}

// ------------------------------------------- META adopted vs PROC create detail ----

// One length-prefixed UTF-16LE string: UINT16 byte count, then the characters, no NUL.
void AppendLpW(std::vector<uint8_t>* out, const std::wstring& s)
{
    const uint16_t bytes = static_cast<uint16_t>(s.size() * 2);
    out->push_back(static_cast<uint8_t>(bytes & 0xFF));
    out->push_back(static_cast<uint8_t>(bytes >> 8));
    for (wchar_t c : s) {
        const uint16_t u = static_cast<uint16_t>(c);
        out->push_back(static_cast<uint8_t>(u & 0xFF));
        out->push_back(static_cast<uint8_t>(u >> 8));
    }
}

// The PROC-create layout of comm/abi/trace.h: the 32-byte fixed part, the image, and (for a
// create record) an empty CmdLine. A META adopted payload is the same without the CmdLine.
std::vector<uint8_t> ProcLayout(uint32_t parent_pid, uint32_t creator_pid, uint32_t creator_tid,
                                uint32_t integrity, uint32_t session, uint64_t parent_ct,
                                const std::wstring& image, bool with_cmdline)
{
    std::vector<uint8_t> v(32, 0);
    std::memcpy(v.data() + 0, &parent_pid, 4);
    std::memcpy(v.data() + 4, &creator_pid, 4);
    std::memcpy(v.data() + 8, &creator_tid, 4);
    std::memcpy(v.data() + 12, &integrity, 4);
    std::memcpy(v.data() + 16, &session, 4);
    std::memcpy(v.data() + 24, &parent_ct, 8);
    AppendLpW(&v, image);
    if (with_cmdline) AppendLpW(&v, std::wstring());
    return v;
}

// An adopted process carries the same detail keys as a process created while the session
// runs, so the session id (explorer.exe is session 1) and the integrity level are visible on
// both. The only difference is the leading "adopted":true.
void TestAdoptedDetailMatchesCreate()
{
    const std::wstring image = L"C:\\Windows\\explorer.exe";
    const uint32_t integrity = 0x3000;   // a high-level integrity RID (12288)
    const auto adopted_payload = ProcLayout(4, 4, 8, integrity, 1, 555, image, false);
    const auto create_payload = ProcLayout(4, 4, 8, integrity, 1, 555, image, true);

    tr::RecordView arec;
    arec.cls = PRY_TRC_META;
    arec.op = PRY_TRACE_OP_META_ADOPTED;
    arec.pid = 1234;
    arec.tid = 1234;
    arec.session = 1;
    arec.flags = PRY_TRACE_RF_INFERRED;
    arec.proc_create_time = 999;
    arec.payload = adopted_payload.data();
    arec.payload_len = adopted_payload.size();
    tr::DecodedEvent aev;
    CHECK(tr::DecodeRecord(arec, &aev) == tr::DecodeStatus::kOk);
    CHECK(aev.proc.kind == tr::ProcUpdate::Kind::kAdopted);
    CHECK(aev.proc.row.integrity == integrity);
    CHECK(aev.detail_json.rfind("{\"adopted\":true,", 0) == 0);
    CHECK(aev.detail_json.find("\"session\":1") != std::string::npos);
    CHECK(aev.detail_json.find("\"integrity\":12288") != std::string::npos);
    CHECK(aev.detail_json.find("\"ppid\":4") != std::string::npos);
    CHECK(aev.detail_json.find("\"creator_pid\":4") != std::string::npos);
    CHECK(aev.detail_json.find("\"creator_tid\":8") != std::string::npos);
    CHECK(aev.detail_json.find("\"cmdline\":\"\"") != std::string::npos);
    CHECK(aev.detail_json.find("\"flags\":16") != std::string::npos);   // INFERRED

    tr::RecordView crec = arec;
    crec.cls = PRY_TRC_PROC;
    crec.op = PRY_TRACE_OP_PROC_CREATE;
    crec.payload = create_payload.data();
    crec.payload_len = create_payload.size();
    tr::DecodedEvent cev;
    CHECK(tr::DecodeRecord(crec, &cev) == tr::DecodeStatus::kOk);
    CHECK(cev.proc.kind == tr::ProcUpdate::Kind::kCreate);
    CHECK(cev.detail_json.find("\"session\":1") != std::string::npos);

    // Same keys, same order: stripping the adopted marker leaves the create detail exactly.
    const std::string marker = "{\"adopted\":true,";
    CHECK(aev.detail_json.size() > marker.size());
    if (aev.detail_json.size() > marker.size()) {
        CHECK("{" + aev.detail_json.substr(marker.size()) == cev.detail_json);
    }
}

} // namespace

int main()
{
    struct Case {
        const char* name;
        void (*fn)();
    };
    const Case cases[] = {
        {"registry: lookup, replace, op names", TestRegistry},
        {"fallback: no decoder, unknown op, malformed", TestFallback},
        {"fuzz: every class 1..9, op 0..80", TestFuzzEveryClassAndOp},
        {"linkage: scanner resolves class spellings", TestRegistrationScanner},
        {"linkage: every decoder file is linked", TestDecoderLinkage},
        {"op names resolve in queries and rows", TestOpNameQueryAndRow},
        {"adopted detail carries the create keys", TestAdoptedDetailMatchesCreate},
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
    std::printf("pry_trace_decode_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
