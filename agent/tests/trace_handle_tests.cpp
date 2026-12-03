// agent/tests/trace_handle_tests.cpp — proc_trace M6: HANDLE (class 6) and OBJECT (class 7)
// decoders. Layouts: comm/abi/trace.h (M6 section); decoder: agent/src/trace/dec/dec_handle.cpp.
//
// Driver-free and GRPC-free, like the M2c suite: own main and CHECK macros.
// Run: pry_trace_handle_tests (ctest).

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_profile.hpp"
#include "src/trace/trace_records.hpp"

#include "trace_fake_driver.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <optional>
#include <random>
#include <string>
#include <vector>

namespace tr = pry::trace;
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

// The HANDLE fixed part, as the test writes it. Field-by-field, so the test does not
// depend on the struct itself for the byte layout (the layout is pinned below).
struct HandleSpec {
    uint32_t source_pid, source_tid, target_pid, target_tid;
    uint32_t desired, original, operation, flags;
    uint64_t source_ct, target_ct;
    uint32_t dup_source, dup_target;
    std::wstring source_image, target_image;
};

std::vector<uint8_t> EncodeHandle(const HandleSpec& s)
{
    Encoder e;
    e.U32(s.source_pid);
    e.U32(s.source_tid);
    e.U32(s.target_pid);
    e.U32(s.target_tid);
    e.U32(s.desired);
    e.U32(s.original);
    e.U32(s.operation);
    e.U32(s.flags);
    e.U64(s.source_ct);
    e.U64(s.target_ct);
    e.U32(s.dup_source);
    e.U32(s.dup_target);
    e.Str(s.source_image);
    e.Str(s.target_image);
    return e.bytes;
}

// Decodes one record whose payload is `payload`. Header Pid/Tid are fixed; the header
// flags are the caller's (RF_REMOTE for handle records).
tr::DecodedEvent Decode(uint16_t cls, uint16_t op, const std::vector<uint8_t>& payload, tr::DecodeStatus* st,
                        uint32_t header_flags = tr::kRecRemote)
{
    tr::RecordView rec;
    rec.cls = cls;
    rec.op = op;
    rec.seq = 7;
    rec.time_100ns = 123;
    rec.pid = 200;
    rec.tid = 2001;
    rec.session = 1;
    rec.flags = header_flags;
    rec.payload = payload.empty() ? nullptr : payload.data();
    rec.payload_len = payload.size();
    tr::DecodedEvent ev;
    *st = tr::DecodeRecord(rec, &ev);
    return ev;
}

// Value of a scalar or array field in a compact JSON object (our own output, no escapes).
std::string Field(const std::string& json, const std::string& key)
{
    const std::string pat = "\"" + key + "\":";
    size_t at = json.find(pat);
    if (at == std::string::npos) return "";
    at += pat.size();
    if (json[at] == '"') {
        const size_t end = json.find('"', at + 1);
        return json.substr(at + 1, end - at - 1);
    }
    if (json[at] == '[') {
        const size_t end = json.find(']', at);
        return json.substr(at, end - at + 1);
    }
    const size_t end = json.find_first_of(",}", at);
    return json.substr(at, end - at);
}

std::wstring WideOf(const std::string& ascii)
{
    return std::wstring(ascii.begin(), ascii.end());
}

// ------------------------------------------------------------------ layout ----

void TestLayoutAndOps()
{
    CHECK_EQ(sizeof(PRY_TRACE_HANDLE_FIXED), size_t{56});
    CHECK_EQ(offsetof(PRY_TRACE_HANDLE_FIXED, OriginalDesiredAccess), size_t{20});
    CHECK_EQ(offsetof(PRY_TRACE_HANDLE_FIXED, Flags), size_t{28});
    CHECK_EQ(offsetof(PRY_TRACE_HANDLE_FIXED, SourceCreateTime), size_t{32});
    CHECK_EQ(offsetof(PRY_TRACE_HANDLE_FIXED, DupSourcePid), size_t{48});
    CHECK_EQ(sizeof(PRY_TRACE_OBJECT_FIXED), size_t{16});

    // The suspicious masks: the five process bits and the two thread bits.
    CHECK_EQ(static_cast<uint32_t>(PRY_TRACE_ACCESS_SUSPICIOUS_PROC_MASK), uint32_t{0x0000026Au});
    CHECK_EQ(static_cast<uint32_t>(PRY_TRACE_ACCESS_SUSPICIOUS_THREAD_MASK), uint32_t{0x00000012u});
    CHECK_EQ(static_cast<uint32_t>(PRY_TRACE_PROC_ALL_ACCESS), uint32_t{0x001FFFFFu});

    CHECK_EQ(tr::OpName(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS), std::string("process_handle"));
    CHECK_EQ(tr::OpName(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_THREAD), std::string("thread_handle"));
    CHECK(tr::OpFromName(PRY_TRC_HANDLE, "THREAD_HANDLE") == std::optional<uint16_t>(2));
    CHECK_EQ(tr::OpName(PRY_TRC_OBJECT, PRY_TRACE_OP_OBJECT_MUTANT), std::string("mutant"));
    CHECK_EQ(tr::OpName(PRY_TRC_OBJECT, PRY_TRACE_OP_OBJECT_JOB), std::string("job"));
    CHECK(tr::OpFromName(PRY_TRC_OBJECT, "named_pipe") == std::optional<uint16_t>(3));
    CHECK(tr::FindClassDecoder(PRY_TRC_HANDLE) != nullptr);
    CHECK(tr::FindClassDecoder(PRY_TRC_OBJECT) != nullptr);
}

// ------------------------------------------------------------- round trips ----

// Decodes a HANDLE payload, rebuilds the bytes from the decoded values alone, and
// compares them with the original. Any field the decoder drops or misreads fails here.
void CheckRoundTrip(const HandleSpec& s)
{
    const std::vector<uint8_t> original = EncodeHandle(s);
    tr::DecodeStatus st;
    const tr::DecodedEvent ev = Decode(PRY_TRC_HANDLE, static_cast<uint16_t>(s.target_tid ? PRY_TRACE_OP_HANDLE_THREAD : PRY_TRACE_OP_HANDLE_PROCESS),
                                       original, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    if (st != tr::DecodeStatus::kOk) return;
    const std::string& j = ev.detail_json;

    HandleSpec r;
    r.source_pid = static_cast<uint32_t>(std::stoull(Field(j, "source_pid")));
    r.source_tid = static_cast<uint32_t>(std::stoull(Field(j, "source_tid")));
    r.target_pid = static_cast<uint32_t>(std::stoull(Field(j, "target_pid")));
    r.target_tid = static_cast<uint32_t>(std::stoull(Field(j, "target_tid")));
    r.desired = static_cast<uint32_t>(std::stoull(Field(j, "desired_access")));
    r.original = static_cast<uint32_t>(std::stoull(Field(j, "original_access")));
    r.operation = static_cast<uint32_t>(std::stoull(Field(j, "operation_code")));
    r.flags = static_cast<uint32_t>(std::stoull(Field(j, "flags")));
    r.source_ct = std::stoull(Field(j, "source_create_time"));
    r.target_ct = std::stoull(Field(j, "target_create_time"));
    r.dup_source = static_cast<uint32_t>(std::stoull(Field(j, "dup_source_pid")));
    r.dup_target = static_cast<uint32_t>(std::stoull(Field(j, "dup_target_pid")));
    r.source_image = WideOf(Field(j, "source_image"));
    r.target_image = WideOf(Field(j, "target_image"));

    CHECK(EncodeHandle(r) == original);

    // path/path2 are the leaf plus "(pid)".
    const std::string tleaf = Field(j, "target_image");
    CHECK_EQ(ev.path, tleaf + "(" + std::to_string(s.target_pid) + ")");
    CHECK_EQ(ev.path2, Field(j, "source_image") + "(" + std::to_string(s.source_pid) + ")");
}

void TestRoundTrips()
{
    CheckRoundTrip({200, 2001, 300, 0, 0x22, 0x22, 1, 0x18, 3000, 4000, 0, 0, L"tracked.exe", L"victim.exe"});
    CheckRoundTrip({100, 9001, 200, 2001, 0x10, 0x10, 1, 0x14, 2000, 3000, 0, 0, L"", L"tracked.exe"});
    CheckRoundTrip({100, 9001, 300, 0, 0x40, 0x40, 2, 0x18, 2000, 4000, 200, 100, L"toolcaller.exe", L""});
    CheckRoundTrip({4, 4, 200, 0, 0x1000, 0x1000, 1, 0x5, 1000, 3000, 0, 0, L"System", L"tracked.exe"});
    CheckRoundTrip({0xFFFFFFFFu, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, 0, 0xFFFFFFFFu, ~uint64_t{0}, 0,
                    0xFFFFFFFFu, 0, L"x", L"y"});

    // Randomised: every field, leaf names of 0..15 characters.
    std::mt19937 rng(1234);
    const std::string alphabet = "abcdefghijklmnopqrstuvwxyz.";
    auto leaf = [&](void) {
        std::string s;
        const size_t n = rng() % 16;
        for (size_t i = 0; i < n; ++i) s.push_back(alphabet[rng() % alphabet.size()]);
        return WideOf(s);
    };
    for (int i = 0; i < 300; ++i) {
        HandleSpec s;
        s.source_pid = rng();
        s.source_tid = rng();
        s.target_pid = rng();
        s.target_tid = (rng() & 1u) ? rng() : 0u;
        s.desired = rng();
        s.original = rng();
        s.operation = 1u + (rng() & 1u);
        s.flags = rng() & 0x1Fu;
        s.source_ct = (static_cast<uint64_t>(rng()) << 32) | rng();
        s.target_ct = (static_cast<uint64_t>(rng()) << 32) | rng();
        s.dup_source = rng();
        s.dup_target = rng();
        s.source_image = leaf();
        s.target_image = leaf();
        CheckRoundTrip(s);
    }
}

// ----------------------------------------------------------- access names ----

std::string AccessNamesOf(uint32_t original, uint16_t op)
{
    tr::DecodeStatus st;
    const std::vector<uint8_t> p = EncodeHandle({100, 9001, 200, op == PRY_TRACE_OP_HANDLE_THREAD ? 2001u : 0u,
                                                 0, original, 1, 0x10, 0, 0, 0, 0, L"a", L"b"});
    const tr::DecodedEvent ev = Decode(PRY_TRC_HANDLE, op, p, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    return Field(ev.detail_json, "access_names");
}

void TestAccessNameTable()
{
    CHECK_EQ(AccessNamesOf(0x0, PRY_TRACE_OP_HANDLE_PROCESS), std::string("[]"));
    CHECK_EQ(AccessNamesOf(0x22, PRY_TRACE_OP_HANDLE_PROCESS),
             std::string("[\"PROCESS_CREATE_THREAD\",\"PROCESS_VM_WRITE\"]"));
    CHECK_EQ(AccessNamesOf(0x1F0000, PRY_TRACE_OP_HANDLE_PROCESS),
             std::string("[\"DELETE\",\"READ_CONTROL\",\"WRITE_DAC\",\"WRITE_OWNER\",\"SYNCHRONIZE\"]"));
    CHECK_EQ(AccessNamesOf(0x100000, PRY_TRACE_OP_HANDLE_PROCESS), std::string("[\"SYNCHRONIZE\"]"));
    // Bits no table names come out as one hex element.
    CHECK_EQ(AccessNamesOf(0x40000000u, PRY_TRACE_OP_HANDLE_PROCESS), std::string("[\"0x40000000\"]"));
    // The thread table: 0x2 and 0x10 are THREAD bits, not process bits.
    CHECK_EQ(AccessNamesOf(0x10, PRY_TRACE_OP_HANDLE_THREAD), std::string("[\"THREAD_SET_CONTEXT\"]"));
    CHECK_EQ(AccessNamesOf(0x2, PRY_TRACE_OP_HANDLE_THREAD), std::string("[\"THREAD_SUSPEND_RESUME\"]"));
    CHECK_EQ(AccessNamesOf(0x40, PRY_TRACE_OP_HANDLE_THREAD), std::string("[\"THREAD_QUERY_INFORMATION\"]"));
    CHECK_EQ(AccessNamesOf(0x2, PRY_TRACE_OP_HANDLE_PROCESS), std::string("[\"PROCESS_CREATE_THREAD\"]"));
    // ALL_ACCESS: 13 process names, 5 standard names, and the unnamed bits 0xE000 as hex.
    const std::string all = AccessNamesOf(PRY_TRACE_PROC_ALL_ACCESS, PRY_TRACE_OP_HANDLE_PROCESS);
    CHECK(all.find("\"PROCESS_TERMINATE\"") != std::string::npos);
    CHECK(all.find("\"PROCESS_QUERY_LIMITED_INFORMATION\"") != std::string::npos);
    CHECK(all.find("\"SYNCHRONIZE\"") != std::string::npos);
    CHECK(all.find("\"0xe000\"") != std::string::npos);
    size_t commas = 0;
    for (char c : all) commas += (c == ',') ? 1u : 0u;
    CHECK_EQ(commas, size_t{18});   // 19 names: 13 process + 5 standard + 1 hex
}

// ------------------------------------------------------------- flags etc. ----

void TestFlagsAndSuspicion()
{
    tr::DecodeStatus st;
    const std::vector<uint8_t> p = EncodeHandle({100, 9001, 200, 0, 0x22, 0x22, 1, 0x18, 1, 2, 0, 0, L"a", L"b"});
    const tr::DecodedEvent ev = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, p, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK_EQ(Field(ev.detail_json, "flag_names"), std::string("[\"source_tracked\",\"access_suspicious\"]"));
    CHECK_EQ(Field(ev.detail_json, "suspicious"), std::string("true"));
    CHECK_EQ(Field(ev.detail_json, "remote"), std::string("true"));   // header RF_REMOTE
    CHECK_EQ(Field(ev.detail_json, "object"), std::string("process"));
    CHECK_EQ(Field(ev.detail_json, "operation"), std::string("create"));

    // All five flag names.
    const std::vector<uint8_t> all = EncodeHandle({100, 9001, 200, 0, 0x1, 0x1, 2, 0x1F, 1, 2, 3, 4, L"a", L"b"});
    const tr::DecodedEvent e2 = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, all, &st);
    CHECK_EQ(Field(e2.detail_json, "flag_names"),
             std::string("[\"kernel_handle\",\"source_is_target\",\"target_tracked\",\"source_tracked\",\"access_suspicious\"]"));
    CHECK_EQ(Field(e2.detail_json, "operation"), std::string("duplicate"));
    CHECK_EQ(Field(e2.detail_json, "dup_source_pid"), std::string("3"));
    CHECK_EQ(Field(e2.detail_json, "dup_target_pid"), std::string("4"));

    // The reported suspicion is the driver's bit: VM_WRITE without the bit is not flagged.
    const std::vector<uint8_t> noBit = EncodeHandle({100, 9001, 200, 0, 0x20, 0x20, 1, 0x4, 1, 2, 0, 0, L"a", L"b"});
    const tr::DecodedEvent e3 = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, noBit, &st);
    CHECK_EQ(Field(e3.detail_json, "suspicious"), std::string("false"));
    CHECK_EQ(Field(e3.detail_json, "flag_names"), std::string("[\"target_tracked\"]"));

    // Remote is taken from the header flags.
    const tr::DecodedEvent e4 = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, noBit, &st, 0);
    CHECK_EQ(Field(e4.detail_json, "remote"), std::string("false"));
}

void TestPathsAndTarget()
{
    tr::DecodeStatus st;
    // Empty target leaf: "(pid)", never a bare pid without the parentheses.
    const std::vector<uint8_t> p = EncodeHandle({100, 9001, 300, 0, 0x40, 0x40, 1, 0x8, 1, 2, 0, 0, L"tool.exe", L""});
    const tr::DecodedEvent ev = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, p, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK_EQ(ev.path, std::string("(300)"));
    CHECK_EQ(ev.path2, std::string("tool.exe(100)"));
    CHECK(ev.path_w == L"(300)");

    const std::vector<uint8_t> q = EncodeHandle({100, 9001, 300, 0, 0x22, 0x22, 1, 0x18, 1, 2, 0, 0, L"a", L"victim.exe"});
    const tr::DecodedEvent e2 = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, q, &st);
    CHECK(e2.path_w == L"victim.exe(300)");
    CHECK_EQ(e2.path, std::string("victim.exe(300)"));
}

// ------------------------------------------------------ truncation/malformed ----

void TestTruncationAndMalformed()
{
    tr::DecodeStatus st;

    // Fixed part short by one byte: malformed, so the fallback event is returned.
    std::vector<uint8_t> shortFixed(55, 0);
    tr::DecodedEvent ev = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, shortFixed, &st);
    CHECK(st == tr::DecodeStatus::kMalformed);
    CHECK(ev.unknown && ev.malformed);
    CHECK(ev.detail_json.compare(0, 16, "{\"unknown\":true,") == 0);
    CHECK_EQ(ev.cls, uint16_t{PRY_TRC_HANDLE});

    // Exact fixed part, no strings at all: decoded, both names empty, truncated.
    std::vector<uint8_t> noStrings = EncodeHandle({100, 9001, 300, 0, 0x22, 0x22, 1, 0x18, 1, 2, 0, 0, L"", L""});
    noStrings.resize(56);
    ev = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, noStrings, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK((ev.flags & tr::kRecTruncated) != 0);
    CHECK_EQ(ev.path, std::string("(300)"));
    CHECK(ev.string_cuts >= 1);

    // A string whose declared length runs past the payload: cut to what is there.
    std::vector<uint8_t> cut = EncodeHandle({100, 9001, 300, 0, 0x22, 0x22, 1, 0x18, 1, 2, 0, 0, L"", L""});
    cut.resize(56);
    cut.push_back(0xE8);                  // UINT16 declared 1000 bytes
    cut.push_back(0x03);
    cut.push_back('v');                   // only 10 bytes follow
    cut.push_back(0);
    cut.push_back('i');
    cut.push_back(0);
    cut.push_back('c');
    cut.push_back(0);
    cut.push_back('t');
    cut.push_back(0);
    cut.push_back('i');
    cut.push_back(0);
    cut.push_back('m');
    cut.push_back(0);
    cut.push_back('!');
    cut.push_back(0);
    cut.push_back('?');
    cut.push_back(0);
    ev = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, cut, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK((ev.flags & tr::kRecTruncated) != 0);
    CHECK(ev.string_cuts >= 1);

    // An odd UTF-16 byte count: the last byte is dropped and counted.
    std::vector<uint8_t> odd = EncodeHandle({100, 9001, 300, 0, 0x22, 0x22, 1, 0x18, 1, 2, 0, 0, L"", L""});
    odd.resize(56);
    odd.push_back(5);                     // UINT16 = 5 bytes
    odd.push_back(0);
    for (int i = 0; i < 5; ++i) odd.push_back(static_cast<uint8_t>('a' + i));
    odd.push_back(0);
    odd.push_back(0);
    ev = Decode(PRY_TRC_HANDLE, PRY_TRACE_OP_HANDLE_PROCESS, odd, &st);
    CHECK(st == tr::DecodeStatus::kOk);
    CHECK(ev.odd_strings >= 1);

    // Unknown ops of both classes fall back, with the reason in detail_json.
    const std::vector<uint8_t> ok = EncodeHandle({100, 9001, 300, 0, 0x22, 0x22, 1, 0x18, 1, 2, 0, 0, L"a", L"b"});
    ev = Decode(PRY_TRC_HANDLE, 3, ok, &st);      // the provisional "close" is not an M6 op
    CHECK(st == tr::DecodeStatus::kUnknownOp);
    CHECK(ev.unknown && !ev.malformed);
    ev = Decode(PRY_TRC_HANDLE, 0, ok, &st);
    CHECK(st == tr::DecodeStatus::kUnknownOp);
    ev = Decode(PRY_TRC_OBJECT, 7, std::vector<uint8_t>(20, 0), &st);
    CHECK(st == tr::DecodeStatus::kUnknownOp);
    CHECK(ev.unknown);

    // OBJECT: fixed part of 16 bytes is required.
    ev = Decode(PRY_TRC_OBJECT, PRY_TRACE_OP_OBJECT_MUTANT, std::vector<uint8_t>(15, 0), &st);
    CHECK(st == tr::DecodeStatus::kMalformed);
    CHECK(ev.unknown);
}

// --------------------------------------------------------------- OBJECT ----

void TestObjectDecoder()
{
    tr::DecodeStatus st;
    struct Case {
        uint16_t op;
        const char* type;
    };
    const Case cases[] = {{PRY_TRACE_OP_OBJECT_MUTANT, "mutant"},    {PRY_TRACE_OP_OBJECT_SECTION, "section"},
                          {PRY_TRACE_OP_OBJECT_NAMED_PIPE, "named_pipe"}, {PRY_TRACE_OP_OBJECT_ALPC_PORT, "alpc_port"},
                          {PRY_TRACE_OP_OBJECT_TOKEN, "token"},     {PRY_TRACE_OP_OBJECT_JOB, "job"}};
    for (const Case& c : cases) {
        Encoder e;
        e.U32(PRY_TRACE_OBJECT_OP_CREATE);
        e.U32(0x001F0001u);
        e.U32(0);
        e.U32(0);
        e.Str(L"\\BaseNamedObjects\\Global\\X");
        const tr::DecodedEvent ev = Decode(PRY_TRC_OBJECT, c.op, e.bytes, &st);
        CHECK(st == tr::DecodeStatus::kOk);
        CHECK_EQ(Field(ev.detail_json, "type"), std::string(c.type));
        CHECK(ev.path == "\\BaseNamedObjects\\Global\\X");
    }
    Encoder e;
    e.U32(PRY_TRACE_OBJECT_OP_OPEN);
    e.U32(0x001F0001u);
    e.U32(0);
    e.U32(0);
    e.Str(L"n");
    const tr::DecodedEvent ev = Decode(PRY_TRC_OBJECT, PRY_TRACE_OP_OBJECT_JOB, e.bytes, &st);
    CHECK_EQ(Field(ev.detail_json, "operation"), std::string("open"));
    // Standard rights are named (table order), then the bits no table names (0x1) as hex.
    CHECK_EQ(Field(ev.detail_json, "access_names"),
             std::string("[\"DELETE\",\"READ_CONTROL\",\"WRITE_DAC\",\"WRITE_OWNER\",\"SYNCHRONIZE\",\"0x1\"]"));
}

// ------------------------------------------------------------ profiles ----

// M6 renames the provisional OBJECT op names (create/open) to the ABI names. A built-in
// profile that names an old op fails to validate, and then every query under it fails.
void TestBuiltinProfilesStillValid()
{
    for (const std::string& name : tr::BuiltinProfileNames()) {
        const tr::TraceProfile* found = tr::FindBuiltinProfile(name);
        CHECK(found != nullptr);
        if (!found) continue;
        tr::TraceProfile copy = *found;
        std::string err;
        const bool ok = tr::ValidateProfile(&copy, &err);
        if (!ok) std::fprintf(stderr, "  profile '%s': %s\n", name.c_str(), err.c_str());
        CHECK(ok);
    }
}

// ----------------------------------------------------------------- fuzz ----

void TestFuzz()
{
    std::mt19937 rng(20261201);
    uint64_t kOks = 0, kFallbacks = 0;
    for (int i = 0; i < 20000; ++i) {
        const uint16_t cls = (rng() & 1u) ? PRY_TRC_HANDLE : PRY_TRC_OBJECT;
        const uint16_t op = static_cast<uint16_t>(rng() % 9u);
        const size_t n = rng() % 1201u;
        std::vector<uint8_t> payload(n);
        for (auto& b : payload) b = static_cast<uint8_t>(rng());
        // Sometimes a plausible handle header with random strings after it.
        if (cls == PRY_TRC_HANDLE && n >= 56 && (rng() & 1u)) {
            payload[28] = static_cast<uint8_t>(rng() & 0x1Fu);
            payload[0] = 0;
            payload[1] = 0;
        }
        tr::DecodeStatus st;
        const tr::DecodedEvent ev = Decode(cls, op, payload, &st);
        CHECK_EQ(ev.cls, cls);
        CHECK(!ev.detail_json.empty() && ev.detail_json.front() == '{' && ev.detail_json.back() == '}');
        if (st == tr::DecodeStatus::kOk) {
            ++kOks;
            CHECK(!ev.unknown);
        } else {
            ++kFallbacks;
            CHECK(ev.unknown);
        }
    }
    CHECK(kOks > 0 && kFallbacks > 0);
    std::printf("  fuzz: 20000 records, %llu decoded, %llu fallback\n", static_cast<unsigned long long>(kOks),
                static_cast<unsigned long long>(kFallbacks));
}

} // namespace

int main()
{
    struct Case {
        const char* name;
        void (*fn)();
    };
    const Case cases[] = {
        {"layout, op names, class registration", TestLayoutAndOps},
        {"byte-exact round trips (fixed + strings)", TestRoundTrips},
        {"access name table (process, thread, standard)", TestAccessNameTable},
        {"flags, suspicion, remote, dup pids", TestFlagsAndSuspicion},
        {"paths: leaf(pid), empty leaf renders (pid)", TestPathsAndTarget},
        {"truncation, odd strings, malformed, unknown ops", TestTruncationAndMalformed},
        {"OBJECT decoder: types, standard rights", TestObjectDecoder},
        {"fuzz: 20000 random payloads, both classes", TestFuzz},
        {"built-in profiles still validate with M6 op names", TestBuiltinProfilesStillValid},
    };
    for (const auto& c : cases) {
        const int before = g_failures;
        try {
            c.fn();
        } catch (const std::exception& e) {
            std::fprintf(stderr, "FAIL %s: exception: %s\n", c.name, e.what());
            ++g_failures;
        }
        std::printf("%-50s %s\n", c.name, g_failures == before ? "ok" : "FAILED");
    }
    std::printf("pry_trace_handle_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
