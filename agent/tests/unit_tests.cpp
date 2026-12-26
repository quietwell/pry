// agent/tests/unit_tests.cpp — framework-free C++ unit tests (ctest).
//
// Covers the pieces of the agent/umagent/comm surface that are testable on
// the dev host without a driver or a lab VM:
//   * the server-wide bearer-auth processor, against a REAL in-process gRPC
//     server on 127.0.0.1 (auth required everywhere, Identify exempt, the
//     ABI gate hook answering FAILED_PRECONDITION, constant-time compare);
//   * the shared pattern-scan loop (comm/pattern_scan.hpp) edge cases;
//   * comm ABI struct layout asserts and the array-reply validator;
//   * scan/map id validation + scan-root containment;
//   * the CommandLineToArgvW-compatible argument quoting;
//   * byte-count -> WCHAR-count math for WTS-style wide buffers.
//
// Exit code 0 = all passed. Each failed CHECK prints file:line.

#include <grpcpp/grpcpp.h>
#include "pry.grpc.pb.h"

#include "grpc_auth.hpp"
#include "pattern_scan.hpp"
#include "region_query.hpp"
#include "pry_comm.h"
#include "pry_comm_idle.h"
#include "session_launch.hpp"
#include "src/driver_svc.hpp"
#include "src/driver_mgr.hpp"
#include "src/exec.hpp"
#include "src/exec/cmdline_quote.hpp"
#include "src/exec/detached.hpp"
#include "src/files.hpp"
#include "src/pe/heap_walker.hpp"
#include "src/pe/pe_reader.hpp"
#include "src/grpc/abi_gate.hpp"
#include "src/grpc/upload_temp.hpp"
#include "src/host/host_info.hpp"
#include "src/host/screen_common.hpp"
#include "src/host/wide_len.hpp"
#include "src/service/stop_sequence.hpp"
#include "src/scan/scan_ids.hpp"
// TLS capture ring decode, shared with the umagent (header-only).
#include "../../umagent/src/tls_ring_decode.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <thread>
#include <memory>
#include <string>
#include <vector>

#include <windows.h>
#include <shellapi.h>

// The Exec service is served in-process by TestExecServiceRunAs. These two are
// its helpers from services_common.cpp, which would drag in every other service.
namespace pry {
void RegisterExecSvcInto(grpc::ServerBuilder& builder, const AgentConfig& cfg, DriverMgr& drv,
                         ExecMgr& exec);

grpc::Status CheckAuth(grpc::ServerContext* ctx, const std::string& token)
{
    return auth::CheckAuth(ctx, token);
}

void FillStatus(google::protobuf::Message* msg, const std::string& err)
{
    auto* st = static_cast<OpStatus*>(
        msg->GetDescriptor()->name() == "OpStatus"
            ? msg
            : msg->GetReflection()->MutableMessage(msg, msg->GetDescriptor()->field(0)));
    st->set_ok(err.empty());
    st->set_error(err);
}
} // namespace pry

// comm ABI layout pins, re-asserted from the test side so a header drift
// fails this target too (comm/pry_comm.cpp holds the full list).
static_assert(sizeof(PRY_PING_OUT) == 24, "ping out ABI");
static_assert(sizeof(PRY_MEM_REQ) == 32, "mem req ABI");
static_assert(sizeof(PRY_BP_ENTRY) == 48, "bp entry ABI");
static_assert(offsetof(PRY_BP_ENTRY, Address) == 32, "bp entry layout");
static_assert(sizeof(PRY_VAD_ENTRY) == 40, "vad entry ABI");
static_assert(sizeof(PRY_POOL_ENTRY) == 32, "pool entry ABI");
static_assert(sizeof(PRY_PHYS_RANGE_ENTRY) == 24, "phys range entry ABI");
static_assert(sizeof(PRY_WDG_ENTRY) == 48 + PRY_WDG_MAX_LABEL, "watchdog entry ABI");
static_assert(sizeof(PRY_MEM_WRITE_IN) == 48, "mem write ext ABI");
static_assert(sizeof(PRY_MEM_WRITE_OUT) == 16, "mem write out ABI");
static_assert(PRY_ABI_VERSION == 19, "agent built against ABI v19");
static_assert(sizeof(PRY_VAD_ENTRY) == 40, "vad entry ABI (Flags/RawProtection replace Reserved)");

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

// ------------------------------------------------------------- auth ----

void TestConstantTimeEquals()
{
    using pry::auth::BearerMatches;
    using pry::auth::ConstantTimeEquals;
    CHECK(ConstantTimeEquals("", ""));
    CHECK(ConstantTimeEquals("abc", "abc"));
    CHECK(!ConstantTimeEquals("abc", "abd"));
    CHECK(!ConstantTimeEquals("abc", "ab"));
    CHECK(!ConstantTimeEquals("ab", "abc"));
    CHECK(BearerMatches("Bearer tok", "tok"));
    CHECK(!BearerMatches("Bearer tok2", "tok"));
    CHECK(!BearerMatches("bearer tok", "tok"));
    CHECK(!BearerMatches("tok", "tok"));
    CHECK(!BearerMatches("", "tok"));
    CHECK(!BearerMatches("Bearer ", "tok"));
}

class FakeAgentSvc final : public pry::Agent::Service {
public:
    // Deliberately NO per-handler CheckAuth: the processor must cover it.
    grpc::Status Status(grpc::ServerContext*, const pry::StatusRequest*,
                        pry::StatusResponse* resp) override
    {
        resp->set_agent_version("fake");
        handled.fetch_add(1);
        return grpc::Status::OK;
    }
    grpc::Status Identify(grpc::ServerContext*, const pry::IdentifyRequest*,
                          pry::IdentifyResponse* resp) override
    {
        resp->set_view_kind("kernel");
        return grpc::Status::OK;
    }
    std::atomic<int> handled{0};
};

class FakeScanSvc final : public pry::ScanService::Service {
public:
    grpc::Status List(grpc::ServerContext*, const pry::ScanListRequest*,
                      pry::ScanListResponse* resp) override
    {
        resp->mutable_status()->set_ok(true);
        handled.fetch_add(1);
        return grpc::Status::OK;
    }
    std::atomic<int> handled{0};
};

struct AuthServer {
    FakeAgentSvc agent;
    FakeScanSvc scan;
    std::unique_ptr<grpc::Server> server;
    int port = 0;
    std::atomic<bool> gate_closed{false};

    bool Start(const std::string& token)
    {
        pry::auth::ServerAuthPolicy pol;
        pol.token = token;
        pol.exempt_methods = pry::auth::DefaultExemptMethods();
        pol.gate = [this](std::string_view m) -> grpc::Status {
            if (gate_closed.load() && m.rfind("/pry.ScanService/", 0) == 0) {
                return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION, "gate closed");
            }
            return grpc::Status::OK;
        };
        grpc::ServerBuilder b;
        b.AddListeningPort("127.0.0.1:0", pry::auth::MakeServerCredentials(pol), &port);
        b.RegisterService(&agent);
        b.RegisterService(&scan);
        server = b.BuildAndStart();
        return server && port > 0;
    }
};

grpc::StatusCode CallStatus(pry::Agent::Stub& stub, const char* auth)
{
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));
    if (auth) {
        ctx.AddMetadata("authorization", auth);
    }
    pry::StatusRequest req;
    pry::StatusResponse resp;
    return stub.Status(&ctx, req, &resp).error_code();
}

void TestAuthProcessorServer()
{
    AuthServer s;
    CHECK(s.Start("s3cret-token"));
    if (!s.server) {
        return;
    }
    auto ch = grpc::CreateChannel("127.0.0.1:" + std::to_string(s.port),
                                  grpc::InsecureChannelCredentials());
    auto agent = pry::Agent::NewStub(ch);
    auto scan = pry::ScanService::NewStub(ch);

    CHECK(CallStatus(*agent, nullptr) == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(CallStatus(*agent, "Bearer wrong") == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(CallStatus(*agent, "s3cret-token") == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(s.agent.handled.load() == 0); // handler never ran without auth
    CHECK(CallStatus(*agent, "Bearer s3cret-token") == grpc::StatusCode::OK);
    CHECK(s.agent.handled.load() == 1);

    // Identify: exempt, no token needed.
    {
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));
        pry::IdentifyRequest req;
        pry::IdentifyResponse resp;
        auto st = agent->Identify(&ctx, req, &resp);
        CHECK(st.ok());
        CHECK(resp.view_kind() == "kernel");
    }

    // A service whose handlers never call CheckAuth is still covered.
    auto scan_list = [&](const char* auth) {
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(10));
        if (auth) ctx.AddMetadata("authorization", auth);
        pry::ScanListRequest req;
        pry::ScanListResponse resp;
        return scan->List(&ctx, req, &resp);
    };
    CHECK(scan_list(nullptr).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(s.scan.handled.load() == 0);
    CHECK(scan_list("Bearer s3cret-token").ok());
    CHECK(s.scan.handled.load() == 1);

    // Gate hook: authenticated, but refused before the handler.
    s.gate_closed.store(true);
    {
        auto st = scan_list("Bearer s3cret-token");
        CHECK(st.error_code() == grpc::StatusCode::FAILED_PRECONDITION);
        CHECK(st.error_message() == "gate closed");
    }
    CHECK(s.scan.handled.load() == 1);
    // Gate does not apply to other services / unauthenticated still first.
    CHECK(CallStatus(*agent, "Bearer s3cret-token") == grpc::StatusCode::OK);
    CHECK(scan_list(nullptr).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    s.server->Shutdown(std::chrono::system_clock::now() + std::chrono::seconds(2));
}

void TestAuthDisabledWithEmptyToken()
{
    AuthServer s;
    CHECK(s.Start(""));
    if (!s.server) {
        return;
    }
    auto ch = grpc::CreateChannel("127.0.0.1:" + std::to_string(s.port),
                                  grpc::InsecureChannelCredentials());
    auto agent = pry::Agent::NewStub(ch);
    CHECK(CallStatus(*agent, nullptr) == grpc::StatusCode::OK);
    s.server->Shutdown(std::chrono::system_clock::now() + std::chrono::seconds(2));
}


// ------------------------------------------------------- pattern scan ----

// Memory image backed reader: [base, base+mem.size()) readable, optional
// unreadable hole [hole_lo, hole_hi) that truncates reads (short read).
struct FakeMem {
    std::uint64_t base = 0x10000;
    std::vector<std::uint8_t> mem;
    std::uint64_t hole_lo = 0, hole_hi = 0;
    pry::patscan::ReadFn Reader() const
    {
        return [this](std::uint64_t va, std::uint8_t* dst, std::size_t want) -> std::size_t {
            if (va < base || va >= base + mem.size()) return 0;
            if (hole_hi > hole_lo && va >= hole_lo && va < hole_hi) return 0;
            std::uint64_t end = std::min<std::uint64_t>(va + want, base + mem.size());
            if (hole_hi > hole_lo && va < hole_lo && end > hole_lo) end = hole_lo;
            std::size_t n = (std::size_t)(end - va);
            std::memcpy(dst, mem.data() + (va - base), n);
            return n;
        };
    }
};

std::vector<std::uint64_t> NaiveFind(const FakeMem& m, std::uint64_t start, std::uint64_t size,
                                     const std::string& pat, const std::string& mask)
{
    std::vector<std::uint64_t> out;
    for (std::uint64_t va = start; va + pat.size() <= start + size; ++va) {
        if (pry::patscan::MatchAt(m.mem.data() + (va - m.base), pat, mask)) out.push_back(va);
    }
    return out;
}

void TestPatternScanBoundaries()
{
    using namespace pry::patscan;
    FakeMem m;
    m.mem.assign(10000, 0);
    const std::string pat("\xDE\xAD\xBE\xEF", 4);
    // plant matches: at the start, straddling the window edges the chunk
    // sizes below produce, and as the very LAST start position of the range
    const std::vector<std::uint64_t> plant = {0, 62, 125, 189, 2000, 4094, 9996};
    for (auto off : plant) std::memcpy(m.mem.data() + off, pat.data(), 4);
    const auto expect = NaiveFind(m, m.base, m.mem.size(), pat, "");
    CHECK(expect.size() == plant.size());
    for (std::size_t chunk : {std::size_t(8), std::size_t(64), std::size_t(100),
                              std::size_t(4096), std::size_t(1) << 20}) {
        std::vector<std::uint64_t> hits;
        std::vector<Range> rs{{m.base, m.mem.size()}};
        auto st = ScanRanges(rs, pat, "", 1000, m.Reader(), &hits, {}, chunk);
        CHECK(hits == expect);
        CHECK(st.bytes_scanned == m.mem.size()); // whole window, no early stop
        CHECK(st.cursor == m.base + m.mem.size());
        CHECK(!st.read_stopped && !st.cap_hit && !st.cancelled);
    }
    // the old agent loop (limit = got - p) missed the last start position
    {
        std::vector<std::uint64_t> hits;
        ScanRanges({{m.base + 9000, 1000}}, pat, "", 1000, m.Reader(), &hits);
        CHECK(!hits.empty() && hits.back() == m.base + 9996);
    }
    // wildcard mask
    {
        const std::string wpat("\xDE\x00\xBE", 3);
        std::vector<std::uint64_t> hits;
        ScanRanges({{m.base, m.mem.size()}}, wpat, "x?x", 1000, m.Reader(), &hits);
        CHECK(hits == NaiveFind(m, m.base, m.mem.size(), wpat, "x?x"));
        CHECK(hits.size() == plant.size());
    }
    // result cap
    {
        std::vector<std::uint64_t> hits;
        auto st = ScanRanges({{m.base, m.mem.size()}}, pat, "", 3, m.Reader(), &hits, {}, 64);
        CHECK(hits.size() == 3);
        CHECK(st.cap_hit);
    }
    // window shorter than the pattern: nothing, no crash, no endless loop
    {
        std::vector<std::uint64_t> hits;
        auto st = ScanRanges({{m.base, 3}}, pat, "", 10, m.Reader(), &hits);
        CHECK(hits.empty());
        CHECK(st.cursor == m.base + 3);
    }
    // single-byte pattern, matches on window edges and at the last byte
    {
        FakeMem z;
        z.mem.assign(300, 0);
        z.mem[0] = z.mem[127] = z.mem[128] = z.mem[299] = 0x41;
        std::vector<std::uint64_t> hits;
        ScanRanges({{z.base, 300}}, "A", "", 100, z.Reader(), &hits, {}, 64);
        CHECK(hits.size() == 4);
        CHECK(!hits.empty() && hits.back() == z.base + 299);
    }
    // unreadable hole: stops at the hole after scanning the bytes before it
    {
        FakeMem h = m;
        h.hole_lo = h.base + 5000;
        h.hole_hi = h.base + 6000;
        std::vector<std::uint64_t> hits;
        auto st = ScanRanges({{h.base, h.mem.size()}}, pat, "", 1000, h.Reader(), &hits, {}, 4096);
        CHECK(st.read_stopped);
        CHECK(st.cursor == h.base + 5000);
        CHECK(hits == NaiveFind(h, h.base, 5000, pat, ""));
    }
    // cancellation from the chunk callback
    {
        std::vector<std::uint64_t> hits;
        int calls = 0;
        auto st = ScanRanges({{m.base, m.mem.size()}}, pat, "", 1000, m.Reader(), &hits,
                             [&](std::uint64_t, std::uint64_t) { return ++calls < 2; }, 64);
        CHECK(st.cancelled);
        CHECK(calls == 2);
    }
    // a reader claiming more than it was asked for is clamped
    {
        std::vector<std::uint64_t> hits;
        ReadFn liar = [&](std::uint64_t va, std::uint8_t* dst, std::size_t want) {
            std::memcpy(dst, m.mem.data() + (va - m.base), want);
            return want + 100;
        };
        auto st = ScanRanges({{m.base, 200}}, pat, "", 100, liar, &hits, {}, 64);
        CHECK(st.bytes_scanned == 200);
    }
}

void TestPatternScanPlanning()
{
    using namespace pry::patscan;
    const std::vector<Region> regions = {
        {0x1000, 0x1000, 0x04},  // PAGE_READWRITE
        {0x2000, 0x1000, 0x01},  // PAGE_NOACCESS -> skipped
        {0x3000, 0x1000, 0x104}, // RW|GUARD -> skipped
        {0x4000, 0x2000, 0x20},  // PAGE_EXECUTE_READ
        {0x7000, 0x1000, 0},     // reserved (protect 0) -> skipped
    };
    auto all = PlanRanges(0, 0, regions); // base==0: every readable region
    CHECK(all.size() == 2);
    CHECK(all.size() == 2 && all[0].start == 0x1000 && all[1].start == 0x4000 &&
          all[1].size == 0x2000);
    auto from = PlanRanges(0x4800, 0, regions); // size==0: base -> end of chain
    CHECK(from.size() == 1 && from[0].start == 0x4800 && from[0].size == 0x1800);
    auto win = PlanRanges(0x1234, 0x10, regions); // explicit window
    CHECK(win.size() == 1 && win[0].start == 0x1234 && win[0].size == 0x10);
    CHECK(ValidPattern("ab", ""));
    CHECK(ValidPattern("ab", "x?"));
    CHECK(!ValidPattern("", ""));
    CHECK(!ValidPattern("ab", "x"));
    CHECK(RangeEnd(UINT64_MAX - 5, 100) == UINT64_MAX);
}

// ------------------------------------------------- comm reply checks ----

void TestReplyRowsFit()
{
    using pry::ReplyRowsFit;
    const size_t hdr = sizeof(PRY_NOTIFY_READ_HDR), ent = sizeof(PRY_EVT);
    const size_t buf = hdr + 16 * ent;
    CHECK(ReplyRowsFit((unsigned long)(hdr + 3 * ent), buf, hdr, ent, 3));
    CHECK(ReplyRowsFit(0, buf, hdr, ent, 0)); // empty reply
    // a v13 driver's rows are 8 bytes shorter each: caught, not misparsed
    CHECK(!ReplyRowsFit((unsigned long)(hdr + 3 * (ent - 8)), buf, hdr, ent, 3));
    CHECK(!ReplyRowsFit((unsigned long)buf, buf, hdr, ent, 17)); // past the buffer
    CHECK(!ReplyRowsFit(0xFFFFFFFFul, buf, hdr, ent, 0xFFFFFFFFu));
}

// ----------------------------------------------------- id / path safety ----

void TestScanIds()
{
    using pry::scan::PathStrictlyUnder;
    using pry::scan::ValidId;
    CHECK(ValidId("scan_01-A"));
    CHECK(ValidId(std::string(64, 'a')));
    CHECK(!ValidId(std::string(65, 'a')));
    CHECK(!ValidId(""));
    CHECK(!ValidId("C:\\Windows"));
    CHECK(!ValidId("..\\x"));
    CHECK(!ValidId(".."));
    CHECK(!ValidId("a/b"));
    CHECK(!ValidId("a.b"));
    CHECK(!ValidId("a b"));
    namespace fs = std::filesystem;
    const fs::path root = fs::temp_directory_path() / "pry_ut_root";
    CHECK(PathStrictlyUnder(root, root / "kernel" / "s1"));
    CHECK(!PathStrictlyUnder(root, root));
    CHECK(!PathStrictlyUnder(root, root / ".." / "elsewhere"));
    CHECK(!PathStrictlyUnder(root, fs::path(root.wstring() + L"_sibling") / "x"));
    CHECK(!PathStrictlyUnder(root, fs::path(L"C:\\Windows\\System32")));
    CHECK(!PathStrictlyUnder(root, fs::path(L"relative\\x")));
    // operator/ with an absolute id REPLACES the path — what ValidId stops
    CHECK(!PathStrictlyUnder(root, root / "C:\\Windows"));
}

// ---------------------------------------------------- argv quoting ----

void TestQuoteArgRoundTrip()
{
    const std::vector<std::wstring> args = {
        L"plain", L"", L"with space", L"tab\there", L"q\"uote", L"trail\\",
        L"C:\\dir with space\\", L"\\\\server\\share", L"a\\\"b", L"\"\"",
        L"back\\\\\"slashes", L"\\", L"x\\\\",
    };
    std::wstring line = pry::QuoteExe(L"C:\\Program Files\\x.exe");
    for (const auto& a : args) {
        line += L" " + pry::QuoteArg(a);
    }
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(line.c_str(), &argc);
    CHECK(argv != nullptr);
    if (!argv) return;
    CHECK(argc == (int)args.size() + 1);
    if (argc == (int)args.size() + 1) {
        CHECK(std::wstring(argv[0]) == L"C:\\Program Files\\x.exe");
        for (size_t i = 0; i < args.size(); ++i) {
            if (std::wstring(argv[i + 1]) != args[i]) {
                std::fprintf(stderr, "  argv[%zu] mismatch\n", i + 1);
            }
            CHECK(std::wstring(argv[i + 1]) == args[i]);
        }
    }
    LocalFree(argv);
}

// cmd.exe /c re-parses the raw line: run a real batch file and compare what
// it received with what the caller passed.
void TestCmdLineReachesBatchFile()
{
    using pry::BuildExeCommandLine;
    // Everything that is not cmd.exe /c keeps the argv form.
    CHECK(BuildExeCommandLine(L"x.exe", {L"/c", L"a b"}) == L"\"x.exe\" \"/c\" \"a b\"");
    CHECK(BuildExeCommandLine(L"cmd.exe", {}) == L"\"cmd.exe\"");
    // A single argument after /c is a whole command line, in the pair that /s
    // strips; switches the caller passed are not repeated.
    CHECK(BuildExeCommandLine(L"C:\\Windows\\System32\\CMD.EXE", {L"/d", L"/C", L"echo \"a b\" & ver"})
          == L"\"C:\\Windows\\System32\\CMD.EXE\" /d /s /C \"echo \"a b\" & ver\"");
    CHECK(BuildExeCommandLine(L"cmd", {L"/S", L"/c", L"ver"}) == L"\"cmd\" /S /d /c \"ver\"");
    CHECK(BuildExeCommandLine(L"cmd.exe", {L"/c"}) == L"\"cmd.exe\" /c");

    wchar_t tmpDir[MAX_PATH];
    const DWORD n = GetTempPathW(MAX_PATH, tmpDir);
    CHECK(n > 0 && n < MAX_PATH);
    const std::filesystem::path root = std::filesystem::path(tmpDir) /
        (L"pry cmd " + std::to_wstring((GetTickCount64() << 8) ^ GetCurrentProcessId()));
    std::error_code ec;
    CHECK(std::filesystem::create_directories(root, ec));
    const std::filesystem::path plain = std::filesystem::path(tmpDir) /
        (L"pry_cmd_" + std::to_wstring(GetCurrentProcessId()) + L".cmd");
    const std::filesystem::path spaced = root / L"my script.cmd";
    const char body[] = "@echo off\r\necho [%~1][%~2][%~3]\r\nexit /b 7\r\n";
    for (const auto& script : {plain, spaced}) {
        FILE* f = nullptr;
        CHECK(_wfopen_s(&f, script.c_str(), L"wb") == 0 && f != nullptr);
        if (!f) continue;
        std::fwrite(body, 1, sizeof(body) - 1, f);
        std::fclose(f);
        const struct { std::vector<std::wstring> args; const char* want; } cases[] = {
            {{}, "[][][]\r\n"},
            {{L"one"}, "[one][][]\r\n"},
            {{L"a b", L"c"}, "[a b][c][]\r\n"},
            {{L"a b", L"c d", L"e"}, "[a b][c d][e]\r\n"},
            {{L"x&y", L"", L"C:\\dir name\\"}, "[x&y][][C:\\dir name\\]\r\n"},
            {{L"k=v", L"p,q"}, "[k=v][p,q][]\r\n"},
        };
        for (const auto& c : cases) {
            std::vector<std::wstring> args = {L"/c", script.wstring()};
            args.insert(args.end(), c.args.begin(), c.args.end());
            const pry::RunResult r = pry::RunCommandLine(
                BuildExeCommandLine(L"cmd.exe", args), L"", 15000);
            const std::string got(r.out.begin(), r.out.end());
            // An argument holding & is only safe to echo when quoted, so the
            // batch file itself splits it: check that it arrived in one piece.
            const bool ampersand = std::string(c.want).find('&') != std::string::npos;
            const bool ok = ampersand ? got.rfind("[x", 0) == 0 : got == c.want;
            if (!ok) std::fprintf(stderr, "  want %s  got  %s\n", c.want, got.c_str());
            CHECK(ok);
            if (!ampersand) CHECK(r.exitCode == 7);
        }
        std::filesystem::remove(script, ec);
    }
    std::filesystem::remove(root, ec);
}

// ------------------------------------- VAD MI protection -> Win32 table ----

void TestVadProtectTable()
{
    // base indices 0..7: NOACCESS READONLY EXECUTE EXECUTE_READ READWRITE
    // WRITECOPY EXECUTE_READWRITE EXECUTE_WRITECOPY (the old table swapped 3/4/5)
    CHECK(PryVadMmProtectToWin32(0) == PAGE_NOACCESS);
    CHECK(PryVadMmProtectToWin32(1) == PAGE_READONLY);
    CHECK(PryVadMmProtectToWin32(2) == PAGE_EXECUTE);
    CHECK(PryVadMmProtectToWin32(3) == PAGE_EXECUTE_READ);
    CHECK(PryVadMmProtectToWin32(4) == PAGE_READWRITE);
    CHECK(PryVadMmProtectToWin32(5) == PAGE_WRITECOPY);
    CHECK(PryVadMmProtectToWin32(6) == PAGE_EXECUTE_READWRITE);
    CHECK(PryVadMmProtectToWin32(7) == PAGE_EXECUTE_WRITECOPY);
    // 8..15 = | NOCACHE (8 alone is NOACCESS)
    CHECK(PryVadMmProtectToWin32(8) == PAGE_NOACCESS);
    CHECK(PryVadMmProtectToWin32(12) == (PAGE_READWRITE | PAGE_NOCACHE));
    // 16..23 = | GUARD (16 is MM_DECOMMIT = NOACCESS)
    CHECK(PryVadMmProtectToWin32(16) == PAGE_NOACCESS);
    CHECK(PryVadMmProtectToWin32(17) == (PAGE_READONLY | PAGE_GUARD));
    CHECK(PryVadMmProtectToWin32(20) == (PAGE_READWRITE | PAGE_GUARD));
    // 24..31 = | WRITECOMBINE (24 alone NOACCESS)
    CHECK(PryVadMmProtectToWin32(24) == PAGE_NOACCESS);
    CHECK(PryVadMmProtectToWin32(27) == (PAGE_EXECUTE_READ | PAGE_WRITECOMBINE));
    CHECK(PryVadMmProtectToWin32(0x24) == PAGE_READWRITE); // index masked to 5 bits
}

// ----------------------------------------- VirtualQueryEx region walker ----

void TestRegionWalker()
{
    using pry::regionq::QRegion;
    using pry::regionq::WalkOptions;
    using pry::regionq::WalkRegions;
    void* p = VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != nullptr);
    if (!p) {
        return;
    }
    WalkOptions opt;
    opt.window_start = (std::uint64_t)(uintptr_t)p;
    opt.window_size = 1; // region containing the address
    std::vector<QRegion> rows;
    DWORD gle = 0;
    CHECK(WalkRegions(GetCurrentProcess(), opt, &rows, &gle));
    CHECK(rows.size() == 1);
    if (!rows.empty()) {
        CHECK(rows[0].base == (std::uint64_t)(uintptr_t)p);
        CHECK(rows[0].size == 0x2000);
        CHECK(rows[0].state == MEM_COMMIT);
        CHECK(rows[0].type == MEM_PRIVATE);
        CHECK(rows[0].protect == PAGE_READWRITE);
        CHECK(rows[0].alloc_protect == PAGE_READWRITE);
        CHECK(rows[0].alloc_base == (std::uint64_t)(uintptr_t)p);
    }
    // VirtualProtect changes the live protection but never the allocation one
    DWORD old = 0;
    CHECK(VirtualProtect(p, 0x2000, PAGE_EXECUTE_READ, &old));
    rows.clear();
    CHECK(WalkRegions(GetCurrentProcess(), opt, &rows, &gle));
    if (!rows.empty()) {
        CHECK(rows[0].protect == PAGE_EXECUTE_READ);
        CHECK(rows[0].alloc_protect == PAGE_READWRITE);
    }
    // reserved-only rows appear only with include_reserve
    void* r = VirtualAlloc(nullptr, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(r != nullptr);
    if (r) {
        WalkOptions ro;
        ro.window_start = (std::uint64_t)(uintptr_t)r;
        ro.window_size = 1;
        rows.clear();
        WalkRegions(GetCurrentProcess(), ro, &rows, &gle);
        CHECK(rows.empty());
        ro.include_reserve = true;
        WalkRegions(GetCurrentProcess(), ro, &rows, &gle);
        CHECK(rows.size() == 1 && rows[0].state == MEM_RESERVE && rows[0].protect == 0);
        VirtualFree(r, 0, MEM_RELEASE);
    }
    VirtualFree(p, 0, MEM_RELEASE);
}

// --------------------------------------------------- ABI gate list ----

void TestAbiGateList()
{
    using pry::IsDriverBackedMethod;
    CHECK(IsDriverBackedMethod("/pry.Watchdog/Arm"));
    CHECK(IsDriverBackedMethod("/pry.Events/Stream"));
    CHECK(IsDriverBackedMethod("/pry.Memory/VadList"));
    CHECK(IsDriverBackedMethod("/pry.WatchHw/Add"));
    CHECK(!IsDriverBackedMethod("/pry.Memory/Read"));      // RPM fallback
    CHECK(!IsDriverBackedMethod("/pry.Agent/Status"));     // must keep answering
    CHECK(!IsDriverBackedMethod("/pry.Agent/DriverLoad")); // the way out
    CHECK(!IsDriverBackedMethod("/pry.Breakpoints/Add"));  // dbgeng path
    CHECK(!IsDriverBackedMethod("/pry.ScanService/Create"));
    CHECK(!IsDriverBackedMethod(""));
}

// ------------------------------------------- byte-length wide buffers ----

void TestWideCharsInByteBuffer()
{
    using pry::host::WideCharsInByteBuffer;

    // The live regression: an 8-character WTSUserName reports 18 bytes
    // (8 WCHARs + NUL). Slack after the NUL must never be counted.
    wchar_t user[32];
    for (auto& c : user) c = L'X';
    std::memcpy(user, L"labuser1", 9 * sizeof(wchar_t));
    CHECK(WideCharsInByteBuffer(user, 9 * sizeof(wchar_t)) == 8);
    // A byte count larger than the string still stops at the NUL.
    CHECK(WideCharsInByteBuffer(user, sizeof(user)) == 8);

    // No NUL inside the reported size: stop at the size, never read past it.
    const wchar_t abc[] = L"abcdef";
    CHECK(WideCharsInByteBuffer(abc, 3 * sizeof(wchar_t)) == 3);
    // An odd trailing byte is not a whole WCHAR.
    CHECK(WideCharsInByteBuffer(abc, 3 * sizeof(wchar_t) + 1) == 3);
    CHECK(WideCharsInByteBuffer(abc, 1) == 0);

    // Empty / degenerate inputs.
    CHECK(WideCharsInByteBuffer(L"", sizeof(wchar_t)) == 0);
    CHECK(WideCharsInByteBuffer(abc, 0) == 0);
    CHECK(WideCharsInByteBuffer(nullptr, 16) == 0);
}

// Virtualization classification (pry-mcp-fixes #10b) — pure:
// CPUID vendor + CreatePartitions bit + SMBIOS strings -> verdict.
void TestVirtualizationClassification()
{
    using pry::host::ClassifyVirtualization;

    // Physical box: no hypervisor vendor, physical-looking SMBIOS.
    CHECK(ClassifyVirtualization("", false, "System manufacturer",
                                 "System Product Name") == "bare_metal");
    // No evidence at all: unknown — never a guess.
    CHECK(ClassifyVirtualization("", false, "", "") == "unknown");

    // Hyper-V ROOT partition: vendor present + the CreatePartitions right.
    CHECK(ClassifyVirtualization("Microsoft Hv", true, "ASUSTeK",
                                 "System Product Name") ==
          "bare_metal_hyperv_root");
    // Same vendor without the right is a Hyper-V GUEST.
    CHECK(ClassifyVirtualization("Microsoft Hv", false,
                                 "Microsoft Corporation",
                                 "Virtual Machine") == "vm");

    // Non-Microsoft hypervisor vendors are guests whatever the SMBIOS says.
    CHECK(ClassifyVirtualization("VMwareVMware", false, "VMware, Inc.",
                                 "VMware Virtual Platform") == "vm");
    CHECK(ClassifyVirtualization("KVMKVMKVM", false, "", "") == "vm");

    // SMBIOS-only evidence: some hypervisors hide the CPUID bit but not
    // the firmware strings.
    CHECK(ClassifyVirtualization("", false, "VMware, Inc.",
                                 "VMware7,1") == "vm");
    CHECK(ClassifyVirtualization("", false, "QEMU",
                                 "Standard PC (Q35 + ICH9)") == "vm");
    CHECK(ClassifyVirtualization("", false, "innotek GmbH",
                                 "VirtualBox") == "vm");
    CHECK(ClassifyVirtualization("", false, "Xen", "HVM domU") == "vm");
    CHECK(ClassifyVirtualization("", false,
                                 "Parallels International GmbH",
                                 "Parallels Virtual Platform") == "vm");
    // "Microsoft Corporation" only means a VM together with the
    // "Virtual Machine" product string — physical Microsoft-sold
    // hardware must stay bare_metal.
    CHECK(ClassifyVirtualization("", false, "Microsoft Corporation",
                                 "Virtual Machine") == "vm");
    CHECK(ClassifyVirtualization("", false, "Microsoft Corporation",
                                 "Surface Laptop") == "bare_metal");
    // Matching is ASCII-case-insensitive.
    CHECK(ClassifyVirtualization("", false, "vmware, inc.",
                                 "VMWARE VIRTUAL PLATFORM") == "vm");
}

// TLS capture ring decode (umagent/src/tls_ring_decode.hpp) over a local
// buffer shaped like the ring. fill()/push() mirror tlscap_push in
// umagent/tlscap/tlscap.cpp without the interlocked ops: reserve the index
// through write_index, fill the record, publish seq last.
void TestTlsRingDecode()
{
    using namespace um::tls;
    constexpr uint32_t kSlots = 8;
    constexpr uint32_t kCapBytes = 16;
    const uint32_t hdr_size = (uint32_t)align8(sizeof(PryTlscapRingHeader));
    const uint32_t stride = (uint32_t)align8(offsetof(PryTlscapRecord, payload) + kCapBytes);
    std::vector<uint8_t> ring(hdr_size + (size_t)kSlots * stride, 0);

    auto* hdr = reinterpret_cast<PryTlscapRingHeader*>(ring.data());
    hdr->magic = PRY_TLSCAP_RING_MAGIC;
    hdr->version = PRY_TLSCAP_VERSION;
    hdr->header_size = hdr_size;
    hdr->record_stride = stride;
    hdr->capacity = kSlots;
    hdr->cap_bytes = kCapBytes;

    auto fill = [&](uint64_t idx, uint32_t dir, uint32_t pack, const char* data, uint32_t len) {
        uint8_t* base = ring.data() + hdr->header_size + idx * hdr->record_stride;
        auto* rec = reinterpret_cast<PryTlscapRecord*>(base);
        const uint32_t cap = hdr->cap_bytes;
        const uint32_t take = len < cap ? len : cap;
        rec->tid = 4242;
        rec->direction = dir;
        rec->byte_len = len;
        rec->pack = pack;
        rec->flags = (len > cap) ? PRY_TLSCAP_FLAG_TRUNCATED : 0;
        rec->reserved = 0;
        memcpy(base + offsetof(PryTlscapRecord, payload), data, take);
        rec->seq = idx + 1;   // published last
    };
    auto push = [&](uint32_t dir, uint32_t pack, const char* data, uint32_t len) {
        const uint64_t idx = hdr->write_index;
        hdr->write_index = idx + 1;
        if (idx >= hdr->capacity) {
            hdr->dropped = hdr->dropped + 1;
            return;
        }
        fill(idx, dir, pack, data, len);
    };
    auto as_str = [](const std::vector<uint8_t>& v) { return std::string(v.begin(), v.end()); };

    // Slots 0..2 committed.
    push(PRY_TLSCAP_DIR_OUT, PRY_TLSCAP_PACK_SCHANNEL, "GET / HTTP/1.1", 14);
    const std::string big(40, 'x');
    push(PRY_TLSCAP_DIR_IN, PRY_TLSCAP_PACK_OPENSSL, big.data(), 40);
    push(PRY_TLSCAP_DIR_IN, PRY_TLSCAP_PACK_OPENSSL, "pong", 4);
    // Slot 3 reserved by a producer that has not published yet.
    hdr->write_index = 4;

    std::vector<DecodedRecord> recs;
    RingDecodeResult res;
    std::string err;

    CHECK(decode_ring(ring.data(), ring.size(), 0, 0, &recs, &res, &err));
    CHECK(recs.size() == 3);
    CHECK(res.count == 4);
    CHECK(res.dropped == 0);
    CHECK(res.next_index == 3);   // stops before the unpublished slot
    if (recs.size() == 3) {
        CHECK(recs[0].seq == 1 && recs[0].index == 0);
        CHECK(recs[0].direction == PRY_TLSCAP_DIR_OUT);
        CHECK(recs[0].pack == PRY_TLSCAP_PACK_SCHANNEL);
        CHECK(recs[0].byte_len == 14 && !recs[0].truncated());
        CHECK(as_str(recs[0].captured) == "GET / HTTP/1.1");
        CHECK(recs[1].seq == 2 && recs[1].direction == PRY_TLSCAP_DIR_IN);
        CHECK(recs[1].pack == PRY_TLSCAP_PACK_OPENSSL);
        CHECK(recs[1].byte_len == 40 && recs[1].truncated());
        CHECK(recs[1].captured.size() == kCapBytes);
        CHECK(as_str(recs[1].captured) == std::string(kCapBytes, 'x'));
        CHECK(recs[2].seq == 3 && recs[2].tid == 4242);
        CHECK(as_str(recs[2].captured) == "pong");
    }

    // since_seq is a slot cursor: 2 returns only slot 2.
    recs.clear();
    CHECK(decode_ring(ring.data(), ring.size(), 2, 0, &recs, &res, &err));
    CHECK(recs.size() == 1 && recs[0].index == 2 && res.next_index == 3);

    // limit caps the batch and the cursor advances by what was returned.
    recs.clear();
    CHECK(decode_ring(ring.data(), ring.size(), 0, 1, &recs, &res, &err));
    CHECK(recs.size() == 1 && res.next_index == 1);

    // Publishing the held slot releases the cursor past it.
    fill(3, PRY_TLSCAP_DIR_OUT, PRY_TLSCAP_PACK_SCHANNEL, "ping", 4);
    for (uint32_t i = 4; i < kSlots; ++i) {
        push(PRY_TLSCAP_DIR_OUT, PRY_TLSCAP_PACK_OPENSSL, "abcd", 4);
    }
    // Two more reservations past capacity are dropped and counted.
    push(PRY_TLSCAP_DIR_OUT, PRY_TLSCAP_PACK_OPENSSL, "late", 4);
    push(PRY_TLSCAP_DIR_OUT, PRY_TLSCAP_PACK_OPENSSL, "late", 4);

    recs.clear();
    CHECK(decode_ring(ring.data(), ring.size(), 0, 0, &recs, &res, &err));
    CHECK(recs.size() == kSlots);
    CHECK(res.count == kSlots);
    CHECK(res.dropped == 2);
    CHECK(res.next_index == kSlots);
    if (recs.size() == kSlots) {
        CHECK(recs[3].seq == 4 && as_str(recs[3].captured) == "ping");
        CHECK(recs[7].seq == 8);
    }

    // Cursor at the end: nothing new, cursor unchanged.
    recs.clear();
    CHECK(decode_ring(ring.data(), ring.size(), kSlots, 0, &recs, &res, &err));
    CHECK(recs.empty() && res.next_index == kSlots);

    // A corrupt magic is rejected rather than decoded.
    hdr->magic ^= 1u;
    CHECK(!decode_ring(ring.data(), ring.size(), 0, 0, &recs, &res, &err));
    hdr->magic ^= 1u;
}

// ------------------------------------------------------- exec timeout ----

// fix14: a sync run that blows its timeout must report the kill and find
// an empty job afterwards. RunResult::timedOut is what the Exec service
// maps to both `timed_out` and `killed` on the wire, and survivors feeds
// `survivor_pids`.
void TestExecTimeoutKill()
{
    ULONGLONG t0 = GetTickCount64();
    pry::RunResult r = pry::RunCommandLine(
        L"cmd.exe /c ping -n 30 127.0.0.1", L"", 1000);
    ULONGLONG elapsed = GetTickCount64() - t0;
    CHECK(r.timedOut);          // -> timed_out = killed = true
    CHECK(r.survivorsKnown);    // the job was enumerated after the kill
    CHECK(r.survivors.empty());
    CHECK(elapsed < 15000);     // kill + 2 s survivor grace, not 30 pings
}

// ------------------------------------------------------ upload parents ----

// fix #8: Files.Upload with create_parents must land a file under a
// non-existent nested dir under %TEMP%; with create_parents=false the temp
// open fails with a real Win32 error instead of an opaque string. Exercises
// the same OpenUploadTemp + MoveFileExW commit the Upload handler uses.
// Every heap of the process, not only the first row of the table.
void TestWalkHeapsListsEveryHeap()
{
    HANDLE made[3];
    for (HANDLE& h : made) h = HeapCreate(0, 0, 0);
    std::vector<pry::pe::HeapRow> rows;
    std::string err;
    CHECK(pry::pe::WalkHeaps(GetCurrentProcessId(), {}, rows, err));
    HANDLE all[64];
    const DWORD n = GetProcessHeaps(64, all);
    CHECK(rows.size() == n);
    for (DWORD i = 0; i < n && i < 64; ++i) {
        const auto row = std::find_if(rows.begin(), rows.end(), [&](const pry::pe::HeapRow& r) {
            return r.handle == reinterpret_cast<UINT64>(all[i]);
        });
        CHECK(row != rows.end() && row->committed > 0 && row->committed < (1ull << 40));
        CHECK(row->allocated <= row->committed);
    }
    for (HANDLE h : made) HeapDestroy(h);
}

// A download announces the hash of the bytes it is about to send, while a log
// may be growing behind them.
void TestHashUpToASize()
{
    wchar_t tmp[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) && GetTempFileNameW(tmp, L"pry", 0, path));
    const auto append = [&](const std::string& s) {
        std::ofstream(path, std::ios::binary | std::ios::app) << s;
    };
    append(std::string(100000, 'a'));  // more than one read buffer
    const std::string before = pry::Sha256HexFile(path);
    append("one more line\n");
    CHECK(before.size() == 64);
    CHECK(pry::Sha256HexFile(path) != before);
    CHECK(pry::Sha256HexFile(path, nullptr, nullptr, 100000) == before);
    CHECK(pry::Sha256HexFile(path, nullptr, nullptr, 0).substr(0, 8) == "e3b0c442");
    DeleteFileW(path);
}

void TestUploadTempOpensUnderMissingParents()
{
    wchar_t tmpDir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpDir);
    CHECK(n > 0 && n < MAX_PATH);
    ULONGLONG uniq = (GetTickCount64() << 8) ^ GetCurrentProcessId();
    std::filesystem::path root =
        std::filesystem::path(tmpDir) / (L"pry_fix08_" + std::to_wstring(uniq));
    std::filesystem::path target = root / L"a" / L"b" / L"c.txt";
    std::error_code ec;

    // create_parents=false: the parent chain is missing, so the temp open
    // fails — stage "open" with the real Win32 error, nothing created.
    {
        pry::UploadTempOpen r = pry::OpenUploadTemp(target.wstring(), false);
        CHECK(r.handle == INVALID_HANDLE_VALUE);
        CHECK(r.stage != nullptr && std::strcmp(r.stage, "open") == 0);
        CHECK(r.gle == ERROR_PATH_NOT_FOUND || r.gle == ERROR_FILE_NOT_FOUND);
        CHECK(!std::filesystem::exists(root, ec));
    }

    // create_parents=true: parents are created, the handle opens — write
    // the payload and commit exactly like the handler; the file exists.
    {
        pry::UploadTempOpen r = pry::OpenUploadTemp(target.wstring(), true);
        CHECK(r.handle != INVALID_HANDLE_VALUE);
        if (r.handle != INVALID_HANDLE_VALUE) {
            const char payload[] = "fix08";
            DWORD written = 0;
            CHECK(WriteFile(r.handle, payload, sizeof(payload) - 1,
                            &written, nullptr));
            CHECK(written == sizeof(payload) - 1);
            CHECK(CloseHandle(r.handle));
            CHECK(MoveFileExW(r.tmp.c_str(), target.c_str(),
                              MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH));
            CHECK(std::filesystem::exists(target, ec));
        }
    }

    // Existing parents are accepted: a second open still succeeds.
    {
        pry::UploadTempOpen r = pry::OpenUploadTemp(target.wstring(), true);
        CHECK(r.handle != INVALID_HANDLE_VALUE);
        if (r.handle != INVALID_HANDLE_VALUE) {
            CloseHandle(r.handle);
            DeleteFileW(r.tmp.c_str());
        }
    }

    std::error_code ec2;
    std::filesystem::remove_all(root, ec2);
}

// ------------------------------------------------ PryDrv unload (driver_svc) ----
// (inside the file's anonymous namespace, closed by the "} // namespace" before main)

// A scripted SCM. QueryState answers from `states` (the last entry repeats) and fails from
// query index query_fail_at on. RequestStop and Delete return the scripted results. Every call
// is logged in `calls`, and the release callback logs "release" there too, so the order of
// handle release, stop request and delete can be asserted.
class FakeScm final : public pry::IPryService {
public:
    std::vector<DWORD> states;
    size_t query_fail_at = static_cast<size_t>(-1);
    DWORD query_gle = ERROR_ACCESS_DENIED;
    bool stop_ok = true;
    DWORD stop_gle = 0;
    bool delete_ok = true;
    DWORD delete_gle = 0;
    std::vector<std::string> calls;

    bool QueryState(DWORD* state, DWORD* gle) override
    {
        const size_t i = queries_++;
        calls.push_back("query");
        if (i >= query_fail_at) {
            *gle = query_gle;
            return false;
        }
        *state = states.empty() ? SERVICE_STOPPED : states[std::min(i, states.size() - 1)];
        return true;
    }
    bool RequestStop(DWORD* gle) override
    {
        calls.push_back("stop");
        if (!stop_ok) *gle = stop_gle;
        return stop_ok;
    }
    bool Delete(DWORD* gle) override
    {
        calls.push_back("delete");
        if (!delete_ok) *gle = delete_gle;
        return delete_ok;
    }

private:
    size_t queries_ = 0;
};

struct UnloadRun {
    std::string err;
    std::vector<std::string> calls;
    uint32_t sleeps = 0;
};

UnloadRun RunUnload(FakeScm& scm, const pry::UnloadOptions& opt)
{
    UnloadRun r;
    uint32_t sleeps = 0;
    r.err = pry::UnloadPryService(scm, [&scm] { scm.calls.push_back("release"); }, opt,
                                  [&sleeps](uint32_t) { ++sleeps; });
    r.calls = scm.calls;
    r.sleeps = sleeps;
    return r;
}

bool HasCall(const std::vector<std::string>& calls, const char* name)
{
    return std::find(calls.begin(), calls.end(), name) != calls.end();
}

void TestUnloadPryService()
{
    pry::UnloadOptions base;
    base.timeout_ms = 10000;
    base.poll_ms = 250;

    // 1. Handles are released before the stop; the stop is waited out to SERVICE_STOPPED; the
    //    service is deleted last.
    {
        FakeScm scm;
        scm.states = {SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED};
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.empty());
        const std::vector<std::string> want = {"release", "query", "stop", "query", "query", "query", "delete"};
        CHECK(r.calls == want);
        CHECK(r.sleeps == 2);
    }
    // 2. A stop that never completes is the typed error, names the likely cause, and the
    //    service is not deleted. A stop that reports success is never a success by itself.
    {
        FakeScm scm;
        scm.states = {SERVICE_RUNNING, SERVICE_STOP_PENDING};
        pry::UnloadOptions opt = base;
        opt.timeout_ms = 1000;
        const UnloadRun r = RunUnload(scm, opt);
        CHECK(r.err.rfind("unload_pending_handles:", 0) == 0);
        CHECK(r.err.find("stop_pending") != std::string::npos);
        CHECK(r.err.find("Close those clients") != std::string::npos);
        CHECK(!HasCall(r.calls, "delete"));
        CHECK(r.sleeps == 4);
    }
    // 3. ControlService answering ERROR_SERVICE_NOT_ACTIVE: the service is not running, so that
    //    is not a refusal; the wait sees SERVICE_STOPPED.
    {
        FakeScm scm;
        scm.states = {SERVICE_RUNNING, SERVICE_STOPPED};
        scm.stop_ok = false;
        scm.stop_gle = ERROR_SERVICE_NOT_ACTIVE;
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.empty());
    }
    // 4. A stop already in progress (ERROR_SERVICE_CANNOT_ACCEPT_CTRL) is waited for, not refused.
    {
        FakeScm scm;
        scm.states = {SERVICE_STOP_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED};
        scm.stop_ok = false;
        scm.stop_gle = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.empty());
        CHECK(HasCall(r.calls, "stop"));
    }
    // 5. A refused stop is an error of its own, not the pending-handles kind; nothing is deleted.
    {
        FakeScm scm;
        scm.states = {SERVICE_RUNNING};
        scm.stop_ok = false;
        scm.stop_gle = ERROR_ACCESS_DENIED;
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.rfind("ControlService(PryDrv, STOP) failed:", 0) == 0);
        CHECK(r.err.find("unload_pending_handles") == std::string::npos);
        CHECK(!HasCall(r.calls, "delete"));
    }
    // 6. No service entry: the answer says so (after the handles were released).
    {
        FakeScm scm;
        scm.query_fail_at = 0;
        scm.query_gle = ERROR_SERVICE_DOES_NOT_EXIST;
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err == "PryDrv service not found");
        CHECK((r.calls == std::vector<std::string>{"release", "query"}));
    }
    // 7. Already stopped: no stop request, and the service is deleted.
    {
        FakeScm scm;
        scm.states = {SERVICE_STOPPED};
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.empty());
        CHECK(!HasCall(r.calls, "stop"));
        CHECK(HasCall(r.calls, "delete"));
    }
    // 8. delete_service = false keeps the entry registered (the update flow reloads through it).
    {
        FakeScm scm;
        scm.states = {SERVICE_STOPPED};
        pry::UnloadOptions opt = base;
        opt.delete_service = false;
        const UnloadRun r = RunUnload(scm, opt);
        CHECK(r.err.empty());
        CHECK(!HasCall(r.calls, "delete"));
    }
    // 9. A refused delete is an error; "marked for deletion" is not.
    {
        FakeScm scm;
        scm.states = {SERVICE_STOPPED};
        scm.delete_ok = false;
        scm.delete_gle = ERROR_ACCESS_DENIED;
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.rfind("DeleteService(PryDrv) failed:", 0) == 0);
        scm.delete_gle = ERROR_SERVICE_MARKED_FOR_DELETE;
        const UnloadRun r2 = RunUnload(scm, base);
        CHECK(r2.err.empty());
    }
    // 10. A poll that fails after the stop request is an error, never a success.
    {
        FakeScm scm;
        scm.states = {SERVICE_RUNNING};
        scm.query_fail_at = 2;   // query 0: the initial state; query 1: first poll; query 2: fails
        scm.query_gle = ERROR_ACCESS_DENIED;
        const UnloadRun r = RunUnload(scm, base);
        CHECK(r.err.rfind("PryDrv service query failed while stopping:", 0) == 0);
        CHECK(!HasCall(r.calls, "delete"));
    }
    // 11. The state names used in the messages.
    CHECK(pry::ServiceStateName(SERVICE_STOPPED) == "stopped");
    CHECK(pry::ServiceStateName(SERVICE_STOP_PENDING) == "stop_pending");
    CHECK(pry::ServiceStateName(SERVICE_RUNNING) == "running");
    CHECK(pry::ServiceStateName(99) == "unknown(99)");
}

void TestUnloadGuardAndBudget()
{
    // The trace guard refuses only while a session is armed, with the typed prefix.
    CHECK(pry::TraceActiveRefusal(0).empty());
    const std::string refused = pry::TraceActiveRefusal(2);
    CHECK(refused.rfind("unload_blocked_trace_active:", 0) == 0);
    CHECK(refused.find("2 trace session(s)") != std::string::npos);

    // A quick unload returns its own result and releases the busy flag.
    {
        auto busy = std::make_shared<std::atomic<bool>>(false);
        const std::string r = pry::RunUnloadBounded([] { return std::string(); }, 2000, busy);
        CHECK(r.empty());
        CHECK(!busy->load());
    }
    // A work item that outlives the budget: the RPC returns "unload_timeout" inside the budget,
    // the busy flag stays held, a second unload is refused, and the first completes in the
    // background once it is released.
    {
        auto busy = std::make_shared<std::atomic<bool>>(false);
        auto release = std::make_shared<std::atomic<bool>>(false);
        auto finished = std::make_shared<std::atomic<bool>>(false);
        const auto t0 = std::chrono::steady_clock::now();
        const std::string r = pry::RunUnloadBounded(
            [release, finished] {
                while (!release->load()) std::this_thread::sleep_for(std::chrono::milliseconds(5));
                finished->store(true);
                return std::string("late result");
            },
            150, busy);
        const auto took = std::chrono::steady_clock::now() - t0;
        CHECK(r.rfind("unload_timeout:", 0) == 0);
        CHECK(took < std::chrono::seconds(5));
        CHECK(busy->load());
        const std::string second = pry::RunUnloadBounded([] { return std::string(); }, 2000, busy);
        CHECK(second.rfind("unload_in_progress:", 0) == 0);
        release->store(true);
        for (int i = 0; i < 400 && busy->load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        CHECK(!busy->load());
        CHECK(finished->load());
        CHECK(pry::RunUnloadBounded([] { return std::string(); }, 2000, busy).empty());   // retry allowed now
    }
    // A work item that throws comes back as a failure, and the busy flag is released.
    {
        auto busy = std::make_shared<std::atomic<bool>>(false);
        const std::string r = pry::RunUnloadBounded(
            []() -> std::string { throw std::runtime_error("boom"); }, 2000, busy);
        CHECK(r.rfind("driver unload failed:", 0) == 0);
        CHECK(!busy->load());
    }
    // The deadlines are ordered: the stop wait ends before the RPC budget does.
    CHECK(pry::kUnloadStopTimeoutMs < pry::kUnloadRpcBudgetMs);
    CHECK(pry::kUnloadRpcBudgetMs <= 15000);
}

void TestIdlePolicy()
{
    // The idle close is one threshold for every Driver: ~2 s without a request.
    pry::IdlePolicy p;
    CHECK(pry::IdlePolicy::kDefaultIdleMs == 2000);
    CHECK(p.idle_ms == 2000);
    CHECK(!p.Due(0, 1999));
    CHECK(p.Due(0, 2000));
    CHECK(p.RemainingMs(0, 500) == 1500);
    CHECK(p.RemainingMs(0, 2500) == 0);
    // A request at 1500 ms postpones the close to 3500 ms.
    CHECK(!p.Due(1500, 2000));
    CHECK(!p.Due(1500, 3499));
    CHECK(p.Due(1500, 3500));
    CHECK(p.RemainingMs(1500, 3000) == 500);
    // A clock that reads before the last use is not idle.
    CHECK(!p.Due(5000, 4000));
    CHECK(p.RemainingMs(5000, 4000) == p.idle_ms);
    // The threshold is a parameter, not a constant of the policy logic.
    pry::IdlePolicy fast;
    fast.idle_ms = 100;
    CHECK(fast.Due(10, 110));
    CHECK(!fast.Due(10, 109));
}

// --------------------------------------------- mapper symbols dir ----
// The `symbols`-beside-driver_mapper.exe convention (driver_mgr.cpp): a
// `symbols` directory next to the mapper exe appends exactly
// `--symbol-path <quoted dir>` to the mapper command; when it is absent
// (or the mapper path has no directory component) nothing is appended
// and the mapper keeps its env/default symbol-path behavior.
void TestMapperSymbolPathArgs()
{
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring base = std::wstring(tmp) + L"pry_mapper_symargs_" +
                        std::to_wstring(GetCurrentProcessId());
    RemoveDirectoryW((base + L"\\symbols").c_str()); // stale-run hygiene
    CHECK(CreateDirectoryW(base.c_str(), nullptr) != 0);
    const std::wstring mapper = base + L"\\driver_mapper.exe";
    const std::wstring symDir = base + L"\\symbols";

    // No symbols directory: nothing appended.
    CHECK(pry::MapperSymbolPathArgs(mapper).empty());

    // A FILE named `symbols` is not the directory.
    {
        HANDLE h = CreateFileW(symDir.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
        CHECK(pry::MapperSymbolPathArgs(mapper).empty());
        DeleteFileW(symDir.c_str());
    }

    // The directory present: exactly the one quoted argument.
    CHECK(CreateDirectoryW(symDir.c_str(), nullptr) != 0);
    const std::wstring args = pry::MapperSymbolPathArgs(mapper);
    CHECK(args == L" --symbol-path " + pry::QuoteArg(symDir));
    CHECK(args.find(symDir) != std::wstring::npos);

    // No directory component in the mapper path: nothing to look beside.
    CHECK(pry::MapperSymbolPathArgs(L"driver_mapper.exe").empty());

    RemoveDirectoryW(symDir.c_str());
    RemoveDirectoryW(base.c_str());
}

// The --load-driver-on-start marker means "the last boot ended with the
// driver loaded and no clean stop". Windows kills a service about 2 s after
// the shutdown signal, so the marker has to go before the wait for open calls.
void TestStopDropsAutoLoadMarkerFirst()
{
    namespace fs = std::filesystem;
    const fs::path marker = fs::temp_directory_path() /
        ("pry_marker_" + std::to_string(GetCurrentProcessId()));
    const auto put = [&marker] {
        HANDLE h = CreateFileW(marker.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        return fs::exists(marker);
    };
    struct FakeServer {
        fs::path marker;
        bool marker_seen = false;
        std::chrono::milliseconds grace{};
        void Shutdown(std::chrono::system_clock::time_point deadline)
        {
            marker_seen = fs::exists(marker);
            grace = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::system_clock::now());
        }
    };
    pry::AgentConfig cfg;
    cfg.loadDriverOnStart = true;
    cfg.driverLoadMarker = marker.wstring();

    for (const bool system_shutdown : {true, false}) {
        pry::DriverMgr mgr(cfg);
        FakeServer srv{marker};
        CHECK(put());
        pry::StopServer(mgr, srv, system_shutdown);
        CHECK(!srv.marker_seen);
        CHECK(!fs::exists(marker));
        // the rest of the unwind has to fit into the 2 s as well
        if (system_shutdown) CHECK(srv.grace <= std::chrono::milliseconds(1000));
        else CHECK(srv.grace > std::chrono::milliseconds(2000));
    }

    // A boot whose auto-load was skipped keeps the marker through a clean
    // stop. With the marker present AutoLoadOnStart never starts a driver.
    pry::DriverMgr skipped(cfg);
    const bool present = put();
    CHECK(present);
    if (present) {
        CHECK(skipped.AutoLoadOnStart().rfind("skipped:", 0) == 0);
        FakeServer srv{marker};
        pry::StopServer(skipped, srv, true);
        CHECK(fs::exists(marker));
    }
    std::error_code ec;
    fs::remove(marker, ec);
}

// --------------------------------------------------------- cmd quoting ----

std::string Text(const std::vector<BYTE>& b)
{
    return std::string(b.begin(), b.end());
}

// A scratch directory whose name needs quoting.
struct ScratchDir {
    std::filesystem::path path;
    explicit ScratchDir(const wchar_t* name)
        : path(std::filesystem::temp_directory_path() /
               (std::wstring(name) + L" " +
                std::to_wstring((GetTickCount64() << 8) ^ GetCurrentProcessId())))
    {
        std::filesystem::create_directories(path);
    }
    ~ScratchDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

void WriteText(const std::filesystem::path& file, const std::string& text)
{
    FILE* f = nullptr;
    CHECK(_wfopen_s(&f, file.c_str(), L"wb") == 0 && f != nullptr);
    if (!f) return;
    std::fwrite(text.data(), 1, text.size(), f);
    std::fclose(f);
}

std::string ReadText(const std::filesystem::path& file)
{
    FILE* f = nullptr;
    if (_wfopen_s(&f, file.c_str(), L"rb") != 0 || !f) return {};
    std::string out;
    char buf[4096];
    for (size_t n; (n = std::fread(buf, 1, sizeof(buf), f)) > 0;) out.append(buf, n);
    std::fclose(f);
    return out;
}

// What a caller types must be what cmd.exe runs. `want` is the whole output
// when `exact`, else a part of it.
void CheckRun(const char* what, const pry::RunResult& r, const std::string& want, bool exact)
{
    const std::string got = Text(r.out);
    const bool ok = r.error.empty() && r.exitCode == 0 &&
                    (exact ? got == want : got.find(want) != std::string::npos);
    if (!ok) {
        std::fprintf(stderr, "  [%s] exit=%lu err=%s%s\n  out=%.300s\n", what,
                     (unsigned long)r.exitCode, r.error.c_str(), Text(r.err).c_str(), got.c_str());
    }
    CHECK(ok);
}

void TestCmdShellQuoting()
{
    // A service has no NoDefaultCurrentDirectoryInExePath: cmd then finds a
    // script in its working directory. `find` must be Windows' one, whatever
    // PATH the tests were started with.
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", nullptr);
    wchar_t sys[MAX_PATH]{};
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring path(32768, L'\0');
    path.resize(GetEnvironmentVariableW(L"PATH", path.data(), (DWORD)path.size()));
    SetEnvironmentVariableW(L"PATH", (std::wstring(sys) + L";" + path).c_str());

    const ScratchDir dir(L"pry quoting");
    const std::filesystem::path odd = dir.path / L"a&b^c";
    std::filesystem::create_directories(odd);
    WriteText(odd / L"x & y^z.txt", "amp-content\r\n");
    WriteText(dir.path / L"my tool.cmd", "@echo ran [%~1]\r\n");
    const std::string d = dir.path.string();

    pry::ExecMgr exec;
    const struct {
        std::string command;
        std::string want;
        bool exact;
    } shell[] = {
        {"echo hi", "hi\r\n", true},
        {"cmd /c echo hi", "hi\r\n", true},
        {"dir \"C:\\Program Files\" /b", "Common Files", false},
        {"cmd /c dir \"C:\\Program Files\" /b", "Common Files", false},
        {"cmd /c \"dir \"C:\\Program Files\" /b\"", "Common Files", false},
        {"cmd.exe /c \"echo a & echo b\"", "a \r\nb\r\n", true},
        {"\"C:\\Windows\\System32\\where.exe\" \"notepad.exe\"", "notepad.exe", false},
        {"type \"C:\\Windows\\win.ini\" | find \"fonts\"", "[fonts]", false},
        {"powershell -NoProfile -Command \"Write-Output one; Write-Output two\"", "one\r\ntwo\r\n", true},
        {"if exist C:\\Windows\\win.ini echo yes", "yes\r\n", true},
        {"for %i in (a b) do @echo %i", "a\r\nb\r\n", true},
        {"type \"" + d + "\\a&b^c\\x & y^z.txt\"", "amp-content", false},
        // a path with spaces as the whole command, quoted or not
        {d + "\\my tool.cmd", "ran []\r\n", true},
        {d + "\\my tool", "ran []\r\n", true},
        {"\"" + d + "\\my tool.cmd\" \"a b\"", "ran [a b]\r\n", true},
    };
    for (const auto& c : shell) {
        CheckRun(c.command.c_str(), exec.RunShell(false, c.command, L"", 30000), c.want, c.exact);
    }
    CheckRun("relative script", exec.RunShell(false, "my tool.cmd", dir.path.wstring(), 30000),
             "ran []\r\n", true);

    const struct {
        std::vector<std::wstring> args;
        std::string want;
        bool exact;
    } exe[] = {
        {{L"/c", L"echo hi"}, "hi\r\n", true},
        {{L"/c", L"echo", L"hi"}, "hi\r\n", true},
        {{L"/c", L"cmd /c echo hi"}, "hi\r\n", true},
        {{L"/c", L"dir", L"C:\\Program Files", L"/b"}, "Common Files", false},
        {{L"/c", L"dir \"C:\\Program Files\" /b"}, "Common Files", false},
        {{L"/c", L"dir", L"\"C:\\Program Files\"", L"/b"}, "Common Files", false},
        {{L"/c", (dir.path / L"my tool.cmd").wstring()}, "ran []\r\n", true},
        {{L"/c", (dir.path / L"my tool.cmd").wstring(), L"a b"}, "ran [a b]\r\n", true},
        {{L"/d", L"/s", L"/c", L"echo \"q\""}, "\"q\"\r\n", true},
    };
    int n = 0;
    for (const auto& c : exe) {
        const std::string what = "run_exe case " + std::to_string(n++);
        CheckRun(what.c_str(), exec.RunExe(L"cmd.exe", c.args, L"", 30000), c.want, c.exact);
    }
    CheckRun("run_exe relative script",
             exec.RunExe(L"cmd.exe", {L"/c", L"my tool.cmd"}, dir.path.wstring(), 30000),
             "ran []\r\n", true);

    SetEnvironmentVariableW(L"PATH", path.c_str());
}

// A child that reads stdin sees end of file instead of waiting for the timeout.
void TestChildStdinIsEmpty()
{
    pry::ExecMgr exec;
    for (const char* command : {"pause", "sort", "set /p x=prompt:", "more"}) {
        const ULONGLONG t0 = GetTickCount64();
        const pry::RunResult r = exec.RunShell(false, command, L"", 8000);
        const bool ok = r.error.empty() && !r.timedOut && GetTickCount64() - t0 < 6000;
        if (!ok) std::fprintf(stderr, "  [%s] timedOut=%d\n", command, r.timedOut ? 1 : 0);
        CHECK(ok);
    }
}

// ------------------------------------------------------------ detached ----

void RemoveDetachedDir(const std::string& id)
{
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::path(L"C:\\ProgramData\\pry\\detached") /
                                    std::wstring(id.begin(), id.end()),
                                ec);
}

// log_path= sends both streams to one file: neither may overwrite the other.
void TestDetachedOneLogForBothStreams()
{
    const ScratchDir dir(L"pry detached");
    const std::wstring log = (dir.path / L"run.log").wstring();
    pry::DetachedRegistry registry;
    std::string err;
    auto h = registry.Spawn(L"cmd.exe /d /s /c \"echo out-line&echo err-line 1>&2\"", L"", log, log,
                            true, &err);
    CHECK(h != nullptr);
    if (!h) {
        std::fprintf(stderr, "  %s\n", err.c_str());
        return;
    }
    CHECK(WaitForSingleObject(h->process, 15000) == WAIT_OBJECT_0);
    const std::string text = ReadText(log);
    CHECK(text.find("out-line") != std::string::npos);
    CHECK(text.find("err-line") != std::string::npos);
    RemoveDetachedDir(h->id);
}

// -------------------------------------------------------------- run_as ----

// Our own token stands in for the logged-in user's: the run_as launch path is
// the same from the token on (only WTSQueryUserToken needs SYSTEM).
pry::session::Token OwnToken()
{
    pry::session::Token t;
    HANDLE src = nullptr;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &src));
    CHECK(DuplicateTokenEx(src, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary,
                           &t.handle));
    CloseHandle(src);
    t.account = pry::session::AccountOf(t.handle);
    return t;
}

// Child mode of this binary: says how it was asked to show itself.
int ReportStartup()
{
    STARTUPINFOW si{};
    GetStartupInfoW(&si);
    const HWND console = GetConsoleWindow();
    std::printf("show=%d console_visible=%d\n",
                (si.dwFlags & STARTF_USESHOWWINDOW) ? (int)si.wShowWindow : -1,
                console && IsWindowVisible(console) ? 1 : 0);
    return 0;
}

std::wstring SelfPath()
{
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    return self;
}

void TestRunAsRefusals()
{
    for (const char* bad : {"bogus", "User", "system", " user"}) {
        pry::session::Token t;
        const std::string why = pry::ResolveRunAs(bad, &t);
        CHECK(why.find("\"user_elevated\"") != std::string::npos);
        CHECK(t.handle == nullptr);
    }
    pry::session::Token own;
    CHECK(pry::ResolveRunAs("", &own).empty());
    CHECK(own.handle == nullptr && own.account.empty());
    // The tests do not run as SYSTEM: no user token, and the helper says why.
    for (const char* who : {"user", "user_elevated"}) {
        pry::session::Token t;
        const std::string why = pry::ResolveRunAs(who, &t);
        CHECK(why.find("SYSTEM") != std::string::npos);
        CHECK(t.handle == nullptr);
    }
}

void TestUserEnvironmentMerge()
{
    const pry::session::Token own = OwnToken();
    const std::vector<wchar_t> block =
        pry::session::EnvironmentFor(own.handle, {{L"pAtH", L"X:\\only"}, {L"PRY_NEW", L"1"}});
    CHECK(block.size() >= 2 && block[block.size() - 1] == L'\0' && block[block.size() - 2] == L'\0');
    int paths = 0;
    bool fresh = false, profile = false;
    for (const wchar_t* p = block.data(); *p; p += wcslen(p) + 1) {
        const std::wstring kv = p;
        if (_wcsnicmp(kv.c_str(), L"PATH=", 5) == 0) {
            ++paths;
            CHECK(kv.substr(5) == L"X:\\only");
        }
        fresh = fresh || kv == L"PRY_NEW=1";
        profile = profile || _wcsnicmp(kv.c_str(), L"USERPROFILE=", 12) == 0;
    }
    CHECK(paths == 1);
    CHECK(fresh);
    CHECK(profile);
}

// The pipe's write end is inheritable, as a concurrent run's pipes are: a
// child running as the user must not receive it.
void CheckOnlyStdHandlesCross(const pry::session::Token& user)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE r = nullptr, w = nullptr;
    CHECK(CreatePipe(&r, &w, &sa, 0));
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    PROCESS_INFORMATION pi{};
    const std::string err = pry::LaunchChild(&user, L"cmd.exe /d /c ping -n 5 127.0.0.1", L"", {},
                                             CREATE_NO_WINDOW, si, &pi);
    CHECK(err.empty());
    CloseHandle(w);
    if (err.empty()) {
        CHECK(!PeekNamedPipe(r, nullptr, 0, nullptr, nullptr, nullptr) &&
              GetLastError() == ERROR_BROKEN_PIPE);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(r);
}

void TestRunAsUserToken()
{
    const pry::session::Token user = OwnToken();
    CHECK(user.account.find('\\') != std::string::npos);
    const std::string profile =
        std::filesystem::path(pry::session::ProfileDirOf(user.handle)).string();
    pry::ExecMgr exec;
    const pry::ExecMgr::CancelledFn never;

    CheckRun("as user: cwd", exec.RunShell(false, "echo %CD%", L"", 15000, never, &user),
             profile + "\r\n", true);
    const pry::RunResult both = exec.RunExe(
        L"cmd.exe", {L"/c", L"echo out&echo err 1>&2&exit 3"}, L"", 15000, never, &user);
    CHECK(both.error.empty());
    CHECK(both.exitCode == 3);
    CHECK(Text(both.out) == "out\r\n");
    CHECK(Text(both.err) == "err \r\n");
    CheckRun("as user: powershell", exec.RunShell(true, "Write-Output ps", L"", 30000, never, &user),
             "ps\r\n", true);
    const pry::RunResult enc = exec.RunShellEncoded("ZQB4AGkAdAAgADUA", L"", 30000, never, &user);
    CHECK(enc.error.empty() && enc.exitCode == 5);  // "exit 5"
    const pry::RunResult stdinRead =
        exec.RunShell(false, "set /p x=prompt:", L"", 8000, never, &user);
    CHECK(stdinRead.error.empty() && !stdinRead.timedOut);

    ULONGLONG t0 = GetTickCount64();
    const pry::RunResult slow =
        pry::RunCommandLine(L"cmd.exe /c ping -n 30 127.0.0.1", L"", 1000, never, &user);
    CHECK(slow.timedOut && slow.survivorsKnown && slow.survivors.empty());
    CHECK(GetTickCount64() - t0 < 15000);
    t0 = GetTickCount64();
    const pry::RunResult dropped = pry::RunCommandLine(
        L"cmd.exe /c ping -n 30 127.0.0.1", L"", 30000,
        [t0] { return GetTickCount64() - t0 > 500; }, &user);
    CHECK(dropped.timedOut && GetTickCount64() - t0 < 15000);

    // persistent shell
    std::string err;
    const uint32_t id = exec.StartShell(false, L"", &err, &user);
    CHECK(id != 0 && err.empty());
    if (auto shell = exec.GetShell(id)) {
        CHECK(exec.WriteShell(id, "echo here=%CD%\r\n", &err));
        std::string seen;
        std::vector<BYTE> chunk;
        t0 = GetTickCount64();
        while (seen.find("here=" + profile + "\r\n") == std::string::npos &&
               GetTickCount64() - t0 < 10000) {
            if (shell->queue->Pop(&chunk, std::chrono::milliseconds(250))) seen += Text(chunk);
        }
        CHECK(seen.find("here=" + profile + "\r\n") != std::string::npos);
        CHECK(exec.StopShell(id, &err));
    }

    CheckOnlyStdHandlesCross(user);

    // what went wrong, and what to do about it
    const pry::RunResult missing =
        pry::RunCommandLine(L"pry_no_such_program.exe", L"", 5000, never, &user);
    CHECK(missing.error.find("CreateProcessAsUser failed (2)") != std::string::npos);
    CHECK(missing.error.find("full path") != std::string::npos);
    const pry::RunResult nodir =
        pry::RunCommandLine(L"cmd.exe /c ver", L"X:\\pry\\no\\such\\dir", 5000, never, &user);
    CHECK(nodir.error.find("working_dir") != std::string::npos);

    // A program run for the user shows its window; one run for us stays hidden.
    const std::wstring report = L"\"" + SelfPath() + L"\" --report-startup";
    CheckRun("startup as agent", pry::RunCommandLine(report, L"", 15000),
             "show=0 console_visible=0\r\n", true);
    CheckRun("startup as user", pry::RunCommandLine(report, L"", 15000, never, &user),
             "show=-1 console_visible=0\r\n", true);
}

void TestDetachedAsUser()
{
    const pry::session::Token user = OwnToken();
    const ScratchDir dir(L"pry detached user");
    pry::DetachedRegistry registry;
    const std::wstring report = L"\"" + SelfPath() + L"\" --report-startup";
    const std::string profile =
        std::filesystem::path(pry::session::ProfileDirOf(user.handle)).string();
    const struct {
        std::wstring cmdline;
        bool hidden;
        std::string want;
    } cases[] = {
        {L"cmd.exe /d /s /c \"echo %PRY_EXTRA%&echo %CD%&echo e 1>&2\"", false,
         "from-caller\r\n" + profile + "\r\ne \r\n"},
        {report, false, "show=-1 console_visible=0\r\n"},
        {report, true, "show=0 console_visible=0\r\n"},
    };
    int n = 0;
    for (const auto& c : cases) {
        const std::wstring log = (dir.path / (std::to_wstring(n++) + L".log")).wstring();
        std::string err;
        auto h = registry.Spawn(c.cmdline, L"", log, log, c.hidden,
                                {{L"PRY_EXTRA", L"from-caller"}}, &err, &user);
        CHECK(h != nullptr);
        if (!h) {
            std::fprintf(stderr, "  %s\n", err.c_str());
            continue;
        }
        CHECK(WaitForSingleObject(h->process, 15000) == WAIT_OBJECT_0);
        const std::string got = ReadText(log);
        if (got != c.want) std::fprintf(stderr, "  want %s got %s\n", c.want.c_str(), got.c_str());
        CHECK(got == c.want);
        RemoveDetachedDir(h->id);
    }
}

// The RPC layer: a run_as that cannot be served starts and opens nothing.
void TestExecServiceRunAs()
{
    static pry::AgentConfig cfg;
    static pry::DriverMgr drv(cfg);
    static pry::ExecMgr exec;
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
    pry::RegisterExecSvcInto(builder, cfg, drv, exec);
    auto server = builder.BuildAndStart();
    CHECK(server != nullptr && port != 0);
    if (!server) return;
    auto stub = pry::Exec::NewStub(grpc::CreateChannel("127.0.0.1:" + std::to_string(port),
                                                       grpc::InsecureChannelCredentials()));

    const ScratchDir dir(L"pry rpc");
    const std::filesystem::path marker = dir.path / L"ran.txt";
    const std::filesystem::path log = dir.path / L"keep.log";
    WriteText(log, "keep");
    const std::string touch = "echo x > \"" + marker.string() + "\"";
    const std::string detached = "cmd.exe /d /s /c \"" + touch + "\"";

    for (const char* who : {"bogus", "user", "user_elevated"}) {
        const auto refused = [&](const grpc::Status& rpc, const pry::OpStatus& st,
                                 const std::string& ranAs) {
            CHECK(rpc.ok());
            CHECK(!st.ok() && !st.error().empty());
            CHECK(ranAs.empty());
        };
        {
            grpc::ClientContext ctx;
            pry::RunExeRequest req;
            req.set_exe("cmd.exe");
            req.add_args("/c");
            req.add_args(touch);
            req.set_run_as(who);
            pry::RunExeResponse resp;
            const auto rpc = stub->RunExe(&ctx, req, &resp);
            refused(rpc, resp.status(), resp.ran_as());
        }
        for (const bool encoded : {false, true}) {
            grpc::ClientContext ctx;
            pry::RunShellRequest req;
            req.set_shell(encoded ? pry::POWERSHELL : pry::CMD);
            req.set_command(touch);
            // "exit 0"
            if (encoded) req.set_encoded_command("ZQB4AGkAdAAgADAA");
            req.set_run_as(who);
            pry::RunShellResponse resp;
            const auto rpc = stub->RunShell(&ctx, req, &resp);
            refused(rpc, resp.status(), resp.ran_as());
        }
        {
            grpc::ClientContext ctx;
            pry::StartShellRequest req;
            req.set_run_as(who);
            pry::StartShellResponse resp;
            const auto rpc = stub->StartShell(&ctx, req, &resp);
            refused(rpc, resp.status(), resp.ran_as());
            CHECK(resp.session_id() == 0);
        }
        {
            grpc::ClientContext ctx;
            pry::RunDetachedRequest req;
            req.set_cmdline(detached);
            req.set_stdout_path(log.string());
            req.set_stderr_path(log.string());
            req.set_run_as(who);
            pry::RunDetachedResponse resp;
            const auto rpc = stub->RunDetached(&ctx, req, &resp);
            refused(rpc, resp.status(), resp.ran_as());
            CHECK(resp.handle_id().empty());
        }
    }
    CHECK(exec.ShellIds().empty());
    CHECK(!std::filesystem::exists(marker));
    CHECK(ReadText(log) == "keep");

    // without run_as the same calls run, and report no ran_as
    grpc::ClientContext ctx;
    pry::RunShellRequest req;
    req.set_command(touch);
    pry::RunShellResponse resp;
    CHECK(stub->RunShell(&ctx, req, &resp).ok());
    CHECK(resp.status().ok() && resp.ran_as().empty());
    CHECK(std::filesystem::exists(marker));
    server->Shutdown();
}

// ------------------------------------------------------- screen worker ----

// A real window on its own thread, so the worker (a child of this binary) has
// something to find.
struct TestWindow {
    std::wstring title;
    HWND hwnd = nullptr;
    std::thread thread;
    explicit TestWindow(std::wstring t) : title(std::move(t))
    {
        std::atomic<bool> ready{false};
        thread = std::thread([this, &ready] {
            hwnd = CreateWindowExW(0, L"STATIC", title.c_str(), WS_OVERLAPPEDWINDOW, 40, 40, 320,
                                   160, nullptr, nullptr, nullptr, nullptr);
            if (hwnd) ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            ready = true;
            MSG msg;
            while (hwnd && GetMessageW(&msg, nullptr, 0, 0) > 0) DispatchMessageW(&msg);
        });
        while (!ready) Sleep(5);
    }
    ~TestWindow()
    {
        PostThreadMessageW(GetThreadId(thread.native_handle()), WM_QUIT, 0, 0);
        thread.join();
    }
};

void TestScreenTargets()
{
    const pry::session::Token own = OwnToken();
    const std::string pid = std::to_string(GetCurrentProcessId());
    TestWindow window(L"Pry Test \u00DCber Window " + std::to_wstring(GetCurrentProcessId()));
    CHECK(window.hwnd != nullptr);
    if (!window.hwnd) return;

    const auto capture = [&own](const pry::ScreenCaptureRequest& req, ULONGLONG* ms) {
        pry::ScreenCaptureResponse resp;
        const ULONGLONG t0 = GetTickCount64();
        pry::screen::RunScreenWorker(own.handle, SelfPath(), req, &resp);
        if (ms) *ms = GetTickCount64() - t0;
        return resp;
    };
    const auto found = [](const pry::ScreenCaptureResponse& r) {
        const bool ok = r.status().ok() ? !r.image_data().empty()
                                        : r.status().kind() == "capture_failed";
        if (!ok) {
            std::fprintf(stderr, "  status %s / %s\n", r.status().kind().c_str(),
                         r.status().error().c_str());
        }
        return ok;
    };

    pry::ScreenCaptureRequest req;
    req.set_mode("window");
    ULONGLONG ms = 0;

    // nothing matches: said at once, with what there is to choose from
    req.set_window_title("no such window " + pid);
    pry::ScreenCaptureResponse resp = capture(req, &ms);
    CHECK(!resp.status().ok());
    CHECK(resp.status().kind() == "no_match");
    CHECK(resp.status().error().find("no matching visible window") != std::string::npos);
    CHECK(ms < 2500);
    CHECK(resp.windows_json().find("\"processes\":[{") != std::string::npos);
    CHECK(resp.windows_json().find("Pry Test") != std::string::npos);

    req.Clear();
    req.set_mode("window");
    req.set_hwnd(1);
    CHECK(capture(req, nullptr).status().kind() == "no_match");

    // title and process name in any case, non-ASCII included
    req.Clear();
    req.set_mode("window");
    req.set_window_title("PRY TEST \xC3\xBC" "BER WINDOW " + pid);  // "uber" with umlaut
    CHECK(found(capture(req, nullptr)));

    req.Clear();
    req.set_mode("window");
    req.set_process_name("PRY_UNIT_TESTS.EXE");
    resp = capture(req, nullptr);
    CHECK(found(resp));
    CHECK(resp.windows_json().find("pry_unit_tests.exe") != std::string::npos);

    ShowWindow(window.hwnd, SW_SHOWMINNOACTIVE);
    req.Clear();
    req.set_mode("window");
    req.set_window_title("Pry Test \xC3\x9C" "ber Window " + pid);
    resp = capture(req, &ms);
    CHECK(resp.status().kind() == "window_minimized");
    CHECK(resp.status().error().find("minimized") != std::string::npos);
    CHECK(ms < 2500);
    CHECK(!resp.windows_json().empty());
}

} // namespace

// Imports and exports of this process' own kernel32, once whole and once with
// a hole: a table that cannot be read must not look like a short table.
static void TestPeTablesNameWhatIsMissing()
{
    const auto base = (uint64_t)GetModuleHandleW(L"kernel32.dll");
    const auto* dos = (const IMAGE_DOS_HEADER*)base;
    const auto* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    const auto* dirs = nt->OptionalHeader.DataDirectory;
    const uint64_t imports = base + dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    const uint64_t exports = base + dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const uint64_t names = base + ((const IMAGE_EXPORT_DIRECTORY*)exports)->AddressOfNames;

    const auto reader = [](uint64_t hole) {
        return [hole](uint64_t addr, void* dst, size_t len) {
            if (hole && addr <= hole && hole < addr + len) return false;
            memcpy(dst, (const void*)addr, len);
            return true;
        };
    };
    std::vector<pry::pe::IatRow> all, cut;
    std::string err;
    CHECK(pry::pe::ParseImports(base, reader(0), all, &err));
    CHECK(all.size() > 100);
    CHECK(err.empty());
    // the second descriptor: the rows of the first one are still returned
    CHECK(pry::pe::ParseImports(base, reader(imports + sizeof(IMAGE_IMPORT_DESCRIPTOR)), cut, &err));
    CHECK(!cut.empty() && cut.size() < all.size());
    CHECK(err == "read import descriptor");

    std::vector<pry::pe::ExpRow> exp, unnamed;
    err.clear();
    CHECK(pry::pe::ParseExports(base, reader(0), exp, &err));
    CHECK(exp.size() > 1000);
    CHECK(err.empty());
    CHECK(pry::pe::ParseExports(base, reader(names), unnamed, &err));
    CHECK(err == "read AddressOfNames");
}

int main(int argc, char** argv)
{
    // child modes: the tests start this binary to look from the inside
    if (argc > 1 && !std::strcmp(argv[1], "--report-startup")) return ReportStartup();
    if (argc > 1 && !std::strcmp(argv[1], "--screenshot")) {
        return pry::screen::RunScreenWorkerCli(argc, argv);
    }
    TestConstantTimeEquals();
    TestAuthProcessorServer();
    TestAuthDisabledWithEmptyToken();
    TestPatternScanBoundaries();
    TestPatternScanPlanning();
    TestReplyRowsFit();
    TestScanIds();
    TestQuoteArgRoundTrip();
    TestCmdLineReachesBatchFile();
    TestAbiGateList();
    TestVadProtectTable();
    TestRegionWalker();
    TestWideCharsInByteBuffer();
    TestVirtualizationClassification();
    TestTlsRingDecode();
    TestExecTimeoutKill();
    TestWalkHeapsListsEveryHeap();
    TestPeTablesNameWhatIsMissing();
    TestHashUpToASize();
    TestUploadTempOpensUnderMissingParents();
    TestUnloadPryService();
    TestIdlePolicy();
    TestUnloadGuardAndBudget();
    TestMapperSymbolPathArgs();
    TestStopDropsAutoLoadMarkerFirst();
    TestCmdShellQuoting();
    TestChildStdinIsEmpty();
    TestDetachedOneLogForBothStreams();
    TestRunAsRefusals();
    TestUserEnvironmentMerge();
    TestRunAsUserToken();
    TestDetachedAsUser();
    TestExecServiceRunAs();
    TestScreenTargets();
    std::printf("pry_unit_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
