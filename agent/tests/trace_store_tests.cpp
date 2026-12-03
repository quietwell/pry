// agent/tests/trace_store_tests.cpp — proc_trace M2a tests: store, query, profiles,
// path normalisation. Framework-free (own main, CHECK macro like unit_tests.cpp).
//
//   pry_trace_tests            fast suite (ctest)
//   pry_trace_tests --perf     fast suite + 5,000,000-event insert and query timings
//
// The crash test re-executes this binary with --crash-child <dir>, writes events
// until the parent hard-terminates it, then reopens the store.

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_match.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_profile.hpp"
#include "src/trace/trace_query.hpp"
#include "src/trace/trace_store.hpp"

#include <sqlite3.h>

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace pry::trace;
namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        ++g_checks;                                                                   \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

#define CHECK_EQ(a, b)                                                                          \
    do {                                                                                        \
        ++g_checks;                                                                             \
        const auto va_ = (a);                                                                   \
        const auto vb_ = (b);                                                                   \
        if (!(va_ == vb_)) {                                                                    \
            std::ostringstream os_;                                                             \
            os_ << va_ << " != " << vb_;                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s == %s : %s\n", __FILE__, __LINE__, #a, #b,     \
                         os_.str().c_str());                                                    \
            ++g_failures;                                                                       \
        }                                                                                       \
    } while (0)

constexpr int32_t kDenied = static_cast<int32_t>(0xC0000022u);
constexpr int32_t kNotFound = static_cast<int32_t>(0xC0000034u);

std::wstring Wide(const std::string& s) { return WideFromUtf8(s); }

std::wstring NewTempRoot(const char* tag)
{
    static int counter = 0;
    wchar_t buf[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, buf);
    std::wstring root = std::wstring(buf) + L"pry_trace_tests\\" + Wide(tag) + L"_" +
                        std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(++counter);
    std::error_code ec;
    fs::create_directories(root, ec);
    return root;
}

// Restores a directory's DACL to Everyone-full (test cleanup of SYSTEM-only trees; the
// owner always holds WRITE_DAC) and removes the tree.
void UnlockAndRemove(const std::wstring& root)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;FA;;;WD)", SDDL_REVISION_1, &sd, nullptr)) {
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        PACL dacl = nullptr;
        GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
        std::wstring target = root;
        SetNamedSecurityInfoW(target.data(), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                              nullptr, dacl, nullptr);
        LocalFree(sd);
    }
    std::error_code ec;
    fs::remove_all(root, ec);
}

StoreOptions TestOpts()
{
    StoreOptions o;
    o.session_id = "test";
    o.system_only_acl = false;     // the SYSTEM-only ACL is covered by its own test
    o.batch_rows = 500;
    o.batch_ms = 20;
    return o;
}

EventRow MakeEvent(uint32_t pid, uint64_t create_time, TraceClass cls, uint16_t op, int32_t status,
                   std::string path)
{
    EventRow e;
    e.proc = ProcKey{pid, create_time};
    e.tid = pid + 1;
    e.cls = cls;
    e.op = op;
    e.status = status;
    e.path = std::move(path);
    return e;
}

QueryRequest Req(const std::string& profile, uint32_t limit = 50)
{
    QueryRequest q;
    q.profile = profile;
    q.limit = limit;
    return q;
}

// ------------------------------------------------------------- the fixture ----
//
// Mixed workload with exact expectations (seq is 1..77, ts = seq * 1000).
//   A = pid 100 (notepad), B = pid 200 (helper, child of A).
//    1  A proc create
//   20  A file read  C:\data\a.bin (success)            -> one collapse run
//   10  A handle process_handle (not suspicious)         -> excluded (handle-benign)
//    3  A file read  C:\secret.txt (ACCESS_DENIED)       -> failures, always shown
//    5  A file write C:\out\f<i>.dat                     -> writes, always shown
//    6  A reg query_value HKLM\SOFTWARE\Vendor\Key<i>    -> benign-query
//    4  A file query_info C:\data\b.bin                  -> benign-query
//    3  A file read  C:\Windows\Globalization\...nls      -> loader-noise
//    4  A image load ntdll/kernel32/kernelbase/user32    -> image loads, always shown
//    2  B thread create (1 plain, 1 remote)              -> thread, remote only for injection
//    1  B proc create                                    -> process
//    2  B reg set_value (Run key, Other key)             -> registry sets
//    8  A file read a.bin interleaved with 7 process_handle -> second collapse run
//    1  A proc exit

constexpr uint64_t kWorkloadEvents = 77;

uint64_t BuildWorkload(Store& s)
{
    uint64_t seq = 0;
    auto add = [&](EventRow e) {
        ++seq;
        e.seq = seq;
        e.time_100ns = static_cast<int64_t>(seq) * 1000;
        s.Enqueue(std::move(e));
    };
    ProcessRow a;
    a.pid = 100;
    a.create_time = 1000;
    a.parent_pid = 4;
    a.parent_create_time = 50;
    a.image = "C:\\Windows\\notepad.exe";
    a.cmdline = "notepad.exe C:\\data\\a.bin";
    a.start_seq = 1;
    a.reason = "root";
    s.UpsertProcess(a);
    ProcessRow b;
    b.pid = 200;
    b.create_time = 2000;
    b.parent_pid = 100;
    b.parent_create_time = 1000;
    b.image = "C:\\tools\\helper.exe";
    b.cmdline = "helper.exe --run";
    b.start_seq = 1 + 1 + 20 + 10 + 3 + 5 + 6 + 4 + 3 + 4 + 2 + 1;   // seq of the B proc create
    b.reason = "child";
    s.UpsertProcess(b);

    add(MakeEvent(100, 1000, TraceClass::kProc, ops::kProcCreate, 0, ""));
    for (int i = 0; i < 20; ++i) add(MakeEvent(100, 1000, TraceClass::kFile, ops::kFileRead, 0, "C:\\data\\a.bin"));
    for (int i = 0; i < 10; ++i) add(MakeEvent(100, 1000, TraceClass::kHandle, ops::kHandleProcess, 0, ""));
    for (int i = 0; i < 3; ++i) add(MakeEvent(100, 1000, TraceClass::kFile, ops::kFileRead, kDenied, "C:\\secret.txt"));
    for (int i = 0; i < 5; ++i)
        add(MakeEvent(100, 1000, TraceClass::kFile, ops::kFileWrite, 0, "C:\\out\\f" + std::to_string(i) + ".dat"));
    for (int i = 0; i < 6; ++i)
        add(MakeEvent(100, 1000, TraceClass::kReg, ops::kRegQueryValue, 0,
                      "HKLM\\SOFTWARE\\Vendor\\Key" + std::to_string(i)));
    for (int i = 0; i < 4; ++i) add(MakeEvent(100, 1000, TraceClass::kFile, ops::kFileQueryInfo, 0, "C:\\data\\b.bin"));
    for (int i = 0; i < 3; ++i)
        add(MakeEvent(100, 1000, TraceClass::kFile, ops::kFileRead, 0,
                      "C:\\Windows\\Globalization\\sorting\\sortdefault" + std::to_string(i) + ".nls"));
    const char* dlls[] = {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll"};
    for (const char* d : dlls)
        add(MakeEvent(100, 1000, TraceClass::kImage, ops::kImageLoad, 0, std::string("C:\\Windows\\System32\\") + d));
    add(MakeEvent(200, 2000, TraceClass::kThread, ops::kThreadCreate, 0, ""));
    {
        EventRow remote = MakeEvent(200, 2000, TraceClass::kThread, ops::kThreadCreate, 0, "");
        remote.flags = kRecRemote;
        add(std::move(remote));
    }
    add(MakeEvent(200, 2000, TraceClass::kProc, ops::kProcCreate, 0, ""));
    add(MakeEvent(200, 2000, TraceClass::kReg, ops::kRegSetValue, 0,
                  "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\evil"));
    add(MakeEvent(200, 2000, TraceClass::kReg, ops::kRegSetValue, 0, "HKLM\\SOFTWARE\\Other\\key"));
    for (int i = 0; i < 8; ++i) {
        add(MakeEvent(100, 1000, TraceClass::kFile, ops::kFileRead, 0, "C:\\data\\a.bin"));
        if (i < 7) add(MakeEvent(100, 1000, TraceClass::kHandle, ops::kHandleProcess, 0, ""));
    }
    add(MakeEvent(100, 1000, TraceClass::kProc, ops::kProcExit, 0, ""));
    s.SetProcessExit(100, 1000, seq, 0);   // what the drainer does on PROC exit
    return seq;
}

// Opens a fresh session with the workload written and flushed. Caller closes it.
struct Session {
    std::wstring root;
    std::wstring dir;
    std::unique_ptr<Store> store;
};

Session MakeWorkloadSession(const char* tag, uint64_t* events)
{
    Session out;
    out.root = NewTempRoot(tag);
    out.dir = out.root + L"\\s1";
    std::string err;
    out.store = Store::Create(out.dir, TestOpts(), &err);
    CHECK(out.store != nullptr);
    if (!out.store) {
        std::fprintf(stderr, "create failed: %s\n", err.c_str());
        return out;
    }
    *events = BuildWorkload(*out.store);
    out.store->Flush();
    return out;
}

Reader OpenReader(const std::wstring& dir)
{
    Reader r;
    std::string err;
    if (!Reader::OpenDir(dir, &r, &err)) std::fprintf(stderr, "reader: %s\n", err.c_str());
    return r;
}

std::string SuppressedOf(const QueryResult& q, const std::string& reason)
{
    for (const auto& s : q.suppressed) {
        if (s.key == reason) return std::to_string(s.count);
    }
    return "0";
}

uint64_t SumSuppressed(const QueryResult& q)
{
    uint64_t n = 0;
    for (const auto& s : q.suppressed) n += s.count;
    return n;
}

// ------------------------------------------------------------ unit checks ----

void TestOpsAndStatus()
{
    for (const auto& d : AllOpDefs()) {
        CHECK_EQ(OpName(d.cls, d.op), std::string(d.name));
        const auto back = OpFromName(d.cls, d.name);
        CHECK(back.has_value() && *back == d.op);
    }
    CHECK_EQ(OpName(4, 200), std::string("op200"));
    CHECK(!OpFromName(9, "create").has_value());
    CHECK_EQ(ClassName(4), std::string("file"));
    CHECK(ClassFromName("FILE").has_value() && *ClassFromName("FILE") == 4);
    CHECK(!ClassFromName("nope").has_value());

    CHECK_EQ(StatusName(0), std::string("SUCCESS"));
    CHECK_EQ(StatusName(kDenied), std::string("ACCESS_DENIED"));
    CHECK_EQ(StatusName(kNotFound), std::string("OBJECT_NAME_NOT_FOUND"));
    CHECK_EQ(StatusName(0x12345678), std::string("0x12345678"));
    CHECK(StatusFromName("ACCESS_DENIED") == kDenied);
    CHECK(StatusFromName("status_access_denied") == kDenied);
    CHECK(StatusFromName("0xc0000022") == kDenied);
    CHECK(!StatusFromName("NOT_A_STATUS").has_value());
    // Every named status round-trips through its name.
    int named = 0;
    for (int32_t v : {0, kDenied, kNotFound, static_cast<int32_t>(0xC0000043u), static_cast<int32_t>(0x80000005u)}) {
        ++named;
        CHECK(StatusFromName(StatusName(v)) == v);
    }
    CHECK_EQ(named, 5);
}

void TestGlobAndLike()
{
    CHECK(GlobMatchCI("*.exe", "C:\\a\\b.EXE"));
    CHECK(GlobMatchPath("*.exe", "C:\\a\\b.exe"));            // leaf match
    CHECK(GlobMatchPath("*\\b.exe", "C:\\a\\b.exe"));         // full match
    CHECK(!GlobMatchPath("a*", "C:\\a\\b\\cd"));              // leaf is "cd": '*' must not see a separator
    CHECK(GlobMatchPath("a*", "C:\\x\\abc"));
    CHECK(GlobMatchCI("a?c", "abc"));
    CHECK(!GlobMatchCI("a?c", "ac"));
    CHECK(GlobMatchCI("a*b*c", "aXXbYYc"));
    CHECK(!GlobMatchCI("a*b*c", "aXXbYY"));
    CHECK(GlobMatchCI("", ""));
    CHECK(!GlobMatchCI("", "a"));
    CHECK(GlobMatchCI("*", ""));
    CHECK(GlobMatchCI("c:\\DATA\\*", "C:\\data\\a.bin"));
    CHECK(!GlobMatchCI("[ab]", "a"));                         // '[' is literal
    CHECK(GlobMatchCI("[ab]", "[ab]"));
    CHECK_EQ(LikeEscape("a%b_c\\d"), std::string("a\\%b\\_c\\\\d"));
}

// Reference matcher: exponential, obviously correct, used only as an oracle.
bool RefGlob(std::string_view p, std::string_view t)
{
    if (p.empty()) return t.empty();
    if (p[0] == '*') {
        for (size_t k = 0; k <= t.size(); ++k) {
            if (RefGlob(p.substr(1), t.substr(k))) return true;
        }
        return false;
    }
    if (t.empty()) return false;
    if (p[0] == '?' || AsciiLower(p[0]) == AsciiLower(t[0])) return RefGlob(p.substr(1), t.substr(1));
    return false;
}

void TestGlobRandomAgainstReference()
{
    uint64_t rng = 0x2545F4914F6CDD1Dull;
    auto next = [&rng]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };
    const char pat_alpha[] = "ab*?*";
    const char txt_alpha[] = "abAB";
    int mismatches = 0;
    for (int iter = 0; iter < 40000; ++iter) {
        std::string p;
        const size_t plen = next() % 8;
        for (size_t i = 0; i < plen; ++i) p.push_back(pat_alpha[next() % (sizeof(pat_alpha) - 1)]);
        std::string t;
        const size_t tlen = next() % 10;
        for (size_t i = 0; i < tlen; ++i) t.push_back(txt_alpha[next() % (sizeof(txt_alpha) - 1)]);
        const bool expect = RefGlob(p, t);
        if (GlobMatchCI(p, t) != expect) {
            if (mismatches++ < 5) std::fprintf(stderr, "glob mismatch: pattern '%s' text '%s' expected %d\n", p.c_str(), t.c_str(), expect ? 1 : 0);
        }
    }
    CHECK_EQ(mismatches, 0);
    // A few hand-picked shapes the segment matcher must get right.
    CHECK(GlobMatchCI("**", ""));
    CHECK(GlobMatchCI("a**b", "axb"));
    CHECK(!GlobMatchCI("*ab*b", "ab"));
    CHECK(GlobMatchCI("*ab*b", "abxb"));
    CHECK(GlobMatchCI("a*b*c", "aXbYc"));
    CHECK(!GlobMatchCI("a*b*c", "acb"));
    CHECK(!GlobMatchCI("*x*", ""));
    CHECK(GlobMatchCI("*\\Cache\\Data\\*", "C:\\u\\AppData\\Cache\\Data\\f.dat"));
}

void TestPathNorm()
{
    const std::vector<DeviceMapping> devices = {
        {L"\\Device\\HarddiskVolume3", L"C:"},
        {L"\\Device\\HarddiskVolume12", L"D:"},
    };
    const std::wstring root = L"C:\\Windows";
    auto norm = [&](const wchar_t* in) { return NormalizeNtPathWith(in, devices, root); };
    CHECK(norm(L"\\Device\\HarddiskVolume3\\Users\\x.txt") == L"C:\\Users\\x.txt");
    CHECK(norm(L"\\Device\\HarddiskVolume12\\data") == L"D:\\data");
    CHECK(norm(L"\\Device\\HarddiskVolume1\\x") == L"\\Device\\HarddiskVolume1\\x");
    CHECK(norm(L"\\Device\\HarddiskVolume3X\\y") == L"\\Device\\HarddiskVolume3X\\y");
    CHECK(norm(L"\\Device\\HarddiskVolume3") == L"C:\\");
    CHECK(norm(L"\\device\\harddiskvolume3\\a") == L"C:\\a");
    CHECK(norm(L"\\??\\C:\\foo\\bar") == L"C:\\foo\\bar");
    CHECK(norm(L"\\??\\UNC\\srv\\share\\f") == L"\\\\srv\\share\\f");
    CHECK(norm(L"\\SystemRoot\\System32\\drivers\\x.sys") == L"C:\\Windows\\System32\\drivers\\x.sys");
    CHECK(norm(L"\\Device\\Mup\\srv\\share\\x") == L"\\\\srv\\share\\x");
    CHECK(norm(L"\\Device\\LanmanRedirector\\srv\\share") == L"\\\\srv\\share");
    CHECK(norm(L"\\Device\\NamedPipe\\foo") == L"\\\\.\\pipe\\foo");
    CHECK(norm(L"\\Registry\\Machine\\SOFTWARE\\X") == L"HKLM\\SOFTWARE\\X");
    CHECK(norm(L"\\REGISTRY\\USER\\S-1-5\\Y") == L"HKU\\S-1-5\\Y");
    CHECK(norm(L"C:\\already\\dos") == L"C:\\already\\dos");
    CHECK(norm(L"") == L"");

    // Live map: the C: device resolves back to the Windows directory.
    const auto& live = LiveDeviceMap();
    const DeviceMapping* c_drive = nullptr;
    for (const auto& d : live) {
        if (d.dos_prefix == L"C:") c_drive = &d;
    }
    CHECK(c_drive != nullptr);
    if (c_drive) {
        const std::wstring probe = c_drive->nt_prefix + L"\\Windows\\notepad.exe";
        CHECK(NormalizeNtPath(probe) == L"C:\\Windows\\notepad.exe");
    }
    CHECK(NormalizeNtPath(L"\\SystemRoot\\explorer.exe") == LiveSystemRoot() + L"\\explorer.exe");

    const std::string u8 = "C:\\\xC3\xBC\\\xE6\x96\x87.txt";   // ü and 文
    CHECK(Utf8FromWide(WideFromUtf8(u8)) == u8);
}

void TestProfileJson()
{
    for (const auto& name : BuiltinProfileNames()) {
        const TraceProfile* b = FindBuiltinProfile(name);
        CHECK(b != nullptr);
        if (!b) continue;
        TraceProfile copy;
        std::string err;
        const std::string json = ProfileToJson(*b);
        CHECK(ParseProfileJson(json, &copy, &err));
        CHECK_EQ(copy.rules.size(), b->rules.size());
        CHECK_EQ(ProfileToJson(copy), json);
    }
    CHECK(FindBuiltinProfile("OVERVIEW") != nullptr);       // case-insensitive
    TraceProfile p;
    std::string err;
    CHECK(!ParseProfileJson("{\"name\":\"x\",\"bogus\":1}", &p, &err));
    CHECK(!ParseProfileJson("{\"rules\":[{\"action\":\"drop\"}]}", &p, &err));
    CHECK(!ParseProfileJson("{\"rules\":[{\"action\":\"include\",\"cls\":\"file\"}],}", &p, &err));
    CHECK(!ParseProfileJson("[1,2]", &p, &err));
    CHECK(!ParseProfileJson("{\"collapse_window_ms\":1.5}", &p, &err));

    TraceProfile bad_op;
    CHECK(ParseProfileJson("{\"rules\":[{\"action\":\"exclude\",\"cls\":\"file\",\"ops\":[\"nope\"]}]}", &bad_op, &err));
    CHECK(!ValidateProfile(&bad_op, &err));
    TraceProfile bad_cls;
    CHECK(ParseProfileJson("{\"rules\":[{\"action\":\"exclude\",\"cls\":\"bogus\"}]}", &bad_cls, &err));
    CHECK(!ValidateProfile(&bad_cls, &err));

    CHECK(ValidProfileName("my-profile_1.v2", &err));
    CHECK(!ValidProfileName("overview", &err));              // reserved
    CHECK(!ValidProfileName("a b", &err));
    CHECK(!ValidProfileName("x'; DROP TABLE events; --", &err));
    CHECK(!ValidProfileName("", &err));
}

// ------------------------------------------------------------ store tests ----

void TestSchemaCreateReopen()
{
    const std::wstring root = NewTempRoot("schema");
    const std::wstring dir = root + L"\\s1";
    std::string err;
    {
        auto s = Store::Create(dir, TestOpts(), &err);
        CHECK(s != nullptr);
        if (!s) return;
        CHECK(!Store::Create(dir, TestOpts(), &err));        // trace.db already exists
        CHECK(!err.empty());
        CHECK(s->Stats().state == StoreState::kRunning);
        s->Flush();
        CHECK(s->Close(&err));
        CHECK(s->Close(&err));                                // idempotent
    }
    Reader r = OpenReader(dir);
    CHECK(r.is_open());
    // Every object from contracts section 4 exists under its contracted name.
    sqlite3_stmt* st = nullptr;
    const char* names_sql =
        "SELECT group_concat(name, ',') FROM (SELECT name FROM sqlite_master WHERE type IN ('table','index') "
        "AND name NOT LIKE 'sqlite_%' ORDER BY name)";
    CHECK(sqlite3_prepare_v2(r.db(), names_sql, -1, &st, nullptr) == SQLITE_OK);
    std::string names;
    if (sqlite3_step(st) == SQLITE_ROW) names = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
    CHECK_EQ(names, std::string("events,gaps,ix_ev_cls,ix_ev_proc,ix_ev_ts,meta,processes,profiles,ux_proc"));

    auto pragma_text = [&](const char* sql) {
        sqlite3_stmt* s = nullptr;
        std::string out;
        if (sqlite3_prepare_v2(r.db(), sql, -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) {
            out = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
        }
        sqlite3_finalize(s);
        return out;
    };
    CHECK_EQ(pragma_text("PRAGMA user_version"), std::string("1"));
    CHECK_EQ(pragma_text("PRAGMA journal_mode"), std::string("wal"));
    CHECK_EQ(pragma_text("PRAGMA integrity_check"), std::string("ok"));
    CHECK_EQ(pragma_text("SELECT v FROM meta WHERE k='state'"), std::string("stopped"));
    CHECK_EQ(pragma_text("SELECT v FROM meta WHERE k='session_id'"), std::string("test"));
    r.Close();

    // Reopen: state moves back to running (clean reopen), data is intact.
    {
        auto s = Store::Open(dir, TestOpts(), &err);
        CHECK(s != nullptr);
        if (s) {
            CHECK(s->Stats().state == StoreState::kRunning);
            CHECK(s->Close(&err));
        }
    }
    // Bad directory and wrong schema are rejected.
    CHECK(!Store::Open(root + L"\\missing", TestOpts(), &err));
    UnlockAndRemove(root);
}

void TestBatchRoundTrip()
{
    const std::wstring root = NewTempRoot("roundtrip");
    std::string err;
    auto s = Store::Create(root + L"\\s1", TestOpts(), &err);
    CHECK(s != nullptr);
    if (!s) return;
    ProcessRow p;
    p.pid = 700;
    p.create_time = 77;
    p.image = "C:\\x\\y.exe";
    p.cmdline = "y.exe -q";
    p.start_seq = 1;
    p.reason = "root";
    s->UpsertProcess(p);
    for (uint64_t i = 1; i <= 2500; ++i) {
        EventRow e = MakeEvent(700, 77, TraceClass::kFile, ops::kFileWrite, 0,
                               "C:\\round\\trip\\" + std::to_string(i) + ".dat");
        e.seq = i;
        e.time_100ns = static_cast<int64_t>(i) * 10;
        e.detail_json = "{\"n\":" + std::to_string(i) + "}";
        if (i == 7) {
            e.payload_sha = "abcdef";
            e.payload_len = 42;
            e.preview = {'h', 'i'};
        }
        CHECK(s->Enqueue(std::move(e)));
    }
    s->Flush();
    const StoreStats st = s->Stats();
    CHECK_EQ(st.events_stored, uint64_t{2500});
    CHECK_EQ(st.duplicate_seq, uint64_t{0});
    CHECK_EQ(st.write_errors, uint64_t{0});
    CHECK(st.commits >= 1);
    CHECK(st.db_bytes > 0);

    Reader r = OpenReader(root + L"\\s1");
    QueryRequest q = Req("full", 500);
    q.fields = {"all"};
    const QueryResult res = Query(r, q);
    CHECK(res.ok);
    CHECK_EQ(res.total_matching, uint64_t{2500});
    CHECK_EQ(res.shown, uint64_t{500});
    CHECK(!res.next_cursor.empty());
    CHECK_EQ(res.coverage, std::string("complete"));
    if (!res.rows.empty()) {
        const TraceRow& row = res.rows.front();
        CHECK_EQ(row.id, uint64_t{1});
        CHECK_EQ(row.pid, uint32_t{700});
        CHECK_EQ(row.cls, std::string("file"));
        CHECK_EQ(row.op, std::string("write"));
        CHECK_EQ(row.result, std::string("SUCCESS"));
        CHECK_EQ(row.path, std::string("C:\\round\\trip\\1.dat"));
        CHECK_EQ(row.detail_json, std::string("{\"n\":1}"));
    }
    // Event(seq) returns the full row including the payload fields and process context.
    const EventResult ev = Event(r, 7);
    CHECK(ev.found);
    CHECK(ev.row.has_payload);
    CHECK_EQ(ev.row.payload_len, uint64_t{42});
    CHECK_EQ(ev.row.preview.size(), size_t{2});
    CHECK_EQ(ev.image, std::string("C:\\x\\y.exe"));
    CHECK_EQ(ev.cmdline, std::string("y.exe -q"));
    CHECK(!Event(r, 999999).found);
    r.Close();
    CHECK(s->Close(&err));
    s.reset();
    UnlockAndRemove(root);
}

void TestFilters()
{
    uint64_t n = 0;
    Session ses = MakeWorkloadSession("filters", &n);
    CHECK_EQ(n, kWorkloadEvents);
    ses.store->Close(nullptr);
    Reader r = OpenReader(ses.dir);

    auto count = [&](TraceFilter f) {
        QueryRequest q = Req("full", 1);
        q.filter = std::move(f);
        const QueryResult res = Query(r, q);
        CHECK(res.ok);
        return res.total_matching;
    };
    auto with = [](std::function<void(TraceFilter&)> fn) {
        TraceFilter f;
        fn(f);
        return f;
    };

    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"file"}; })), uint64_t{43});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"handle"}; })), uint64_t{17});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"reg"}; })), uint64_t{8});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"image"}; })), uint64_t{4});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"thread"}; })), uint64_t{2});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"proc"}; })), uint64_t{3});
    CHECK_EQ(count(with([](TraceFilter& f) { f.ops = {"create"}; })), uint64_t{4});
    CHECK_EQ(count(with([](TraceFilter& f) { f.ops = {"exit"}; })), uint64_t{1});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"file"}; f.ops = {"read"}; })), uint64_t{34});
    CHECK_EQ(count(with([](TraceFilter& f) { f.results = {"failure"}; })), uint64_t{3});
    CHECK_EQ(count(with([](TraceFilter& f) { f.results = {"ACCESS_DENIED"}; })), uint64_t{3});
    CHECK_EQ(count(with([](TraceFilter& f) { f.results = {"0xC0000022"}; })), uint64_t{3});
    CHECK_EQ(count(with([](TraceFilter& f) { f.results = {"success"}; })), uint64_t{74});
    CHECK_EQ(count(with([](TraceFilter& f) { f.pids = {200}; })), uint64_t{5});
    CHECK_EQ(count(with([](TraceFilter& f) { f.pids = {100}; })), uint64_t{72});
    CHECK_EQ(count(with([](TraceFilter& f) { f.tids = {201}; })), uint64_t{5});
    CHECK_EQ(count(with([](TraceFilter& f) { f.from_seq = 21; f.to_seq = 40; })), uint64_t{20});
    CHECK_EQ(count(with([](TraceFilter& f) { f.from_time = 10000; f.to_time = 19000; })), uint64_t{10});
    CHECK_EQ(count(with([](TraceFilter& f) { f.path_globs = {"C:\\data\\*"}; })), uint64_t{32});
    CHECK_EQ(count(with([](TraceFilter& f) { f.path_globs = {"c:\\DATA\\*"}; })), uint64_t{32});
    CHECK_EQ(count(with([](TraceFilter& f) { f.path_globs = {"*.nls"}; })), uint64_t{3});
    CHECK_EQ(count(with([](TraceFilter& f) { f.path_globs = {"A.BIN"}; })), uint64_t{28});
    CHECK_EQ(count(with([](TraceFilter& f) { f.path_excludes = {"C:\\data\\*"}; })), uint64_t{45});
    CHECK_EQ(count(with([](TraceFilter& f) { f.path_excludes = {"*.nls"}; })), uint64_t{74});
    CHECK_EQ(count(with([](TraceFilter& f) { f.text = "CurrentVersion"; })), uint64_t{1});
    CHECK_EQ(count(with([](TraceFilter& f) { f.text = "notepad"; })), uint64_t{72});   // via process cmdline
    CHECK_EQ(count(with([](TraceFilter& f) { f.text = "helper"; })), uint64_t{5});
    CHECK_EQ(count(with([](TraceFilter& f) { f.text = "*ntdll*"; f.text_is_glob = true; })), uint64_t{1});
    CHECK_EQ(count(with([](TraceFilter& f) { f.text = "System32"; })), uint64_t{4});
    CHECK_EQ(count(with([](TraceFilter& f) { f.classes = {"file"}; f.results = {"failure"}; f.path_globs = {"*secret*"}; })),
             uint64_t{3});

    // Find delegates to the same text machinery and returns the same envelope.
    FindRequest fr;
    fr.needle = "CurrentVersion";
    fr.profile = "full";
    const QueryResult found = Find(r, fr);
    CHECK(found.ok);
    CHECK_EQ(found.total_matching, uint64_t{1});
    if (!found.rows.empty()) CHECK(found.rows[0].path.find("CurrentVersion") != std::string::npos);
    FindRequest fg;
    fg.needle = "*CurrentVersion*Run*";
    fg.glob = true;
    CHECK_EQ(Find(r, fg).total_matching, uint64_t{1});
    fg.needle = "*secret*";
    CHECK_EQ(Find(r, fg).total_matching, uint64_t{3});
    FindRequest fe;
    fe.needle = "";
    CHECK_EQ(Find(r, fe).error.kind, std::string("bad_arg"));

    // Bad tokens are bad_arg, not silently empty.
    QueryRequest bad = Req("full");
    bad.filter.classes = {"file", "nonsense"};
    CHECK(!Query(r, bad).ok);
    CHECK_EQ(Query(r, bad).error.kind, std::string("bad_arg"));
    bad.filter.classes = {"file"};
    bad.filter.results = {"NOT_A_STATUS"};
    CHECK_EQ(Query(r, bad).error.kind, std::string("bad_arg"));
    QueryRequest badf = Req("full");
    badf.fields = {"nope"};
    CHECK_EQ(Query(r, badf).error.kind, std::string("bad_arg"));
    QueryRequest nop = Req("no_such_profile");
    CHECK_EQ(Query(r, nop).error.kind, std::string("not_found"));
    QueryRequest badc = Req("full");
    badc.cursor = "12x";
    CHECK_EQ(Query(r, badc).error.kind, std::string("bad_arg"));

    r.Close();
    UnlockAndRemove(ses.root);
}

void TestInjectionStrings()
{
    uint64_t n = 0;
    Session ses = MakeWorkloadSession("inject", &n);
    ses.store->Close(nullptr);
    Reader r = OpenReader(ses.dir);

    // Text is a literal substring: hostile text matches only what it literally contains.
    // A single backslash occurs in every event's path or process image (77); none of the
    // others occur anywhere in the data.
    const std::vector<std::pair<std::string, uint64_t>> hostile = {
        {"'; DROP TABLE events; --", 0}, {"' OR '1'='1", 0}, {"%", 0},        {"_", 0},
        {"\\", kWorkloadEvents},         {"\"", 0},         {"*)", 0},       {std::string("x\0y", 3), 0},
        {"\\\\", 0},                     {"%' --", 0},
    };
    for (const auto& [h, expect] : hostile) {
        QueryRequest q = Req("full");
        q.filter.text = h;
        const QueryResult res = Query(r, q);
        CHECK(res.ok);
        CHECK_EQ(res.total_matching, expect);

        QueryRequest g = Req("full");
        g.filter.path_globs = {h};
        CHECK(Query(r, g).ok);

        QueryRequest x = Req("full");
        x.filter.path_excludes = {h};
        CHECK(Query(r, x).ok);
    }
    // A glob with a quote matches only the literal text.
    QueryRequest lit = Req("full");
    lit.filter.path_globs = {"C:\\data\\a.bin' OR 1=1 --"};
    CHECK_EQ(Query(r, lit).total_matching, uint64_t{0});
    QueryRequest all = Req("full");
    all.filter.path_globs = {"*"};
    CHECK_EQ(Query(r, all).total_matching, uint64_t{kWorkloadEvents});
    QueryRequest pct = Req("full");
    pct.filter.text = "a.bin%";
    CHECK_EQ(Query(r, pct).total_matching, uint64_t{0});      // '%' is a literal, not a wildcard
    // Text search also covers the process cmdline: every event of process A matches "data\a".
    QueryRequest under = Req("full");
    under.filter.text = "data\\a";
    CHECK_EQ(Query(r, under).total_matching, uint64_t{72});

    // Schema and data survive the hostile input.
    sqlite3_stmt* st = nullptr;
    CHECK(sqlite3_prepare_v2(r.db(), "SELECT COUNT(*) FROM events", -1, &st, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK_EQ(sqlite3_column_int64(st, 0), static_cast<sqlite3_int64>(kWorkloadEvents));
    sqlite3_finalize(st);
    r.Close();
    UnlockAndRemove(ses.root);
}

void TestCursorPaging()
{
    uint64_t n = 0;
    Session ses = MakeWorkloadSession("paging", &n);
    ses.store->Close(nullptr);
    Reader r = OpenReader(ses.dir);

    // Single shot.
    const QueryResult whole = Query(r, Req("overview", 500));
    CHECK(whole.ok);
    CHECK_EQ(whole.output_total, uint64_t{21});
    CHECK_EQ(whole.rows.size(), size_t{21});
    CHECK(whole.next_cursor.empty());

    // Pages of 3, following next_cursor, must reproduce the same rows with no gaps or duplicates.
    std::vector<uint64_t> ids;
    std::vector<uint64_t> last_seqs;
    std::string cursor;
    int pages = 0;
    do {
        QueryRequest q = Req("overview", 3);
        q.cursor = cursor;
        const QueryResult page = Query(r, q);
        CHECK(page.ok);
        CHECK(page.rows.size() <= 3);
        for (const auto& row : page.rows) {
            ids.push_back(row.id);
            last_seqs.push_back(row.last_seq);
        }
        cursor = page.next_cursor;
        ++pages;
        CHECK(pages < 50);
    } while (!cursor.empty() && pages < 50);
    CHECK_EQ(pages, 7);
    CHECK_EQ(ids.size(), whole.rows.size());
    bool same = ids.size() == whole.rows.size();
    for (size_t i = 0; same && i < ids.size(); ++i) {
        same = ids[i] == whole.rows[i].id && last_seqs[i] == whole.rows[i].last_seq;
    }
    CHECK(same);
    for (size_t i = 1; i < ids.size(); ++i) CHECK(ids[i] > ids[i - 1]);

    // Collapsed rows report the run size and its last member.
    bool saw_group = false;
    for (const auto& row : whole.rows) {
        if (row.repeat > 1) {
            saw_group = true;
            CHECK(row.path == "C:\\data\\a.bin");
            CHECK(row.last_seq > row.id);
        }
    }
    CHECK(saw_group);

    // summary_only reports the same totals with no rows.
    QueryRequest so = Req("overview", 3);
    so.summary_only = true;
    const QueryResult sum = Query(r, so);
    CHECK(sum.rows.empty());
    CHECK_EQ(sum.output_total, whole.output_total);
    CHECK_EQ(sum.total_matching, whole.total_matching);

    // Cursor beyond the data: empty page, no next cursor.
    QueryRequest beyond = Req("full", 10);
    beyond.cursor = "999999";
    const QueryResult none = Query(r, beyond);
    CHECK(none.ok && none.rows.empty() && none.next_cursor.empty());

    r.Close();
    UnlockAndRemove(ses.root);
}

// Every rule of every built-in profile names ops that exist for its class. A profile that
// names a non-existent op (a provisional name, a typo) fails here, not at query time.
void TestBuiltinProfilesResolveOps()
{
    CHECK_EQ(BuiltinProfileNames().size(), size_t{5});
    for (const auto& name : BuiltinProfileNames()) {
        const TraceProfile* b = FindBuiltinProfile(name);
        CHECK(b != nullptr);
        if (!b) continue;
        for (const auto& rule : b->rules) {
            if (rule.cls.empty()) {
                for (const auto& op : rule.ops) {
                    bool any = false;
                    for (uint16_t c = 1; c <= 9 && !any; ++c) any = OpFromName(c, op).has_value();
                    if (!any) std::fprintf(stderr, "  profile '%s': op '%s' exists in no class\n", name.c_str(), op.c_str());
                    CHECK(any);
                }
                continue;
            }
            const auto cls = ClassFromName(rule.cls);
            CHECK(cls.has_value());
            if (!cls) continue;
            for (const auto& op : rule.ops) {
                const bool known = OpFromName(*cls, op).has_value();
                if (!known) {
                    std::fprintf(stderr, "  profile '%s': op '%s' is not an op of class '%s'\n", name.c_str(),
                                 op.c_str(), rule.cls.c_str());
                }
                CHECK(known);
            }
        }
        TraceProfile copy = *b;
        std::string err;
        const bool ok = ValidateProfile(&copy, &err);
        if (!ok) std::fprintf(stderr, "  %s\n", err.c_str());
        CHECK(ok);
    }
}

// Every ops:: constant against the PRY_TRACE_OP_* macro it mirrors in comm/abi/trace.h.
// Fails on a changed value, on an ABI op macro that has no constant, on a constant that has
// no row here, and on a constant declared in trace_ops.hpp that is not in the table.
// SYSCALL (class 8) is the one exception: the ABI has no macro for it yet.
void TestOpsMatchAbiHeader()
{
    struct Row {
        const char* constant;   // name in trace_ops.hpp, namespace ops
        const char* macro;      // PRY_TRACE_OP_* in comm/abi/trace.h
        uint16_t value;         // the ops:: value compiled into this binary
    };
    const Row table[] = {
        {"kProcCreate", "PRY_TRACE_OP_PROC_CREATE", ops::kProcCreate},
        {"kProcExit", "PRY_TRACE_OP_PROC_EXIT", ops::kProcExit},
        {"kThreadCreate", "PRY_TRACE_OP_THREAD_CREATE", ops::kThreadCreate},
        {"kThreadExit", "PRY_TRACE_OP_THREAD_EXIT", ops::kThreadExit},
        {"kImageLoad", "PRY_TRACE_OP_IMAGE_LOAD", ops::kImageLoad},
        {"kMetaGap", "PRY_TRACE_OP_META_GAP", ops::kMetaGap},
        {"kMetaSessionStart", "PRY_TRACE_OP_META_SESSION_START", ops::kMetaSessionStart},
        {"kMetaSessionStop", "PRY_TRACE_OP_META_SESSION_STOP", ops::kMetaSessionStop},
        {"kMetaLeaseExpired", "PRY_TRACE_OP_META_LEASE_EXPIRED", ops::kMetaLeaseExpired},
        {"kMetaAdopted", "PRY_TRACE_OP_META_ADOPTED", ops::kMetaAdopted},
        {"kFileCreate", "PRY_TRACE_OP_FILE_CREATE", ops::kFileCreate},
        {"kFileRead", "PRY_TRACE_OP_FILE_READ", ops::kFileRead},
        {"kFileWrite", "PRY_TRACE_OP_FILE_WRITE", ops::kFileWrite},
        {"kFileSetInfo", "PRY_TRACE_OP_FILE_SET_INFORMATION", ops::kFileSetInfo},
        {"kFileCleanup", "PRY_TRACE_OP_FILE_CLEANUP", ops::kFileCleanup},
        {"kFileClose", "PRY_TRACE_OP_FILE_CLOSE", ops::kFileClose},
        {"kFileQueryInfo", "PRY_TRACE_OP_FILE_QUERY_INFORMATION", ops::kFileQueryInfo},
        {"kFileDirControl", "PRY_TRACE_OP_FILE_DIR_CONTROL", ops::kFileDirControl},
        {"kFileFsctl", "PRY_TRACE_OP_FILE_FSCTL", ops::kFileFsctl},
        {"kFileSecurity", "PRY_TRACE_OP_FILE_SECURITY", ops::kFileSecurity},
        {"kFileFlush", "PRY_TRACE_OP_FILE_FLUSH", ops::kFileFlush},
        {"kRegOpenKey", "PRY_TRACE_OP_REG_KEY_OPEN", ops::kRegOpenKey},
        {"kRegCreateKey", "PRY_TRACE_OP_REG_KEY_CREATE", ops::kRegCreateKey},
        {"kRegSetValue", "PRY_TRACE_OP_REG_VALUE_SET", ops::kRegSetValue},
        {"kRegDeleteValue", "PRY_TRACE_OP_REG_VALUE_DELETE", ops::kRegDeleteValue},
        {"kRegDeleteKey", "PRY_TRACE_OP_REG_KEY_DELETE", ops::kRegDeleteKey},
        {"kRegQueryValue", "PRY_TRACE_OP_REG_VALUE_QUERY", ops::kRegQueryValue},
        {"kRegEnumKey", "PRY_TRACE_OP_REG_KEY_ENUM", ops::kRegEnumKey},
        {"kRegEnumValue", "PRY_TRACE_OP_REG_VALUE_ENUM", ops::kRegEnumValue},
        {"kRegRenameKey", "PRY_TRACE_OP_REG_KEY_RENAME", ops::kRegRenameKey},
        {"kRegQueryKey", "PRY_TRACE_OP_REG_KEY_QUERY", ops::kRegQueryKey},
        {"kRegLoadKey", "PRY_TRACE_OP_REG_KEY_LOAD", ops::kRegLoadKey},
        {"kRegSaveKey", "PRY_TRACE_OP_REG_KEY_SAVE", ops::kRegSaveKey},
        {"kRegFlushKey", "PRY_TRACE_OP_REG_KEY_FLUSH", ops::kRegFlushKey},
        {"kHandleProcess", "PRY_TRACE_OP_HANDLE_PROCESS", ops::kHandleProcess},
        {"kHandleThread", "PRY_TRACE_OP_HANDLE_THREAD", ops::kHandleThread},
        {"kObjectMutant", "PRY_TRACE_OP_OBJECT_MUTANT", ops::kObjectMutant},
        {"kObjectSection", "PRY_TRACE_OP_OBJECT_SECTION", ops::kObjectSection},
        {"kObjectNamedPipe", "PRY_TRACE_OP_OBJECT_NAMED_PIPE", ops::kObjectNamedPipe},
        {"kObjectAlpcPort", "PRY_TRACE_OP_OBJECT_ALPC_PORT", ops::kObjectAlpcPort},
        {"kObjectToken", "PRY_TRACE_OP_OBJECT_TOKEN", ops::kObjectToken},
        {"kObjectJob", "PRY_TRACE_OP_OBJECT_JOB", ops::kObjectJob},
        {"kSyscallCall", "PRY_TRACE_OP_SYSCALL_CALL", ops::kSyscallCall},   // ABI 19 (M7)
    };

    // 1. The ABI header: every PRY_TRACE_OP_* #define with a numeric value.
    std::map<std::string, uint32_t> abi;
    {
        std::ifstream in(PRY_TRACE_ABI_HEADER);
        CHECK(in.good());
        std::string line;
        while (std::getline(in, line)) {
            std::istringstream ss(line);
            std::string define, name, value;
            ss >> define >> name >> value;
            if (define != "#define" || name.rfind("PRY_TRACE_OP_", 0) != 0) continue;
            if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos) continue;
            abi[name] = static_cast<uint32_t>(std::stoul(value));
        }
    }
    CHECK_EQ(abi.size(), size_t{43});   // 42 M1..M6 ops + SYSCALL_CALL (ABI 19)

    // 2. Every table row: the macro exists and carries the same value as the constant.
    std::map<std::string, uint16_t> table_by_name;
    std::map<std::string, bool> macro_seen;
    for (const Row& r : table) {
        table_by_name[r.constant] = r.value;
        macro_seen[r.macro] = true;
        const auto it = abi.find(r.macro);
        if (it == abi.end()) {
            std::fprintf(stderr, "  %s: no #define %s in comm/abi/trace.h\n", r.constant, r.macro);
            CHECK(false);
            continue;
        }
        if (it->second != r.value) {
            std::fprintf(stderr, "  %s = %u but %s = %u in comm/abi/trace.h\n", r.constant,
                         static_cast<unsigned>(r.value), r.macro, static_cast<unsigned>(it->second));
        }
        CHECK_EQ(static_cast<uint32_t>(r.value), it->second);
    }

    // 3. Every ABI op macro has a constant (a new driver op forces a new row).
    for (const auto& [name, value] : abi) {
        if (!macro_seen.count(name)) {
            std::fprintf(stderr, "  %s = %u in comm/abi/trace.h has no ops:: constant\n", name.c_str(),
                         static_cast<unsigned>(value));
            CHECK(false);
        }
    }

    // 4. Every constant declared in trace_ops.hpp has a row, with the same value.
    std::ifstream ops_in(PRY_TRACE_OPS_HEADER);
    CHECK(ops_in.good());
    std::map<std::string, bool> declared;
    std::string line;
    while (std::getline(ops_in, line)) {
        if (line.find("constexpr uint16_t k") == std::string::npos) continue;
        std::istringstream ss(line);
        std::string kw, type, name, eq, value;
        ss >> kw >> type >> name >> eq >> value;
        if (!value.empty() && value.back() == ';') value.pop_back();
        declared[name] = true;
        if (name == "kSyscallCall") {
            CHECK_EQ(value, std::string("1"));
            continue;
        }
        const auto it = table_by_name.find(name);
        if (it == table_by_name.end()) {
            std::fprintf(stderr, "  trace_ops.hpp declares %s with no row in the ABI cross-check\n", name.c_str());
            CHECK(false);
            continue;
        }
        CHECK_EQ(value, std::to_string(it->second));
    }
    for (const Row& r : table) {
        if (!declared.count(r.constant)) {
            std::fprintf(stderr, "  %s is not declared in trace_ops.hpp\n", r.constant);
            CHECK(false);
        }
    }
}

// One synthetic event set through every built-in profile. Seq is 1..25 in the order below;
// every event is from pid 300 (create time 3000) unless the comment says otherwise.
//    1  proc create
//    2  proc exit
//    3  thread create, same process
//    4  thread create, remote (kRecRemote)
//    5  image load C:\Windows\System32\kernel32.dll
//    6  image load C:\Users\bob\AppData\Local\Temp\payload.dll   (user-writable)
//    7  file read C:\data\a.txt ACCESS_DENIED                    (failure)
//    8  file write C:\out\x.dat
//    9  file create C:\out\y.dat
//   10  file set_information C:\out\old.dat, disposition flag    (delete)
//   11  file set_information C:\out\a.txt, rename flag
//   12  reg set_value HKLM\SOFTWARE\Vendor\Key
//   13  reg set_value HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\evil
//   14  reg query_value HKLM\SOFTWARE\Vendor\Key                (benign query)
//   15  reg set_value HKLM\SYSTEM\CurrentControlSet\Services\evilsvc\ImagePath
//   16  reg set_value HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows   (AppInit_DLLs)
//   17  reg set_value HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell
//   18  reg set_value HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe
//   19  file create C:\ProgramData\...\Start Menu\Programs\Startup\evil.lnk
//   20  file create C:\Windows\System32\Tasks\evil_task
//   21  handle process_handle, not suspicious                   (handle-benign)
//   22  handle process_handle, suspicious (kRecAccessSuspicious)
//   23  handle thread_handle, suspicious
//   24  file read C:\Windows\Globalization\sorting\x.nls        (loader noise)
//   25  file query_information C:\data\b.txt                    (benign query)
void TestProfileSemantics()
{
    const std::wstring root = NewTempRoot("semantics");
    const std::wstring dir = root + L"\\s1";
    std::string err;
    std::unique_ptr<Store> store = Store::Create(dir, TestOpts(), &err);
    CHECK(store != nullptr);
    if (!store) {
        std::fprintf(stderr, "create failed: %s\n", err.c_str());
        UnlockAndRemove(root);
        return;
    }
    uint64_t seq = 0;
    auto add = [&](TraceClass cls, uint16_t op, int32_t status, uint32_t flags, const std::string& path) {
        EventRow e = MakeEvent(300, 3000, cls, op, status, path);
        e.flags = flags;
        ++seq;
        e.seq = seq;
        e.time_100ns = static_cast<int64_t>(seq) * 1000;
        store->Enqueue(std::move(e));
    };
    add(TraceClass::kProc, ops::kProcCreate, 0, 0, "");
    add(TraceClass::kProc, ops::kProcExit, 0, 0, "");
    add(TraceClass::kThread, ops::kThreadCreate, 0, 0, "");
    add(TraceClass::kThread, ops::kThreadCreate, 0, kRecRemote, "");
    add(TraceClass::kImage, ops::kImageLoad, 0, 0, "C:\\Windows\\System32\\kernel32.dll");
    add(TraceClass::kImage, ops::kImageLoad, 0, 0, "C:\\Users\\bob\\AppData\\Local\\Temp\\payload.dll");
    add(TraceClass::kFile, ops::kFileRead, kDenied, 0, "C:\\data\\a.txt");
    add(TraceClass::kFile, ops::kFileWrite, 0, 0, "C:\\out\\x.dat");
    add(TraceClass::kFile, ops::kFileCreate, 0, 0, "C:\\out\\y.dat");
    add(TraceClass::kFile, ops::kFileSetInfo, 0, kRecFileDispose, "C:\\out\\old.dat");
    add(TraceClass::kFile, ops::kFileSetInfo, 0, kRecFileRename, "C:\\out\\a.txt");
    add(TraceClass::kReg, ops::kRegSetValue, 0, 0, "HKLM\\SOFTWARE\\Vendor\\Key");
    add(TraceClass::kReg, ops::kRegSetValue, 0, 0, "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\evil");
    add(TraceClass::kReg, ops::kRegQueryValue, 0, 0, "HKLM\\SOFTWARE\\Vendor\\Key");
    add(TraceClass::kReg, ops::kRegSetValue, 0, 0,
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\evilsvc\\ImagePath");
    add(TraceClass::kReg, ops::kRegSetValue, 0, 0, "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows");
    add(TraceClass::kReg, ops::kRegSetValue, 0, 0,
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell");
    add(TraceClass::kReg, ops::kRegSetValue, 0, 0,
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe");
    add(TraceClass::kFile, ops::kFileCreate, 0, 0,
        "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.lnk");
    add(TraceClass::kFile, ops::kFileCreate, 0, 0, "C:\\Windows\\System32\\Tasks\\evil_task");
    add(TraceClass::kHandle, ops::kHandleProcess, 0, 0, "C:\\Windows\\explorer.exe");
    add(TraceClass::kHandle, ops::kHandleProcess, 0, kRecAccessSuspicious, "C:\\Windows\\explorer.exe");
    add(TraceClass::kHandle, ops::kHandleThread, 0, kRecAccessSuspicious, "C:\\Windows\\explorer.exe");
    add(TraceClass::kFile, ops::kFileRead, 0, 0, "C:\\Windows\\Globalization\\sorting\\x.nls");
    add(TraceClass::kFile, ops::kFileQueryInfo, 0, 0, "C:\\data\\b.txt");
    CHECK_EQ(seq, uint64_t{25});
    store->Flush();
    store->Close(nullptr);
    store.reset();

    Reader r = OpenReader(dir);
    auto count_cls = [](const QueryResult& q, const char* cls) {
        uint64_t n = 0;
        for (const auto& row : q.rows) n += row.cls == cls;
        return n;
    };
    auto count_op = [](const QueryResult& q, const char* cls, const char* op) {
        uint64_t n = 0;
        for (const auto& row : q.rows) n += row.cls == cls && row.op == op;
        return n;
    };

    // overview: hides exactly the handle-benign, benign-query and loader-noise rows. Every
    // other row is shown, so no failure, write, delete, process, thread, image, registry set or
    // suspicious handle can be missing from the output.
    {
        QueryRequest all = Req("overview", 500);
        all.fields = {"all"};            // compact rows omit flags; the flag checks below need them
        const QueryResult q = Query(r, all);
        CHECK(q.ok);
        CHECK_EQ(q.total_matching, uint64_t{25});
        CHECK_EQ(q.output_total, uint64_t{21});
        CHECK_EQ(q.rows.size(), size_t{21});
        CHECK_EQ(SuppressedOf(q, "handle-benign"), std::string("1"));
        CHECK_EQ(SuppressedOf(q, "benign-query"), std::string("2"));
        CHECK_EQ(SuppressedOf(q, "loader-noise"), std::string("1"));
        CHECK_EQ(SumSuppressed(q), uint64_t{4});
        CHECK_EQ(count_cls(q, "proc"), uint64_t{2});
        CHECK_EQ(count_cls(q, "thread"), uint64_t{2});
        CHECK_EQ(count_cls(q, "image"), uint64_t{2});
        CHECK_EQ(count_cls(q, "reg"), uint64_t{6});
        CHECK_EQ(count_op(q, "reg", "set_value"), uint64_t{6});
        CHECK_EQ(count_cls(q, "file"), uint64_t{7});
        CHECK_EQ(count_op(q, "file", "write"), uint64_t{1});
        CHECK_EQ(count_op(q, "file", "set_information"), uint64_t{2});
        CHECK_EQ(count_cls(q, "handle"), uint64_t{2});
        int failures = 0;
        int dispose_or_rename = 0;
        int suspicious = 0;
        for (const auto& row : q.rows) {
            failures += row.result == "ACCESS_DENIED";
            dispose_or_rename += (row.flags & (kRecFileDispose | kRecFileRename)) != 0;
            suspicious += (row.flags & kRecAccessSuspicious) != 0;
        }
        CHECK_EQ(failures, 1);
        CHECK_EQ(dispose_or_rename, 2);
        CHECK_EQ(suspicious, 2);
    }
    // persistence: process creates plus the autostart keys and folders. Nothing else.
    {
        const QueryResult q = Query(r, Req("persistence", 500));
        CHECK_EQ(q.output_total, uint64_t{8});
        CHECK_EQ(SuppressedOf(q, "not-persistence"), std::string("17"));
        CHECK_EQ(count_cls(q, "proc"), uint64_t{1});
        CHECK_EQ(count_cls(q, "reg"), uint64_t{5});
        CHECK_EQ(count_cls(q, "file"), uint64_t{2});
        const std::string appinit_key = "CurrentVersion\\Windows";   // AppInit_DLLs lives on this key
        int run = 0, services = 0, winlogon = 0, ifeo = 0, appinit = 0, startup = 0, tasks = 0;
        for (const auto& row : q.rows) {
            const std::string& p = row.path;
            run += p.find("CurrentVersion\\Run\\") != std::string::npos;
            services += p.find("\\Services\\") != std::string::npos;
            winlogon += p.find("\\Winlogon\\") != std::string::npos;
            ifeo += p.find("Image File Execution Options") != std::string::npos;
            appinit += p.size() >= appinit_key.size() &&
                       p.compare(p.size() - appinit_key.size(), appinit_key.size(), appinit_key) == 0;
            startup += p.find("\\Startup\\") != std::string::npos;
            tasks += p.find("\\System32\\Tasks\\") != std::string::npos;
        }
        CHECK_EQ(run, 1);
        CHECK_EQ(services, 1);
        CHECK_EQ(winlogon, 1);
        CHECK_EQ(ifeo, 1);
        CHECK_EQ(appinit, 1);
        CHECK_EQ(startup, 1);
        CHECK_EQ(tasks, 1);
    }
    // injection: remote thread, suspicious handles, image load from a user-writable directory,
    // and the process create as context.
    {
        const QueryResult q = Query(r, Req("injection", 500));
        CHECK_EQ(q.output_total, uint64_t{5});
        CHECK_EQ(SuppressedOf(q, "not-injection"), std::string("20"));
        CHECK_EQ(count_cls(q, "thread"), uint64_t{1});
        CHECK_EQ(count_cls(q, "handle"), uint64_t{2});
        CHECK_EQ(count_cls(q, "image"), uint64_t{1});
        CHECK_EQ(count_cls(q, "proc"), uint64_t{1});
    }
    // ransomware: failed file ops, writes, creates, deletes and renames, and process creates.
    {
        const QueryResult q = Query(r, Req("ransomware", 500));
        CHECK_EQ(q.output_total, uint64_t{8});
        CHECK_EQ(SuppressedOf(q, "not-ransomware"), std::string("17"));
        CHECK_EQ(count_op(q, "file", "create"), uint64_t{3});
        CHECK_EQ(count_op(q, "file", "set_information"), uint64_t{2});
        CHECK_EQ(count_op(q, "file", "write"), uint64_t{1});
        CHECK_EQ(count_cls(q, "proc"), uint64_t{1});
    }
    // full: everything, nothing folded or hidden.
    {
        const QueryResult q = Query(r, Req("full", 500));
        CHECK_EQ(q.output_total, uint64_t{25});
        CHECK(q.suppressed.empty());
    }
    UnlockAndRemove(root);
}

void TestBuiltinProfiles()
{
    uint64_t n = 0;
    Session ses = MakeWorkloadSession("profiles", &n);
    ses.store->Close(nullptr);
    Reader r = OpenReader(ses.dir);

    // overview: 77 raw -> 19 shown singles + 2 collapse runs; 26 events collapsed; 56 suppressed.
    {
        const QueryResult q = Query(r, Req("overview", 500));
        CHECK(q.ok);
        CHECK_EQ(q.profile_applied, std::string("overview"));
        CHECK_EQ(q.total_matching, kWorkloadEvents);
        CHECK_EQ(q.output_total, uint64_t{21});
        CHECK_EQ(q.collapsed, uint64_t{26});
        CHECK_EQ(SuppressedOf(q, "handle-benign"), std::string("17"));
        CHECK_EQ(SuppressedOf(q, "benign-query"), std::string("10"));
        CHECK_EQ(SuppressedOf(q, "loader-noise"), std::string("3"));
        CHECK_EQ(SuppressedOf(q, "repeat-read"), std::string("26"));
        CHECK_EQ(SumSuppressed(q), uint64_t{56});
        CHECK_EQ(q.output_total + SumSuppressed(q), q.total_matching);   // accounting identity
        CHECK(!q.hint.empty());
        // Failures and writes are never hidden by overview.
        int failures = 0;
        int writes = 0;
        for (const auto& row : q.rows) {
            if (row.result == "ACCESS_DENIED") ++failures;
            if (row.op == "write") ++writes;
        }
        CHECK_EQ(failures, 3);
        CHECK_EQ(writes, 5);
    }
    // full: everything, nothing folded.
    {
        const QueryResult q = Query(r, Req("full", 500));
        CHECK_EQ(q.output_total, kWorkloadEvents);
        CHECK_EQ(q.collapsed, uint64_t{0});
        CHECK(q.suppressed.empty());
        CHECK(q.hint.empty());
    }
    // persistence: only autostart-relevant rows survive.
    {
        const QueryResult q = Query(r, Req("persistence", 500));
        CHECK_EQ(q.output_total, uint64_t{3});
        CHECK_EQ(SuppressedOf(q, "not-persistence"), std::string("74"));
        CHECK_EQ(q.output_total + SumSuppressed(q), q.total_matching);
        bool run_key = false;
        for (const auto& row : q.rows) run_key = run_key || row.path.find("CurrentVersion\\Run") != std::string::npos;
        CHECK(run_key);
    }
    // injection: the remote thread and the two process creates. The workload has no
    // suspicious handle and no image load from a user-writable directory (see TestProfileSemantics).
    {
        const QueryResult q = Query(r, Req("injection", 500));
        CHECK_EQ(q.output_total, uint64_t{3});
        CHECK_EQ(SuppressedOf(q, "not-injection"), std::string("74"));
        CHECK_EQ(q.output_total + SumSuppressed(q), q.total_matching);
    }
    // ransomware: failed file ops, rewrite runs, creates/renames/deletes, process spawns.
    {
        const QueryResult q = Query(r, Req("ransomware", 500));
        CHECK_EQ(q.output_total, uint64_t{10});
        CHECK_EQ(SuppressedOf(q, "not-ransomware"), std::string("67"));
        CHECK_EQ(q.output_total + SumSuppressed(q), q.total_matching);
    }
    // Custom profile through the same engine: exclude reads, keep the rest.
    {
        std::string err;
        Reader w = OpenReader(ses.dir);
        TraceProfile inline_p;
        CHECK(ParseProfileJson("{\"rules\":[{\"action\":\"exclude\",\"cls\":\"file\",\"ops\":[\"read\"],\"reason\":\"no-reads\"}]}",
                               &inline_p, &err));
        QueryRequest q = Req("ignored", 500);
        q.inline_profile = inline_p;
        const QueryResult res = Query(w, q);
        CHECK(res.ok);
        // Reads: 20 (a.bin) + 3 (denied, still reads) + 3 (nls) + 8 (a.bin again) = 34
        CHECK_EQ(SuppressedOf(res, "no-reads"), std::string("34"));
        CHECK_EQ(res.output_total, uint64_t{43});
        CHECK_EQ(res.profile_applied, std::string("inline"));
        CHECK_EQ(res.output_total + SumSuppressed(res), res.total_matching);
        w.Close();
    }
    r.Close();
    UnlockAndRemove(ses.root);
}

void TestSummaryTimelineTree()
{
    uint64_t n = 0;
    Session ses = MakeWorkloadSession("summary", &n);
    ses.store->Close(nullptr);
    Reader r = OpenReader(ses.dir);
    auto count_of = [](const std::vector<CountItem>& v, const std::string& key) -> uint64_t {
        for (const auto& c : v) {
            if (c.key == key) return c.count;
        }
        return 0;
    };

    SummaryRequest sr;
    sr.top_n = 20;
    const SummaryResult s = Summary(r, sr);
    CHECK(s.ok);
    CHECK_EQ(s.total_events, kWorkloadEvents);
    CHECK_EQ(count_of(s.by_class, "file"), uint64_t{43});
    CHECK_EQ(count_of(s.by_class, "handle"), uint64_t{17});
    CHECK_EQ(count_of(s.by_op, "file.read"), uint64_t{34});
    CHECK_EQ(count_of(s.by_op, "proc.create"), uint64_t{2});
    CHECK(!s.top_paths.empty());
    if (!s.top_paths.empty()) {
        CHECK_EQ(s.top_paths[0].key, std::string("C:\\data\\a.bin"));
        CHECK_EQ(s.top_paths[0].count, uint64_t{28});
    }
    CHECK_EQ(s.files_written.size(), size_t{5});
    CHECK(s.files_deleted.empty());
    CHECK_EQ(s.reg_writes.size(), size_t{2});
    CHECK_EQ(s.modules_loaded.size(), size_t{4});
    CHECK_EQ(count_of(s.failures_by_status, "ACCESS_DENIED"), uint64_t{3});
    CHECK_EQ(s.child_processes.size(), size_t{1});
    if (!s.child_processes.empty()) CHECK_EQ(s.child_processes[0].pid, uint32_t{200});
    CHECK_EQ(s.processes_total, uint64_t{3});                // A, B and the stub parent of A
    CHECK_EQ(s.coverage, std::string("complete"));

    SummaryRequest sb;
    sb.filter.pids = {200};
    CHECK_EQ(Summary(r, sb).total_events, uint64_t{5});

    // Timeline: automatic buckets account for every event; explicit widths respect max_buckets.
    const TimelineResult t = Timeline(r, TimelineRequest{});
    CHECK(t.ok);
    CHECK_EQ(t.total_events, kWorkloadEvents);
    uint64_t sum = 0;
    for (const auto& b : t.buckets) sum += b.total;
    CHECK_EQ(sum, kWorkloadEvents);
    CHECK_EQ(t.bucket_ms, uint32_t{1});
    CHECK(t.buckets.size() <= 120);
    TimelineRequest tiny;
    tiny.bucket_ms = 1;
    tiny.max_buckets = 3;
    const TimelineResult t2 = Timeline(r, tiny);
    CHECK(t2.buckets.size() <= 3);
    uint64_t sum2 = 0;
    for (const auto& b : t2.buckets) sum2 += b.total;
    CHECK_EQ(sum2, kWorkloadEvents);
    CHECK(t2.bucket_ms > 1);                                 // widened to fit

    // Tree: the stub parent (pid 4) -> A (100) -> B (200).
    const TreeResult tree = Tree(r, TreeRequest{});
    CHECK(tree.ok);
    CHECK_EQ(tree.total_processes, uint64_t{3});
    CHECK_EQ(tree.roots.size(), size_t{1});
    if (!tree.roots.empty()) {
        const TreeNode& root = tree.roots[0];
        CHECK_EQ(root.pid, uint32_t{4});
        CHECK_EQ(root.children.size(), size_t{1});
        if (!root.children.empty()) {
            const TreeNode& a = root.children[0];
            CHECK_EQ(a.pid, uint32_t{100});
            CHECK(a.exited);
            CHECK_EQ(a.exit_status, 0);
            CHECK(a.start_time_100ns > 0 && a.exit_time_100ns > a.start_time_100ns);
            CHECK_EQ(a.image, std::string("C:\\Windows\\notepad.exe"));
            CHECK_EQ(a.children.size(), size_t{1});
            if (!a.children.empty()) {
                CHECK_EQ(a.children[0].pid, uint32_t{200});
                CHECK(!a.children[0].exited);
            }
        }
    }
    TreeRequest only_b;
    only_b.root_pid = 200;
    CHECK_EQ(Tree(r, only_b).shown_nodes, uint64_t{1});
    TreeRequest shallow;
    shallow.max_depth = 1;
    CHECK_EQ(Tree(r, shallow).shown_nodes, uint64_t{2});     // stub and A; B is cut off

    // Event context: the process create of A, with its image and parent.
    const EventResult ev = Event(r, 1);
    CHECK(ev.found);
    CHECK_EQ(ev.row.cls, std::string("proc"));
    CHECK_EQ(ev.row.op, std::string("create"));
    CHECK_EQ(ev.row.pid, uint32_t{100});
    CHECK_EQ(ev.parent_pid, uint32_t{4});
    CHECK_EQ(ev.coverage, std::string("complete"));
    r.Close();
    UnlockAndRemove(ses.root);
}

void TestCustomProfiles()
{
    const std::wstring root = NewTempRoot("customprof");
    std::string err;
    auto s = Store::Create(root + L"\\s1", TestOpts(), &err);
    CHECK(s != nullptr);
    if (!s) return;
    BuildWorkload(*s);
    s->Flush();

    const std::string json =
        "{\"name\":\"ignored\",\"collapse_window_ms\":5000,\"rules\":["
        "{\"action\":\"include\",\"cls\":\"reg\",\"ops\":[\"set_value\"]},"
        "{\"action\":\"exclude\",\"reason\":\"rest\"}]}";
    CHECK(s->SaveProfile("mine", json, &err));
    CHECK(!s->SaveProfile("overview", json, &err));           // built-in names are reserved
    CHECK(!s->SaveProfile("bad name", json, &err));
    CHECK(!s->SaveProfile("broken", "{\"rules\":[", &err));
    CHECK(s->Close(&err));

    Reader r = OpenReader(root + L"\\s1");
    const QueryResult q = Query(r, Req("mine", 50));
    CHECK(q.ok);
    CHECK_EQ(q.profile_applied, std::string("mine"));
    CHECK_EQ(q.output_total, uint64_t{2});                    // the two registry sets
    CHECK_EQ(SuppressedOf(q, "rest"), std::string("75"));
    std::vector<std::string> names = ListCustomProfiles(r, &err);
    CHECK_EQ(names.size(), size_t{1});
    CHECK(!names.empty() && names[0] == "mine");
    TraceProfile loaded;
    CHECK(LoadCustomProfile(r, "mine", &loaded, &err));
    CHECK_EQ(loaded.collapse_window_ms, uint32_t{5000});
    r.Close();

    auto s2 = Store::Open(root + L"\\s1", TestOpts(), &err);
    CHECK(s2 != nullptr);
    if (s2) {
        CHECK(s2->DeleteProfile("mine", &err));
        CHECK(!s2->DeleteProfile("mine", &err));              // now gone
        CHECK(!s2->DeleteProfile("overview", &err));
        CHECK(s2->Close(&err));
    }
    UnlockAndRemove(root);
}

void TestCaps()
{
    const std::wstring root = NewTempRoot("caps");
    std::string err;
    StoreOptions o = TestOpts();
    o.max_events = 1000;
    auto s = Store::Create(root + L"\\s1", o, &err);
    CHECK(s != nullptr);
    if (!s) return;
    for (uint64_t i = 1; i <= 1500; ++i) {
        EventRow e = MakeEvent(9, 9, TraceClass::kFile, ops::kFileRead, 0, "C:\\cap\\" + std::to_string(i));
        e.seq = i;
        s->Enqueue(std::move(e));
    }
    s->Flush();
    const StoreStats st = s->Stats();
    CHECK_EQ(st.events_accepted, uint64_t{1000});
    CHECK_EQ(st.events_stored, uint64_t{1000});
    CHECK_EQ(st.refused_cap, uint64_t{500});
    CHECK(st.state == StoreState::kCapped);
    CHECK_EQ(st.reason, std::string("cap"));
    CHECK(s->Close(&err));
    Reader r = OpenReader(root + L"\\s1");
    const QueryResult q = Query(r, Req("full", 10));
    CHECK_EQ(q.total_matching, uint64_t{1000});
    CHECK_EQ(q.dropped, uint64_t{500});
    CHECK_EQ(q.coverage, std::string("partial"));            // never 'complete' after a cap
    CHECK_EQ(q.gaps.size(), size_t{1});
    if (!q.gaps.empty()) {
        CHECK_EQ(q.gaps[0].from_seq, uint64_t{1001});
        CHECK_EQ(q.gaps[0].to_seq, uint64_t{1500});
        CHECK_EQ(q.gaps[0].records, uint64_t{500});
    }
    r.Close();
    UnlockAndRemove(root);
}

void TestByteCap()
{
    const std::wstring root = NewTempRoot("bytecap");
    std::string err;
    StoreOptions o = TestOpts();
    o.max_bytes = 64 * 1024;
    auto s = Store::Create(root + L"\\s1", o, &err);
    CHECK(s != nullptr);
    if (!s) return;
    const std::string long_path(120, 'p');
    for (uint64_t i = 1; i <= 4000; ++i) {
        EventRow e = MakeEvent(9, 9, TraceClass::kFile, ops::kFileWrite, 0, long_path + std::to_string(i));
        e.seq = i;
        s->Enqueue(std::move(e));
        if (i % 500 == 0) s->Flush();
    }
    s->Flush();
    const StoreStats st = s->Stats();
    CHECK(st.state == StoreState::kCapped);
    CHECK_EQ(st.reason, std::string("cap"));
    CHECK(st.db_bytes >= o.max_bytes);
    CHECK(s->Close(&err));
    UnlockAndRemove(root);
}

void TestQueueFullDrops()
{
    const std::wstring root = NewTempRoot("queue");
    std::string err;
    StoreOptions o = TestOpts();
    o.queue_capacity = 100;
    auto s = Store::Create(root + L"\\s1", o, &err);
    CHECK(s != nullptr);
    if (!s) return;
    s->SetWriterPausedForTest(true);
    for (uint64_t i = 1; i <= 300; ++i) {
        EventRow e = MakeEvent(9, 9, TraceClass::kFile, ops::kFileRead, 0, "C:\\q\\" + std::to_string(i));
        e.seq = i;
        s->Enqueue(std::move(e));          // never blocks, even with the writer paused
    }
    StoreStats paused = s->Stats();
    CHECK_EQ(paused.events_queued, uint64_t{100});
    CHECK_EQ(paused.dropped_queue, uint64_t{200});
    s->SetWriterPausedForTest(false);
    s->Flush();
    const StoreStats st = s->Stats();
    CHECK_EQ(st.events_stored, uint64_t{100});
    CHECK_EQ(st.events_queued, uint64_t{0});
    CHECK(st.state == StoreState::kRunning);                 // a full queue is not a cap
    CHECK(s->Close(&err));
    Reader r = OpenReader(root + L"\\s1");
    const QueryResult q = Query(r, Req("full", 5));
    CHECK_EQ(q.dropped, uint64_t{200});
    CHECK_EQ(q.coverage, std::string("partial"));
    CHECK_EQ(q.gaps.size(), size_t{1});
    if (!q.gaps.empty()) {
        CHECK_EQ(q.gaps[0].from_seq, uint64_t{101});
        CHECK_EQ(q.gaps[0].to_seq, uint64_t{300});
    }
    r.Close();
    UnlockAndRemove(root);
}

void TestAcl()
{
    CHECK_EQ(Store::SystemOnlySddl(), std::string("D:P(A;OICI;GA;;;SY)"));
    const std::wstring root = NewTempRoot("acl");
    std::string err;
    CHECK(Store::ApplySystemOnlyAcl(root, &err));

    PSECURITY_DESCRIPTOR sd = nullptr;
    CHECK(GetNamedSecurityInfoW(root.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                nullptr, nullptr, &sd) == ERROR_SUCCESS);
    LPWSTR text = nullptr;
    if (sd && ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
                                                                   &text, nullptr)) {
        const std::wstring s = text;
        CHECK(s.rfind(L"D:P", 0) == 0);                       // protected: inheritance blocked
        // Windows stores an OICI ACE on a directory as an effective ACE plus an inherit-only
        // copy for children, so there can be two entries. Every entry must be SYSTEM only.
        size_t aces = 0;
        for (size_t pos = s.find(L"(A;"); pos != std::wstring::npos; pos = s.find(L"(A;", pos + 1)) ++aces;
        size_t sy = 0;
        for (size_t pos = s.find(L";;;SY)"); pos != std::wstring::npos; pos = s.find(L";;;SY)", pos + 1)) ++sy;
        if (aces == 0 || aces != sy) std::fprintf(stderr, "ACL readback: %s\n", Utf8FromWide(s).c_str());
        CHECK(aces >= 1);
        CHECK_EQ(aces, sy);
        LocalFree(text);
    } else {
        CHECK(false);
    }
    if (sd) LocalFree(sd);

    // Enforcement, not just readback: this (non-SYSTEM) process cannot create files in the locked
    // directory. The owner only holds READ_CONTROL/WRITE_DAC implicitly, never FILE_ADD_FILE.
    const std::wstring probe = root + L"\\probe.txt";
    HANDLE h = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        std::fprintf(stderr, "note: process can write into the SYSTEM-only directory (elevated/backup privilege?)\n");
    }
    CHECK(h == INVALID_HANDLE_VALUE);
    UnlockAndRemove(root);
}

void TestPurge()
{
    const std::wstring root = NewTempRoot("purge");
    std::string err;
    // 'old' and 'new' are closed sessions; 'live' stays open and must be skipped.
    std::unique_ptr<Store> live;
    for (const char* name : {"old", "new", "live"}) {
        auto s = Store::Create(root + L"\\" + Wide(name), TestOpts(), &err);
        CHECK(s != nullptr);
        if (!s) continue;
        s->Flush();
        if (std::string(name) == "live") {
            live = std::move(s);
        } else {
            CHECK(s->Close(&err));
        }
    }
    // Make 'old' and 'live' look 30 days old.
    FILETIME old_ft{};
    SYSTEMTIME now{};
    GetSystemTime(&now);
    ULARGE_INTEGER ui{};
    FILETIME now_ft{};
    SystemTimeToFileTime(&now, &now_ft);
    ui.LowPart = now_ft.dwLowDateTime;
    ui.HighPart = now_ft.dwHighDateTime;
    ui.QuadPart -= 30ull * 86400ull * 10000000ull;
    old_ft.dwLowDateTime = ui.LowPart;
    old_ft.dwHighDateTime = ui.HighPart;
    for (const char* name : {"old", "live"}) {
        const std::wstring db = root + L"\\" + Wide(name) + L"\\trace.db";
        HANDLE h = CreateFileW(db.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            CHECK(SetFileTime(h, nullptr, nullptr, &old_ft));
            CloseHandle(h);
        }
    }
    const PurgeResult pr = Store::Purge(root, 7);
    CHECK_EQ(pr.sessions_removed, uint64_t{1});
    CHECK_EQ(pr.sessions_skipped_active, uint64_t{1});
    CHECK(!fs::exists(root + L"\\old"));
    CHECK(fs::exists(root + L"\\new\\trace.db"));
    CHECK(fs::exists(root + L"\\live\\trace.db"));
    CHECK_EQ(pr.errors, uint64_t{0});

    CHECK(live->Close(&err));
    live.reset();
    UnlockAndRemove(root);
}

// --------------------------------------------------------- crash recovery ----

// Child mode: writes events and flushes every 500 until the parent terminates it.
int CrashChild(const std::wstring& dir)
{
    std::string err;
    StoreOptions o = TestOpts();
    o.batch_rows = 300;
    o.batch_ms = 10;
    auto s = Store::Create(dir, o, &err);
    if (!s) return 2;
    ProcessRow p;
    p.pid = 4242;
    p.create_time = 1;
    p.image = "C:\\crash\\child.exe";
    p.start_seq = 1;
    p.reason = "root";
    s->UpsertProcess(p);
    for (uint64_t seq = 1;; ++seq) {
        EventRow e = MakeEvent(4242, 1, TraceClass::kFile, ops::kFileWrite, 0,
                               "C:\\crash\\f" + std::to_string(seq % 97) + ".dat");
        e.seq = seq;
        e.time_100ns = static_cast<int64_t>(seq) * 100;
        s->Enqueue(std::move(e));
        if (seq % 500 == 0) s->Flush();
    }
}

uint64_t ScalarU64(sqlite3* db, const char* sql)
{
    sqlite3_stmt* st = nullptr;
    uint64_t v = 0;
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        v = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);
    return v;
}

void TestCrashRecovery(const std::wstring& self)
{
    const std::wstring root = NewTempRoot("crash");
    const std::wstring dir = root + L"\\s1";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + self + L"\" --crash-child \"" + dir + L"\"";
    const BOOL started = CreateProcessW(self.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                                        nullptr, nullptr, &si, &pi);
    CHECK(started);
    if (!started) {
        UnlockAndRemove(root);
        return;
    }

    // Wait until a few thousand events are committed, then hard-kill mid-stream.
    uint64_t rows = 0;
    for (int i = 0; i < 600 && rows < 3000; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        Reader r;
        std::string err;
        if (Reader::OpenDir(dir, &r, &err)) rows = ScalarU64(r.db(), "SELECT COUNT(*) FROM events");
    }
    CHECK(rows >= 3000);
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    TerminateProcess(pi.hProcess, 9);
    WaitForSingleObject(pi.hProcess, 15000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Recovery: integrity holds, the committed rows are a contiguous prefix, state is 'interrupted'.
    uint64_t committed = 0;
    {
        Reader r;
        std::string err;
        CHECK(Reader::OpenDir(dir, &r, &err));
        sqlite3_stmt* st = nullptr;
        std::string integrity;
        if (sqlite3_prepare_v2(r.db(), "PRAGMA integrity_check", -1, &st, nullptr) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW) {
            integrity = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        }
        sqlite3_finalize(st);
        CHECK_EQ(integrity, std::string("ok"));
        committed = ScalarU64(r.db(), "SELECT COUNT(*) FROM events");
        const uint64_t max_seq = ScalarU64(r.db(), "SELECT MAX(seq) FROM events");
        CHECK(committed >= 3000);
        // seq is the primary key and starts at 1, so count == max(seq) means 1..max is contiguous.
        CHECK_EQ(committed, max_seq);
        CHECK_EQ(ScalarU64(r.db(), "SELECT COUNT(*) FROM processes WHERE pid = 4242"), uint64_t{1});
    }

    // The session reopens for writing and continues the sequence.
    std::string open_err;
    auto s = Store::Open(dir, TestOpts(), &open_err);
    CHECK(s != nullptr);
    if (s) {
        CHECK(s->Stats().state == StoreState::kInterrupted);
        for (uint64_t i = committed + 1; i <= committed + 100; ++i) {
            EventRow e = MakeEvent(4242, 1, TraceClass::kFile, ops::kFileWrite, 0, "C:\\crash\\after.dat");
            e.seq = i;
            s->Enqueue(std::move(e));
        }
        s->Flush();
        CHECK(s->Close(nullptr));
    }
    Reader r2;
    std::string err2;
    CHECK(Reader::OpenDir(dir, &r2, &err2));
    CHECK_EQ(ScalarU64(r2.db(), "SELECT COUNT(*) FROM events"), committed + 100);
    // 'interrupted' is sticky: a clean close after a crash must not report a complete session.
    CHECK_EQ(ScalarU64(r2.db(), "SELECT COUNT(*) FROM meta WHERE k='state' AND v='interrupted'"), uint64_t{1});
    const QueryResult after = Query(r2, Req("full", 5));
    CHECK_EQ(after.coverage, std::string("partial"));
    r2.Close();
    UnlockAndRemove(root);
}

// ------------------------------------------------------------- performance ----

double Ms(std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b)
{
    return std::chrono::duration<double, std::milli>(b - a).count();
}

uint64_t EnvU64(const char* name, uint64_t fallback)
{
    char buf[32] = {};
    const DWORD n = GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    if (n == 0 || n >= sizeof(buf)) return fallback;
    return std::strtoull(buf, nullptr, 10);
}

void RunPerf()
{
    // Overrides for experiments: PRY_PERF_EVENTS, PRY_PERF_CACHE_KIB, PRY_PERF_WAL_PAGES.
    const uint64_t kEvents = EnvU64("PRY_PERF_EVENTS", 5000000);
    constexpr size_t kPoolPaths = 200000;
    constexpr int kProcs = 300;
    const std::wstring root = NewTempRoot("perf");
    const std::wstring dir = root + L"\\s1";

    StoreOptions o = TestOpts();
    o.max_events = kEvents + 1000;
    o.max_bytes = 16ull << 30;
    o.queue_capacity = size_t{1} << 20;
    o.batch_rows = 5000;
    o.batch_ms = 100;
    o.cache_kib = static_cast<uint32_t>(EnvU64("PRY_PERF_CACHE_KIB", o.cache_kib));
    o.wal_autocheckpoint_pages = static_cast<uint32_t>(EnvU64("PRY_PERF_WAL_PAGES", o.wal_autocheckpoint_pages));
    std::printf("perf: events=%llu cache_kib=%u wal_autocheckpoint_pages=%u batch_rows=%u\n",
                static_cast<unsigned long long>(kEvents), o.cache_kib, o.wal_autocheckpoint_pages, o.batch_rows);
    std::string err;
    auto s = Store::Create(dir, o, &err);
    CHECK(s != nullptr);
    if (!s) return;

    for (int i = 0; i < kProcs; ++i) {
        ProcessRow p;
        p.pid = 1000 + static_cast<uint32_t>(i);
        p.create_time = 1000000 + static_cast<uint64_t>(i);
        p.parent_pid = 4;
        p.parent_create_time = 50;
        p.image = "C:\\Program Files\\Vendor" + std::to_string(i % 17) + "\\App\\app" + std::to_string(i) + ".exe";
        p.cmdline = "app" + std::to_string(i) + ".exe --service --profile=" + std::to_string(i);
        p.start_seq = 1;
        p.reason = "root";
        s->UpsertProcess(p);
    }

    // Realistic NT-normalised paths, ~90-130 bytes, 200k distinct.
    const char* vendors[] = {"Microsoft", "Google", "Mozilla", "Adobe", "Vendor42", "Contoso", "Fabrikam", "Acme"};
    std::vector<std::string> pool;
    pool.reserve(kPoolPaths);
    for (size_t i = 0; i < kPoolPaths; ++i) {
        char buf[256];
        std::snprintf(buf, sizeof(buf), "C:\\Users\\user%03zu\\AppData\\Local\\%s\\Cache\\Data\\%08zx\\f_%06zu.dat",
                      i % 251, vendors[i % 8], (i * 2654435761u) & 0xFFFFFFFFu, i);
        pool.emplace_back(buf);
    }
    std::vector<std::string> dlls;
    for (size_t i = 0; i < 500; ++i) dlls.push_back("C:\\Windows\\System32\\lib" + std::to_string(i) + ".dll");

    uint64_t rng = 0x9E3779B97F4A7C15ull;
    auto next = [&rng]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };

    std::printf("perf: inserting %llu events...\n", static_cast<unsigned long long>(kEvents));
    std::fflush(stdout);
    const auto t_insert0 = std::chrono::steady_clock::now();
    int64_t ts = 130000000000000000LL;
    uint64_t refused = 0;
    // Bursty like a real trace: a process tends to repeat its last pid (so collapse runs
    // form), and a read often hits the same file it just read.
    uint32_t last_pid = 1000;
    std::string last_read = pool[0];
    for (uint64_t seq = 1; seq <= kEvents; ++seq) {
        const uint64_t roll = next() % 1000;
        const uint32_t pid = (next() % 10 < 9) ? last_pid : 1000 + static_cast<uint32_t>(next() % kProcs);
        last_pid = pid;
        const uint64_t ct = 1000000 + (pid - 1000);
        EventRow e;
        e.proc = ProcKey{pid, ct};
        e.tid = pid + 1;
        if (roll < 400) {
            e.cls = TraceClass::kFile; e.op = ops::kFileRead;
            if (next() % 10 < 4) last_read = pool[next() % kPoolPaths];
            e.path = last_read;
        } else if (roll < 550) {
            e.cls = TraceClass::kFile; e.op = ops::kFileQueryInfo; e.path = pool[next() % kPoolPaths];
        } else if (roll < 650) {
            e.cls = TraceClass::kFile; e.op = ops::kFileWrite; e.path = pool[next() % kPoolPaths];
        } else if (roll < 665) {
            e.cls = TraceClass::kFile; e.op = ops::kFileCreate; e.path = pool[next() % kPoolPaths];
        } else if (roll < 680) {
            e.cls = TraceClass::kFile; e.op = ops::kFileRead; e.status = kDenied; e.path = pool[next() % kPoolPaths];
        } else if (roll < 760) {
            e.cls = TraceClass::kHandle; e.op = ops::kHandleProcess;
        } else if (roll < 810) {
            e.cls = TraceClass::kReg; e.op = ops::kRegQueryValue;
            e.path = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Key" + std::to_string(next() % 5000);
        } else if (roll < 860) {
            e.cls = TraceClass::kImage; e.op = ops::kImageLoad; e.path = dlls[next() % 500];
        } else if (roll < 880) {
            e.cls = TraceClass::kReg; e.op = ops::kRegSetValue;
            e.path = (roll % 2) ? "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\svc" + std::to_string(roll)
                                : "HKLM\\SOFTWARE\\Vendor\\Other\\" + std::to_string(roll);
        } else if (roll < 900) {
            e.cls = TraceClass::kThread; e.op = ops::kThreadCreate; e.flags = (roll % 10 == 0) ? kRecRemote : 0;
        } else if (roll < 910) {
            e.cls = TraceClass::kProc; e.op = ops::kProcCreate;
        } else if (roll < 915) {
            e.cls = TraceClass::kProc; e.op = ops::kProcExit;
        } else {
            e.cls = TraceClass::kFile; e.op = ops::kFileRead; e.path = pool[next() % kPoolPaths];
        }
        e.seq = seq;
        e.time_100ns = ts;
        ts += 1 + static_cast<int64_t>(next() % 40);
        // Harness-side backpressure only: keep the queue below 80% of capacity.
        if ((seq & 1023) == 0) {
            while (s->Stats().events_queued > (o.queue_capacity * 8) / 10) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        if (!s->Enqueue(std::move(e))) ++refused;
    }
    s->Flush();
    const auto t_insert1 = std::chrono::steady_clock::now();
    const StoreStats st = s->Stats();
    CHECK_EQ(refused, uint64_t{0});
    CHECK_EQ(st.events_stored, kEvents);
    CHECK_EQ(st.write_errors, uint64_t{0});
    CHECK_EQ(st.duplicate_seq, uint64_t{0});
    const double insert_s = Ms(t_insert0, t_insert1) / 1000.0;
    std::printf("perf: insert %.1f s, %.0f rows/s, commits=%llu\n", insert_s, kEvents / insert_s,
                static_cast<unsigned long long>(st.commits));

    const auto t_close0 = std::chrono::steady_clock::now();
    CHECK(s->Close(&err));
    s.reset();
    const double close_ms = Ms(t_close0, std::chrono::steady_clock::now());
    uint64_t db_bytes = 0;
    {
        std::error_code ec;
        const auto sz = fs::file_size(dir + L"\\trace.db", ec);
        if (!ec) db_bytes = static_cast<uint64_t>(sz);
    }
    std::printf("perf: close (checkpoint) %.0f ms; trace.db %.1f MiB (%.0f bytes/event)\n", close_ms,
                db_bytes / 1048576.0, static_cast<double>(db_bytes) / kEvents);

    Reader r;
    CHECK(Reader::OpenDir(dir, &r, &err));
    auto timed = [&](const char* name, auto&& fn) {
        const auto t0 = std::chrono::steady_clock::now();
        auto result = fn();
        const double ms = Ms(t0, std::chrono::steady_clock::now());
        std::printf("perf: %-34s %8.0f ms\n", name, ms);
        std::fflush(stdout);
        CHECK(ms < 5000.0);
        return result;
    };

    const QueryResult overview = timed("query overview limit=50", [&] { return Query(r, Req("overview", 50)); });
    CHECK(overview.ok);
    CHECK(overview.rows.size() <= 50);
    CHECK_EQ(overview.total_matching, kEvents);
    CHECK_EQ(overview.output_total + SumSuppressed(overview), overview.total_matching);
    std::printf("perf:   overview: shown=%llu output_total=%llu collapsed=%llu suppressed=%llu\n",
                static_cast<unsigned long long>(overview.shown),
                static_cast<unsigned long long>(overview.output_total),
                static_cast<unsigned long long>(overview.collapsed),
                static_cast<unsigned long long>(SumSuppressed(overview)));

    const QueryResult full = timed("query full limit=50", [&] { return Query(r, Req("full", 50)); });
    CHECK(full.ok && full.rows.size() <= 50 && full.output_total == kEvents);

    SummaryRequest sreq;
    sreq.top_n = 20;
    const SummaryResult summary = timed("summary top_n=20", [&] { return Summary(r, sreq); });
    CHECK(summary.ok && summary.total_events == kEvents);

    TimelineRequest treq;
    const TimelineResult timeline = timed("timeline auto", [&] { return Timeline(r, treq); });
    CHECK(timeline.ok && timeline.total_events == kEvents && timeline.buckets.size() <= 120);
    std::printf("perf:   timeline: %zu buckets of %u ms\n", timeline.buckets.size(), timeline.bucket_ms);

    FindRequest freq;
    freq.needle = "CurrentVersion";
    const QueryResult found = timed("find substring (full)", [&] { return Find(r, freq); });
    CHECK(found.ok && found.rows.size() <= 50);
    std::printf("perf:   find matched %llu events\n", static_cast<unsigned long long>(found.total_matching));

    QueryRequest cq = Req("overview", 50);
    cq.filter.classes = {"file"};
    cq.filter.ops = {"read"};
    cq.filter.path_globs = {"*\\Cache\\Data\\*"};
    const QueryResult selective = timed("query overview file.read glob", [&] { return Query(r, cq); });
    CHECK(selective.ok);

    const EventResult ev = timed("event(seq)", [&] { return Event(r, kEvents / 2); });
    CHECK(ev.found);

    const TreeResult tree = timed("tree (all roots)", [&] { return Tree(r, TreeRequest{}); });
    CHECK(tree.ok && tree.total_processes >= static_cast<uint64_t>(kProcs));
    r.Close();
    std::printf("perf: done; removing %s\n", "session directory");
    std::fflush(stdout);
    UnlockAndRemove(root);
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
    if (argc >= 3 && std::wstring(argv[1]) == L"--crash-child") return CrashChild(argv[2]);
    const bool perf = argc >= 2 && std::wstring(argv[1]) == L"--perf";

    TestOpsAndStatus();
    TestGlobAndLike();
    TestGlobRandomAgainstReference();
    TestPathNorm();
    TestProfileJson();
    TestSchemaCreateReopen();
    TestBatchRoundTrip();
    TestFilters();
    TestInjectionStrings();
    TestCursorPaging();
    TestBuiltinProfilesResolveOps();
    TestOpsMatchAbiHeader();
    TestProfileSemantics();
    TestBuiltinProfiles();
    TestSummaryTimelineTree();
    TestCustomProfiles();
    TestCaps();
    TestByteCap();
    TestQueueFullDrops();
    TestAcl();
    TestPurge();

    wchar_t self[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    TestCrashRecovery(self);

    if (perf) RunPerf();

    std::printf("pry_trace_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
