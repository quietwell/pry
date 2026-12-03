// agent/tests/trace_syscall_tests.cpp — proc_trace M7: the syscall tier (hal_etw source), agent side.
//
// Driver-free and ETW-free: the driver is FakeTraceDriver (syscall knobs), the system logger is
// FakeEtwSystemLogger, and the target's ntdll / win32u are synthetic PE images built here. Covers the
// policy compiler and presets, the SSN map (PE stub scan, validation, cache), the ETW trigger's ownership
// and refusals, the source manager's arm / disarm / refusal sequence, the SYSCALL decoder (with a fuzz
// run), and the session manager's start, stop, lease expiry, orphan cleanup and class gating.
//
// Run: pry_trace_syscall_tests (ctest).

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_query.hpp"
#include "src/trace/trace_session_mgr.hpp"
#include "src/trace/trace_store.hpp"
#include "src/trace/trace_syscall.hpp"
#include "src/trace/trace_syscall_etw.hpp"
#include "src/trace/trace_syscall_source.hpp"
#include "src/trace/trace_syscall_ssnmap.hpp"

#include "trace_fake_driver.hpp"
#include "pry_comm_limits.h"

// The agent's STATS buffer must hold the driver's reply struct (a 256-byte buffer made every STATS call fail on
// the ABI 19 driver, and the agent then reported the classes as unavailable).
static_assert(pry::kTraceStatsReplyBytes >= sizeof(PRY_TRACE_STATS_OUT),
              "TRACE_STATS reply buffer is smaller than PRY_TRACE_STATS_OUT");

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
namespace tr = pry::trace;
using pry::trace::fake::FakeTraceDriver;
using pry::trace::fake::SyscallPayloadBytes;
using pry::trace::fake::SyscallTlv;
using pry::trace::fake::U32Bytes;
using pry::trace::fake::U64Bytes;
using pry::trace::fake::WideTlvBytes;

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
    std::wstring root = std::wstring(buf) + L"pry_trace_syscall_tests\\" + Wide(tag) + L"_" +
                        std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(++counter);
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    return root;
}

void RemoveTree(const std::wstring& root)
{
    std::error_code ec;
    fs::remove_all(root, ec);
}

// ---------------------------------------------------------------- fake ETW ----

// Models the system-logger calls: a set of running logger names, one-shot failures, the PMC list.
class FakeEtwSystemLogger final : public tr::IEtwSystemLogger {
public:
    std::set<std::wstring> running;
    int start_calls = 0;
    int stop_calls = 0;
    bool pmc_listed = true;
    int pmc_fail_step = 0;        // 2 or 3: the start fails at that step and the logger is left running
    bool collide_once = false;    // the next Start finds a logger of the same name (ERROR_ALREADY_EXISTS)
    uint32_t last_pmc = 0;
    uint32_t last_event = 0;

    StartResult Start(const std::wstring& name, uint32_t pmc_source, uint32_t event_type) override
    {
        ++start_calls;
        last_pmc = pmc_source;
        last_event = event_type;
        StartResult r;
        if (collide_once) {
            collide_once = false;
            running.insert(name);
            r.error = 183;   // ERROR_ALREADY_EXISTS
            r.step = 1;
            return r;
        }
        running.insert(name);
        if (pmc_fail_step != 0) {
            r.error = 5;     // ERROR_ACCESS_DENIED: the PMC configuration is held by someone else
            r.step = pmc_fail_step;
            return r;
        }
        return r;
    }
    uint32_t Stop(const std::wstring& name) override
    {
        ++stop_calls;
        running.erase(name);
        return 0;
    }
    std::vector<std::wstring> RunningPryLoggers() override { return std::vector<std::wstring>(running.begin(), running.end()); }
    bool pmc_query_fail = false;  // the source list cannot be read (TraceQueryInformation fails)
    bool PmcSourceListed(uint32_t source, std::string* err) override
    {
        if (pmc_query_fail) {
            if (err) *err = "TraceQueryInformation error 5 (fake)";
            return false;
        }
        return pmc_listed && source == 19;
    }
    bool Has(const wchar_t* name) const { return running.count(name) != 0; }
};

// ------------------------------------------------------ synthetic PE images ----

struct Exp {
    std::string name;
    uint32_t ssn = 0;
    int kind = 0;    // 0 syscall stub, 1 forwarder (RVA inside the export directory), 2 ordinary code
};

// A PE32+ image with one section that maps RVA 0x1000 to file 0x400, and the given exports.
std::vector<uint8_t> BuildPe(const std::vector<Exp>& exps, uint16_t magic = 0x20B)
{
    std::vector<uint8_t> img(0x1400, 0);
    auto w16 = [&img](size_t off, uint16_t v) { std::memcpy(&img[off], &v, 2); };
    auto w32 = [&img](size_t off, uint32_t v) { std::memcpy(&img[off], &v, 4); };
    img[0] = 'M';
    img[1] = 'Z';
    w32(0x3C, 0x40);
    img[0x40] = 'P';
    img[0x41] = 'E';
    w16(0x44 + 2, 1);        // NumberOfSections
    w16(0x44 + 16, 0xF0);    // SizeOfOptionalHeader
    w16(0x58, magic);
    w32(0x58 + 108, 16);     // NumberOfRvaAndSizes
    w32(0x58 + 112, 0x1000); // export directory RVA
    w32(0x58 + 116, 0x200);  // export directory size
    const size_t sh = 0x148;
    std::memcpy(&img[sh], ".edata\0\0", 8);
    w32(sh + 8, 0x1000);     // VirtualSize
    w32(sh + 12, 0x1000);    // VirtualAddress
    w32(sh + 16, 0x1000);    // SizeOfRawData
    w32(sh + 20, 0x400);     // PointerToRawData
    // RVA -> file offset for this layout: file = rva - 0xC00.
    const size_t ed = 0x400;
    const uint32_t n = static_cast<uint32_t>(exps.size());
    w32(ed + 16, 1);
    w32(ed + 20, n);
    w32(ed + 24, n);
    w32(ed + 28, 0x1100);
    w32(ed + 32, 0x1200);
    w32(ed + 36, 0x1300);
    for (uint32_t i = 0; i < n; ++i) {
        const Exp& e = exps[i];
        const uint32_t name_rva = 0x1400 + 0x40 * i;
        std::memcpy(&img[name_rva - 0xC00], e.name.c_str(), e.name.size() + 1);
        w32(0x1200 - 0xC00 + 4 * i, name_rva);
        w16(0x1300 - 0xC00 + 2 * i, static_cast<uint16_t>(i));
        uint32_t code_rva = 0x1800 + 0x20 * i;
        if (e.kind == 1) code_rva = 0x1010;     // forwarder: inside the export directory
        w32(0x1100 - 0xC00 + 4 * i, code_rva);
        if (e.kind == 0) {
            const size_t c = code_rva - 0xC00;
            const uint8_t stub[] = {0x4C, 0x8B, 0xD1, 0xB8};
            std::memcpy(&img[c], stub, 4);
            w32(c + 4, e.ssn);
            img[c + 8] = 0x0F;
            img[c + 9] = 0x05;
            img[c + 10] = 0xC3;
        } else if (e.kind == 2) {
            const size_t c = code_rva - 0xC00;
            const uint8_t body[] = {0x48, 0x83, 0xEC, 0x28, 0xC3};
            std::memcpy(&img[c], body, sizeof(body));
        }
    }
    return img;
}

// Synthetic ntdll (nt SSNs 0..3) and win32u (win32k SSNs 0x1000..0x1001) that satisfy the probes.
std::vector<Exp> NtdllExports()
{
    return {
        {"NtCreateFile", 0, 0},
        {"ZwCreateFile", 0, 0},
        {"NtMapViewOfSection", 1, 0},
        {"NtCreateThreadEx", 2, 0},
        {"NtAllocateVirtualMemory", 3, 0},
        {"NtCreateMutant", 4, 0},
        {"NtQueryInformationProcess", 5, 0},
        {"NtGetCurrentProcessorNumber", 6, 0},
        {"NtCreateFileForwarded", 0, 1},
        {"NtNotAStub", 0, 2},
        {"LdrLoadDll", 0, 2},
    };
}
std::vector<Exp> Win32uExports()
{
    return {
        {"NtUserCreateWindowEx", 0x1000, 0},
        {"NtUserGetForegroundWindow", 0x1001, 0},
    };
}

// The driver table facts that match the synthetic images above.
void UseMatchingTable(FakeTraceDriver& fake)
{
    fake.syscall_nt_count = 7;
    fake.syscall_w32_count = 2;
    // nargs = 4 + bytes/4: NtCreateFile 11, NtMapViewOfSection 10, NtCreateThreadEx 11, NtAllocateVirtualMemory 4,
    // NtCreateMutant 4, NtQueryInformationProcess 5 (bytes 4), NtGetCurrentProcessorNumber 4.
    fake.syscall_nt_arg_bytes = {28, 24, 28, 0, 0, 4, 0};
    // NtUserCreateWindowEx 17, NtUserGetForegroundWindow 4.
    fake.syscall_w32_arg_bytes = {52, 0};
}

// ------------------------------------------------------------ policy and names ----

void TestPresetAndRefusalNames()
{
    CHECK_EQ(std::string(tr::SyscallPresetName(tr::SyscallPreset::kInjection)), std::string("injection"));
    CHECK(tr::SyscallPresetFromName("STANDARD") == tr::SyscallPreset::kStandard);
    CHECK(tr::SyscallPresetFromName("all") == tr::SyscallPreset::kAll);
    CHECK(!tr::SyscallPresetFromName("everything").has_value());

    for (tr::SyscallRefuse r : {tr::SyscallRefuse::kVbsHvciOn, tr::SyscallRefuse::kKernelDebugger,
                                tr::SyscallRefuse::kBuildNotAllowlisted, tr::SyscallRefuse::kCalibrationFailed,
                                tr::SyscallRefuse::kLoggerOrPmcBusy, tr::SyscallRefuse::kCostNotAccepted,
                                tr::SyscallRefuse::kHalEtwDisabled, tr::SyscallRefuse::kPmcSourceMissing,
                                tr::SyscallRefuse::kStuck}) {
        const auto back = tr::SyscallRefuseFromKind(tr::SyscallRefuseKind(r));
        CHECK(back.has_value());
        CHECK(back && *back == r);
        CHECK(!tr::SyscallRefuseHint(r).empty());
    }
    CHECK(std::string(tr::SyscallRefuseKind(tr::SyscallRefuse::kVbsHvciOn)) == "vbs_hvci_on");
    CHECK(std::string(tr::SyscallRefuseKind(tr::SyscallRefuse::kLoggerOrPmcBusy)) == "logger_or_pmc_busy");
    CHECK(!tr::SyscallRefuseFromKind("no_such_reason").has_value());
}

void TestCategoriesAndObjectOps()
{
    CHECK(tr::SyscallCategoryOf("NtAllocateVirtualMemory") == tr::SyscallCategory::kMemory);
    CHECK(tr::SyscallCategoryOf("NtCreateFile") == tr::SyscallCategory::kFile);
    CHECK(tr::SyscallCategoryOf("NtYieldExecution") == tr::SyscallCategory::kWaitNoise);
    CHECK(tr::SyscallCategoryOf("NtDuplicateObject") == tr::SyscallCategory::kHandleDup);
    CHECK(tr::SyscallCategoryOf("NtSomethingNew") == tr::SyscallCategory::kOther);
    CHECK(tr::SyscallCategoryOf("ntallocatevirtualmemory") == tr::SyscallCategory::kMemory);   // case-insensitive

    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtCreateMutant")), 1);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtCreateSection")), 2);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtCreateNamedPipeFile")), 3);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtAlpcCreatePort")), 4);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtDuplicateToken")), 5);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtCreateJobObject")), 6);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectOp("NtReadFile")), 0);
}

std::vector<tr::SsnEntry> SampleTable()
{
    // nt 0..3 and win32k 0x1000..0x1001, with argument counts.
    std::vector<tr::SsnEntry> t;
    t.push_back({0, "NtCreateFile", 11});
    t.push_back({1, "NtMapViewOfSection", 10});
    t.push_back({2, "NtCreateThreadEx", 11});
    t.push_back({3, "NtAllocateVirtualMemory", 4});
    t.push_back({0x1000, "NtUserCreateWindowEx", 17});
    t.push_back({0x1001, "NtYieldExecution", 4});   // deliberately a wait name
    t.push_back({0x1002, "", 4});                  // unnamed
    t.push_back({4, "NtCreateMutant", 4});
    return t;
}

const tr::SyscallSsnRule* RuleOf(const tr::SyscallPolicy& p, uint32_t ssn)
{
    for (const auto& r : p.rules) {
        if (r.ssn == ssn) return &r;
    }
    return nullptr;
}

void TestPolicyPresets()
{
    const auto table = SampleTable();

    // standard, no informers: file and registry syscalls are stored, object and memory stored, noise counted.
    auto std_pol = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kStandard, false, false, false, {});
    CHECK(RuleOf(std_pol, 0)->store);                       // NtCreateFile (file class off: stored)
    CHECK(RuleOf(std_pol, 3)->store);                       // NtAllocateVirtualMemory
    CHECK(RuleOf(std_pol, 2)->store);                       // NtCreateThreadEx
    CHECK(!RuleOf(std_pol, 0x1001)->store);                 // NtYieldExecution: wait noise, count only
    CHECK(!RuleOf(std_pol, 0x1002)->store);                 // unnamed: count only
    CHECK(RuleOf(std_pol, 4)->store);                       // NtCreateMutant: object class
    CHECK_EQ(static_cast<int>(RuleOf(std_pol, 4)->object_op), 1);
    CHECK_EQ(std_pol.rules.size(), table.size());
    CHECK_EQ(std_pol.store_count + std_pol.count_only_count, static_cast<uint32_t>(table.size()));

    // standard with the FILE informer on: file syscalls become count-only.
    auto std_file = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kStandard, true, false, false, {});
    CHECK(!RuleOf(std_file, 0)->store);
    CHECK(RuleOf(std_file, 3)->store);

    // injection: memory, process, thread, section, handle dup. Object creation is count-only, but its
    // object op and decode plan are still produced.
    auto inj = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kInjection, false, false, false, {});
    CHECK(RuleOf(inj, 3)->store);
    CHECK(!RuleOf(inj, 0)->store);
    CHECK(!RuleOf(inj, 4)->store);
    CHECK_EQ(static_cast<int>(RuleOf(inj, 4)->object_op), 1);
    CHECK_EQ(static_cast<int>(RuleOf(inj, 4)->decode_kind), static_cast<int>(tr::kDkOaA3));
    CHECK_EQ(static_cast<int>(RuleOf(inj, 4)->policy), static_cast<int>(tr::kSyscallPolicyCount));

    auto obj_on = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kStandard, false, false, true, {});
    CHECK_EQ(static_cast<int>(RuleOf(obj_on, 4)->policy), static_cast<int>(tr::kSyscallPolicyObject));
    CHECK_EQ(static_cast<int>(RuleOf(obj_on, 0)->policy), static_cast<int>(tr::kSyscallPolicyStore));

    // all: every named syscall is stored, the unnamed one is not.
    auto all = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kAll, true, true, false, {});
    CHECK(RuleOf(all, 0)->store);
    CHECK(RuleOf(all, 0x1001)->store);
    CHECK(!RuleOf(all, 0x1002)->store);

    // custom: only the listed names, matched case-insensitively; unknown names are reported.
    auto cust = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kCustom, false, false, false,
                                         {"ntcreatefile", "NtUserCreateWindowEx"});
    CHECK(RuleOf(cust, 0)->store);
    CHECK(RuleOf(cust, 0x1000)->store);
    CHECK(!RuleOf(cust, 3)->store);
    CHECK_EQ(cust.store_count, 2u);
    auto bad = tr::CompileSyscallPolicy(table, tr::SyscallPreset::kCustom, false, false, false, {"NtNoSuchCall"});
    CHECK_EQ(bad.unknown_names.size(), 1u);
    CHECK_EQ(bad.unknown_names[0], std::string("NtNoSuchCall"));
}

void TestDecodeKinds()
{
    // The driver reads the arguments of the kind (PRY_SYS_DK_*); the agent names the kind per syscall.
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtAllocateVirtualMemory")), static_cast<int>(tr::kDkVmAlloc));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtProtectVirtualMemory")), static_cast<int>(tr::kDkVmProtect));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtMapViewOfSection")), static_cast<int>(tr::kDkMapView));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtCreateThreadEx")), static_cast<int>(tr::kDkCreateThread));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtQueueApcThread")), static_cast<int>(tr::kDkApc));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtDuplicateObject")), static_cast<int>(tr::kDkDup));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("ntsetcontextthread")), static_cast<int>(tr::kDkThreadCtx));
    CHECK_EQ(static_cast<int>(tr::SyscallDecodeKindOf("NtReadFile")), static_cast<int>(tr::kDkNone));
    CHECK_EQ(static_cast<int>(tr::SyscallObjectVerbOf("NtCreateMutant")), 1);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectVerbOf("NtOpenMutant")), 2);
    CHECK_EQ(static_cast<int>(tr::SyscallObjectVerbOf("NtReadFile")), 0);
}

void TestBuildAllowlist()
{
    const auto allow = tr::DefaultSyscallBuildAllowlist();
    CHECK(tr::SyscallBuildAllowed(26200, 9457, allow));
    CHECK(!tr::SyscallBuildAllowed(26200, 9458, allow));
    CHECK(!tr::SyscallBuildAllowed(22631, 9457, allow));
    CHECK_EQ(tr::SyscallBuildKey(26200, 9457), std::string("26200.9457"));
}

void TestSyscallNameTable()
{
    std::map<uint32_t, std::string> names = {{0, "NtCreateFile"}, {0x1000, "NtUserCreateWindowEx"}};
    tr::SetSyscallNames(names);
    CHECK_EQ(tr::SyscallNameFor(0), std::string("NtCreateFile"));
    CHECK_EQ(tr::SyscallNameFor(0x1000), std::string("NtUserCreateWindowEx"));
    CHECK_EQ(tr::SyscallNameFor(0x77), std::string("ssn_0x77"));
    tr::ClearSyscallNames();
    CHECK_EQ(tr::SyscallNameFor(0), std::string("ssn_0x0"));
}

// ------------------------------------------------------------------ SSN map ----

void TestStubScan()
{
    const auto img = BuildPe(NtdllExports());
    std::vector<tr::SsnStub> stubs;
    std::string err;
    CHECK(tr::ScanSyscallStubs(img.data(), img.size(), &stubs, &err));
    std::map<std::string, uint32_t> by_name;
    for (const auto& s : stubs) by_name[s.name] = s.ssn;
    CHECK(by_name.count("NtCreateFile") == 1 && by_name["NtCreateFile"] == 0);
    CHECK(by_name.count("ZwCreateFile") == 1);                        // Zw names are returned too
    CHECK(by_name.count("NtAllocateVirtualMemory") == 1 && by_name["NtAllocateVirtualMemory"] == 3);
    CHECK(by_name.count("NtCreateFileForwarded") == 0);               // forwarder: skipped
    CHECK(by_name.count("NtNotAStub") == 0);                          // ordinary code: skipped
    CHECK(by_name.count("LdrLoadDll") == 0);                          // not Nt/Zw
}

void TestStubScanRejectsDamage()
{
    std::vector<tr::SsnStub> stubs;
    std::string err;
    std::vector<uint8_t> tiny(16, 0);
    CHECK(!tr::ScanSyscallStubs(tiny.data(), tiny.size(), &stubs, &err));

    auto not_mz = BuildPe(NtdllExports());
    not_mz[0] = 'X';
    CHECK(!tr::ScanSyscallStubs(not_mz.data(), not_mz.size(), &stubs, &err));

    auto bad_lfanew = BuildPe(NtdllExports());
    const uint32_t huge = 0x7FFFFFF0u;
    std::memcpy(&bad_lfanew[0x3C], &huge, 4);
    CHECK(!tr::ScanSyscallStubs(bad_lfanew.data(), bad_lfanew.size(), &stubs, &err));

    auto pe32 = BuildPe(NtdllExports(), 0x10B);
    CHECK(!tr::ScanSyscallStubs(pe32.data(), pe32.size(), &stubs, &err));

    auto truncated = BuildPe(NtdllExports());
    truncated.resize(0x500);   // the export tables are cut off
    CHECK(!tr::ScanSyscallStubs(truncated.data(), truncated.size(), &stubs, &err));
}

void TestMapValidation()
{
    std::vector<tr::SsnStub> nt, w32;
    std::string err;
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    tr::ScanSyscallStubs(nt_img.data(), nt_img.size(), &nt, &err);
    tr::ScanSyscallStubs(w_img.data(), w_img.size(), &w32, &err);

    tr::SsnMap map;
    map.build_key = "26200.9457";
    tr::AddSsnStubs(nt, &map);
    tr::AddSsnStubs(w32, &map);
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    fake.syscall_tables_loaded = true;    // the facts exist once LEARN has loaded the table (the driver's order)
    tr::SyscallSsnMapReply facts;
    fake.SyscallSsnMap(&facts, &err);
    facts.arg_unit = PRY_SYS_ARG_UNIT;    // before COMMIT the driver reports no unit: the agent pins it (FinishMap)
    tr::ApplyDriverFacts(facts, &map);
    const tr::SsnValidation ok = tr::ValidateSsnMap(map, tr::DefaultSsnProbes());
    CHECK(ok.ok);
    CHECK_EQ(ok.nt_coverage, 1.0);
    CHECK_EQ(ok.w32_coverage, 1.0);
    CHECK(ok.unnamed.empty());
    CHECK_EQ(tr::SsnTableOf(map).size(), size_t{9});

    // One unnamed nt SSN that no one needs: accepted (the rule allows 2), listed in the summary.
    tr::SsnMap short_nt = map;
    short_nt.names.erase(3);
    tr::ApplyDriverFacts(facts, &short_nt);
    const tr::SsnValidation one = tr::ValidateSsnMap(short_nt, tr::DefaultSsnProbes());
    CHECK(one.ok);
    CHECK(one.unnamed == (std::vector<uint32_t>{3}));
    CHECK(one.summary.find("nt coverage 6/7") != std::string::npos);
    CHECK(one.summary.find("unnamed: 0x3") != std::string::npos);
    // The same unnamed SSN, needed by the session (calibration or policy): refused, naming the SSN and the reason.
    const tr::SsnValidation needed =
        tr::ValidateSsnMap(short_nt, tr::DefaultSsnProbes(), {{3, "NtAllocateVirtualMemory, STORE rule"}});
    CHECK(!needed.ok);
    CHECK(needed.reason.find("unnamed SSN 0x3 is needed") != std::string::npos);
    CHECK(needed.reason.find("NtAllocateVirtualMemory, STORE rule") != std::string::npos);
    CHECK(needed.reason.find("nt coverage 6/7") != std::string::npos);
    // A required SSN that is named does not matter.
    CHECK(tr::ValidateSsnMap(short_nt, tr::DefaultSsnProbes(), {{5, "NtQueryInformationProcess"}}).ok);

    // Three unnamed nt SSNs: refused, with the counts and every unnamed SSN in the message.
    tr::SsnMap three = map;
    three.names.erase(3);
    three.names.erase(4);
    three.names.erase(6);
    tr::ApplyDriverFacts(facts, &three);
    const tr::SsnValidation too_many = tr::ValidateSsnMap(three, tr::DefaultSsnProbes());
    CHECK(!too_many.ok);
    CHECK(too_many.reason.find("nt coverage 4/7") != std::string::npos);
    CHECK(too_many.reason.find("3 unnamed") != std::string::npos);
    CHECK(too_many.reason.find("unnamed: 0x3, 0x4, 0x6") != std::string::npos);

    // win32k: one unnamed passes (here the probe SSN 0x1000 stays named), three do not.
    tr::SsnMap short_w = map;
    short_w.names.erase(0x1001);
    tr::ApplyDriverFacts(facts, &short_w);
    CHECK(tr::ValidateSsnMap(short_w, tr::DefaultSsnProbes()).ok);
    {
        // The measured shape of 26200.9457: 489 nt SSNs, 488 named (0x5a has no stub) = 99.795%, win32k all named.
        tr::SsnMap big;
        big.nt_count = 489;
        big.w32_count = 1499;
        for (uint32_t i = 0; i < big.nt_count; ++i) {
            if (i != 0x5a) big.names[i] = "NtCall" + std::to_string(i);
        }
        for (uint32_t i = 0; i < big.w32_count; ++i) big.names[0x1000 | i] = "NtUserCall" + std::to_string(i);
        const tr::SsnValidation real = tr::ValidateSsnMap(big, {});
        CHECK(real.ok);
        CHECK(real.unnamed == (std::vector<uint32_t>{0x5a}));
        CHECK(real.summary.find("nt coverage 488/489") != std::string::npos);
        CHECK(real.summary.find("win32k coverage 1499/1499") != std::string::npos);
        CHECK(real.summary.find("unnamed: 0x5a") != std::string::npos);
        const tr::SsnValidation need = tr::ValidateSsnMap(big, {}, {{0x5a, "NtX, STORE rule"}});
        CHECK(!need.ok);
        CHECK(need.reason.find("0x5a") != std::string::npos);
        // win32k thresholds: 2 unnamed pass, 3 refuse.
        tr::SsnMap w2 = big;
        w2.names.erase(0x1000 | 10);
        w2.names.erase(0x1000 | 11);
        CHECK(tr::ValidateSsnMap(w2, {}).ok);
        w2.names.erase(0x1000 | 12);
        const tr::SsnValidation w3 = tr::ValidateSsnMap(w2, {});
        CHECK(!w3.ok);
        CHECK(w3.reason.find("win32k coverage 1496/1499") != std::string::npos);
        CHECK(w3.reason.find("0x100a, 0x100b, 0x100c") != std::string::npos);
        // nt: 2 unnamed pass, 3 refuse.
        tr::SsnMap n2 = big;
        n2.names.erase(7);
        CHECK(tr::ValidateSsnMap(n2, {}).ok);
        n2.names.erase(8);
        CHECK(!tr::ValidateSsnMap(n2, {}).ok);
    }

    // Stub bytes of an SSN: found in the image (16 bytes from the prologue), or not found.
    {
        std::vector<uint8_t> bytes;
        CHECK(tr::FindStubBytes(nt_img.data(), nt_img.size(), 2, 16, &bytes));
        CHECK_EQ(bytes.size(), size_t{16});
        CHECK(bytes.size() == 16 && bytes[0] == 0x4C && bytes[1] == 0x8B && bytes[2] == 0xD1 && bytes[3] == 0xB8);
        CHECK(bytes.size() == 16 && bytes[4] == 2 && bytes[8] == 0x0F && bytes[9] == 0x05);
        CHECK(!tr::FindStubBytes(nt_img.data(), nt_img.size(), 0x5a, 16, &bytes));
        CHECK_EQ(tr::FormatSsnList({0x5a, 0x61}), std::string("0x5a, 0x61"));
        CHECK_EQ(tr::FormatSsnList({}), std::string("none"));
    }

    // A probe with the wrong argument count refuses the map (NtCreateThreadEx must be 11).
    FakeTraceDriver wrong;
    UseMatchingTable(wrong);
    wrong.syscall_tables_loaded = true;
    wrong.syscall_nt_arg_bytes[2] = 24;   // 10 args
    tr::SyscallSsnMapReply wrong_facts;
    wrong.SyscallSsnMap(&wrong_facts, &err);
    wrong_facts.arg_unit = PRY_SYS_ARG_UNIT;
    tr::SsnMap wrong_map = map;
    tr::ApplyDriverFacts(wrong_facts, &wrong_map);
    const tr::SsnValidation bad = tr::ValidateSsnMap(wrong_map, tr::DefaultSsnProbes());
    CHECK(!bad.ok);
    CHECK(bad.reason.find("NtCreateThreadEx") != std::string::npos);

    // No driver facts: refused.
    tr::SsnMap empty;
    CHECK(!tr::ValidateSsnMap(empty, tr::DefaultSsnProbes()).ok);
}

void TestCacheRoundTrip()
{
    tr::SsnMap map;
    map.build_key = "26200.9457";
    map.nt_count = 4;
    map.w32_count = 2;
    map.names = {{0, "NtCreateFile"}, {3, "NtAllocateVirtualMemory"}, {0x1000, "NtUserCreateWindowEx"}};
    const std::string text = tr::SerializeSsnMapCache(map);
    tr::SsnMap back;
    std::string err;
    CHECK(tr::ParseSsnMapCache(text, "26200.9457", &back, &err));
    CHECK_EQ(back.nt_count, 4u);
    CHECK_EQ(back.w32_count, 2u);
    CHECK_EQ(back.names.size(), size_t{3});
    CHECK_EQ(back.names[0x1000], std::string("NtUserCreateWindowEx"));

    CHECK(!tr::ParseSsnMapCache(text, "26200.9458", &back, &err));          // another build
    CHECK(!tr::ParseSsnMapCache("junk", "26200.9457", &back, &err));        // no header
    CHECK(!tr::ParseSsnMapCache(text + "0x0005\tNt bad name\n", "26200.9457", &back, &err));
}

// --------------------------------------------------------------- ETW trigger ----

void TestTriggerOwnership()
{
    FakeEtwSystemLogger etw;
    tr::SyscallTrigger trig(etw);
    std::string detail;
    CHECK(trig.Acquire("trc-a", &detail) == tr::SyscallRefuse::kNone);
    CHECK(trig.Running());
    CHECK(etw.Has(L"PryTraceSyscall"));
    CHECK_EQ(etw.last_pmc, 19u);
    CHECK_EQ(etw.last_event, 51u);

    // A second owner is refused and does not touch the logger.
    CHECK(trig.Acquire("trc-b", &detail) == tr::SyscallRefuse::kLoggerOrPmcBusy);
    CHECK(etw.Has(L"PryTraceSyscall"));
    // The owner's own repeat is idempotent: no second start.
    CHECK(trig.Acquire("trc-a", &detail) == tr::SyscallRefuse::kNone);
    CHECK_EQ(etw.start_calls, 1);

    // Release by a non-owner is ignored; by the owner the logger stops.
    trig.Release("trc-b");
    CHECK(trig.Running());
    trig.Release("trc-a");
    CHECK(!trig.Running());
    CHECK(!etw.Has(L"PryTraceSyscall"));
}

void TestTriggerPmcFailureLeavesNothingRunning()
{
    FakeEtwSystemLogger etw;
    etw.pmc_fail_step = 3;
    tr::SyscallTrigger trig(etw);
    std::string detail;
    CHECK(trig.Acquire("trc-a", &detail) == tr::SyscallRefuse::kLoggerOrPmcBusy);
    CHECK(!etw.Has(L"PryTraceSyscall"));            // the half-started logger was stopped
    CHECK(!trig.Running());
    CHECK(detail.find("step 3") != std::string::npos);
}

void TestTriggerCollisionRetry()
{
    FakeEtwSystemLogger etw;
    etw.collide_once = true;
    tr::SyscallTrigger trig(etw);
    std::string detail;
    CHECK(trig.Acquire("trc-a", &detail) == tr::SyscallRefuse::kNone);   // the orphan of our name is replaced
    CHECK(etw.Has(L"PryTraceSyscall"));
    trig.ReleaseAll();
    CHECK(!etw.Has(L"PryTraceSyscall"));
}

void TestTriggerPmcSourceMissing()
{
    FakeEtwSystemLogger etw;
    etw.pmc_listed = false;
    tr::SyscallTrigger trig(etw);
    std::string detail;
    CHECK(trig.Acquire("trc-a", &detail) == tr::SyscallRefuse::kPmcSourceMissing);
    CHECK_EQ(etw.start_calls, 0);                  // no logger is started when the source is not there
}

void TestTriggerOrphanCleanup()
{
    FakeEtwSystemLogger etw;
    etw.running.insert(L"PryTraceOld");
    etw.running.insert(L"PryTraceSyscall");        // an orphan of our own name
    etw.running.insert(L"NT Kernel Logger");       // someone else's: never touched
    tr::SyscallTrigger trig(etw);
    CHECK_EQ(trig.CleanOrphans(), size_t{2});
    CHECK(!etw.Has(L"PryTraceOld"));
    CHECK(!etw.Has(L"PryTraceSyscall"));
    CHECK(etw.Has(L"NT Kernel Logger"));

    // A held logger survives a cleanup.
    std::string detail;
    CHECK(trig.Acquire("trc-a", &detail) == tr::SyscallRefuse::kNone);
    etw.running.insert(L"PryTraceOld");
    CHECK_EQ(trig.CleanOrphans(), size_t{1});
    CHECK(etw.Has(L"PryTraceSyscall"));
    trig.ReleaseAll();
}

// ----------------------------------------------------------- source manager ----

// The smoke check's calls move the agent's NtGetCurrentProcessorNumber counter in the fake driver. g_smoke_short
// makes the stub move it by less than asked (a counter that misses calls).
FakeTraceDriver* g_smoke_fake = nullptr;
uint32_t g_smoke_short = 0;
constexpr uint32_t kTestAgentPid = 4242;
constexpr uint32_t kTestGcpuSsn = 6;   // NtGetCurrentProcessorNumber in the synthetic ntdll

void AddSmokeCounts(uint32_t n)
{
    if (g_smoke_fake == nullptr) return;
    const uint64_t moved = n > g_smoke_short ? n - g_smoke_short : 0;
    for (auto& r : g_smoke_fake->syscall_counter_rows) {
        if (r.pid == kTestAgentPid && r.ssn == kTestGcpuSsn) {
            r.count += moved;
            return;
        }
    }
    g_smoke_fake->syscall_counter_rows.push_back({kTestAgentPid, 0x1DA0000000000001ull, kTestGcpuSsn, moved});
}

tr::SyscallSourceOptions SourceOpts(const std::wstring& cache_dir, const std::vector<uint8_t>& nt_img,
                                    const std::vector<uint8_t>& w_img)
{
    tr::SyscallSourceOptions o;
    o.hal_etw_enabled = true;
    o.cache_dir = cache_dir;
    o.agent_pid = kTestAgentPid;
    o.vbs_configured = [](std::string*) { return false; };   // the host's VBS state must not decide the tests
    o.smoke_calls = [](uint32_t n) { AddSmokeCounts(n); };
    o.read_build = [](uint32_t* build, uint32_t* ubr) {
        *build = 26200;
        *ubr = 9457;
        return true;
    };
    o.calibrate = [](const tr::SyscallArmRequest& learn, tr::SyscallCalibrationSamples* out, std::string*) {
        out->count = 32;
        for (uint32_t i = 0; i < 32; ++i) {
            for (uint32_t k = 0; k < 5; ++k) out->magic[i][k] = 0x1000u * (i + 1) + k;
        }
        for (uint32_t k = 0; k < 11; ++k) out->magic11[k] = 0x9000u + k;
        return learn.phase == 1;   // the learn window is open when the calibration calls run
    };
    o.read_file = [nt_img, w_img](const std::wstring& path, std::vector<uint8_t>* bytes) {
        if (path.size() >= 9 && path.compare(path.size() - 9, 9, L"ntdll.dll") == 0) {
            *bytes = nt_img;
            return true;
        }
        if (path.size() >= 10 && path.compare(path.size() - 10, 10, L"win32u.dll") == 0) {
            *bytes = w_img;
            return true;
        }
        return false;
    };
    return o;
}

tr::SyscallArmSpec ArmSpec(const std::string& session, uint32_t slot)
{
    tr::SyscallArmSpec s;
    s.session_id = session;
    s.driver_slot = slot;
    s.preset = tr::SyscallPreset::kStandard;
    s.accept_cost = true;
    return s;
}

void TestSourceGates()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("gates");

    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(root, nt_img, w_img);
        o.hal_etw_enabled = false;
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kHalEtwDisabled);
        CHECK_EQ(etw.start_calls, 0);                 // a refused arm starts no logger
        CHECK_EQ(fake.syscall_arm_calls.size(), size_t{0});
    }
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        auto spec = ArmSpec("trc-1", 1);
        spec.accept_cost = false;
        const auto out = src.Arm(spec);
        CHECK(out.refuse == tr::SyscallRefuse::kCostNotAccepted);
        CHECK_EQ(etw.start_calls, 0);
    }
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(root, nt_img, w_img);
        o.read_build = [](uint32_t* build, uint32_t* ubr) {
            *build = 26200;
            *ubr = 9458;   // not the pinned UBR
            return true;
        };
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(out.refuse == tr::SyscallRefuse::kBuildNotAllowlisted);
        CHECK_EQ(etw.start_calls, 0);
    }
    RemoveTree(root);
}

void TestSourceArmDisarm()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("arm");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    tr::SyscallSourceManager src(fake, etw, SourceOpts(root + L"\\cache", nt_img, w_img));

    const auto out = src.Arm(ArmSpec("trc-1", 2));
    CHECK(out.ok);
    CHECK(out.refuse == tr::SyscallRefuse::kNone);
    CHECK_EQ(out.map_source, std::string("built"));
    CHECK(etw.Has(L"PryTraceSyscall"));
    CHECK(src.Armed());
    CHECK_EQ(src.ArmedSession(), std::string("trc-1"));
    CHECK_EQ(src.ArmedSlot(), 2u);
    CHECK(fake.syscall_armed);
    CHECK_EQ(fake.syscall_armed_slot, 2u);
    CHECK((fake.syscall_arm_calls.back().flags & 0x2u) != 0);    // HAL_ETW_ENABLED
    CHECK((fake.syscall_arm_calls.back().flags & 0x4u) != 0);    // LOGGER_OK
    CHECK(!fake.syscall_arm_calls.empty() && !fake.syscall_commit_requests.empty());
    if (!fake.syscall_arm_calls.empty()) {
        CHECK((fake.syscall_arm_calls.back().flags & 0x1u) != 0);    // COST_ACCEPTED
        CHECK_EQ(fake.syscall_arm_calls.back().phase, 1u);
    }
    if (!fake.syscall_commit_requests.empty()) {
        CHECK_EQ(fake.syscall_commit_requests.back().phase, 2u);
        CHECK_EQ(fake.syscall_commit_requests.back().magic_count, 32u);
    }
    CHECK_EQ(static_cast<int>(fake.syscall_rules.size()), 9);   // 7 nt + 2 win32k
    CHECK_EQ(tr::SyscallNameFor(0x1000), std::string("NtUserCreateWindowEx"));
    CHECK(out.store_rules > 0);
    CHECK(fs::exists(root + L"\\cache\\26200.9457.tsv"));       // the map was cached

    // A second syscall session is refused while one is armed; the logger keeps the first owner.
    const auto second = src.Arm(ArmSpec("trc-2", 3));
    CHECK(second.refuse == tr::SyscallRefuse::kLoggerOrPmcBusy);
    CHECK_EQ(src.ArmedSession(), std::string("trc-1"));
    CHECK(etw.Has(L"PryTraceSyscall"));

    // Snapshot reads the counters while armed; the disarm (after the session released the arm) restores
    // the hook and stops the trigger.
    fake.syscall_counter_rows = {{1234, 0x1DA0000000000000ull, 0x1000, 7}, {1234, 0x1DA0000000000000ull, 0, 3}};
    std::vector<tr::SyscallCounterRow> rows;
    tr::SyscallStatsReply stats;
    std::string snap_err;
    CHECK(src.Snapshot(&rows, &stats, &snap_err));
    CHECK_EQ(rows.size(), size_t{2});
    fake.syscall_held_slot = 0;   // the session's driver STOP released the hold
    const auto d = src.Disarm("trc-1");
    CHECK(d.ok);
    CHECK(!fake.syscall_armed);
    CHECK(!etw.Has(L"PryTraceSyscall"));
    CHECK(!src.Armed());
    RemoveTree(root);
}

void TestSourceRefusalMapping()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("refusals");
    const struct {
        uint32_t code;
        tr::SyscallRefuse want;
    } cases[] = {
        {1, tr::SyscallRefuse::kVbsHvciOn},
        {2, tr::SyscallRefuse::kKernelDebugger},
        {3, tr::SyscallRefuse::kBuildNotAllowlisted},
        {4, tr::SyscallRefuse::kCalibrationFailed},
        {5, tr::SyscallRefuse::kLoggerOrPmcBusy},
        {6, tr::SyscallRefuse::kCostNotAccepted},
        {7, tr::SyscallRefuse::kHalEtwDisabled},
    };
    for (const auto& c : cases) {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_arm_refuse = c.code;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-x", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == c.want);
        CHECK(!etw.Has(L"PryTraceSyscall"));       // every refusal releases the trigger
        CHECK(!src.Armed());
    }
    RemoveTree(root);
}

void TestSourceCalibrationAndUnavailable()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("calib");

    // The map disagrees with the driver's argument count: calibration_failed, trigger released.
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_nt_arg_bytes[2] = 24;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-x", 1));
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK_EQ(fake.syscall_learn_calls, 1u);             // refused after LEARN: the window is cancelled
        CHECK_EQ(fake.syscall_disarm_calls, 1);
        CHECK(!etw.Has(L"PryTraceSyscall"));
    }
    // CONFIG rejected by the driver: refused, trigger released.
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_config_fail = true;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-x", 1));
        CHECK(!out.ok);
        CHECK(!etw.Has(L"PryTraceSyscall"));
        CHECK(!fake.syscall_armed);
    }
    // A driver without the tier: unknown, trigger released.
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_unavailable = true;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-x", 1));
        CHECK(out.refuse == tr::SyscallRefuse::kUnknown);
        CHECK(!etw.Has(L"PryTraceSyscall"));
    }
    // A custom list with an unknown name is a bad argument, not a refusal; the trigger is released.
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        auto spec = ArmSpec("trc-x", 1);
        spec.preset = tr::SyscallPreset::kCustom;
        spec.custom_names = {"NtDoesNotExist"};
        const auto out = src.Arm(spec);
        CHECK(!out.ok);
        CHECK(out.error_kind == "bad_arg");
        CHECK(out.detail.find("NtDoesNotExist") != std::string::npos);
        CHECK(!etw.Has(L"PryTraceSyscall"));
        CHECK_EQ(etw.start_calls, 0);                    // refused before the trigger starts
        CHECK_EQ(fake.syscall_learn_calls, 0u);          // and before LEARN
        CHECK(fake.syscall_arm_calls.empty());
    }
    RemoveTree(root);
}

void TestSourceCacheReuseAndRebuild()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("cache");
    const std::wstring cache = root + L"\\cache";
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, nt_img, w_img));
        CHECK_EQ(src.Arm(ArmSpec("trc-1", 1)).map_source, std::string("built"));
        src.Disarm("trc-1");
    }
    {
        // A new manager (a new agent) reads the cache and does not need the images.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, {}, {}));
        const auto out = src.Arm(ArmSpec("trc-2", 1));
        CHECK(out.ok);
        CHECK_EQ(out.map_source, std::string("cache"));
        src.Disarm("trc-2");
    }
    {
        // A damaged cache is replaced by a rebuild from the images.
        std::ofstream f(cache + L"\\26200.9457.tsv", std::ios::binary | std::ios::trunc);
        f << "# pry ssnmap v1 build=26200.9457 nt=4 w32=2\n0x0000\tNtCreateFile\n0x0003\tNot Valid\n";
        f.close();
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-3", 1));
        CHECK(out.ok);
        CHECK_EQ(out.map_source, std::string("built"));
        src.Disarm("trc-3");
    }
    RemoveTree(root);
}

void TestSourceDisarmNeverLeavesLogger()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("disarm");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
    CHECK(src.Arm(ArmSpec("trc-1", 1)).ok);
    src.ShutdownAll();
    CHECK(!etw.Has(L"PryTraceSyscall"));
    CHECK(!fake.syscall_armed);
    CHECK(!src.Armed());
    RemoveTree(root);
}

// ------------------------------------------------------------------ decoder ----

tr::RecordView SyscallView(const std::vector<uint8_t>& payload, uint32_t session = 1)
{
    tr::RecordView v;
    v.cls = PRY_TRC_SYSCALL;
    v.op = 1;
    v.seq = 42;
    v.time_100ns = 133780000000000000ull;
    v.pid = 1234;
    v.tid = 4321;
    v.session = session;
    v.payload = payload.data();
    v.payload_len = payload.size();
    v.proc_create_time = 0x1DA0000000000000ull;
    return v;
}

void TestDecodeSyscallRecord()
{
    tr::SetSyscallNames({{0x0, "NtCreateFile"}, {0x1000, "NtUserCreateWindowEx"}, {0x18, "NtAllocateVirtualMemory"}});
    const std::vector<uint8_t> payload = SyscallPayloadBytes(
        0x18, 4, 0x1, {0x1234, 0x7ff000, 0x2000, 0x40},
        {SyscallTlv(tr::kTlvTargetPid, U32Bytes(999)),
         SyscallTlv(tr::kTlvRegionBase, U64Bytes(0x7ff000)),
         SyscallTlv(tr::kTlvRegionSize, U64Bytes(0x2000)),
         SyscallTlv(tr::kTlvProtection, U32Bytes(0x40))},
        2);
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(SyscallView(payload), &ev) == tr::DecodeStatus::kOk);
    CHECK_EQ(ev.path, std::string("NtAllocateVirtualMemory"));
    CHECK_EQ(ev.cls, static_cast<uint16_t>(PRY_TRC_SYSCALL));
    CHECK(ev.detail_json.find("\"target_pid\":999") != std::string::npos);
    CHECK(ev.detail_json.find("\"region_size\":\"0x2000\"") != std::string::npos);
    CHECK(ev.detail_json.find("\"decode_kind\":2") != std::string::npos);
    CHECK(ev.detail_json.find("\"decoded\":true") != std::string::npos);
    CHECK((ev.flags & tr::kRecSyscallToctou) == 0);

    // A TOCTOU row carries the flag; the win32k name comes from the table.
    const std::vector<uint8_t> toctou = SyscallPayloadBytes(
        0x1000, 2, 0x2, {0xAA, 0xBB},
        {SyscallTlv(tr::kTlvNameUtf16, WideTlvBytes(L"\\Device\\Foo"))});
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(SyscallView(toctou), &ev2) == tr::DecodeStatus::kOk);
    CHECK_EQ(ev2.path, std::string("NtUserCreateWindowEx"));
    CHECK_EQ(ev2.path2, std::string("\\Device\\Foo"));
    CHECK((ev2.flags & tr::kRecSyscallToctou) != 0);

    // Kernel-mode rows are labelled, never attributed as ordinary process syscalls.
    const std::vector<uint8_t> kmode = SyscallPayloadBytes(0x0, 0, 0x4, {}, {});
    tr::DecodedEvent ev3;
    CHECK(tr::DecodeRecord(SyscallView(kmode), &ev3) == tr::DecodeStatus::kOk);
    CHECK(ev3.detail_json.find("\"kmode_excluded\":true") != std::string::npos);

    // A name the table does not know.
    const std::vector<uint8_t> unknown = SyscallPayloadBytes(0x77, 0, 0x1, {}, {});
    tr::DecodedEvent ev4;
    tr::DecodeRecord(SyscallView(unknown), &ev4);
    CHECK_EQ(ev4.path, std::string("ssn_0x77"));
    tr::ClearSyscallNames();
}

void TestDecodeSyscallDamage()
{
    // Shorter than the fixed part: malformed, still returned as a fallback event.
    std::vector<uint8_t> small(16, 0);
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(SyscallView(small), &ev) == tr::DecodeStatus::kMalformed);
    CHECK((ev.flags & tr::kRecUnknown) != 0);

    // An argument count above the cap: damage.
    std::vector<uint8_t> big = SyscallPayloadBytes(0, 0, 0, {}, {});
    const uint32_t bogus = 500;
    std::memcpy(&big[4], &bogus, 4);
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(SyscallView(big), &ev2) == tr::DecodeStatus::kMalformed);

    // A TLV whose length runs past the payload: the row is kept, the TLV is cut.
    std::vector<uint8_t> cut = SyscallPayloadBytes(0, 0, 0x1, {}, {});
    const uint16_t kind = tr::kTlvNameUtf16;
    const uint16_t len = 200;
    std::vector<uint8_t> tlv(4);
    std::memcpy(&tlv[0], &kind, 2);
    std::memcpy(&tlv[2], &len, 2);
    cut.insert(cut.end(), tlv.begin(), tlv.end());
    cut.push_back(0x41);
    tr::DecodedEvent ev3;
    CHECK(tr::DecodeRecord(SyscallView(cut), &ev3) == tr::DecodeStatus::kOk);
    CHECK(ev3.string_cuts > 0);
}

void TestDecodeSyscallFuzz()
{
    std::mt19937 rng(20261201u);
    int ok = 0, malformed = 0, other = 0;
    for (int i = 0; i < 4000; ++i) {
        const size_t n = rng() % 220;
        std::vector<uint8_t> p(n);
        for (auto& b : p) b = static_cast<uint8_t>(rng());
        if (n >= 32 && (rng() & 1)) {
            // Keep the argument count small so the walk reaches the TLVs more often.
            const uint32_t argc = rng() % 20;
            std::memcpy(&p[4], &argc, 4);
        }
        tr::DecodedEvent ev;
        const tr::DecodeStatus st = tr::DecodeRecord(SyscallView(p), &ev);
        if (st == tr::DecodeStatus::kOk) {
            ++ok;
        } else if (st == tr::DecodeStatus::kMalformed) {
            ++malformed;
        } else {
            ++other;
        }
        CHECK(!ev.detail_json.empty());
    }
    CHECK_EQ(other, 0);
    CHECK(ok + malformed == 4000);
}

void TestDecodeToctouTlv()
{
    // A SYSCALL record with the driver's TOCTOU TLV: the row is flagged and the fields are kept.
    tr::SetSyscallNames({{0x18, "NtAllocateVirtualMemory"}});
    std::vector<uint8_t> toc(16, 0);
    const uint32_t mask = 0x5, reason = 0x3, latency = 75;
    std::memcpy(&toc[0], &mask, 4);
    std::memcpy(&toc[4], &reason, 4);
    std::memcpy(&toc[8], &latency, 4);
    const std::vector<uint8_t> payload =
        SyscallPayloadBytes(0x18, 0, 0x1, {}, {SyscallTlv(tr::kTlvToctou, toc)});
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(SyscallView(payload), &ev) == tr::DecodeStatus::kOk);
    CHECK((ev.flags & tr::kRecSyscallToctou) != 0);
    CHECK(ev.detail_json.find("\"latency_us\":75") != std::string::npos);
    CHECK(ev.detail_json.find("\"field_mask\":5") != std::string::npos);
    CHECK(ev.detail_json.find("\"reason\":3") != std::string::npos);
    tr::ClearSyscallNames();
}

void TestDecodeObjectToctou()
{
    // An OBJECT record (class 7): the M6 fixed part, the name, then the driver's TOCTOU TLV.
    pry::trace::fake::Encoder e;
    e.U32(1);            // operation: create
    e.U32(0x001F0001u);  // desired access
    e.U32(0);
    e.U32(0);
    e.Str(L"\\BaseNamedObjects\\Mtx");
    const std::vector<uint8_t> toc = SyscallTlv(tr::kTlvToctou, std::vector<uint8_t>(16, 0x11));
    e.Raw(toc.data(), toc.size());
    tr::RecordView v;
    v.cls = PRY_TRC_OBJECT;
    v.op = 1;               // mutant
    v.seq = 9;
    v.pid = 1234;
    v.session = 1;
    v.payload = e.bytes.data();
    v.payload_len = e.bytes.size();
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(v, &ev) == tr::DecodeStatus::kOk);
    CHECK(ev.path == std::string("\\BaseNamedObjects\\Mtx"));
    CHECK((ev.flags & tr::kRecSyscallToctou) != 0);
    CHECK(ev.detail_json.find("\"toctou\"") != std::string::npos);
    // Without the TLV the same object row is not flagged.
    e.bytes.resize(e.bytes.size() - toc.size());
    v.payload_len = e.bytes.size();
    tr::DecodedEvent plain;
    CHECK(tr::DecodeRecord(v, &plain) == tr::DecodeStatus::kOk);
    CHECK((plain.flags & tr::kRecSyscallToctou) == 0);
}

// ------------------------------------------------------------- session manager ----

struct Rig {
    std::wstring root;
    FakeTraceDriver* fake = nullptr;
    FakeEtwSystemLogger* etw = nullptr;
    std::shared_ptr<FakeEtwSystemLogger> etw_owner;
    std::unique_ptr<tr::TraceSessionManager> mgr;
};

Rig MakeRig(const char* tag, bool threads = false, const std::vector<uint8_t>* nt_override = nullptr,
            std::vector<std::string>* log = nullptr)
{
    static const auto nt_img = BuildPe(NtdllExports());
    static const auto w_img = BuildPe(Win32uExports());
    Rig rig;
    rig.root = NewRoot(tag);
    auto fake = std::make_unique<FakeTraceDriver>();
    UseMatchingTable(*fake);
    // The STATS mask as the driver reports it: no SYSCALL or OBJECT bit, armed or not (the capability is probed).
    fake->supported_mask = pry::trace::kFallbackClassMask | tr::ClassBit(PRY_TRC_FILE) | tr::ClassBit(PRY_TRC_REG);
    rig.fake = fake.get();
    g_smoke_fake = fake.get();
    g_smoke_short = 0;
    rig.etw_owner = std::make_shared<FakeEtwSystemLogger>();
    rig.etw = rig.etw_owner.get();
    tr::TraceManagerOptions o;
    o.root = rig.root;
    o.system_only_acl = false;
    o.run_threads = threads;
    o.self_pid = 4242;
    o.scan_process_table = false;
    o.stop_timeout_ms = 5000;
    o.janitor_period_s = 3600;
    o.etw = rig.etw_owner;
    o.syscall = SourceOpts(L"", nt_override ? *nt_override : nt_img, w_img);
    if (log) o.syscall.log = [log](const std::string& l) { log->push_back(l); };
    rig.mgr = std::make_unique<tr::TraceSessionManager>(std::move(fake), o);
    return rig;
}

tr::TraceStartSpec SyscallSpec(bool with_class = true)
{
    tr::TraceStartSpec s;
    s.image_globs = {"*"};
    s.label = "syscall";
    s.classes = with_class ? std::vector<std::string>{"proc", "thread", "image", "syscall"}
                           : std::vector<std::string>{"proc", "thread", "image"};
    s.syscall_requested = true;
    s.syscall_accept_cost = true;
    s.syscall_preset = tr::SyscallPreset::kStandard;
    s.syscall_options = {"syscall_accept_cost"};
    return s;
}

void TestSessionStartStopCounts()
{
    Rig rig = MakeRig("start");
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    CHECK(rig.etw->Has(L"PryTraceSyscall"));
    CHECK(rig.fake->syscall_armed);
    CHECK_EQ(static_cast<int>(rig.fake->syscall_arm_calls.size()), 1);

    tr::StatusOutcome status = rig.mgr->Status(st.session_id);
    CHECK(status.ok);
    CHECK_EQ(status.sessions.size(), size_t{1});
    CHECK_EQ(status.sessions[0].syscall_state, std::string("armed"));
    CHECK_EQ(status.sessions[0].syscall_preset, std::string("standard"));

    rig.fake->syscall_counter_rows = {{1234, 0x1DA0000000000000ull, 0x1000, 9}};
    rig.fake->syscall_kmode_dropped = 5;
    rig.fake->syscall_ring_dropped = 2;
    tr::StopOutcome stop = rig.mgr->Stop(st.session_id, false, "user");
    CHECK(stop.ok);
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));       // the logger stops with the session
    CHECK(!rig.fake->syscall_armed);
    CHECK_EQ(rig.fake->syscall_disarm_calls, 1);

    // The counts are stored and the summary ranks them.
    const std::wstring dir = rig.root + L"\\" + Wide(st.session_id);
    tr::Reader r;
    std::string err;
    CHECK(tr::Reader::OpenDir(dir, &r, &err));
    tr::SummaryRequest sr;
    tr::SummaryResult summary = tr::Summary(r, sr);
    CHECK(summary.ok);
    CHECK_EQ(summary.syscall_counts_top.size(), size_t{1});
    if (!summary.syscall_counts_top.empty()) {
        CHECK_EQ(summary.syscall_counts_top[0].count, uint64_t{9});
        CHECK(summary.syscall_counts_top[0].key.find("(1234) NtUserCreateWindowEx") != std::string::npos);
    }
    r.Close();
    RemoveTree(rig.root);
}

void TestSessionRefusalUndoesStart()
{
    Rig rig = MakeRig("refuse");
    rig.fake->syscall_arm_refuse = 1;   // vbs_hvci_on
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("vbs_hvci_on"));
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    CHECK(!rig.fake->SlotActive(1));                 // the driver START was undone
    CHECK(!fs::exists(rig.root + L"\\" + Wide(st.session_id)) || st.session_id.empty());
    CHECK_EQ(rig.mgr->Status("").sessions.size(), size_t{0});
    RemoveTree(rig.root);
}

void TestSessionClassGating()
{
    Rig rig = MakeRig("gating");
    // A session without the syscall class never starts a logger, even when the driver could.
    tr::StartOutcome plain = rig.mgr->Start(SyscallSpec(false));
    CHECK(!plain.ok);                                 // syscall_accept_cost without the class is refused
    tr::TraceStartSpec spec = SyscallSpec(false);
    spec.syscall_requested = false;
    spec.syscall_options.clear();
    spec.classes = {"proc", "thread", "image"};
    tr::StartOutcome ok = rig.mgr->Start(spec);
    CHECK(ok.ok);
    CHECK_EQ(rig.etw->start_calls, 0);
    CHECK(rig.fake->syscall_arm_calls.empty());
    CHECK_EQ(rig.mgr->Status(ok.session_id).sessions[0].syscall_state, std::string(""));
    rig.mgr->Stop(ok.session_id, false, "user");

    // The class without the source option is refused, and so is the option without the class.
    tr::TraceStartSpec class_only = SyscallSpec(true);
    class_only.syscall_requested = false;
    class_only.syscall_options.clear();
    CHECK_EQ(rig.mgr->Start(class_only).error.kind, std::string("bad_arg"));
    tr::TraceStartSpec option_only = SyscallSpec(false);
    CHECK_EQ(rig.mgr->Start(option_only).error.kind, std::string("bad_arg"));
    CHECK_EQ(rig.etw->start_calls, 0);
    RemoveTree(rig.root);
}

void TestSessionLeaseExpiryReleasesLogger()
{
    Rig rig = MakeRig("lease", /*threads=*/false);
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    CHECK(rig.etw->Has(L"PryTraceSyscall"));
    rig.fake->ExpireLease(st.driver_session);      // the driver disarms the slot itself
    for (int i = 0; i < 5; ++i) rig.mgr->DrainOnce();   // the META lease_expired is routed by the drain pass
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    CHECK_EQ(rig.mgr->Status(st.session_id).sessions[0].syscall_state, std::string("lease_expired"));
    RemoveTree(rig.root);
}

void TestSessionOrphanCleanupAtStart()
{
    Rig rig = MakeRig("orphan");
    // Build a second manager over the same root with an orphaned PryTrace logger in the OS.
    rig.mgr.reset();
    auto etw = std::make_shared<FakeEtwSystemLogger>();
    etw->running.insert(L"PryTraceSyscall");
    static const auto nt_img = BuildPe(NtdllExports());
    static const auto w_img = BuildPe(Win32uExports());
    tr::TraceManagerOptions o;
    o.root = rig.root;
    o.system_only_acl = false;
    o.run_threads = false;
    o.self_pid = 4242;
    o.scan_process_table = false;
    o.etw = etw;
    o.syscall = SourceOpts(L"", nt_img, w_img);
    auto fake = std::make_unique<FakeTraceDriver>();
    UseMatchingTable(*fake);
    fake->supported_mask = pry::trace::kFallbackClassMask;
    g_smoke_fake = fake.get();
    tr::TraceSessionManager mgr(std::move(fake), o);
    CHECK(!etw->Has(L"PryTraceSyscall"));            // the orphan was stopped at agent start
    RemoveTree(rig.root);
}

void TestSessionShutdownStopsLogger()
{
    auto rig = std::make_unique<Rig>(MakeRig("shutdown"));
    tr::StartOutcome st = rig->mgr->Start(SyscallSpec());
    CHECK(st.ok);
    CHECK(rig->etw->Has(L"PryTraceSyscall"));
    std::shared_ptr<FakeEtwSystemLogger> etw = rig->etw_owner;
    const std::wstring root = rig->root;
    rig.reset();   // the manager's destructor shuts the syscall tier down
    CHECK(!etw->Has(L"PryTraceSyscall"));
    RemoveTree(root);
}

void TestSessionStopWithCapReasonReleasesLogger()
{
    Rig rig = MakeRig("reason");
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    tr::StopOutcome stop = rig.mgr->Stop(st.session_id, false, "cap");
    CHECK(stop.ok);
    CHECK_EQ(stop.reason_stopped, std::string("cap"));
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    RemoveTree(rig.root);
}

void TestSmokeCheckFailureUndoesStart()
{
    std::vector<std::string> log;
    Rig rig = MakeRig("smoke", false, nullptr, &log);
    g_smoke_short = 1;   // the counter moves by N - 1: the check must refuse
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    g_smoke_short = 0;
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("calibration_failed"));
    CHECK(st.error.message.find("smoke check") != std::string::npos);
    // The refusal carries the failing step (sub=) and the STATS counters before and after the calls.
    CHECK(st.error.message.find("sub=counter_mismatch (4)") != std::string::npos);
    CHECK(st.error.message.find("stats before:") != std::string::npos);
    CHECK(st.error.message.find("stats after:") != std::string::npos);
    CHECK(st.error.message.find("caller_match=") != std::string::npos);
    CHECK(st.error.message.find("counters before:") != std::string::npos);
    // The same diagnostics are written to the agent log.
    bool logged_stats = false, logged_counters = false, logged_refusal = false;
    for (const std::string& l : log) {
        if (l.find("syscall smoke stats before:") != std::string::npos &&
            l.find("stats after:") != std::string::npos) {
            logged_stats = true;
        }
        if (l.find("syscall smoke counters before:") != std::string::npos) logged_counters = true;
        if (l.find("syscall smoke check refused") != std::string::npos) logged_refusal = true;
    }
    CHECK(logged_stats);
    CHECK(logged_counters);
    CHECK(logged_refusal);
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));        // the trigger is released
    CHECK(!rig.fake->SlotActive(1));                  // the driver START was undone
    CHECK(!rig.fake->syscall_armed);                  // the arm was restored
    CHECK(rig.fake->syscall_disarm_calls >= 1);       // by DISARM
    CHECK(rig.mgr->Status("").sessions.empty());      // no session is left registered
    RemoveTree(rig.root);
}

void TestSmokeCheckPassesWithExactCount()
{
    std::vector<std::string> log;
    Rig rig = MakeRig("smoke_ok", false, nullptr, &log);
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    CHECK(rig.fake->SlotActive(st.driver_session));
    // The agent was tracked for the session (ADD_PID) and its counter moved by exactly N.
    CHECK(rig.fake->syscall_counter_calls >= 2);
    bool logged_ok = false;
    for (const std::string& l : log) {
        if (l.find("syscall smoke check ok") != std::string::npos) logged_ok = true;
    }
    CHECK(logged_ok);
    rig.mgr->Stop(st.session_id, false, "user");
    RemoveTree(rig.root);
}

void TestVbsRefusalBeforeTrigger()
{
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("vbs");
    auto o = SourceOpts(root, nt_img, w_img);
    o.vbs_configured = [](std::string* why) {
        if (why) *why = "test: VBS running";
        return true;
    };
    tr::SyscallSourceManager src(fake, etw, o);
    const auto out = src.Arm(ArmSpec("trc-1", 1));
    CHECK(out.refuse == tr::SyscallRefuse::kVbsHvciOn);
    CHECK_EQ(etw.start_calls, 0);                    // refused before the logger starts
    CHECK(fake.syscall_arm_calls.empty());
    RemoveTree(root);
}

void TestStatsTailSyscallFields()
{
    std::vector<uint8_t> reply(312, 0);
    const uint32_t state = 3, reason = 8;
    const uint64_t stored = 7, counted = 9, kmode = 2, ring = 1, toctou = 4, emitted = 6;
    std::memcpy(&reply[256], &state, 4);
    std::memcpy(&reply[260], &reason, 4);
    std::memcpy(&reply[264], &stored, 8);
    std::memcpy(&reply[272], &counted, 8);
    std::memcpy(&reply[280], &kmode, 8);
    std::memcpy(&reply[288], &ring, 8);
    std::memcpy(&reply[296], &toctou, 8);
    std::memcpy(&reply[304], &emitted, 8);
    const tr::TraceStatsTail t = tr::ParseStatsTail(reply.data(), reply.size());
    CHECK(t.syscall_reported);
    CHECK_EQ(t.syscall_state, 3u);
    CHECK_EQ(t.syscall_reason, 8u);
    CHECK_EQ(t.syscall_stored, uint64_t{7});
    CHECK_EQ(t.syscall_counted, uint64_t{9});
    CHECK_EQ(t.syscall_kmode_excluded, uint64_t{2});
    CHECK_EQ(t.syscall_ring_dropped, uint64_t{1});
    CHECK_EQ(t.syscall_toctou, uint64_t{4});
    CHECK_EQ(t.syscall_emitted, uint64_t{6});
    const tr::TraceStatsTail old = tr::ParseStatsTail(reply.data(), 256);   // a pre-M7 reply
    CHECK(!old.syscall_reported);
    CHECK_EQ(old.syscall_state, 0u);
}

void TestDriverReasonMapping()
{
    CHECK(tr::SyscallRefuseFromDriverReason(1) == tr::SyscallRefuse::kVbsHvciOn);
    CHECK(tr::SyscallRefuseFromDriverReason(5) == tr::SyscallRefuse::kLoggerOrPmcBusy);
    CHECK(tr::SyscallRefuseFromDriverReason(7) == tr::SyscallRefuse::kHalEtwDisabled);
    CHECK(tr::SyscallRefuseFromDriverReason(9) == tr::SyscallRefuse::kLoggerOrPmcBusy);
    CHECK(tr::SyscallRefuseFromDriverReason(10) == tr::SyscallRefuse::kLoggerOrPmcBusy);
    CHECK(tr::SyscallRefuseFromDriverReason(13) == tr::SyscallRefuse::kCalibrationFailed);
    CHECK(tr::SyscallRefuseFromDriverReason(16) == tr::SyscallRefuse::kCalibrationFailed);
    CHECK(tr::SyscallRefuseFromDriverReason(18) == tr::SyscallRefuse::kStuck);     // STUCK: restore did not drain
    CHECK(std::string(tr::SyscallRefuseKind(tr::SyscallRefuse::kStuck)) == "stuck");
    CHECK(tr::SyscallRefuseFromDriverReason(8) == tr::SyscallRefuse::kUnknown);    // not_armed: sequencing bug
    CHECK(tr::SyscallRefuseFromDriverReason(14) == tr::SyscallRefuse::kUnknown);   // bad_arg: agent bug
    CHECK(tr::SyscallRefuseFromDriverReason(99) == tr::SyscallRefuse::kUnknown);
}

void TestSourceArgUnitAborts()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("argunit");
    // The LEARN reply reports another unit: refused after LEARN, the learn window is cancelled by DISARM,
    // the trigger released. (The real driver reports 0 here and publishes its unit at COMMIT.)
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_learn_arg_unit = 8;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-x", 1));
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK_EQ(fake.syscall_learn_calls, 1u);
        CHECK_EQ(fake.syscall_disarm_calls, 1);
        CHECK(!fake.syscall_armed);
        CHECK(!etw.Has(L"PryTraceSyscall"));
    }
    // COMMIT installs the hook under another unit: DISARM restores it, the arm is refused, the trigger released.
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_commit_arg_unit = 8;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-x", 1));
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK(out.detail.find("ArgUnit") != std::string::npos);
        CHECK_EQ(fake.syscall_disarm_calls, 1);
        CHECK(!fake.syscall_armed);
        CHECK(!etw.Has(L"PryTraceSyscall"));
    }
    RemoveTree(root);
}

void TestSessionStartStuck()
{
    Rig rig = MakeRig("stuck");
    rig.fake->syscall_start_busy = true;   // a stuck driver answers the START with STATUS_DEVICE_BUSY
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    rig.fake->syscall_start_busy = false;
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("stuck"));
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    CHECK(!rig.fake->SlotActive(1));
    RemoveTree(rig.root);
}

void TestDecodePartialName()
{
    // The file name of a SYSCALL row is relative to its open's root: flagged, with the hint in the detail.
    tr::SetSyscallNames({{0x3, "NtCreateFile"}});
    std::vector<uint8_t> toc(16, 0);
    const uint32_t mask = 0x10, reason = 0x8, latency = 3;
    std::memcpy(&toc[0], &mask, 4);
    std::memcpy(&toc[4], &reason, 4);
    std::memcpy(&toc[8], &latency, 4);
    const std::vector<uint8_t> payload = SyscallPayloadBytes(0x3, 0, 0x1, {}, {SyscallTlv(tr::kTlvToctou, toc)});
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(SyscallView(payload), &ev) == tr::DecodeStatus::kOk);
    CHECK((ev.flags & tr::kRecSyscallPartialName) != 0);
    CHECK((ev.flags & tr::kRecSyscallToctou) != 0);
    CHECK(ev.detail_json.find("\"partial_name\":true") != std::string::npos);
    CHECK(ev.detail_json.find("name relative to open root") != std::string::npos);
    // The same TOCTOU TLV without the partial bit is not flagged as partial.
    const uint32_t other_reason = 0x2;
    std::memcpy(&toc[4], &other_reason, 4);
    const std::vector<uint8_t> plain = SyscallPayloadBytes(0x3, 0, 0x1, {}, {SyscallTlv(tr::kTlvToctou, toc)});
    tr::DecodedEvent ev2;
    CHECK(tr::DecodeRecord(SyscallView(plain), &ev2) == tr::DecodeStatus::kOk);
    CHECK((ev2.flags & tr::kRecSyscallPartialName) == 0);
    tr::ClearSyscallNames();
}

void TestDecodeArgsCapped()
{
    // Eleven args are captured and the record says the rest were not (PRY_SYS_EF_ARGS_CAPPED).
    const std::vector<uint8_t> payload = SyscallPayloadBytes(0x3, 11, 0x81, std::vector<uint64_t>(11, 1), {});
    tr::DecodedEvent ev;
    CHECK(tr::DecodeRecord(SyscallView(payload), &ev) == tr::DecodeStatus::kOk);
    CHECK_EQ(ev.detail_json.find("\"args_capped\":true") != std::string::npos, true);
    CHECK_EQ(ev.detail_json.find("\"arg_count\":11") != std::string::npos, true);
}

void TestStatsCapacityFailsLoudly()
{
    // Regression: a STATS buffer below PRY_TRACE_STATS_OUT used to fall back to the default class mask, and the
    // file/reg/handle classes were reported as "unavailable". The failure must name the STATS read instead.
    Rig rig = MakeRig("stats_cap");
    tr::TraceStartSpec spec;
    spec.image_globs = {"*"};
    spec.label = "caps";
    spec.classes = {"proc", "file", "reg", "handle"};
    rig.fake->stats_capacity = 256;
    tr::StartOutcome st = rig.mgr->Start(spec);
    CHECK(!st.ok);
    CHECK(st.error.kind == std::string("unavailable"));
    CHECK(st.error.kind != std::string("classes_unavailable"));
    CHECK(st.error.message.find("TRACE_STATS") != std::string::npos);
    CHECK(st.error.message.find("c0000023") != std::string::npos);
    // With a correct buffer the same classes start.
    rig.fake->stats_capacity = pry::kTraceStatsReplyBytes;
    tr::StartOutcome ok = rig.mgr->Start(spec);
    CHECK(ok.ok);
    // A failed STATS read on a live session is reported as a coverage note, not shown as zeros.
    rig.fake->stats_capacity = 256;
    tr::StatusOutcome status = rig.mgr->Status(ok.session_id);
    CHECK(status.ok && status.sessions.size() == 1);
    if (status.ok && status.sessions.size() == 1) {
        bool noted = false;
        for (const auto& n : status.sessions[0].coverage_notes) {
            if (n.find("driver stats unavailable") != std::string::npos) noted = true;
        }
        CHECK(noted);
    }
    rig.fake->stats_capacity = pry::kTraceStatsReplyBytes;
    RemoveTree(rig.root);
}

// ------------------------------------------------- arm order and capability (M7) ----

// A bad store name is a bad_arg even when the gates would refuse (hal_etw disabled): names are checked first, and
// nothing is armed or started.
void TestSourceNamesBeforeGates()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("names_first");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    auto o = SourceOpts(root, nt_img, w_img);
    o.hal_etw_enabled = false;
    tr::SyscallSourceManager src(fake, etw, o);
    auto spec = ArmSpec("trc-x", 1);
    spec.preset = tr::SyscallPreset::kCustom;
    spec.custom_names = {"NtOne", "NtTwo"};
    const auto out = src.Arm(spec);
    CHECK(!out.ok);
    CHECK_EQ(out.error_kind, std::string("bad_arg"));
    CHECK(out.detail.find("NtOne") != std::string::npos && out.detail.find("NtTwo") != std::string::npos);
    CHECK_EQ(etw.start_calls, 0);
    CHECK_EQ(fake.syscall_learn_calls, 0u);
    RemoveTree(root);
}

bool Contains(const std::vector<std::string>& v, const std::string& s)
{
    return std::find(v.begin(), v.end(), s) != v.end();
}

// The driver before any arm: the table is not loaded (zero entries, no unit), and START refuses the syscall
// classes. The agent arms first, so the session still starts: LEARN and COMMIT run before the START, and the
// START then takes the classes; the STATS mask never carries them.
void TestSessionSyscallStartThroughArm()
{
    Rig rig = MakeRig("arm_order");
    tr::SyscallSsnMapReply before;
    std::string err;
    CHECK(rig.fake->SyscallSsnMap(&before, &err));
    CHECK_EQ(before.nt_count, 0u);
    CHECK_EQ(before.w32_count, 0u);
    CHECK_EQ(before.arg_unit, 0u);
    PRY_TRACE_START_IN probe_in{};
    probe_in.SessionId = 1;
    probe_in.ClassMask = PRY_TRACE_CLASS_BIT(PRY_TRC_SYSCALL) | PRY_TRACE_CLASS_BIT(PRY_TRC_META);
    probe_in.LeaseMs = 2000;
    PRY_TRACE_START_OUT probe_out{};
    CHECK(!rig.fake->Start(probe_in, &probe_out, &err));
    CHECK_EQ(probe_out.Status, 0xC00000BBu);                // NOT_SUPPORTED: the classes need the arm
    CHECK(!rig.fake->SlotActive(1));

    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    CHECK(Contains(st.classes_registered, "syscall"));
    CHECK(!Contains(st.classes_unavailable, "syscall"));
    CHECK((rig.fake->LastStart().ClassMask & PRY_TRACE_CLASS_BIT(PRY_TRC_SYSCALL)) != 0);
    CHECK_EQ(rig.fake->syscall_learn_calls, 1u);
    CHECK_EQ(rig.fake->syscall_commit_calls, 1u);
    CHECK(rig.fake->syscall_armed);

    tr::StatusOutcome status = rig.mgr->Status(st.session_id);
    CHECK(status.ok && status.sessions.size() == 1);
    if (status.ok && status.sessions.size() == 1) {
        CHECK(Contains(status.sessions[0].classes_registered, "syscall"));   // the informer mask never has it
        CHECK_EQ(status.sessions[0].syscall_state, std::string("armed"));
    }
    CHECK(rig.mgr->Stop(st.session_id, false, "user").ok);
    CHECK(!rig.fake->syscall_armed);
    RemoveTree(rig.root);
}

// A driver without the SYSCALL IOCTLs: the probe (SYSCALL_STATS) fails, so the syscall class is unavailable and the
// hint names the probe. Nothing is armed, started or stored.
void TestSessionSyscallCapabilityProbe()
{
    Rig rig = MakeRig("probe");
    rig.fake->syscall_unavailable = true;
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("classes_unavailable"));
    CHECK(st.error.message.find("SYSCALL_STATS failed") != std::string::npos);
    CHECK(st.error.message.find("needs a driver built with the SYSCALL IOCTLs") != std::string::npos);
    CHECK(Contains(st.classes_unavailable, "syscall"));
    CHECK(rig.fake->syscall_arm_calls.empty());
    CHECK_EQ(rig.fake->syscall_start_calls, 0);
    CHECK_EQ(rig.etw->start_calls, 0);
    CHECK(rig.mgr->Status("").sessions.empty());

    // The probe is for the syscall classes only: a plain session on the same driver starts.
    tr::TraceStartSpec plain;
    plain.image_globs = {"*"};
    plain.classes = {"proc", "thread", "image"};
    tr::StartOutcome ok = rig.mgr->Start(plain);
    CHECK(ok.ok);
    if (ok.ok) rig.mgr->Stop(ok.session_id, false, "user");
    RemoveTree(rig.root);
}

// Store names are checked before the trigger, the LEARN and the START: every unknown name is listed.
void TestSessionUnknownStoreNamesAreBadArg()
{
    Rig rig = MakeRig("names");
    tr::TraceStartSpec spec = SyscallSpec();
    spec.syscall_preset = tr::SyscallPreset::kCustom;
    spec.syscall_ssn_store = {"NtCreateFile", "NtNoSuchCall", "NtAlsoMissing"};
    tr::StartOutcome st = rig.mgr->Start(spec);
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("bad_arg"));
    CHECK(st.error.message.find("NtNoSuchCall") != std::string::npos);
    CHECK(st.error.message.find("NtAlsoMissing") != std::string::npos);
    CHECK(st.error.message.find("'NtCreateFile'") == std::string::npos);   // a valid name is not listed as unknown
    CHECK(st.error.message.find("unknown syscall names") != std::string::npos);
    CHECK(rig.fake->syscall_arm_calls.empty());
    CHECK_EQ(rig.fake->syscall_learn_calls, 0u);
    CHECK_EQ(rig.fake->syscall_start_calls, 0);
    CHECK_EQ(rig.etw->start_calls, 0);
    CHECK(rig.mgr->Status("").sessions.empty());

    // The same list with known names starts.
    spec.syscall_ssn_store = {"NtCreateFile", "NtAllocateVirtualMemory"};
    tr::StartOutcome ok = rig.mgr->Start(spec);
    CHECK(ok.ok);
    if (ok.ok) rig.mgr->Stop(ok.session_id, false, "user");
    RemoveTree(rig.root);
}

// The driver refuses the START after the arm: the arm is restored, the trigger released, the store removed.
void TestSessionStartRefusedAfterArmUnwinds()
{
    Rig rig = MakeRig("start_refused");
    rig.fake->syscall_start_refuse = true;
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    rig.fake->syscall_start_refuse = false;
    CHECK(!st.ok);
    CHECK(st.session_id.empty());
    CHECK_EQ(rig.fake->syscall_arm_calls.size(), size_t{1});
    CHECK_EQ(rig.fake->syscall_disarm_calls, 1);
    CHECK(!rig.fake->syscall_armed);
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    CHECK(!rig.fake->SlotActive(1));
    CHECK(rig.mgr->Status("").sessions.empty());
    RemoveTree(rig.root);
}

// The smoke check fails and the driver refuses the STOP that would undo the START. The slot still runs and the arm is
// still held, so the session stays registered (its trigger too) and Stop ends it cleanly.
void TestSmokeFailureWithStopRefusedKeepsSession()
{
    Rig rig = MakeRig("keep_running");
    g_smoke_short = 1;
    rig.fake->fail_stop = true;
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    g_smoke_short = 0;
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("calibration_failed"));
    CHECK(!st.session_id.empty());
    CHECK(rig.fake->SlotActive(1));
    CHECK(rig.fake->syscall_armed);
    CHECK(rig.etw->Has(L"PryTraceSyscall"));
    tr::StatusOutcome status = rig.mgr->Status(st.session_id);
    CHECK(status.ok && status.sessions.size() == 1);
    if (status.ok && status.sessions.size() == 1) CHECK_EQ(status.sessions[0].syscall_state, std::string("armed"));
    rig.fake->fail_stop = false;
    tr::StopOutcome stop = rig.mgr->Stop(st.session_id, false, "user");
    CHECK(stop.ok);
    CHECK(!rig.fake->SlotActive(1));
    CHECK(!rig.fake->syscall_armed);
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    RemoveTree(rig.root);
}

// Regression of the informer classes next to the syscall class: an unsupported class is reported, the rest starts,
// and object needs the syscall source.
void TestSessionClassChecksRegression()
{
    Rig rig = MakeRig("regress");
    tr::TraceStartSpec obj;
    obj.image_globs = {"*"};
    obj.classes = {"proc", "object"};
    tr::StartOutcome o = rig.mgr->Start(obj);
    CHECK(!o.ok);
    CHECK_EQ(o.error.kind, std::string("bad_arg"));
    CHECK(!rig.fake->SlotActive(1));

    tr::TraceStartSpec mixed;
    mixed.image_globs = {"*"};
    mixed.classes = {"proc", "handle"};          // HANDLE is not in the driver's mask
    o = rig.mgr->Start(mixed);
    CHECK(o.ok);
    CHECK(o.classes_registered == (std::vector<std::string>{"proc"}));
    CHECK(o.classes_unavailable == (std::vector<std::string>{"handle"}));
    if (o.ok) rig.mgr->Stop(o.session_id, false, "user");

    tr::TraceStartSpec only;
    only.image_globs = {"*"};
    only.classes = {"handle"};
    o = rig.mgr->Start(only);
    CHECK(!o.ok);
    CHECK_EQ(o.error.kind, std::string("classes_unavailable"));
    CHECK(o.error.message.find("cannot trace") != std::string::npos);
    CHECK(rig.fake->syscall_arm_calls.empty());
    RemoveTree(rig.root);
}

// ------------------------------------------- pre-arm decisions (VBS, names, restore, PMC) ----

// The WMI decision of the hal_etw refusal. The rig that failed live reported status 0 and one zero element: not running.
// The registry is not an input of the decision (configured is not running).
void TestVbsWmiDecision()
{
    auto facts = [](bool status_read, uint32_t status, bool running_read, std::vector<uint32_t> running) {
        tr::VbsWmiFacts f;
        f.status_read = status_read;
        f.status = status;
        f.running_read = running_read;
        f.running = std::move(running);
        return f;
    };
    std::string why;
    CHECK(!tr::VbsRefuseFromWmi(facts(true, 0, true, {0}), &why));       // one zero element: no service runs
    CHECK(!tr::VbsRefuseFromWmi(facts(true, 0, true, {}), &why));        // an empty array: nothing runs
    CHECK(tr::VbsRefuseFromWmi(facts(true, 0, true, {1}), &why));        // Credential Guard runs
    CHECK(why.find("service 1 running") != std::string::npos);
    CHECK(tr::VbsRefuseFromWmi(facts(true, 0, true, {2}), &why));        // HVCI runs
    CHECK(tr::VbsRefuseFromWmi(facts(true, 0, true, {0, 2}), &why));    // any non-zero element
    CHECK(tr::VbsRefuseFromWmi(facts(true, 2, true, {0}), &why));        // the status says running
    CHECK(why.find("VirtualizationBasedSecurityStatus is 2") != std::string::npos);
    CHECK(tr::VbsRefuseFromWmi(facts(true, 1, true, {0}), &why));        // status 1 (configured) refuses, as documented
    // WMI cannot answer: fail closed, and the reason says the state is unknown.
    CHECK(tr::VbsRefuseFromWmi(facts(false, 0, true, {0}), &why));
    CHECK(why.find("VirtualizationBasedSecurityStatus could not be read") != std::string::npos);
    CHECK(why.find("the VBS state is unknown") != std::string::npos);
    CHECK(tr::VbsRefuseFromWmi(facts(true, 0, false, {}), &why));
    CHECK(why.find("SecurityServicesRunning could not be read") != std::string::npos);
}

void TestNearestSyscallNames()
{
    const std::vector<std::string> valid = {"NtCreateFile", "NtCreateMutant", "NtCreateThreadEx",
                                            "NtAllocateVirtualMemory", "NtQueryInformationProcess", "NtOpenFile"};
    const auto closest = tr::NearestSyscallNames("NtCreateFil", valid, 10);
    CHECK(!closest.empty() && closest[0] == "NtCreateFile");
    const auto sub = tr::NearestSyscallNames("create", valid, 10);      // substring, case-insensitive
    CHECK(std::find(sub.begin(), sub.end(), "NtCreateFile") != sub.end());
    CHECK(std::find(sub.begin(), sub.end(), "NtCreateThreadEx") != sub.end());
    CHECK(tr::NearestSyscallNames("Zzzzzzzzzzzzzzzz", valid, 10).empty());   // nothing close
    std::vector<std::string> many;
    for (int i = 0; i < 30; ++i) many.push_back("NtCall" + std::to_string(i));
    CHECK_EQ(tr::NearestSyscallNames("NtCall", many, 10).size(), size_t{10});   // capped
}

// An unknown store name: bad_arg, with the nearest valid names of each unknown name.
void TestSourceUnknownNameNearest()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("nearest");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
    auto spec = ArmSpec("trc-x", 1);
    spec.preset = tr::SyscallPreset::kCustom;
    spec.custom_names = {"NtCreateFil"};
    const auto out = src.Arm(spec);
    CHECK(!out.ok);
    CHECK_EQ(out.error_kind, std::string("bad_arg"));
    CHECK(out.detail.find("'NtCreateFil'") != std::string::npos);
    CHECK(out.detail.find("nearest: NtCreateFile") != std::string::npos);
    CHECK_EQ(etw.start_calls, 0);
    RemoveTree(root);
}

// A refused restore (STUCK, then another refusal) keeps the arm and the trigger; the typed reason is kept; a new
// arm retries the restore first; a confirmed restore releases everything.
void TestSourceDisarmRefusedKeepsArm()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("disarm_refused");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
    CHECK(src.Arm(ArmSpec("trc-1", 2)).ok);
    fake.syscall_disarm_refuse = 18;   // STUCK
    const auto d = src.Disarm("trc-1");
    CHECK(!d.ok);
    CHECK(d.refuse == tr::SyscallRefuse::kStuck);
    CHECK(d.error.find("stuck") != std::string::npos);
    CHECK(src.Armed());                                    // the arm is kept
    CHECK_EQ(src.ArmedSession(), std::string("trc-1"));
    CHECK(etw.Has(L"PryTraceSyscall"));                    // the trigger too
    CHECK(fake.syscall_armed);
    CHECK(src.PendingRefuse() == tr::SyscallRefuse::kStuck);
    // A new arm retries the restore first: still refused, so the typed reason, and nothing new is armed.
    const auto again = src.Arm(ArmSpec("trc-2", 3));
    CHECK(!again.ok);
    CHECK(again.refuse == tr::SyscallRefuse::kStuck);
    CHECK_EQ(src.ArmedSession(), std::string("trc-1"));
    // Any other refusal is disarm_refused, and the arm is still kept.
    fake.syscall_disarm_refuse = 99;
    const auto other = src.Disarm("trc-1");
    CHECK(other.refuse == tr::SyscallRefuse::kDisarmRefused);
    CHECK(std::string(tr::SyscallRefuseKind(other.refuse)) == "disarm_refused");
    CHECK(src.Armed());
    CHECK(src.PendingRefuse() == tr::SyscallRefuse::kDisarmRefused);
    // The driver confirms the restore: the arm and the trigger are released.
    fake.syscall_disarm_refuse = 0;
    const auto ok = src.Disarm("trc-1");
    CHECK(ok.ok);
    CHECK(!src.Armed());
    CHECK(!fake.syscall_armed);
    CHECK(!etw.Has(L"PryTraceSyscall"));
    CHECK(src.PendingRefuse() == tr::SyscallRefuse::kNone);
    RemoveTree(root);
}

// The PMC source list cannot be read: an unknown trigger (not "not listed"); an absent source stays pmc_source_missing.
void TestTriggerPmcQueryFailureIsNotAbsence()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("pmc_query");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    etw.pmc_query_fail = true;
    tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
    const auto out = src.Arm(ArmSpec("trc-1", 1));
    CHECK(!out.ok);
    CHECK(out.refuse == tr::SyscallRefuse::kUnknown);
    CHECK(out.detail.find("could not be read") != std::string::npos);
    CHECK_EQ(etw.start_calls, 0);
    CHECK(fake.syscall_arm_calls.empty());
    etw.pmc_query_fail = false;
    etw.pmc_listed = false;
    const auto absent = src.Arm(ArmSpec("trc-1", 1));
    CHECK(absent.refuse == tr::SyscallRefuse::kPmcSourceMissing);
    RemoveTree(root);
}

// A refused arm creates nothing on disk: no store directory for a bad store name.
void TestSessionRefusedArmCreatesNoStore()
{
    Rig rig = MakeRig("no_store");
    tr::TraceStartSpec spec = SyscallSpec();
    spec.syscall_preset = tr::SyscallPreset::kCustom;
    spec.syscall_ssn_store = {"NtCreateFil"};
    tr::StartOutcome st = rig.mgr->Start(spec);
    CHECK(!st.ok);
    CHECK_EQ(st.error.kind, std::string("bad_arg"));
    CHECK(st.error.message.find("nearest: NtCreateFile") != std::string::npos);
    CHECK(st.session_id.empty());
    CHECK_EQ(rig.fake->syscall_learn_calls, 0u);
    std::error_code ec;
    size_t sessions_on_disk = 0;
    for (const auto& entry : fs::directory_iterator(rig.root, ec)) {
        if (entry.path().filename().wstring().rfind(L"trc-", 0) == 0) ++sessions_on_disk;
    }
    CHECK_EQ(sessions_on_disk, size_t{0});
    RemoveTree(rig.root);
}

std::vector<Exp> WithoutExport(std::vector<Exp> exps, const std::string& name)
{
    exps.erase(std::remove_if(exps.begin(), exps.end(), [&](const Exp& e) { return e.name == name; }), exps.end());
    return exps;
}

// The SSN map rule: up to 2 unnamed nt and 2 unnamed win32k SSNs pass when no one needs them; a needed or a third
// unnamed SSN refuses the arm, with the counts, the SSN list and the stub bytes in the detail and in the agent log.
void TestSourceUnnamedSsnRule()
{
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("unnamed");

    // One unnamed nt SSN (4), whose stub exists under a non-Nt name: arms; counted only; listed; stub bytes logged.
    {
        auto exps = WithoutExport(NtdllExports(), "NtCreateMutant");
        exps.push_back({"RtlpHiddenStub", 4, 0});
        const auto nt_img = BuildPe(exps);
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        std::vector<std::string> log;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.log = [&log](const std::string& l) { log.push_back(l); };
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(out.ok);
        CHECK(out.unnamed_ssns == (std::vector<uint32_t>{4}));
        bool accepted_line = false;
        for (const std::string& l : log) {
            if (l.find("accepted") == std::string::npos) continue;
            accepted_line = true;
            CHECK(l.find("nt coverage 6/7") != std::string::npos);
            CHECK(l.find("unnamed: 0x4") != std::string::npos);
            CHECK(l.find("0x4=4c 8b d1 b8 04 00 00 00 0f 05 c3") != std::string::npos);   // the stub bytes (16)
        }
        CHECK(accepted_line);
        CHECK(src.Disarm("trc-1").ok);
    }
    // A calibration SSN without a name: refused, named; no logger, no LEARN.
    {
        const auto nt_img = BuildPe(WithoutExport(NtdllExports(), "NtGetCurrentProcessorNumber"));
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(L"", nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK(out.detail.find("NtGetCurrentProcessorNumber") != std::string::npos);
        CHECK_EQ(etw.start_calls, 0);
        CHECK_EQ(fake.syscall_learn_calls, 0u);
    }
    // A third unnamed nt SSN (the table has 8 entries, SSN 7 has no stub): refused after LEARN with the arm undone,
    // and the refusal lists the three, their counts and what stub bytes exist.
    {
        const auto nt_img = BuildPe(WithoutExport(WithoutExport(NtdllExports(), "NtCreateMutant"), "NtAllocateVirtualMemory"));
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_nt_count = 8;
        fake.syscall_nt_arg_bytes = {28, 24, 28, 0, 0, 4, 0, 0};
        FakeEtwSystemLogger etw;
        std::vector<std::string> log;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.log = [&log](const std::string& l) { log.push_back(l); };
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK(out.detail.find("nt coverage 5/8") != std::string::npos);
        CHECK(out.detail.find("3 unnamed") != std::string::npos);
        CHECK(out.detail.find("unnamed: 0x3, 0x4, 0x7") != std::string::npos);
        CHECK(out.detail.find("unmapped SSN stubs: 0x3=(no stub found)") != std::string::npos);
        bool refused_line = false;
        for (const std::string& l : log) {
            if (l.find("refused") != std::string::npos && l.find("0x7") != std::string::npos) refused_line = true;
        }
        CHECK(refused_line);
        CHECK(!fake.syscall_armed);
        CHECK(!etw.Has(L"PryTraceSyscall"));
        CHECK_EQ(fake.syscall_disarm_calls, 1);
    }
    // win32k: two unnamed pass (the probe SSN stays named), three refuse.
    for (uint32_t w32 : {4u, 5u}) {
        const auto nt_img = BuildPe(NtdllExports());
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_w32_count = w32;
        fake.syscall_w32_arg_bytes.assign(w32, 0);
        fake.syscall_w32_arg_bytes[0] = 52;
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(L"", nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        if (w32 == 4) {
            CHECK(out.ok);
            CHECK(out.unnamed_ssns == (std::vector<uint32_t>{0x1002, 0x1003}));
            CHECK(src.Disarm("trc-1").ok);
        } else {
            CHECK(!out.ok);
            CHECK(out.detail.find("win32k coverage 2/5") != std::string::npos);
            CHECK(out.detail.find("unnamed: 0x1002, 0x1003, 0x1004") != std::string::npos);
            CHECK(out.detail.find("0x1002=(no stub found)") != std::string::npos);
        }
    }
    RemoveTree(root);
}

// A stale or incomplete cache is replaced by a rebuild from the stubs, also when it would pass the unnamed rule.
void TestSourceCacheWithUnnamedRebuilds()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("cache_unnamed");
    const std::wstring cache = root + L"\\cache";
    fs::create_directories(cache);
    const char* complete_but_one =
        "# pry ssnmap v1 build=26200.9457 nt=7 w32=2\n0x0000\tNtCreateFile\n0x0001\tNtMapViewOfSection\n"
        "0x0002\tNtCreateThreadEx\n0x0003\tNtAllocateVirtualMemory\n0x0005\tNtQueryInformationProcess\n"
        "0x0006\tNtGetCurrentProcessorNumber\n0x1000\tNtUserCreateWindowEx\n0x1001\tNtUserGetForegroundWindow\n";
    auto write_cache = [&](const char* text) {
        std::ofstream f(cache + L"\\26200.9457.tsv", std::ios::binary | std::ios::trunc);
        f << text;
    };
    {
        // One name short (passes the rule): the images name it, so the rebuilt map wins.
        write_cache(complete_but_one);
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(out.ok);
        CHECK_EQ(out.map_source, std::string("built"));
        CHECK(out.unnamed_ssns.empty());
        CHECK(src.Disarm("trc-1").ok);
    }
    {
        // The same cache with no images to rebuild from: the cache stands, with its unnamed SSN reported.
        write_cache(complete_but_one);
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, {}, {}));
        const auto out = src.Arm(ArmSpec("trc-2", 1));
        CHECK(out.ok);
        CHECK_EQ(out.map_source, std::string("cache"));
        CHECK(out.unnamed_ssns == (std::vector<uint32_t>{4}));
        CHECK(src.Disarm("trc-2").ok);
    }
    {
        // A stale cache that leaves four unnamed (refused by the rule): rebuilt from the images.
        write_cache("# pry ssnmap v1 build=26200.9457 nt=7 w32=2\n0x0002\tNtCreateThreadEx\n0x0005\tNtQueryInformationProcess\n"
                    "0x0006\tNtGetCurrentProcessorNumber\n");
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, nt_img, w_img));
        const auto out = src.Arm(ArmSpec("trc-3", 1));
        CHECK(out.ok);
        CHECK_EQ(out.map_source, std::string("built"));
        CHECK(src.Disarm("trc-3").ok);
    }
    {
        // Stale and nothing to rebuild from: refused, with the counts.
        write_cache("# pry ssnmap v1 build=26200.9457 nt=7 w32=2\n0x0002\tNtCreateThreadEx\n0x0005\tNtQueryInformationProcess\n"
                    "0x0006\tNtGetCurrentProcessorNumber\n");
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(cache, {}, {}));
        const auto out = src.Arm(ArmSpec("trc-4", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK(out.detail.find("rebuild failed") != std::string::npos);
        CHECK(out.detail.find("nt coverage 3/7") != std::string::npos);
    }
    RemoveTree(root);
}

// A session whose map left an SSN unnamed shows it in status (live and stored) and keeps counting it.
void TestSessionStatusShowsUnnamedSsns()
{
    const auto nt_img = BuildPe(WithoutExport(NtdllExports(), "NtCreateMutant"));   // SSN 4 has no name
    Rig rig = MakeRig("unnamed_status", false, &nt_img);
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    auto has_note = [](const tr::StatusOutcome& s) {
        if (!s.ok || s.sessions.size() != 1) return false;
        for (const auto& n : s.sessions[0].coverage_notes) {
            if (n.find("SSNs without a name") != std::string::npos && n.find("0x4") != std::string::npos) return true;
        }
        return false;
    };
    CHECK(has_note(rig.mgr->Status(st.session_id)));    // live
    if (st.ok) CHECK(rig.mgr->Stop(st.session_id, false, "user").ok);
    CHECK(has_note(rig.mgr->Status(st.session_id)));    // stored with the session
    RemoveTree(rig.root);
}

// An unknown store name with no near match lists the popular injection names this build names (at most 10), and no
// other name: NtCreateFile and NtQueryInformationProcess are valid names of the fixture but not injection names.
void TestSourceUnknownNameWithoutNearMatch()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    FakeEtwSystemLogger etw;
    tr::SyscallSourceManager src(fake, etw, SourceOpts(L"", nt_img, w_img));
    auto spec = ArmSpec("trc-x", 1);
    spec.preset = tr::SyscallPreset::kCustom;
    spec.custom_names = {"Zz"};
    const auto out = src.Arm(spec);
    CHECK(!out.ok);
    CHECK_EQ(out.error_kind, std::string("bad_arg"));
    CHECK(out.detail.find("'Zz' (no near match; popular injection names in this build: ") != std::string::npos);
    CHECK(out.detail.find("NtAllocateVirtualMemory") != std::string::npos);
    CHECK(out.detail.find("NtCreateThreadEx") != std::string::npos);
    CHECK(out.detail.find("NtMapViewOfSection") != std::string::npos);
    CHECK(out.detail.find("NtCreateFile") == std::string::npos);
    CHECK(out.detail.find("NtQueryInformationProcess") == std::string::npos);
    size_t commas = 0;
    const size_t at = out.detail.find("popular injection names in this build: ");
    for (size_t i = at; at != std::string::npos && i < out.detail.size(); ++i) commas += out.detail[i] == ',' ? 1 : 0;
    CHECK(commas <= 9);   // at most 10 names
    CHECK_EQ(etw.start_calls, 0);
}

// A calibration stub for the learn-window model. The magic is the generator's (FillCalibrationMagic). The calls of thread
// `tid` reach the fake's window as the driver sees them: the 32 NtQueryInformationProcess samples (args 1..5), then the
// NtCreateThreadEx call (args 1..11), with the SSNs of the LEARN request. `note_events` false: the window never sees them.
// `incidental_before` calls of thread `incidental_tid` come first: NtQueryInformationProcess calls with foreign arguments
// when `incidental_qip` (they take window slots), otherwise calls of another SSN (seen, never kept).
tr::SyscallCalibrateFn ModelCalibration(FakeTraceDriver* fake, uint32_t tid, uint32_t incidental_tid,
                                        uint32_t incidental_before, bool note_events = true,
                                        bool incidental_qip = false)
{
    return [=](const tr::SyscallArmRequest& req, tr::SyscallCalibrationSamples* out, std::string*) {
        tr::FillCalibrationMagic(out);
        const uint32_t incidental_ssn = incidental_qip ? req.ssn_qip : FakeTraceDriver::kFakeOtherSsn;
        for (uint32_t k = 0; k < incidental_before; ++k) {
            const uint64_t foreign[5] = {0x5000u + k, 0x6000u + k, 0x7000u + k, 0x8000u + k, 0x9000u + k};
            fake->NoteCalibCall(incidental_tid, incidental_ssn, foreign, 5);
        }
        out->tid = tid;
        out->wall_ms = 1.25;
        if (note_events) {
            for (uint32_t i = 0; i < out->count; ++i) fake->NoteCalibCall(tid, req.ssn_qip, out->magic[i], 5);
            fake->NoteCalibCall(tid, req.ssn_create_thread_ex, out->magic11, 11);
        }
        for (uint32_t i = 0; i < 33; ++i) {
            tr::SyscallCalibrationCall c;
            c.index = i;
            c.ssn = i < 32 ? req.ssn_qip : req.ssn_create_thread_ex;
            c.arg_count = i < 32 ? 5 : 11;
            for (uint32_t k = 0; k < c.arg_count; ++k) c.args[k] = i < 32 ? out->magic[i][k] : out->magic11[k];
            c.status = 0xC0000008u;
            c.ticks = 1000 + i;
            out->calls.push_back(c);
        }
        return true;
    };
}

struct LogLine {
    std::string text;
    uint32_t commits_so_far = 0;   // SYSCALL_ARM COMMIT calls the driver had seen when the line was written
};

// The calibration runs on a thread of its own: the arming thread's driver calls and syscalls are not learn events, the
// diagnostics are logged only after COMMIT, and the calibration is released when the arm ends.
void TestCalibrationThreadIsolation()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("calib_iso");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    fake.syscall_model_learn_window = true;
    FakeEtwSystemLogger etw;
    std::vector<LogLine> log;
    int finished = 0;
    auto o = SourceOpts(L"", nt_img, w_img);
    o.calibrate_prepare = [](uint32_t* tid, std::string*) {
        *tid = 7777;
        return true;
    };
    o.calibrate_finish = [&finished]() { ++finished; };
    // Many syscalls of the ARMING thread while the window is open, foreign NtQueryInformationProcess calls among them: not
    // the calibration thread's, so neither seen nor kept.
    const uint32_t arming_tid = GetCurrentThreadId();
    o.calibrate = ModelCalibration(&fake, 7777, arming_tid, 50, true, true);
    o.log = [&log, &fake](const std::string& l) { log.push_back({l, fake.syscall_commit_calls}); };
    tr::SyscallSourceManager src(fake, etw, o);
    const auto out = src.Arm(ArmSpec("trc-1", 1));
    CHECK(out.ok);
    // The LEARN request: the calibration thread and the SSNs the window filters on (fixture: QIP 5, CreateThreadEx 2,
    // NtGetCurrentProcessorNumber 6, the learn filler). The COMMIT carries the 32 samples.
    const tr::SyscallArmRequest& learn = fake.syscall_arm_calls.back();
    CHECK_EQ(learn.calib_tid, 7777u);
    CHECK_EQ(learn.ssn_qip, 5u);
    CHECK_EQ(learn.ssn_create_thread_ex, 2u);
    CHECK_EQ(learn.ssn_get_cpu, 6u);
    CHECK_EQ(fake.syscall_learn_seen, 33u);   // the 33 calls of the calibration thread, and nothing else of it
    CHECK_EQ(fake.syscall_learn_kept, 33u);
    CHECK_EQ(fake.syscall_commit_requests.back().magic_count, 32u);
    CHECK_EQ(fake.syscall_commit_requests.back().magic[31][0], 0xA5A5000000001F11ull);
    CHECK_EQ(finished, 1);
    // Diagnostics: the thread, every call, the replies and the stats, all written after COMMIT.
    size_t calls = 0;
    bool summary = false, learn_out = false, commit_out = false, stats_learn = false, stats_commit = false;
    for (const LogLine& l : log) {
        CHECK_EQ(l.commits_so_far, 1u);                                   // nothing logged before COMMIT
        if (l.text.find("syscall calibration call ") == 0) ++calls;
        if (l.text.find("CalibTid=7777") != std::string::npos) summary = true;
        if (l.text.find("syscall ARM_OUT LEARN: ") == 0) learn_out = true;
        if (l.text.find("syscall ARM_OUT COMMIT: ") == 0) commit_out = true;
        if (l.text.find("syscall STATS after LEARN: ") == 0) stats_learn = true;
        if (l.text.find("syscall STATS after COMMIT: ") == 0) stats_commit = true;
    }
    CHECK_EQ(calls, size_t{33});
    CHECK(summary && learn_out && stats_learn);
    CHECK(commit_out);                   // the COMMIT reply too
    CHECK(!stats_commit);                // only a refused COMMIT reads the stats again
    if (!log.empty()) {
        // The call lines carry index, ssn, args, status and tsc ticks (the 11-argument call: the generator's magic11).
        bool found = false;
        for (const LogLine& l : log) {
            if (l.text.find("syscall calibration call 32: ssn=0x2 args=0xd0d0000000000001,0x100000,0xe1e1000000000002") == 0 &&
                l.text.find("status=0xc0000008 tsc_ticks=1032") != std::string::npos) {
                found = true;
            }
        }
        CHECK(found);
    }
    CHECK(src.Disarm("trc-1").ok);
    RemoveTree(root);
}

// The learn window keeps the first PRY_SYS_LEARN_WINDOW_MAX (64) events of the calibration thread that are
// NtQueryInformationProcess or NtCreateThreadEx calls. Every other call of that thread is seen (WinSeen) and takes no
// slot. The refusals carry the driver's COMMIT analysis: its reason, sub-stage and matched count.
void TestCalibrationIncidentalSyscallsRefusal()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const uint32_t self = GetCurrentThreadId();
    {
        // The legacy shape (the arming thread IS the calibration thread): the driver's own calls on it between LEARN and
        // the magic calls (STATS, CONFIG, SSNMAP) are other SSNs. They are seen and never kept: the 33 magic events fill
        // 33 of 64 slots and the arm succeeds.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate = ModelCalibration(&fake, self, self, 0);
        tr::SyscallSourceManager src(fake, etw, o);
        CHECK(src.Arm(ArmSpec("trc-1", 1)).ok);
        CHECK_EQ(fake.syscall_learn_kept, 33u);
        CHECK(fake.syscall_learn_seen > 33u);
        CHECK(src.Disarm("trc-1").ok);
    }
    {
        // 40 NtQueryInformationProcess calls with foreign arguments on the calibration thread, before the magic calls:
        // they take the first 40 of the 64 slots, the 24 magic samples that follow are the only ones kept. The driver's
        // too_few_matched: 24 of 32 samples, and the tolerance is 4. The window was full, so the NtCreateThreadEx call
        // (the 65th kept event) is not in it.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        std::vector<LogLine> log;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate = ModelCalibration(&fake, self, self, 40, true, true);
        o.log = [&log, &fake](const std::string& l) { log.push_back({l, fake.syscall_commit_calls}); };
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK_EQ(out.driver_reason, 16u);
        CHECK(out.detail.find("reason 16") != std::string::npos);
        CHECK(out.detail.find("calibration thread " + std::to_string(self) + " made 33 calls") != std::string::npos);
        CHECK(out.detail.find("the driver captured 64 learn events") != std::string::npos);
        CHECK(out.detail.find("31 more than the calls") != std::string::npos);
        CHECK(out.detail.find("window keeps the first 64") != std::string::npos);
        CHECK(out.detail.find("0xc0000008 x33") != std::string::npos);
        CHECK(out.detail.find("stage commit sub-stage too_few_matched (4)") != std::string::npos);
        CHECK(out.detail.find("matched 24 of 32 magic samples") != std::string::npos);
        CHECK(!fake.syscall_armed);
        CHECK(!etw.Has(L"PryTraceSyscall"));
        bool commit_logged = false, stats_logged = false, refused_logged = false;
        for (const LogLine& l : log) {
            if (l.text.find("syscall ARM_OUT COMMIT: ") == 0 && l.text.find("reason=16") != std::string::npos &&
                l.text.find("stage=commit sub=too_few_matched") != std::string::npos) {
                commit_logged = true;
            }
            if (l.text.find("syscall STATS after COMMIT: ") == 0 &&
                l.text.find("calib_sub=too_few_matched calib_matched=24") != std::string::npos) {
                stats_logged = true;
            }
            if (l.text.find("syscall arm refused (calibration_failed): ") == 0) refused_logged = true;
        }
        CHECK(commit_logged && stats_logged && refused_logged);
    }
    {
        // 32 foreign calls before the magic: the 64 slots hold them and the 32 magic QIP calls, so every sample is matched
        // (the driver's offsets and consistency pass). The NtCreateThreadEx call finds no slot: no_cte (7).
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate = ModelCalibration(&fake, self, self, 32, true, true);
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK_EQ(out.driver_reason, 16u);
        CHECK(out.detail.find("stage commit sub-stage no_cte (7)") != std::string::npos);
        CHECK(out.detail.find("matched 32 of 32 magic samples") != std::string::npos);
        CHECK(out.detail.find("the driver captured 64 learn events") != std::string::npos);
        CHECK(!fake.syscall_armed);
    }
    {
        // The same 40 incidental syscalls of the calibration thread, but another SSN: seen, never kept. The magic events
        // take their 33 slots and the arm succeeds.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate = ModelCalibration(&fake, self, self, 40);
        tr::SyscallSourceManager src(fake, etw, o);
        CHECK(src.Arm(ArmSpec("trc-1", 1)).ok);
        CHECK_EQ(fake.syscall_learn_kept, 33u);
        CHECK(fake.syscall_learn_seen >= 73u);   // 40 other calls + 33 magic calls (+ the driver's own)
        CHECK(src.Disarm("trc-1").ok);
    }
    {
        // The same incidental syscalls on the arming thread while a calibration thread of its own makes the calls, foreign
        // NtQueryInformationProcess calls included: not its events, so arms.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate_prepare = [](uint32_t* tid, std::string*) {
            *tid = 7777;
            return true;
        };
        o.calibrate = ModelCalibration(&fake, 7777, self, 40, true, true);
        tr::SyscallSourceManager src(fake, etw, o);
        CHECK(src.Arm(ArmSpec("trc-1", 1)).ok);
        CHECK_EQ(fake.syscall_learn_kept, 33u);
        CHECK(src.Disarm("trc-1").ok);
    }
    {
        // Nothing learned for the calibration thread (the trigger is silent): reason 13, with the counts.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate_prepare = [](uint32_t* tid, std::string*) {
            *tid = 7777;
            return true;
        };
        // The calls came from another thread: the arm stops before COMMIT (the calls would not be learned at all).
        o.calibrate = ModelCalibration(&fake, 8888, self, 0);
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
        CHECK(out.detail.find("made on thread 8888, not on the calibration thread 7777") != std::string::npos);
        CHECK_EQ(fake.syscall_commit_calls, 0u);
        CHECK(!fake.syscall_armed);
        CHECK(!fake.syscall_learning);   // DISARM cancelled the learn window
    }
    {
        // Nothing learned for the calibration thread (the trigger is silent): reason 13, with the counts. The calls are
        // made (33 calls are listed) but the window holds no event of the calibration thread.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate_prepare = [](uint32_t* tid, std::string*) {
            *tid = 7777;
            return true;
        };
        o.calibrate = ModelCalibration(&fake, 7777, self, 0, false);
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK_EQ(out.driver_reason, 13u);
        CHECK(out.detail.find("the driver captured 0 learn events") != std::string::npos);
        CHECK(out.detail.find("33 fewer than the calls made") != std::string::npos);
        CHECK(out.detail.find("sub-stage no_events (1)") != std::string::npos);
    }
    {
        // The calibration thread's only learn-window events are other SSNs (seen, no slot): nothing kept, so the COMMIT
        // analysis reports reason 16 with sub-stage no_events (1). The 33 magic calls are not in the window at all.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        fake.syscall_model_learn_window = true;
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(L"", nt_img, w_img);
        o.calibrate_prepare = [](uint32_t* tid, std::string*) {
            *tid = 7777;
            return true;
        };
        o.calibrate = ModelCalibration(&fake, 7777, 7777, 40, false);
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(!out.ok);
        CHECK_EQ(out.driver_reason, 16u);
        CHECK(out.detail.find("the driver captured 0 learn events") != std::string::npos);
        CHECK(out.detail.find("33 fewer than the calls made") != std::string::npos);
        CHECK(out.detail.find("stage commit sub-stage no_events (1)") != std::string::npos);
        CHECK_EQ(fake.syscall_learn_seen, 40u);   // the 40 other calls, seen; the magic calls were not made
        CHECK_EQ(fake.syscall_learn_kept, 0u);
        CHECK(!fake.syscall_armed);
    }
}

// No LEARN was sent (the calibration thread could not be prepared): nothing is logged as calibration diagnostics, and
// the arm refuses without touching the driver's learn window.
void TestCalibrationNoDiagnosticsWithoutLearn()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("calib_noprep");
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    fake.syscall_model_learn_window = true;
    FakeEtwSystemLogger etw;
    std::vector<LogLine> log;
    auto o = SourceOpts(L"", nt_img, w_img);
    o.calibrate_prepare = [](uint32_t* tid, std::string* err) {
        *tid = 7777;
        if (err) *err = "no thread (test)";
        return false;
    };
    o.log = [&log, &fake](const std::string& l) { log.push_back({l, fake.syscall_commit_calls}); };
    tr::SyscallSourceManager src(fake, etw, o);
    const auto out = src.Arm(ArmSpec("trc-1", 1));
    CHECK(!out.ok);
    CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
    CHECK_EQ(fake.syscall_learn_calls, 0u);
    CHECK(!etw.Has(L"PryTraceSyscall"));
    for (const LogLine& l : log) {
        CHECK(l.text.find("CalibTid=") == std::string::npos);
        CHECK(l.text.find("syscall calibration") == std::string::npos);
    }
    RemoveTree(root);
}

// ARM_OUT.Stage packs the calibration stage (low 16 bits) and the COMMIT sub-stage (high 16 bits): the split the comm
// layer applies to every ARM reply (SplitArmStage). A refusal at COMMIT names both.
void TestArmStageSplit()
{
    uint32_t stage = 0, sub = 0;
    tr::SplitArmStage(PRY_SYS_STAGE_COMMIT | (11u << PRY_SYS_SUB_SHIFT), &stage, &sub);
    CHECK_EQ(stage, 3u);
    CHECK_EQ(sub, 11u);
    tr::SplitArmStage(PRY_SYS_STAGE_COMMIT | (PRY_SYS_SUB_NO_EVENTS << PRY_SYS_SUB_SHIFT), &stage, &sub);
    CHECK_EQ(stage, 3u);
    CHECK_EQ(sub, 1u);
    tr::SplitArmStage(PRY_SYS_STAGE_LEARN, &stage, &sub);   // no sub-stage: the high half is zero
    CHECK_EQ(stage, 2u);
    CHECK_EQ(sub, 0u);
}

// The generated magic has the properties the driver's analysis relies on (PrySysArgMatch, PrySysAnalyzeLearn): for args
// 1..5 the full values are distinct, and the low dwords (what a stack argument compares) are distinct across the 32
// samples; the 11-argument call's low dwords are distinct too. The values are the generator's contract (FillMagic).
void TestCalibrationMagicProperties()
{
    tr::SyscallCalibrationSamples s;
    tr::FillCalibrationMagic(&s);
    CHECK_EQ(s.count, 32u);
    std::string why;
    CHECK(tr::CalibrationMagicDistinct(s, &why));
    for (uint32_t j = 0; j < 5; ++j) {
        std::set<uint64_t> full;
        std::set<uint32_t> low;
        for (uint32_t i = 0; i < s.count; ++i) {
            full.insert(s.magic[i][j]);
            low.insert(static_cast<uint32_t>(s.magic[i][j]));
        }
        CHECK_EQ(full.size(), size_t{32});
        CHECK_EQ(low.size(), size_t{32});
    }
    std::set<uint32_t> low11;
    for (uint32_t k = 0; k < 11; ++k) low11.insert(static_cast<uint32_t>(s.magic11[k]));
    CHECK_EQ(low11.size(), size_t{11});
    CHECK_EQ(s.magic[0][0], 0xA5A5000000000011ull);
    CHECK_EQ(s.magic[31][0], 0xA5A5000000001F11ull);
    CHECK_EQ(s.magic11[0], 0xD0D0000000000001ull);
    CHECK_EQ(s.magic11[6], 0xC5ull);
    // The magic the agent refuses locally: a repeated low dword of args 1..5, or of the 11-argument call.
    tr::SyscallCalibrationSamples dup = s;
    dup.magic[9][2] = dup.magic[5][2];
    CHECK(!tr::CalibrationMagicDistinct(dup, &why));
    CHECK(why.find("argument 3 low dword repeats in samples 5 and 9") != std::string::npos);
    tr::SyscallCalibrationSamples dup11 = s;
    dup11.magic11[7] = dup11.magic11[2] | (1ull << 40);   // the same low dword, a different qword
    CHECK(!tr::CalibrationMagicDistinct(dup11, &why));
    CHECK(why.find("NtCreateThreadEx argument 3 low dword repeats argument 8") != std::string::npos);
    tr::SyscallCalibrationSamples none = s;
    none.count = 0;
    CHECK(!tr::CalibrationMagicDistinct(none, &why));
}

// FillSyscallArmIn is the one place the SYSCALL_ARM input block is built. Every field the driver reads is set from the
// request; the fields the agent leaves to the driver (HookId, HeaderA/B) and Reserved[] are zero, whatever the buffer held.
void TestSyscallArmInFill()
{
    tr::SyscallCalibrationSamples s;
    tr::FillCalibrationMagic(&s);
    tr::SyscallArmRequest req;
    req.session = 2;
    req.phase = 2;   // COMMIT
    req.flags = 0x5u;
    req.table_version = 0x1234u;
    req.build = 26200;
    req.ubr = 9457;
    req.calib_pid = 4321;
    req.calib_tid = 7777;
    req.ssn_qip = 5;
    req.ssn_create_thread_ex = 2;
    req.ssn_get_cpu = 6;
    req.magic_count = s.count;
    std::copy(&s.magic[0][0], &s.magic[0][0] + 32 * 5, &req.magic[0][0]);
    std::copy(std::begin(s.magic11), std::end(s.magic11), std::begin(req.magic11));
    req.vbs_running = true;

    PRY_SYS_ARM_IN in;
    std::memset(&in, 0xAB, sizeof(in));   // garbage: every byte the fill does not set must come out zero
    tr::FillSyscallArmIn(req, &in);
    CHECK_EQ(sizeof(PRY_SYS_ARM_IN), size_t{1440});
    CHECK_EQ(in.SessionId, 2u);
    CHECK_EQ(in.Phase, 2u);
    CHECK((in.Flags & PRY_SYS_ARMF_VBS_RUNNING) != 0u);
    CHECK_EQ(in.Flags & ~PRY_SYS_ARMF_VBS_RUNNING, 0x5u);
    CHECK_EQ(in.TableVersion, 0x1234u);
    CHECK_EQ(in.Build, 26200u);
    CHECK_EQ(in.Ubr, 9457u);
    CHECK_EQ(in.CalibPid, 4321u);
    CHECK_EQ(in.CalibTid, 7777u);
    CHECK_EQ(in.SsnQip, 5u);
    CHECK_EQ(in.SsnCreateThreadEx, 2u);
    CHECK_EQ(in.SsnGetCpu, 6u);
    CHECK_EQ(in.MagicCount, 32u);
    CHECK_EQ(in.HookId, 0u);
    CHECK_EQ(in.HeaderA, 0u);
    CHECK_EQ(in.HeaderB, 0u);
    CHECK_EQ(in.Reserved[0], 0u);
    CHECK_EQ(in.Reserved[1], 0u);
    CHECK(std::memcmp(in.Magic, req.magic, sizeof(in.Magic)) == 0);
    CHECK(std::memcmp(in.Magic11, req.magic11, sizeof(in.Magic11)) == 0);
}

// The agent refuses a calibration whose magic repeats a low dword before COMMIT: the driver would refuse it as BAD_ARG
// (sub-stage magic_not_unique), and the calls it would have learned are not sent. The LEARN was sent; the arm is undone.
void TestCalibrationMagicNotDistinctRefused()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    FakeTraceDriver fake;
    UseMatchingTable(fake);
    fake.syscall_model_learn_window = true;
    FakeEtwSystemLogger etw;
    auto o = SourceOpts(L"", nt_img, w_img);
    o.calibrate_prepare = [](uint32_t* tid, std::string*) {
        *tid = 7777;
        return true;
    };
    o.calibrate = [](const tr::SyscallArmRequest&, tr::SyscallCalibrationSamples* out, std::string*) {
        tr::FillCalibrationMagic(out);
        out->magic[9][2] = out->magic[5][2];   // sample 9 repeats sample 5's argument 3
        out->tid = 7777;
        return true;
    };
    tr::SyscallSourceManager src(fake, etw, o);
    const auto out = src.Arm(ArmSpec("trc-1", 1));
    CHECK(!out.ok);
    CHECK(out.refuse == tr::SyscallRefuse::kCalibrationFailed);
    CHECK(out.detail.find("calibration magic is not distinct: argument 3 low dword repeats in samples 5 and 9") !=
          std::string::npos);
    CHECK(out.detail.find("magic_not_unique") != std::string::npos);
    CHECK_EQ(fake.syscall_learn_calls, 1u);
    CHECK_EQ(fake.syscall_commit_calls, 0u);
    CHECK(!fake.syscall_armed);
    CHECK(!etw.Has(L"PryTraceSyscall"));
}

// The fake driver's COMMIT verdicts, straight from the requests (no agent in between). The window and the analysis give
// the driver's reason and sub-stage (ARM_OUT.Stage high half), and a window that validates arms.
void TestFakeDriverLearnVerdicts()
{
    // LEARN for thread 7777: the fixture's SSNs (QIP 5, CreateThreadEx 2).
    auto learn_of = []() {
        tr::SyscallArmRequest r;
        r.session = 1;
        r.phase = 1;   // LEARN
        r.calib_tid = 7777;
        r.ssn_qip = 5;
        r.ssn_create_thread_ex = 2;
        r.ssn_get_cpu = 6;
        return r;
    };
    // COMMIT of the generator's magic.
    tr::SyscallCalibrationSamples s;
    tr::FillCalibrationMagic(&s);
    tr::SyscallArmRequest commit = learn_of();
    commit.phase = 2;   // COMMIT
    commit.magic_count = s.count;
    std::copy(&s.magic[0][0], &s.magic[0][0] + 32 * 5, &commit.magic[0][0]);
    std::copy(std::begin(s.magic11), std::end(s.magic11), std::begin(commit.magic11));
    // The calls of the calibration thread: the 32 QIP samples, then the NtCreateThreadEx call unless `cte` is false.
    auto feed = [&s](FakeTraceDriver& f, const tr::SyscallArmRequest& l, bool cte, const uint64_t* cte_args) {
        for (uint32_t i = 0; i < s.count; ++i) f.NoteCalibCall(7777, l.ssn_qip, s.magic[i], 5);
        if (cte) f.NoteCalibCall(7777, l.ssn_create_thread_ex, cte_args ? cte_args : s.magic11, 11);
    };
    tr::SyscallArmReply reply;
    std::string err;
    {
        // The window validates: installed, the analysis matched every sample.
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        CHECK(fake.SyscallArmLearn(learn_of(), &reply, &err));
        feed(fake, learn_of(), true, nullptr);
        CHECK(fake.SyscallArmCommit(commit, &reply, &err));
        CHECK(fake.syscall_armed);
        CHECK_EQ(fake.syscall_last_calib_sub, 0u);
        CHECK_EQ(fake.syscall_last_calib_matched, 32u);
    }
    {
        // A repeated low dword of args 1..5: BAD_ARG with sub-stage magic_not_unique (11), at the COMMIT stage.
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        CHECK(fake.SyscallArmLearn(learn_of(), &reply, &err));
        feed(fake, learn_of(), true, nullptr);
        tr::SyscallArmRequest bad = commit;
        bad.magic[7][1] = bad.magic[3][1];
        CHECK(!fake.SyscallArmCommit(bad, &reply, &err));
        CHECK_EQ(reply.reason, 14u);
        CHECK_EQ(reply.stage, 3u);
        CHECK_EQ(reply.fail_sub, 11u);
        CHECK(!fake.syscall_armed);
    }
    {
        // No event of the calibration thread: trigger silent (13), sub-stage no_events (1).
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        CHECK(fake.SyscallArmLearn(learn_of(), &reply, &err));
        CHECK(!fake.SyscallArmCommit(commit, &reply, &err));
        CHECK_EQ(reply.reason, 13u);
        CHECK_EQ(reply.fail_sub, 1u);
        CHECK_EQ(reply.learn_events, 0u);
    }
    {
        // Only other SSNs were seen: nothing kept, reason 16 with no_events (1).
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        CHECK(fake.SyscallArmLearn(learn_of(), &reply, &err));
        const uint64_t args[3] = {1, 2, 3};
        for (uint32_t i = 0; i < 3; ++i) fake.NoteCalibCall(7777, FakeTraceDriver::kFakeOtherSsn, args, 3);
        CHECK(!fake.SyscallArmCommit(commit, &reply, &err));
        CHECK_EQ(reply.reason, 16u);
        CHECK_EQ(reply.fail_sub, 1u);
        CHECK_EQ(reply.learn_events, 0u);
        CHECK_EQ(fake.syscall_learn_seen, 3u);
    }
    {
        // The 32 samples are there but the NtCreateThreadEx call is missing: no_cte (7).
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        CHECK(fake.SyscallArmLearn(learn_of(), &reply, &err));
        feed(fake, learn_of(), false, nullptr);
        CHECK(!fake.SyscallArmCommit(commit, &reply, &err));
        CHECK_EQ(reply.reason, 16u);
        CHECK_EQ(reply.fail_sub, 7u);
        CHECK_EQ(fake.syscall_last_calib_matched, 32u);
    }
    {
        // The NtCreateThreadEx call's argument 7 (stack, low dword) is not the learned one: the 11-argument sample does not
        // read back args 1..11 at the learned offsets: cte_not_contig (8).
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        CHECK(fake.SyscallArmLearn(learn_of(), &reply, &err));
        uint64_t cte[11];
        std::copy(std::begin(s.magic11), std::end(s.magic11), std::begin(cte));
        cte[6] = 0;
        feed(fake, learn_of(), true, cte);
        CHECK(!fake.SyscallArmCommit(commit, &reply, &err));
        CHECK_EQ(reply.reason, 16u);
        CHECK_EQ(reply.fail_sub, 8u);
    }
    {
        // LEARN validation: a LEARN without the calibration thread, or with equal SSNs, is refused (BAD_ARG).
        FakeTraceDriver fake;
        fake.syscall_model_learn_window = true;
        tr::SyscallArmRequest no_tid = learn_of();
        no_tid.calib_tid = 0;
        CHECK(!fake.SyscallArmLearn(no_tid, &reply, &err));
        CHECK_EQ(reply.reason, 14u);
        tr::SyscallArmRequest same = learn_of();
        same.ssn_create_thread_ex = same.ssn_qip;
        CHECK(!fake.SyscallArmLearn(same, &reply, &err));
        CHECK_EQ(reply.reason, 14u);
    }
}

// The real calibration thread: a thread of its own, parked before the calls, exactly 32 + 1 calls with the magic
// arguments unchanged, results recorded, released afterwards (also when no calls were made).
void TestCalibrationThreadReal()
{
    {
        tr::SyscallCalibThread t(5, 2);
        std::string err;
        CHECK(t.Start(&err));
        CHECK(t.Tid() != 0 && t.Tid() != GetCurrentThreadId());
        tr::SyscallCalibrationSamples s;
        CHECK(t.Run(&s, &err));
        CHECK_EQ(s.count, 32u);
        CHECK_EQ(s.tid, t.Tid());
        CHECK_EQ(s.calls.size(), size_t{33});
        for (size_t i = 0; i < s.calls.size() && i < 33; ++i) {
            const auto& c = s.calls[i];
            CHECK_EQ(c.index, static_cast<uint32_t>(i));
            CHECK_EQ(c.arg_count, i < 32 ? 5u : 11u);
            CHECK_EQ(c.ssn, i < 32 ? 5u : 2u);
            for (uint32_t k = 0; k < c.arg_count; ++k) {
                CHECK_EQ(c.args[k], i < 32 ? s.magic[i][k] : s.magic11[k]);   // passed unchanged
            }
            CHECK((c.status & 0x80000000u) != 0);   // every call fails before it has a side effect
            CHECK(c.ticks > 0);
        }
        // The magic values are the ones of the contract: unique per sample, handle first.
        CHECK_EQ(s.magic[0][0], 0xA5A5000000000011ull);
        CHECK_EQ(s.magic[31][0], 0xA5A5000000001F11ull);
        CHECK_EQ(s.magic11[0], 0xD0D0000000000001ull);
        CHECK_EQ(s.magic11[6], 0xC5ull);
        t.Finish();
        t.Finish();   // idempotent
    }
    {
        tr::SyscallCalibThread t(5, 2);   // started and abandoned: the destructor releases the parked thread
        std::string err;
        CHECK(t.Start(&err));
        CHECK(t.Tid() != 0);
    }
}

// A session stopped while the restore is refused: Stop succeeds (the session is stopped in the driver), the session shows
// the typed reason, a new syscall start is refused with it, and the drain pass retries the restore once the driver agrees.
void TestSessionRestoreRefusedThenRetried()
{
    Rig rig = MakeRig("restore_retry");
    tr::StartOutcome st = rig.mgr->Start(SyscallSpec());
    CHECK(st.ok);
    rig.fake->syscall_disarm_refuse = 18;   // STUCK
    tr::StopOutcome stop = rig.mgr->Stop(st.session_id, false, "user");
    CHECK(stop.ok);
    CHECK(rig.fake->syscall_armed);                        // the arm is still held
    CHECK(rig.etw->Has(L"PryTraceSyscall"));
    tr::StatusOutcome status = rig.mgr->Status(st.session_id);
    CHECK(status.ok && status.sessions.size() == 1);
    if (status.ok && status.sessions.size() == 1) {
        CHECK_EQ(status.sessions[0].syscall_state, std::string("stuck"));
        CHECK_EQ(status.sessions[0].syscall_refuse_reason, std::string("stuck"));
    }
    tr::StartOutcome second = rig.mgr->Start(SyscallSpec());
    CHECK(!second.ok);
    CHECK_EQ(second.error.kind, std::string("stuck"));
    CHECK_EQ(rig.fake->syscall_start_calls, 1);            // the refused start never reached the driver
    // The driver drains: the drain pass retries the restore (at most once a second).
    rig.fake->syscall_disarm_refuse = 0;
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    rig.mgr->DrainOnce();
    CHECK(!rig.fake->syscall_armed);
    CHECK(!rig.etw->Has(L"PryTraceSyscall"));
    // The restore was confirmed: the stored "stuck" of the stopped session is history, not a held hook.
    status = rig.mgr->Status(st.session_id);
    CHECK(status.ok && status.sessions.size() == 1);
    if (status.ok && status.sessions.size() == 1) {
        CHECK_EQ(status.sessions[0].syscall_state, std::string("stopped"));
        CHECK(status.sessions[0].syscall_refuse_reason.empty());
    }
    tr::StartOutcome third = rig.mgr->Start(SyscallSpec());
    CHECK(third.ok);
    if (third.ok) rig.mgr->Stop(third.session_id, false, "user");
    RemoveTree(rig.root);
}

// The default VBS decision over a fake Win32_DeviceGuard result source (no vbs_configured override). The rig that
// failed live answered status 0 with SecurityServicesRunning = [0]: that must arm. The registry (Enabled=0 or 1) is not
// an input, so "status 0 + registry 0" is the same facts as "status 0" and arms; a configured-only VBS arms too.
void TestVbsDefaultDecisionOverFakeWmi()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("vbs_wmi");
    struct Case {
        const char* name;
        bool status_read;
        uint32_t status;
        bool running_read;
        std::vector<uint32_t> running;
        bool wmi_answers;
        bool expect_refuse;
    };
    const Case cases[] = {
        {"[0] arms", true, 0, true, {0}, true, false},
        {"[] arms", true, 0, true, {}, true, false},
        {"[1] refuses", true, 0, true, {1}, true, true},
        {"[2] refuses", true, 0, true, {2}, true, true},
        {"[0,2] refuses", true, 0, true, {0, 2}, true, true},
        {"status 0 and registry 0 arms", true, 0, true, {0}, true, false},
        {"status 1 refuses", true, 1, true, {0}, true, true},
        {"status 2 refuses", true, 2, true, {0}, true, true},
        {"WMI gave no answer: fail closed", false, 0, false, {}, false, true},
        {"status unreadable: fail closed", false, 0, true, {0}, true, true},
        {"services unreadable: fail closed", true, 0, false, {}, true, true},
    };
    for (const Case& c : cases) {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(root, nt_img, w_img);
        o.vbs_configured = nullptr;   // the default decision, over the fake source
        o.read_vbs_wmi = [c](tr::VbsWmiFacts* f, std::string* err) {
            if (!c.wmi_answers) {
                if (err) *err = "WMI service not running";
                return false;
            }
            f->status_read = c.status_read;
            f->status = c.status;
            f->running_read = c.running_read;
            f->running = c.running;
            return true;
        };
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        if (c.expect_refuse) {
            CHECK(!out.ok);
            CHECK(out.refuse == tr::SyscallRefuse::kVbsHvciOn);
            CHECK_EQ(etw.start_calls, 0);                 // refused before the logger
            CHECK(fake.syscall_arm_calls.empty());
            if (!c.wmi_answers) {
                CHECK(out.detail.find("could not be read") != std::string::npos);
                CHECK(out.detail.find("unknown") != std::string::npos);
                CHECK(out.detail.find("WMI service not running") != std::string::npos);
            }
        } else {
            CHECK(out.ok);
            if (out.ok) CHECK(src.Disarm("trc-1").ok);
        }
        if (g_failures != 0) std::printf("  vbs case: %s\n", c.name);
    }
    RemoveTree(root);
}

// The other pre-arm gates do not pass because something is present: an unreadable build refuses, a restore refused
// for any reason but a session hold keeps the arm (a session hold keeps it too, and is not a pending refusal).
void TestGatesFailClosed()
{
    const auto nt_img = BuildPe(NtdllExports());
    const auto w_img = BuildPe(Win32uExports());
    const std::wstring root = NewRoot("gates_closed");
    {
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(root, nt_img, w_img);
        o.read_build = [](uint32_t*, uint32_t*) { return false; };   // CurrentBuild / UBR unreadable
        tr::SyscallSourceManager src(fake, etw, o);
        const auto out = src.Arm(ArmSpec("trc-1", 1));
        CHECK(out.refuse == tr::SyscallRefuse::kBuildNotAllowlisted);
        CHECK(out.detail.find("could not be read") != std::string::npos);
        CHECK_EQ(etw.start_calls, 0);
    }
    {
        // An allow-list that names another build does not pass the pinned one.
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        auto o = SourceOpts(root, nt_img, w_img);
        o.build_allowlist = {"26200", "26200.94570", "26100.9457"};
        tr::SyscallSourceManager src(fake, etw, o);
        CHECK(src.Arm(ArmSpec("trc-1", 1)).refuse == tr::SyscallRefuse::kBuildNotAllowlisted);
        CHECK_EQ(etw.start_calls, 0);
    }
    {
        // A session still holds the arm: DISARM is refused with sessions_hold_arm; nothing is forgotten and no
        // typed refusal is pending (the caller stops the session first).
        FakeTraceDriver fake;
        UseMatchingTable(fake);
        FakeEtwSystemLogger etw;
        tr::SyscallSourceManager src(fake, etw, SourceOpts(root, nt_img, w_img));
        CHECK(src.Arm(ArmSpec("trc-1", 2)).ok);
        fake.syscall_held_slot = 2;
        const auto d = src.Disarm("trc-1");
        CHECK(!d.ok);
        CHECK(d.refuse == tr::SyscallRefuse::kNone);
        CHECK(src.Armed());
        CHECK(etw.Has(L"PryTraceSyscall"));
        CHECK(src.PendingRefuse() == tr::SyscallRefuse::kNone);
        fake.syscall_held_slot = 0;
        CHECK(src.Disarm("trc-1").ok);
        CHECK(!src.RestoredAfterRefusal("trc-1"));   // it was never a refused restore
    }
    RemoveTree(root);
}

// -------------------------------------------------------------------- main ----

struct Case {
    const char* name;
    void (*fn)();
};

}  // namespace

int main()
{
    const Case cases[] = {
        {"preset and refusal names", TestPresetAndRefusalNames},
        {"categories and object ops", TestCategoriesAndObjectOps},
        {"policy presets", TestPolicyPresets},
        {"decode kinds", TestDecodeKinds},
        {"build allow-list", TestBuildAllowlist},
        {"syscall name table", TestSyscallNameTable},
        {"stub scan", TestStubScan},
        {"stub scan rejects damage", TestStubScanRejectsDamage},
        {"map validation", TestMapValidation},
        {"cache round trip", TestCacheRoundTrip},
        {"trigger ownership", TestTriggerOwnership},
        {"trigger pmc failure", TestTriggerPmcFailureLeavesNothingRunning},
        {"trigger collision retry", TestTriggerCollisionRetry},
        {"trigger pmc source missing", TestTriggerPmcSourceMissing},
        {"trigger orphan cleanup", TestTriggerOrphanCleanup},
        {"source gates", TestSourceGates},
        {"source arm and disarm", TestSourceArmDisarm},
        {"source refusal mapping", TestSourceRefusalMapping},
        {"source calibration and unavailable", TestSourceCalibrationAndUnavailable},
        {"source cache reuse and rebuild", TestSourceCacheReuseAndRebuild},
        {"source shutdown never leaves logger", TestSourceDisarmNeverLeavesLogger},
        {"decode syscall record", TestDecodeSyscallRecord},
        {"decode syscall damage", TestDecodeSyscallDamage},
        {"decode syscall fuzz", TestDecodeSyscallFuzz},
        {"session start stop counts", TestSessionStartStopCounts},
        {"session refusal undoes start", TestSessionRefusalUndoesStart},
        {"session class gating", TestSessionClassGating},
        {"session lease expiry", TestSessionLeaseExpiryReleasesLogger},
        {"session orphan cleanup at start", TestSessionOrphanCleanupAtStart},
        {"session shutdown stops logger", TestSessionShutdownStopsLogger},
        {"session stop with cap reason releases", TestSessionStopWithCapReasonReleasesLogger},
        {"session smoke check failure undoes start", TestSmokeCheckFailureUndoesStart},
        {"session smoke check passes exact count", TestSmokeCheckPassesWithExactCount},
        {"vbs refusal before the trigger", TestVbsRefusalBeforeTrigger},
        {"stats tail syscall fields (312 bytes)", TestStatsTailSyscallFields},
        {"driver reason mapping", TestDriverReasonMapping},
        {"source ArgUnit aborts calibration", TestSourceArgUnitAborts},
        {"session START while stuck", TestSessionStartStuck},
        {"decode partial name", TestDecodePartialName},
        {"decode args capped", TestDecodeArgsCapped},
        {"source store names before the gates", TestSourceNamesBeforeGates},
        {"vbs wmi decision", TestVbsWmiDecision},
        {"nearest syscall names", TestNearestSyscallNames},
        {"source unknown name nearest", TestSourceUnknownNameNearest},
        {"source refused restore keeps the arm", TestSourceDisarmRefusedKeepsArm},
        {"trigger pmc query failure", TestTriggerPmcQueryFailureIsNotAbsence},
        {"session refused arm creates no store", TestSessionRefusedArmCreatesNoStore},
        {"session restore refused then retried", TestSessionRestoreRefusedThenRetried},
        {"vbs default decision over a fake WMI", TestVbsDefaultDecisionOverFakeWmi},
        {"gates fail closed", TestGatesFailClosed},
        {"unknown store name without near match", TestSourceUnknownNameWithoutNearMatch},
        {"calibration thread isolation", TestCalibrationThreadIsolation},
        {"calibration incidental syscalls refusal", TestCalibrationIncidentalSyscallsRefusal},
        {"calibration diagnostics need a learn", TestCalibrationNoDiagnosticsWithoutLearn},
        {"ARM_OUT stage split", TestArmStageSplit},
        {"calibration magic properties", TestCalibrationMagicProperties},
        {"syscall ARM_IN fill", TestSyscallArmInFill},
        {"calibration magic not distinct refused", TestCalibrationMagicNotDistinctRefused},
        {"fake driver learn verdicts", TestFakeDriverLearnVerdicts},
        {"calibration thread (real)", TestCalibrationThreadReal},
        {"ssn map unnamed rule", TestSourceUnnamedSsnRule},
        {"ssn map cache with unnamed rebuilds", TestSourceCacheWithUnnamedRebuilds},
        {"status shows unnamed ssns", TestSessionStatusShowsUnnamedSsns},
        {"session syscall start through the arm", TestSessionSyscallStartThroughArm},
        {"session syscall capability probe", TestSessionSyscallCapabilityProbe},
        {"session unknown store names are bad_arg", TestSessionUnknownStoreNamesAreBadArg},
        {"session START refused after arm unwinds", TestSessionStartRefusedAfterArmUnwinds},
        {"smoke failure with STOP refused keeps session", TestSmokeFailureWithStopRefusedKeepsSession},
        {"session class checks regression", TestSessionClassChecksRegression},
        {"stats capacity fails loudly", TestStatsCapacityFailsLoudly},
        {"decode toctou tlv (syscall)", TestDecodeToctouTlv},
        {"decode toctou tlv (object)", TestDecodeObjectToctou},
    };
    for (const Case& c : cases) {
        const int before = g_failures;
        c.fn();
        std::printf("%-44s %s\n", c.name, g_failures == before ? "ok" : "FAILED");
    }
    std::printf("pry_trace_syscall_tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
