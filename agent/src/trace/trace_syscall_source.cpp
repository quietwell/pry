// agent/src/trace/trace_syscall_source.cpp — proc_trace M7: the hal_etw source, agent side (see the header).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#include <winternl.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#include "src/trace/trace_syscall_source.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <utility>

namespace pry::trace {

namespace {

constexpr const char* kUnavailablePrefix = "unavailable:";

// SYSCALL_ARM flags (PRY_SYS_ARMF_*).
constexpr uint32_t kArmFlagCostAccepted = 0x1;
constexpr uint32_t kArmFlagHalEtwEnabled = 0x2;
constexpr uint32_t kArmFlagLoggerOk = 0x4;
// Arm phases (PRY_SYS_PHASE_*).
constexpr uint32_t kPhaseLearn = 1;
constexpr uint32_t kPhaseCommit = 2;
// Driver reasons that name a held resource.
constexpr uint32_t kReasonAlreadyArmed = 9;
constexpr uint32_t kReasonSessionsHoldArm = 10;
// PRY_SYS_R_STUCK: an earlier restore did not drain; the driver refuses DISARM and ARM until it does.
constexpr uint32_t kReasonStuck = 18;
// PRY_SYS_R_TRIGGER_SILENT / PRY_SYS_R_LEARN_INCONSISTENT: the learn window held no event / events that disagree.
constexpr uint32_t kReasonTriggerSilent = 13;
constexpr uint32_t kReasonLearnInconsistent = 16;
// The pinned table version (PRY_SYS_TABLE_VERSION).
constexpr uint32_t kTableVersion = 0x3d;

// Default build reader: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, CurrentBuild (REG_SZ) and UBR (REG_DWORD).
bool RegistryBuildUbr(uint32_t* build, uint32_t* ubr)
{
    wchar_t cur[32] = {0};
    DWORD cb = sizeof(cur);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild",
                     RRF_RT_REG_SZ, nullptr, cur, &cb) != ERROR_SUCCESS) {
        return false;
    }
    DWORD ub = 0;
    DWORD ubcb = sizeof(ub);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", RRF_RT_REG_DWORD,
                     nullptr, &ub, &ubcb) != ERROR_SUCCESS) {
        return false;
    }
    *build = static_cast<uint32_t>(std::wcstoul(cur, nullptr, 10));
    *ubr = static_cast<uint32_t>(ub);
    return *build != 0;
}

bool FileBytes(const std::wstring& path, std::vector<uint8_t>* bytes)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    bytes->assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return !bytes->empty();
}

std::wstring SystemDirOf(const std::wstring& configured)
{
    if (!configured.empty()) return configured;
    wchar_t buf[MAX_PATH] = {0};
    const UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    return n == 0 ? std::wstring(L"C:\\Windows\\System32") : std::wstring(buf);
}

// The magic arguments of the calibration (ARM_IN.Magic[32][5] and Magic11). Every call fails before it has a side
// effect: the process handles and the information classes are invalid, and the pointers are not dereferenced (the
// kernel probes or rejects them first). 32 NtQueryInformationProcess samples with five arguments each, then one
// 11-argument NtCreateThreadEx whose process handle is invalid (no thread is created). The 32-bit arguments are
// zero-extended values. The driver's learn window keeps PRY_SYS_LEARN_WINDOW_MAX events (QIP and CreateThreadEx only)
// and this sequence needs 33 of them.
void FillMagic(SyscallCalibrationSamples* out)
{
    out->count = 32;
    for (uint32_t i = 0; i < out->count; ++i) {
        out->magic[i][0] = 0xA5A5000000000000ull | (static_cast<uint64_t>(i) << 8) | 0x11u;   // invalid handle
        out->magic[i][1] = 0x7FF00000ull + i;                                                  // invalid class (32-bit)
        out->magic[i][2] = 0xB6B6000000000000ull | (static_cast<uint64_t>(i) << 8) | 0x22u;   // never dereferenced
        out->magic[i][3] = 0x100ull + i;                                                       // length (32-bit)
        out->magic[i][4] = 0xC7C7000000000000ull | (static_cast<uint64_t>(i) << 8) | 0x33u;   // never written
    }
    const uint64_t m[11] = {0xD0D0000000000001ull, 0x00100000ull, 0xE1E1000000000002ull, 0xF2F2000000000003ull,
                            0xA3A3000000000004ull, 0xB4B4000000000005ull, 0x000000C5ull, 0xD6D6000000000006ull,
                            0xE7E7000000000007ull, 0xF8F8000000000008ull, 0x0909000000000009ull};
    std::copy(std::begin(m), std::end(m), std::begin(out->magic11));
}

// The smoke check's calls: NtGetCurrentProcessorNumber, n times on the calling thread (a syscall per call).
void DefaultSmokeCalls(uint32_t n)
{
    using GcpuFn = ULONG(NTAPI*)(void);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto gcpu = nt ? reinterpret_cast<GcpuFn>(GetProcAddress(nt, "NtGetCurrentProcessorNumber")) : nullptr;
    if (gcpu == nullptr) return;
    for (uint32_t i = 0; i < n; ++i) gcpu();
}

// Win32_DeviceGuard (root\Microsoft\Windows\DeviceGuard): the two properties the decision reads. A property that is not
// there is reported as unread (VbsRefuseFromWmi fails closed on it). An empty SecurityServicesRunning array, or a null
// one, is an answer: no service runs. Returns false only when the WMI query itself fails.
bool ReadWmiVbs(VbsWmiFacts* facts, std::string* err)
{
    const HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(init) && init != RPC_E_CHANGED_MODE) {
        *err = "COM initialisation failed";
        return false;
    }
    const bool balance = init == S_OK || init == S_FALSE;
    // The process may already have set its security; RPC_E_TOO_LATE then is fine.
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
                         nullptr, EOAC_NONE, nullptr);
    bool ok = false;
    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    IEnumWbemClassObject* en = nullptr;
    IWbemClassObject* obj = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\DeviceGuard");
    BSTR lang = SysAllocString(L"WQL");
    BSTR query = SysAllocString(
        L"SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning FROM Win32_DeviceGuard");
    do {
        HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
                                      reinterpret_cast<void**>(&loc));
        if (FAILED(hr)) {
            *err = "WMI locator unavailable";
            break;
        }
        hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
        if (FAILED(hr)) {
            *err = "ConnectServer to the DeviceGuard namespace failed";
            break;
        }
        hr = CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                               RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        if (FAILED(hr)) {
            *err = "CoSetProxyBlanket failed";
            break;
        }
        hr = svc->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
        if (FAILED(hr)) {
            *err = "Win32_DeviceGuard query failed";
            break;
        }
        ULONG returned = 0;
        // A bounded wait: a WMI service that never answers is "no answer" (the arm is refused), not a hang.
        hr = en->Next(15000, 1, &obj, &returned);
        if (hr == WBEM_S_TIMEDOUT) {
            *err = "Win32_DeviceGuard query timed out";
            break;
        }
        if (FAILED(hr) || returned == 0 || obj == nullptr) {
            *err = "no Win32_DeviceGuard instance";
            break;
        }
        VARIANT v;
        VariantInit(&v);
        if (SUCCEEDED(obj->Get(L"VirtualizationBasedSecurityStatus", 0, &v, nullptr, nullptr))) {
            // A scalar of any integer type; VT_NULL / VT_EMPTY or anything else stays unread (fail closed).
            VARIANT iv;
            VariantInit(&iv);
            if (v.vt != VT_NULL && v.vt != VT_EMPTY && (v.vt & VT_ARRAY) == 0 &&
                SUCCEEDED(VariantChangeType(&iv, &v, 0, VT_I4))) {
                facts->status = static_cast<uint32_t>(iv.lVal);
                facts->status_read = true;
            }
            VariantClear(&iv);
        }
        VariantClear(&v);
        VariantInit(&v);
        if (SUCCEEDED(obj->Get(L"SecurityServicesRunning", 0, &v, nullptr, nullptr))) {
            const VARTYPE base = static_cast<VARTYPE>(v.vt & ~VT_ARRAY);
            if (v.vt == VT_NULL || v.vt == VT_EMPTY) {
                facts->running_read = true;   // no array: no service
            } else if ((v.vt & VT_ARRAY) != 0 && v.parray != nullptr && (base == VT_I4 || base == VT_UI4)) {
                LONG lb = 0, ub = -1;
                if (SUCCEEDED(SafeArrayGetLBound(v.parray, 1, &lb)) && SUCCEEDED(SafeArrayGetUBound(v.parray, 1, &ub))) {
                    facts->running_read = true;
                    for (LONG i = lb; i <= ub; ++i) {
                        LONG value = 0;
                        if (!SUCCEEDED(SafeArrayGetElement(v.parray, &i, &value))) {
                            facts->running_read = false;   // an element that cannot be read: unknown
                            facts->running.clear();
                            break;
                        }
                        facts->running.push_back(static_cast<uint32_t>(value));
                    }
                }
            }
        }
        VariantClear(&v);
        ok = true;
    } while (false);
    if (obj != nullptr) obj->Release();
    if (en != nullptr) en->Release();
    if (svc != nullptr) svc->Release();
    if (loc != nullptr) loc->Release();
    SysFreeString(query);
    SysFreeString(lang);
    SysFreeString(ns);
    if (balance) CoUninitialize();
    return ok;
}

}  // namespace

void FillCalibrationMagic(SyscallCalibrationSamples* out)
{
    FillMagic(out);
}

bool CalibrationMagicDistinct(const SyscallCalibrationSamples& s, std::string* why)
{
    if (s.count == 0 || s.count > PRY_SYS_MAGIC_MAX) {
        if (why) *why = "sample count " + std::to_string(s.count) + " is out of range";
        return false;
    }
    for (uint32_t j = 0; j < 5; ++j) {
        for (uint32_t i = 0; i < s.count; ++i) {
            for (uint32_t k = i + 1; k < s.count; ++k) {
                if (static_cast<uint32_t>(s.magic[i][j]) == static_cast<uint32_t>(s.magic[k][j])) {
                    if (why) {
                        *why = "argument " + std::to_string(j + 1) + " low dword repeats in samples " +
                               std::to_string(i) + " and " + std::to_string(k);
                    }
                    return false;
                }
            }
        }
    }
    for (uint32_t a = 0; a < 11; ++a) {
        for (uint32_t b = a + 1; b < 11; ++b) {
            if (static_cast<uint32_t>(s.magic11[a]) == static_cast<uint32_t>(s.magic11[b])) {
                if (why) {
                    *why = "NtCreateThreadEx argument " + std::to_string(a + 1) + " low dword repeats argument " +
                           std::to_string(b + 1);
                }
                return false;
            }
        }
    }
    return true;
}

// The agent-side VBS check (SyscallSourceOptions::vbs_configured unset): the WMI decision of VbsRefuseFromWmi over the
// facts of opts_.read_vbs_wmi (Win32_DeviceGuard by default). A failed read refuses: the state is then unknown (fail
// closed). The registry is not read here: a configured but stopped VBS is not running (EnableVirtualizationBased-
// Security / HypervisorEnforcedCodeIntegrity "Enabled" say what is configured, not what runs), and the driver's own
// code-integrity query at LEARN is the authority on HVCI.
bool SyscallSourceManager::VbsRefusal(std::string* why) const
{
    VbsWmiFacts facts;
    std::string werr;
    const bool read = opts_.read_vbs_wmi ? opts_.read_vbs_wmi(&facts, &werr) : ReadWmiVbs(&facts, &werr);
    if (!read) {
        if (why) {
            *why = "Win32_DeviceGuard could not be read (" + (werr.empty() ? std::string("no answer") : werr) +
                   "): the VBS state is unknown";
        }
        return true;
    }
    return VbsRefuseFromWmi(facts, why);
}

// ------------------------------------------------------------ the calibration thread ----

namespace {
// ntdll's service stubs take their arguments in registers and on the stack; every argument is passed as a 64-bit
// value so that the register and stack qwords the kernel sees are exactly the magic values.
using NtCall5 = LONG(NTAPI*)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
using NtCall11 = LONG(NTAPI*)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                              ULONG_PTR, ULONG_PTR, ULONG_PTR);
constexpr int kCalibParking = 1;     // parked, waiting for the release
constexpr int kCalibGo = 2;          // released: make the calls
constexpr int kCalibDone = 3;        // the 33 calls are made; parked until Finish
constexpr int kCalibAborted = 4;     // the park timed out or the thread was told to leave before the calls
constexpr int kCalibLeave = 5;       // Finish: exit
constexpr ULONGLONG kCalibParkMaxMs = 25000;   // below PRY_SYS_ARM_LEASE_MS (30 s)
}  // namespace

struct SyscallCalibThread::Impl {
    uint32_t ssn_qip = 0;
    uint32_t ssn_cte = 0;
    NtCall5 qip = nullptr;
    NtCall11 cte = nullptr;
    HANDLE thread = nullptr;
    std::atomic<int> phase{0};
    std::atomic<uint32_t> tid{0};
    // Everything the thread touches while the calls run is here, pre-allocated: no allocation, no logging, no I/O.
    uint64_t magic[32][5] = {};
    uint64_t magic11[11] = {};
    LONG status[33] = {};
    uint64_t ticks[33] = {};

    // Spins (no syscall: pause only) while `phase` is `value`. False when the park timed out.
    bool Park(int value)
    {
        const ULONGLONG deadline = GetTickCount64() + kCalibParkMaxMs;   // reads shared user data, no syscall
        uint32_t spins = 0;
        while (phase.load(std::memory_order_acquire) == value) {
            _mm_pause();
            if ((++spins & 0xFFFFFu) == 0 && GetTickCount64() > deadline) return false;
        }
        return true;
    }

    static DWORD WINAPI Main(LPVOID arg)
    {
        Impl* s = static_cast<Impl*>(arg);
        s->tid.store(GetCurrentThreadId(), std::memory_order_release);   // TEB read, no syscall
        s->phase.store(kCalibParking, std::memory_order_release);
        if (!s->Park(kCalibParking)) {
            s->phase.store(kCalibAborted, std::memory_order_release);
            return 0;
        }
        if (s->phase.load(std::memory_order_acquire) != kCalibGo) return 0;
        // ---- the calls: back to back, nothing else on this thread ----
        for (int i = 0; i < 32; ++i) {
            const uint64_t t0 = __rdtsc();
            const LONG st = s->qip(static_cast<ULONG_PTR>(s->magic[i][0]), static_cast<ULONG_PTR>(s->magic[i][1]),
                                   static_cast<ULONG_PTR>(s->magic[i][2]), static_cast<ULONG_PTR>(s->magic[i][3]),
                                   static_cast<ULONG_PTR>(s->magic[i][4]));
            const uint64_t t1 = __rdtsc();
            s->status[i] = st;
            s->ticks[i] = t1 - t0;
        }
        const uint64_t u0 = __rdtsc();
        const LONG ust = s->cte(static_cast<ULONG_PTR>(s->magic11[0]), static_cast<ULONG_PTR>(s->magic11[1]),
                                static_cast<ULONG_PTR>(s->magic11[2]), static_cast<ULONG_PTR>(s->magic11[3]),
                                static_cast<ULONG_PTR>(s->magic11[4]), static_cast<ULONG_PTR>(s->magic11[5]),
                                static_cast<ULONG_PTR>(s->magic11[6]), static_cast<ULONG_PTR>(s->magic11[7]),
                                static_cast<ULONG_PTR>(s->magic11[8]), static_cast<ULONG_PTR>(s->magic11[9]),
                                static_cast<ULONG_PTR>(s->magic11[10]));
        const uint64_t u1 = __rdtsc();
        s->status[32] = ust;
        s->ticks[32] = u1 - u0;
        s->phase.store(kCalibDone, std::memory_order_release);
        // Park again: a thread exit before COMMIT would add syscalls to the learn window.
        s->Park(kCalibDone);
        return 0;
    }
};

SyscallCalibThread::SyscallCalibThread(uint32_t ssn_qip, uint32_t ssn_create_thread_ex) : impl_(new Impl)
{
    impl_->ssn_qip = ssn_qip;
    impl_->ssn_cte = ssn_create_thread_ex;
}

SyscallCalibThread::~SyscallCalibThread()
{
    Finish();
}

bool SyscallCalibThread::Start(std::string* err)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    impl_->qip = nt ? reinterpret_cast<NtCall5>(GetProcAddress(nt, "NtQueryInformationProcess")) : nullptr;
    impl_->cte = nt ? reinterpret_cast<NtCall11>(GetProcAddress(nt, "NtCreateThreadEx")) : nullptr;
    if (impl_->qip == nullptr || impl_->cte == nullptr) {
        if (err) *err = "ntdll does not export the calibration calls";
        return false;
    }
    impl_->thread = CreateThread(nullptr, 0, &Impl::Main, impl_.get(), 0, nullptr);
    if (impl_->thread == nullptr) {
        if (err) *err = "the calibration thread could not be created (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    for (int i = 0; i < 5000 && impl_->phase.load(std::memory_order_acquire) != kCalibParking; ++i) Sleep(1);
    if (impl_->phase.load(std::memory_order_acquire) != kCalibParking) {
        if (err) *err = "the calibration thread did not start";
        Finish();
        return false;
    }
    return true;
}

uint32_t SyscallCalibThread::Tid() const
{
    return impl_->tid.load(std::memory_order_acquire);
}

bool SyscallCalibThread::Run(SyscallCalibrationSamples* out, std::string* err)
{
    if (impl_->thread == nullptr || impl_->phase.load(std::memory_order_acquire) != kCalibParking) {
        if (err) *err = "the calibration thread is not parked";
        return false;
    }
    FillMagic(out);
    std::memcpy(impl_->magic, out->magic, sizeof(impl_->magic));
    std::memcpy(impl_->magic11, out->magic11, sizeof(impl_->magic11));
    LARGE_INTEGER f{}, a{}, b{};
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    impl_->phase.store(kCalibGo, std::memory_order_release);
    for (int i = 0; i < 10000 && impl_->phase.load(std::memory_order_acquire) == kCalibGo; ++i) Sleep(1);
    QueryPerformanceCounter(&b);
    if (impl_->phase.load(std::memory_order_acquire) != kCalibDone) {
        if (err) *err = "the calibration calls did not complete";
        return false;
    }
    out->tid = Tid();
    out->wall_ms = f.QuadPart != 0 ? 1000.0 * static_cast<double>(b.QuadPart - a.QuadPart) / static_cast<double>(f.QuadPart)
                                   : 0.0;
    out->calls.clear();
    for (uint32_t i = 0; i < 33; ++i) {
        SyscallCalibrationCall c;
        c.index = i;
        c.ssn = i < 32 ? impl_->ssn_qip : impl_->ssn_cte;
        c.arg_count = i < 32 ? 5 : 11;
        for (uint32_t k = 0; k < c.arg_count; ++k) c.args[k] = i < 32 ? impl_->magic[i][k] : impl_->magic11[k];
        c.status = static_cast<uint32_t>(impl_->status[i]);
        c.ticks = impl_->ticks[i];
        out->calls.push_back(c);
    }
    return true;
}

void SyscallCalibThread::Finish()
{
    if (impl_ == nullptr || impl_->thread == nullptr) return;
    impl_->phase.store(kCalibLeave, std::memory_order_release);
    WaitForSingleObject(impl_->thread, 10000);
    CloseHandle(impl_->thread);
    impl_->thread = nullptr;
}

SyscallRefuse SyscallRefuseFromDriverReason(uint32_t reason)
{
    switch (reason) {
    case 1: return SyscallRefuse::kVbsHvciOn;
    case 2: return SyscallRefuse::kKernelDebugger;
    case 3: return SyscallRefuse::kBuildNotAllowlisted;
    case 4: return SyscallRefuse::kCalibrationFailed;
    case 5: return SyscallRefuse::kLoggerOrPmcBusy;
    case 6: return SyscallRefuse::kCostNotAccepted;
    case 7: return SyscallRefuse::kHalEtwDisabled;
    case kReasonAlreadyArmed:
    case kReasonSessionsHoldArm:
        return SyscallRefuse::kLoggerOrPmcBusy;
    case 18: return SyscallRefuse::kStuck;   // STUCK: an earlier restore did not drain; arms refused until it does
    case 8:    // not_armed: a START of the syscall class without the arm (sequencing)
    case 14:   // bad_arg: a malformed IN block (agent bug)
        return SyscallRefuse::kUnknown;
    case 11:
    case 12:
    case 13:
    case 15:
    case 16:
    case 17:
        return SyscallRefuse::kCalibrationFailed;
    default: return SyscallRefuse::kUnknown;
    }
}

// The refusal of a failed ARM call: the driver's reason first, then a busy status (stuck), then transport.
namespace {
SyscallRefuse ArmFailureKind(const SyscallArmReply& r, const std::string& err)
{
    if (r.reason != 0) return SyscallRefuseFromDriverReason(r.reason);
    if (r.status == kNtStatusDeviceBusy) return SyscallRefuse::kStuck;
    if (err.rfind(kUnavailablePrefix, 0) == 0) return SyscallRefuse::kUnknown;
    return SyscallRefuse::kCalibrationFailed;
}
}  // namespace

// The names of ARM_OUT's calibration stage and COMMIT sub-stage (the ABI's values; unknown numbers print as "unknown").
// The diagnostics block below also uses them (the smoke check's stats line names the driver's FailSub).
namespace {

const char* StageName(uint32_t stage)
{
    switch (stage) {
    case 0: return "none";
    case PRY_SYS_STAGE_STATIC: return "static";
    case PRY_SYS_STAGE_LEARN: return "learn";
    case PRY_SYS_STAGE_COMMIT: return "commit";
    default: return "unknown";
    }
}

const char* SubStageName(uint32_t sub)
{
    switch (sub) {
    case PRY_SYS_SUB_NONE: return "none";
    case PRY_SYS_SUB_NO_EVENTS: return "no_events";
    case PRY_SYS_SUB_RA_VOTE: return "ra_vote";
    case PRY_SYS_SUB_NO_QIP: return "no_qip";
    case PRY_SYS_SUB_TOO_FEW_MATCHED: return "too_few_matched";
    case PRY_SYS_SUB_ARG_NOT_FOUND: return "arg_not_found";
    case PRY_SYS_SUB_TOO_MANY_OUTLIERS: return "too_many_outliers";
    case PRY_SYS_SUB_NO_CTE: return "no_cte";
    case PRY_SYS_SUB_CTE_NOT_CONTIG: return "cte_not_contig";
    case PRY_SYS_SUB_TRAP_NOT_FOUND: return "trap_not_found";
    case PRY_SYS_SUB_RAX_NOT_FOUND: return "rax_not_found";
    case PRY_SYS_SUB_MAGIC_NOT_UNIQUE: return "magic_not_unique";
    default: return "unknown";
    }
}

// The smoke check's counters, before and after the calls: the six hot-path stages of the hook (where a tracked
// call passed or dropped), the tracked processes that own a counter block, and the driver's last COMMIT
// sub-stage (the FailSub the refusal also names). One line, greppable in the agent log.
std::string SmokeStats(const SyscallStatsReply& r)
{
    return "calls=" + std::to_string(r.calls) + " caller_match=" + std::to_string(r.caller_match) +
           " filtered_out=" + std::to_string(r.filtered_out) + " kmode=" + std::to_string(r.kmode_dropped) +
           " scan_miss=" + std::to_string(r.scan_miss) + " other_hook_ids=" + std::to_string(r.other_hook_ids) +
           " tracked_with_block=" + std::to_string(r.tracked_with_block) + " sub=" +
           SubStageName(r.calib_fail_sub) + " (" + std::to_string(r.calib_fail_sub) + ")";
}

// The refusal's sub-code text: the smoke check's failing step (SmokeSub), named and numbered.
std::string SmokeSubText(uint32_t sub)
{
    return std::string(SmokeSubName(sub)) + " (" + std::to_string(sub) + ")";
}

}  // namespace

// The names of the smoke check's failing step (the refusal's "sub="). The driver's COMMIT sub-stage keeps its
// own names above (SubStageName).
const char* SmokeSubName(uint32_t sub)
{
    switch (sub) {
    case kSmokeSubNone: return "none";
    case kSmokeSubSsnMissing: return "ssn_missing";
    case kSmokeSubAddPid: return "add_pid";
    case kSmokeSubCounters: return "counters_read";
    case kSmokeSubMismatch: return "counter_mismatch";
    default: return "unknown";
    }
}

SyscallSourceManager::SyscallSourceManager(ITraceDriver& driver, IEtwSystemLogger& etw, SyscallSourceOptions opts)
    : driver_(driver), trigger_(etw), opts_(std::move(opts))
{
    if (!opts_.smoke_calls) opts_.smoke_calls = DefaultSmokeCalls;
}

uint32_t SyscallSourceManager::AgentPid() const
{
    return opts_.agent_pid != 0 ? opts_.agent_pid : GetCurrentProcessId();
}

bool SyscallSourceManager::Verify(uint32_t slot, std::string* err)
{
    constexpr uint32_t kSmokeCalls = 64;
    uint32_t ssn = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        ssn = smoke_ssn_;
    }
    std::string local;
    auto refuse = [&](uint32_t sub, const std::string& why) {
        local = "smoke check: sub=" + SmokeSubText(sub) + ": " + why;
        if (opts_.log) opts_.log("syscall smoke check refused: " + local);
        if (err) *err = local;
        return false;
    };
    if (ssn == 0) {
        return refuse(kSmokeSubSsnMissing, "NtGetCurrentProcessorNumber is not in the SSN map");
    }
    const uint32_t agent = AgentPid();
    // The counters only exist for tracked processes: track the agent for this session first.
    std::string add_err;
    if (!driver_.AddPid(slot, agent, 0, &add_err)) {
        return refuse(kSmokeSubAddPid, "the agent process cannot be tracked for the session: " + add_err);
    }
    // One counter read: the (agent, smoke SSN) sum, plus how many rows the agent process has at all (a
    // process without a counter block has none: the refusal then points at the tracked set, not the hook).
    struct Counters {
        uint64_t sum = 0;      // the smoke SSN's count
        uint64_t total = 0;    // every SSN of this process
        uint32_t rows = 0;
    };
    auto read = [&](Counters* out) -> bool {
        std::vector<SyscallCounterRow> rows;
        std::string re;
        if (!driver_.SyscallCounters(slot, &rows, &re)) {
            refuse(kSmokeSubCounters, "counters: " + re);
            return false;
        }
        for (const auto& r : rows) {
            if (r.pid != agent) continue;
            out->rows += 1;
            out->total += r.count;
            if (r.ssn == ssn) out->sum += r.count;
        }
        return true;
    };
    // The six hot-path counters of the hook before and after the calls (what passed, and where anything
    // dropped), plus the driver's sub-code. Both lines go to the agent log and, on refusal, into the message.
    SyscallStatsReply stats_before{}, stats_after{};
    std::string se;
    const bool have_before = driver_.SyscallStats(&stats_before, &se);
    Counters before{}, after{};
    if (!read(&before)) return false;
    opts_.smoke_calls(kSmokeCalls);
    const bool have_after = driver_.SyscallStats(&stats_after, &se);
    if (!read(&after)) return false;
    const uint64_t moved = after.sum >= before.sum ? after.sum - before.sum : 0;
    const std::string counters_text =
        "counters before: rows=" + std::to_string(before.rows) + " total=" + std::to_string(before.total) +
        " smoke=" + std::to_string(before.sum) + "; counters after: rows=" + std::to_string(after.rows) +
        " total=" + std::to_string(after.total) + " smoke=" + std::to_string(after.sum) + " (pid " +
        std::to_string(agent) + ", ssn " + std::to_string(ssn) + ")";
    const std::string stats_text =
        "stats before: " + (have_before ? SmokeStats(stats_before) : std::string("unavailable")) +
        "; stats after: " + (have_after ? SmokeStats(stats_after) : std::string("unavailable"));
    if (opts_.log) {
        opts_.log("syscall smoke check: pid=" + std::to_string(agent) + " ssn=" + std::to_string(ssn) +
                  " calls=" + std::to_string(kSmokeCalls));
        opts_.log("syscall smoke " + stats_text);
        opts_.log("syscall smoke " + counters_text);
    }
    if (moved != kSmokeCalls) {
        const std::string why = "the counter moved by " + std::to_string(moved) + " for " +
                                std::to_string(kSmokeCalls) + " NtGetCurrentProcessorNumber calls (expected exactly " +
                                std::to_string(kSmokeCalls) + "); " + stats_text + "; " + counters_text;
        return refuse(kSmokeSubMismatch, why);
    }
    if (opts_.log) {
        opts_.log("syscall smoke check ok: moved=" + std::to_string(moved) + " expected=" +
                  std::to_string(kSmokeCalls));
    }
    return true;
}

std::wstring SyscallSourceManager::CachePathFor(const SsnMap& map) const
{
    const std::string file = map.build_key + ".tsv";
    return opts_.cache_dir + L"\\" + std::wstring(file.begin(), file.end());
}

bool SyscallSourceManager::ReadModules(SsnMap* map, std::string* err)
{
    const std::wstring dir = SystemDirOf(opts_.system_dir);
    // Module file names are ASCII; the wide path is built from them.
    const std::pair<std::wstring, std::string> modules[] = {{L"ntdll.dll", "ntdll.dll"},
                                                            {L"win32u.dll", "win32u.dll"}};
    for (const auto& mod : modules) {
        std::vector<uint8_t> bytes;
        const std::wstring path = dir + L"\\" + mod.first;
        const bool ok = opts_.read_file ? opts_.read_file(path, &bytes) : FileBytes(path, &bytes);
        if (!ok) {
            *err = "could not read " + mod.second + " from the system directory";
            return false;
        }
        std::vector<SsnStub> stubs;
        std::string scan_err;
        if (!ScanSyscallStubs(bytes.data(), bytes.size(), &stubs, &scan_err)) {
            *err = mod.second + ": " + scan_err;
            return false;
        }
        AddSsnStubs(stubs, map);
    }
    return true;
}

void SyscallSourceManager::WriteCache(const SsnMap& map)
{
    if (opts_.cache_dir.empty()) return;
    std::error_code ec;
    std::filesystem::create_directories(opts_.cache_dir, ec);
    std::ofstream f(CachePathFor(map), std::ios::binary | std::ios::trunc);
    if (!f) return;
    f << SerializeSsnMapCache(map);
}

namespace {

// The calibration names every usable map carries (the LEARN request and the smoke check use their SSNs).
bool HasCalibrationNames(const SsnMap& map)
{
    bool qip = false, cte = false, gcpu = false;
    for (const auto& kv : map.names) {
        if (kv.second == "NtQueryInformationProcess") qip = true;
        if (kv.second == "NtCreateThreadEx") cte = true;
        if (kv.second == "NtGetCurrentProcessorNumber") gcpu = true;
    }
    return qip && cte && gcpu;
}

// The SSN of `name` in the map, when the map names it.
bool SsnOfName(const SsnMap& map, const char* name, uint32_t* ssn)
{
    for (const auto& kv : map.names) {
        if (kv.second == name) {
            *ssn = kv.first;
            return true;
        }
    }
    return false;
}

// Every name of a map as a policy entry. Before LEARN the driver's counts are not known, so the table
// comes from the names alone (nargs 0); the policy compiler does not read nargs.
std::vector<SsnEntry> NamedEntries(const SsnMap& map)
{
    std::vector<SsnEntry> out;
    for (const auto& kv : map.names) {
        SsnEntry e;
        e.ssn = kv.first;
        e.name = kv.second;
        out.push_back(e);
    }
    return out;
}

}  // namespace

// ---- calibration diagnostics (text for the agent log and the refusal message) ----

namespace {

std::string Hex(uint64_t v, int width = 0)
{
    char buf[24];
    if (width > 0) {
        std::snprintf(buf, sizeof(buf), "0x%0*llx", width, static_cast<unsigned long long>(v));
    } else {
        std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    }
    return buf;
}

std::string CalibrationSummary(uint32_t tid, uint32_t pid, const SyscallCalibrationSamples& s)
{
    char wall[32];
    std::snprintf(wall, sizeof(wall), "%.3f", s.wall_ms);
    return "syscall calibration: pid=" + std::to_string(pid) + " CalibTid=" + std::to_string(tid) +
           " thread_that_called=" + std::to_string(s.tid) + " calls=" + std::to_string(s.calls.size()) +
           " magic_samples=" + std::to_string(s.count) + " wall_ms=" + wall + " (learn window max " +
           std::to_string(PRY_SYS_LEARN_WINDOW_MAX) + " events)";
}

std::string FormatCalibrationCall(const SyscallCalibrationCall& c)
{
    std::string line = "syscall calibration call " + std::to_string(c.index) + ": ssn=" + Hex(c.ssn) + " args=";
    for (uint32_t k = 0; k < c.arg_count && k < 11; ++k) {
        if (k) line += ",";
        line += Hex(c.args[k]);
    }
    line += " status=" + Hex(c.status, 8) + " tsc_ticks=" + std::to_string(c.ticks);
    return line;
}

std::string FormatArmReply(const SyscallArmReply& r)
{
    std::string s = "status=" + Hex(r.status, 8) + " reason=" + std::to_string(r.reason) + " state=" +
                    std::to_string(r.state) + " stage=" + StageName(r.stage) + " sub=" + SubStageName(r.fail_sub) +
                    " nt=" + std::to_string(r.nt_count) +
                    " w32=" + std::to_string(r.w32_count) + " learn_events=" + std::to_string(r.learn_events) +
                    " arg_unit=" + std::to_string(r.arg_unit) + " ki_service_rva=" + Hex(r.ki_service_rva) +
                    " orig_rva=" + Hex(r.orig_rva) + " caller_ra_rva=" + Hex(r.caller_ra_rva) +
                    " rip_off=" + std::to_string(r.rip_off) + " rax_off=" + std::to_string(r.rax_off) + " arg_off=[";
    for (int i = 0; i < 5; ++i) s += (i ? "," : "") + std::to_string(r.arg_off[i]);
    s += "] stack_args_contig=" + std::to_string(r.stack_args_contig) + " build=" + std::to_string(r.build) +
         " ubr=" + std::to_string(r.ubr) + " slot_offset=" + Hex(r.slot_offset);
    if (!r.extra.empty()) s += " " + r.extra;
    return s;
}

std::string FormatStats(const SyscallStatsReply& r)
{
    return "state=" + std::to_string(r.state) + " last_refusal=" + std::to_string(r.refuse) + " refs=" +
           std::to_string(r.refs) + " hook_live=" + std::to_string(r.hook_live) + " inflight=" +
           std::to_string(r.inflight) + " calls=" + std::to_string(r.calls) + " caller_match=" +
           std::to_string(r.caller_match) + " filtered_out=" + std::to_string(r.filtered_out) +
           " other_hook_ids=" + std::to_string(r.other_hook_ids) + " scan_miss=" + std::to_string(r.scan_miss) +
           " learn_events=" + std::to_string(r.learn_events) + " ra_rejected=" + std::to_string(r.ra_rejected) +
           " arg_unit=" + std::to_string(r.arg_unit) + " calib_sub=" + SubStageName(r.calib_fail_sub) +
           " calib_matched=" + std::to_string(r.calib_matched) + " calib_outliers=" + std::to_string(r.calib_outliers);
}

// The counts a refused learn (reason 16 or 13) is judged by: what the calibration thread made, what the driver
// captured for it, and the difference (events that are not the 33 calls).
std::string LearnDiagnosis(const SyscallCalibrationSamples& s, uint32_t calib_tid, const SyscallArmReply& reply,
                           const SyscallStatsReply& stats, bool have_stats)
{
    const uint64_t calls = s.calls.empty() ? static_cast<uint64_t>(s.count) + 1 : s.calls.size();
    uint64_t seen = reply.learn_events;
    if (seen == 0 && have_stats) seen = stats.learn_events;
    std::map<uint32_t, uint32_t> hist;
    for (const SyscallCalibrationCall& c : s.calls) ++hist[c.status];
    std::string statuses;
    for (const auto& kv : hist) {
        if (!statuses.empty()) statuses += ", ";
        statuses += Hex(kv.first, 8) + " x" + std::to_string(kv.second);
    }
    std::string d = "calibration thread " + std::to_string(calib_tid) + " made " + std::to_string(calls) +
                    " calls (" + std::to_string(s.count) + " NtQueryInformationProcess + 1 NtCreateThreadEx";
    if (!statuses.empty()) d += "; statuses " + statuses;
    d += "); the driver captured " + std::to_string(seen) + " learn events (window keeps the first " +
         std::to_string(PRY_SYS_LEARN_WINDOW_MAX) + ")";
    if (seen > calls) {
        d += ", " + std::to_string(seen - calls) + " more than the calls: other syscalls of that thread were learned";
    } else if (seen < calls) {
        d += ", " + std::to_string(calls - seen) + " fewer than the calls made";
    }
    // The driver's own account of the refusal: the sub-stage (ARM_OUT, else the last-COMMIT STATS) and the matching counts.
    const uint32_t sub = reply.fail_sub != 0 ? reply.fail_sub : (have_stats ? stats.calib_fail_sub : 0u);
    d += "; reason " + std::to_string(reply.reason) + " stage " + StageName(reply.stage) + " sub-stage " +
         SubStageName(sub) + " (" + std::to_string(sub) + ")";
    if (have_stats) {
        d += "; matched " + std::to_string(stats.calib_matched) + " of " + std::to_string(s.count) +
             " magic samples, " + std::to_string(stats.calib_outliers) + " outliers";
        d += "; stats: learn_events=" + std::to_string(stats.learn_events) + " ra_rejected=" +
             std::to_string(stats.ra_rejected) + " scan_miss=" + std::to_string(stats.scan_miss);
    }
    if (!reply.extra.empty()) d += "; " + reply.extra;
    return d;
}

}  // namespace

bool SyscallSourceManager::PreArmNames(uint32_t build, uint32_t ubr, SsnMap* out, bool* from_cache, std::string* err)
{
    const std::string key = SyscallBuildKey(build, ubr);
    // 1. The per-build cache: names only here (its counts are checked against the driver after LEARN). A cache
    //    without the calibration names is not usable for this arm.
    if (!opts_.cache_dir.empty()) {
        const std::wstring path = opts_.cache_dir + L"\\" + std::wstring(key.begin(), key.end()) + L".tsv";
        std::ifstream f(path, std::ios::binary);
        if (f) {
            std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            SsnMap cached;
            std::string perr;
            if (ParseSsnMapCache(text, key, &cached, &perr) && HasCalibrationNames(cached)) {
                *out = std::move(cached);
                *from_cache = true;
                return true;
            }
        }
    }
    // 2. The on-disk stubs of this build.
    SsnMap built;
    built.build_key = key;
    if (!ReadModules(&built, err)) return false;
    *out = std::move(built);
    *from_cache = false;
    return true;
}

// The refusal (or, when accepted, the summary) text of a validation plus, for each unnamed SSN (at most 16), the first
// 16 bytes of its syscall stub when the build's module has one: `4C 8B D1 B8 <ssn>` found anywhere in ntdll.dll (nt
// SSNs) or win32u.dll (win32k SSNs), whether or not it is exported as Nt*/Zw*.
std::string SyscallSourceManager::UnmappedDetail(const SsnValidation& v) const
{
    std::string text = v.ok ? v.summary : v.reason;
    if (v.unnamed.empty()) return text;
    const std::wstring dir = SystemDirOf(opts_.system_dir);
    std::vector<uint8_t> nt_bytes, w_bytes;
    bool nt_read = false, w_read = false;
    auto module_bytes = [&](bool win32k) -> const std::vector<uint8_t>* {
        std::vector<uint8_t>& bytes = win32k ? w_bytes : nt_bytes;
        bool& read = win32k ? w_read : nt_read;
        if (!read) {
            read = true;
            const std::wstring path = dir + (win32k ? L"\\win32u.dll" : L"\\ntdll.dll");
            const bool ok = opts_.read_file ? opts_.read_file(path, &bytes) : FileBytes(path, &bytes);
            if (!ok) bytes.clear();
        }
        return bytes.empty() ? nullptr : &bytes;
    };
    text += "; unmapped SSN stubs: ";
    const size_t shown = std::min<size_t>(v.unnamed.size(), 16);
    for (size_t i = 0; i < shown; ++i) {
        const uint32_t ssn = v.unnamed[i];
        char head[24];
        std::snprintf(head, sizeof(head), "0x%x=", static_cast<unsigned>(ssn));
        if (i) text += "; ";
        text += head;
        const bool w = ssn >= kWin32kSsnBase;
        const std::vector<uint8_t>* bytes = module_bytes(w);
        std::vector<uint8_t> stub;
        if (bytes == nullptr) {
            text += w ? "(win32u.dll not readable)" : "(ntdll.dll not readable)";
        } else if (!FindStubBytes(bytes->data(), bytes->size(), ssn, 16, &stub)) {
            text += "(no stub found)";
        } else {
            for (size_t k = 0; k < stub.size(); ++k) {
                char b[4];
                std::snprintf(b, sizeof(b), "%02x", static_cast<unsigned>(stub[k]));
                if (k) text += ' ';
                text += b;
            }
        }
    }
    if (v.unnamed.size() > shown) text += "; +" + std::to_string(v.unnamed.size() - shown) + " more";
    return text;
}

bool SyscallSourceManager::FinishMap(SsnMap names, bool names_from_cache, const SyscallSsnMapReply& facts_in,
                                     uint32_t build, uint32_t ubr, const std::map<uint32_t, std::string>& required,
                                     SsnMap* map, SyscallArmOutcome* out, SyscallRefuse* refuse,
                                     std::vector<std::string>* plog, SsnValidation* accepted, bool* write_cache)
{
    const std::string key = SyscallBuildKey(build, ubr);
    SyscallSsnMapReply facts = facts_in;
    // The driver publishes its ArgUnit at COMMIT: before that it reports 0 here. The unit used for the argument
    // counts is the pinned one (PRY_SYS_ARG_UNIT); COMMIT verifies the learned layout against it.
    if (facts.arg_unit != 0 && facts.arg_unit != PRY_SYS_ARG_UNIT) {
        *refuse = SyscallRefuse::kCalibrationFailed;
        out->detail = "SSN map ArgUnit " + std::to_string(facts.arg_unit) + ", expected " +
                      std::to_string(PRY_SYS_ARG_UNIT) + " (the stack-argument unit of this build)";
        return false;
    }
    facts.arg_unit = PRY_SYS_ARG_UNIT;
    const auto& probes = DefaultSsnProbes();

    SsnMap candidate = names;
    ApplyDriverFacts(facts, &candidate);
    SsnValidation v = ValidateSsnMap(candidate, probes, required);
    bool from_cache = names_from_cache;
    if (names_from_cache && (!v.ok || !v.unnamed.empty())) {
        // A stale or damaged cache, or one that leaves SSNs unnamed: rebuild the names from the on-disk stubs of this
        // build and validate again. The rebuilt map replaces the cache when it validates, or when the cache was refused.
        SsnMap built;
        built.build_key = key;
        std::string rerr;
        if (!ReadModules(&built, &rerr)) {
            if (!v.ok) {
                *refuse = SyscallRefuse::kCalibrationFailed;
                out->detail = "SSN map: cache rejected (" + v.reason + "), rebuild failed: " + rerr;
                plog->push_back("syscall SSN map refused (build " + key + "): " + out->detail);
                return false;
            }
        } else {
            SsnMap rebuilt = std::move(built);
            ApplyDriverFacts(facts, &rebuilt);
            const SsnValidation rv = ValidateSsnMap(rebuilt, probes, required);
            if (rv.ok || !v.ok) {
                candidate = std::move(rebuilt);
                v = rv;
                from_cache = false;
            }
        }
    }
    if (!v.ok) {
        *refuse = SyscallRefuse::kCalibrationFailed;
        out->detail = "SSN map validation failed: " + UnmappedDetail(v);
        plog->push_back("syscall SSN map refused (build " + key + "): " + out->detail);
        return false;
    }
    // The unnamed SSNs that the rule allows: reported in the outcome (and so in status), count-only. The log line
    // (with the stub bytes: file reads) and the cache file are written after COMMIT, never on the learn window's time.
    out->unnamed_ssns = v.unnamed;
    if (!v.unnamed.empty()) *accepted = v;
    *write_cache = !from_cache;
    *map = std::move(candidate);
    out->map_source = from_cache ? "cache" : "built";
    out->nt_coverage = v.nt_coverage;
    out->w32_coverage = v.w32_coverage;
    out->nt_count = map->nt_count;
    out->w32_count = map->w32_count;
    out->build_key = key;
    return true;
}

SyscallArmOutcome SyscallSourceManager::Arm(const SyscallArmSpec& spec)
{
    SyscallArmOutcome out;
    auto refuse = [&out](SyscallRefuse r, const std::string& detail) {
        out.ok = false;
        out.refuse = r;
        out.detail = detail.empty() ? SyscallRefuseHint(r) : detail;
        return out;
    };
    if (spec.session_id.empty() || spec.driver_slot == 0 || spec.driver_slot > kMaxDriverSlotsForSyscall) {
        out.error_kind = "bad_arg";
        out.detail = "syscall source: bad session or driver slot";
        return out;
    }
    // The build first: the names of the build are keyed by it. The store names are checked before the typed
    // refusals below, so a bad name is a bad_arg whatever the gates say.
    uint32_t build = 0, ubr = 0;
    const bool have_build = opts_.read_build ? opts_.read_build(&build, &ubr) : RegistryBuildUbr(&build, &ubr);
    if (have_build) out.build_key = SyscallBuildKey(build, ubr);

    // ---- names: no driver call and no trigger.
    SsnMap names;
    bool names_from_cache = false;
    std::string names_err;
    const bool have_names = have_build && PreArmNames(build, ubr, &names, &names_from_cache, &names_err);
    if (have_names && spec.preset == SyscallPreset::kCustom && spec.custom_names.empty()) {
        out.error_kind = "bad_arg";
        out.detail = "syscall_ssn_store lists no syscall names";
        return out;
    }
    if (have_names) {
        const SyscallPolicy names_pol = CompileSyscallPolicy(NamedEntries(names), spec.preset, spec.file_informer,
                                                             spec.reg_informer, spec.object_class, spec.custom_names);
        if (!names_pol.unknown_names.empty()) {
            std::vector<std::string> valid;
            for (const auto& kv : names.names) valid.push_back(kv.second);
            std::string list;
            for (const auto& n : names_pol.unknown_names) {
                if (!list.empty()) list += "; ";
                list += "'" + n + "'";
                const std::vector<std::string> closest = NearestSyscallNames(n, valid, 10);
                if (!closest.empty()) {
                    list += " (nearest: ";
                    for (size_t i = 0; i < closest.size(); ++i) list += (i ? ", " : "") + closest[i];
                    list += ")";
                } else {
                    // No near match: up to 10 popular injection names that this build's map names (in list order).
                    static const char* const kPopular[] = {
                        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx",
                        "NtQueueApcThread",        "NtMapViewOfSection",     "NtSetContextThread",   "NtResumeThread",
                        "NtOpenProcess",           "NtDuplicateObject"};
                    std::vector<std::string> shown;
                    for (const char* p : kPopular) {
                        if (shown.size() >= 10) break;
                        if (std::find(valid.begin(), valid.end(), p) != valid.end()) shown.push_back(p);
                    }
                    if (!shown.empty()) {
                        list += " (no near match; popular injection names in this build: ";
                        for (size_t i = 0; i < shown.size(); ++i) list += (i ? ", " : "") + shown[i];
                        list += ")";
                    } else {
                        list += " (no near match)";
                    }
                }
            }
            out.error_kind = "bad_arg";
            out.detail = std::string(names_pol.unknown_names.size() == 1 ? "unknown syscall name"
                                                                         : "unknown syscall names") +
                         " in syscall_ssn_store: " + list;
            return out;
        }
    }

    // ---- gates: the typed refusals that need no arming.
    if (!opts_.hal_etw_enabled) return refuse(SyscallRefuse::kHalEtwDisabled, "");
    if (!spec.accept_cost) return refuse(SyscallRefuse::kCostNotAccepted, "");
    if (!have_build) return refuse(SyscallRefuse::kBuildNotAllowlisted, "the Windows build could not be read");
    const std::vector<std::string> allow =
        opts_.build_allowlist.empty() ? DefaultSyscallBuildAllowlist() : opts_.build_allowlist;
    if (!SyscallBuildAllowed(build, ubr, allow)) {
        return refuse(SyscallRefuse::kBuildNotAllowlisted, "build " + out.build_key + " is not on the allow-list");
    }
    std::string vbs_why;
    if (opts_.vbs_configured ? opts_.vbs_configured(&vbs_why) : VbsRefusal(&vbs_why)) {
        return refuse(SyscallRefuse::kVbsHvciOn, vbs_why);
    }
    // An earlier arm whose restore was refused is still held: retry the restore first. Still refused, the typed reason.
    bool restore_pending = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        restore_pending = !armed_session_.empty() && pending_refuse_ != SyscallRefuse::kNone;
    }
    if (restore_pending) {
        const SyscallDisarmOutcome retry = Disarm("");
        if (!retry.ok) {
            return refuse(retry.refuse == SyscallRefuse::kNone ? SyscallRefuse::kDisarmRefused : retry.refuse,
                          "the syscall arm of an earlier session is not restored yet: " + retry.error);
        }
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!armed_session_.empty()) {
            return refuse(SyscallRefuse::kLoggerOrPmcBusy, "another syscall session (" + armed_session_ + ") is armed");
        }
    }
    if (!have_names) return refuse(SyscallRefuse::kCalibrationFailed, "SSN map: " + names_err);

    uint32_t qip_ssn = 0, cte_ssn = 0, gcpu_ssn = 0;
    // The calibration SSNs must be named: a missing one is a refusal naming it (the smoke check needs the third).
    std::string missing;
    if (!SsnOfName(names, "NtQueryInformationProcess", &qip_ssn)) missing += " NtQueryInformationProcess";
    if (!SsnOfName(names, "NtCreateThreadEx", &cte_ssn)) missing += " NtCreateThreadEx";
    if (!SsnOfName(names, "NtGetCurrentProcessorNumber", &gcpu_ssn)) missing += " NtGetCurrentProcessorNumber";
    if (!missing.empty()) {
        const std::string d = "the calibration calls are not in the SSN map (unnamed:" + missing + ")";
        if (opts_.log) opts_.log("syscall SSN map refused (build " + out.build_key + "): " + d);
        return refuse(SyscallRefuse::kCalibrationFailed, d);
    }

    // ---- the trigger: calibration needs the SysCallEnter stream. Every refusal below releases it.
    std::string tdetail;
    const SyscallRefuse tr = trigger_.Acquire(spec.session_id, &tdetail);
    if (tr != SyscallRefuse::kNone) return refuse(tr, tdetail);
    // Log lines are buffered and written after COMMIT (or after the refusal): nothing but the calibration thread's own
    // calls may land on the learn window's time, and the arming thread keeps its file I/O out of it too.
    std::vector<std::string> plog;
    SyscallCalibrationSamples samples;
    SyscallArmReply learn_reply, commit_reply;
    SyscallStatsReply stats_learn, stats_commit;
    bool have_stats_learn = false, have_stats_commit = false;
    std::unique_ptr<SyscallCalibThread> calib_thread;
    bool prepared = false;
    uint32_t calib_tid = 0;
    bool learn_sent = false;   // SYSCALL_ARM LEARN was sent: the learn window may have been opened
    auto finish_calib = [&]() {
        if (calib_thread) calib_thread->Finish();
        if (prepared && opts_.calibrate_finish) opts_.calibrate_finish();
        prepared = false;
    };
    // The calibration diagnostics: every call made, the LEARN / COMMIT replies and the stats. Written after COMMIT (or
    // after the refusal that came after LEARN). Nothing is written when LEARN was never sent.
    auto diagnostics = [&]() {
        if (!learn_sent || calib_tid == 0) return;
        plog.push_back(CalibrationSummary(calib_tid, GetCurrentProcessId(), samples));
        for (const SyscallCalibrationCall& c : samples.calls) plog.push_back(FormatCalibrationCall(c));
        plog.push_back("syscall ARM_OUT LEARN: " + FormatArmReply(learn_reply));
        if (have_stats_learn) plog.push_back("syscall STATS after LEARN: " + FormatStats(stats_learn));
        if (commit_reply.status != 0 || commit_reply.reason != 0 || commit_reply.state != 0) {
            plog.push_back("syscall ARM_OUT COMMIT: " + FormatArmReply(commit_reply));
        }
        if (have_stats_commit) plog.push_back("syscall STATS after COMMIT: " + FormatStats(stats_commit));
    };
    auto flush_log = [&]() {
        if (opts_.log) {
            for (const std::string& l : plog) opts_.log(l);
        }
        plog.clear();
    };
    // A refusal after LEARN cancels the learn window (DISARM) and releases the trigger. `learning` says whether
    // the window may be open; the driver restores the slot itself on a failed COMMIT, so it is never open then.
    auto undo = [&](SyscallRefuse r, const std::string& detail, uint32_t driver_reason, bool learning) {
        if (learning) {
            SyscallDisarmReply cancel;
            std::string cancel_err;
            driver_.SyscallDisarm(spec.driver_slot, &cancel, &cancel_err);
        }
        trigger_.Release(spec.session_id);
        finish_calib();
        diagnostics();
        if (!detail.empty()) plog.push_back("syscall arm refused (" + std::string(SyscallRefuseKind(r)) + "): " + detail);
        flush_log();
        out.driver_reason = driver_reason;
        return refuse(r, detail);
    };

    // ---- the calibration thread: named to the driver in LEARN (only its SysCallEnter events are learned). The default
    // is a dedicated thread parked BEFORE the LEARN, so the arming thread's own syscalls (driver calls, file reads, the
    // log) never reach the learn window; a test stub without a prepare step calibrates on the arming thread.
    std::string err;
    calib_tid = GetCurrentThreadId();
    if (opts_.calibrate_prepare) {
        if (!opts_.calibrate_prepare(&calib_tid, &err)) {
            return undo(SyscallRefuse::kCalibrationFailed, "calibration thread: " + err, 0, false);
        }
        prepared = true;
    } else if (!opts_.calibrate) {
        calib_thread = std::make_unique<SyscallCalibThread>(qip_ssn, cte_ssn);
        if (!calib_thread->Start(&err)) {
            return undo(SyscallRefuse::kCalibrationFailed, "calibration thread: " + err, 0, false);
        }
        calib_tid = calib_thread->Tid();
    }

    // ---- LEARN: the driver's refuse-to-start checks and its table.
    SyscallArmRequest req;
    req.session = spec.driver_slot;
    req.phase = kPhaseLearn;
    req.flags = kArmFlagCostAccepted | kArmFlagHalEtwEnabled | kArmFlagLoggerOk;
    req.slot_offset = 0;
    req.table_version = kTableVersion;
    req.build = build;
    req.ubr = ubr;
    req.calib_pid = GetCurrentProcessId();
    req.calib_tid = calib_tid;
    req.ssn_qip = qip_ssn;
    req.ssn_create_thread_ex = cte_ssn;
    // The map's NtGetCurrentProcessorNumber SSN: informative for the driver (its learn does not read it); the calibration
    // thread makes no such call (no filler), so no event of this SSN is ever learned.
    req.ssn_get_cpu = gcpu_ssn;
    learn_sent = true;
    if (!driver_.SyscallArmLearn(req, &learn_reply, &err)) {
        return undo(ArmFailureKind(learn_reply, err), "SYSCALL_ARM LEARN: " + err, learn_reply.reason, false);
    }
    if (learn_reply.arg_unit != 0 && learn_reply.arg_unit != PRY_SYS_ARG_UNIT) {
        return undo(SyscallRefuse::kCalibrationFailed,
                    "SYSCALL_ARM LEARN reports ArgUnit " + std::to_string(learn_reply.arg_unit) + ", expected " +
                        std::to_string(PRY_SYS_ARG_UNIT),
                    0, true);
    }
    // The driver's view right after LEARN (diagnostics). Not on the calibration thread: its calls would be learn events.
    if (calib_tid != GetCurrentThreadId()) {
        std::string se;
        have_stats_learn = driver_.SyscallStats(&stats_learn, &se);
    }

    // ---- the driver's table facts (now loaded) decide the map.
    SyscallSsnMapReply facts;
    if (!driver_.SyscallSsnMap(&facts, &err)) {
        return undo(err.rfind(kUnavailablePrefix, 0) == 0 ? SyscallRefuse::kUnknown : SyscallRefuse::kCalibrationFailed,
                    "driver table facts: " + err, 0, true);
    }
    SsnMap map;
    SyscallRefuse mr = SyscallRefuse::kNone;
    // The SSNs the session needs named: the calibration calls (LEARN request, COMMIT samples, smoke check).
    std::map<uint32_t, std::string> required;
    required[qip_ssn] = "NtQueryInformationProcess, calibration";
    required[cte_ssn] = "NtCreateThreadEx, calibration";
    required[gcpu_ssn] = "NtGetCurrentProcessorNumber, smoke check";
    SsnValidation accepted_unnamed;
    bool write_cache = false;
    if (!FinishMap(names, names_from_cache, facts, build, ubr, required, &map, &out, &mr, &plog, &accepted_unnamed,
                   &write_cache)) {
        return undo(mr, out.detail, 0, true);
    }
    // The calibration calls and the smoke check use the SSNs they were sent with: the final map must agree.
    if (map.names.count(qip_ssn) == 0 || map.names.at(qip_ssn) != "NtQueryInformationProcess" ||
        map.names.count(cte_ssn) == 0 || map.names.at(cte_ssn) != "NtCreateThreadEx" ||
        (gcpu_ssn != 0 && (map.names.count(gcpu_ssn) == 0 || map.names.at(gcpu_ssn) != "NtGetCurrentProcessorNumber"))) {
        return undo(SyscallRefuse::kCalibrationFailed, "the SSN map changed between the arm steps", 0, true);
    }

    // ---- policy: the final table of the build; SYSCALL_CONFIG before COMMIT (the hook reads it once installed).
    const SyscallPolicy pol = CompileSyscallPolicy(SsnTableOf(map), spec.preset, spec.file_informer, spec.reg_informer,
                                                   spec.object_class, spec.custom_names);
    if (!pol.unknown_names.empty()) {
        return undo(SyscallRefuse::kCalibrationFailed,
                    "syscall_ssn_store names are not in the driver's table: " + pol.unknown_names.front(), 0, true);
    }
    // An unnamed SSN is count-only by construction; one that the policy table stores (a STORE or OBJECT rule) would be
    // a record without a name: refuse, naming it.
    for (const SyscallSsnRule& r : pol.rules) {
        if ((r.store || r.policy == kSyscallPolicyObject) && map.names.count(r.ssn) == 0) {
            char buf[24];
            std::snprintf(buf, sizeof(buf), "0x%x", static_cast<unsigned>(r.ssn));
            const std::string d = std::string("unnamed SSN ") + buf +
                                  " is in the STORE/OBJECT policy table of this session";
            return undo(SyscallRefuse::kCalibrationFailed, d, 0, true);
        }
    }
    out.store_rules = pol.store_count;
    out.count_only_rules = pol.count_only_count;
    if (!driver_.SyscallConfig(pol.rules, &err)) {
        return undo(err.rfind(kUnavailablePrefix, 0) == 0 ? SyscallRefuse::kUnknown : SyscallRefuse::kCalibrationFailed,
                    "SYSCALL_CONFIG: " + err, 0, true);
    }

    // ---- calibration: the magic calls run with the learn window open, on the calibration thread.
    std::string cal_err;
    const bool cal_ok = calib_thread ? calib_thread->Run(&samples, &cal_err) : opts_.calibrate(req, &samples, &cal_err);
    if (!cal_ok || samples.count == 0) {
        return undo(SyscallRefuse::kCalibrationFailed,
                    "calibration calls failed: " + (cal_err.empty() ? std::string("no samples") : cal_err), 0, true);
    }
    if (samples.tid == 0) samples.tid = calib_tid;
    // The learn window keeps the events of CalibTid only: calls made on any other thread would never be learned, so
    // the arm stops here (no COMMIT) rather than let the driver refuse them.
    if (samples.tid != calib_tid) {
        return undo(SyscallRefuse::kCalibrationFailed,
                    "the calibration calls were made on thread " + std::to_string(samples.tid) +
                        ", not on the calibration thread " + std::to_string(calib_tid),
                    0, true);
    }
    // The driver refuses a repeated low dword of args 1..5 (BAD_ARG, sub-stage magic_not_unique): the generator never
    // repeats one, so a repeat is refused here before COMMIT.
    std::string magic_why;
    if (!CalibrationMagicDistinct(samples, &magic_why)) {
        return undo(SyscallRefuse::kCalibrationFailed,
                    "calibration magic is not distinct: " + magic_why + " (driver sub-stage magic_not_unique)", 0, true);
    }

    // ---- COMMIT: the driver verifies the learned events against the samples and installs the hook.
    SyscallArmRequest commit = req;
    commit.phase = kPhaseCommit;
    commit.flags = 0;
    commit.magic_count = samples.count;
    std::copy(&samples.magic[0][0], &samples.magic[0][0] + 32 * 5, &commit.magic[0][0]);
    std::copy(std::begin(samples.magic11), std::end(samples.magic11), std::begin(commit.magic11));
    if (!driver_.SyscallArmCommit(commit, &commit_reply, &err)) {
        // The driver restored the slot itself. Its counters after the refusal say what it learned.
        std::string se;
        have_stats_commit = driver_.SyscallStats(&stats_commit, &se);
        std::string detail = "SYSCALL_ARM COMMIT: " + err;
        if (commit_reply.reason == kReasonLearnInconsistent || commit_reply.reason == kReasonTriggerSilent) {
            detail += "; " + LearnDiagnosis(samples, calib_tid, commit_reply, stats_commit, have_stats_commit);
        }
        return undo(ArmFailureKind(commit_reply, err), detail, commit_reply.reason, true);
    }
    if (commit_reply.arg_unit != PRY_SYS_ARG_UNIT) {
        // COMMIT installed the hook under a unit this agent does not trust: restore it before refusing.
        return undo(SyscallRefuse::kCalibrationFailed,
                    "SYSCALL_ARM COMMIT reports ArgUnit " + std::to_string(commit_reply.arg_unit) + ", expected " +
                        std::to_string(PRY_SYS_ARG_UNIT),
                    0, true);
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        armed_session_ = spec.session_id;
        armed_slot_ = spec.driver_slot;
        map_ = std::move(map);
        map_ready_ = true;
        smoke_ssn_ = gcpu_ssn;
        SetSyscallNames(map_.names);
    }
    // After COMMIT: release the calibration thread, then the cache file, the unnamed-SSN line and the diagnostics.
    finish_calib();
    if (write_cache) WriteCache(map_);
    if (!accepted_unnamed.unnamed.empty()) {
        plog.push_back("syscall SSN map accepted (build " + out.build_key + "), unnamed SSNs are count-only: " +
                       UnmappedDetail(accepted_unnamed));
    }
    diagnostics();
    flush_log();
    out.ok = true;
    out.refuse = SyscallRefuse::kNone;
    out.detail.clear();
    return out;
}

SyscallDisarmOutcome SyscallSourceManager::Disarm(const std::string& session_id)
{
    SyscallDisarmOutcome o;
    std::string armed;
    uint32_t armed_slot = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        armed = armed_session_;
        armed_slot = armed_slot_;
    }
    if (armed.empty()) {
        o.error = "nothing is armed";
        // The trigger may still be held by a session that never armed: release it anyway.
        if (!session_id.empty()) trigger_.Release(session_id);
        return o;
    }
    if (!session_id.empty() && session_id != armed) {
        o.error = "session " + session_id + " is not the armed syscall session";
        return o;
    }
    SyscallDisarmReply dr;
    std::string err;
    const bool ok = driver_.SyscallDisarm(armed_slot, &dr, &err);
    if (!ok) {
        if (dr.reason == kReasonSessionsHoldArm) {
            // A session still holds the hook: the caller stops it first. Nothing is forgotten.
            o.error = "the driver says a syscall session still holds the arm: " + err;
            return o;
        }
        // Any other refusal (STUCK, busy, a transport failure): the hook may still be installed. The arm and the
        // trigger stay held and the typed reason is kept; a later Disarm retries the restore.
        o.refuse = dr.reason == kReasonStuck ? SyscallRefuse::kStuck : SyscallRefuse::kDisarmRefused;
        o.error = std::string("SYSCALL_DISARM refused (") + SyscallRefuseKind(o.refuse) + "): " +
                  (err.empty() ? std::string("no reply") : err) +
                  "; the syscall arm and the ETW trigger stay held until a Disarm succeeds";
        std::lock_guard<std::mutex> lk(mu_);
        pending_refuse_ = o.refuse;
        return o;
    }
    // The driver confirmed the restore: the trigger goes with it, and nothing is pending any more.
    trigger_.Release(armed);
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (pending_refuse_ != SyscallRefuse::kNone) restored_after_refusal_.insert(armed);
        armed_session_.clear();
        armed_slot_ = 0;
        pending_refuse_ = SyscallRefuse::kNone;
    }
    o.ok = true;
    return o;
}

bool SyscallSourceManager::RestoredAfterRefusal(const std::string& session_id) const
{
    std::lock_guard<std::mutex> lk(mu_);
    return restored_after_refusal_.count(session_id) != 0;
}

SyscallRefuse SyscallSourceManager::PendingRefuse() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return pending_refuse_;
}

bool SyscallSourceManager::Snapshot(std::vector<SyscallCounterRow>* out, SyscallStatsReply* stats, std::string* err)
{
    uint32_t s = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (armed_session_.empty()) {
            if (err) *err = "nothing is armed";
            return false;
        }
        s = armed_slot_;
    }
    std::string local_err;
    const bool counters = driver_.SyscallCounters(s, out, &local_err);
    if (counters && out) {
        // The smoke check tracks this agent for the session: its own syscalls are not the session's counts.
        const uint32_t agent = AgentPid();
        out->erase(std::remove_if(out->begin(), out->end(),
                                  [agent](const SyscallCounterRow& r) { return r.pid == agent; }),
                   out->end());
    }
    if (stats) {
        std::string stats_err;
        driver_.SyscallStats(stats, &stats_err);
    }
    if (!counters && err) *err = local_err;
    return counters;
}

size_t SyscallSourceManager::CleanOrphans()
{
    return trigger_.CleanOrphans();
}

void SyscallSourceManager::ShutdownAll()
{
    std::string armed;
    {
        std::lock_guard<std::mutex> lk(mu_);
        armed = armed_session_;
    }
    if (!armed.empty()) Disarm(armed);
    trigger_.ReleaseAll();
}

bool SyscallSourceManager::Armed() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return !armed_session_.empty();
}

std::string SyscallSourceManager::ArmedSession() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return armed_session_;
}

uint32_t SyscallSourceManager::ArmedSlot() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return armed_slot_;
}

uint32_t SyscallSourceManager::MapNtCount() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return map_ready_ ? map_.nt_count : 0;
}

uint32_t SyscallSourceManager::MapW32Count() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return map_ready_ ? map_.w32_count : 0;
}

}  // namespace pry::trace
