// driver_mapper.exe - standalone cold loader for pry_driver.sys.
//
// Maps the configured Pry driver image into the kernel through a signed
// vulnerable helper driver (see helper.hpp) and calls its entry point as
// (NULL, NULL): the image's mapped-entry route builds its own
// \Driver\PryDrv object via IoCreateDriver and comes up exactly like a
// service load (driver/src/DriverEntry.c). The mapped image is never
// unloaded - it stays resident until reboot.
//
// Usage: driver_mapper.exe --image <path\to\pry_driver.sys>
//                          [--helper <path\to\vulnerable.sys>]
//                          [--symbol-path <path\to\pdb\dir>]
//                          [--log <path\to\log>] [--quiet]
//        driver_mapper.exe --cleanup [--log <path\to\log>] [--quiet]
//        driver_mapper.exe --check-symbols [--nt-image <path\to\ntoskrnl.exe>]
//                          [--symbol-path <path\to\pdb\dir>]
//                          [--log <path\to\log>] [--quiet]
//
// There is no image discovery and no default image: the caller (the pry
// agent) passes exactly its configured Pry driver path.
//
// The map path resolves the kernel function-table symbols (see
// nt_symbols.hpp) BEFORE the helper driver is staged, so a missing PDB or
// symbol aborts with zero driver/helper impact, and proves the RUNNING
// kernel is exactly the image the RVAs came from (bounded reads of the
// live PE headers + CodeView record through the helper -
// VerifyLiveKernelIdentity) before any allocation, registration or entry
// call: file identity is never treated as proof of the running kernel.
//
// --check-symbols is a NON-mapping diagnostic: it resolves the kernel
// function-table routines (RtlInsertInvertedFunctionTable /
// RtlRemoveInvertedFunctionTable - see nt_symbols.hpp) from the PDB that
// matches the nt image (default %SystemRoot%\System32\ntoskrnl.exe, or
// --nt-image for a supplied copy) and reports ONLY the image identity,
// the symbol names and their RVAs. It loads no helper, probes no driver
// state, and changes nothing on the system. The symbol search path is
// reported by source (_PRY_SYMBOL_PATH / _NT_SYMBOL_PATH / explicit /
// default), never by value - env values and --symbol-path can hold
// credentials. Mode precedence is
// --cleanup, then --check-symbols, then map; the parser itself never
// rejects combinations.
//
// --log writes the same diagnostics to a persistent UTF-8 file (appended,
// flushed after every record - see mapper_log.hpp) so they survive a lost
// RPC response or a target bugcheck as far as Windows buffering allows.
// --quiet never suppresses the log. If the log cannot be opened the run
// fails (exit 1) before any helper or mapping work: the agent always
// passes driver_mapper.log beside this exe, and a missing/unwritable log
// must be a deterministic failure, not a silent loss of diagnostics.
//
// --cleanup removes ONLY the deterministic helper service/temp copy this
// tool owns (PryMapHelper + the fixed temp file), verifying the service's
// ImagePath before touching it. It exists because the agent kills a
// timed-out mapper process, so in-process cleanup cannot run; the agent
// runs this mode afterwards. It is safe at any time and never touches an
// unrecognized service.
//
// Exit codes:
//   0 mapped + verified (or cleanup complete, or check-symbols resolved),
//   1 failure (including an unopenable --log), 2 usage, 3 HVCI on,
//   4 already loaded.

#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>

#include "cli_args.hpp"
#include "helper.hpp"
#include "map_driver.hpp"
#include "mapper_log.hpp"
#include "nt_symbols.hpp"
#include "nt_util.hpp"
#include "pe_image.hpp"
#include "pry_comm.h"

namespace {

constexpr int kExitOk = 0;
constexpr int kExitFail = 1;
constexpr int kExitUsage = 2;
constexpr int kExitHvci = 3;
constexpr int kExitAlreadyLoaded = 4;

bool g_quiet = false;

// The persistent --log file. Closed (all records no-op) when the caller
// did not pass --log.
prymap::MapperLog g_log;

// Console + file log. Every record goes to the log whenever it is open;
// `Say` is informational and suppressed on the console by --quiet (never
// in the log), `Tell` always prints. The log mirror uses the same format
// and arguments as the console line (mapper_log.hpp converts wide records
// to UTF-8 - there is no FILE stream to orient).
void Say(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (!g_quiet) {
        va_list cp;
        va_copy(cp, ap);
        vprintf(fmt, cp);
        va_end(cp);
    }
    g_log.LogV(fmt, ap);
    va_end(ap);
}

void Tell(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    va_list cp;
    va_copy(cp, ap);
    vprintf(fmt, cp);
    va_end(cp);
    g_log.LogV(fmt, ap);
    va_end(ap);
}

void Tell(const wchar_t* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    va_list cp;
    va_copy(cp, ap);
    vwprintf(fmt, cp);
    va_end(cp);
    g_log.LogV(fmt, ap);
    va_end(ap);
}

std::wstring ExeDir()
{
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring s(buf);
    size_t slash = s.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : s.substr(0, slash);
}

// What the diagnostics may say about the symbol search path: the SOURCE
// only. The composed path (env values) can carry credentials such as
// srv*https://user:pass@proxy/... and must never reach the console or
// the log (nt_symbols.hpp).
const char* SymbolPathSourceLabel(prymap::SymbolPathSource source)
{
    switch (source) {
    case prymap::SymbolPathSource::kPryOverride:
        return "_PRY_SYMBOL_PATH (value withheld)";
    case prymap::SymbolPathSource::kNtSymbolPath:
        return "_NT_SYMBOL_PATH (value withheld)";
    case prymap::SymbolPathSource::kExplicit:
        return "explicit (value withheld)";
    default:
        return "default (local cache + Microsoft symbol server)";
    }
}

std::string FormatGuid(const GUID& g)
{
    char buf[64];
    snprintf(buf, sizeof(buf),
             "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             (unsigned)g.Data1, (unsigned)g.Data2, (unsigned)g.Data3,
             (unsigned)g.Data4[0], (unsigned)g.Data4[1], (unsigned)g.Data4[2],
             (unsigned)g.Data4[3], (unsigned)g.Data4[4], (unsigned)g.Data4[5],
             (unsigned)g.Data4[6], (unsigned)g.Data4[7]);
    return buf;
}

// --check-symbols: resolve the kernel function-table symbols from the PDB
// matching the nt image and report identity + names + RVAs. Diagnostic
// only: no helper driver, no HVCI or driver-state probe, no system
// change of any kind. symbolPath (empty: env/default, see
// nt_symbols.hpp) is used as the explicit symbol search path.
int RunCheckSymbols(const std::wstring& ntImage, const std::wstring& symbolPath)
{
    prymap::NtSymbolResult res;
    std::string err;
    if (!prymap::ResolveNtFunctionTableSymbols(ntImage, symbolPath, &res, &err)) {
        Tell("check-symbols: FAILED: %s\n", err.c_str());
        return kExitFail;
    }
    Tell("check-symbols: nt image %ls\n", res.image.imagePath.c_str());
    Tell("check-symbols: identity timestamp=0x%08x size_of_image=0x%x pdb=%s age=%u\n",
         (unsigned)res.image.timeDateStamp, (unsigned)res.image.sizeOfImage,
         FormatGuid(res.image.pdbGuid).c_str(), (unsigned)res.image.pdbAge);
    Tell("check-symbols: symbol path source: %s\n", SymbolPathSourceLabel(res.pathSource));
    Tell("check-symbols: %s rva=0x%llx\n", prymap::kFnInsertInvertedFunctionTable,
         (unsigned long long)res.rvas.insertRva);
    Tell("check-symbols: %s rva=0x%llx\n", prymap::kFnRemoveInvertedFunctionTable,
         (unsigned long long)res.rvas.removeRva);
    Tell("check-symbols: ok (RVAs valid only for this image identity)\n");
    return kExitOk;
}

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>* out, std::string* err)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        *err = "cannot open image (gle=" + std::to_string(GetLastError()) + ")";
        return false;
    }
    LARGE_INTEGER sz{};
    bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart < (1ll << 30);
    if (ok) {
        out->resize((size_t)sz.QuadPart);
        DWORD got = 0;
        ok = ReadFile(h, out->data(), (DWORD)out->size(), &got, nullptr) &&
             got == out->size();
    }
    CloseHandle(h);
    if (!ok) {
        *err = "failed to read the image file";
    }
    return ok;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    prymap::CliArgs args;
    std::wstring badArg;
    prymap::ParseArgs(argc, argv, &args, &badArg);
    g_quiet = args.quiet;

    // The persistent log opens before ANY work - usage report, helper
    // cleanup, helper load or mapping. A caller that requires the log (the
    // agent always passes one) gets a deterministic failure instead of a
    // run whose diagnostics vanish with the RPC response or the machine.
    if (!args.log.empty()) {
        std::string logErr;
        if (!g_log.Open(args.log, &logErr)) {
            wprintf(L"driver_mapper: %hs: %ls\n", logErr.c_str(), args.log.c_str());
            return kExitFail;
        }
        // Startup record: the argument values as safe paths only
        // (image/helper/log) - nothing else from argv is echoed.
        g_log.Log(L"start: mode=%s image=%s helper=%s log=%s\n",
                  args.cleanup ? L"cleanup" : (args.checkSymbols ? L"check-symbols" : L"map"),
                  args.image.empty() ? L"<none>" : args.image.c_str(),
                  args.helper.empty() ? L"<default>" : args.helper.c_str(),
                  args.log.c_str());
    }

    if (!badArg.empty()) {
        // The console keeps the historical report (value and all); the log
        // does not echo unrecognized argv - it may hold anything.
        wprintf(L"unknown argument: %s\n", badArg.c_str());
        g_log.Log("usage: unknown argument (value not logged)\n");
        return kExitUsage;
    }

    std::wstring image = args.image;
    std::wstring helperPath = args.helper;

    if (args.cleanup) {
        // Standalone helper cleanup (no image, no kernel mapping). Runs
        // unconditionally: it only ever removes the verified deterministic
        // PryMapHelper service + temp copy this tool owns.
        std::string err;
        if (!prymap::CleanupStaleHelper(&err)) {
            Tell("cleanup: %s\n", err.c_str());
            return kExitFail;
        }
        Say("cleanup: no helper leftovers\n");
        return kExitOk;
    }

    if (args.checkSymbols) {
        // Diagnostic-only mode (see the file header): resolves the
        // function-table symbols from the nt image's PDB and reports
        // identity + names + RVAs. No helper, no probe, no system change.
        return RunCheckSymbols(args.ntImage, args.symbolPath);
    }

    if (image.empty()) {
        Tell(L"usage: driver_mapper.exe --image <pry_driver.sys> "
             L"[--helper <vulnerable.sys>] [--symbol-path <pdb dir>] "
             L"[--log <path>] [--quiet]\n"
             L"       driver_mapper.exe --cleanup [--log <path>] [--quiet]\n"
             L"       driver_mapper.exe --check-symbols [--nt-image <ntoskrnl.exe>] "
             L"[--symbol-path <pdb dir>] [--log <path>] [--quiet]\n");
        return kExitUsage;
    }

    std::string err;

    // HVCI/VBS makes unsigned kernel code unexecutable - refuse before
    // touching anything.
    bool hvci = false;
    if (!prymap::HvciEnabled(&hvci, &err)) {
        Tell("cannot determine HVCI state: %s\n", err.c_str());
        return kExitFail;
    }
    if (hvci) {
        Tell("HVCI/KMCI is enabled: manual mapping is impossible. "
             "Disable VBS/HVCI on this target.\n");
        return kExitHvci;
    }

    // Repeat-load safety: if the control device already answers, there is
    // a driver up (service or mapped). Never map a second copy.
    if (prymap::PryDriverPresent()) {
        Tell("\\\\.\\PryDrv already answers: a Pry driver is loaded. "
             "Unload it (service route) or reboot (mapped route) first.\n");
        return kExitAlreadyLoaded;
    }

    std::vector<uint8_t> imageBytes;
    if (!ReadFileBytes(image, &imageBytes, &err)) {
        Tell("%s: %ls\n", err.c_str(), image.c_str());
        return kExitFail;
    }

    // Function-table symbol resolution runs BEFORE the helper is staged:
    // a missing PDB or symbol aborts with zero driver/helper impact. The
    // RVAs are bound to the image identity in sym.image; the RUNNING
    // kernel is proven to be exactly that image after the helper loads
    // (below) before the RVAs are used. Only the symbol path SOURCE is
    // ever logged - never its value (it can hold credentials).
    prymap::NtSymbolResult sym;
    if (!prymap::ResolveNtFunctionTableSymbols(L"", args.symbolPath, &sym, &err)) {
        Tell("function-table symbol resolution failed: %s\n", err.c_str());
        return kExitFail;
    }
    Say("function-table symbols resolved: %s=0x%llx %s=0x%llx\n",
        prymap::kFnInsertInvertedFunctionTable, (unsigned long long)sym.rvas.insertRva,
        prymap::kFnRemoveInvertedFunctionTable, (unsigned long long)sym.rvas.removeRva);
    Say("symbol path source: %s\n", SymbolPathSourceLabel(sym.pathSource));

    // Helper resolution: explicit --helper, else the operator-supplied
    // driver_helper.sys next to the exe. No embedded vulnerable binary.
    if (helperPath.empty()) {
        helperPath = ExeDir() + L"\\driver_helper.sys";
    }
    if (GetFileAttributesW(helperPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Tell("helper driver not found: %ls\n"
             "place a NAL-class vulnerable .sys at that path or pass --helper\n",
             helperPath.c_str());
        return kExitFail;
    }

    prymap::NalHelper helper;
    if (!helper.Load(helperPath, &err)) {
        Tell("helper load failed: %s\n", err.c_str());
        return kExitFail;
    }
    Say("helper loaded (%ls)\n", helperPath.c_str());

    // The helper must come off again on every path after Load - mapped
    // or not. Run explicitly (the destructor backstops a crash path).
    auto unloadHelper = [&helper]() {
        std::string unloadErr;
        if (!helper.Unload(&unloadErr)) {
            Tell("WARNING: %s\n", unloadErr.c_str());
        } else {
            g_log.Log("helper unloaded\n");
        }
    };

    g_log.Log(L"map start: %s (%llu bytes)\n", image.c_str(),
              (unsigned long long)imageBytes.size());

    // Prove the running kernel IS the image the RVAs came from BEFORE any
    // allocation, registration or entry call: file identity is not proof
    // of the running kernel. Bounded reads of the live PE headers and the
    // CodeView RSDS record through the helper (nt_symbols.hpp
    // VerifyLiveKernelIdentity); a mismatch or malformed live debug
    // directory is a loud refusal, never a "close enough".
    prymap::KernelModule ntMod;
    if (!prymap::FindKernelModule("ntoskrnl.exe", &ntMod, &err)) {
        Tell("running-kernel identity check failed: %s\n", err.c_str());
        unloadHelper();
        return kExitFail;
    }
    prymap::LiveKernelRead liveRead = [&helper](uint64_t addr, void* dst, size_t len,
                                               std::string* e) {
        return helper.ReadKernel(addr, dst, len, e);
    };
    if (!prymap::VerifyLiveKernelIdentity(ntMod.base, sym.image, liveRead, &err)) {
        Tell("running-kernel identity check failed: %s\n", err.c_str());
        unloadHelper();
        return kExitFail;
    }
    Say("running kernel matches the resolved nt image "
        "(TimeDateStamp/SizeOfImage/CodeView verified)\n");

    // The mapping pipeline owns the kernel allocation, the function-table
    // registration and the entry call from here (map_driver.hpp cleanup
    // contract). The RVAs come from the PDB resolution above and are
    // trusted only because the running kernel just proved to be their
    // image.
    prymap::MapResult result;
    bool mapped = prymap::MapDriver(helper, imageBytes.data(), imageBytes.size(),
                                    sym.rvas, &result, &err);

    unloadHelper();

    // Map result detail: entry status and base/entry VA when the entry
    // ran, plus the function-table registration state and the .pdata
    // geometry it covered. The state labels report the registration
    // outcome ONLY (there is no RtlLookupFunctionEntry post-verification
    // of the mapped table); the residual states say the image/table may
    // remain until reboot.
    const char* fnState = prymap::FunctionTableStateName(result.fnTableState);
    g_log.Log("map result: %s entered=%u entry_status=0x%x base=0x%llx entry=0x%llx "
              "fn_table=%s pdata_rva=0x%x pdata_size=0x%x pdata_entries=%u\n",
              mapped ? "ok" : "failed", result.entered ? 1u : 0u,
              (unsigned)(uint32_t)result.entryStatus,
              (unsigned long long)result.kernelBase,
              (unsigned long long)result.entryVa,
              fnState, result.fnTableRva, result.fnTableSize, result.fnTableEntries);

    if (!mapped) {
        Tell("map failed: %s\n", err.c_str());
    }
    Say("function table: %s (.pdata rva=0x%x size=0x%x entries=%u)\n",
        fnState, result.fnTableRva, result.fnTableSize, result.fnTableEntries);
    if (prymap::FunctionTableStateResidual(result.fnTableState)) {
        Tell("WARNING: function-table state %s - the image and/or its function table "
             "MAY remain until reboot\n", fnState);
    }
    if (!mapped) {
        return kExitFail;
    }

    Say("image resident: base=%p entry=%p\n",
        (void*)(uintptr_t)result.kernelBase, (void*)(uintptr_t)result.entryVa);

    // Post-map validation through the ordinary IOCTL surface: the driver
    // must answer PING with the expected ABI and its mapped-mode flag.
    {
        pry::Driver drv;
        if (!drv.Open()) {
            Tell("MAPPED BUT UNVERIFIED: the driver did not answer an open (%s). "
                 "The image is resident at %p until reboot.\n",
                 drv.LastError().c_str(), (void*)(uintptr_t)result.kernelBase);
            return kExitFail;
        }
        pry::PingInfo p{};
        if (!drv.Ping(&p)) {
            Tell("MAPPED BUT UNVERIFIED: PING failed (%s). "
                 "The image is resident at %p until reboot.\n",
                 drv.LastError().c_str(), (void*)(uintptr_t)result.kernelBase);
            return kExitFail;
        }
        if (p.AbiVersion != PRY_ABI_VERSION) {
            Tell("MAPPED BUT UNVERIFIED: driver ABI %u != expected %u. "
                 "The image is resident at %p until reboot.\n",
                 p.AbiVersion, PRY_ABI_VERSION, (void*)(uintptr_t)result.kernelBase);
            return kExitFail;
        }
        if (!(p.Flags & PRY_FLAG_MANUAL_MAPPED)) {
            Tell("MAPPED BUT UNVERIFIED: PING reports no PRY_FLAG_MANUAL_MAPPED "
                 "(load route %s). The image is resident at %p until reboot.\n",
                 (p.Flags & PRY_FLAG_MANUAL_MAPPED) ? "mapped" : "service",
                 (void*)(uintptr_t)result.kernelBase);
            return kExitFail;
        }
        Say("verified: abi=%u flags=0x%x (mapped), driver %u.%u\n",
            p.AbiVersion, p.Flags, p.VersionMajor, p.VersionMinor);
    }

    Tell("driver_mapper: mapped and verified (resident until reboot)\n");
    return kExitOk;
}
