#pragma once

// PDB-backed resolution of the kernel function-table routines
// (nt_symbols.cpp) - the addresses the mapper cannot know any other way.
//
// Why this exists: crash analysis showed a manually mapped image with a
// valid .pdata/.xdata function table never gets that table registered -
// the mapped image is invisible to RtlLookupFunctionEntry, so any
// exception or stack walk through it bugchecks. The normal registration
// entry (RtlAddFunctionTable) is NOT exported by ntoskrnl, but the
// matching ntoskrnl PDB carries the internal routines the kernel itself
// uses: RtlInsertInvertedFunctionTable / RtlRemoveInvertedFunctionTable.
// Those names have no stable offset across builds, so the ONLY supported
// source is the PDB that matches the nt image on the machine being
// mapped: no hardcoded RVAs and no pattern scans.
//
// Contract:
//   * The resolver runs in the mapper process, on the machine being
//     mapped, and resolves against the nt image FILE - default
//     %SystemRoot%\System32\ntoskrnl.exe (the OS System32 copy), or an
//     explicitly supplied local nt image for diagnostics/tests. It never
//     reads the running kernel's addresses and never resolves against a
//     different machine's image; the caller supplies the image that is
//     actually mapped on the target.
//   * Results are 0-relative PE RVAs plus the identity of the image they
//     came from (TimeDateStamp, SizeOfImage, PDB GUID + age). The RVAs
//     are meaningful ONLY for a kernel image with that identity; the
//     consumer must confirm the running kernel matches before using them
//     (the identity fields exist exactly for that check).
//   * Both addresses are validated to lie inside the image the file
//     describes, and the PDB that answers must be the one bound to the
//     image (dbghelp matches it by the image's CodeView GUID/age - a
//     mismatched or export-only symbol source is a hard failure).
//
// Symbol search path (deterministic, documented; precedence highest
// first):
//   1. _PRY_SYMBOL_PATH   - explicit Pry override, used verbatim
//      (the agent can set it for the mapper without touching the
//      machine-wide _NT_SYMBOL_PATH).
//   2. _NT_SYMBOL_PATH    - used verbatim (standard Windows convention).
//   3. default            - "srv*<cache>*https://msdl.microsoft.com/
//      download/symbols" with <cache> = DefaultSymbolCacheDir().
// An empty value counts as unset. DIAGNOSTICS MUST REPORT ONLY THE
// SOURCE (SymbolPathSource), NEVER THE COMPOSED PATH: env values can
// carry credentials (srv*https://user:pass@proxy/...) and the mapper log
// must not leak them. The default's cache dir is safe to print.

#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>

namespace prymap {

// The exact internal symbols resolved. Public so the diagnostic mode
// prints what it asked for; resolution is name-exact - there is no
// fallback name, no decoration guessing, and no pattern scan. Plain
// ASCII C symbols in the PDB.
inline constexpr const char* kFnInsertInvertedFunctionTable =
    "RtlInsertInvertedFunctionTable";
inline constexpr const char* kFnRemoveInvertedFunctionTable =
    "RtlRemoveInvertedFunctionTable";

enum class SymbolPathSource {
    kPryOverride,  // _PRY_SYMBOL_PATH
    kNtSymbolPath, // _NT_SYMBOL_PATH
    kDefault,      // local cache + Microsoft symbol server
    kExplicit,     // caller-supplied path (tests/diagnostics only)
};

struct SymbolPath {
    std::wstring path;
    SymbolPathSource source = SymbolPathSource::kDefault;
};

// Pure composition of the two env values (empty = unset) - testable
// without touching the environment. defaultCacheDir is only used when
// both are unset.
SymbolPath ComposeSymbolPath(const std::wstring& pryOverride,
                             const std::wstring& ntSymbolPath,
                             const std::wstring& defaultCacheDir);

// %ProgramData%\pry\symbols (falls back to <temp>\pry-symbols when
// ProgramData is not set). Created lazily by dbghelp, not by us.
std::wstring DefaultSymbolCacheDir();

// ComposeSymbolPath(GetEnvironmentVariableW("_PRY_SYMBOL_PATH"),
//                   GetEnvironmentVariableW("_NT_SYMBOL_PATH"),
//                   DefaultSymbolCacheDir()).
SymbolPath ResolveSymbolPath();

// %SystemRoot%\System32\ntoskrnl.exe via the OS System32 directory.
std::wstring DefaultNtImagePath();

// Identity of the image the RVAs belong to. imagePath/timeDateStamp/
// sizeOfImage come from the file itself; pdbGuid/pdbAge from the loaded
// symbol module (the PDB dbghelp bound to the image). The PDB file path
// is deliberately NOT captured: the GUID+age identify it and cache paths
// are local detail that stays out of logs.
struct NtImageIdentity {
    std::wstring imagePath;
    uint32_t timeDateStamp = 0;
    uint32_t sizeOfImage = 0;
    GUID pdbGuid{};
    uint32_t pdbAge = 0;
    bool pdbLoaded = false; // a real PDB answered (SymPdb/SymDia)
};

// Strict, bounds-checked read of TimeDateStamp + SizeOfImage from raw PE
// bytes (same validation posture as pe_image.cpp: a malformed file fails
// cleanly, it never overruns). Fills imagePath/pdb* untouched (empty).
bool ParseImageIdentity(const uint8_t* file, size_t fileSize,
                        NtImageIdentity* out, std::string* err);

// ---- live-kernel identity --------------------------------------------

// Bounded read of exactly `len` bytes from the running kernel at `addr`
// (backed by the helper's read primitive - NalHelper::ReadKernel). The
// checker never asks for more than a few hundred bytes at a time and
// never reads outside the module image once its size is known.
using LiveKernelRead = std::function<bool(uint64_t addr, void* dst, size_t len,
                                          std::string* err)>;

// Prove the RUNNING kernel module at `moduleBase` is exactly the image
// `expected` before the resolved RVAs are trusted: file identity is NOT
// proof of the running kernel. The loaded-kernel TimeDateStamp and
// SizeOfImage (PE headers) and the CodeView RSDS GUID + age (debug
// directory) are read from the live image through `read`, in bounded
// chunks, and must all match `expected` (NtSymbolResult.image).
//
// Refuses (false + precise *err) on every mismatch or malformed live
// piece: bad DOS/NT headers, zero sizes, a missing or oversized/malformed
// debug directory, no CodeView record, a non-RSDS or out-of-image
// CodeView record, and GUID/age mismatch - each error names the field
// and the two values. An `expected` without a loaded PDB identity
// (pdbLoaded) is refused outright: there is nothing to prove against.
// The live ImageBase is never compared to the file's preferred ImageBase:
// the kernel maps ntoskrnl anywhere. Nothing here claims any
// post-verification of lookup behavior (RtlLookupFunctionEntry is never
// called).
bool VerifyLiveKernelIdentity(uint64_t moduleBase,
                              const NtImageIdentity& expected,
                              const LiveKernelRead& read,
                              std::string* err);

struct NtFunctionTableRvas {
    uint64_t insertRva = 0; // kFnInsertInvertedFunctionTable
    uint64_t removeRva = 0; // kFnRemoveInvertedFunctionTable
};

struct NtSymbolResult {
    NtImageIdentity image;
    NtFunctionTableRvas rvas;
    SymbolPathSource pathSource = SymbolPathSource::kDefault;
};

// Resolve both function-table routines against the PDB matching
// ntImage (empty: DefaultNtImagePath()) using symbolPath (empty:
// ResolveSymbolPath(); an explicit value reports kExplicit). The
// explicit symbolPath parameter exists so diagnostics/tests can pin a
// local-only path and stay offline.
//
// DbgHelp session discipline: the resolver opens its OWN session on a
// duplicated process handle (dbghelp keys state by the handle value, so
// this never disturbs any other Sym* user of GetCurrentProcess()),
// restores the process-global SymSetOptions mask afterwards, and always
// runs SymCleanup + SymUnloadModule64 on every path. The mapper is
// single-threaded; callers must not race this function.
//
// Failure: returns false with a precise *err (image missing, not a PE,
// symbol session failed, no matching PDB, symbol not found by name,
// resolved address outside the image). Errors never echo the symbol
// path - only its source.
bool ResolveNtFunctionTableSymbols(const std::wstring& ntImage,
                                   const std::wstring& symbolPath,
                                   NtSymbolResult* out, std::string* err);

} // namespace prymap
