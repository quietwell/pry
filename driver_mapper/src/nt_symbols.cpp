// nt_symbols.cpp - DbgHelp-based resolution of the kernel function-table
// routines against the PDB matching an nt image file. See nt_symbols.hpp
// for the contract (image-bound RVAs, documented symbol-path precedence,
// no hardcoded offsets, no pattern scans).
//
// Session discipline (requirement: never disturb any other DbgHelp user):
//   * dbghelp keys every Sym* call on the hProcess HANDLE VALUE passed to
//     SymInitialize, so this file opens its own session on a DUPLICATED
//     process handle instead of GetCurrentProcess() - a resolver call can
//     never collide with a foreign SymInitialize in the same process;
//   * SymGetOptions/SymSetOptions is process-global: the previous mask is
//     saved and restored on every path (deferred loading is cleared for
//     the duration so SymLoadModuleExW performs a real load and
//     SymGetModuleInfoW64 reports the true symbol source);
//   * SymUnloadModule64 + SymCleanup + CloseHandle run on every path.
// The mapper is single-threaded; nothing here is internally synchronized.

#include "nt_symbols.hpp"

#include <dbghelp.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace prymap {

namespace {

bool Fail(std::string* err, const std::string& what)
{
    if (err) {
        *err = what;
    }
    return false;
}

bool FailGle(std::string* err, const char* what)
{
    if (err) {
        *err = std::string(what) + " (gle=" + std::to_string(GetLastError()) + ")";
    }
    return false;
}

std::wstring ReadEnv(const wchar_t* name)
{
    DWORD need = GetEnvironmentVariableW(name, nullptr, 0);
    if (need == 0) {
        return {};
    }
    std::wstring value(need, L'\0');
    DWORD got = GetEnvironmentVariableW(name, &value[0], need);
    if (got == 0 || got >= need) {
        return {};
    }
    value.resize(got);
    return value;
}

// A private dbghelp session on a duplicated process handle (see file
// header). One SymInitialize / SymCleanup pair per resolver call; the
// mapper is single-threaded and short-lived so plain RAII is enough.
class SymSession {
public:
    SymSession() = default;
    ~SymSession() { Close(); }
    SymSession(const SymSession&) = delete;
    SymSession& operator=(const SymSession&) = delete;

    bool Open(const std::wstring& searchPath, std::string* err)
    {
        HANDLE proc = GetCurrentProcess();
        if (!DuplicateHandle(proc, proc, proc, &handle_, 0, FALSE,
                             DUPLICATE_SAME_ACCESS)) {
            return FailGle(err, "cannot duplicate the process handle for the symbol session");
        }
        // Process-global mask: save, adjust, restore in Close(). Deferred
        // loading is cleared so SymLoadModuleExW loads eagerly - the
        // SymType reported afterwards is then the true symbol source and
        // a missing PDB fails here instead of at the first lookup.
        savedOptions_ = SymGetOptions();
        SymSetOptions((savedOptions_ & ~SYMOPT_DEFERRED_LOADS) | SYMOPT_UNDNAME |
                      SYMOPT_FAIL_CRITICAL_ERRORS);
        if (!SymInitializeW(handle_, searchPath.c_str(), FALSE)) {
            FailGle(err, "SymInitializeW failed");
            Close();
            return false;
        }
        return true;
    }

    void Close()
    {
        if (handle_) {
            SymCleanup(handle_);
            SymSetOptions(savedOptions_);
            CloseHandle(handle_);
            handle_ = nullptr;
        }
    }

    HANDLE handle() const { return handle_; }

private:
    HANDLE handle_ = nullptr;
    DWORD savedOptions_ = 0;
};

// SYMBOL_INFO carries a flexible Name[1]; this gives SymFromName a full
// MAX_SYM_NAME name buffer while keeping 8-byte alignment. The names
// resolved here are plain ASCII C symbols, so the ANSI entry point is
// sufficient and keeps error text trivially narrow.
struct SymBuffer {
    SYMBOL_INFO sym;
    char nameRoom[MAX_SYM_NAME];
};

// Exact-name lookup inside the single loaded module. The name is looked
// up qualified ("nt!<name>") against the module this file loaded, so no
// other module's symbols can ever answer for it.
bool LookupRva(HANDLE session, const char* moduleName, const char* name,
               DWORD64 base, uint64_t* outRva, std::string* err)
{
    SymBuffer buf{};
    buf.sym.SizeOfStruct = sizeof(SYMBOL_INFO);
    buf.sym.MaxNameLen = MAX_SYM_NAME;
    std::string qualified = std::string(moduleName) + "!" + name;
    if (!SymFromName(session, qualified.c_str(), &buf.sym)) {
        if (err) {
            *err = std::string("symbol not found in the PDB: ") + name;
        }
        return false;
    }
    if (buf.sym.ModBase != base) {
        return Fail(err, "symbol answered from an unexpected module base");
    }
    *outRva = buf.sym.Address - base;
    return true;
}

// The single module name used to qualify lookups against the image this
// file loaded (an arbitrary, local alias - never taken from the file
// name, so a renamed --nt-image resolves exactly the same way).
constexpr const char* kModuleName = "nt";

// Bounds on every live-image read (defense in depth on top of the read
// callback's own contract): the live checker reads fixed-size headers, a
// capped debug-directory array and one capped CodeView record - never
// anything sized by live values beyond these caps.
constexpr uint32_t kMaxNtHeaderOffset = 0x1000; // e_lfanew sanity cap
constexpr uint32_t kMaxDebugEntries = 16;
constexpr uint32_t kMinCodeViewData = 4 + 16 + 4; // "RSDS" + GUID + age
constexpr uint32_t kMaxCodeViewData = 0x400;

std::string FormatGuidText(const GUID& g)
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

} // namespace

// ---- image identity (pure) -------------------------------------------

bool ParseImageIdentity(const uint8_t* file, size_t fileSize,
                        NtImageIdentity* out, std::string* err)
{
    auto InFile = [fileSize](size_t off, size_t len) {
        return off <= fileSize && len <= fileSize - off;
    };
    if (!InFile(0, sizeof(IMAGE_DOS_HEADER))) {
        return Fail(err, "file too small for a DOS header");
    }
    const auto* dos = (const IMAGE_DOS_HEADER*)file;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return Fail(err, "not a PE image (bad DOS magic)");
    }
    if (dos->e_lfanew <= 0 ||
        !InFile((size_t)dos->e_lfanew,
                sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64))) {
        return Fail(err, "e_lfanew out of bounds");
    }
    const auto* nt = (const IMAGE_NT_HEADERS64*)(file + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return Fail(err, "bad PE signature");
    }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return Fail(err, "not an x64 image");
    }
    if (nt->FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Fail(err, "not a PE32+ image");
    }
    const auto& oh = nt->OptionalHeader;
    if (oh.SizeOfImage == 0) {
        return Fail(err, "unreasonable SizeOfImage");
    }
    out->timeDateStamp = nt->FileHeader.TimeDateStamp;
    out->sizeOfImage = oh.SizeOfImage;
    return true;
}

// ---- symbol path -----------------------------------------------------

SymbolPath ComposeSymbolPath(const std::wstring& pryOverride,
                             const std::wstring& ntSymbolPath,
                             const std::wstring& defaultCacheDir)
{
    if (!pryOverride.empty()) {
        return {pryOverride, SymbolPathSource::kPryOverride};
    }
    if (!ntSymbolPath.empty()) {
        return {ntSymbolPath, SymbolPathSource::kNtSymbolPath};
    }
    return {L"srv*" + defaultCacheDir + L"*https://msdl.microsoft.com/download/symbols",
            SymbolPathSource::kDefault};
}

std::wstring DefaultSymbolCacheDir()
{
    std::wstring programData = ReadEnv(L"ProgramData");
    if (!programData.empty()) {
        return programData + L"\\pry\\symbols";
    }
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    return std::wstring(tmp) + L"pry-symbols";
}

SymbolPath ResolveSymbolPath()
{
    return ComposeSymbolPath(ReadEnv(L"_PRY_SYMBOL_PATH"), ReadEnv(L"_NT_SYMBOL_PATH"),
                             DefaultSymbolCacheDir());
}

std::wstring DefaultNtImagePath()
{
    wchar_t sys[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return L"C:\\Windows\\System32\\ntoskrnl.exe";
    }
    return std::wstring(sys) + L"\\ntoskrnl.exe";
}

// ---- resolution ------------------------------------------------------

bool ResolveNtFunctionTableSymbols(const std::wstring& ntImage,
                                   const std::wstring& symbolPath,
                                   NtSymbolResult* out, std::string* err)
{
    std::wstring imagePath = ntImage.empty() ? DefaultNtImagePath() : ntImage;
    SymbolPath path;
    if (symbolPath.empty()) {
        path = ResolveSymbolPath();
    } else {
        path = {symbolPath, SymbolPathSource::kExplicit};
    }

    out->rvas = NtFunctionTableRvas{};
    out->image = NtImageIdentity{};
    out->image.imagePath = imagePath;
    out->pathSource = path.source;

    // Identity comes from the FILE (never from the running kernel), and
    // every resolved RVA is later bounds-checked against the SizeOfImage
    // the file declares.
    std::vector<uint8_t> bytes;
    {
        HANDLE h = CreateFileW(imagePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return FailGle(err, "cannot open the nt image");
        }
        LARGE_INTEGER sz{};
        bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart >= (LONGLONG)sizeof(IMAGE_DOS_HEADER) &&
                  sz.QuadPart < (1ll << 30);
        if (ok) {
            bytes.resize((size_t)sz.QuadPart);
            DWORD got = 0;
            ok = ReadFile(h, bytes.data(), (DWORD)bytes.size(), &got, nullptr) &&
                 got == bytes.size();
        }
        CloseHandle(h);
        if (!ok) {
            return Fail(err, "cannot read the nt image");
        }
    }
    if (!ParseImageIdentity(bytes.data(), bytes.size(), &out->image, err)) {
        return false;
    }

    SymSession session;
    if (!session.Open(path.path, err)) {
        return false;
    }

    // SymLoadModuleExW binds the PDB whose CodeView GUID/age match this
    // image file - a PDB for any other build is never accepted. Base 0 =
    // the image's own preferred base; every RVA is computed against the
    // base dbghelp actually used. The fixed "nt" module alias makes the
    // qualified lookups (nt!<name>) independent of the image's file name
    // (a renamed --nt-image resolves exactly the same way).
    DWORD64 base = SymLoadModuleExW(session.handle(), nullptr, imagePath.c_str(),
                                    L"nt", 0, 0, nullptr, 0);
    if (!base) {
        return FailGle(err, "SymLoadModuleExW failed for the nt image");
    }

    IMAGEHLP_MODULEW64 mi{};
    mi.SizeOfStruct = sizeof(mi);
    if (!SymGetModuleInfoW64(session.handle(), base, &mi)) {
        return FailGle(err, "SymGetModuleInfoW64 failed");
    }
    if (mi.BaseOfImage != base) {
        return Fail(err, "symbol session reports an unexpected module base");
    }
    if (mi.SymType != SymPdb && mi.SymType != SymDia) {
        // Export-only or nothing: the internal names cannot be answered
        // by anything but the matching PDB - fail clearly, never guess.
        return Fail(err, "no matching PDB loaded for the nt image "
                         "(symbol source is exports/none); check the symbol "
                         "path and network access (srv* paths also need "
                         "symsrv.dll from Debugging Tools, or use a "
                         "pre-populated local cache)");
    }
    out->image.pdbLoaded = true;
    out->image.pdbGuid = mi.PdbSig70;
    out->image.pdbAge = mi.PdbAge;
    if (mi.ImageSize != out->image.sizeOfImage) {
        return Fail(err, "image identity mismatch between the file and the symbol session");
    }

    uint64_t insertRva = 0, removeRva = 0;
    if (!LookupRva(session.handle(), kModuleName, kFnInsertInvertedFunctionTable, base,
                   &insertRva, err)) {
        return false;
    }
    if (!LookupRva(session.handle(), kModuleName, kFnRemoveInvertedFunctionTable, base,
                   &removeRva, err)) {
        return false;
    }

    // Validated inside the image the file describes.
    auto InImage = [&](uint64_t rva) {
        return rva != 0 && rva < out->image.sizeOfImage;
    };
    if (!InImage(insertRva)) {
        return Fail(err, "RtlInsertInvertedFunctionTable resolves outside the image");
    }
    if (!InImage(removeRva)) {
        return Fail(err, "RtlRemoveInvertedFunctionTable resolves outside the image");
    }

    out->rvas.insertRva = insertRva;
    out->rvas.removeRva = removeRva;
    return true;
}

// ---- live-kernel identity --------------------------------------------

bool VerifyLiveKernelIdentity(uint64_t moduleBase,
                              const NtImageIdentity& expected,
                              const LiveKernelRead& read,
                              std::string* err)
{
    if (!moduleBase) {
        return Fail(err, "kernel module base is 0");
    }
    if (!expected.pdbLoaded) {
        return Fail(err, "the resolved image carries no PDB identity; refusing to "
                         "trust its RVAs against the running kernel");
    }

    // Bounded read helper: every request is small and fixed/capped (see
    // kMax* above), and a read failure is reported with what was read.
    auto ReadAt = [&](uint64_t off, void* dst, size_t len, const char* what) {
        std::string readErr;
        if (read(moduleBase + off, dst, len, &readErr)) {
            return true;
        }
        return Fail(err, std::string("cannot read ") + what +
                             " from the running kernel: " + readErr);
    };

    // 1) the live PE headers: DOS header, then the NT headers at a
    // bounded e_lfanew.
    IMAGE_DOS_HEADER dos{};
    if (!ReadAt(0, &dos, sizeof(dos), "the DOS header")) {
        return false;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return Fail(err, "running kernel PE: bad DOS magic");
    }
    if (dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint32_t)dos.e_lfanew > kMaxNtHeaderOffset) {
        return Fail(err, "running kernel PE: e_lfanew out of bounds");
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadAt((uint32_t)dos.e_lfanew, &nt, sizeof(nt), "the NT headers")) {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        return Fail(err, "running kernel PE: bad PE signature");
    }
    if (nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return Fail(err, "running kernel PE: not an x64 image");
    }
    if (nt.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Fail(err, "running kernel PE: not a PE32+ image");
    }
    const uint32_t liveStamp = nt.FileHeader.TimeDateStamp;
    const uint32_t liveSize = nt.OptionalHeader.SizeOfImage;
    if (liveSize == 0) {
        return Fail(err, "running kernel PE: unreasonable SizeOfImage");
    }

    // 2) the cheap identity pair first: TimeDateStamp + SizeOfImage.
    char buf[256];
    if (liveStamp != expected.timeDateStamp) {
        snprintf(buf, sizeof(buf),
                 "running kernel does not match the resolved nt image: TimeDateStamp "
                 "live=0x%08X resolved=0x%08X (the resolved RVAs must not be used)",
                 (unsigned)liveStamp, (unsigned)expected.timeDateStamp);
        return Fail(err, buf);
    }
    if (liveSize != expected.sizeOfImage) {
        snprintf(buf, sizeof(buf),
                 "running kernel does not match the resolved nt image: SizeOfImage "
                 "live=0x%X resolved=0x%X (the resolved RVAs must not be used)",
                 (unsigned)liveSize, (unsigned)expected.sizeOfImage);
        return Fail(err, buf);
    }

    // 3) the debug directory: bounded array of entries, inside the image.
    const auto& dbgDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbgDir.VirtualAddress == 0 || dbgDir.Size == 0) {
        return Fail(err, "running kernel has no debug directory; cannot prove the "
                         "CodeView identity (the resolved RVAs must not be used)");
    }
    if (dbgDir.Size % sizeof(IMAGE_DEBUG_DIRECTORY) != 0) {
        return Fail(err, "running kernel debug directory is malformed (bad size)");
    }
    const size_t dbgCount = dbgDir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
    if (dbgCount == 0 || dbgCount > kMaxDebugEntries) {
        return Fail(err, "running kernel debug directory is malformed (bad entry count)");
    }
    if ((uint64_t)dbgDir.VirtualAddress + dbgDir.Size > liveSize) {
        return Fail(err, "running kernel debug directory lies outside the image");
    }
    IMAGE_DEBUG_DIRECTORY entries[kMaxDebugEntries]{};
    if (!ReadAt(dbgDir.VirtualAddress, entries, dbgCount * sizeof(IMAGE_DEBUG_DIRECTORY),
                "the debug directory")) {
        return false;
    }
    const IMAGE_DEBUG_DIRECTORY* cv = nullptr;
    for (size_t i = 0; i < dbgCount; i++) {
        if (entries[i].Type == IMAGE_DEBUG_TYPE_CODEVIEW) {
            cv = &entries[i];
            break;
        }
    }
    if (!cv) {
        return Fail(err, "running kernel debug directory has no CodeView record; "
                         "cannot prove the identity (the resolved RVAs must not be "
                         "used)");
    }

    // 4) the CodeView RSDS record itself: mapped inside the image, sane
    // size, real "RSDS" signature (PointerToRawData is a FILE offset and
    // deliberately never used - this is a mapped image).
    if (cv->SizeOfData < kMinCodeViewData || cv->SizeOfData > kMaxCodeViewData) {
        return Fail(err, "malformed CodeView record in the running kernel (bad size)");
    }
    if (cv->AddressOfRawData == 0 ||
        (uint64_t)cv->AddressOfRawData + cv->SizeOfData > liveSize) {
        return Fail(err, "malformed CodeView record in the running kernel (not mapped "
                         "inside the image)");
    }
    uint8_t cvData[kMaxCodeViewData];
    if (!ReadAt(cv->AddressOfRawData, cvData, cv->SizeOfData, "the CodeView record")) {
        return false;
    }
    if (memcmp(cvData, "RSDS", 4) != 0) {
        return Fail(err, "malformed CodeView record in the running kernel (not RSDS)");
    }
    GUID liveGuid{};
    uint32_t liveAge = 0;
    memcpy(&liveGuid, cvData + 4, sizeof(GUID));
    memcpy(&liveAge, cvData + 4 + sizeof(GUID), sizeof(liveAge));

    // 5) the PDB identity pair: GUID + age.
    if (memcmp(&liveGuid, &expected.pdbGuid, sizeof(GUID)) != 0) {
        snprintf(buf, sizeof(buf),
                 "running kernel does not match the resolved nt image: CodeView GUID "
                 "%s != resolved %s (the resolved RVAs must not be used)",
                 FormatGuidText(liveGuid).c_str(),
                 FormatGuidText(expected.pdbGuid).c_str());
        return Fail(err, buf);
    }
    if (liveAge != expected.pdbAge) {
        snprintf(buf, sizeof(buf),
                 "running kernel does not match the resolved nt image: CodeView PDB "
                 "age live=%u resolved=%u (the resolved RVAs must not be used)",
                 (unsigned)liveAge, (unsigned)expected.pdbAge);
        return Fail(err, buf);
    }
    return true;
}

} // namespace prymap
