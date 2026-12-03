// Unit tests for driver_mapper's PDB-backed symbol resolver
// (nt_symbols.cpp). Pure user-mode and fully OFFLINE: the resolver is
// exercised with an explicit local-only symbol path (a plain directory,
// no srv* component), so no test can touch the network or a symbol
// server. Cover:
//   * symbol-path composition precedence (_PRY_SYMBOL_PATH >
//     _NT_SYMBOL_PATH > local-cache + Microsoft-symbol-server default),
//     the env hand-off, and the default cache dir shape;
//   * image identity parsing (bounds-checked PE walk, TimeDateStamp +
//     SizeOfImage, malformed files refused);
//   * resolver failure paths against missing / non-PE / PDB-less images:
//     always a clear error, never a guessed address (RVAs stay 0);
//   * the live-kernel identity check (VerifyLiveKernelIdentity) behind
//     its read callback: exact match passes; every identity mismatch
//     (TimeDateStamp / SizeOfImage / CodeView GUID / age) and every
//     malformed live PE / debug-directory / CodeView case is refused
//     clearly (never a silent "close enough").
// The positive path needs a real matching PDB and is covered by the
// --check-symbols smoke against the machine's own nt image (README).
// Host RVAs from any run are never constants for another machine.

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "nt_symbols.hpp"
#include "pe_builder.hpp"

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool cond, const char* test, const char* what)
{
    g_checks++;
    if (!cond) {
        g_failures++;
        printf("FAIL %s: %s\n", test, what);
    }
}

std::wstring TempPath(const wchar_t* suffix)
{
    wchar_t dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    return std::wstring(dir) + L"pry_mapper_ntsym_test_" +
           std::to_wstring(GetCurrentProcessId()) + suffix;
}

bool WriteBytes(const std::wstring& path, const void* data, size_t len)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD wrote = 0;
    bool ok = WriteFile(h, data, (DWORD)len, &wrote, nullptr) && wrote == len;
    CloseHandle(h);
    return ok;
}

// Saves and restores one environment variable around a test so the test
// process never leaks env state.
class EnvGuard {
public:
    explicit EnvGuard(const wchar_t* name) : name_(name)
    {
        wchar_t buf[2048];
        DWORD n = GetEnvironmentVariableW(name_, buf, 2048);
        if (n > 0 && n < 2048) {
            had_ = true;
            value_.assign(buf, n);
        }
    }
    ~EnvGuard()
    {
        if (had_) {
            SetEnvironmentVariableW(name_, value_.c_str());
        } else {
            SetEnvironmentVariableW(name_, nullptr);
        }
    }
    void Set(const wchar_t* value) { SetEnvironmentVariableW(name_, value); }
    void Clear() { SetEnvironmentVariableW(name_, nullptr); }

private:
    const wchar_t* name_;
    bool had_ = false;
    std::wstring value_;
};

// ---- tests ------------------------------------------------------------

void TestComposeSymbolPath()
{
    const char* T = "ComposeSymbolPath";
    using prymap::SymbolPathSource;

    auto p = prymap::ComposeSymbolPath(L"", L"", L"C:\\cache");
    Check(p.source == SymbolPathSource::kDefault, T, "empty values give the default source");
    Check(p.path == L"srv*C:\\cache*https://msdl.microsoft.com/download/symbols", T,
          "default is local cache + Microsoft symbol server");

    p = prymap::ComposeSymbolPath(L"", L"srv*C:\\x*https://y", L"C:\\cache");
    Check(p.source == SymbolPathSource::kNtSymbolPath, T, "_NT_SYMBOL_PATH source");
    Check(p.path == L"srv*C:\\x*https://y", T, "_NT_SYMBOL_PATH is used verbatim");

    p = prymap::ComposeSymbolPath(L"C:\\only", L"srv*C:\\x*https://y", L"C:\\cache");
    Check(p.source == SymbolPathSource::kPryOverride, T, "_PRY_SYMBOL_PATH source");
    Check(p.path == L"C:\\only", T, "_PRY_SYMBOL_PATH wins over _NT_SYMBOL_PATH");

    p = prymap::ComposeSymbolPath(L"C:\\only", L"", L"C:\\cache");
    Check(p.source == SymbolPathSource::kPryOverride, T, "override alone wins");
}

void TestDefaultSymbolCacheDir()
{
    const char* T = "DefaultSymbolCacheDir";
    std::wstring dir = prymap::DefaultSymbolCacheDir();
    Check(!dir.empty(), T, "cache dir is non-empty");
    const std::wstring suffix = L"\\pry\\symbols";
    Check(dir.size() > suffix.size() &&
              dir.compare(dir.size() - suffix.size(), suffix.size(), suffix) == 0,
          T, "cache dir ends in \\pry\\symbols");
}

void TestResolveSymbolPathEnv()
{
    const char* T = "ResolveSymbolPathEnv";
    EnvGuard pry(L"_PRY_SYMBOL_PATH");
    EnvGuard nt(L"_NT_SYMBOL_PATH");

    pry.Clear();
    nt.Set(L"srv*C:\\ntcache*https://example");
    auto p = prymap::ResolveSymbolPath();
    Check(p.source == prymap::SymbolPathSource::kNtSymbolPath, T,
          "_NT_SYMBOL_PATH is honored from the environment");
    Check(p.path == L"srv*C:\\ntcache*https://example", T, "env value is used verbatim");

    nt.Clear();
    p = prymap::ResolveSymbolPath();
    Check(p.source == prymap::SymbolPathSource::kDefault, T,
          "no env values gives the default source");

    pry.Set(L"C:\\prycache");
    p = prymap::ResolveSymbolPath();
    Check(p.source == prymap::SymbolPathSource::kPryOverride, T,
          "_PRY_SYMBOL_PATH override is honored from the environment");
    Check(p.path == L"C:\\prycache", T, "override value is used verbatim");
}

void TestParseImageIdentity()
{
    const char* T = "ParseImageIdentity";
    auto pe = prymap_test::BuildBasicPe();
    auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
    nt->FileHeader.TimeDateStamp = 0x12345678;

    prymap::NtImageIdentity id{};
    std::string err;
    Check(prymap::ParseImageIdentity(pe.data(), pe.size(), &id, &err), T,
          err.empty() ? "valid PE parses" : err.c_str());
    Check(id.sizeOfImage == 0x4000, T, "SizeOfImage is read from the file");
    Check(id.timeDateStamp == 0x12345678, T, "TimeDateStamp is read from the file");
    Check(!id.pdbLoaded && id.pdbAge == 0, T, "PDB fields stay unset by the pure parse");

    prymap::NtImageIdentity bad{};
    Check(!prymap::ParseImageIdentity(pe.data(), 0x10, &bad, &err), T,
          "a truncated file is refused");
    Check(!err.empty(), T, "the refusal carries an error");

    auto garbled = pe;
    garbled[0] = 'X';
    Check(!prymap::ParseImageIdentity(garbled.data(), garbled.size(), &bad, &err), T,
          "a bad DOS magic is refused");

    auto noImage = pe;
    ((IMAGE_NT_HEADERS64*)(noImage.data() + 0x80))->OptionalHeader.SizeOfImage = 0;
    Check(!prymap::ParseImageIdentity(noImage.data(), noImage.size(), &bad, &err), T,
          "SizeOfImage 0 is refused");
}

void TestResolverErrors()
{
    const char* T = "ResolverErrors";
    // Explicit, local-only symbol path: plain directory, no srv* - the
    // resolver under test can never reach a symbol server.
    std::wstring cacheDir = TempPath(L"_symcache");
    CreateDirectoryW(cacheDir.c_str(), nullptr);

    // Missing image: refused before any symbol session exists.
    prymap::NtSymbolResult res{};
    std::string err;
    Check(!prymap::ResolveNtFunctionTableSymbols(TempPath(L"_missing.sys"), cacheDir,
                                                 &res, &err),
          T, "a missing image fails");
    Check(err.find("cannot open the nt image") != std::string::npos, T,
          "the missing-image error is specific");
    Check(res.rvas.insertRva == 0 && res.rvas.removeRva == 0, T,
          "no RVAs are produced on failure");
    Check(res.pathSource == prymap::SymbolPathSource::kExplicit, T,
          "an explicit symbol path is reported as explicit");

    // A file too small to hold a DOS header is refused at the read guard.
    std::wstring tiny = TempPath(L"_tiny.bin");
    Check(WriteBytes(tiny, "tiny", 4), T, "tiny fixture written");
    Check(!prymap::ResolveNtFunctionTableSymbols(tiny, cacheDir, &res, &err), T,
          "a too-small file fails");
    Check(err.find("cannot read the nt image") != std::string::npos, T,
          "the too-small error is specific");
    DeleteFileW(tiny.c_str());

    // Non-PE bytes: the identity parse refuses them (the buffer must at
    // least reach the DOS header, which is what real garbage files do).
    std::wstring garbage = TempPath(L"_garbage.bin");
    char kGarbage[256];
    memset(kGarbage, 'A', sizeof(kGarbage));
    Check(WriteBytes(garbage, kGarbage, sizeof(kGarbage)), T, "garbage fixture written");
    Check(!prymap::ResolveNtFunctionTableSymbols(garbage, cacheDir, &res, &err), T,
          "a non-PE file fails");
    Check(err.find("not a PE") != std::string::npos, T, "the non-PE error is specific");
    DeleteFileW(garbage.c_str());

    // A well-formed PE with no matching PDB anywhere on the local-only
    // path: must fail clearly (no exports-only fallback, no guessing).
    std::wstring pe = TempPath(L"_fake_nt.sys");
    auto bytes = prymap_test::BuildBasicPe();
    Check(WriteBytes(pe, bytes.data(), bytes.size()), T, "PE fixture written");
    Check(!prymap::ResolveNtFunctionTableSymbols(pe, cacheDir, &res, &err), T,
          "a PDB-less image fails");
    Check(!err.empty(), T, "the PDB-less failure carries an error");
    Check(res.rvas.insertRva == 0 && res.rvas.removeRva == 0, T,
          "no RVAs are produced without a PDB");
    Check(!res.image.pdbLoaded, T, "no PDB is claimed to be loaded");
    DeleteFileW(pe.c_str());
    RemoveDirectoryW(cacheDir.c_str());
}

// ---- live-kernel identity (VerifyLiveKernelIdentity) ------------------

constexpr uint64_t kLiveBase = 0xFFFFF80001200000ull;
constexpr uint32_t kLiveStamp = 0x55667788;
constexpr uint32_t kLiveSize = 0x2000;
constexpr uint32_t kDebugRva = 0x1000;
constexpr uint32_t kCodeViewRva = 0x1100;
constexpr uint32_t kCodeViewSize = 0x28;
const GUID kLiveGuid = {0x11223344, 0x5566, 0x7788,
                        {0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00}};
constexpr uint32_t kLiveAge = 3;

// Synthetic "live" mapped nt image for the identity checker: DOS + NT
// headers at RVA 0/0x80, a one-entry debug directory at RVA 0x1000 and
// the RSDS CodeView record at RVA 0x1100. Buffer offsets ARE RVAs - a
// mapped image is exactly what the checker reads through the helper.
std::vector<uint8_t> BuildLiveImage()
{
    std::vector<uint8_t> b(kLiveSize, 0);
    auto* dos = (IMAGE_DOS_HEADER*)b.data();
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    auto* nt = (IMAGE_NT_HEADERS64*)(b.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.TimeDateStamp = kLiveStamp;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto* oh = &nt->OptionalHeader;
    oh->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    oh->SizeOfImage = kLiveSize;
    oh->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG] = {
        kDebugRva, sizeof(IMAGE_DEBUG_DIRECTORY)};

    auto* dbg = (IMAGE_DEBUG_DIRECTORY*)(b.data() + kDebugRva);
    dbg->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    dbg->SizeOfData = kCodeViewSize;
    dbg->AddressOfRawData = kCodeViewRva;

    memcpy(b.data() + kCodeViewRva, "RSDS", 4);
    memcpy(b.data() + kCodeViewRva + 4, &kLiveGuid, sizeof(GUID));
    uint32_t age = kLiveAge;
    memcpy(b.data() + kCodeViewRva + 4 + sizeof(GUID), &age, sizeof(age));
    memcpy(b.data() + kCodeViewRva + 4 + sizeof(GUID) + 4, "ntkrnlmp.pdb", 13);
    return b;
}

// The "resolved" identity that must match the live image above.
prymap::NtImageIdentity LiveExpectedIdentity()
{
    prymap::NtImageIdentity id{};
    id.timeDateStamp = kLiveStamp;
    id.sizeOfImage = kLiveSize;
    id.pdbGuid = kLiveGuid;
    id.pdbAge = kLiveAge;
    id.pdbLoaded = true;
    return id;
}

// Read callback over the synthetic image, bounds-checked exactly like the
// helper-backed one must be.
prymap::LiveKernelRead MemReader(std::vector<uint8_t>& img)
{
    return [&img](uint64_t addr, void* dst, size_t len, std::string* err) {
        if (addr < kLiveBase) {
            if (err) *err = "read below the test image";
            return false;
        }
        uint64_t off = addr - kLiveBase;
        if (off > img.size() || len > img.size() - off) {
            if (err) *err = "read outside the test image";
            return false;
        }
        memcpy(dst, img.data() + off, len);
        return true;
    };
}

void TestVerifyLiveKernelIdentity()
{
    const char* T = "VerifyLiveKernelIdentity";
    using prymap::VerifyLiveKernelIdentity;
    auto Fresh = [] { return BuildLiveImage(); };
    auto OkIdentity = [] { return LiveExpectedIdentity(); };
    auto Run = [](std::vector<uint8_t>& img, const prymap::NtImageIdentity& expected,
                  std::string* err) {
        return prymap::VerifyLiveKernelIdentity(kLiveBase, expected, MemReader(img), err);
    };

    // Exact match: the only positive path.
    {
        auto img = Fresh();
        auto expected = OkIdentity();
        std::string err;
        Check(Run(img, expected, &err), T,
              err.empty() ? "an exact identity match passes" : err.c_str());
    }

    // A CodeView record that is not the first debug entry still proves.
    {
        auto img = Fresh();
        auto* nt = (IMAGE_NT_HEADERS64*)(img.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG] = {
            kDebugRva, 2 * sizeof(IMAGE_DEBUG_DIRECTORY)};
        auto* e0 = (IMAGE_DEBUG_DIRECTORY*)(img.data() + kDebugRva);
        auto* e1 = e0 + 1;
        *e1 = *e0;
        e0->Type = IMAGE_DEBUG_TYPE_MISC;
        std::string err;
        Check(Run(img, OkIdentity(), &err), T,
              err.empty() ? "a later CodeView entry is found" : err.c_str());
    }

    // A zero module base and an expected identity without a PDB are
    // refused outright: nothing to read from / nothing to prove against.
    {
        auto img = Fresh();
        std::string err;
        Check(!VerifyLiveKernelIdentity(0, OkIdentity(), MemReader(img), &err), T,
              "a zero kernel base is refused");
        Check(err.find("base is 0") != std::string::npos, T,
              "the zero-base error says so");
    }
    {
        auto img = Fresh();
        auto expected = OkIdentity();
        expected.pdbLoaded = false;
        std::string err;
        Check(!Run(img, expected, &err), T,
              "an expected identity without a PDB is refused");
        Check(err.find("PDB identity") != std::string::npos, T,
              "the missing-PDB refusal says why");
    }

    // Identity mismatches: each field is named and the refusal is final.
    {
        auto img = Fresh();
        auto expected = OkIdentity();
        expected.timeDateStamp = kLiveStamp + 1;
        std::string err;
        Check(!Run(img, expected, &err), T, "a TimeDateStamp mismatch is refused");
        Check(err.find("TimeDateStamp") != std::string::npos, T,
              "the mismatch names TimeDateStamp");
    }
    {
        auto img = Fresh();
        auto expected = OkIdentity();
        expected.sizeOfImage = kLiveSize + 1;
        std::string err;
        Check(!Run(img, expected, &err), T, "a SizeOfImage mismatch is refused");
        Check(err.find("SizeOfImage") != std::string::npos, T,
              "the mismatch names SizeOfImage");
    }
    {
        auto img = Fresh();
        auto expected = OkIdentity();
        expected.pdbGuid.Data1 ^= 1;
        std::string err;
        Check(!Run(img, expected, &err), T, "a CodeView GUID mismatch is refused");
        Check(err.find("GUID") != std::string::npos, T, "the mismatch names the GUID");
    }
    {
        auto img = Fresh();
        auto expected = OkIdentity();
        expected.pdbAge = kLiveAge + 1;
        std::string err;
        Check(!Run(img, expected, &err), T, "a CodeView age mismatch is refused");
        Check(err.find("age") != std::string::npos, T, "the mismatch names the age");
    }

    // Malformed live PE headers.
    {
        auto img = Fresh();
        img[0] = 'X';
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "bad DOS magic is refused");
        Check(err.find("DOS magic") != std::string::npos, T, "names the DOS magic");
    }
    {
        auto img = Fresh();
        ((IMAGE_DOS_HEADER*)img.data())->e_lfanew = 0x1FFF;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "an out-of-bounds e_lfanew is refused");
        Check(err.find("e_lfanew") != std::string::npos, T, "names e_lfanew");
    }
    {
        auto img = Fresh();
        *(DWORD*)(img.data() + 0x80) = 0;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "a bad PE signature is refused");
        Check(err.find("PE signature") != std::string::npos, T,
              "names the PE signature");
    }
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))->FileHeader.Machine =
            IMAGE_FILE_MACHINE_I386;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "a non-x64 live image is refused");
        Check(err.find("x64") != std::string::npos, T, "names the machine check");
    }
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))->OptionalHeader.Magic =
            IMAGE_NT_OPTIONAL_HDR32_MAGIC;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "a non-PE32+ live image is refused");
        Check(err.find("PE32+") != std::string::npos, T, "names the optional header");
    }
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))->OptionalHeader.SizeOfImage = 0;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "a zero live SizeOfImage is refused");
        Check(err.find("unreasonable") != std::string::npos, T,
              "names the zero-size refusal");
    }

    // Malformed/missing debug directory.
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))
            ->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG] = {0, 0};
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "a missing debug directory is refused");
        Check(err.find("no debug directory") != std::string::npos, T,
              "names the missing debug directory");
    }
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))
            ->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG]
            .Size = sizeof(IMAGE_DEBUG_DIRECTORY) - 1;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "a partial-record debug directory is refused");
        Check(err.find("malformed") != std::string::npos, T, "says malformed");
    }
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))
            ->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG]
            .Size = 20 * sizeof(IMAGE_DEBUG_DIRECTORY);
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "an oversized debug directory is refused");
        Check(err.find("malformed") != std::string::npos, T, "says malformed");
    }
    {
        auto img = Fresh();
        ((IMAGE_NT_HEADERS64*)(img.data() + 0x80))
            ->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG]
            .VirtualAddress = 0x1FF0;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "an out-of-image debug directory is refused");
        Check(err.find("outside the image") != std::string::npos, T,
              "names the out-of-image directory");
    }
    {
        auto img = Fresh();
        ((IMAGE_DEBUG_DIRECTORY*)(img.data() + kDebugRva))->Type = IMAGE_DEBUG_TYPE_MISC;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "a debug directory without CodeView is refused");
        Check(err.find("no CodeView") != std::string::npos, T,
              "names the missing CodeView record");
    }

    // Malformed CodeView records.
    {
        auto img = Fresh();
        ((IMAGE_DEBUG_DIRECTORY*)(img.data() + kDebugRva))->SizeOfData = 8;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "a too-small CodeView record is refused");
        Check(err.find("bad size") != std::string::npos, T, "says bad size");
    }
    {
        auto img = Fresh();
        ((IMAGE_DEBUG_DIRECTORY*)(img.data() + kDebugRva))->SizeOfData = 0x500;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "a too-large CodeView record is refused");
        Check(err.find("bad size") != std::string::npos, T, "says bad size");
    }
    {
        auto img = Fresh();
        ((IMAGE_DEBUG_DIRECTORY*)(img.data() + kDebugRva))->AddressOfRawData = 0;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "an unmapped CodeView record is refused");
        Check(err.find("not mapped") != std::string::npos, T, "says not mapped");
    }
    {
        auto img = Fresh();
        ((IMAGE_DEBUG_DIRECTORY*)(img.data() + kDebugRva))->AddressOfRawData = 0x1FF0;
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T,
              "an out-of-image CodeView record is refused");
        Check(err.find("not mapped") != std::string::npos, T, "says not mapped");
    }
    {
        auto img = Fresh();
        img[kCodeViewRva] = 'X';
        std::string err;
        Check(!Run(img, OkIdentity(), &err), T, "a non-RSDS CodeView record is refused");
        Check(err.find("RSDS") != std::string::npos, T, "names RSDS");
    }

    // A failing read is reported, never silently treated as a mismatch.
    {
        auto expected = OkIdentity();
        std::string err;
        prymap::LiveKernelRead failing = [](uint64_t, void*, size_t, std::string* e) {
            if (e) *e = "test read failure";
            return false;
        };
        Check(!VerifyLiveKernelIdentity(kLiveBase, expected, failing, &err), T,
              "a failed live read is refused");
        Check(err.find("cannot read") != std::string::npos &&
                  err.find("test read failure") != std::string::npos,
              T, "the read failure is reported verbatim");
    }
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    TestComposeSymbolPath();
    TestDefaultSymbolCacheDir();
    TestResolveSymbolPathEnv();
    TestParseImageIdentity();
    TestResolverErrors();
    TestVerifyLiveKernelIdentity();
    printf("driver_mapper ntsym tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
