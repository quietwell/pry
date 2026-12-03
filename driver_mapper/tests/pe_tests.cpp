// Unit tests for driver_mapper's strict PE staging core (pe_image.cpp).
// Pure user-mode: no helper driver, no kernel access, no target needed.
// Exercises the validation, relocation, import and security-cookie error
// paths that must NOT silently misbehave (the kdmapper reference did).

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "pe_image.hpp"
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

using prymap_test::kImageBase;
using prymap_test::kResolverFn;
using prymap_test::BuildBasicPe;

prymap::ExportLookup OkResolver()
{
    return [](const char* mod, const char* fn, uint64_t* outAddr, std::string* err) -> bool {
        (void)mod;
        if (strcmp(fn, "ExAllocatePoolWithTag") == 0) {
            *outAddr = kResolverFn;
            return true;
        }
        if (err) {
            *err = std::string("export not found: ") + fn;
        }
        return false;
    };
}

// Stage with a fresh result/err; the bool is computed before any Check so
// argument evaluation order cannot mask the error text.
bool Stage(const std::vector<uint8_t>& pe, uint64_t base, prymap::StagedImage* s,
           std::string* err)
{
    s->bytes.clear();
    err->clear();
    return prymap::StageImage(pe.data(), pe.size(), base, OkResolver(), s, err);
}

// ---- tests ------------------------------------------------------------

void TestPeekAndStageValid()
{
    const char* T = "PeekAndStageValid";
    auto pe = BuildBasicPe();
    prymap::PePeek peek{};
    std::string err;
    bool ok = prymap::PeekImage(pe.data(), pe.size(), &peek, &err);
    Check(ok, T, "peek succeeds");
    Check(peek.sizeOfImage == 0x4000, T, "SizeOfImage");
    Check(peek.entryRva == 0x1000, T, "entry rva");
    Check(peek.preferredBase == kImageBase, T, "preferred base");
    Check(peek.exceptionRva == prymap_test::kPdataRva, T, "peek exception rva");
    Check(peek.exceptionSize == prymap_test::kPdataSize, T, "peek exception size");
    Check(peek.exceptionEntries == prymap_test::kPdataEntries, T, "peek exception entries");

    prymap::StagedImage staged;
    ok = Stage(pe, kImageBase, &staged, &err);
    Check(ok, T, err.empty() ? "stage succeeds" : err.c_str());
    if (!ok) {
        return;
    }
    Check(staged.bytes.size() == 0x4000, T, "staged size");
    Check(staged.entryRva == 0x1000, T, "staged entry");
    // the validated exception table geometry is exposed for registration
    Check(staged.exceptionRva == prymap_test::kPdataRva, T, "exception rva");
    Check(staged.exceptionSize == prymap_test::kPdataSize, T, "exception size");
    Check(staged.exceptionEntries == prymap_test::kPdataEntries, T, "exception entries");
    // delta == 0: the linked pointer is unchanged
    uint64_t ptr;
    memcpy(&ptr, staged.bytes.data() + 0x1008, 8);
    Check(ptr == kImageBase + 0x1000, T, "no-reloc pointer unchanged");
    // IAT resolved
    uint64_t iat;
    memcpy(&iat, staged.bytes.data() + 0x2060, 8);
    Check(iat == kResolverFn, T, "IAT resolved");
    // cookie re-randomized away from the default
    uint64_t cookie;
    memcpy(&cookie, staged.bytes.data() + 0x2180, 8);
    Check(cookie != prymap::kDefaultSecurityCookie && cookie != 0, T, "cookie fixed");
}

void TestRelocationApplied()
{
    const char* T = "RelocationApplied";
    auto pe = BuildBasicPe();
    prymap::StagedImage staged;
    std::string err;
    uint64_t target = kImageBase + 0x1000000;
    bool ok = Stage(pe, target, &staged, &err);
    Check(ok, T, err.empty() ? "stage succeeds" : err.c_str());
    if (!ok) {
        return;
    }
    uint64_t ptr;
    memcpy(&ptr, staged.bytes.data() + 0x1008, 8);
    Check(ptr == target + 0x1000, T, "DIR64 reloc applied");
    // the relocated SecurityCookie field must carry the target base
    uint64_t cookieVa;
    memcpy(&cookieVa, staged.bytes.data() + 0x2158, 8);
    Check(cookieVa == target + 0x2180, T, "cookie VA relocated");
}

void TestRejectsMalformedHeaders()
{
    {
        const char* T = "BadDosMagic";
        auto pe = BuildBasicPe();
        pe[0] = 'X';
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("DOS") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "LfanewOutOfBounds";
        auto pe = BuildBasicPe();
        *(uint32_t*)(pe.data() + 0x3C) = 0x7F00;
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
    }
    {
        const char* T = "BadMachine";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
    }
    {
        const char* T = "EntryOutOfBounds";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.AddressOfEntryPoint = 0x9000;
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
    }
}

void TestRejectsSectionOverruns()
{
    {
        const char* T = "SectionRawPastEof";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        IMAGE_FIRST_SECTION(nt)[0].PointerToRawData = 0xD000;
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("raw") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "SectionVirtualPastImage";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        IMAGE_FIRST_SECTION(nt)[1].Misc.VirtualSize = 0x3800; // 0x2000+0x3800 > 0x4000
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
    }
    {
        // Regression: VirtualAddress > SizeOfImage made the old
        // `vsize > SizeOfImage - VirtualAddress` subtraction underflow to a
        // huge value, so the check passed and staging memcpy'd out of
        // bounds. The explicit VirtualAddress range check must reject it.
        const char* T = "SectionVaPastImage";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        IMAGE_FIRST_SECTION(nt)[0].VirtualAddress = 0x5000; // past SizeOfImage (0x4000)
        IMAGE_FIRST_SECTION(nt)[0].Misc.VirtualSize = 0x400;
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("virtual range") != std::string::npos, T, err.c_str());
    }
}

void TestRelocErrors()
{
    {
        const char* T = "UnknownRelocType";
        auto pe = BuildBasicPe();
        uint16_t* items = (uint16_t*)(pe.data() + 0xC08);
        items[0] = (uint16_t)((IMAGE_REL_BASED_HIGHLOW << 12) | 8);
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase + 0x1000, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("relocation") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "RelocPatchOutOfBounds";
        auto pe = BuildBasicPe();
        auto* blk = (IMAGE_BASE_RELOCATION*)(pe.data() + 0xC00);
        blk->VirtualAddress = 0x3FF8; // +8 offset => patch at 0x4000, past the image
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase + 0x1000, &s, &err), T, "rejected");
    }
    {
        const char* T = "NotRelocatableButDelta";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0, 0};
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase + 0x1000, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("relocatable") != std::string::npos, T, err.c_str());
    }
}

void TestImportErrors()
{
    {
        const char* T = "OrdinalImportRefused";
        auto pe = BuildBasicPe();
        *(uint64_t*)(pe.data() + 0x840) = 0x8000000000000001ull; // INT[0] ordinal 1
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("ordinal") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "UnresolvedImportFailsHard";
        auto pe = BuildBasicPe();
        auto failing = [](const char*, const char*, uint64_t*, std::string* err) -> bool {
            if (err) {
                *err = "export not found: ExAllocatePoolWithTag";
            }
            return false;
        };
        prymap::StagedImage s;
        std::string err;
        bool ok = prymap::StageImage(pe.data(), pe.size(), kImageBase, failing, &s, &err);
        Check(!ok, T, "rejected");
        // NO silent ntoskrnl fallback: the failure must surface
        Check(err.find("export not found") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "ImportNameOutOfBounds";
        auto pe = BuildBasicPe();
        auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(pe.data() + 0x800);
        desc[0].Name = 0x3FFF;
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
    }
    {
        const char* T = "OftZeroFallsBackToFirstThunk";
        auto pe = BuildBasicPe();
        auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(pe.data() + 0x800);
        desc[0].OriginalFirstThunk = 0; // bound-import shape: names live in the IAT
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(ok, T, err.empty() ? "staged" : err.c_str());
        if (!ok) {
            return;
        }
        uint64_t iat;
        memcpy(&iat, s.bytes.data() + 0x2060, 8);
        Check(iat == kResolverFn, T, "IAT resolved via FirstThunk");
    }
}

void TestSecurityCookie()
{
    {
        const char* T = "CookieAlreadyFixed";
        auto pe = BuildBasicPe();
        *(uint64_t*)(pe.data() + 0x980) = 0x1111222233334444ull;
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("cookie") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "CookieOutOfImage";
        auto pe = BuildBasicPe();
        auto* lc = (IMAGE_LOAD_CONFIG_DIRECTORY64*)(pe.data() + 0x900);
        lc->SecurityCookie = kImageBase + 0x5000; // past SizeOfImage
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
    }
    {
        const char* T = "NoLoadConfigIsFine";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG] = {0, 0};
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(ok, T, err.empty() ? "staged" : err.c_str());
    }
}

void TestExceptionTable()
{
    {
        const char* T = "ExceptionTableMissing";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {0, 0};
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("pdata") != std::string::npos, T, err.c_str());
        // the refusal happens at peek too - before any kernel allocation
        prymap::PePeek peek{};
        err.clear();
        Check(!prymap::PeekImage(pe.data(), pe.size(), &peek, &err), T,
              "peek refuses a missing table");
        Check(err.find("pdata") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "ExceptionTableVaWithoutSize";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {
            prymap_test::kPdataRva, 0};
        prymap::StagedImage s;
        std::string err;
        Check(!Stage(pe, kImageBase, &s, &err), T, "rejected");
        Check(err.find("pdata") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "ExceptionTablePartialRecord";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        // 2 records + 4 stray bytes: not a whole RUNTIME_FUNCTION count
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {
            prymap_test::kPdataRva, prymap_test::kPdataSize + 4};
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("RUNTIME_FUNCTION") != std::string::npos, T, err.c_str());
    }
    {
        const char* T = "ExceptionTableOutOfBounds";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        // in-file but past SizeOfImage (0x4000)
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {0x3FF8, 24};
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(!ok, T, "rejected");
        Check(err.find("bounds") != std::string::npos, T, err.c_str());
    }
    {
        // one whole record is the smallest sane table
        const char* T = "ExceptionTableSingleRecord";
        auto pe = BuildBasicPe();
        auto* nt = (IMAGE_NT_HEADERS64*)(pe.data() + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {
            prymap_test::kPdataRva, (uint32_t)sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)};
        prymap::StagedImage s;
        std::string err;
        bool ok = Stage(pe, kImageBase, &s, &err);
        Check(ok, T, err.empty() ? "staged" : err.c_str());
        Check(ok && s.exceptionEntries == 1, T, "single entry exposed");
    }
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    TestPeekAndStageValid();
    TestRelocationApplied();
    TestRejectsMalformedHeaders();
    TestRejectsSectionOverruns();
    TestRelocErrors();
    TestImportErrors();
    TestSecurityCookie();
    TestExceptionTable();
    printf("driver_mapper pe tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
