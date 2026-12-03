#include "pe_image.hpp"

#include <cstring>

namespace prymap {
namespace {

constexpr size_t kMaxImageSize = 512ull * 1024 * 1024; // sanity cap
constexpr WORD kMaxSections = 96;

bool Fail(std::string* err, const char* what)
{
    if (err) {
        *err = what;
    }
    return false;
}

const IMAGE_NT_HEADERS64* FailPtr(std::string* err, const char* what)
{
    Fail(err, what);
    return nullptr;
}

struct View {
    const uint8_t* file = nullptr;
    size_t fileSize = 0;
    uint8_t* img = nullptr;        // staged image (nullable during peek)
    uint32_t imgSize = 0;
};

bool InFile(const View& v, size_t off, size_t len)
{
    return off <= v.fileSize && len <= v.fileSize - off;
}

bool InImage(uint32_t imgSize, uint64_t rva, uint64_t len)
{
    return rva <= imgSize && len <= (uint64_t)imgSize - rva;
}

// Bounded C-string read inside the staged image (or the raw file during
// peek, when img == nullptr). Never walks past the buffer end.
bool ReadCString(const View& v, uint64_t rva, std::string* out)
{
    const uint8_t* base = v.img ? v.img : v.file;
    uint64_t max = v.img ? v.imgSize : v.fileSize;
    if (rva >= max) {
        return false;
    }
    size_t end = (size_t)rva;
    while (end < max && base[end] != 0) {
        end++;
    }
    if (end == max) {
        return false; // not terminated inside the buffer
    }
    out->assign((const char*)base + rva, (const char*)base + end);
    return true;
}

// Strict structural validation shared by Peek and Stage. On success the
// NT headers are returned and the section table range is confirmed inside
// the file buffer.
const IMAGE_NT_HEADERS64* Validate(const View& v, std::string* err)
{
    if (!InFile(v, 0, sizeof(IMAGE_DOS_HEADER))) {
        return FailPtr(err, "file too small for a DOS header");
    }
    const auto* dos = (const IMAGE_DOS_HEADER*)v.file;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return FailPtr(err, "not a PE image (bad DOS magic)");
    }
    if (dos->e_lfanew <= 0 ||
        !InFile(v, (size_t)dos->e_lfanew,
                sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64))) {
        return FailPtr(err, "e_lfanew out of bounds");
    }
    const auto* nt = (const IMAGE_NT_HEADERS64*)(v.file + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return FailPtr(err, "bad PE signature");
    }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return FailPtr(err, "not an x64 image");
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return FailPtr(err, "not a PE32+ image");
    }
    if (nt->FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64)) {
        return FailPtr(err, "unexpected optional-header size");
    }
    if (nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > kMaxSections) {
        return FailPtr(err, "unreasonable section count");
    }
    const auto& oh = nt->OptionalHeader;
    if (oh.SizeOfImage == 0 || oh.SizeOfImage > kMaxImageSize) {
        return FailPtr(err, "unreasonable SizeOfImage");
    }
    if (oh.SizeOfHeaders == 0 || oh.SizeOfHeaders > oh.SizeOfImage ||
        !InFile(v, 0, oh.SizeOfHeaders)) {
        return FailPtr(err, "SizeOfHeaders out of bounds");
    }
    if (oh.AddressOfEntryPoint == 0 || oh.AddressOfEntryPoint >= oh.SizeOfImage) {
        return FailPtr(err, "entry point out of bounds");
    }
    // section table
    size_t secOff = (size_t)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                    sizeof(IMAGE_OPTIONAL_HEADER64);
    if (!InFile(v, secOff, (size_t)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER))) {
        return FailPtr(err, "section table out of bounds");
    }
    return nt;
}

// Per-section copy-size and bounds validation.
bool ValidateSections(const View& v, const IMAGE_NT_HEADERS64* nt, std::string* err)
{
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        const IMAGE_SECTION_HEADER& s = sec[i];
        uint64_t vsize = s.Misc.VirtualSize;
        // Explicit range check BEFORE the subtraction: VirtualAddress is
        // unsigned, so SizeOfImage - VirtualAddress would underflow to a
        // huge value and defeat the comparison below (then staging would
        // memcpy past the end of the image buffer).
        if ((uint64_t)s.VirtualAddress > nt->OptionalHeader.SizeOfImage ||
            vsize > nt->OptionalHeader.SizeOfImage - (uint64_t)s.VirtualAddress) {
            return Fail(err, "section virtual range exceeds SizeOfImage");
        }
        uint64_t copy = s.SizeOfRawData < vsize ? s.SizeOfRawData : vsize;
        if (copy == 0) {
            continue; // BSS-style: nothing to copy
        }
        if (s.PointerToRawData == 0 ||
            !InFile(v, s.PointerToRawData, (size_t)copy)) {
            return Fail(err, "section raw data out of file bounds");
        }
    }
    return true;
}

const IMAGE_SECTION_HEADER* Sections(const View& v, const IMAGE_NT_HEADERS64* nt)
{
    UNREFERENCED_PARAMETER(v);
    return IMAGE_FIRST_SECTION(nt);
}

// Bounds-check one data directory against the staged image size.
bool DirInImage(uint32_t imgSize, const IMAGE_DATA_DIRECTORY& d, std::string* err)
{
    if (d.VirtualAddress == 0 && d.Size == 0) {
        return true;
    }
    if (!InImage(imgSize, d.VirtualAddress, d.Size)) {
        return Fail(err, "data directory out of image bounds");
    }
    return true;
}

// Sanity cap for the .pdata entry count (an image cannot legitimately
// hold more runtime-function records than this).
constexpr uint32_t kMaxFunctionTableEntries = 1u << 20;

// The exception/function table (IMAGE_DIRECTORY_ENTRY_EXCEPTION, .pdata).
// REQUIRED: after staging, the mapper registers exactly these
// runtime-function records with the kernel's inverted function table
// (map_driver.cpp) so exceptions and stack walks through the mapped image
// work (crash KB 0bbfa8c40bf8). Only header-level shape is checked here -
// the kernel routine re-discovers and walks the records from the mapped
// PE itself. A missing or malformed table is refused before anything is
// staged, written or entered.
bool ValidateExceptionTable(uint32_t imgSize, const IMAGE_DATA_DIRECTORY& d,
                            uint32_t* outEntries, std::string* err)
{
    if (d.VirtualAddress == 0 || d.Size == 0) {
        return Fail(err, "exception (.pdata) function table missing");
    }
    if (!InImage(imgSize, d.VirtualAddress, d.Size)) {
        return Fail(err, "exception table out of image bounds");
    }
    if (d.Size % sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) != 0) {
        return Fail(err,
                    "exception table size is not a whole RUNTIME_FUNCTION record");
    }
    uint32_t entries = d.Size / (uint32_t)sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    if (entries == 0 || entries > kMaxFunctionTableEntries) {
        return Fail(err, "unreasonable exception table entry count");
    }
    if (outEntries) {
        *outEntries = entries;
    }
    return true;
}

bool Relocate(uint8_t* img, uint32_t imgSize, const IMAGE_NT_HEADERS64* nt,
              uint64_t targetBase, std::string* err)
{
    const auto& oh = nt->OptionalHeader;
    const int64_t delta = (int64_t)targetBase - (int64_t)oh.ImageBase;
    const auto& dir = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta == 0) {
        return true;
    }
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_BASE_RELOCATION)) {
        return Fail(err, "image is not relocatable (no base relocations)");
    }
    uint64_t rva = dir.VirtualAddress;
    const uint64_t end = dir.VirtualAddress + dir.Size;
    while (rva + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        if (!InImage(imgSize, rva, sizeof(IMAGE_BASE_RELOCATION))) {
            return Fail(err, "relocation block out of image bounds");
        }
        const auto* block = (const IMAGE_BASE_RELOCATION*)(img + rva);
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            rva + block->SizeOfBlock > end) {
            return Fail(err, "malformed relocation block");
        }
        const WORD* items = (const WORD*)(img + rva + sizeof(IMAGE_BASE_RELOCATION));
        DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        for (DWORD i = 0; i < count; i++) {
            WORD type = items[i] >> 12;
            WORD off = items[i] & 0xFFF;
            if (type == IMAGE_REL_BASED_ABSOLUTE) {
                continue;
            }
            if (type != IMAGE_REL_BASED_DIR64) {
                return Fail(err, "unsupported relocation type (only DIR64/ABSOLUTE)");
            }
            uint64_t at = (uint64_t)block->VirtualAddress + off;
            if (!InImage(imgSize, at, sizeof(uint64_t))) {
                return Fail(err, "relocation patch out of image bounds");
            }
            uint64_t val;
            memcpy(&val, img + at, sizeof(val));
            val = (uint64_t)((int64_t)val + delta);
            memcpy(img + at, &val, sizeof(val));
        }
        rva += block->SizeOfBlock;
    }
    return true;
}

bool ResolveImports(uint8_t* img, uint32_t imgSize, const IMAGE_NT_HEADERS64* nt,
                    const ExportLookup& resolveExport, std::string* err)
{
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0) {
        return true; // no imports
    }
    uint64_t rva = dir.VirtualAddress;
    const uint64_t dirEnd = (uint64_t)dir.VirtualAddress + dir.Size;
    for (;;) {
        if (!InImage(imgSize, rva, sizeof(IMAGE_IMPORT_DESCRIPTOR)) ||
            (dir.Size != 0 && rva + sizeof(IMAGE_IMPORT_DESCRIPTOR) > dirEnd)) {
            return Fail(err, "import descriptor table out of bounds");
        }
        const auto* desc = (const IMAGE_IMPORT_DESCRIPTOR*)(img + rva);
        if (desc->Name == 0 && desc->FirstThunk == 0 && desc->OriginalFirstThunk == 0) {
            break;
        }
        if (desc->Name == 0 || desc->FirstThunk == 0) {
            return Fail(err, "malformed import descriptor");
        }
        std::string moduleName;
        if (!ReadCString({img, imgSize, img, imgSize}, desc->Name, &moduleName) ||
            moduleName.empty()) {
            return Fail(err, "import module name out of bounds");
        }
        // OriginalFirstThunk == 0 is legal (bound imports): walk FirstThunk.
        uint64_t intRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                   : desc->FirstThunk;
        uint64_t iatRva = desc->FirstThunk;
        for (uint64_t idx = 0;; idx++) {
            uint64_t at = intRva + idx * sizeof(uint64_t);
            uint64_t iat = iatRva + idx * sizeof(uint64_t);
            if (!InImage(imgSize, at, sizeof(uint64_t)) ||
                !InImage(imgSize, iat, sizeof(uint64_t))) {
                return Fail(err, "import thunk table out of bounds");
            }
            uint64_t thunk;
            memcpy(&thunk, img + at, sizeof(thunk));
            if (thunk == 0) {
                break;
            }
            if (thunk & IMAGE_ORDINAL_FLAG64) {
                return Fail(err, "ordinal imports are not supported");
            }
            uint64_t ibn = thunk & 0xFFFFFFFFull;
            std::string funcName;
            if (!InImage(imgSize, ibn, sizeof(WORD) + 1) ||
                !ReadCString({img, imgSize, img, imgSize}, ibn + sizeof(WORD), &funcName) ||
                funcName.empty()) {
                return Fail(err, "import-by-name out of bounds");
            }
            uint64_t resolved = 0;
            if (!resolveExport(moduleName.c_str(), funcName.c_str(), &resolved, err)) {
                if (err && err->empty()) {
                    *err = "unresolved import " + moduleName + "!" + funcName;
                }
                return false;
            }
            if (resolved == 0) {
                return Fail(err, "resolver returned a null import address");
            }
            memcpy(img + iat, &resolved, sizeof(resolved));
        }
        rva += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return true;
}

bool FixSecurityCookie(uint8_t* img, uint32_t imgSize, const IMAGE_NT_HEADERS64* nt,
                       uint64_t targetBase, std::string* err)
{
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (dir.VirtualAddress == 0) {
        return true; // no load config -> no /GS cookie to fix
    }
    constexpr uint64_t kNeed = offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) +
                               sizeof(uint64_t);
    if (dir.Size < kNeed) {
        return Fail(err, "load config directory too small for SecurityCookie");
    }
    if (!InImage(imgSize, dir.VirtualAddress, kNeed)) {
        return Fail(err, "load config out of image bounds");
    }
    const auto* cfg = (const IMAGE_LOAD_CONFIG_DIRECTORY64*)(img + dir.VirtualAddress);
    uint64_t cookieVa = cfg->SecurityCookie;
    if (cookieVa == 0) {
        return true; // image without a stack cookie
    }
    if (cookieVa < targetBase) {
        return Fail(err, "security cookie VA not relocated");
    }
    uint64_t at = cookieVa - targetBase;
    if (!InImage(imgSize, at, sizeof(uint64_t))) {
        return Fail(err, "security cookie out of image bounds");
    }
    uint64_t current;
    memcpy(&current, img + at, sizeof(current));
    if (current != kDefaultSecurityCookie) {
        // Already initialized or tampered: mapping it anyway would hand the
        // image a cookie nobody can reproduce. Refuse (the reference mapper
        // failed here too - and leaked its kernel allocation; we do not).
        return Fail(err, "security cookie is not the link-time default (already fixed?)");
    }
    // Any value except the default works; mix in pid/tid/tick so it differs
    // per map. __security_init_cookie (called by the driver's own entry)
    // re-randomizes it at entry anyway for images that do that.
    uint64_t fresh = kDefaultSecurityCookie ^
                     ((uint64_t)GetCurrentProcessId() << 32) ^
                     (uint64_t)GetCurrentThreadId() ^ (uint64_t)GetTickCount64();
    if (fresh == kDefaultSecurityCookie) {
        fresh ^= 1;
    }
    memcpy(img + at, &fresh, sizeof(fresh));
    return true;
}

} // namespace

bool PeekImage(const uint8_t* file, size_t fileSize, PePeek* out, std::string* err)
{
    if (!out) {
        return Fail(err, "bad argument");
    }
    View v{file, fileSize, nullptr, 0};
    const IMAGE_NT_HEADERS64* nt = Validate(v, err);
    if (!nt) {
        return false;
    }
    if (!ValidateSections(v, nt, err)) {
        return false;
    }
    uint32_t exceptionEntries = 0;
    if (!ValidateExceptionTable(
            nt->OptionalHeader.SizeOfImage,
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION],
            &exceptionEntries, err)) {
        return false;
    }
    out->sizeOfImage = nt->OptionalHeader.SizeOfImage;
    out->preferredBase = nt->OptionalHeader.ImageBase;
    out->entryRva = nt->OptionalHeader.AddressOfEntryPoint;
    out->sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
    out->exceptionRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION]
                            .VirtualAddress;
    out->exceptionSize =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    out->exceptionEntries = exceptionEntries;
    return true;
}

bool StageImage(const uint8_t* file, size_t fileSize, uint64_t targetBase,
                const ExportLookup& resolveExport, StagedImage* out, std::string* err)
{
    if (!out || !resolveExport) {
        return Fail(err, "bad argument");
    }
    if (targetBase == 0) {
        return Fail(err, "target base is null");
    }
    View v{file, fileSize, nullptr, 0};
    const IMAGE_NT_HEADERS64* nt = Validate(v, err);
    if (!nt) {
        return false;
    }
    if (!ValidateSections(v, nt, err)) {
        return false;
    }
    const auto& oh = nt->OptionalHeader;
    uint32_t exceptionEntries = 0;
    if (!DirInImage(oh.SizeOfImage,
                    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC], err) ||
        !DirInImage(oh.SizeOfImage,
                    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT], err) ||
        !DirInImage(oh.SizeOfImage,
                    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG], err) ||
        !ValidateExceptionTable(oh.SizeOfImage,
                                oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION],
                                &exceptionEntries, err)) {
        return false;
    }

    StagedImage staged;
    staged.sizeOfImage = oh.SizeOfImage;
    staged.preferredBase = oh.ImageBase;
    staged.entryRva = oh.AddressOfEntryPoint;
    staged.exceptionRva =
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    staged.exceptionSize = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    staged.exceptionEntries = exceptionEntries;
    staged.bytes.assign(oh.SizeOfImage, 0);

    // headers, then sections (clamped copies: raw data is padded to file
    // alignment and must not spill past the section's virtual size)
    memcpy(staged.bytes.data(), file, oh.SizeOfHeaders);
    const auto* sec = Sections(v, nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        uint64_t copy = sec[i].SizeOfRawData < sec[i].Misc.VirtualSize
                            ? sec[i].SizeOfRawData
                            : sec[i].Misc.VirtualSize;
        if (copy == 0) {
            continue;
        }
        memcpy(staged.bytes.data() + sec[i].VirtualAddress,
               file + sec[i].PointerToRawData, (size_t)copy);
    }

    v.img = staged.bytes.data();
    v.imgSize = oh.SizeOfImage;

    if (!Relocate(v.img, v.imgSize, nt, targetBase, err) ||
        !ResolveImports(v.img, v.imgSize, nt, resolveExport, err) ||
        !FixSecurityCookie(v.img, v.imgSize, nt, targetBase, err)) {
        return false;
    }
    *out = std::move(staged);
    return true;
}

} // namespace prymap
