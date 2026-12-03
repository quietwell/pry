#pragma once

// Strict PE staging for manual mapping (driver_mapper).
//
// This is the pure, testable half of the mapper: it takes raw file bytes and
// produces a kernel-ready staged image at a known target base. No kernel
// access happens here - imports are resolved through a caller-supplied
// callback, which keeps every error path unit-testable without a target.
//
// Deliberately stricter than the kdmapper reference implementation:
//   * every RVA/offset/size used is bounds-checked against the file or the
//     staged image (a corrupt PE fails cleanly, it never overruns);
//   * section copies are clamped to min(SizeOfRawData, VirtualSize);
//   * unsupported relocation types are a hard error (not silently skipped);
//   * ordinal imports are refused explicitly, and an unresolvable import
//     fails the stage (there is NO silent ntoskrnl fallback);
//   * a non-default /GS security cookie (already initialized / tampered)
//     is a hard error, and the cookie fix is leak-free on every path;
//   * the exception/function table (IMAGE_DIRECTORY_ENTRY_EXCEPTION,
//     .pdata) is REQUIRED and strictly checked (nonzero, in-image, whole
//     RUNTIME_FUNCTION records, sane entry count): the mapper registers
//     these records with the kernel after mapping (map_driver.cpp), and a
//     mapped image whose table is missing or malformed is refused BEFORE
//     anything is allocated or entered (crash KB 0bbfa8c40bf8 is what an
//     unregistered table costs).

#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace prymap {

// Import resolution contract: return the kernel VA of moduleName!funcName.
// On false the stage fails with *err; there is no fallback resolution.
using ExportLookup = std::function<bool(const char* moduleName, const char* funcName,
                                        uint64_t* outAddr, std::string* err)>;

struct StagedImage {
    std::vector<uint8_t> bytes;   // exactly SizeOfImage bytes
    uint32_t sizeOfImage = 0;
    uint64_t preferredBase = 0;   // OptionalHeader.ImageBase
    uint32_t entryRva = 0;
    // IMAGE_DIRECTORY_ENTRY_EXCEPTION (.pdata): the runtime-function
    // records the mapper registers with the kernel's inverted function
    // table after the image is written (map_driver.cpp). Validated by
    // StageImage; exposed for MapResult reporting.
    uint32_t exceptionRva = 0;
    uint32_t exceptionSize = 0;
    uint32_t exceptionEntries = 0; // Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)
};

// Lightweight validated view of a PE image. Used to learn SizeOfImage /
// entry before a kernel allocation exists; StageImage re-validates.
struct PePeek {
    uint32_t sizeOfImage = 0;
    uint64_t preferredBase = 0;
    uint32_t entryRva = 0;
    uint32_t sizeOfHeaders = 0;
    // Same geometry as StagedImage's exception table fields (validated).
    uint32_t exceptionRva = 0;
    uint32_t exceptionSize = 0;
    uint32_t exceptionEntries = 0;
};

// The link-time default of the /GS security cookie. A staged image must
// still carry this value at its SecurityCookie slot; anything else means
// the image was already initialized (or tampered with) and is refused.
constexpr uint64_t kDefaultSecurityCookie = 0x2B992DDFA232ULL;

bool PeekImage(const uint8_t* file, size_t fileSize, PePeek* out, std::string* err);

// Parse + validate + stage at targetBase: headers and sections are copied,
// base relocations applied for (targetBase - ImageBase), imports resolved
// through resolveExport, and the /GS security cookie re-randomized. On
// failure *err is set and *out is left empty.
bool StageImage(const uint8_t* file, size_t fileSize, uint64_t targetBase,
                const ExportLookup& resolveExport, StagedImage* out, std::string* err);

} // namespace prymap
