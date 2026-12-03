#pragma once

// Shared synthetic PE builder for driver_mapper's unit tests (pe_tests
// exercises the staging core directly; map_tests drives the mapping
// pipeline through a fake kernel primitive).
//
// Builds a minimal but complete x64 PE32+ driver-shaped image:
//   .text  RVA 0x1000 (raw 0x400): entry at 0x1000, a DIR64-relocated
//          pointer at RVA 0x1008 (link value ImageBase+0x1000)
//   .rdata RVA 0x2000 (raw 0x800): import descriptor (ntoskrnl.exe!
//          ExAllocatePoolWithTag, INT + IAT + names) and a load config
//          whose SecurityCookie slot (RVA 0x2180) holds the default
//   .reloc RVA 0x3000 (raw 0xC00): one block per page - RVA 0x1008 and
//          the SecurityCookie field at RVA 0x2158 (real linkers emit
//          exactly this pair)
//   .pdata RVA 0x3200 (raw 0xE00): the exception/function table
//          (IMAGE_DIRECTORY_ENTRY_EXCEPTION) - two RUNTIME_FUNCTION
//          records over the .text entry region. Required: the mapper
//          registers it after mapping (map_driver.cpp), and staging
//          refuses an image without a well-formed table.

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include "pe_image.hpp"

namespace prymap_test {

constexpr uint64_t kImageBase = 0x140000000ULL;
constexpr uint64_t kResolverFn = 0xFFFFF80000000100ULL;

// Exception table geometry (tests assert on these).
constexpr uint32_t kPdataRva = 0x3200;
constexpr uint32_t kPdataSize = 2 * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
constexpr uint32_t kPdataEntries = 2;

inline std::vector<uint8_t> BuildBasicPe()
{
    std::vector<uint8_t> f(0x1000, 0);
    auto* dos = (IMAGE_DOS_HEADER*)f.data();
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    auto* nt = (IMAGE_NT_HEADERS64*)(f.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 4;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto* oh = &nt->OptionalHeader;
    oh->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    oh->AddressOfEntryPoint = 0x1000;
    oh->ImageBase = kImageBase;
    oh->SectionAlignment = 0x1000;
    oh->FileAlignment = 0x200;
    oh->SizeOfImage = 0x4000;
    oh->SizeOfHeaders = 0x400;
    oh->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0x2000, 0x28};
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x3000, 24};
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG] = {0x2100, 0x94};
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = {kPdataRva, kPdataSize};

    auto* sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x400;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x400;
    sec[0].PointerToRawData = 0x400;
    memcpy(sec[1].Name, ".rdata", 6);
    sec[1].Misc.VirtualSize = 0x400;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x400;
    sec[1].PointerToRawData = 0x800;
    memcpy(sec[2].Name, ".reloc", 6);
    sec[2].Misc.VirtualSize = 0x200;
    sec[2].VirtualAddress = 0x3000;
    sec[2].SizeOfRawData = 0x200;
    sec[2].PointerToRawData = 0xC00;
    memcpy(sec[3].Name, ".pdata", 6);
    sec[3].Misc.VirtualSize = 0x200;
    sec[3].VirtualAddress = 0x3200;
    sec[3].SizeOfRawData = 0x200;
    sec[3].PointerToRawData = 0xE00;

    // .text: the relocated pointer at RVA 0x1008
    *(uint64_t*)(f.data() + 0x408) = kImageBase + 0x1000;

    // .rdata: import descriptor table at RVA 0x2000 (+ zero terminator)
    auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(f.data() + 0x800);
    desc[0].OriginalFirstThunk = 0x2040;
    desc[0].Name = 0x2080;
    desc[0].FirstThunk = 0x2060;
    *(uint64_t*)(f.data() + 0x840) = 0x20A0; // INT[0]
    *(uint64_t*)(f.data() + 0x860) = 0x20A0; // IAT[0] (pre-bound copy)
    strcpy((char*)f.data() + 0x880, "ntoskrnl.exe");
    *(uint16_t*)(f.data() + 0x8A0) = 0; // hint
    strcpy((char*)f.data() + 0x8A2, "ExAllocatePoolWithTag");

    // load config at RVA 0x2100 (SecurityCookie field at 0x2158),
    // cookie slot at RVA 0x2180
    auto* lc = (IMAGE_LOAD_CONFIG_DIRECTORY64*)(f.data() + 0x900);
    lc->Size = 0x94;
    lc->SecurityCookie = kImageBase + 0x2180;
    *(uint64_t*)(f.data() + 0x980) = prymap::kDefaultSecurityCookie;

    // .reloc: block for page 0x1000 (the .text pointer) ...
    auto* blk = (IMAGE_BASE_RELOCATION*)(f.data() + 0xC00);
    blk->VirtualAddress = 0x1000;
    blk->SizeOfBlock = 12;
    uint16_t* items = (uint16_t*)(f.data() + 0xC08);
    items[0] = (uint16_t)((IMAGE_REL_BASED_DIR64 << 12) | 8);
    items[1] = 0; // ABSOLUTE pad
    // ... and block for page 0x2000 (the SecurityCookie field)
    auto* blk2 = (IMAGE_BASE_RELOCATION*)(f.data() + 0xC0C);
    blk2->VirtualAddress = 0x2000;
    blk2->SizeOfBlock = 12;
    uint16_t* items2 = (uint16_t*)(f.data() + 0xC14);
    items2[0] = (uint16_t)((IMAGE_REL_BASED_DIR64 << 12) | 0x158);
    items2[1] = 0; // ABSOLUTE pad

    // .pdata: two RUNTIME_FUNCTION records (whole 12-byte entries) over
    // the .text entry region; the unwind RVAs point into .rdata (the
    // mapper does not interpret them - the kernel routine does).
    auto* rf = (IMAGE_RUNTIME_FUNCTION_ENTRY*)(f.data() + 0xE00);
    rf[0].BeginAddress = 0x1000;
    rf[0].EndAddress = 0x1080;
    rf[0].UnwindData = 0x2300;
    rf[1].BeginAddress = 0x1100;
    rf[1].EndAddress = 0x1180;
    rf[1].UnwindData = 0x2310;
    return f;
}

} // namespace prymap_test
