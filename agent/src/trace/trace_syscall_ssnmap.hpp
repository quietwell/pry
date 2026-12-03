// agent/src/trace/trace_syscall_ssnmap.hpp — proc_trace M7: SSN -> name map of the target build (pure).
//
// The names come from the on-disk ntdll.dll and win32u.dll of the target, not from the loaded
// images: a hook in a loaded stub cannot change what the map says. A stub is a syscall stub when
// its export is Nt*/Zw* and its code starts with `4C 8B D1 B8 imm32` (mov r10,rcx; mov eax,imm32).
// The map is checked against the driver's own table facts (SYSCALL_SSNMAP) before use. Rule (replaces the old
// percentage gate, which rounded 488/489 = 99.795% down to a refusal on 26200.9457):
//   - at most kSsnMaxUnnamedNt (2) unnamed nt SSNs and at most kSsnMaxUnnamedW32 (2) unnamed win32k SSNs;
//   - no unnamed SSN may be one the session needs (a calibration SSN, an SSN of the STORE / OBJECT policy table, an
//     SSN of a user-requested store name): such an SSN refuses the map, named in the message;
//   - the argument counts of the probe syscalls must match.
// An unnamed SSN that passes is labelled "ssn_0x<hex>" and is count-only (the policy compiler never stores an
// unnamed SSN). Every refusal carries the counts and the unnamed list. The result is cached per build (UBR) as a
// small TSV under the trace root.
//
// Pure: no Windows headers. The file reads live in trace_syscall_source.cpp.

#pragma once

#include "src/trace/trace_driver.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pry::trace {

constexpr uint32_t kSsnMaxUnnamedNt = 2;        // contracts section 7
constexpr uint32_t kSsnMaxUnnamedW32 = 2;

// One syscall stub found in a PE image.
struct SsnStub {
    std::string name;
    uint32_t ssn = 0;      // nt: 0..; win32k: 0x1000 | index
};

// Parses the export directory of a PE32+ image (the file bytes) and returns every Nt*/Zw* export
// whose code is a syscall stub. Bounds-checked: a damaged image returns false with *err set.
bool ScanSyscallStubs(const uint8_t* image, size_t len, std::vector<SsnStub>* out, std::string* err);

// The map of one build.
struct SsnMap {
    std::string build_key;                  // "26200.9457"
    uint32_t nt_count = 0;                  // driver table facts
    uint32_t w32_count = 0;
    std::map<uint32_t, std::string> names;  // ssn -> name (nt ssns < nt_count; win32k 0x1000|i with i < w32_count)
    uint32_t nt_named = 0;
    uint32_t w32_named = 0;
    std::vector<uint32_t> nt_nargs;         // 4 + nt_arg_bytes/4, index = nt ssn
    std::vector<uint32_t> w32_nargs;        // index = win32k index
};

// Adds the stubs of one module to the map. Nt names win over Zw names for the same SSN.
// `win32k`: the module is win32u.dll (its SSNs are 0x1000 | index); ntdll SSNs are below 0x1000.
void AddSsnStubs(const std::vector<SsnStub>& stubs, SsnMap* map);

// Fills nt_count / w32_count / nargs from the driver's table facts and recounts the names.
void ApplyDriverFacts(const SyscallSsnMapReply& facts, SsnMap* map);

// Probe syscalls with the argument count they must have on every supported build.
struct SsnProbe {
    const char* name;
    uint32_t nargs;
};
const std::vector<SsnProbe>& DefaultSsnProbes();    // NtCreateFile 11, NtMapViewOfSection 10, NtCreateThreadEx 11, NtUserCreateWindowEx 17

struct SsnValidation {
    bool ok = false;
    double nt_coverage = 0.0;               // informational (named / count); the gate is the unnamed count
    double w32_coverage = 0.0;
    std::vector<uint32_t> unnamed;          // every unnamed SSN of the driver's tables (nt first, ascending)
    std::string summary;                    // "nt coverage 488/489, win32k coverage 1499/1499, unnamed: 0x5a"
    std::string reason;                     // empty when ok; on a refusal it ends with the summary
};

// The unnamed SSNs of a map (nt 0..nt_count-1 and 0x1000|i for i < w32_count that carry no name), ascending.
std::vector<uint32_t> UnnamedSsns(const SsnMap& map);
// "0x5a, 0x61" (at most `max_shown` entries, then ", +N more"); "none" for an empty list.
std::string FormatSsnList(const std::vector<uint32_t>& ssns, size_t max_shown = 32);
// The first `max_bytes` bytes (at most 16 are asked for) of the first place in `image` (file bytes) where the syscall
// stub prologue `4C 8B D1 B8 <ssn imm32>` appears. False when the image has no such stub.
bool FindStubBytes(const uint8_t* image, size_t len, uint32_t ssn, size_t max_bytes, std::vector<uint8_t>* out);

// Checks of the map against the driver's facts: the unnamed-count rule, `required` (SSN -> why the session needs it:
// an unnamed required SSN refuses the map, named), and the probes. A map without driver facts (nt_count == 0) is
// refused.
SsnValidation ValidateSsnMap(const SsnMap& map, const std::vector<SsnProbe>& probes,
                             const std::map<uint32_t, std::string>& required = {});

// Entries for the policy compiler (one per nt and win32k SSN, nt first, sorted by ssn).
std::vector<SsnEntry> SsnTableOf(const SsnMap& map);

// Cache file text: a header line, then "0x<ssn hex>\t<name>" lines (unnamed SSNs are omitted).
std::string SerializeSsnMapCache(const SsnMap& map);
// Parses SerializeSsnMapCache output. Refuses a header whose build differs from `expect_build`.
bool ParseSsnMapCache(std::string_view text, const std::string& expect_build, SsnMap* out, std::string* err);

}  // namespace pry::trace
