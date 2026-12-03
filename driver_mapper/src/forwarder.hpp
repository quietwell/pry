#pragma once

// Export-forwarder parsing and bounded forward-chain resolution for
// driver_mapper.
//
// A forwarded export's RVA points at a "MODULE.FUNCTION" string instead of
// code (the HAL-style re-export ntoskrnl does for
// KeQueryPerformanceCounter and friends). Resolution is strict and
// bounded:
//   * the forwarder string is read with a strict byte bound and must be
//     NUL-terminated and syntactically valid;
//   * only the exact NAMED target encoded in the string is followed;
//     ordinal forwarders ("MODULE.#123") are refused;
//   * the target module must be an already-loaded kernel module matched
//     by EXACT module-list name (conventional forwarder spelling: with or
//     without ".dll"; the only other suffixes tried are the explicit
//     bounded set ".exe"/".sys"), and the target function is matched
//     case-sensitively;
//   * missing target modules/functions, forwarding cycles and chains
//     deeper than kMaxForwardDepth fail loudly with the forwarding path
//     in the error.
// There is NO fallback: an unresolved forwarder is never silently bound
// to some other module or function.
//
// This is the pure, testable half: parsing and the forward chain run over
// caller-supplied lookup callbacks, so every rule is unit-testable without
// a helper driver or a target (NalHelper wires the kernel export-table
// reader and the loaded-module list to these callbacks).

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace prymap {

// Strict byte bound for one forwarder-string read. The string must be
// NUL-terminated inside it; a read with no terminator is refused as
// unterminated (it is never guessed at).
constexpr size_t kMaxForwarderBytes = 512;

// Bounds on the two halves of a parsed forwarder string. The function
// bound matches the export-name read bound (the kernel export reader
// reads names into a 191-byte field); the module bound covers any real
// file name.
constexpr size_t kMaxForwarderModuleBytes = 255;
constexpr size_t kMaxForwarderFunctionBytes = 191;

// Maximum forwarding hops followed in one resolution. Real chains are
// 1-2 deep; anything deeper is refused rather than chased.
constexpr int kMaxForwardDepth = 4;

// The exact target encoded in a forwarder string ("MODULE.FUNCTION").
struct ForwarderTarget {
    std::string module;   // exactly as encoded ("HAL", "HAL.dll")
    std::string function; // exactly as encoded; never ordinal
};

// Parse one bounded forwarder-string read (bytes[0..len) as read from the
// target). A NUL must occur inside the bound: the read models a fixed
// window over target memory, so "no NUL in the window" is an unterminated
// string and is refused.
//
// Grammar (the separator is the LAST '.'):
//   module   = NAME | NAME "." EXT   NAME = [A-Za-z0-9_-]+ (<= 255)
//                                    EXT  = "dll" | "exe" | "sys"
//   function = [A-Za-z0-9_@$?]+ (<= 191), never starting with '#'
// A function starting with '#' is an ordinal target ("MODULE.#123") and
// is refused explicitly. Anything else is malformed and refused - a
// string that cannot be parsed exactly is never half-understood.
bool ParseForwarderString(const char* bytes, size_t len, ForwarderTarget* out,
                          std::string* err);

// One raw export step: funcName inside modBase's export table, WITHOUT
// following forwarders. Exactly one of va / forwarder is set.
struct RawExport {
    uint64_t va = 0;       // target VA when the export is not forwarded
    std::string forwarder; // raw bounded forwarder read when it is (va == 0)
};

// Raw single-level export lookup over some kernel view. Production wires
// the in-kernel export-table reader (NalHelper); tests use an in-memory
// fake. Function names are matched exactly (case-sensitive).
using RawExportLookup = std::function<bool(uint64_t modBase, const char* funcName,
                                           RawExport* out, std::string* err)>;
// Exact module-list lookup: one module-name spelling -> module base. The
// existing strict module machinery in production (FindKernelModule).
using ModuleLookup = std::function<bool(const char* moduleName, uint64_t* base,
                                        std::string* err)>;

// Resolve modBase!funcName to a kernel VA, following named forwarders
// through moduleLookup/rawLookup. Every hop must name an already-loaded
// module (exact module-list lookup over the conventional spellings) and
// a case-sensitive export of it. Failures after one or more hops report
// the forwarding path ("fn -> MOD!fn -> ..."); failures with no hop keep
// the underlying lookup's error verbatim. Refuses ordinal/malformed
// forwarder strings, missing targets, forwarding cycles and chains
// beyond kMaxForwardDepth - never a fallback binding.
bool ResolveExportChain(uint64_t modBase, const char* funcName,
                        const ModuleLookup& moduleLookup,
                        const RawExportLookup& rawLookup,
                        uint64_t* out, std::string* err);

} // namespace prymap
