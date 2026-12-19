#pragma once

// IAT hook check shared by the agent and umagent ModuleImports handlers.
//
// The old rule — hooked = basename(owning module) != basename(import dll) —
// flags every API-set import (api-ms-win-*.dll resolves into kernelbase /
// ntdll) and every forwarded export (kernel32!HeapAlloc -> ntdll) as
// hooked: close to half the imports of a typical modern app on a clean
// box. This checker computes
// the target the loader would have bound instead:
//
//   1. API-set contract -> host DLL via the ApiSetMap (schema v6, read from
//      this process's PEB; the map is identical system-wide),
//   2. name / ordinal lookup in that module's export table in the target,
//   3. forwarder chains followed (bounded), each hop API-set aware,
//
// and reports hooked = (slot value != expected). When the expected target
// cannot be computed (module not loaded, unreadable export table, unknown
// ApiSetMap schema) it falls back to the basename rule, except that an
// API-set import resolving into any loaded module is not flagged, and says
// so with reason "heuristic".

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "pe_reader.hpp"

namespace pry::pe {

struct LoadedModule {
    std::string name;   // basename as the loader reports it
    std::string path;
    uint64_t base = 0;
    uint64_t size = 0;
};

struct HookVerdict {
    bool hooked = false;
    // "" (not hooked) | "target_mismatch" | "outside_modules" | "heuristic"
    std::string reason;
    uint64_t expected = 0;  // 0 when not computable
};

// Lowercased host DLL ("kernelbase.dll") for an API-set contract name
// ("api-ms-win-core-synch-l1-2-0.dll"); "" when the name is not a contract,
// the contract has no host, or the ApiSetMap schema is not v6.
// `importer` selects a per-importer override value when the map has one.
std::string ResolveApiSetHost(const std::string& contract,
                              const std::string& importer = "");

bool IsApiSetName(const std::string& dll);

class IatHookChecker {
public:
    // `importer_base` is the importing module's base: its PE Machine picks
    // between same-named modules — a WOW64 process lists both the 64-bit
    // (System32) and the 32-bit (SysWOW64) ntdll, and resolving a 32-bit
    // import against the 64-bit one would report a false target_mismatch.
    IatHookChecker(std::vector<LoadedModule> mods, ReadFn read,
                   std::string importer = "", uint64_t importer_base = 0);

    HookVerdict Check(const IatRow& row);

    // Basename of the module owning `va`, "" when none does.
    std::string OwningModule(uint64_t va) const;

private:
    struct ExportIndex {
        bool ok = false;
        std::unordered_map<std::string, ExpRow> by_name;
        std::map<uint32_t, ExpRow> by_ordinal;
    };

    const LoadedModule* FindByName(const std::string& dll);
    // IMAGE_FILE_HEADER.Machine of the image at `base` (0 = unreadable).
    uint16_t Machine(uint64_t base);
    const ExportIndex& Exports(const LoadedModule& m);
    // Expected VA for (dll, name|#ordinal); 0 when not computable.
    uint64_t Expected(std::string dll, std::string name, uint32_t ordinal);

    std::vector<LoadedModule> mods_;
    ReadFn read_;
    std::string importer_;
    uint16_t want_machine_ = 0;   // importer's Machine; 0 = unknown
    std::unordered_map<uint64_t, std::unique_ptr<ExportIndex>> exports_;
    std::unordered_map<uint64_t, uint16_t> machines_;
};

} // namespace pry::pe
