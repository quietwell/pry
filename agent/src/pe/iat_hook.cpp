// IAT hook check — see iat_hook.hpp for the rationale.

#include "iat_hook.hpp"

#include <windows.h>
#include <winternl.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <mutex>

namespace pry::pe {

namespace {

constexpr int kMaxForwardHops = 8;

std::string Lower(std::string s)
{
    for (auto& c : s) {
        c = (char)std::tolower((unsigned char)c);
    }
    return s;
}

std::string Basename(const std::string& p)
{
    const size_t pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

// Lowercased basename with ".dll" appended when the name has no extension
// (forwarder strings and some API-set references carry the bare module).
std::string NormalizeDll(const std::string& dll)
{
    std::string b = Lower(Basename(dll));
    if (b.find('.') == std::string::npos) {
        b += ".dll";
    }
    return b;
}

// ---- ApiSetMap schema v6 (Windows 10+) -------------------------------------
// Layout per the loader's API_SET_NAMESPACE / _ENTRY / _VALUE_ENTRY. All
// offsets are relative to the map base; names are UTF-16 without a
// terminator, lengths in bytes. An entry's HashedLength covers the name up
// to (not including) its last hyphen — the minor version is not part of
// the match, exactly like the loader.
#pragma pack(push, 4)
struct ApiSetNamespace {
    ULONG Version;
    ULONG Size;
    ULONG Flags;
    ULONG Count;
    ULONG EntryOffset;
    ULONG HashOffset;
    ULONG HashFactor;
};
struct ApiSetEntry {
    ULONG Flags;
    ULONG NameOffset;
    ULONG NameLength;
    ULONG HashedLength;
    ULONG ValueOffset;
    ULONG ValueCount;
};
struct ApiSetValue {
    ULONG Flags;
    ULONG NameOffset;
    ULONG NameLength;
    ULONG ValueOffset;
    ULONG ValueLength;
};
#pragma pack(pop)

struct ApiSetHosts {
    std::string importer;  // "" = default value
    std::string host;
};

struct ApiSetTable {
    bool ok = false;
    std::unordered_map<std::string, std::vector<ApiSetHosts>> by_key;
};

const uint8_t* OwnApiSetMap()
{
    const auto* peb = reinterpret_cast<const uint8_t*>(
        NtCurrentTeb()->ProcessEnvironmentBlock);
    if (!peb) {
        return nullptr;
    }
#ifdef _WIN64
    constexpr size_t kPebApiSetMap = 0x68;
#else
    constexpr size_t kPebApiSetMap = 0x38;
#endif
    return *reinterpret_cast<const uint8_t* const*>(peb + kPebApiSetMap);
}

std::string WideAscii(const uint8_t* base, ULONG size, ULONG off, ULONG bytes)
{
    std::string out;
    if (bytes == 0 || off > size || bytes > size - off) {
        return out;
    }
    const auto* w = reinterpret_cast<const wchar_t*>(base + off);
    const size_t n = bytes / sizeof(wchar_t);
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const wchar_t c = w[i];
        out.push_back(c < 0x80 ? (char)std::tolower((int)c) : '?');
    }
    return out;
}

const ApiSetTable& Table()
{
    static ApiSetTable table;
    static std::once_flag once;
    std::call_once(once, [] {
        const uint8_t* base = OwnApiSetMap();
        if (!base) {
            return;
        }
        const auto* ns = reinterpret_cast<const ApiSetNamespace*>(base);
        if (ns->Version != 6 || ns->Size < sizeof(ApiSetNamespace)) {
            return;  // unknown schema: the checker falls back to heuristic
        }
        const ULONG size = ns->Size;
        if (ns->EntryOffset > size ||
            (uint64_t)ns->Count * sizeof(ApiSetEntry) > size - ns->EntryOffset) {
            return;
        }
        const auto* entries = reinterpret_cast<const ApiSetEntry*>(base + ns->EntryOffset);
        for (ULONG i = 0; i < ns->Count; ++i) {
            const ApiSetEntry& e = entries[i];
            const ULONG keyBytes = (std::min)(e.HashedLength, e.NameLength);
            std::string key = WideAscii(base, size, e.NameOffset, keyBytes);
            if (key.empty()) {
                continue;
            }
            std::vector<ApiSetHosts> hosts;
            if (e.ValueOffset <= size &&
                (uint64_t)e.ValueCount * sizeof(ApiSetValue) <= size - e.ValueOffset) {
                const auto* vals = reinterpret_cast<const ApiSetValue*>(base + e.ValueOffset);
                for (ULONG v = 0; v < e.ValueCount; ++v) {
                    ApiSetHosts h;
                    h.importer = WideAscii(base, size, vals[v].NameOffset, vals[v].NameLength);
                    h.host = WideAscii(base, size, vals[v].ValueOffset, vals[v].ValueLength);
                    if (!h.host.empty()) {
                        hosts.push_back(std::move(h));
                    }
                }
            }
            table.by_key.emplace(std::move(key), std::move(hosts));
        }
        table.ok = true;
    });
    return table;
}

} // namespace

bool IsApiSetName(const std::string& dll)
{
    const std::string b = Lower(Basename(dll));
    return b.rfind("api-", 0) == 0 || b.rfind("ext-", 0) == 0;
}

std::string ResolveApiSetHost(const std::string& contract, const std::string& importer)
{
    if (!IsApiSetName(contract)) {
        return "";
    }
    const ApiSetTable& t = Table();
    if (!t.ok) {
        return "";
    }
    std::string name = Lower(Basename(contract));
    if (name.size() > 4 && name.compare(name.size() - 4, 4, ".dll") == 0) {
        name.resize(name.size() - 4);
    }
    const size_t dash = name.rfind('-');
    if (dash == std::string::npos) {
        return "";
    }
    const auto it = t.by_key.find(name.substr(0, dash));
    if (it == t.by_key.end() || it->second.empty()) {
        return "";
    }
    const std::string imp = Lower(Basename(importer));
    const ApiSetHosts* dflt = nullptr;
    for (const auto& h : it->second) {
        if (!imp.empty() && h.importer == imp) {
            return h.host;
        }
        if (h.importer.empty() && !dflt) {
            dflt = &h;
        }
    }
    return dflt ? dflt->host : it->second.front().host;
}

IatHookChecker::IatHookChecker(std::vector<LoadedModule> mods, ReadFn read,
                               std::string importer, uint64_t importer_base)
    : mods_(std::move(mods)), read_(std::move(read)), importer_(std::move(importer))
{
    if (importer_base) {
        want_machine_ = Machine(importer_base);
    }
}

uint16_t IatHookChecker::Machine(uint64_t base)
{
    const auto it = machines_.find(base);
    if (it != machines_.end()) {
        return it->second;
    }
    // IMAGE_FILE_HEADER.Machine sits right after the "PE\0\0" signature.
    uint16_t machine = 0;
    uint16_t mz = 0;
    uint32_t lfanew = 0;
    uint32_t sig = 0;
    const bool ok = read_(base, &mz, sizeof(mz)) && mz == 0x5A4D &&
                    read_(base + 0x3C, &lfanew, sizeof(lfanew)) && lfanew && lfanew < 0x10000 &&
                    read_(base + lfanew, &sig, sizeof(sig)) && sig == 0x00004550 &&
                    read_(base + lfanew + 4, &machine, sizeof(machine));
    if (!ok) {
        machine = 0;
    }
    machines_.emplace(base, machine);
    return machine;
}

std::string IatHookChecker::OwningModule(uint64_t va) const
{
    for (const auto& m : mods_) {
        if (va >= m.base && va < m.base + m.size) {
            return m.name.empty() ? Basename(m.path) : m.name;
        }
    }
    return "";
}

const LoadedModule* IatHookChecker::FindByName(const std::string& dll)
{
    const std::string want = NormalizeDll(dll);
    std::vector<const LoadedModule*> matches;
    for (const auto& m : mods_) {
        if (NormalizeDll(m.name) == want ||
            (!m.path.empty() && NormalizeDll(m.path) == want)) {
            matches.push_back(&m);
        }
    }
    if (matches.empty()) {
        return nullptr;
    }
    if (matches.size() == 1 || !want_machine_) {
        return matches.front();
    }
    // Same name twice (WOW64: System32 + SysWOW64 copies): take the one
    // whose bitness matches the importer. No PE match -> fall back to the
    // directory: SysWOW64 for a 32-bit (i386) importer, else not SysWOW64.
    for (const LoadedModule* m : matches) {
        if (Machine(m->base) == want_machine_) {
            return m;
        }
    }
    const bool want32 = want_machine_ == 0x014C;   // IMAGE_FILE_MACHINE_I386
    for (const LoadedModule* m : matches) {
        const bool wow = Lower(m->path).find("\\syswow64\\") != std::string::npos;
        if (wow == want32) {
            return m;
        }
    }
    return matches.front();
}

const IatHookChecker::ExportIndex& IatHookChecker::Exports(const LoadedModule& m)
{
    auto it = exports_.find(m.base);
    if (it != exports_.end()) {
        return *it->second;
    }
    auto idx = std::make_unique<ExportIndex>();
    std::vector<ExpRow> rows;
    if (ParseExports(m.base, read_, rows, nullptr)) {
        idx->ok = true;
        for (auto& r : rows) {
            idx->by_ordinal.emplace(r.ordinal, r);
            if (!r.name.empty()) {
                idx->by_name.emplace(r.name, r);
            }
        }
    }
    const ExportIndex& ref = *idx;
    exports_.emplace(m.base, std::move(idx));
    return ref;
}

uint64_t IatHookChecker::Expected(std::string dll, std::string name, uint32_t ordinal)
{
    std::string from = importer_;
    for (int hop = 0; hop < kMaxForwardHops; ++hop) {
        if (IsApiSetName(dll)) {
            const std::string host = ResolveApiSetHost(dll, from);
            if (host.empty()) {
                return 0;
            }
            dll = host;
        }
        const LoadedModule* m = FindByName(dll);
        if (!m) {
            return 0;
        }
        const ExportIndex& idx = Exports(*m);
        if (!idx.ok) {
            return 0;
        }
        const ExpRow* e = nullptr;
        if (!name.empty()) {
            const auto it = idx.by_name.find(name);
            e = it == idx.by_name.end() ? nullptr : &it->second;
        } else {
            const auto it = idx.by_ordinal.find(ordinal);
            e = it == idx.by_ordinal.end() ? nullptr : &it->second;
        }
        if (!e) {
            return 0;
        }
        if (e->forwarder.empty()) {
            return m->base + e->rva;
        }
        // "dll.symbol" or "dll.#ordinal" — the symbol never contains a dot.
        const size_t dot = e->forwarder.rfind('.');
        if (dot == std::string::npos || dot + 1 >= e->forwarder.size()) {
            return 0;
        }
        from = m->name;
        dll = e->forwarder.substr(0, dot);
        const std::string sym = e->forwarder.substr(dot + 1);
        if (sym[0] == '#') {
            name.clear();
            ordinal = (uint32_t)std::strtoul(sym.c_str() + 1, nullptr, 10);
        } else {
            name = sym;
            ordinal = 0;
        }
    }
    return 0;
}

HookVerdict IatHookChecker::Check(const IatRow& row)
{
    HookVerdict v;
    const std::string owning = OwningModule(row.resolved);
    v.expected = Expected(row.dll, row.name, row.name.empty() ? row.ordinal : 0);
    if (v.expected) {
        if (row.resolved != v.expected) {
            v.hooked = true;
            v.reason = owning.empty() ? "outside_modules" : "target_mismatch";
        }
        return v;
    }
    // Expected target not computable: the old basename rule, minus the
    // API-set false positive (a contract always lands in its host DLL).
    if (owning.empty()) {
        v.hooked = true;
        v.reason = "outside_modules";
        return v;
    }
    if (IsApiSetName(row.dll)) {
        return v;
    }
    if (NormalizeDll(owning) != NormalizeDll(row.dll)) {
        v.hooked = true;
        v.reason = "heuristic";
    }
    return v;
}

} // namespace pry::pe
