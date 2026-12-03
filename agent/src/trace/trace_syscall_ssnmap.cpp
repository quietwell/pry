// agent/src/trace/trace_syscall_ssnmap.cpp — proc_trace M7: SSN -> name map (pure, see the header).

#include "src/trace/trace_syscall_ssnmap.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace pry::trace {

namespace {

constexpr size_t kMaxExportName = 128;
constexpr uint32_t kMaxNtSsn = 1024;      // KiServiceTable size bound (spike: 489 entries on 26200.9457)
constexpr uint32_t kMaxW32Index = 4096;   // win32k table bound (spike: 1 499 entries)

struct Section {
    uint32_t va = 0;
    uint32_t vsize = 0;
    uint32_t rawsize = 0;
    uint32_t rawptr = 0;
};

uint16_t Rd16(const uint8_t* p)
{
    uint16_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t Rd32(const uint8_t* p)
{
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool StartsWith(const std::string& s, const char* prefix)
{
    return s.size() >= 2 && s[0] == prefix[0] && s[1] == prefix[1];
}

// Nt names win over Zw names for the same SSN (the same stub is exported under both).
void PutName(std::map<uint32_t, std::string>& names, uint32_t ssn, const std::string& name)
{
    auto it = names.find(ssn);
    if (it == names.end()) {
        names.emplace(ssn, name);
        return;
    }
    if (!StartsWith(it->second, "Nt") && StartsWith(name, "Nt")) it->second = name;
}

}  // namespace

bool ScanSyscallStubs(const uint8_t* img, size_t len, std::vector<SsnStub>* out, std::string* err)
{
    auto fail = [err](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    if (!img || !out) return fail("null image");
    out->clear();
    if (len < 0x100 || img[0] != 'M' || img[1] != 'Z') return fail("not a PE image (no MZ header)");
    const uint32_t lfanew = Rd32(img + 0x3C);
    if (lfanew < 0x40 || static_cast<uint64_t>(lfanew) + 24 > len) return fail("bad e_lfanew");
    if (std::memcmp(img + lfanew, "PE\0\0", 4) != 0) return fail("no PE signature");
    const uint8_t* coff = img + lfanew + 4;
    const uint16_t nsec = Rd16(coff + 2);
    const uint16_t optsz = Rd16(coff + 16);
    const size_t opt = static_cast<size_t>(lfanew) + 4 + 20;
    if (static_cast<uint64_t>(opt) + optsz > len || optsz < 128) return fail("optional header out of range");
    if (Rd16(img + opt) != 0x20B) return fail("not a PE32+ image");
    if (Rd32(img + opt + 108) < 1) return fail("no data directories");
    const uint32_t exp_rva = Rd32(img + opt + 112);
    const uint32_t exp_size = Rd32(img + opt + 116);
    const size_t sect = opt + optsz;
    if (exp_rva == 0 || exp_size < 40) return fail("no export directory");
    if (nsec == 0 || nsec > 96 || static_cast<uint64_t>(sect) + static_cast<uint64_t>(nsec) * 40 > len) {
        return fail("section table out of range");
    }

    std::vector<Section> secs;
    for (uint16_t i = 0; i < nsec; ++i) {
        const uint8_t* s = img + sect + static_cast<size_t>(i) * 40;
        Section sec;
        sec.vsize = Rd32(s + 8);
        sec.va = Rd32(s + 12);
        sec.rawsize = Rd32(s + 16);
        sec.rawptr = Rd32(s + 20);
        secs.push_back(sec);
    }

    // RVA -> file offset, with the bytes [offset, offset + need) inside the file.
    auto to_off = [&](uint32_t rva, size_t need, size_t* off) -> bool {
        for (const Section& s : secs) {
            const uint64_t span = std::max<uint64_t>(s.vsize, s.rawsize);
            if (rva < s.va || static_cast<uint64_t>(rva - s.va) >= span) continue;
            const uint64_t o = static_cast<uint64_t>(s.rawptr) + (rva - s.va);
            if (o + need > len) return false;
            *off = static_cast<size_t>(o);
            return true;
        }
        return false;
    };

    size_t ed = 0;
    if (!to_off(exp_rva, 40, &ed)) return fail("export directory not mapped");
    const uint32_t n_funcs = Rd32(img + ed + 20);
    const uint32_t n_names = Rd32(img + ed + 24);
    size_t funcs = 0, names = 0, ords = 0;
    if (n_names > 65536 || n_funcs > 65536) return fail("export counts out of range");
    if (!to_off(Rd32(img + ed + 28), size_t{4} * n_funcs, &funcs)) return fail("export functions not mapped");
    if (!to_off(Rd32(img + ed + 32), size_t{4} * n_names, &names)) return fail("export names not mapped");
    if (!to_off(Rd32(img + ed + 36), size_t{2} * n_names, &ords)) return fail("export ordinals not mapped");

    for (uint32_t i = 0; i < n_names; ++i) {
        size_t np = 0;
        if (!to_off(Rd32(img + names + size_t{4} * i), 1, &np)) continue;
        std::string name;
        for (size_t k = 0; k < kMaxExportName && np + k < len; ++k) {
            const char c = static_cast<char>(img[np + k]);
            if (c == '\0') break;
            name.push_back(c);
        }
        if (!StartsWith(name, "Nt") && !StartsWith(name, "Zw")) continue;
        const uint16_t ord = Rd16(img + ords + size_t{2} * i);
        if (ord >= n_funcs) continue;
        const uint32_t frva = Rd32(img + funcs + size_t{4} * ord);
        if (frva >= exp_rva && frva < exp_rva + exp_size) continue;   // forwarder, not code
        size_t cp = 0;
        if (!to_off(frva, 8, &cp)) continue;
        const uint8_t* c = img + cp;
        if (c[0] == 0x4C && c[1] == 0x8B && c[2] == 0xD1 && c[3] == 0xB8) {
            out->push_back(SsnStub{name, Rd32(c + 4)});
        }
    }
    return true;
}

void AddSsnStubs(const std::vector<SsnStub>& stubs, SsnMap* map)
{
    for (const SsnStub& s : stubs) PutName(map->names, s.ssn, s.name);
}

void ApplyDriverFacts(const SyscallSsnMapReply& facts, SsnMap* map)
{
    map->nt_count = facts.nt_count;
    map->w32_count = facts.w32_count;
    // nargs = 4 + ArgBytes / ArgUnit (SSNMAP ArgUnit). A table reported without a unit has no usable counts;
    // the source manager refuses any unit but PRY_SYS_ARG_UNIT before this is reached.
    map->nt_nargs.clear();
    map->w32_nargs.clear();
    if (facts.arg_unit != 0) {
        for (uint32_t b : facts.nt_arg_bytes) map->nt_nargs.push_back(4 + b / facts.arg_unit);
        for (uint32_t b : facts.w32_arg_bytes) map->w32_nargs.push_back(4 + b / facts.arg_unit);
    }

    // Names outside the driver's tables are dropped: they cannot be attributed to a table entry.
    for (auto it = map->names.begin(); it != map->names.end();) {
        const uint32_t ssn = it->first;
        const bool nt_ok = ssn < kWin32kSsnBase && ssn < map->nt_count;
        const bool w_ok = ssn >= kWin32kSsnBase && (ssn - kWin32kSsnBase) < map->w32_count;
        if (!nt_ok && !w_ok) {
            it = map->names.erase(it);
        } else {
            ++it;
        }
    }
    map->nt_named = 0;
    map->w32_named = 0;
    for (const auto& kv : map->names) {
        if (kv.first < kWin32kSsnBase) {
            ++map->nt_named;
        } else {
            ++map->w32_named;
        }
    }
}

const std::vector<SsnProbe>& DefaultSsnProbes()
{
    static const std::vector<SsnProbe> probes = {
        {"NtCreateFile", 11},
        {"NtMapViewOfSection", 10},
        {"NtCreateThreadEx", 11},
        {"NtUserCreateWindowEx", 17},
    };
    return probes;
}

std::vector<uint32_t> UnnamedSsns(const SsnMap& map)
{
    std::vector<uint32_t> out;
    for (uint32_t i = 0; i < map.nt_count; ++i) {
        if (map.names.count(i) == 0) out.push_back(i);
    }
    for (uint32_t i = 0; i < map.w32_count; ++i) {
        if (map.names.count(kWin32kSsnBase | i) == 0) out.push_back(kWin32kSsnBase | i);
    }
    return out;
}

std::string FormatSsnList(const std::vector<uint32_t>& ssns, size_t max_shown)
{
    if (ssns.empty()) return "none";
    std::string out;
    char buf[16];
    for (size_t i = 0; i < ssns.size() && i < max_shown; ++i) {
        std::snprintf(buf, sizeof(buf), "0x%x", static_cast<unsigned>(ssns[i]));
        if (i) out += ", ";
        out += buf;
    }
    if (ssns.size() > max_shown) out += ", +" + std::to_string(ssns.size() - max_shown) + " more";
    return out;
}

bool FindStubBytes(const uint8_t* img, size_t len, uint32_t ssn, size_t max_bytes, std::vector<uint8_t>* out)
{
    if (!img || !out || len < 8) return false;
    const size_t take = std::min<size_t>(max_bytes, 16);
    const uint8_t want[8] = {0x4C, 0x8B, 0xD1, 0xB8, static_cast<uint8_t>(ssn), static_cast<uint8_t>(ssn >> 8),
                             static_cast<uint8_t>(ssn >> 16), static_cast<uint8_t>(ssn >> 24)};
    for (size_t i = 0; i + 8 <= len; ++i) {
        if (img[i] != 0x4C) continue;
        if (std::memcmp(img + i, want, sizeof(want)) != 0) continue;
        out->assign(img + i, img + i + std::min(take, len - i));
        return true;
    }
    return false;
}

SsnValidation ValidateSsnMap(const SsnMap& map, const std::vector<SsnProbe>& probes,
                             const std::map<uint32_t, std::string>& required)
{
    SsnValidation v;
    // Every refusal carries the counts and the unnamed list.
    auto fail = [&v](std::string why) {
        v.ok = false;
        v.reason = std::move(why);
        if (!v.summary.empty()) v.reason += " [" + v.summary + "]";
        return v;
    };
    if (map.nt_count == 0 || map.nt_count > kMaxNtSsn) return fail("driver reported no usable nt table");
    if (map.w32_count == 0 || map.w32_count > kMaxW32Index) return fail("driver reported no usable win32k table");

    v.unnamed = UnnamedSsns(map);
    uint32_t nt_unnamed = 0, w32_unnamed = 0;
    for (uint32_t ssn : v.unnamed) {
        if (ssn < kWin32kSsnBase) {
            ++nt_unnamed;
        } else {
            ++w32_unnamed;
        }
    }
    v.nt_coverage = static_cast<double>(map.nt_count - nt_unnamed) / static_cast<double>(map.nt_count);
    v.w32_coverage = static_cast<double>(map.w32_count - w32_unnamed) / static_cast<double>(map.w32_count);
    v.summary = "nt coverage " + std::to_string(map.nt_count - nt_unnamed) + "/" + std::to_string(map.nt_count) +
                ", win32k coverage " + std::to_string(map.w32_count - w32_unnamed) + "/" +
                std::to_string(map.w32_count) + ", unnamed: " + FormatSsnList(v.unnamed);
    char buf[200];
    if (nt_unnamed > kSsnMaxUnnamedNt) {
        std::snprintf(buf, sizeof(buf), "nt coverage %u/%u: %u unnamed SSNs, more than the %u allowed",
                      map.nt_count - nt_unnamed, map.nt_count, nt_unnamed, kSsnMaxUnnamedNt);
        return fail(buf);
    }
    if (w32_unnamed > kSsnMaxUnnamedW32) {
        std::snprintf(buf, sizeof(buf), "win32k coverage %u/%u: %u unnamed SSNs, more than the %u allowed",
                      map.w32_count - w32_unnamed, map.w32_count, w32_unnamed, kSsnMaxUnnamedW32);
        return fail(buf);
    }
    for (uint32_t ssn : v.unnamed) {
        const auto it = required.find(ssn);
        if (it == required.end()) continue;
        std::snprintf(buf, sizeof(buf), "unnamed SSN 0x%x is needed by the session (%s)", static_cast<unsigned>(ssn),
                      it->second.c_str());
        return fail(buf);
    }
    for (const SsnProbe& p : probes) {
        uint32_t ssn = 0;
        bool found = false;
        for (const auto& kv : map.names) {
            if (kv.second == p.name) {
                ssn = kv.first;
                found = true;
                break;
            }
        }
        if (!found) {
            std::snprintf(buf, sizeof(buf), "probe %s is not in the map", p.name);
            return fail(buf);
        }
        const bool w = ssn >= kWin32kSsnBase;
        const std::vector<uint32_t>& arr = w ? map.w32_nargs : map.nt_nargs;
        const uint32_t idx = w ? (ssn - kWin32kSsnBase) : ssn;
        if (idx >= arr.size()) {
            std::snprintf(buf, sizeof(buf), "probe %s has no argument count", p.name);
            return fail(buf);
        }
        if (arr[idx] != p.nargs) {
            std::snprintf(buf, sizeof(buf), "probe %s has %u arguments, expected %u", p.name, arr[idx], p.nargs);
            return fail(buf);
        }
    }
    v.ok = true;
    return v;
}

std::vector<SsnEntry> SsnTableOf(const SsnMap& map)
{
    std::vector<SsnEntry> out;
    auto name_of = [&map](uint32_t ssn) {
        const auto it = map.names.find(ssn);
        return it == map.names.end() ? std::string() : it->second;
    };
    for (uint32_t i = 0; i < map.nt_count; ++i) {
        SsnEntry e;
        e.ssn = i;
        e.name = name_of(i);
        e.nargs = i < map.nt_nargs.size() ? static_cast<uint8_t>(std::min<uint32_t>(map.nt_nargs[i], 255)) : 0;
        out.push_back(e);
    }
    for (uint32_t i = 0; i < map.w32_count; ++i) {
        SsnEntry e;
        e.ssn = kWin32kSsnBase | i;
        e.name = name_of(e.ssn);
        e.nargs = i < map.w32_nargs.size() ? static_cast<uint8_t>(std::min<uint32_t>(map.w32_nargs[i], 255)) : 0;
        out.push_back(e);
    }
    return out;
}

std::string SerializeSsnMapCache(const SsnMap& map)
{
    std::ostringstream os;
    os << "# pry ssnmap v1 build=" << map.build_key << " nt=" << map.nt_count << " w32=" << map.w32_count << "\n";
    for (const auto& kv : map.names) {
        const bool in_nt = kv.first < kWin32kSsnBase && kv.first < map.nt_count;
        const bool in_w32 = kv.first >= kWin32kSsnBase && (kv.first - kWin32kSsnBase) < map.w32_count;
        if (!in_nt && !in_w32) continue;
        char buf[16];
        std::snprintf(buf, sizeof(buf), "0x%04x", static_cast<unsigned>(kv.first));
        os << buf << "\t" << kv.second << "\n";
    }
    return os.str();
}

bool ParseSsnMapCache(std::string_view text, const std::string& expect_build, SsnMap* out, std::string* err)
{
    auto fail = [err](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    const size_t eol = text.find('\n');
    if (eol == std::string_view::npos) return fail("cache has no header");
    const std::string header(text.substr(0, eol));
    const std::string prefix = "# pry ssnmap v1 build=";
    if (header.compare(0, prefix.size(), prefix) != 0) return fail("cache header is not ssnmap v1");
    unsigned nt = 0, w32 = 0;
    char build[64] = {0};
    if (std::sscanf(header.c_str() + prefix.size(), "%63[^ ] nt=%u w32=%u", build, &nt, &w32) != 3) {
        return fail("cache header is damaged");
    }
    if (expect_build != build) return fail("cache is for another build");

    SsnMap map;
    map.build_key = build;
    map.nt_count = nt;
    map.w32_count = w32;
    size_t pos = eol + 1;
    while (pos < text.size()) {
        size_t next = text.find('\n', pos);
        if (next == std::string_view::npos) next = text.size();
        const std::string line(text.substr(pos, next - pos));
        pos = next + 1;
        if (line.empty()) continue;
        const size_t tab = line.find('\t');
        if (tab == std::string::npos || tab + 1 >= line.size() || line.size() - tab - 1 > kMaxExportName) {
            return fail("cache line is damaged");
        }
        unsigned ssn = 0;
        if (std::sscanf(line.c_str(), "0x%x", &ssn) != 1) return fail("cache line has no ssn");
        const std::string name = line.substr(tab + 1);
        for (char c : name) {
            const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
            if (!ok) return fail("cache name has a bad character");
        }
        map.names[ssn] = name;
    }
    *out = std::move(map);
    return true;
}

}  // namespace pry::trace
