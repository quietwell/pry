#include "forwarder.hpp"

#include <cstring>
#include <vector>

namespace prymap {
namespace {

bool Fail(std::string* err, const std::string& what)
{
    if (err) {
        *err = what;
    }
    return false;
}

bool IsModuleNameChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

bool IsFunctionChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '@' || c == '$' ||
           c == '?';
}

bool EqualsNoCase(const char* a, size_t alen, const char* b)
{
    size_t blen = strlen(b);
    if (alen != blen) {
        return false;
    }
    for (size_t i = 0; i < alen; i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') {
            x = (char)(x - 'A' + 'a');
        }
        if (y >= 'A' && y <= 'Z') {
            y = (char)(y - 'A' + 'a');
        }
        if (x != y) {
            return false;
        }
    }
    return true;
}

// The explicit bounded set of suffixes conventional forwarder spelling
// may omit: ".dll" is the primary case (HAL.dll), ".exe" (ntoskrnl.exe)
// and ".sys" (drivers) are the only others. Nothing else is ever tried.
const char* const kModuleSuffixes[] = {".dll", ".exe", ".sys"};

bool HasKnownModuleSuffix(const std::string& module)
{
    for (const char* suf : kModuleSuffixes) {
        size_t n = strlen(suf);
        if (module.size() > n &&
            EqualsNoCase(module.c_str() + module.size() - n, n, suf)) {
            return true;
        }
    }
    return false;
}

// Candidate spellings for an exact module-list lookup: the token as
// encoded first, then - only when it carries no known extension - the
// bounded suffix set. A token with another extension is refused at parse
// time, so no spelling outside this set is ever looked up.
std::vector<std::string> ModuleCandidates(const std::string& module)
{
    std::vector<std::string> out;
    out.push_back(module);
    if (HasKnownModuleSuffix(module)) {
        return out;
    }
    for (const char* suf : kModuleSuffixes) {
        out.push_back(module + suf);
    }
    return out;
}

// module = NAME | NAME "." EXT (EXT in the bounded suffix set).
bool ValidModuleName(const std::string& module)
{
    if (module.empty() || module.size() > kMaxForwarderModuleBytes) {
        return false;
    }
    size_t dots = 0;
    for (char c : module) {
        if (c == '.') {
            dots++;
        }
    }
    if (dots == 0) {
        for (char c : module) {
            if (!IsModuleNameChar(c)) {
                return false;
            }
        }
        return true;
    }
    if (dots != 1) {
        return false; // "HAL.dll.Fn" is not a module spelling
    }
    size_t dot = module.find('.');
    std::string base = module.substr(0, dot);
    std::string ext = module.substr(dot + 1);
    if (base.empty()) {
        return false;
    }
    for (char c : base) {
        if (!IsModuleNameChar(c)) {
            return false;
        }
    }
    for (const char* suf : kModuleSuffixes) {
        if (EqualsNoCase(ext.c_str(), ext.size(), suf + 1)) {
            return true;
        }
    }
    return false;
}

// Wrap a failure reason with the forwarding path once at least one hop
// has been followed; with no hop the underlying error stands alone.
std::string WithChain(const std::string& reason, const std::string& path, int hops)
{
    if (hops == 0) {
        return reason;
    }
    return reason + " (forwarding chain: " + path + ")";
}

} // namespace

bool ParseForwarderString(const char* bytes, size_t len, ForwarderTarget* out,
                          std::string* err)
{
    if (!bytes || !out) {
        return Fail(err, "bad argument");
    }
    size_t n = 0;
    while (n < len && bytes[n] != '\0') {
        n++;
    }
    if (n == len) {
        return Fail(err, "unterminated forwarder string (no terminator within "
                         "the read bound)");
    }
    if (n == 0) {
        return Fail(err, "malformed forwarder string (empty)");
    }
    std::string s(bytes, n);
    // The separator is the LAST '.', so already-qualified module spellings
    // ("HAL.dll.Fn") keep their extension in the module half.
    size_t sep = s.rfind('.');
    if (sep == std::string::npos) {
        return Fail(err, "malformed forwarder string (no module/function "
                         "separator): " + s);
    }
    std::string module = s.substr(0, sep);
    std::string function = s.substr(sep + 1);
    if (module.empty()) {
        return Fail(err, "malformed forwarder string (empty module name): " + s);
    }
    if (function.empty()) {
        return Fail(err, "malformed forwarder string (empty function name): " + s);
    }
    if (function[0] == '#') {
        return Fail(err, "ordinal forwarder refused (named targets only): " + s);
    }
    if (!ValidModuleName(module)) {
        return Fail(err, "malformed forwarder module name: " + s);
    }
    if (function.size() > kMaxForwarderFunctionBytes) {
        return Fail(err, "malformed forwarder function name (too long): " + s);
    }
    for (char c : function) {
        if (!IsFunctionChar(c)) {
            return Fail(err, "malformed forwarder function name: " + s);
        }
    }
    out->module = module;
    out->function = function;
    return true;
}

bool ResolveExportChain(uint64_t modBase, const char* funcName,
                        const ModuleLookup& moduleLookup,
                        const RawExportLookup& rawLookup,
                        uint64_t* out, std::string* err)
{
    if (!modBase || !funcName || !funcName[0] || !out || !moduleLookup ||
        !rawLookup) {
        return Fail(err, "bad argument");
    }
    struct Step {
        uint64_t base;
        std::string func;
    };
    std::vector<Step> visited;
    std::string path = funcName; // the forwarding path, for error chains
    std::string func = funcName;
    uint64_t base = modBase;
    int hops = 0;
    for (;;) {
        // A repeated (module, function) step means the chain loops; the
        // path already ends at the repeated spec.
        for (const Step& v : visited) {
            if (v.base == base && v.func == func) {
                return Fail(err, "export forwarding cycle (forwarding chain: " +
                                     path + ")");
            }
        }
        visited.push_back({base, func});

        RawExport raw;
        std::string inner;
        if (!rawLookup(base, func.c_str(), &raw, &inner)) {
            return Fail(err, WithChain(inner.empty() ? "export lookup failed"
                                                     : inner,
                                       path, hops));
        }
        if (raw.forwarder.empty()) {
            if (raw.va == 0) {
                return Fail(err, "export resolver returned a null address");
            }
            *out = raw.va;
            return true;
        }

        // Forwarded: follow ONLY the exact named target it encodes.
        if (hops >= kMaxForwardDepth) {
            return Fail(err, "forwarding depth limit (" +
                                 std::to_string(kMaxForwardDepth) +
                                 " hops) exceeded (forwarding chain: " + path +
                                 ")");
        }
        ForwarderTarget target;
        if (!ParseForwarderString(raw.forwarder.data(), raw.forwarder.size(),
                                  &target, &inner)) {
            return Fail(err, WithChain(inner, path, hops));
        }
        hops++;
        path += " -> " + target.module + "!" + target.function;

        // Exact module-list lookup over the conventional spellings of the
        // encoded module token; no other module is ever considered.
        bool found = false;
        std::string firstErr;
        uint64_t nextBase = 0;
        std::vector<std::string> candidates = ModuleCandidates(target.module);
        for (size_t i = 0; i < candidates.size(); i++) {
            std::string modErr;
            if (moduleLookup(candidates[i].c_str(), &nextBase, &modErr)) {
                found = true;
                break;
            }
            if (i == 0) {
                firstErr = modErr; // names the encoded token
            }
        }
        if (!found) {
            return Fail(err, WithChain(firstErr.empty()
                                           ? "kernel module not loaded: " +
                                                 target.module
                                           : firstErr,
                                       path, hops));
        }
        base = nextBase;
        func = target.function;
    }
}

} // namespace prymap
