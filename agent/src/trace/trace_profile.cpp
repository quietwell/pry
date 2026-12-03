// agent/src/trace/trace_profile.cpp — built-in profiles, JSON codec, validation (M2a).

#include "src/trace/trace_profile.hpp"

#include "src/trace/trace_match.hpp"
#include "src/trace/trace_ops.hpp"

#include <cstdio>
#include <cstdlib>
#include <utility>

namespace pry::trace {

namespace {

// ---------------------------------------------------------------- built-ins ----

ProfileRule Rule(RuleAction action, std::string cls, std::vector<std::string> ops,
                 std::string path_glob, std::string result, std::string reason,
                 uint32_t flags_any = 0)
{
    ProfileRule r;
    r.action = action;
    r.cls = std::move(cls);
    r.ops = std::move(ops);
    r.path_glob = std::move(path_glob);
    r.result = std::move(result);
    r.reason = std::move(reason);
    r.flags_any = flags_any;
    return r;
}

// Deletions and renames are set_information rows carrying the flag bit (M5, dec/dec_file.cpp).
ProfileRule FileDisposeRule(RuleAction action, std::string reason)
{
    return Rule(action, "file", {"set_information"}, "", "", std::move(reason), kRecFileDispose | kRecFileRename);
}

std::vector<TraceProfile> BuildBuiltins()
{
    constexpr auto kInc = RuleAction::kInclude;
    constexpr auto kExc = RuleAction::kExclude;
    constexpr auto kCol = RuleAction::kCollapse;
    std::vector<TraceProfile> out;

    {
        // Everything stored, nothing folded.
        TraceProfile p;
        p.name = "full";
        out.push_back(p);
    }
    {
        // Default for interactive use. Protective includes come first: failures, process,
        // thread, image and meta rows, file creates and writes, deletes and renames, registry
        // writes, and suspicious handles. Only the noise below is folded or hidden.
        TraceProfile p;
        p.name = "overview";
        p.collapse_window_ms = 1000;
        p.rules = {
            Rule(kInc, "", {}, "", "failure", ""),                       // failures are never hidden
            Rule(kInc, "proc", {}, "", "", ""),
            Rule(kInc, "thread", {}, "", "", ""),
            Rule(kInc, "image", {}, "", "", ""),
            Rule(kInc, "meta", {}, "", "", ""),
            Rule(kInc, "file", {"create", "write"}, "", "", ""),
            FileDisposeRule(kInc, ""),                                   // deletes and renames
            Rule(kInc, "reg", {"create_key", "set_value", "delete_value", "delete_key", "rename_key",
                               "load_key", "save_key"}, "", "", ""),     // registry writes
            Rule(kInc, "handle", {}, "", "", "", kRecAccessSuspicious),  // suspicious handles
            Rule(kInc, "object", {}, "", "", ""),                        // schema only today: keep all
            Rule(kInc, "syscall", {}, "", "failure", ""),                // M7: failed syscalls are never hidden
            Rule(kInc, "syscall", {}, "", "", "", kRecSyscallToctou),    // M7: unresolved handles or buffers
            Rule(kExc, "syscall", {}, "", "", "syscall-noise"),          // M7: other syscall rows (see syscall_counts_top)
            Rule(kExc, "handle", {}, "", "", "handle-benign"),           // ordinary handle opens
            Rule(kExc, "reg", {"open_key", "query_value", "query_key", "enum_key", "enum_value"}, "", "",
                 "benign-query"),
            Rule(kExc, "file", {"query_information", "dir_control"}, "", "", "benign-query"),
            Rule(kExc, "file", {"read"}, "*.nls", "", "loader-noise"),
            Rule(kExc, "file", {"read"}, "*.mui", "", "loader-noise"),
            Rule(kCol, "file", {"read"}, "", "success", "repeat-read"),
        };
        out.push_back(p);
    }
    {
        // Autostart locations: Run/RunOnce/RunServices, Winlogon, service keys, IFEO, AppInit_DLLs
        // (a value of the Windows key, so the key path is what matches), scheduled-task trees and
        // startup folders, plus new processes as context.
        TraceProfile p;
        p.name = "persistence";
        const std::vector<std::string> regOps = {"create_key", "set_value", "delete_value", "delete_key",
                                                 "rename_key"};
        const std::vector<std::string> fileOps = {"create", "write", "set_information"};
        p.rules = {
            Rule(kInc, "proc", {"create"}, "", "", ""),
            Rule(kInc, "reg", regOps, "*\\CurrentVersion\\Run*", "", ""),
            Rule(kInc, "reg", regOps, "*\\Winlogon\\*", "", ""),
            Rule(kInc, "reg", regOps, "*\\Services\\*", "", ""),
            Rule(kInc, "reg", regOps, "*\\Image File Execution Options\\*", "", ""),
            Rule(kInc, "reg", regOps, "*\\Windows NT\\CurrentVersion\\Windows", "", ""),   // AppInit_DLLs
            Rule(kInc, "reg", regOps, "*\\Schedule\\TaskCache\\*", "", ""),
            Rule(kInc, "file", fileOps, "*\\Startup\\*", "", ""),
            Rule(kInc, "file", fileOps, "*\\System32\\Tasks\\*", "", ""),
            Rule(kInc, "file", fileOps, "*\\System32\\drivers\\*", "", ""),
            Rule(kExc, "", {}, "", "", "not-persistence"),
        };
        out.push_back(p);
    }
    {
        // Remote thread creation, cross-process handles with injection-grade access, and image
        // loads from user-writable directories. Process creation stays as context.
        TraceProfile p;
        p.name = "injection";
        p.rules = {
            Rule(kInc, "thread", {"create"}, "", "", "", kRecRemote),
            Rule(kInc, "handle", {}, "", "", "", kRecAccessSuspicious),
            // M7: memory, process, thread, section and handle-duplication syscalls by name (a syscall row
            // carries its name in path). Only the rows the session stored reach the profile.
            Rule(kInc, "syscall", {}, "NtAllocateVirtualMemory*", "", ""),
            Rule(kInc, "syscall", {}, "NtProtectVirtualMemory", "", ""),
            Rule(kInc, "syscall", {}, "NtWriteVirtualMemory", "", ""),
            Rule(kInc, "syscall", {}, "NtReadVirtualMemory", "", ""),
            Rule(kInc, "syscall", {}, "NtFreeVirtualMemory", "", ""),
            Rule(kInc, "syscall", {}, "NtQueryVirtualMemory", "", ""),
            Rule(kInc, "syscall", {}, "NtMapViewOfSection*", "", ""),
            Rule(kInc, "syscall", {}, "NtUnmapViewOfSection*", "", ""),
            Rule(kInc, "syscall", {}, "NtCreateSection*", "", ""),
            Rule(kInc, "syscall", {}, "NtOpenSection", "", ""),
            Rule(kInc, "syscall", {}, "NtCreateThread*", "", ""),
            Rule(kInc, "syscall", {}, "NtQueueApcThread*", "", ""),
            Rule(kInc, "syscall", {}, "NtSetContextThread", "", ""),
            Rule(kInc, "syscall", {}, "NtGetContextThread", "", ""),
            Rule(kInc, "syscall", {}, "NtSuspendThread", "", ""),
            Rule(kInc, "syscall", {}, "NtResumeThread", "", ""),
            Rule(kInc, "syscall", {}, "NtOpenThread", "", ""),
            Rule(kInc, "syscall", {}, "NtCreateProcess*", "", ""),
            Rule(kInc, "syscall", {}, "NtOpenProcess", "", ""),
            Rule(kInc, "syscall", {}, "NtTerminateProcess", "", ""),
            Rule(kInc, "syscall", {}, "NtDuplicateObject", "", ""),
            Rule(kInc, "image", {"load"}, "*\\AppData\\*", "", ""),
            Rule(kInc, "image", {"load"}, "*\\Users\\Public\\*", "", ""),
            Rule(kInc, "image", {"load"}, "*\\ProgramData\\*", "", ""),
            Rule(kInc, "image", {"load"}, "*\\Temp\\*", "", ""),
            Rule(kInc, "image", {"load"}, "*\\Downloads\\*", "", ""),
            Rule(kInc, "proc", {"create"}, "", "", ""),
            Rule(kExc, "", {}, "", "", "not-injection"),
        };
        out.push_back(p);
    }
    {
        // Mass modification: failed file operations, folded rewrites of one file, creates,
        // renames and deletes (each a visible row), and process spawns.
        TraceProfile p;
        p.name = "ransomware";
        p.collapse_window_ms = 1000;
        p.rules = {
            Rule(kInc, "file", {}, "", "failure", ""),
            Rule(kCol, "file", {"write"}, "", "success", "repeat-write"),
            Rule(kInc, "file", {"create"}, "", "", ""),
            FileDisposeRule(kInc, ""),
            Rule(kInc, "proc", {"create"}, "", "", ""),
            Rule(kExc, "", {}, "", "", "not-ransomware"),
        };
        out.push_back(p);
    }

    for (auto& p : out) {
        p.builtin = true;
        std::string err;
        // Built-in definitions are constants; validation only normalises them.
        ValidateProfile(&p, &err);
    }
    return out;
}

const std::vector<TraceProfile>& Builtins()
{
    static const std::vector<TraceProfile> builtins = BuildBuiltins();
    return builtins;
}

// ------------------------------------------------------------------- JSON ----

struct JsonValue {
    enum class Type { kNull, kBool, kNumber, kString, kArray, kObject };
    Type type = Type::kNull;
    bool b = false;
    int64_t n = 0;
    std::string s;
    std::vector<JsonValue> arr;
    std::vector<std::string> keys;     // object keys, parallel to `vals`
    std::vector<JsonValue> vals;
};

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : text_(text) {}

    bool Parse(JsonValue* out, std::string* err)
    {
        SkipWs();
        if (!ParseValue(out, 0, err)) return false;
        SkipWs();
        if (pos_ != text_.size()) return Fail(err, "trailing characters after JSON value");
        return true;
    }

private:
    static constexpr int kMaxDepth = 8;

    bool Fail(std::string* err, const char* what)
    {
        if (err) *err = std::string("profile json: ") + what;
        return false;
    }

    void SkipWs()
    {
        while (pos_ < text_.size() && (text_[pos_] == ' ' || text_[pos_] == '\t' ||
                                       text_[pos_] == '\r' || text_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool Consume(char c)
    {
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool ParseValue(JsonValue* out, int depth, std::string* err)
    {
        if (depth > kMaxDepth) return Fail(err, "nesting too deep");
        SkipWs();
        if (pos_ >= text_.size()) return Fail(err, "unexpected end of input");
        const char c = text_[pos_];
        if (c == '{') return ParseObject(out, depth, err);
        if (c == '[') return ParseArray(out, depth, err);
        if (c == '"') {
            out->type = JsonValue::Type::kString;
            return ParseString(&out->s, err);
        }
        if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber(out, err);
        if (text_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out->type = JsonValue::Type::kBool;
            out->b = true;
            return true;
        }
        if (text_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out->type = JsonValue::Type::kBool;
            out->b = false;
            return true;
        }
        if (text_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out->type = JsonValue::Type::kNull;
            return true;
        }
        return Fail(err, "unexpected token");
    }

    bool ParseObject(JsonValue* out, int depth, std::string* err)
    {
        out->type = JsonValue::Type::kObject;
        ++pos_;  // '{'
        SkipWs();
        if (Consume('}')) return true;
        for (;;) {
            SkipWs();
            if (pos_ >= text_.size() || text_[pos_] != '"') return Fail(err, "expected object key");
            std::string key;
            if (!ParseString(&key, err)) return false;
            SkipWs();
            if (!Consume(':')) return Fail(err, "expected ':'");
            JsonValue v;
            if (!ParseValue(&v, depth + 1, err)) return false;
            out->keys.push_back(std::move(key));
            out->vals.push_back(std::move(v));
            SkipWs();
            if (Consume(',')) continue;
            if (Consume('}')) return true;
            return Fail(err, "expected ',' or '}'");
        }
    }

    bool ParseArray(JsonValue* out, int depth, std::string* err)
    {
        out->type = JsonValue::Type::kArray;
        ++pos_;  // '['
        SkipWs();
        if (Consume(']')) return true;
        for (;;) {
            JsonValue v;
            if (!ParseValue(&v, depth + 1, err)) return false;
            out->arr.push_back(std::move(v));
            SkipWs();
            if (Consume(',')) continue;
            if (Consume(']')) return true;
            return Fail(err, "expected ',' or ']'");
        }
    }

    bool ParseNumber(JsonValue* out, std::string* err)
    {
        out->type = JsonValue::Type::kNumber;
        bool neg = false;
        if (text_[pos_] == '-') {
            neg = true;
            ++pos_;
        }
        if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
            return Fail(err, "bad number");
        }
        int64_t v = 0;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            if (v > (int64_t{1} << 53)) return Fail(err, "number too large");
            v = v * 10 + (text_[pos_] - '0');
            ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
            return Fail(err, "fractional numbers are not allowed");
        }
        out->n = neg ? -v : v;
        return true;
    }

    static void AppendUtf8(std::string* s, uint32_t cp)
    {
        if (cp < 0x80) {
            s->push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            s->push_back(static_cast<char>(0xC0 | (cp >> 6)));
            s->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            s->push_back(static_cast<char>(0xE0 | (cp >> 12)));
            s->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            s->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseString(std::string* out, std::string* err)
    {
        ++pos_;  // opening quote
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) return Fail(err, "control character in string");
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (pos_ >= text_.size()) break;
            const char e = text_[pos_++];
            switch (e) {
            case '"': out->push_back('"'); break;
            case '\\': out->push_back('\\'); break;
            case '/': out->push_back('/'); break;
            case 'b': out->push_back('\b'); break;
            case 'f': out->push_back('\f'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            case 'u': {
                if (pos_ + 4 > text_.size()) return Fail(err, "bad \\u escape");
                uint32_t cp = 0;
                for (int i = 0; i < 4; ++i) {
                    const char h = text_[pos_++];
                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                    else return Fail(err, "bad \\u escape");
                }
                if (cp >= 0xD800 && cp <= 0xDFFF) return Fail(err, "surrogate escapes are not allowed");
                AppendUtf8(out, cp);
                break;
            }
            default:
                return Fail(err, "bad escape");
            }
        }
        return Fail(err, "unterminated string");
    }

    std::string_view text_;
    size_t pos_ = 0;
};

void AppendJsonString(std::string* out, std::string_view s)
{
    out->push_back('"');
    for (char c : s) {
        switch (c) {
        case '"': out->append("\\\""); break;
        case '\\': out->append("\\\\"); break;
        case '\n': out->append("\\n"); break;
        case '\r': out->append("\\r"); break;
        case '\t': out->append("\\t"); break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
                out->append(buf);
            } else {
                out->push_back(c);
            }
        }
    }
    out->push_back('"');
}

const JsonValue* Member(const JsonValue& obj, std::string_view key)
{
    for (size_t i = 0; i < obj.keys.size(); ++i) {
        if (obj.keys[i] == key) return &obj.vals[i];
    }
    return nullptr;
}

bool ReadString(const JsonValue* v, std::string* out, std::string* err, const char* what)
{
    if (!v) return true;
    if (v->type != JsonValue::Type::kString) {
        if (err) *err = std::string("profile json: ") + what + " must be a string";
        return false;
    }
    *out = v->s;
    return true;
}

bool ReadStringList(const JsonValue* v, std::vector<std::string>* out, std::string* err, const char* what)
{
    if (!v) return true;
    if (v->type != JsonValue::Type::kArray) {
        if (err) *err = std::string("profile json: ") + what + " must be an array";
        return false;
    }
    for (const auto& item : v->arr) {
        if (item.type != JsonValue::Type::kString) {
            if (err) *err = std::string("profile json: ") + what + " must contain strings";
            return false;
        }
        out->push_back(item.s);
    }
    return true;
}

bool IsDedupeKey(std::string_view k)
{
    static const char* const kKeys[] = {"proc", "pid", "tid", "cls", "op", "path", "status", "flags"};
    for (const char* name : kKeys) {
        if (EqualsCI(name, k)) return true;
    }
    return false;
}

}  // namespace

const TraceProfile* FindBuiltinProfile(std::string_view name)
{
    for (const auto& p : Builtins()) {
        if (EqualsCI(p.name, name)) return &p;
    }
    return nullptr;
}

const std::vector<std::string>& BuiltinProfileNames()
{
    static const std::vector<std::string> names = [] {
        std::vector<std::string> out;
        for (const auto& p : Builtins()) out.push_back(p.name);
        return out;
    }();
    return names;
}

bool ValidateProfile(TraceProfile* profile, std::string* err)
{
    auto fail = [&](const std::string& msg) {
        if (err) *err = "profile '" + profile->name + "': " + msg;
        return false;
    };

    if (profile->rules.size() > 64) return fail("more than 64 rules");
    if (profile->collapse_window_ms > 3600000u) return fail("collapse_window_ms above 3600000");
    if (profile->dedupe_keys.size() > 8) return fail("more than 8 dedupe_keys");
    for (const auto& k : profile->dedupe_keys) {
        if (!IsDedupeKey(k)) return fail("unknown dedupe key '" + k + "'");
    }

    for (auto& rule : profile->rules) {
        if (rule.path_glob.size() > 512) return fail("path_glob longer than 512 bytes");
        if (rule.reason.size() > 64) return fail("reason longer than 64 bytes");

        if (!rule.cls.empty()) {
            const auto cls = ClassFromName(rule.cls);
            if (!cls) return fail("unknown class '" + rule.cls + "'");
            rule.cls = std::string(ClassName(*cls));
        }
        for (auto& op : rule.ops) {
            if (!rule.cls.empty()) {
                const auto cls = ClassFromName(rule.cls);
                const auto code = OpFromName(*cls, op);
                if (!code) return fail("op '" + op + "' is not valid for class '" + rule.cls + "'");
                op = OpName(*cls, *code);
            } else {
                bool any = false;
                for (uint16_t c = 1; c <= 9 && !any; ++c) {
                    any = OpFromName(c, op).has_value();
                }
                if (!any) return fail("op '" + op + "' is not a known op of any class");
            }
        }

        if (!rule.result.empty() && !EqualsCI(rule.result, "success") &&
            !EqualsCI(rule.result, "failure") && !StatusFromName(rule.result)) {
            return fail("unknown result '" + rule.result + "'");
        }
        if (rule.result.empty() == false) {
            if (EqualsCI(rule.result, "success")) rule.result = "success";
            else if (EqualsCI(rule.result, "failure")) rule.result = "failure";
        }

        if (rule.reason.empty() && rule.action == RuleAction::kExclude) rule.reason = "excluded";
        if (rule.reason.empty() && rule.action == RuleAction::kCollapse) rule.reason = "collapsed";
    }
    return true;
}

bool ParseProfileJson(std::string_view json, TraceProfile* out, std::string* err)
{
    if (json.size() > 65536) {
        if (err) *err = "profile json: larger than 64 KiB";
        return false;
    }
    JsonValue root;
    JsonParser parser(json);
    if (!parser.Parse(&root, err)) return false;
    if (root.type != JsonValue::Type::kObject) {
        if (err) *err = "profile json: top level must be an object";
        return false;
    }

    static const char* const kTopKeys[] = {"name", "builtin", "collapse_window_ms", "dedupe_keys", "rules"};
    for (const auto& k : root.keys) {
        bool known = false;
        for (const char* allowed : kTopKeys) known = known || (k == allowed);
        if (!known) {
            if (err) *err = "profile json: unknown key '" + k + "'";
            return false;
        }
    }

    TraceProfile p;
    if (!ReadString(Member(root, "name"), &p.name, err, "name")) return false;
    if (const JsonValue* w = Member(root, "collapse_window_ms")) {
        if (w->type != JsonValue::Type::kNumber || w->n < 0) {
            if (err) *err = "profile json: collapse_window_ms must be a non-negative integer";
            return false;
        }
        p.collapse_window_ms = static_cast<uint32_t>(w->n);
    }
    if (!ReadStringList(Member(root, "dedupe_keys"), &p.dedupe_keys, err, "dedupe_keys")) return false;

    if (const JsonValue* rules = Member(root, "rules")) {
        if (rules->type != JsonValue::Type::kArray) {
            if (err) *err = "profile json: rules must be an array";
            return false;
        }
        static const char* const kRuleKeys[] = {"action", "cls", "ops", "path_glob", "result",
                                                 "reason", "flags_any"};
        for (const auto& rv : rules->arr) {
            if (rv.type != JsonValue::Type::kObject) {
                if (err) *err = "profile json: each rule must be an object";
                return false;
            }
            for (const auto& k : rv.keys) {
                bool known = false;
                for (const char* allowed : kRuleKeys) known = known || (k == allowed);
                if (!known) {
                    if (err) *err = "profile json: unknown rule key '" + k + "'";
                    return false;
                }
            }
            ProfileRule r;
            std::string action;
            if (!ReadString(Member(rv, "action"), &action, err, "action")) return false;
            if (EqualsCI(action, "include")) r.action = RuleAction::kInclude;
            else if (EqualsCI(action, "exclude")) r.action = RuleAction::kExclude;
            else if (EqualsCI(action, "collapse")) r.action = RuleAction::kCollapse;
            else {
                if (err) *err = "profile json: action must be include, exclude or collapse";
                return false;
            }
            if (!ReadString(Member(rv, "cls"), &r.cls, err, "cls")) return false;
            if (!ReadStringList(Member(rv, "ops"), &r.ops, err, "ops")) return false;
            if (!ReadString(Member(rv, "path_glob"), &r.path_glob, err, "path_glob")) return false;
            if (!ReadString(Member(rv, "result"), &r.result, err, "result")) return false;
            if (!ReadString(Member(rv, "reason"), &r.reason, err, "reason")) return false;
            if (const JsonValue* f = Member(rv, "flags_any")) {
                if (f->type != JsonValue::Type::kNumber || f->n < 0 || f->n > 0xFFFFFFFFLL) {
                    if (err) *err = "profile json: flags_any must be a 32-bit unsigned integer";
                    return false;
                }
                r.flags_any = static_cast<uint32_t>(f->n);
            }
            p.rules.push_back(std::move(r));
        }
    }

    *out = std::move(p);
    return true;
}

std::string ProfileToJson(const TraceProfile& profile)
{
    std::string out = "{\"name\":";
    AppendJsonString(&out, profile.name);
    out += ",\"collapse_window_ms\":" + std::to_string(profile.collapse_window_ms);
    out += ",\"dedupe_keys\":[";
    for (size_t i = 0; i < profile.dedupe_keys.size(); ++i) {
        if (i) out.push_back(',');
        AppendJsonString(&out, profile.dedupe_keys[i]);
    }
    out += "],\"rules\":[";
    for (size_t i = 0; i < profile.rules.size(); ++i) {
        const auto& r = profile.rules[i];
        if (i) out.push_back(',');
        const char* action = r.action == RuleAction::kExclude   ? "exclude"
                             : r.action == RuleAction::kCollapse ? "collapse"
                                                                 : "include";
        out += "{\"action\":\"";
        out += action;
        out += "\",\"cls\":";
        AppendJsonString(&out, r.cls);
        out += ",\"ops\":[";
        for (size_t j = 0; j < r.ops.size(); ++j) {
            if (j) out.push_back(',');
            AppendJsonString(&out, r.ops[j]);
        }
        out += "],\"path_glob\":";
        AppendJsonString(&out, r.path_glob);
        out += ",\"result\":";
        AppendJsonString(&out, r.result);
        out += ",\"reason\":";
        AppendJsonString(&out, r.reason);
        out += ",\"flags_any\":" + std::to_string(r.flags_any) + "}";
    }
    out += "]}";
    return out;
}

bool ValidProfileName(std::string_view name, std::string* err)
{
    if (name.empty() || name.size() > 64) {
        if (err) *err = "profile name must be 1..64 characters";
        return false;
    }
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == '_' || c == '.' || c == '-';
        if (!ok) {
            if (err) *err = "profile name may contain only letters, digits, '_', '.' and '-'";
            return false;
        }
    }
    if (FindBuiltinProfile(name)) {
        if (err) *err = "profile name is reserved for a built-in profile";
        return false;
    }
    return true;
}

}  // namespace pry::trace
