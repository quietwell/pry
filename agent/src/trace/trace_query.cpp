// agent/src/trace/trace_query.cpp — proc_trace query engine (M2a). See trace_query.hpp.

#include "src/trace/trace_query.hpp"

#include "src/trace/trace_match.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_profile.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace pry::trace {

namespace {

// ------------------------------------------------------------ projection ----

enum : uint32_t {
    kFId = 1u << 0,
    kFTime = 1u << 1,
    kFPid = 1u << 2,
    kFTid = 1u << 3,
    kFProcCt = 1u << 4,
    kFCls = 1u << 5,
    kFOp = 1u << 6,
    kFStatus = 1u << 7,
    kFResult = 1u << 8,
    kFPath = 1u << 9,
    kFPath2 = 1u << 10,
    kFDetail = 1u << 11,
    kFFlags = 1u << 12,
    kFRepeat = 1u << 13,
    kFLastTime = 1u << 14,
    kFLastSeq = 1u << 15,
    kFHasPayload = 1u << 16,
    kFPayloadLen = 1u << 17,
    kFPreview = 1u << 18,
    kFStack = 1u << 19,
};
constexpr uint32_t kFieldsDefault = kFId | kFTime | kFPid | kFTid | kFCls | kFOp | kFResult | kFPath |
                                    kFRepeat | kFLastTime | kFLastSeq;
constexpr uint32_t kFieldsAll = (1u << 20) - 1;

bool ParseFields(const std::vector<std::string>& names, uint32_t* out, std::string* err)
{
    if (names.empty()) {
        *out = kFieldsDefault;
        return true;
    }
    struct FieldName {
        std::string_view name;
        uint32_t bit;
    };
    static const FieldName kNames[] = {
        {"id", kFId},           {"time", kFTime},          {"t", kFTime},
        {"pid", kFPid},         {"tid", kFTid},            {"proc_create_time", kFProcCt},
        {"cls", kFCls},         {"op", kFOp},              {"status", kFStatus},
        {"result", kFResult},   {"res", kFResult},         {"path", kFPath},
        {"path2", kFPath2},     {"detail_json", kFDetail}, {"detail", kFDetail},
        {"flags", kFFlags},     {"repeat", kFRepeat},      {"last_time", kFLastTime},
        {"last_t", kFLastTime}, {"last_seq", kFLastSeq},   {"has_payload", kFHasPayload},
        {"payload_len", kFPayloadLen}, {"preview", kFPreview}, {"stack", kFStack},
    };
    uint32_t mask = 0;
    for (const auto& n : names) {
        if (EqualsCI(n, "all")) {
            mask = kFieldsAll;
            continue;
        }
        bool found = false;
        for (const auto& f : kNames) {
            if (EqualsCI(n, f.name)) {
                mask |= f.bit;
                found = true;
                break;
            }
        }
        if (!found) {
            *err = "unknown field '" + n + "'";
            return false;
        }
    }
    *out = mask;
    return true;
}

void ApplyProjection(TraceRow* r, uint32_t m)
{
    if (!(m & kFId)) r->id = 0;
    if (!(m & kFTime)) r->time_100ns = 0;
    if (!(m & kFPid)) r->pid = 0;
    if (!(m & kFTid)) r->tid = 0;
    if (!(m & kFProcCt)) r->proc_create_time = 0;
    if (!(m & kFCls)) r->cls.clear();
    if (!(m & kFOp)) r->op.clear();
    if (!(m & kFStatus)) r->status = 0;
    if (!(m & kFResult)) r->result.clear();
    if (!(m & kFPath)) r->path.clear();
    if (!(m & kFPath2)) r->path2.clear();
    if (!(m & kFDetail)) r->detail_json.clear();
    if (!(m & kFFlags)) r->flags = 0;
    if (!(m & kFRepeat)) r->repeat = 1;
    if (!(m & kFLastTime)) r->last_time_100ns = 0;
    if (!(m & kFLastSeq)) r->last_seq = 0;
    if (!(m & kFHasPayload)) r->has_payload = false;
    if (!(m & kFPayloadLen)) r->payload_len = 0;
    if (!(m & kFPreview)) r->preview.clear();
    if (!(m & kFStack)) r->stack.clear();
}

// ------------------------------------------------------------ SQL building ----

struct SqlBind {
    bool is_text = false;
    int64_t i = 0;
    std::string s;
};

SqlBind BindInt(int64_t v)
{
    SqlBind b;
    b.i = v;
    return b;
}

SqlBind BindText(std::string v)
{
    SqlBind b;
    b.is_text = true;
    b.s = std::move(v);
    return b;
}

// Binds `binds` starting at parameter index `first`; returns the next free index.
int BindSeq(sqlite3_stmt* st, int first, const std::vector<SqlBind>& binds)
{
    int idx = first;
    for (const auto& b : binds) {
        if (b.is_text) {
            sqlite3_bind_text(st, idx, b.s.data(), static_cast<int>(b.s.size()), SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_int64(st, idx, b.i);
        }
        ++idx;
    }
    return idx;
}

// AND-combined clauses. Each clause is fixed SQL with '?' placeholders; user values
// only ever travel in `binds`, in placeholder order.
class Where {
public:
    void Clause(std::string sql, std::vector<SqlBind> binds)
    {
        clauses_.push_back(std::move(sql));
        for (auto& b : binds) binds_.push_back(std::move(b));
    }

    std::string Sql() const
    {
        if (clauses_.empty()) return "1";
        std::string out;
        for (size_t i = 0; i < clauses_.size(); ++i) {
            if (i) out += " AND ";
            out += "(" + clauses_[i] + ")";
        }
        return out;
    }

    const std::vector<SqlBind>& binds() const { return binds_; }

private:
    std::vector<std::string> clauses_;
    std::vector<SqlBind> binds_;
};

bool BuildWhere(const TraceFilter& f, Where* w, std::string* err)
{
    std::vector<uint16_t> cls_codes;
    for (const auto& name : f.classes) {
        const auto c = ClassFromName(name);
        if (!c) {
            *err = "unknown class '" + name + "'";
            return false;
        }
        cls_codes.push_back(*c);
    }
    if (!cls_codes.empty()) {
        std::string sql = "e.cls IN (";
        std::vector<SqlBind> b;
        for (size_t i = 0; i < cls_codes.size(); ++i) {
            if (i) sql += ",";
            sql += "?";
            b.push_back(BindInt(cls_codes[i]));
        }
        sql += ")";
        w->Clause(sql, b);
    }

    if (!f.ops.empty()) {
        std::vector<uint16_t> classes = cls_codes;
        if (classes.empty()) {
            for (uint16_t c = 1; c <= 9; ++c) classes.push_back(c);
        }
        std::vector<std::pair<uint16_t, uint16_t>> pairs;
        for (const auto& name : f.ops) {
            bool any = false;
            for (uint16_t c : classes) {
                if (const auto op = OpFromName(c, name)) {
                    pairs.emplace_back(c, *op);
                    any = true;
                }
            }
            if (!any) {
                *err = "op '" + name + "' is not valid for the requested classes";
                return false;
            }
        }
        std::string sql;
        std::vector<SqlBind> b;
        for (size_t i = 0; i < pairs.size(); ++i) {
            if (i) sql += " OR ";
            sql += "(e.cls = ? AND e.op = ?)";
            b.push_back(BindInt(pairs[i].first));
            b.push_back(BindInt(pairs[i].second));
        }
        w->Clause(sql, b);
    }

    if (!f.pids.empty()) {
        std::string sql = "e.proc_id IN (SELECT proc_id FROM processes WHERE pid IN (";
        std::vector<SqlBind> b;
        for (size_t i = 0; i < f.pids.size(); ++i) {
            if (i) sql += ",";
            sql += "?";
            b.push_back(BindInt(f.pids[i]));
        }
        sql += "))";
        w->Clause(sql, b);
    }

    if (!f.tids.empty()) {
        std::string sql = "e.tid IN (";
        std::vector<SqlBind> b;
        for (size_t i = 0; i < f.tids.size(); ++i) {
            if (i) sql += ",";
            sql += "?";
            b.push_back(BindInt(f.tids[i]));
        }
        sql += ")";
        w->Clause(sql, b);
    }

    if (!f.results.empty()) {
        std::string sql;
        std::vector<SqlBind> b;
        for (size_t i = 0; i < f.results.size(); ++i) {
            const auto& r = f.results[i];
            if (i) sql += " OR ";
            if (EqualsCI(r, "success")) {
                sql += "e.status >= 0";
            } else if (EqualsCI(r, "failure")) {
                sql += "e.status < 0";
            } else {
                const auto st = StatusFromName(r);
                if (!st) {
                    *err = "unknown result '" + r + "'";
                    return false;
                }
                sql += "e.status = ?";
                b.push_back(BindInt(*st));
            }
        }
        w->Clause("(" + sql + ")", b);
    }

    if (f.from_seq > 0) w->Clause("e.seq >= ?", {BindInt(static_cast<int64_t>(f.from_seq))});
    if (f.to_seq > 0) w->Clause("e.seq <= ?", {BindInt(static_cast<int64_t>(f.to_seq))});
    if (f.from_time != 0) w->Clause("e.ts >= ?", {BindInt(f.from_time)});
    if (f.to_time != 0) w->Clause("e.ts <= ?", {BindInt(f.to_time)});

    if (!f.path_globs.empty()) {
        std::string sql;
        std::vector<SqlBind> b;
        for (size_t i = 0; i < f.path_globs.size(); ++i) {
            const auto& g = f.path_globs[i];
            if (i) sql += " OR ";
            sql += GlobIsFullPath(g) ? "pry_glob_full(?, e.path)" : "pry_glob_leaf(?, e.path)";
            b.push_back(BindText(g));
        }
        w->Clause("(" + sql + ")", b);
    }
    for (const auto& g : f.path_excludes) {
        w->Clause(GlobIsFullPath(g) ? "NOT COALESCE(pry_glob_full(?, e.path), 0)"
                                    : "NOT COALESCE(pry_glob_leaf(?, e.path), 0)",
                  {BindText(g)});
    }

    if (!f.text.empty()) {
        if (f.text_is_glob) {
            w->Clause("pry_glob_full(?, e.path) OR pry_glob_full(?, e.path2) OR "
                      "pry_glob_full(?, e.detail_json) OR e.proc_id IN (SELECT proc_id FROM processes "
                      "WHERE pry_glob_full(?, image) OR pry_glob_full(?, cmdline))",
                      {BindText(f.text), BindText(f.text), BindText(f.text), BindText(f.text),
                       BindText(f.text)});
        } else {
            const std::string pat = "%" + LikeEscape(f.text) + "%";
            w->Clause("e.path LIKE ? ESCAPE '\\' OR e.path2 LIKE ? ESCAPE '\\' OR "
                      "e.detail_json LIKE ? ESCAPE '\\' OR e.proc_id IN (SELECT proc_id FROM processes "
                      "WHERE image LIKE ? ESCAPE '\\' OR cmdline LIKE ? ESCAPE '\\')",
                      {BindText(pat), BindText(pat), BindText(pat), BindText(pat), BindText(pat)});
        }
    }
    return true;
}

// ------------------------------------------------------- compiled profile ----

enum : uint32_t {
    kKeyProc = 1u << 0,
    kKeyTid = 1u << 1,
    kKeyCls = 1u << 2,
    kKeyOp = 1u << 3,
    kKeyPath = 1u << 4,
    kKeyStatus = 1u << 5,
    kKeyFlags = 1u << 6,
};
constexpr uint32_t kKeyDefault = kKeyProc | kKeyCls | kKeyOp | kKeyPath | kKeyStatus;

struct CRule {
    RuleAction action = RuleAction::kInclude;
    uint32_t reason = 0;                 // index into CProfile::reasons
    bool any_cls = true;
    uint32_t cls_mask = 0;               // single class bit when !any_cls
    bool ops_restricted = false;
    uint64_t op_mask[16] = {};           // per class code (0..15), bit per op code (0..63)
    int result_kind = 0;                 // 0 any, 1 success, 2 failure, 3 exact status
    int32_t result_status = 0;
    uint32_t flags_any = 0;
    bool has_glob = false;
    bool glob_full = false;
    std::string glob;
};

struct CProfile {
    std::vector<CRule> rules;
    std::vector<std::string> reasons;
    uint64_t window_100ns = 10000000ull;
    uint32_t key_mask = kKeyDefault;
    // Rule indices (in profile order) that can match a given (cls, op): per-row evaluation
    // touches only these instead of every rule. Out-of-range codes use `fallback`.
    std::vector<uint32_t> dispatch[16][64];
    std::vector<uint32_t> fallback;
};

void BuildDispatch(CProfile* cp)
{
    for (uint32_t ri = 0; ri < cp->rules.size(); ++ri) {
        const CRule& r = cp->rules[ri];
        for (int c = 0; c < 16; ++c) {
            if (!r.any_cls && !((r.cls_mask >> c) & 1u)) continue;
            for (int o = 0; o < 64; ++o) {
                if (r.ops_restricted && !((r.op_mask[c] >> o) & 1ull)) continue;
                cp->dispatch[c][o].push_back(ri);
            }
        }
        if (r.any_cls && !r.ops_restricted) cp->fallback.push_back(ri);
    }
}

bool CompileProfile(const TraceProfile& p, CProfile* out, std::string* err)
{
    out->window_100ns = static_cast<uint64_t>(p.collapse_window_ms ? p.collapse_window_ms : 1000u) * 10000ull;

    if (p.dedupe_keys.empty()) {
        out->key_mask = kKeyDefault;
    } else {
        uint32_t mask = 0;
        for (const auto& k : p.dedupe_keys) {
            if (EqualsCI(k, "proc") || EqualsCI(k, "pid")) mask |= kKeyProc;
            else if (EqualsCI(k, "tid")) mask |= kKeyTid;
            else if (EqualsCI(k, "cls")) mask |= kKeyCls;
            else if (EqualsCI(k, "op")) mask |= kKeyOp;
            else if (EqualsCI(k, "path")) mask |= kKeyPath;
            else if (EqualsCI(k, "status")) mask |= kKeyStatus;
            else if (EqualsCI(k, "flags")) mask |= kKeyFlags;
            else {
                *err = "unknown dedupe key '" + k + "'";
                return false;
            }
        }
        out->key_mask = mask;
    }

    for (const auto& r : p.rules) {
        CRule c;
        c.action = r.action;
        if (r.action != RuleAction::kInclude) {
            std::string reason = r.reason;
            if (reason.empty()) reason = r.action == RuleAction::kExclude ? "excluded" : "collapsed";
            size_t idx = 0;
            while (idx < out->reasons.size() && out->reasons[idx] != reason) ++idx;
            if (idx == out->reasons.size()) out->reasons.push_back(reason);
            c.reason = static_cast<uint32_t>(idx);
        }

        std::optional<uint16_t> only_cls;
        if (!r.cls.empty()) {
            only_cls = ClassFromName(r.cls);
            if (!only_cls) {
                *err = "unknown class '" + r.cls + "'";
                return false;
            }
            c.any_cls = false;
            c.cls_mask = 1u << *only_cls;
        }
        if (!r.ops.empty()) {
            c.ops_restricted = true;
            for (uint16_t cls = 1; cls <= 9; ++cls) {
                if (only_cls && cls != *only_cls) continue;
                for (const auto& op : r.ops) {
                    const auto code = OpFromName(cls, op);
                    if (code && *code < 64) c.op_mask[cls] |= (uint64_t{1} << *code);
                }
            }
        }

        if (EqualsCI(r.result, "success")) {
            c.result_kind = 1;
        } else if (EqualsCI(r.result, "failure")) {
            c.result_kind = 2;
        } else if (!r.result.empty()) {
            const auto st = StatusFromName(r.result);
            if (!st) {
                *err = "unknown result '" + r.result + "'";
                return false;
            }
            c.result_kind = 3;
            c.result_status = *st;
        }

        c.flags_any = r.flags_any;
        if (!r.path_glob.empty()) {
            c.has_glob = true;
            c.glob = r.path_glob;
            c.glob_full = GlobIsFullPath(r.path_glob);
        }
        out->rules.push_back(std::move(c));
    }
    BuildDispatch(out);
    return true;
}

bool RuleMatches(const CRule& r, int cls, int op, int status, uint32_t flags, std::string_view path)
{
    if (!r.any_cls) {
        if (cls < 0 || cls >= 16 || !((r.cls_mask >> cls) & 1u)) return false;
    }
    if (r.ops_restricted) {
        if (cls < 0 || cls >= 16 || op < 0 || op >= 64 || !((r.op_mask[cls] >> op) & 1ull)) return false;
    }
    switch (r.result_kind) {
    case 1:
        if (status < 0) return false;
        break;
    case 2:
        if (status >= 0) return false;
        break;
    case 3:
        if (status != r.result_status) return false;
        break;
    default:
        break;
    }
    if (r.flags_any != 0 && (flags & r.flags_any) == 0) return false;
    if (r.has_glob) {
        const bool ok = r.glob_full ? GlobMatchCI(r.glob, path) : GlobMatchCI(r.glob, LeafName(path));
        if (!ok) return false;
    }
    return true;
}

// ------------------------------------------------------------- the pass ----

struct PageItem {
    uint64_t first_seq = 0;
    uint64_t last_seq = 0;
    uint64_t count = 1;
    int64_t first_ts = 0;
    int64_t last_ts = 0;
};

struct PassState {
    bool has_cursor = false;
    uint64_t cursor = 0;
    uint32_t limit = 50;
    bool want_rows = true;
    uint64_t total_matching = 0;
    uint64_t output_total = 0;
    uint64_t collapsed = 0;
    uint64_t rows_after = 0;
    std::vector<uint64_t> reason_counts;
    std::vector<PageItem> page;

    // One output row (single event or collapsed run), in seq order.
    void Emit(const PageItem& item)
    {
        ++output_total;
        if (has_cursor && item.first_seq <= cursor) return;
        ++rows_after;
        if (want_rows && page.size() < limit) page.push_back(item);
    }
};

struct Run {
    bool open = false;
    PageItem item;
    int64_t proc = 0;
    int64_t tid = 0;
    int cls = 0;
    int op = 0;
    int status = 0;
    int flags = 0;
    uint32_t reason = 0;
    std::string path;
};

bool SameKey(const Run& run, uint32_t key_mask, int64_t proc, int64_t tid, int cls, int op, int status,
             int flags, std::string_view path)
{
    if ((key_mask & kKeyProc) && run.proc != proc) return false;
    if ((key_mask & kKeyTid) && run.tid != tid) return false;
    if ((key_mask & kKeyCls) && run.cls != cls) return false;
    if ((key_mask & kKeyOp) && run.op != op) return false;
    if ((key_mask & kKeyStatus) && run.status != status) return false;
    if ((key_mask & kKeyFlags) && run.flags != flags) return false;
    if ((key_mask & kKeyPath) && !EqualsCI(run.path, path)) return false;
    return true;
}

// Streams matching events in seq order, applies the profile and fills `ps`.
// `allow_index`: false forces a sequential scan in rowid (= seq) order. The planner
// otherwise picks the (cls, op, seq) index for a broad class filter and then sorts
// millions of rows back into seq order, which costs far more than scanning.
bool RunPass(sqlite3* db, const Where& where, const CProfile& cp, bool allow_index, PassState* ps,
             std::string* err)
{
    const std::string sql =
        std::string("SELECT e.seq, e.ts, e.proc_id, e.tid, e.cls, e.op, e.status, e.flags, e.path "
                    "FROM events e ") +
        (allow_index ? "" : "NOT INDEXED ") + "WHERE " + where.Sql() + " ORDER BY e.seq";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        *err = sqlite3_errmsg(db);
        return false;
    }
    BindSeq(st, 1, where.binds());

    Run run;
    auto close_run = [&] {
        if (!run.open) return;
        if (run.item.count > 1) {
            ps->collapsed += run.item.count - 1;
            ps->reason_counts[run.reason] += run.item.count - 1;
        }
        ps->Emit(run.item);
        run.open = false;
    };

    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const uint64_t seq = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        const int64_t ts = sqlite3_column_int64(st, 1);
        const int64_t proc = sqlite3_column_int64(st, 2);
        const int64_t tid = sqlite3_column_int64(st, 3);
        const int cls = sqlite3_column_int(st, 4);
        const int op = sqlite3_column_int(st, 5);
        const int status = sqlite3_column_int(st, 6);
        const int flags = sqlite3_column_int(st, 7);
        const unsigned char* text = sqlite3_column_text(st, 8);
        const int text_len = sqlite3_column_bytes(st, 8);
        const std::string_view path(text ? reinterpret_cast<const char*>(text) : "",
                                    static_cast<size_t>(text ? text_len : 0));

        ++ps->total_matching;
        const CRule* hit = nullptr;
        const std::vector<uint32_t>& candidates =
            (cls >= 0 && cls < 16 && op >= 0 && op < 64) ? cp.dispatch[cls][op] : cp.fallback;
        for (uint32_t ri : candidates) {
            const CRule& r = cp.rules[ri];
            if (RuleMatches(r, cls, op, status, static_cast<uint32_t>(flags), path)) {
                hit = &r;
                break;
            }
        }
        if (!hit || hit->action == RuleAction::kInclude) {
            close_run();
            PageItem item;
            item.first_seq = item.last_seq = seq;
            item.first_ts = item.last_ts = ts;
            ps->Emit(item);
            continue;
        }
        if (hit->action == RuleAction::kExclude) {
            ++ps->reason_counts[hit->reason];
            continue;
        }

        // collapse: extend the open run while key and window still match
        if (run.open && SameKey(run, cp.key_mask, proc, tid, cls, op, status, flags, path) &&
            ts - run.item.first_ts <= static_cast<int64_t>(cp.window_100ns)) {
            run.item.last_seq = seq;
            run.item.last_ts = ts;
            ++run.item.count;
            continue;
        }
        close_run();
        run.open = true;
        run.item = PageItem{seq, seq, 1, ts, ts};
        run.proc = proc;
        run.tid = tid;
        run.cls = cls;
        run.op = op;
        run.status = status;
        run.flags = flags;
        run.reason = hit->reason;
        run.path.assign(path.data(), path.size());
    }
    close_run();
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        *err = sqlite3_errmsg(db);
        return false;
    }
    return true;
}

// ------------------------------------------------------------ row mapping ----

std::string ClassLabel(int cls)
{
    const std::string_view name = ClassName(static_cast<uint16_t>(cls));
    if (!name.empty()) return std::string(name);
    return "cls" + std::to_string(cls);
}

std::string TextColumn(sqlite3_stmt* st, int col)
{
    const unsigned char* t = sqlite3_column_text(st, col);
    if (!t) return {};
    return std::string(reinterpret_cast<const char*>(t), static_cast<size_t>(sqlite3_column_bytes(st, col)));
}

std::vector<uint8_t> BlobColumn(sqlite3_stmt* st, int col)
{
    const void* p = sqlite3_column_blob(st, col);
    const int n = sqlite3_column_bytes(st, col);
    if (!p || n <= 0) return {};
    const auto* b = static_cast<const uint8_t*>(p);
    return std::vector<uint8_t>(b, b + n);
}

// Columns: 0 seq, 1 ts, 2 proc_id, 3 tid, 4 cls, 5 op, 6 status, 7 flags, 8 path,
// 9 path2, 10 detail_json, 11 payload_sha, 12 payload_len, 13 preview, 14 stack,
// 15 pid, 16 create_time (from processes).
constexpr const char* kRowSelect =
    "SELECT e.seq, e.ts, e.proc_id, e.tid, e.cls, e.op, e.status, e.flags, e.path, e.path2, "
    "e.detail_json, e.payload_sha, e.payload_len, e.preview, e.stack, p.pid, p.create_time "
    "FROM events e LEFT JOIN processes p ON p.proc_id = e.proc_id WHERE e.seq = ?";

TraceRow RowFromStmt(sqlite3_stmt* st)
{
    TraceRow r;
    r.id = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    r.time_100ns = sqlite3_column_int64(st, 1);
    r.tid = static_cast<uint32_t>(sqlite3_column_int64(st, 3));
    const int cls = sqlite3_column_int(st, 4);
    const int op = sqlite3_column_int(st, 5);
    r.cls = ClassLabel(cls);
    r.op = OpName(static_cast<uint16_t>(cls), static_cast<uint16_t>(op));
    r.status = sqlite3_column_int(st, 6);
    r.flags = static_cast<uint32_t>(sqlite3_column_int64(st, 7));
    r.result = StatusName(r.status);
    r.path = TextColumn(st, 8);
    r.path2 = TextColumn(st, 9);
    r.detail_json = TextColumn(st, 10);
    r.has_payload = !TextColumn(st, 11).empty();
    r.payload_len = static_cast<uint64_t>(sqlite3_column_int64(st, 12));
    r.preview = BlobColumn(st, 13);
    r.pid = sqlite3_column_type(st, 15) == SQLITE_NULL ? 0u : static_cast<uint32_t>(sqlite3_column_int64(st, 15));
    r.proc_create_time =
        sqlite3_column_type(st, 16) == SQLITE_NULL ? 0u : static_cast<uint64_t>(sqlite3_column_int64(st, 16));
    r.repeat = 1;
    r.last_time_100ns = r.time_100ns;
    r.last_seq = r.id;
    return r;
}

bool FetchRow(sqlite3_stmt* st, uint64_t seq, TraceRow* out)
{
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(seq));
    if (sqlite3_step(st) != SQLITE_ROW) return false;
    *out = RowFromStmt(st);
    return true;
}

// ------------------------------------------------------------ completeness ----

bool ReadMeta(sqlite3* db, const char* key, std::string* out)
{
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT v FROM meta WHERE k=?", -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) *out = TextColumn(st, 0);
    sqlite3_finalize(st);
    return true;
}

// coverage: unknown when the drainer said so; partial when records are known lost or the
// session is capped/interrupted; complete otherwise.
void ReadCompleteness(sqlite3* db, std::string* coverage, uint64_t* dropped, uint64_t* gaps_total,
                      std::vector<GapRow>* gaps)
{
    std::string state;
    std::string hint;
    ReadMeta(db, "state", &state);
    ReadMeta(db, "coverage_hint", &hint);

    *dropped = 0;
    *gaps_total = 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*), COALESCE(SUM(records),0) FROM gaps", -1, &st, nullptr) ==
        SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            *gaps_total = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
            *dropped = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
        }
    }
    sqlite3_finalize(st);
    st = nullptr;
    if (gaps && sqlite3_prepare_v2(db, "SELECT from_seq, to_seq, records FROM gaps ORDER BY from_seq LIMIT 100",
                                   -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            GapRow g;
            g.from_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
            g.to_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
            g.records = static_cast<uint64_t>(sqlite3_column_int64(st, 2));
            gaps->push_back(g);
        }
    }
    sqlite3_finalize(st);

    if (hint == "unknown") {
        *coverage = "unknown";
    } else if (*dropped > 0 || state == "capped" || state == "interrupted") {
        *coverage = "partial";
    } else {
        *coverage = "complete";
    }
}

// Shared envelope error helper.
template <typename Result>
Result Failed(Result r, const char* kind, const std::string& msg)
{
    r.ok = false;
    r.error.kind = kind;
    r.error.message = msg;
    return r;
}

// Read transaction around a multi-statement read, so totals and rows share a snapshot.
class ReadTxn {
public:
    explicit ReadTxn(sqlite3* db) : db_(db)
    {
        open_ = sqlite3_exec(db_, "BEGIN", nullptr, nullptr, nullptr) == SQLITE_OK;
    }
    ~ReadTxn()
    {
        if (open_) sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr);
    }

private:
    sqlite3* db_;
    bool open_ = false;
};

// FNV-1a over the path bytes. Paths are grouped by this 64-bit hash in TopPaths.
uint64_t Fnv1a64(const unsigned char* data, size_t len)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 1099511628211ull;
    }
    return h;
}

// Top paths in one streaming pass with a hash aggregate. The SQL form (GROUP BY path with
// ORDER BY count) needs an external sort of every path-bearing row now that ix_ev_path is
// gone; at 5M events it added about 3.4 s to Summary (3.2 s -> 6.5 s). Grouping by the
// 64-bit hash can merge two different paths only on a hash collision (probability about
// N^2 / 2^65 for N distinct paths). The reported text is read back from the row of the
// first occurrence.
bool TopPaths(sqlite3* db, const std::string& wsql, const std::vector<SqlBind>& binds, uint32_t top_n,
              std::vector<CountItem>* out, std::string* err)
{
    struct Agg {
        uint64_t count = 0;
        uint64_t first_seq = 0;
    };
    std::unordered_map<uint64_t, Agg> agg;
    const std::string sql = "SELECT e.seq, e.path FROM events e WHERE " + wsql + " AND e.path <> ''";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        *err = sqlite3_errmsg(db);
        return false;
    }
    BindSeq(st, 1, binds);
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const uint64_t seq = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        const unsigned char* text = sqlite3_column_text(st, 1);
        const int len = sqlite3_column_bytes(st, 1);
        Agg& a = agg[Fnv1a64(text, static_cast<size_t>(len))];
        if (a.count == 0) a.first_seq = seq;
        ++a.count;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        *err = sqlite3_errmsg(db);
        return false;
    }

    // Rank by count (descending), then by first occurrence, so the order is deterministic.
    std::vector<std::pair<uint64_t, uint64_t>> ranked;   // (count, first_seq)
    ranked.reserve(agg.size());
    for (const auto& kv : agg) ranked.emplace_back(kv.second.count, kv.second.first_seq);
    const size_t n = std::min<size_t>(top_n, ranked.size());
    std::partial_sort(ranked.begin(), ranked.begin() + static_cast<std::ptrdiff_t>(n), ranked.end(),
                      [](const std::pair<uint64_t, uint64_t>& x, const std::pair<uint64_t, uint64_t>& y) {
                          if (x.first != y.first) return x.first > y.first;
                          return x.second < y.second;
                      });

    sqlite3_stmt* pst = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT path FROM events WHERE seq = ?", -1, &pst, nullptr) != SQLITE_OK) {
        *err = sqlite3_errmsg(db);
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        sqlite3_bind_int64(pst, 1, static_cast<sqlite3_int64>(ranked[i].second));
        const bool found = sqlite3_step(pst) == SQLITE_ROW;
        const std::string path = found ? TextColumn(pst, 0) : std::string();
        sqlite3_reset(pst);
        out->push_back(CountItem{path, ranked[i].first});
    }
    sqlite3_finalize(pst);
    return true;
}

// Resolves the profile named by a request: inline, built-in, or custom.
bool ResolveProfile(const Reader& reader, const QueryRequest& req, TraceProfile* out, std::string* kind,
                    std::string* err)
{
    if (req.inline_profile) {
        *out = *req.inline_profile;
        if (out->name.empty()) out->name = "inline";
        out->builtin = false;
    } else {
        const std::string name = req.profile.empty() ? std::string("overview") : req.profile;
        if (const TraceProfile* b = FindBuiltinProfile(name)) {
            *out = *b;
        } else if (!LoadCustomProfile(reader, name, out, err)) {
            *kind = err->rfind("no such profile", 0) == 0 ? std::string("not_found") : std::string("bad_arg");
            return false;
        }
    }
    return ValidateProfile(out, err);
}

}  // namespace

// ------------------------------------------------------------- public API ----

uint32_t ClampLimit(uint32_t requested)
{
    if (requested == 0) return 50;
    return std::min<uint32_t>(requested, 500);
}

std::string EncodeCursor(uint64_t seq)
{
    return std::to_string(static_cast<unsigned long long>(seq));
}

bool DecodeCursor(const std::string& cursor, uint64_t* seq)
{
    if (cursor.empty() || cursor.size() > 20) return false;
    uint64_t v = 0;
    for (char c : cursor) {
        if (c < '0' || c > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - digit) / 10) return false;
        v = v * 10 + digit;
    }
    *seq = v;
    return true;
}

bool LoadCustomProfile(const Reader& reader, const std::string& name, TraceProfile* out, std::string* err)
{
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(reader.db(), "SELECT json FROM profiles WHERE name=?", -1, &st, nullptr) !=
        SQLITE_OK) {
        if (err) *err = sqlite3_errmsg(reader.db());
        return false;
    }
    sqlite3_bind_text(st, 1, name.data(), static_cast<int>(name.size()), SQLITE_TRANSIENT);
    bool found = false;
    std::string json;
    if (sqlite3_step(st) == SQLITE_ROW) {
        json = TextColumn(st, 0);
        found = true;
    }
    sqlite3_finalize(st);
    if (!found) {
        if (err) *err = "no such profile '" + name + "'";
        return false;
    }
    if (!ParseProfileJson(json, out, err)) return false;
    out->name = name;
    out->builtin = false;
    return true;
}

std::vector<std::string> ListCustomProfiles(const Reader& reader, std::string* err)
{
    std::vector<std::string> names;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(reader.db(), "SELECT name FROM profiles ORDER BY name", -1, &st, nullptr) !=
        SQLITE_OK) {
        if (err) *err = sqlite3_errmsg(reader.db());
        return names;
    }
    while (sqlite3_step(st) == SQLITE_ROW) names.push_back(TextColumn(st, 0));
    sqlite3_finalize(st);
    return names;
}

QueryResult Query(const Reader& reader, const QueryRequest& req)
{
    QueryResult out;
    sqlite3* db = reader.db();
    if (!db) return Failed(out, "failed", "reader is not open");

    std::string err;
    std::string kind = "bad_arg";
    TraceProfile prof;
    if (!ResolveProfile(reader, req, &prof, &kind, &err)) {
        return Failed(out, kind.c_str(), err);
    }
    CProfile cp;
    if (!CompileProfile(prof, &cp, &err)) return Failed(out, "bad_arg", err);

    uint32_t fields = kFieldsDefault;
    if (!ParseFields(req.fields, &fields, &err)) return Failed(out, "bad_arg", err);

    Where where;
    if (!BuildWhere(req.filter, &where, &err)) return Failed(out, "bad_arg", err);

    PassState ps;
    if (!req.cursor.empty()) {
        if (!DecodeCursor(req.cursor, &ps.cursor)) return Failed(out, "bad_arg", "malformed cursor");
        ps.has_cursor = true;
    }
    ps.limit = ClampLimit(req.limit);
    ps.want_rows = !req.summary_only;
    ps.reason_counts.assign(cp.reasons.size(), 0);

    {
        ReadTxn txn(db);
        // The (proc_id, seq) index pays off only for process/thread-restricted queries.
        const bool allow_index = !req.filter.pids.empty() || !req.filter.tids.empty();
        if (!RunPass(db, where, cp, allow_index, &ps, &err)) return Failed(out, "failed", err);

        sqlite3_stmt* row = nullptr;
        if (sqlite3_prepare_v2(db, kRowSelect, -1, &row, nullptr) != SQLITE_OK) {
            return Failed(out, "failed", sqlite3_errmsg(db));
        }
        for (const auto& item : ps.page) {
            TraceRow r;
            if (!FetchRow(row, item.first_seq, &r)) continue;
            r.repeat = static_cast<uint32_t>(item.count);
            r.last_time_100ns = item.last_ts;
            r.last_seq = item.last_seq;
            ApplyProjection(&r, fields);
            out.rows.push_back(std::move(r));
        }
        sqlite3_finalize(row);
    }

    out.profile_applied = prof.name.empty() ? std::string("inline") : prof.name;
    out.total_matching = ps.total_matching;
    out.output_total = ps.output_total;
    out.collapsed = ps.collapsed;
    uint64_t hidden = 0;
    for (size_t i = 0; i < cp.reasons.size(); ++i) {
        if (ps.reason_counts[i] == 0) continue;
        out.suppressed.push_back(CountItem{cp.reasons[i], ps.reason_counts[i]});
        hidden += ps.reason_counts[i];
    }
    out.shown = out.rows.size();
    if (ps.rows_after > ps.page.size() && !ps.page.empty()) {
        out.next_cursor = EncodeCursor(ps.page.back().last_seq);
    }
    ReadCompleteness(db, &out.coverage, &out.dropped, &out.gaps_total, &out.gaps);
    if (hidden > 0) {
        out.hint = std::to_string(static_cast<unsigned long long>(hidden)) + " event(s) hidden by profile '" +
                   out.profile_applied + "'; re-run with profile=full to see every stored event";
    }
    return out;
}

QueryResult Find(const Reader& reader, const FindRequest& req)
{
    if (req.needle.empty()) return Failed(QueryResult{}, "bad_arg", "needle is empty");
    QueryRequest q;
    q.filter = req.filter;
    q.filter.text = req.needle;
    q.filter.text_is_glob = req.glob;
    q.profile = req.profile.empty() ? std::string("full") : req.profile;
    q.fields = req.fields;
    q.cursor = req.cursor;
    q.limit = req.limit;
    return Query(reader, q);
}

SummaryResult Summary(const Reader& reader, const SummaryRequest& req)
{
    SummaryResult out;
    sqlite3* db = reader.db();
    if (!db) return Failed(out, "failed", "reader is not open");

    std::string err;
    Where where;
    if (!BuildWhere(req.filter, &where, &err)) return Failed(out, "bad_arg", err);
    const uint32_t top_n = std::min<uint32_t>(std::max<uint32_t>(req.top_n, 1), 100);
    const std::string wsql = where.Sql();

    ReadTxn txn(db);
    sqlite3_stmt* st = nullptr;

    // Counts per class and per class.op.
    const std::string counts_sql = "SELECT e.cls, e.op, COUNT(*) FROM events e WHERE " + wsql +
                                   " GROUP BY e.cls, e.op";
    if (sqlite3_prepare_v2(db, counts_sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    BindSeq(st, 1, where.binds());
    std::map<std::string, uint64_t> by_class;
    std::map<std::string, uint64_t> by_op;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const int cls = sqlite3_column_int(st, 0);
        const int op = sqlite3_column_int(st, 1);
        const uint64_t n = static_cast<uint64_t>(sqlite3_column_int64(st, 2));
        out.total_events += n;
        by_class[ClassLabel(cls)] += n;
        by_op[ClassLabel(cls) + "." + OpName(static_cast<uint16_t>(cls), static_cast<uint16_t>(op))] += n;
    }
    sqlite3_finalize(st);
    for (const auto& [k, v] : by_class) out.by_class.push_back(CountItem{k, v});
    for (const auto& [k, v] : by_op) out.by_op.push_back(CountItem{k, v});

    // Grouped rollup helper: GROUP BY path with an optional fixed class/op restriction.
    auto rollup_paths = [&](const std::string& extra_sql, const std::vector<SqlBind>& extra,
                            std::vector<CountItem>* dst) -> bool {
        std::string sql = "SELECT e.path, COUNT(*) AS c FROM events e WHERE " + wsql;
        if (!extra_sql.empty()) sql += " AND (" + extra_sql + ")";
        sql += " AND e.path <> '' GROUP BY e.path ORDER BY c DESC LIMIT ?";
        sqlite3_stmt* s = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &s, nullptr) != SQLITE_OK) {
            err = sqlite3_errmsg(db);
            return false;
        }
        int next = BindSeq(s, 1, where.binds());
        next = BindSeq(s, next, extra);
        sqlite3_bind_int64(s, next, top_n);
        while (sqlite3_step(s) == SQLITE_ROW) {
            dst->push_back(CountItem{TextColumn(s, 0), static_cast<uint64_t>(sqlite3_column_int64(s, 1))});
        }
        sqlite3_finalize(s);
        return true;
    };

    if (!TopPaths(db, wsql, where.binds(), top_n, &out.top_paths, &err)) return Failed(out, "failed", err);
    if (!rollup_paths("e.cls = ? AND e.op = ?",
                      {BindInt(static_cast<int64_t>(TraceClass::kFile)), BindInt(ops::kFileWrite)},
                      &out.files_written))
        return Failed(out, "failed", err);
    // M5: a deletion is a set_information row carrying the disposition flag (dec/dec_file.cpp).
    if (!rollup_paths("e.cls = ? AND e.op = ? AND (e.flags & ?) <> 0",
                      {BindInt(static_cast<int64_t>(TraceClass::kFile)), BindInt(ops::kFileSetInfo),
                       BindInt(static_cast<int64_t>(kRecFileDispose))},
                      &out.files_deleted))
        return Failed(out, "failed", err);
    // Registry writes: create_key, set_value, delete_value, delete_key, rename_key (ABI numbers 2, 3, 4, 5, 9).
    if (!rollup_paths("e.cls = ? AND e.op IN (?,?,?,?,?)",
                      {BindInt(static_cast<int64_t>(TraceClass::kReg)), BindInt(ops::kRegCreateKey),
                       BindInt(ops::kRegSetValue), BindInt(ops::kRegDeleteValue), BindInt(ops::kRegDeleteKey),
                       BindInt(ops::kRegRenameKey)},
                      &out.reg_writes))
        return Failed(out, "failed", err);
    if (!rollup_paths("e.cls = ? AND e.op = ?",
                      {BindInt(static_cast<int64_t>(TraceClass::kImage)), BindInt(ops::kImageLoad)},
                      &out.modules_loaded))
        return Failed(out, "failed", err);

    // Failures grouped by NTSTATUS.
    const std::string fail_sql = "SELECT e.status, COUNT(*) AS c FROM events e WHERE " + wsql +
                                 " AND e.status < 0 GROUP BY e.status ORDER BY c DESC LIMIT ?";
    if (sqlite3_prepare_v2(db, fail_sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    int next = BindSeq(st, 1, where.binds());
    sqlite3_bind_int64(st, next, top_n);
    while (sqlite3_step(st) == SQLITE_ROW) {
        out.failures_by_status.push_back(CountItem{StatusName(sqlite3_column_int(st, 0)),
                                                   static_cast<uint64_t>(sqlite3_column_int64(st, 1))});
    }
    sqlite3_finalize(st);

    // Child processes: a traced process whose parent is also traced (not a 'stub' placeholder).
    const char* child_sql =
        "SELECT p.pid, p.create_time, pp.pid, p.image, p.cmdline, p.start_seq FROM processes p "
        "JOIN processes pp ON pp.proc_id = p.parent_proc_id "
        "WHERE pp.reason <> 'stub' AND p.reason <> 'stub' ORDER BY p.start_seq, p.proc_id LIMIT ?";
    if (sqlite3_prepare_v2(db, child_sql, -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    sqlite3_bind_int64(st, 1, top_n);
    while (sqlite3_step(st) == SQLITE_ROW) {
        ProcessSummary ps;
        ps.pid = static_cast<uint32_t>(sqlite3_column_int64(st, 0));
        ps.create_time = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
        ps.parent_pid = static_cast<uint32_t>(sqlite3_column_int64(st, 2));
        ps.image = TextColumn(st, 3);
        ps.cmdline = TextColumn(st, 4);
        ps.start_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 5));
        out.child_processes.push_back(std::move(ps));
    }
    sqlite3_finalize(st);
    st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM processes", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) out.processes_total = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);

    // M7: count-only syscalls per (process, syscall), most frequent first. The table is created by the
    // first syscall count write, so a store without the syscall tier has no table and an empty list.
    st = nullptr;
    bool has_counts = false;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='syscall_counts'", -1, &st,
                           nullptr) == SQLITE_OK) {
        has_counts = sqlite3_step(st) == SQLITE_ROW;
    }
    sqlite3_finalize(st);
    if (has_counts) {
        std::string pid_filter;
        for (uint32_t pid : req.filter.pids) {
            pid_filter += (pid_filter.empty() ? "" : ",") + std::to_string(pid);
        }
        std::string counts_top =
            "SELECT p.image, p.pid, c.name, c.count FROM syscall_counts c "
            "LEFT JOIN processes p ON p.proc_id = c.pid_id ";
        if (!pid_filter.empty()) counts_top += "WHERE p.pid IN (" + pid_filter + ") ";
        counts_top += "ORDER BY c.count DESC, c.pid_id, c.ssn LIMIT ?";
        st = nullptr;
        if (sqlite3_prepare_v2(db, counts_top.c_str(), -1, &st, nullptr) != SQLITE_OK) {
            return Failed(out, "failed", sqlite3_errmsg(db));
        }
        sqlite3_bind_int64(st, 1, top_n);
        while (sqlite3_step(st) == SQLITE_ROW) {
            const std::string image = TextColumn(st, 0);
            const std::string pid = std::to_string(sqlite3_column_int64(st, 1));
            CountItem item;
            item.key = (image.empty() ? std::string() : image) + "(" + pid + ") " + TextColumn(st, 2);
            item.count = static_cast<uint64_t>(sqlite3_column_int64(st, 3));
            out.syscall_counts_top.push_back(std::move(item));
        }
        sqlite3_finalize(st);
    }

    ReadCompleteness(db, &out.coverage, &out.dropped, &out.gaps_total, &out.gaps);
    return out;
}

TreeResult Tree(const Reader& reader, const TreeRequest& req)
{
    TreeResult out;
    sqlite3* db = reader.db();
    if (!db) return Failed(out, "failed", "reader is not open");

    struct Rec {
        int64_t proc_id = 0;
        int64_t parent_id = 0;
        TreeNode node;
        std::vector<size_t> kids;
    };
    std::vector<Rec> recs;
    std::unordered_map<int64_t, size_t> index;

    ReadTxn txn(db);
    const char* sql =
        "SELECT p.proc_id, p.pid, p.create_time, p.parent_proc_id, p.image, p.cmdline, p.start_seq, "
        "p.exit_seq, p.exit_status, p.reason, s.ts, x.ts, pp.pid "
        "FROM processes p LEFT JOIN events s ON s.seq = p.start_seq LEFT JOIN events x ON x.seq = p.exit_seq "
        "LEFT JOIN processes pp ON pp.proc_id = p.parent_proc_id ORDER BY p.start_seq, p.proc_id";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        Rec r;
        r.proc_id = sqlite3_column_int64(st, 0);
        r.node.pid = static_cast<uint32_t>(sqlite3_column_int64(st, 1));
        r.node.create_time = static_cast<uint64_t>(sqlite3_column_int64(st, 2));
        r.parent_id = sqlite3_column_int64(st, 3);
        r.node.image = TextColumn(st, 4);
        r.node.cmdline = TextColumn(st, 5);
        r.node.start_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 6));
        r.node.exit_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 7));
        r.node.exit_status = static_cast<int32_t>(sqlite3_column_int64(st, 8));
        r.node.exited = r.node.exit_seq != 0;
        r.node.reason = TextColumn(st, 9);
        r.node.start_time_100ns = sqlite3_column_type(st, 10) == SQLITE_NULL ? 0 : sqlite3_column_int64(st, 10);
        r.node.exit_time_100ns = sqlite3_column_type(st, 11) == SQLITE_NULL ? 0 : sqlite3_column_int64(st, 11);
        r.node.parent_pid = sqlite3_column_type(st, 12) == SQLITE_NULL
                                ? 0u
                                : static_cast<uint32_t>(sqlite3_column_int64(st, 12));
        index.emplace(r.proc_id, recs.size());
        recs.push_back(std::move(r));
    }
    sqlite3_finalize(st);
    out.total_processes = recs.size();

    for (size_t i = 0; i < recs.size(); ++i) {
        const auto it = recs[i].parent_id != 0 ? index.find(recs[i].parent_id) : index.end();
        if (it != index.end() && it->second != i) recs[it->second].kids.push_back(i);
    }

    const uint32_t max_nodes = req.max_nodes == 0 ? 500u : std::min<uint32_t>(req.max_nodes, 5000u);
    const uint32_t max_depth = req.max_depth == 0 ? 16u : std::min<uint32_t>(req.max_depth, 64u);
    uint32_t budget = max_nodes;

    // Recursive copy bounded by depth and the node budget.
    std::function<void(size_t, uint32_t, TreeNode*)> copy_node;
    copy_node = [&](size_t idx, uint32_t depth, TreeNode* dst) {
        *dst = recs[idx].node;
        --budget;
        ++out.shown_nodes;
        if (depth >= max_depth) {
            if (!recs[idx].kids.empty()) out.truncated = true;
            return;
        }
        for (size_t kid : recs[idx].kids) {
            if (budget == 0) {
                out.truncated = true;
                break;
            }
            dst->children.emplace_back();
            copy_node(kid, depth + 1, &dst->children.back());
        }
    };

    std::vector<size_t> root_idx;
    for (size_t i = 0; i < recs.size(); ++i) {
        const bool parent_known = recs[i].parent_id != 0 && index.count(recs[i].parent_id) != 0;
        if (req.root_pid != 0) {
            if (recs[i].node.pid != req.root_pid) continue;
            if (req.root_create_time != 0 && recs[i].node.create_time != req.root_create_time) continue;
            root_idx.push_back(i);
        } else if (!parent_known) {
            root_idx.push_back(i);
        }
    }
    for (size_t r : root_idx) {
        if (budget == 0) {
            out.truncated = true;
            break;
        }
        out.roots.emplace_back();
        copy_node(r, 0, &out.roots.back());
    }
    uint64_t gaps_total_unused = 0;
    ReadCompleteness(db, &out.coverage, &out.dropped, &gaps_total_unused, nullptr);
    return out;
}

TimelineResult Timeline(const Reader& reader, const TimelineRequest& req)
{
    TimelineResult out;
    sqlite3* db = reader.db();
    if (!db) return Failed(out, "failed", "reader is not open");

    std::string err;
    Where where;
    if (!BuildWhere(req.filter, &where, &err)) return Failed(out, "bad_arg", err);
    const uint64_t max_buckets = std::min<uint64_t>(std::max<uint32_t>(req.max_buckets, 3), 1000);
    const std::string wsql = where.Sql();

    ReadTxn txn(db);
    int64_t min_ts = 0;
    int64_t max_ts = 0;
    sqlite3_stmt* st = nullptr;
    const std::string bounds_sql = "SELECT MIN(e.ts), MAX(e.ts), COUNT(*) FROM events e WHERE " + wsql;
    if (sqlite3_prepare_v2(db, bounds_sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    BindSeq(st, 1, where.binds());
    if (sqlite3_step(st) == SQLITE_ROW) {
        out.total_events = static_cast<uint64_t>(sqlite3_column_int64(st, 2));
        min_ts = sqlite3_column_int64(st, 0);
        max_ts = sqlite3_column_int64(st, 1);
    }
    sqlite3_finalize(st);

    // Bucket width in 100ns units. Automatic: the smallest nice width that keeps the
    // bucket count within max_buckets. Explicit widths are widened if they would exceed it.
    uint64_t dropped_unused = 0;
    uint64_t gaps_total_unused = 0;
    ReadCompleteness(db, &out.coverage, &dropped_unused, &gaps_total_unused, nullptr);

    const uint64_t span = out.total_events == 0 ? 1 : static_cast<uint64_t>(max_ts - min_ts) + 1;
    uint64_t width = 0;
    if (req.bucket_ms > 0) {
        width = static_cast<uint64_t>(req.bucket_ms) * 10000ull;
    } else {
        static const uint64_t kNiceMs[] = {1, 10, 100, 1000, 10000, 60000, 600000, 3600000, 86400000};
        width = static_cast<uint64_t>(kNiceMs[8]) * 10000ull;
        for (uint64_t ms : kNiceMs) {
            const uint64_t w = ms * 10000ull;
            if (span / w + 2 <= max_buckets) {
                width = w;
                break;
            }
        }
    }
    const uint64_t need = span / (max_buckets - 2) + 1;
    if (width < need) width = ((need + 9999) / 10000) * 10000ull;
    out.bucket_ms = static_cast<uint32_t>(width / 10000ull);

    if (out.total_events == 0) return out;

    const std::string bucket_sql =
        "SELECT (e.ts / ?) AS b, e.cls, COUNT(*) FROM events e WHERE " + wsql + " GROUP BY b, e.cls ORDER BY b";
    if (sqlite3_prepare_v2(db, bucket_sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(width));
    BindSeq(st, 2, where.binds());
    int64_t current = INT64_MIN;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const int64_t b = sqlite3_column_int64(st, 0);
        if (out.buckets.empty() || b != current) {
            current = b;
            TimelineBucket tb;
            tb.start_time_100ns = b * static_cast<int64_t>(width);
            out.buckets.push_back(std::move(tb));
        }
        TimelineBucket& tb = out.buckets.back();
        const uint64_t n = static_cast<uint64_t>(sqlite3_column_int64(st, 2));
        tb.total += n;
        tb.counts_by_class.push_back(CountItem{ClassLabel(sqlite3_column_int(st, 1)), n});
    }
    sqlite3_finalize(st);
    return out;
}

EventResult Event(const Reader& reader, uint64_t seq)
{
    EventResult out;
    sqlite3* db = reader.db();
    if (!db) return Failed(out, "failed", "reader is not open");

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, kRowSelect, -1, &st, nullptr) != SQLITE_OK) {
        return Failed(out, "failed", sqlite3_errmsg(db));
    }
    out.found = FetchRow(st, seq, &out.row);
    sqlite3_finalize(st);
    if (!out.found) return out;

    const char* ctx_sql =
        "SELECT p.image, p.cmdline, pp.pid FROM processes p "
        "LEFT JOIN processes pp ON pp.proc_id = p.parent_proc_id "
        "WHERE p.proc_id = (SELECT proc_id FROM events WHERE seq = ?)";
    st = nullptr;
    if (sqlite3_prepare_v2(db, ctx_sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(seq));
        if (sqlite3_step(st) == SQLITE_ROW) {
            out.image = TextColumn(st, 0);
            out.cmdline = TextColumn(st, 1);
            out.parent_pid = sqlite3_column_type(st, 2) == SQLITE_NULL
                                 ? 0u
                                 : static_cast<uint32_t>(sqlite3_column_int64(st, 2));
        }
    }
    sqlite3_finalize(st);
    uint64_t dropped_unused = 0;
    uint64_t gaps_total_unused = 0;
    ReadCompleteness(db, &out.coverage, &dropped_unused, &gaps_total_unused, nullptr);
    return out;
}

}  // namespace pry::trace
