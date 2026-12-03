// agent/src/grpc/services_trace.cpp — pry.Trace service (proc_trace M2b).
//
// Every RPC maps onto trace::TraceSessionManager (lifecycle, Status, Purge,
// profile library) or onto the M2a query engine over the session's read-only
// Reader. Errors travel in OpStatus {ok, error, kind} (the agent convention);
// the stream RPCs (Payload, Export) carry the status on their first chunk and
// on any error chunk.
//
// Driver-touching RPCs (Start, Stop, Heartbeat) are also listed in
// agent/src/grpc/abi_gate.hpp; the manager refuses them with kind "unavailable"
// (no driver) or "abi" (driver ABI differs) when they reach it anyway.

#include <grpcpp/grpcpp.h>
#include <grpcpp/server_context.h>
#include <grpcpp/support/sync_stream.h>
#include "pry.grpc.pb.h"

#include "services_trace.hpp"

#include "grpc_auth.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_match.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_profile.hpp"
#include "src/trace/trace_query.hpp"
#include "src/trace/trace_records.hpp"
#include "src/trace/trace_store.hpp"
#include "src/trace/trace_store_payload.hpp"
#include "src/trace/trace_syscall.hpp"

#include <sqlite3.h>

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <random>
#include <string>
#include <vector>

namespace pry {

namespace {

// Payload and export bytes go out in chunks of at least this size.
constexpr size_t kChunkBytes = 64 * 1024;
// Rows per internal query page while exporting.
constexpr uint32_t kExportPageRows = 500;

void FillOk(OpStatus* st)
{
    st->set_ok(true);
}

void FillError(OpStatus* st, const trace::ErrorInfo& e)
{
    st->set_ok(false);
    st->set_error(e.message);
    st->set_kind(e.kind);
    st->set_errno_code(1);
}

trace::ErrorInfo Err(const char* kind, std::string message)
{
    return trace::ErrorInfo{kind, std::move(message)};
}

std::string RandomHex8()
{
    static thread_local std::mt19937 gen{std::random_device{}()};
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", static_cast<unsigned>(gen()));
    return buf;
}

// ------------------------------------------------------------- profiles ----

const char* RuleActionName(trace::RuleAction action)
{
    switch (action) {
    case trace::RuleAction::kExclude: return "exclude";
    case trace::RuleAction::kCollapse: return "collapse";
    case trace::RuleAction::kInclude: break;
    }
    return "include";
}

bool RuleActionFromName(const std::string& name, trace::RuleAction* out)
{
    if (name.empty() || trace::EqualsCI(name, "include")) {
        *out = trace::RuleAction::kInclude;
    } else if (trace::EqualsCI(name, "exclude")) {
        *out = trace::RuleAction::kExclude;
    } else if (trace::EqualsCI(name, "collapse")) {
        *out = trace::RuleAction::kCollapse;
    } else {
        return false;
    }
    return true;
}

bool ProfileFromProto(const TraceProfile& in, trace::TraceProfile* out, std::string* err)
{
    trace::TraceProfile p;
    p.name = in.name();
    p.builtin = false;
    p.collapse_window_ms = in.collapse_window_ms();
    p.dedupe_keys.assign(in.dedupe_keys().begin(), in.dedupe_keys().end());
    for (const auto& r : in.rules()) {
        trace::ProfileRule rule;
        if (!RuleActionFromName(r.action(), &rule.action)) {
            if (err) *err = "unknown rule action '" + r.action() + "' (include | exclude | collapse)";
            return false;
        }
        rule.cls = r.cls();
        rule.ops.assign(r.ops().begin(), r.ops().end());
        rule.path_glob = r.path_glob();
        rule.result = r.result();
        rule.flags_any = r.flags_any();
        rule.reason = r.reason();
        p.rules.push_back(std::move(rule));
    }
    *out = std::move(p);
    return true;
}

void ProfileToProto(const trace::TraceProfile& p, TraceProfile* out)
{
    out->set_name(p.name);
    out->set_builtin(p.builtin);
    out->set_collapse_window_ms(p.collapse_window_ms);
    for (const auto& k : p.dedupe_keys) out->add_dedupe_keys(k);
    for (const auto& r : p.rules) {
        TraceRule* tr = out->add_rules();
        tr->set_action(RuleActionName(r.action));
        tr->set_cls(r.cls);
        for (const auto& o : r.ops) tr->add_ops(o);
        tr->set_path_glob(r.path_glob);
        tr->set_result(r.result);
        tr->set_reason(r.reason);
        tr->set_flags_any(r.flags_any);
    }
}

// Named profiles: a custom profile stored in the session wins; otherwise the
// agent-wide library supplies it as an inline profile (the M2a query engine
// resolves custom names only from the session it reads).
void ResolveNamedProfile(const trace::TraceSessionManager& mgr, const trace::Reader& reader,
                         const std::string& name, std::optional<trace::TraceProfile>* inline_out)
{
    if (name.empty() || trace::FindBuiltinProfile(name)) return;
    trace::TraceProfile tmp;
    std::string err;
    if (trace::LoadCustomProfile(reader, name, &tmp, &err)) return;
    if (mgr.LoadProfile(name, &tmp)) *inline_out = std::move(tmp);
}

// ---------------------------------------------------------------- filters ----

trace::TraceFilter FilterFromProto(const TraceFilter& in)
{
    trace::TraceFilter f;
    f.classes.assign(in.classes().begin(), in.classes().end());
    f.ops.assign(in.ops().begin(), in.ops().end());
    f.path_globs.assign(in.path_globs().begin(), in.path_globs().end());
    f.path_excludes.assign(in.path_excludes().begin(), in.path_excludes().end());
    f.pids.assign(in.pids().begin(), in.pids().end());
    f.tids.assign(in.tids().begin(), in.tids().end());
    f.results.assign(in.results().begin(), in.results().end());
    f.from_seq = in.from_seq();
    f.to_seq = in.to_seq();
    f.from_time = in.from_time();
    f.to_time = in.to_time();
    f.text = in.text();
    f.text_is_glob = in.text_is_glob();
    return f;
}

// ----------------------------------------------------------- conversions ----

template <typename Repeated>
void AddCounts(const std::vector<trace::CountItem>& in, Repeated* out)
{
    for (const auto& c : in) {
        TraceCount* m = out->Add();
        m->set_key(c.key);
        m->set_count(c.count);
    }
}

template <typename Repeated>
void AddGaps(const std::vector<trace::GapRow>& in, Repeated* out)
{
    for (const auto& g : in) {
        TraceGap* m = out->Add();
        m->set_from_seq(g.from_seq);
        m->set_to_seq(g.to_seq);
        m->set_records(g.records);
    }
}

void RowToProto(const trace::TraceRow& r, TraceRow* out)
{
    out->set_id(r.id);
    out->set_time_100ns(r.time_100ns);
    out->set_pid(r.pid);
    out->set_tid(r.tid);
    out->set_proc_create_time(r.proc_create_time);
    out->set_cls(r.cls);
    out->set_op(r.op);
    out->set_status(r.status);
    out->set_result(r.result);
    out->set_path(r.path);
    out->set_path2(r.path2);
    out->set_detail_json(r.detail_json);
    out->set_flags(r.flags);
    out->set_repeat(r.repeat);
    out->set_last_time_100ns(r.last_time_100ns);
    out->set_last_seq(r.last_seq);
    out->set_has_payload(r.has_payload);
    out->set_payload_len(r.payload_len);
    out->set_preview(std::string(r.preview.begin(), r.preview.end()));
    for (const auto& s : r.stack) out->add_stack(s);
}

void QueryToProto(const trace::QueryResult& q, const std::string& session_id, TraceQueryResponse* out)
{
    out->set_session_id(session_id);
    if (!q.ok) {
        FillError(out->mutable_status(), Err(q.error.kind.c_str(), q.error.message));
        return;
    }
    FillOk(out->mutable_status());
    out->set_shown(q.shown);
    out->set_total_matching(q.total_matching);
    out->set_collapsed(q.collapsed);
    for (const auto& s : q.suppressed) {
        TraceSuppressed* m = out->add_suppressed();
        m->set_reason(s.key);
        m->set_count(s.count);
    }
    out->set_dropped(q.dropped);
    AddGaps(q.gaps, out->mutable_gaps());
    out->set_coverage(q.coverage);
    out->set_next_cursor(q.next_cursor);
    for (const auto& r : q.rows) RowToProto(r, out->add_rows());
    out->set_profile_applied(q.profile_applied);
    out->set_output_total(q.output_total);
    out->set_hint(q.hint);
    out->set_gaps_total(q.gaps_total);
}

// classes_registered is session metadata (written at START); queries echo it.
// The START record lists the classes the session asked for; a live session reports
// only those whose driver informer is still active (ActiveInformerMask).
void FillClassesRegistered(const trace::TraceSessionManager& mgr, const std::string& session_id,
                           const trace::Reader& reader, TraceQueryResponse* out)
{
    sqlite3_stmt* st = nullptr;
    std::string joined;
    if (sqlite3_prepare_v2(reader.db(), "SELECT v FROM meta WHERE k='classes_registered'", -1, &st, nullptr) ==
        SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char* t = sqlite3_column_text(st, 0);
            if (t) joined = reinterpret_cast<const char*>(t);
        }
    }
    sqlite3_finalize(st);
    std::vector<std::string> recorded;
    size_t start = 0;
    while (start < joined.size()) {
        const size_t comma = joined.find(',', start);
        const size_t end = comma == std::string::npos ? joined.size() : comma;
        if (end > start) recorded.push_back(joined.substr(start, end - start));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    for (const auto& c : mgr.EffectiveClasses(session_id, recorded)) out->add_classes_registered(c);
}

void NodeToProto(const trace::TreeNode& n, TraceProcNode* out)
{
    out->set_pid(n.pid);
    out->set_create_time(n.create_time);
    out->set_parent_pid(n.parent_pid);
    out->set_image(n.image);
    out->set_cmdline(n.cmdline);
    out->set_start_time(n.start_time_100ns);
    out->set_exit_time(n.exit_time_100ns);
    out->set_exit_status(n.exit_status);
    out->set_reason(n.reason);
    out->set_start_seq(n.start_seq);
    out->set_exit_seq(n.exit_seq);
    out->set_exited(n.exited);
    for (const auto& c : n.children) NodeToProto(c, out->add_children());
}

// Gap records summed over the whole session (Timeline and Event responses carry
// `dropped` but the engine does not return it for those calls).
uint64_t GapRecordTotal(sqlite3* db)
{
    uint64_t total = 0;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT COALESCE(SUM(records),0) FROM gaps", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) total = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);
    return total;
}

struct EventExtras {
    std::string payload_sha;
    uint64_t payload_len = 0;
    int64_t start_time = 0;
    int64_t exit_time = 0;
    int32_t exit_status = 0;
    uint64_t start_seq = 0;
    uint64_t exit_seq = 0;
    std::string reason;
    uint32_t integrity = 0;
    std::string user_sid;
    std::string image_sha256;
};

std::string ColumnText(sqlite3_stmt* st, int col)
{
    const unsigned char* t = sqlite3_column_text(st, col);
    return t ? reinterpret_cast<const char*>(t) : std::string();
}

EventExtras ReadEventExtras(sqlite3* db, uint64_t seq)
{
    EventExtras x;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT payload_sha, payload_len FROM events WHERE seq=?", -1, &st, nullptr) ==
        SQLITE_OK) {
        sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(seq));
        if (sqlite3_step(st) == SQLITE_ROW) {
            x.payload_sha = ColumnText(st, 0);
            x.payload_len = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
        }
    }
    sqlite3_finalize(st);

    st = nullptr;
    const char* sql =
        "SELECT p.start_seq, p.exit_seq, p.exit_status, p.reason, p.integrity, p.user_sid, p.image_sha256, "
        "s.ts, x.ts FROM events e JOIN processes p ON p.proc_id = e.proc_id "
        "LEFT JOIN events s ON s.seq = p.start_seq LEFT JOIN events x ON x.seq = p.exit_seq WHERE e.seq = ?";
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(seq));
        if (sqlite3_step(st) == SQLITE_ROW) {
            x.start_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
            x.exit_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
            x.exit_status = static_cast<int32_t>(sqlite3_column_int64(st, 2));
            x.reason = ColumnText(st, 3);
            x.integrity = static_cast<uint32_t>(sqlite3_column_int64(st, 4));
            x.user_sid = ColumnText(st, 5);
            x.image_sha256 = ColumnText(st, 6);
            x.start_time = sqlite3_column_type(st, 7) == SQLITE_NULL ? 0 : sqlite3_column_int64(st, 7);
            x.exit_time = sqlite3_column_type(st, 8) == SQLITE_NULL ? 0 : sqlite3_column_int64(st, 8);
        }
    }
    sqlite3_finalize(st);
    return x;
}

// ---------------------------------------------------------- stream chunks ----

// Sends a stream as chunks. The status rides on the first chunk (success) or on
// the error chunk (failure), as the proto comments require.
class ChunkWriter {
public:
    ChunkWriter(grpc::ServerWriter<TracePayloadChunk>* writer, grpc::ServerContext* ctx, std::string name)
        : writer_(writer), ctx_(ctx), name_(std::move(name))
    {
    }

    void SetName(std::string name) { name_ = std::move(name); }
    bool Cancelled() const { return ctx_->IsCancelled(); }

    // One data chunk; false when the client went away.
    bool Data(const char* data, size_t n, uint64_t offset, bool eof)
    {
        TracePayloadChunk c;
        c.set_data(data, n);
        c.set_offset(offset);
        c.set_eof(eof);
        c.set_name(name_);
        if (!status_sent_) {
            FillOk(c.mutable_status());
            status_sent_ = true;
        }
        return writer_->Write(c);
    }

    void Fail(const trace::ErrorInfo& e)
    {
        TracePayloadChunk c;
        c.set_eof(true);
        c.set_name(name_);
        FillError(c.mutable_status(), e);
        status_sent_ = true;
        writer_->Write(c);
    }

private:
    grpc::ServerWriter<TracePayloadChunk>* writer_;
    grpc::ServerContext* ctx_;
    std::string name_;
    bool status_sent_ = false;
};

std::string CsvField(const std::string& s)
{
    if (s.find_first_of(",\"\r\n") == std::string::npos) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}

std::string JsonlLine(const trace::TraceRow& r)
{
    return "{\"id\":" + std::to_string(r.id) + ",\"time_100ns\":" + std::to_string(r.time_100ns) +
           ",\"pid\":" + std::to_string(r.pid) + ",\"tid\":" + std::to_string(r.tid) +
           ",\"proc_create_time\":" + std::to_string(r.proc_create_time) + ",\"cls\":" + trace::JsonQuote(r.cls) +
           ",\"op\":" + trace::JsonQuote(r.op) + ",\"status\":" + std::to_string(r.status) +
           ",\"result\":" + trace::JsonQuote(r.result) + ",\"path\":" + trace::JsonQuote(r.path) +
           ",\"path2\":" + trace::JsonQuote(r.path2) + ",\"detail\":" + trace::JsonQuote(r.detail_json) +
           ",\"flags\":" + std::to_string(r.flags) + ",\"repeat\":" + std::to_string(r.repeat) +
           ",\"last_seq\":" + std::to_string(r.last_seq) + "}\n";
}

std::string CsvLine(const trace::TraceRow& r)
{
    return std::to_string(r.id) + "," + std::to_string(r.time_100ns) + "," + std::to_string(r.pid) + "," +
           std::to_string(r.tid) + "," + std::to_string(r.proc_create_time) + "," + CsvField(r.cls) + "," +
           CsvField(r.op) + "," + std::to_string(r.status) + "," + CsvField(r.result) + "," +
           CsvField(r.path) + "," + CsvField(r.path2) + "," + CsvField(r.detail_json) + "," +
           std::to_string(r.flags) + "," + std::to_string(r.repeat) + "," + std::to_string(r.last_seq) + "\n";
}

const char kCsvHeader[] =
    "id,time_100ns,pid,tid,proc_create_time,cls,op,status,result,path,path2,detail_json,flags,repeat,last_seq\n";

bool IsSha256Hex(const std::string& s)
{
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

} // namespace

// ------------------------------------------------------------------ service ----

TraceService::TraceService(trace::TraceSessionManager& mgr, std::string token)
    : mgr_(mgr), token_(std::move(token))
{
}

grpc::Status TraceService::Start(grpc::ServerContext* ctx, const TraceStartRequest* req, TraceStartResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;

    trace::TraceStartSpec spec;
    spec.image_globs.assign(req->image_globs().begin(), req->image_globs().end());
    for (uint32_t pid : req->pids()) spec.pids.push_back(pid);
    spec.classes.assign(req->classes().begin(), req->classes().end());
    spec.follow_children = req->has_follow_children() ? req->follow_children() : true;
    spec.match_existing = req->has_match_existing() ? req->match_existing() : true;
    spec.lease_ms = req->lease_ms();
    spec.ring_mib = req->ring_mib();
    spec.max_events = req->max_events();
    spec.max_bytes = req->max_bytes();
    spec.retention_days = req->retention_days();
    spec.label = req->label();
    bool ssn_store_given = false;
    for (const auto& kv : req->options()) {
        // M5: the one defined option. Its value is a byte count (0 = off); anything else is refused.
        if (kv.first == "capture_file_write") {
            bool digits = !kv.second.empty() && kv.second.size() <= 19;
            for (char c : kv.second) digits = digits && c >= '0' && c <= '9';
            if (digits) {
                spec.capture_file_write = std::stoull(kv.second);
            } else {
                spec.option_keys.push_back("capture_file_write (value must be a byte count)");
            }
            continue;
        }
        // M7: the syscall source. Its options are refused unless syscall_source=hal_etw is given too
        // (the session manager checks that); a malformed value is refused here.
        if (kv.first == "syscall_source") {
            if (kv.second == "hal_etw") {
                spec.syscall_requested = true;
            } else {
                spec.option_keys.push_back("syscall_source (the only defined source is hal_etw)");
            }
            continue;
        }
        if (kv.first == "syscall_profile") {
            spec.syscall_options.push_back(kv.first);
            const auto preset = trace::SyscallPresetFromName(kv.second);
            if (preset) {
                spec.syscall_preset = *preset;
            } else {
                spec.option_keys.push_back("syscall_profile (value must be injection, standard, all or custom)");
            }
            continue;
        }
        if (kv.first == "syscall_accept_cost") {
            spec.syscall_options.push_back(kv.first);
            if (kv.second == "true") {
                spec.syscall_accept_cost = true;
            } else if (kv.second != "false") {
                spec.option_keys.push_back("syscall_accept_cost (value must be true or false)");
            }
            continue;
        }
        if (kv.first == "syscall_ssn_store") {
            spec.syscall_options.push_back(kv.first);
            ssn_store_given = true;
            std::string name;
            for (char c : kv.second + ",") {
                if (c == ',') {
                    if (!name.empty()) spec.syscall_ssn_store.push_back(name);
                    name.clear();
                } else if (c != ' ') {
                    name.push_back(c);
                }
            }
            continue;
        }
        spec.option_keys.push_back(kv.first);
    }
    // Given (even with an empty list) outside the custom profile: refused, never silently ignored.
    if (ssn_store_given && spec.syscall_preset != trace::SyscallPreset::kCustom) {
        spec.option_keys.push_back("syscall_ssn_store (needs syscall_profile=custom)");
    }

    const trace::StartOutcome out = mgr_.Start(spec);
    for (const auto& c : out.classes_registered) resp->add_classes_registered(c);
    for (const auto& c : out.classes_unavailable) resp->add_classes_unavailable(c);
    if (!out.ok) {
        FillError(resp->mutable_status(), out.error);
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    resp->set_session_id(out.session_id);
    resp->set_driver_session(out.driver_session);
    resp->set_start_seq(out.start_seq);
    resp->set_adopted_existing(out.adopted_existing);
    return grpc::Status::OK;
}

grpc::Status TraceService::Stop(grpc::ServerContext* ctx, const TraceStopRequest* req, TraceStopResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());
    const trace::StopOutcome out = mgr_.Stop(req->session_id(), req->keep_ring(), req->reason());
    if (!out.ok) {
        FillError(resp->mutable_status(), out.error);
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    resp->set_events_stored(out.events_stored);
    resp->set_bytes_stored(out.bytes_stored);
    resp->set_dropped(out.dropped);
    resp->set_tracked_at_stop(out.tracked_at_stop);
    resp->set_reason_stopped(out.reason_stopped);
    return grpc::Status::OK;
}

grpc::Status TraceService::Heartbeat(grpc::ServerContext* ctx, const TraceHeartbeatRequest* req,
                                     TraceHeartbeatResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());
    const trace::HeartbeatOutcome out = mgr_.Heartbeat(req->session_id(), req->lease_ms());
    if (!out.ok) {
        FillError(resp->mutable_status(), out.error);
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    resp->set_remaining_ms(out.remaining_ms);
    return grpc::Status::OK;
}

grpc::Status TraceService::Status(grpc::ServerContext* ctx, const TraceStatusRequest* req, TraceStatusResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    const trace::StatusOutcome out = mgr_.Status(req->session_id());
    if (!out.ok) {
        FillError(resp->mutable_status(), out.error);
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    resp->set_ring_capacity_bytes(out.ring_capacity_bytes);
    resp->set_ring_used_bytes(out.ring_used_bytes);
    resp->set_dropped_records_total(out.dropped_records_total);
    resp->set_dropped_bytes_total(out.dropped_bytes_total);
    resp->set_next_seq(out.next_seq);
    for (const auto& s : out.sessions) {
        TraceSessionStatus* m = resp->add_sessions();
        m->set_session_id(s.session_id);
        m->set_label(s.label);
        m->set_state(s.state);
        m->set_events_stored(s.events_stored);
        m->set_bytes_stored(s.bytes_stored);
        m->set_dropped(s.dropped);
        m->set_gaps(s.gaps);
        m->set_tracked_pids(s.tracked_pids);
        for (const auto& c : s.classes_registered) m->add_classes_registered(c);
        m->set_start_time(s.start_time_100ns);
        m->set_lease_remaining_ms(s.lease_remaining_ms);
        m->set_reason_stopped(s.reason_stopped);
        TraceCaps* caps = m->mutable_caps();
        caps->set_max_events(s.caps.max_events);
        caps->set_max_bytes(s.caps.max_bytes);
        caps->set_retention_days(s.caps.retention_days);
        caps->set_lease_ms(s.caps.lease_ms);
        caps->set_ring_mib(s.caps.ring_mib);
        m->set_driver_session(s.driver_session);
        m->set_start_seq(s.start_seq);
        m->set_last_seq(s.last_seq);
        m->set_events_emitted(s.events_emitted);
        m->set_events_filtered(s.events_filtered);
        m->set_unknown_records(s.unknown_records);
        m->set_payload_dropped(s.payload_dropped);
        for (uint64_t d : s.informer_dropped) m->add_informer_dropped(d);
        for (const auto& note : s.coverage_notes) m->add_coverage_notes(note);
        m->set_irql_skips(s.irql_skips);
        m->set_locked_fallbacks(s.locked_fallbacks);
        m->set_informer_partial_mask(s.informer_partial_mask);
        m->set_supported_class_mask(s.supported_class_mask);
        m->set_active_informer_mask(s.active_informer_mask);
        m->set_proc_variant(s.proc_variant);
        m->set_syscall_state(s.syscall_state);
        m->set_syscall_refuse_reason(s.syscall_refuse_reason);
        m->set_syscall_events_stored(s.syscall_events_stored);
        m->set_syscall_counted_total(s.syscall_counted_total);
        m->set_syscall_kmode_dropped(s.syscall_kmode_dropped);
        m->set_syscall_ring_dropped(s.syscall_ring_dropped);
        m->set_syscall_toctou(s.syscall_toctou);
    }
    return grpc::Status::OK;
}

grpc::Status TraceService::Query(grpc::ServerContext* ctx, const TraceQueryRequest* req, TraceQueryResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }

    trace::QueryRequest q;
    q.filter = FilterFromProto(req->filter());
    q.profile = req->profile();
    q.fields.assign(req->fields().begin(), req->fields().end());
    q.cursor = req->cursor();
    q.limit = req->limit();
    q.summary_only = req->summary_only();
    if (req->has_inline_profile()) {
        trace::TraceProfile inline_profile;
        std::string perr;
        if (!ProfileFromProto(req->inline_profile(), &inline_profile, &perr)) {
            FillError(resp->mutable_status(), Err("bad_arg", perr));
            return grpc::Status::OK;
        }
        q.inline_profile = std::move(inline_profile);
    } else {
        ResolveNamedProfile(mgr_, reader, q.profile, &q.inline_profile);
    }
    QueryToProto(trace::Query(reader, q), req->session_id(), resp);
    FillClassesRegistered(mgr_, req->session_id(), reader, resp);
    return grpc::Status::OK;
}

grpc::Status TraceService::Event(grpc::ServerContext* ctx, const TraceEventRequest* req, TraceEventResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }
    const trace::EventResult er = trace::Event(reader, req->seq());
    if (!er.ok) {
        FillError(resp->mutable_status(), Err(er.error.kind.c_str(), er.error.message));
        return grpc::Status::OK;
    }
    if (!er.found) {
        FillError(resp->mutable_status(), Err("not_found", "no such event"));
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    RowToProto(er.row, resp->mutable_row());

    const EventExtras x = ReadEventExtras(reader.db(), req->seq());
    resp->set_payload_sha256(x.payload_sha);
    TraceProcNode* p = resp->mutable_process();
    p->set_pid(er.row.pid);
    p->set_create_time(er.row.proc_create_time);
    p->set_parent_pid(er.parent_pid);
    p->set_image(er.image);
    p->set_cmdline(er.cmdline);
    p->set_start_time(x.start_time);
    p->set_exit_time(x.exit_time);
    p->set_exit_status(x.exit_status);
    p->set_reason(x.reason);
    p->set_start_seq(x.start_seq);
    p->set_exit_seq(x.exit_seq);
    p->set_exited(x.exit_seq != 0);
    resp->set_integrity(x.integrity);
    resp->set_user_sid(x.user_sid);
    resp->set_image_sha256(x.image_sha256);
    resp->set_coverage(er.coverage);
    return grpc::Status::OK;
}

grpc::Status TraceService::Summary(grpc::ServerContext* ctx, const TraceSummaryRequest* req,
                                   TraceSummaryResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }
    trace::SummaryRequest sr;
    sr.filter = FilterFromProto(req->filter());
    sr.top_n = req->top_n() ? req->top_n() : 20u;
    const trace::SummaryResult s = trace::Summary(reader, sr);
    if (!s.ok) {
        FillError(resp->mutable_status(), Err(s.error.kind.c_str(), s.error.message));
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    resp->set_total_events(s.total_events);
    resp->set_coverage(s.coverage);
    resp->set_dropped(s.dropped);
    AddGaps(s.gaps, resp->mutable_gaps());
    AddCounts(s.by_class, resp->mutable_counts_by_class());
    AddCounts(s.top_paths, resp->mutable_top_paths());
    AddCounts(s.files_written, resp->mutable_files_written());
    AddCounts(s.files_deleted, resp->mutable_files_deleted());
    AddCounts(s.reg_writes, resp->mutable_reg_writes());
    AddCounts(s.modules_loaded, resp->mutable_modules_loaded());
    AddCounts(s.failures_by_status, resp->mutable_failures_by_status());
    AddCounts(s.syscall_counts_top, resp->mutable_syscall_counts_top());
    // child_processes: per image, how many child processes started from it.
    std::vector<trace::CountItem> child_counts;
    for (const auto& c : s.child_processes) {
        auto it = std::find_if(child_counts.begin(), child_counts.end(),
                               [&](const trace::CountItem& ci) { return ci.key == c.image; });
        if (it == child_counts.end()) child_counts.push_back(trace::CountItem{c.image, 1});
        else ++it->count;
    }
    AddCounts(child_counts, resp->mutable_child_processes());
    AddCounts(s.by_op, resp->mutable_counts_by_op());
    for (const auto& c : s.child_processes) {
        TraceChildProcess* m = resp->add_child_process_details();
        m->set_pid(c.pid);
        m->set_create_time(c.create_time);
        m->set_parent_pid(c.parent_pid);
        m->set_image(c.image);
        m->set_cmdline(c.cmdline);
        m->set_start_seq(c.start_seq);
    }
    resp->set_processes_total(s.processes_total);
    resp->set_gaps_total(s.gaps_total);
    return grpc::Status::OK;
}

grpc::Status TraceService::Tree(grpc::ServerContext* ctx, const TraceTreeRequest* req, TraceTreeResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }
    trace::TreeRequest tr;
    tr.root_pid = req->root_pid();
    tr.root_create_time = req->root_create_time();
    tr.max_depth = req->max_depth();
    tr.max_nodes = req->max_nodes();
    const trace::TreeResult t = trace::Tree(reader, tr);
    if (!t.ok) {
        FillError(resp->mutable_status(), Err(t.error.kind.c_str(), t.error.message));
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    for (const auto& root : t.roots) NodeToProto(root, resp->add_roots());
    resp->set_nodes(t.shown_nodes);
    resp->set_truncated(t.truncated);
    resp->set_coverage(t.coverage);
    resp->set_dropped(t.dropped);
    resp->set_total_processes(t.total_processes);
    return grpc::Status::OK;
}

grpc::Status TraceService::Timeline(grpc::ServerContext* ctx, const TraceTimelineRequest* req,
                                    TraceTimelineResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }
    trace::TimelineRequest tl;
    tl.filter = FilterFromProto(req->filter());
    tl.bucket_ms = req->bucket_ms();
    tl.max_buckets = req->max_buckets() ? req->max_buckets() : 120u;
    const trace::TimelineResult t = trace::Timeline(reader, tl);
    if (!t.ok) {
        FillError(resp->mutable_status(), Err(t.error.kind.c_str(), t.error.message));
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    resp->set_bucket_ms(t.bucket_ms);
    resp->set_coverage(t.coverage);
    resp->set_total_events(t.total_events);
    resp->set_dropped(GapRecordTotal(reader.db()));
    for (const auto& b : t.buckets) {
        TraceTimelineBucket* m = resp->add_buckets();
        m->set_start(b.start_time_100ns);
        m->set_total(b.total);
        AddCounts(b.counts_by_class, m->mutable_counts_by_class());
    }
    return grpc::Status::OK;
}

grpc::Status TraceService::Find(grpc::ServerContext* ctx, const TraceFindRequest* req, TraceQueryResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    resp->set_session_id(req->session_id());

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    if (req->text().empty()) {
        FillError(resp->mutable_status(), Err("bad_arg", "text is empty"));
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }
    // Same engine path as trace::Find (M2a): the needle is a text filter, and the
    // default profile is "full". Built here so agent library profiles resolve too.
    // The proto's `fields` (columns to search) is not applied: M2a searches path,
    // path2, detail_json, image and cmdline; `fields` stays unused in M2b.
    trace::QueryRequest q;
    q.filter = FilterFromProto(req->filter());
    q.filter.text = req->text();
    q.filter.text_is_glob = req->glob();
    q.profile = req->profile().empty() ? std::string("full") : req->profile();
    q.cursor = req->cursor();
    q.limit = req->limit();
    ResolveNamedProfile(mgr_, reader, q.profile, &q.inline_profile);
    QueryToProto(trace::Query(reader, q), req->session_id(), resp);
    FillClassesRegistered(mgr_, req->session_id(), reader, resp);
    return grpc::Status::OK;
}

grpc::Status TraceService::Payload(grpc::ServerContext* ctx, const TracePayloadRequest* req,
                                   grpc::ServerWriter<TracePayloadChunk>* writer)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    ChunkWriter out(writer, ctx, "");

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        out.Fail(err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        out.Fail(Err("failed", rerr));
        return grpc::Status::OK;
    }
    const EventExtras x = ReadEventExtras(reader.db(), req->seq());
    bool found = false;
    {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(reader.db(), "SELECT 1 FROM events WHERE seq=?", -1, &st, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(st, 1, static_cast<sqlite3_int64>(req->seq()));
            found = sqlite3_step(st) == SQLITE_ROW;
        }
        sqlite3_finalize(st);
    }
    if (!found) {
        out.Fail(Err("not_found", "no such event"));
        return grpc::Status::OK;
    }
    if (x.payload_sha.empty()) {
        out.Fail(Err("not_found", "event has no payload"));
        return grpc::Status::OK;
    }
    if (!IsSha256Hex(x.payload_sha)) {
        out.Fail(Err("failed", "stored payload id is malformed"));
        return grpc::Status::OK;
    }
    out.SetName(x.payload_sha);

    // Blobs are written by M5; until then a payload is simply not stored.
    const std::wstring blob = dir + L"\\blobs\\" + trace::WideFromUtf8(x.payload_sha);
    std::ifstream in(std::filesystem::path(blob), std::ios::binary);
    if (!in) {
        out.Fail(Err("not_found", "payload blob is not stored for this session"));
        return grpc::Status::OK;
    }
    in.seekg(0, std::ios::end);
    const uint64_t size = static_cast<uint64_t>(in.tellg());
    in.seekg(0, std::ios::beg);
    const uint64_t start = std::min<uint64_t>(req->offset(), size);
    const uint64_t length = req->length() ? std::min<uint64_t>(req->length(), size - start) : size - start;

    if (length == 0) {
        out.Data("", 0, start, true);
        return grpc::Status::OK;
    }
    std::vector<char> buf(kChunkBytes);
    uint64_t done = 0;
    while (done < length) {
        if (out.Cancelled()) break;
        const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunkBytes, length - done));
        in.seekg(static_cast<std::streamoff>(start + done));
        in.read(buf.data(), static_cast<std::streamsize>(want));
        const size_t got = static_cast<size_t>(in.gcount());
        if (got == 0) break;
        const bool last = done + got >= length;
        if (!out.Data(buf.data(), got, start + done, last)) break;
        done += got;
    }
    return grpc::Status::OK;
}

// M5: stitched image of one path from the session's captured FILE writes (payload_map).
grpc::Status TraceService::FileReconstruct(grpc::ServerContext* ctx, const TraceFileReconstructRequest* req,
                                           TraceFileReconstructResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    if (req->path().empty()) {
        FillError(resp->mutable_status(), Err("bad_arg", "path is required"));
        return grpc::Status::OK;
    }

    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        FillError(resp->mutable_status(), Err("failed", rerr));
        return grpc::Status::OK;
    }
    trace::ReconstructOptions opts;
    opts.max_bytes = req->max_bytes();
    opts.include_bytes = req->has_include_bytes() ? req->include_bytes() : true;
    opts.max_segments = req->max_segments() ? req->max_segments() : trace::kReconstructDefaultMaxSegments;
    trace::ReconstructResult r;
    std::string rerr2;
    if (!trace::ReconstructFile(reader, dir, req->path(), opts, &r, &rerr2)) {
        FillError(resp->mutable_status(), Err("failed", rerr2));
        return grpc::Status::OK;
    }
    resp->set_found(r.found);
    resp->set_writes(r.writes);
    resp->set_size(r.size);
    resp->set_size_capped(r.size_capped);
    resp->set_max_bytes(r.max_bytes);
    resp->set_data(std::string(reinterpret_cast<const char*>(r.bytes.data()), r.bytes.size()));
    for (const auto& seg : r.segments) {
        TraceFileSegment* out = resp->add_segments();
        out->set_seq(seg.seq);
        out->set_offset(seg.offset);
        out->set_length(seg.length);
        out->set_sha256(seg.sha256);
        out->set_blob_missing(seg.blob_missing);
    }
    resp->set_segments_truncated(r.segments_truncated);
    for (const auto& h : r.holes) {
        TraceFileHole* out = resp->add_holes();
        out->set_offset(h.offset);
        out->set_length(h.length);
    }
    resp->set_holes_truncated(r.holes_truncated);
    resp->set_missing_blobs(r.missing_blobs);
    resp->set_invalid_rows(r.invalid_rows);
    resp->set_coverage(r.coverage);
    FillOk(resp->mutable_status());
    return grpc::Status::OK;
}

grpc::Status TraceService::ProfileSet(grpc::ServerContext* ctx, const TraceProfileSetRequest* req, OpStatus* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    if (trace::FindBuiltinProfile(req->profile().name())) {
        FillError(resp, Err("builtin", "built-in profile names cannot be replaced"));
        return grpc::Status::OK;
    }
    trace::TraceProfile p;
    std::string perr;
    if (!ProfileFromProto(req->profile(), &p, &perr)) {
        FillError(resp, Err("bad_arg", perr));
        return grpc::Status::OK;
    }
    trace::ErrorInfo err;
    if (!mgr_.SaveProfile(p, &err)) {
        FillError(resp, err);
        return grpc::Status::OK;
    }
    FillOk(resp);
    return grpc::Status::OK;
}

grpc::Status TraceService::ProfileList(grpc::ServerContext* ctx, const TraceProfileListRequest* req,
                                       TraceProfileListResponse* resp)
{
    (void)req;
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    for (const auto& name : trace::BuiltinProfileNames()) {
        if (const trace::TraceProfile* b = trace::FindBuiltinProfile(name)) ProfileToProto(*b, resp->add_profiles());
    }
    trace::ErrorInfo err;
    for (const auto& p : mgr_.ListProfiles(&err)) ProfileToProto(p, resp->add_profiles());
    if (!err.message.empty()) {
        FillError(resp->mutable_status(), err);
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    return grpc::Status::OK;
}

grpc::Status TraceService::ProfileDelete(grpc::ServerContext* ctx, const TraceProfileDeleteRequest* req,
                                         OpStatus* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    trace::ErrorInfo err;
    if (!mgr_.DeleteProfile(req->name(), &err)) {
        FillError(resp, err);
        return grpc::Status::OK;
    }
    FillOk(resp);
    return grpc::Status::OK;
}

grpc::Status TraceService::Purge(grpc::ServerContext* ctx, const TracePurgeRequest* req, TracePurgeResponse* resp)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    const trace::PurgeOutcome out = mgr_.Purge(req->session_id(), req->dry_run());
    if (!out.ok) {
        FillError(resp->mutable_status(), out.error);
        resp->set_dry_run(out.dry_run);
        return grpc::Status::OK;
    }
    FillOk(resp->mutable_status());
    for (const auto& id : out.session_ids) resp->add_session_ids(id);
    resp->set_bytes_freed(out.bytes_freed);
    resp->set_blobs_removed(out.blobs_removed);
    resp->set_dry_run(out.dry_run);
    return grpc::Status::OK;
}

grpc::Status TraceService::Export(grpc::ServerContext* ctx, const TraceExportRequest* req,
                                  grpc::ServerWriter<TracePayloadChunk>* writer)
{
    auto auth = auth::CheckAuth(ctx, token_);
    if (!auth.ok()) return auth;
    ChunkWriter out(writer, ctx, "");

    const std::string fmt = req->format();
    if (fmt != "jsonl" && fmt != "csv" && fmt != "sqlite" && fmt != "payloads") {
        out.Fail(Err("bad_arg", "unknown export format '" + fmt + "' (jsonl | csv | sqlite | payloads)"));
        return grpc::Status::OK;
    }
    std::wstring dir;
    trace::ErrorInfo err;
    if (!mgr_.ResolveSession(req->session_id(), &dir, &err)) {
        out.Fail(err);
        return grpc::Status::OK;
    }
    trace::Reader reader;
    std::string rerr;
    if (!trace::Reader::OpenDir(dir, &reader, &rerr)) {
        out.Fail(Err("failed", rerr));
        return grpc::Status::OK;
    }

    if (fmt == "payloads") {
        // Payload bundles arrive with M5; until then the export says so.
        size_t blobs = 0;
        std::error_code ec;
        for (const auto& f : std::filesystem::directory_iterator(std::filesystem::path(dir) / L"blobs", ec)) {
            (void)f;
            ++blobs;
        }
        out.SetName("payloads.txt");
        const std::string note = "payload bundle not implemented before M5: this session has " +
                                 std::to_string(blobs) + " payload blob file(s) in its blobs directory\n";
        out.Data(note.data(), note.size(), 0, true);
        return grpc::Status::OK;
    }

    if (fmt == "sqlite") {
        // Consistent copy through the SQLite backup API, streamed from a temp file.
        const std::wstring tmp = dir + L"\\export-" + trace::WideFromUtf8(RandomHex8()) + L".db";
        auto remove_tmp = [&tmp]() {
            std::error_code ec;
            std::filesystem::remove(std::filesystem::path(tmp), ec);
        };
        sqlite3* dst = nullptr;
        if (sqlite3_open_v2(trace::Utf8FromWide(tmp).c_str(), &dst, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                            nullptr) != SQLITE_OK) {
            sqlite3_close(dst);
            out.Fail(Err("failed", "open export database"));
            return grpc::Status::OK;
        }
        sqlite3_backup* b = sqlite3_backup_init(dst, "main", reader.db(), "main");
        int rc = SQLITE_ERROR;
        if (b) {
            rc = sqlite3_backup_step(b, -1);
            sqlite3_backup_finish(b);
        }
        sqlite3_close(dst);
        if (rc != SQLITE_DONE) {
            remove_tmp();
            out.Fail(Err("failed", "sqlite backup failed"));
            return grpc::Status::OK;
        }
        out.SetName(req->session_id() + "-export.sqlite");
        std::ifstream in(std::filesystem::path(tmp), std::ios::binary);
        std::vector<char> buf(kChunkBytes);
        uint64_t offset = 0;
        bool sent_eof = false;
        while (in && !out.Cancelled()) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const size_t got = static_cast<size_t>(in.gcount());
            const bool eof = in.eof() || got < buf.size();
            if (!out.Data(buf.data(), got, offset, eof)) break;
            offset += got;
            if (eof) {
                sent_eof = true;
                break;
            }
        }
        in.close();
        remove_tmp();
        if (!sent_eof) out.Data("", 0, offset, true);
        return grpc::Status::OK;
    }

    // jsonl / csv: the profile (default full) applied, paged through the engine.
    out.SetName(fmt == "jsonl" ? "events.jsonl" : "events.csv");
    trace::QueryRequest q;
    q.filter = FilterFromProto(req->filter());
    q.profile = req->profile().empty() ? std::string("full") : req->profile();
    q.limit = kExportPageRows;
    ResolveNamedProfile(mgr_, reader, q.profile, &q.inline_profile);

    std::string buf;
    if (fmt == "csv") buf = kCsvHeader;
    uint64_t offset = 0;
    for (;;) {
        if (out.Cancelled()) return grpc::Status::OK;
        const trace::QueryResult page = trace::Query(reader, q);
        if (!page.ok) {
            out.Fail(Err(page.error.kind.c_str(), page.error.message));
            return grpc::Status::OK;
        }
        for (const auto& row : page.rows) buf += fmt == "jsonl" ? JsonlLine(row) : CsvLine(row);
        if (buf.size() >= kChunkBytes) {
            if (!out.Data(buf.data(), buf.size(), offset, false)) return grpc::Status::OK;
            offset += buf.size();
            buf.clear();
        }
        if (page.next_cursor.empty()) break;
        q.cursor = page.next_cursor;
    }
    out.Data(buf.data(), buf.size(), offset, true);
    return grpc::Status::OK;
}

} // namespace pry
