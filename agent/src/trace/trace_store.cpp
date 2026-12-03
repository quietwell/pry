// agent/src/trace/trace_store.cpp — proc_trace SQLite store (M2a). See trace_store.hpp.

#include "src/trace/trace_store.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_match.hpp"
#include "src/trace/trace_profile.hpp"

#include <sqlite3.h>

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <variant>

namespace pry::trace {

namespace detail {

struct PendingEvent {
    EventRow ev;
    int64_t proc_id = 0;
};

struct PendingProc {
    int64_t proc_id = 0;
    int64_t parent_proc_id = 0;
    ProcessRow row;
    bool exit_update = false;      // true: only exit_seq/exit_status are written
};

struct PendingGap {
    uint64_t from = 0;
    uint64_t to = 0;
    uint64_t records = 0;
};

struct PendingMeta {
    std::string key;
    std::string value;
};

// M5: links a captured payload to the event row of `seq` and records it in payload_map.
struct PendingPayload {
    uint64_t seq = 0;
    uint64_t payload_id = 0;
    std::string path;
    uint64_t offset = 0;
    uint64_t len = 0;
    std::string sha;
};

// M7: cumulative count of one (process, SSN) of the syscall tier. Upserted (the driver's counter is a snapshot).
struct PendingSyscallCount {
    int64_t pid_id = 0;
    uint32_t ssn = 0;
    std::string name;
    uint64_t count = 0;
};

using Pending = std::variant<PendingEvent, PendingProc, PendingGap, PendingMeta, PendingPayload,
                             PendingSyscallCount>;

// Consecutive refused/dropped seqs are coalesced into one gap run.
struct GapRun {
    uint64_t from = 0;
    uint64_t to = 0;
    uint64_t records = 0;
};

struct ProcKeyHash {
    size_t operator()(const ProcKey& k) const noexcept
    {
        const uint64_t h = (k.create_time * 0x9E3779B97F4A7C15ull) ^ (uint64_t{k.pid} * 0xC2B2AE3D27D4EB4Full);
        return static_cast<size_t>(h ^ (h >> 31));
    }
};

}  // namespace detail

// Everything the producers and the writer thread share. Producer-facing state is
// guarded by `mu`; the writer owns `db` while it runs.
struct StoreImpl {
    StoreOptions opts;
    std::wstring dir;
    std::string dir_key;
    std::string db_path_utf8;

    mutable std::mutex mu;
    std::condition_variable work_cv;
    std::condition_variable done_cv;

    std::deque<detail::Pending> queue;     // guarded by mu
    uint64_t queued_events = 0;
    std::unordered_map<ProcKey, int64_t, detail::ProcKeyHash> procs;
    int64_t next_proc_id = 1;
    uint64_t ops_enqueued = 0;
    uint64_t ops_done = 0;
    uint64_t flush_target = 0;
    uint64_t accepted_events = 0;
    uint64_t dropped_queue = 0;
    uint64_t refused_cap = 0;
    uint64_t refused_closed = 0;
    detail::GapRun open_gap;
    bool closed = false;
    bool stop = false;
    bool paused = false;
    bool writer_exited = false;
    StoreState state = StoreState::kRunning;
    std::string reason;
    std::string last_error;

    sqlite3* db = nullptr;                 // owned by the writer thread once started
    std::thread writer;

    std::atomic<uint64_t> events_stored{0};
    std::atomic<uint64_t> commits{0};
    std::atomic<uint64_t> duplicate_seq{0};
    std::atomic<uint64_t> write_errors{0};
    std::atomic<uint64_t> db_bytes{0};
};

namespace {

constexpr const char* kSchemaSql =
    "CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);"
    "CREATE TABLE processes(proc_id INTEGER PRIMARY KEY, pid INT, create_time INT, parent_proc_id INT,"
    " image TEXT, cmdline TEXT, start_seq INT, exit_seq INT, exit_status INT, integrity INT,"
    " user_sid TEXT, image_sha256 TEXT, reason TEXT);"
    "CREATE UNIQUE INDEX ux_proc ON processes(pid, create_time);"
    "CREATE TABLE events(seq INTEGER PRIMARY KEY, ts INT, proc_id INT, tid INT, cls INT, op INT,"
    " status INT, flags INT, path TEXT, path2 TEXT, detail_json TEXT, payload_sha TEXT,"
    " payload_len INT, preview BLOB, stack BLOB);"
    "CREATE INDEX ix_ev_ts ON events(ts);"
    "CREATE INDEX ix_ev_proc ON events(proc_id,seq);"
    "CREATE INDEX ix_ev_cls ON events(cls,op,seq);"
    "CREATE TABLE gaps(from_seq INT, to_seq INT, records INT);"
    "CREATE TABLE profiles(name TEXT PRIMARY KEY, json TEXT);";

constexpr const char* kInsertEventSql =
    "INSERT OR IGNORE INTO events(seq,ts,proc_id,tid,cls,op,status,flags,path,path2,detail_json,"
    "payload_sha,payload_len,preview,stack) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

constexpr const char* kUpsertProcSql =
    "INSERT INTO processes(proc_id,pid,create_time,parent_proc_id,image,cmdline,start_seq,exit_seq,"
    "exit_status,integrity,user_sid,image_sha256,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
    "ON CONFLICT(proc_id) DO UPDATE SET "
    "parent_proc_id=CASE WHEN excluded.parent_proc_id<>0 THEN excluded.parent_proc_id ELSE processes.parent_proc_id END,"
    "image=CASE WHEN excluded.image<>'' THEN excluded.image ELSE processes.image END,"
    "cmdline=CASE WHEN excluded.cmdline<>'' THEN excluded.cmdline ELSE processes.cmdline END,"
    "start_seq=CASE WHEN excluded.start_seq<>0 THEN excluded.start_seq ELSE processes.start_seq END,"
    "integrity=CASE WHEN excluded.integrity<>0 THEN excluded.integrity ELSE processes.integrity END,"
    "user_sid=CASE WHEN excluded.user_sid<>'' THEN excluded.user_sid ELSE processes.user_sid END,"
    "image_sha256=CASE WHEN excluded.image_sha256<>'' THEN excluded.image_sha256 ELSE processes.image_sha256 END,"
    "reason=CASE WHEN excluded.reason<>'' THEN excluded.reason ELSE processes.reason END";

constexpr const char* kExitProcSql = "UPDATE processes SET exit_seq=?, exit_status=? WHERE proc_id=?";
constexpr const char* kInsertGapSql = "INSERT INTO gaps(from_seq,to_seq,records) VALUES(?,?,?)";
constexpr const char* kMetaSql = "INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)";

// M5 payload map. Created on the first payload link (not in kSchemaSql), so a store
// without payloads keeps the contracted object list and schema version 1.
constexpr const char* kPayloadMapSql =
    "CREATE TABLE IF NOT EXISTS payload_map(seq INTEGER PRIMARY KEY, payload_id INT, path TEXT,"
    " offset INT, len INT, sha TEXT);"
    "CREATE INDEX IF NOT EXISTS ix_pm_path ON payload_map(path, seq);";
constexpr const char* kLinkEventSql = "UPDATE events SET payload_sha=?, payload_len=? WHERE seq=?";
constexpr const char* kInsertPayloadMapSql =
    "INSERT OR REPLACE INTO payload_map(seq,payload_id,path,offset,len,sha) VALUES(?,?,?,?,?,?)";

// M7 syscall counts. Created on the first write (not in kSchemaSql), so a store without the syscall
// tier keeps the contracted object list. pid_id = processes.proc_id; a snapshot upserts the count.
constexpr const char* kSyscallCountsSql =
    "CREATE TABLE IF NOT EXISTS syscall_counts(pid_id INT, ssn INT, name TEXT, count INT,"
    " PRIMARY KEY(pid_id, ssn));";
constexpr const char* kUpsertSyscallCountSql =
    "INSERT INTO syscall_counts(pid_id,ssn,name,count) VALUES(?,?,?,?)"
    " ON CONFLICT(pid_id,ssn) DO UPDATE SET count=excluded.count, name=excluded.name";

// Upper bound on one writer transaction. Queue memory is already bounded by
// queue_capacity; larger transactions amortise the B-tree page writes.
constexpr size_t kMaxBatchOps = 200000;

std::wstring DbPathFor(const std::wstring& dir)
{
    std::filesystem::path p(dir);
    p /= L"trace.db";
    return p.wstring();
}

std::string SqliteError(sqlite3* db)
{
    return db ? sqlite3_errmsg(db) : std::string("no database handle");
}

void SetErr(std::string* err, const std::string& msg)
{
    if (err) *err = msg;
}

std::string Win32Error(DWORD code)
{
    return "win32 error " + std::to_string(static_cast<unsigned long>(code));
}

uint64_t NowFileTime()
{
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

// Registry key for "session open in this process": absolute, normalised, lower-case.
std::string DirKey(const std::wstring& dir)
{
    std::error_code ec;
    std::filesystem::path p = std::filesystem::absolute(dir, ec);
    if (ec) p = dir;
    std::wstring s = p.lexically_normal().wstring();
    for (auto& ch : s) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
    }
    return Utf8FromWide(s);
}

std::mutex g_active_mu;
std::set<std::string> g_active;

bool RegisterActive(const std::string& key)
{
    std::lock_guard<std::mutex> lk(g_active_mu);
    return g_active.insert(key).second;
}

void UnregisterActive(const std::string& key)
{
    std::lock_guard<std::mutex> lk(g_active_mu);
    g_active.erase(key);
}

bool IsActive(const std::string& key)
{
    std::lock_guard<std::mutex> lk(g_active_mu);
    return g_active.count(key) != 0;
}

bool ParseStateName(const std::string& s, StoreState* out)
{
    if (s == "running") *out = StoreState::kRunning;
    else if (s == "stopped") *out = StoreState::kStopped;
    else if (s == "capped") *out = StoreState::kCapped;
    else if (s == "interrupted") *out = StoreState::kInterrupted;
    else return false;
    return true;
}

// ----------------------------------------------------------- SQL functions ----

void SqlGlobFull(sqlite3_context* ctx, int, sqlite3_value** argv)
{
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL || sqlite3_value_type(argv[1]) == SQLITE_NULL) {
        sqlite3_result_null(ctx);
        return;
    }
    const char* p = reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
    const int plen = sqlite3_value_bytes(argv[0]);
    const char* t = reinterpret_cast<const char*>(sqlite3_value_text(argv[1]));
    const int tlen = sqlite3_value_bytes(argv[1]);
    static const char kEmpty[] = "";
    const std::string_view pat(p ? p : kEmpty, static_cast<size_t>(plen));
    const std::string_view txt(t ? t : kEmpty, static_cast<size_t>(tlen));
    sqlite3_result_int(ctx, GlobMatchCI(pat, txt) ? 1 : 0);
}

void SqlGlobLeaf(sqlite3_context* ctx, int, sqlite3_value** argv)
{
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL || sqlite3_value_type(argv[1]) == SQLITE_NULL) {
        sqlite3_result_null(ctx);
        return;
    }
    const char* p = reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
    const int plen = sqlite3_value_bytes(argv[0]);
    const char* t = reinterpret_cast<const char*>(sqlite3_value_text(argv[1]));
    const int tlen = sqlite3_value_bytes(argv[1]);
    static const char kEmpty[] = "";
    const std::string_view pat(p ? p : kEmpty, static_cast<size_t>(plen));
    const std::string_view txt(t ? t : kEmpty, static_cast<size_t>(tlen));
    sqlite3_result_int(ctx, GlobMatchCI(pat, LeafName(txt)) ? 1 : 0);
}

// Glob functions used by trace_query.cpp. Registered on every reader connection.
bool RegisterSqlFunctions(sqlite3* db)
{
    const int flags = SQLITE_UTF8 | SQLITE_DETERMINISTIC;
    return sqlite3_create_function_v2(db, "pry_glob_full", 2, flags, nullptr, SqlGlobFull,
                                      nullptr, nullptr, nullptr) == SQLITE_OK &&
           sqlite3_create_function_v2(db, "pry_glob_leaf", 2, flags, nullptr, SqlGlobLeaf,
                                      nullptr, nullptr, nullptr) == SQLITE_OK;
}

// ------------------------------------------------------------ connections ----

bool ConfigureWriterConnection(sqlite3* db, const StoreOptions& opts, std::string* err)
{
    sqlite3_busy_timeout(db, 5000);
    sqlite3_stmt* s = nullptr;
    if (sqlite3_prepare_v2(db, "PRAGMA journal_mode=WAL", -1, &s, nullptr) != SQLITE_OK) {
        SetErr(err, SqliteError(db));
        return false;
    }
    std::string mode;
    if (sqlite3_step(s) == SQLITE_ROW) {
        mode = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
    }
    sqlite3_finalize(s);
    if (mode != "wal") {
        SetErr(err, "journal_mode is '" + mode + "', WAL required");
        return false;
    }
    char cache_sql[64];
    char wal_sql[64];
    std::snprintf(cache_sql, sizeof(cache_sql), "PRAGMA cache_size=-%u", static_cast<unsigned>(opts.cache_kib));
    std::snprintf(wal_sql, sizeof(wal_sql), "PRAGMA wal_autocheckpoint=%u",
                  static_cast<unsigned>(opts.wal_autocheckpoint_pages));
    const char* pragmas[] = {"PRAGMA synchronous=NORMAL", cache_sql, wal_sql};
    for (const char* sql : pragmas) {
        if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
            SetErr(err, SqliteError(db));
            return false;
        }
    }
    return true;
}

// Retries BEGIN/COMMIT on SQLITE_BUSY (profile saves and readers may hold locks briefly).
bool ExecRetry(sqlite3* db, const char* sql, std::string* err)
{
    for (int attempt = 0; attempt < 50; ++attempt) {
        const int rc = sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
        if (rc == SQLITE_OK) return true;
        if (rc != SQLITE_BUSY && rc != SQLITE_LOCKED) {
            SetErr(err, SqliteError(db));
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    SetErr(err, "database busy");
    return false;
}

bool PrepareStmt(sqlite3* db, const char* sql, sqlite3_stmt** out, std::string* err)
{
    if (sqlite3_prepare_v2(db, sql, -1, out, nullptr) != SQLITE_OK) {
        SetErr(err, SqliteError(db));
        return false;
    }
    return true;
}

// Autocommit single-row meta write (used outside the batch transaction).
bool ExecMeta(sqlite3* db, const std::string& key, const std::string& value, std::string* err)
{
    sqlite3_stmt* s = nullptr;
    if (!PrepareStmt(db, kMetaSql, &s, err)) return false;
    sqlite3_bind_text(s, 1, key.data(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(s, 2, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
    const int rc = sqlite3_step(s);
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE) {
        SetErr(err, SqliteError(db));
        return false;
    }
    return true;
}

// Opens an existing trace.db read-write with a busy timeout (profile writes).
bool OpenExistingRw(const std::wstring& dir, sqlite3** out, std::string* err)
{
    const std::wstring db_path = DbPathFor(dir);
    std::error_code ec;
    if (!std::filesystem::exists(db_path, ec)) {
        SetErr(err, "no trace.db in session directory");
        return false;
    }
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(Utf8FromWide(db_path).c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
        SetErr(err, SqliteError(db));
        sqlite3_close(db);
        return false;
    }
    sqlite3_busy_timeout(db, 5000);
    *out = db;
    return true;
}

// ------------------------------------------------------------- bookkeeping ----

void SetStateLocked(StoreImpl& im, StoreState state, const std::string& reason)
{
    im.state = state;
    im.reason = reason;
    im.queue.push_back(detail::PendingMeta{"state", StoreStateName(state)});
    im.queue.push_back(detail::PendingMeta{"reason", reason});
    im.ops_enqueued += 2;
}

// Resolves (pid, create_time) to proc_id, queueing a row on first sight. An unseen
// parent is created as a 'stub' so the parent identity is kept. Caller holds mu.
int64_t EnsureProcLocked(StoreImpl& im, uint32_t pid, uint64_t create_time,
                         uint32_t parent_pid, uint64_t parent_create_time, const char* reason)
{
    const ProcKey key{pid, create_time};
    const auto it = im.procs.find(key);
    if (it != im.procs.end()) return it->second;

    int64_t parent_id = 0;
    if (parent_pid != 0) {
        parent_id = EnsureProcLocked(im, parent_pid, parent_create_time, 0, 0, "stub");
    }
    const int64_t id = im.next_proc_id++;
    im.procs.emplace(key, id);

    detail::PendingProc pp;
    pp.proc_id = id;
    pp.parent_proc_id = parent_id;
    pp.row.pid = pid;
    pp.row.create_time = create_time;
    pp.row.reason = reason;
    im.queue.push_back(std::move(pp));
    ++im.ops_enqueued;
    return id;
}

void FlushGapLocked(StoreImpl& im)
{
    if (im.open_gap.records == 0) return;
    im.queue.push_back(detail::PendingGap{im.open_gap.from, im.open_gap.to, im.open_gap.records});
    ++im.ops_enqueued;
    im.open_gap = detail::GapRun{};
}

void CoalesceGapLocked(StoreImpl& im, uint64_t seq)
{
    if (im.open_gap.records != 0 && seq == im.open_gap.to + 1) {
        im.open_gap.to = seq;
        ++im.open_gap.records;
        return;
    }
    FlushGapLocked(im);
    im.open_gap = detail::GapRun{seq, seq, 1};
}

// ------------------------------------------------------------------ writer ----

struct WriterStmts {
    sqlite3_stmt* event = nullptr;
    sqlite3_stmt* proc_upsert = nullptr;
    sqlite3_stmt* proc_exit = nullptr;
    sqlite3_stmt* gap = nullptr;
    sqlite3_stmt* meta = nullptr;
    sqlite3_stmt* link_event = nullptr;     // M5, prepared with payload_map
    sqlite3_stmt* link_map = nullptr;
    bool payload_map_ready = false;
    sqlite3_stmt* sys_count = nullptr;      // M7, prepared with syscall_counts
    bool syscall_counts_ready = false;

    void Finalize()
    {
        for (sqlite3_stmt** s : {&event, &proc_upsert, &proc_exit, &gap, &meta, &link_event, &link_map,
                                 &sys_count}) {
            if (*s) sqlite3_finalize(*s);
            *s = nullptr;
        }
    }
};

void BindText(sqlite3_stmt* s, int idx, const std::string& v)
{
    sqlite3_bind_text(s, idx, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}

void BindBlob(sqlite3_stmt* s, int idx, const std::vector<uint8_t>& v)
{
    if (v.empty()) {
        sqlite3_bind_null(s, idx);
    } else {
        sqlite3_bind_blob(s, idx, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
    }
}

void BindEvent(sqlite3_stmt* s, const detail::PendingEvent& pe)
{
    const EventRow& e = pe.ev;
    sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(e.seq));
    sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(e.time_100ns));
    sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(pe.proc_id));
    sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(e.tid));
    sqlite3_bind_int64(s, 5, static_cast<sqlite3_int64>(static_cast<uint16_t>(e.cls)));
    sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(e.op));
    sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(e.status));
    sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(e.flags));
    BindText(s, 9, e.path);
    BindText(s, 10, e.path2);
    BindText(s, 11, e.detail_json);
    BindText(s, 12, e.payload_sha);
    sqlite3_bind_int64(s, 13, static_cast<sqlite3_int64>(e.payload_len));
    BindBlob(s, 14, e.preview);
    BindBlob(s, 15, e.stack);
}

void BindProc(sqlite3_stmt* s, const detail::PendingProc& pp)
{
    const ProcessRow& r = pp.row;
    if (pp.exit_update) {
        sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(r.exit_seq));
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(r.exit_status));
        sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(pp.proc_id));
        return;
    }
    sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(pp.proc_id));
    sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(r.pid));
    sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(r.create_time));
    sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(pp.parent_proc_id));
    BindText(s, 5, r.image);
    BindText(s, 6, r.cmdline);
    sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(r.start_seq));
    sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(r.exit_seq));
    sqlite3_bind_int64(s, 9, static_cast<sqlite3_int64>(r.exit_status));
    sqlite3_bind_int64(s, 10, static_cast<sqlite3_int64>(r.integrity));
    BindText(s, 11, r.user_sid);
    BindText(s, 12, r.image_sha256);
    BindText(s, 13, r.reason.empty() ? std::string("unknown") : r.reason);
}

// M5: creates payload_map on first use, then links the payload to its event row and
// records the map row. Runs inside the batch transaction. False: err holds the reason.
bool ApplyPayloadLink(StoreImpl& im, WriterStmts& st, const detail::PendingPayload& pl, std::string* err)
{
    if (!st.payload_map_ready) {
        if (sqlite3_exec(im.db, kPayloadMapSql, nullptr, nullptr, nullptr) != SQLITE_OK) {
            *err = SqliteError(im.db);
            return false;
        }
        if (!PrepareStmt(im.db, kLinkEventSql, &st.link_event, err) ||
            !PrepareStmt(im.db, kInsertPayloadMapSql, &st.link_map, err)) {
            return false;
        }
        st.payload_map_ready = true;
    }
    sqlite3_bind_text(st.link_event, 1, pl.sha.data(), static_cast<int>(pl.sha.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.link_event, 2, static_cast<sqlite3_int64>(pl.len));
    sqlite3_bind_int64(st.link_event, 3, static_cast<sqlite3_int64>(pl.seq));
    const int rc1 = sqlite3_step(st.link_event);
    sqlite3_reset(st.link_event);
    if (rc1 != SQLITE_DONE) {
        *err = SqliteError(im.db);
        return false;
    }
    sqlite3_bind_int64(st.link_map, 1, static_cast<sqlite3_int64>(pl.seq));
    sqlite3_bind_int64(st.link_map, 2, static_cast<sqlite3_int64>(pl.payload_id));
    BindText(st.link_map, 3, pl.path);
    sqlite3_bind_int64(st.link_map, 4, static_cast<sqlite3_int64>(pl.offset));
    sqlite3_bind_int64(st.link_map, 5, static_cast<sqlite3_int64>(pl.len));
    BindText(st.link_map, 6, pl.sha);
    const int rc2 = sqlite3_step(st.link_map);
    sqlite3_reset(st.link_map);
    if (rc2 != SQLITE_DONE) {
        *err = SqliteError(im.db);
        return false;
    }
    return true;
}

// Records events that did not reach the database as gaps (own transaction).
void RecordLoss(StoreImpl& im, const std::deque<detail::Pending>& batch, const std::string& why)
{
    std::vector<uint64_t> seqs;
    for (const auto& p : batch) {
        if (const auto* e = std::get_if<detail::PendingEvent>(&p)) seqs.push_back(e->ev.seq);
    }
    im.write_errors.fetch_add(1);
    {
        std::lock_guard<std::mutex> lk(im.mu);
        im.last_error = why;
    }
    if (seqs.empty()) return;
    std::sort(seqs.begin(), seqs.end());

    std::string err;
    if (!ExecRetry(im.db, "BEGIN IMMEDIATE", &err)) return;
    sqlite3_stmt* s = nullptr;
    if (PrepareStmt(im.db, kInsertGapSql, &s, &err)) {
        size_t i = 0;
        while (i < seqs.size()) {
            size_t j = i;
            while (j + 1 < seqs.size() && seqs[j + 1] <= seqs[j] + 1) ++j;
            sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(seqs[i]));
            sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(seqs[j]));
            sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(j - i + 1));
            sqlite3_step(s);
            sqlite3_reset(s);
            i = j + 1;
        }
        sqlite3_finalize(s);
        ExecRetry(im.db, "COMMIT", &err);
    } else {
        sqlite3_exec(im.db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
}

// M7: creates syscall_counts on first use, then upserts one count row. Inside the batch transaction.
bool ApplySyscallCount(StoreImpl& im, WriterStmts& st, const detail::PendingSyscallCount& c, std::string* err)
{
    if (!st.syscall_counts_ready) {
        if (sqlite3_exec(im.db, kSyscallCountsSql, nullptr, nullptr, nullptr) != SQLITE_OK) {
            *err = SqliteError(im.db);
            return false;
        }
        if (!PrepareStmt(im.db, kUpsertSyscallCountSql, &st.sys_count, err)) return false;
        st.syscall_counts_ready = true;
    }
    sqlite3_bind_int64(st.sys_count, 1, static_cast<sqlite3_int64>(c.pid_id));
    sqlite3_bind_int64(st.sys_count, 2, static_cast<sqlite3_int64>(c.ssn));
    BindText(st.sys_count, 3, c.name);
    sqlite3_bind_int64(st.sys_count, 4, static_cast<sqlite3_int64>(c.count));
    const int rc = sqlite3_step(st.sys_count);
    sqlite3_reset(st.sys_count);
    if (rc != SQLITE_DONE) {
        *err = SqliteError(im.db);
        return false;
    }
    return true;
}

// Byte cap is checked after each commit (page_count * page_size + WAL file size).
void AfterCommit(StoreImpl& im)
{
    uint64_t pages = 0;
    uint64_t page_size = 0;
    sqlite3_stmt* s = nullptr;
    if (sqlite3_prepare_v2(im.db, "PRAGMA page_count", -1, &s, nullptr) == SQLITE_OK) {
        if (sqlite3_step(s) == SQLITE_ROW) pages = static_cast<uint64_t>(sqlite3_column_int64(s, 0));
    }
    sqlite3_finalize(s);
    s = nullptr;
    if (sqlite3_prepare_v2(im.db, "PRAGMA page_size", -1, &s, nullptr) == SQLITE_OK) {
        if (sqlite3_step(s) == SQLITE_ROW) page_size = static_cast<uint64_t>(sqlite3_column_int64(s, 0));
    }
    sqlite3_finalize(s);

    std::error_code ec;
    uint64_t wal = 0;
    const std::filesystem::path wal_path = std::filesystem::path(im.dir) / L"trace.db-wal";
    if (std::filesystem::exists(wal_path, ec)) {
        const auto sz = std::filesystem::file_size(wal_path, ec);
        if (!ec) wal = static_cast<uint64_t>(sz);
    }
    const uint64_t bytes = pages * page_size + wal;
    im.db_bytes = bytes;
    if (bytes >= im.opts.max_bytes) {
        std::lock_guard<std::mutex> lk(im.mu);
        if (im.state == StoreState::kRunning) {
            SetStateLocked(im, StoreState::kCapped, "cap");
            im.work_cv.notify_all();
        }
    }
}

void CommitBatch(StoreImpl& im, WriterStmts& st, std::deque<detail::Pending>& batch)
{
    std::string err;
    if (!ExecRetry(im.db, "BEGIN IMMEDIATE", &err)) {
        RecordLoss(im, batch, "begin: " + err);
        return;
    }
    uint64_t inserted = 0;
    uint64_t dups = 0;
    bool ok = true;
    for (const auto& p : batch) {
        int rc = SQLITE_DONE;
        sqlite3_stmt* s = nullptr;
        if (const auto* e = std::get_if<detail::PendingEvent>(&p)) {
            s = st.event;
            BindEvent(s, *e);
            rc = sqlite3_step(s);
            sqlite3_reset(s);
            if (rc == SQLITE_DONE) {
                if (sqlite3_changes(im.db) == 0) ++dups;
                else ++inserted;
                continue;
            }
        } else if (const auto* pr = std::get_if<detail::PendingProc>(&p)) {
            s = pr->exit_update ? st.proc_exit : st.proc_upsert;
            BindProc(s, *pr);
        } else if (const auto* g = std::get_if<detail::PendingGap>(&p)) {
            s = st.gap;
            sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(g->from));
            sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(g->to));
            sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(g->records));
        } else if (const auto* m = std::get_if<detail::PendingMeta>(&p)) {
            s = st.meta;
            BindText(s, 1, m->key);
            BindText(s, 2, m->value);
        } else if (const auto* pl = std::get_if<detail::PendingPayload>(&p)) {
            std::string link_err;
            rc = ApplyPayloadLink(im, st, *pl, &link_err) ? SQLITE_DONE : SQLITE_ERROR;
            if (rc != SQLITE_DONE) err = link_err;
        } else if (const auto* sc = std::get_if<detail::PendingSyscallCount>(&p)) {
            std::string count_err;
            rc = ApplySyscallCount(im, st, *sc, &count_err) ? SQLITE_DONE : SQLITE_ERROR;
            if (rc != SQLITE_DONE) err = count_err;
        }
        if (s && !std::holds_alternative<detail::PendingEvent>(p)) {
            rc = sqlite3_step(s);
            sqlite3_reset(s);
        }
        if (rc != SQLITE_DONE) {
            ok = false;
            err = SqliteError(im.db);
            break;
        }
    }
    if (ok && !ExecRetry(im.db, "COMMIT", &err)) ok = false;
    if (!ok) {
        sqlite3_exec(im.db, "ROLLBACK", nullptr, nullptr, nullptr);
        RecordLoss(im, batch, err);
        return;
    }
    im.events_stored.fetch_add(inserted);
    im.duplicate_seq.fetch_add(dups);
    im.commits.fetch_add(1);
    AfterCommit(im);
}

void WriterMain(StoreImpl& im)
{
    WriterStmts st;
    std::string err;
    const bool prepared =
        PrepareStmt(im.db, kInsertEventSql, &st.event, &err) &&
        PrepareStmt(im.db, kUpsertProcSql, &st.proc_upsert, &err) &&
        PrepareStmt(im.db, kExitProcSql, &st.proc_exit, &err) &&
        PrepareStmt(im.db, kInsertGapSql, &st.gap, &err) &&
        PrepareStmt(im.db, kMetaSql, &st.meta, &err);
    if (!prepared) {
        std::lock_guard<std::mutex> lk(im.mu);
        im.last_error = "prepare: " + err;
    }

    for (;;) {
        std::deque<detail::Pending> batch;
        bool exit_now = false;
        {
            std::unique_lock<std::mutex> lk(im.mu);
            im.work_cv.wait_for(lk, std::chrono::milliseconds(im.opts.batch_ms), [&] {
                return im.stop ||
                       (!im.paused && (im.queued_events >= im.opts.batch_rows || im.ops_done < im.flush_target));
            });
            if (im.paused && !im.stop) continue;
            while (!im.queue.empty() && batch.size() < kMaxBatchOps) {
                detail::Pending p = std::move(im.queue.front());
                im.queue.pop_front();
                if (std::holds_alternative<detail::PendingEvent>(p)) --im.queued_events;
                batch.push_back(std::move(p));
            }
            if (batch.empty() && im.stop) exit_now = true;
        }
        if (exit_now) break;
        if (batch.empty()) continue;

        if (prepared) {
            CommitBatch(im, st, batch);
        } else {
            RecordLoss(im, batch, "writer not prepared");
        }
        {
            std::lock_guard<std::mutex> lk(im.mu);
            im.ops_done += batch.size();
        }
        im.done_cv.notify_all();
    }

    st.Finalize();
    if (im.db) {
        sqlite3_wal_checkpoint_v2(im.db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
        sqlite3_close(im.db);
        im.db = nullptr;
    }
    {
        std::lock_guard<std::mutex> lk(im.mu);
        im.writer_exited = true;
    }
    im.done_cv.notify_all();
}

}  // namespace

// ------------------------------------------------------------------- Store ----

const char* StoreStateName(StoreState state)
{
    switch (state) {
    case StoreState::kRunning: return "running";
    case StoreState::kStopped: return "stopped";
    case StoreState::kCapped: return "capped";
    case StoreState::kInterrupted: return "interrupted";
    }
    return "unknown";
}

Store::Store(std::unique_ptr<StoreImpl> impl) : impl_(std::move(impl)) {}

Store::~Store()
{
    if (impl_) Close(nullptr);
}

std::unique_ptr<Store> Store::Create(const std::wstring& dir, const StoreOptions& opts, std::string* err)
{
    if (dir.empty()) {
        SetErr(err, "empty session directory");
        return nullptr;
    }
    const std::string key = DirKey(dir);
    if (!RegisterActive(key)) {
        SetErr(err, "session directory is already open in this process");
        return nullptr;
    }
    auto fail = [&](const std::string& msg) {
        UnregisterActive(key);
        SetErr(err, msg);
        return std::unique_ptr<Store>();
    };

    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return fail("create session directory: " + ec.message());
    if (opts.system_only_acl) {
        std::string acl_err;
        if (!ApplySystemOnlyAcl(dir, &acl_err)) return fail("session directory ACL: " + acl_err);
    }
    std::filesystem::create_directories(std::filesystem::path(dir) / L"blobs", ec);
    if (ec) return fail("create blobs directory: " + ec.message());

    const std::wstring db_path = DbPathFor(dir);
    if (std::filesystem::exists(db_path, ec)) return fail("trace.db already exists");

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(Utf8FromWide(db_path).c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                        nullptr) != SQLITE_OK) {
        const std::string e = SqliteError(db);
        sqlite3_close(db);
        return fail("open trace.db: " + e);
    }
    std::string e;
    if (!ConfigureWriterConnection(db, opts, &e)) {
        sqlite3_close(db);
        return fail("configure trace.db: " + e);
    }
    if (!ExecRetry(db, "BEGIN IMMEDIATE", &e) || sqlite3_exec(db, kSchemaSql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        if (e.empty()) e = SqliteError(db);
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return fail("create schema: " + e);
    }
    const std::string created = std::to_string(NowFileTime());
    const std::pair<const char*, std::string> meta_rows[] = {
        {"schema_version", std::to_string(kSchemaVersion)},
        {"session_id", opts.session_id},
        {"label", opts.label},
        {"created_100ns", created},
        {"state", StoreStateName(StoreState::kRunning)},
        {"reason", ""},
        {"max_events", std::to_string(opts.max_events)},
        {"max_bytes", std::to_string(opts.max_bytes)},
        {"retention_days", std::to_string(opts.retention_days)},
    };
    for (const auto& row : meta_rows) {
        if (!ExecMeta(db, row.first, row.second, &e)) {
            sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
            sqlite3_close(db);
            return fail("write meta: " + e);
        }
    }
    if (sqlite3_exec(db, "PRAGMA user_version=1", nullptr, nullptr, nullptr) != SQLITE_OK ||
        !ExecRetry(db, "COMMIT", &e)) {
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return fail("commit schema: " + e);
    }

    auto impl = std::make_unique<StoreImpl>();
    impl->opts = opts;
    if (impl->opts.queue_capacity == 0) impl->opts.queue_capacity = 1;
    if (impl->opts.batch_rows == 0) impl->opts.batch_rows = 1000;
    if (impl->opts.batch_ms == 0) impl->opts.batch_ms = 1;
    impl->dir = dir;
    impl->dir_key = key;
    impl->db_path_utf8 = Utf8FromWide(db_path);
    impl->db = db;
    impl->writer = std::thread(WriterMain, std::ref(*impl));
    return std::unique_ptr<Store>(new Store(std::move(impl)));
}

std::unique_ptr<Store> Store::Open(const std::wstring& dir, const StoreOptions& opts, std::string* err)
{
    const std::string key = DirKey(dir);
    if (!RegisterActive(key)) {
        SetErr(err, "session directory is already open in this process");
        return nullptr;
    }
    auto fail = [&](const std::string& msg) {
        UnregisterActive(key);
        SetErr(err, msg);
        return std::unique_ptr<Store>();
    };

    const std::wstring db_path = DbPathFor(dir);
    std::error_code ec;
    if (!std::filesystem::exists(db_path, ec)) return fail("no trace.db in session directory");

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(Utf8FromWide(db_path).c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
        const std::string e = SqliteError(db);
        sqlite3_close(db);
        return fail("open trace.db: " + e);
    }
    std::string e;
    if (!ConfigureWriterConnection(db, opts, &e)) {
        sqlite3_close(db);
        return fail("configure trace.db: " + e);
    }

    sqlite3_stmt* s = nullptr;
    int version = -1;
    if (PrepareStmt(db, "PRAGMA user_version", &s, &e)) {
        if (sqlite3_step(s) == SQLITE_ROW) version = sqlite3_column_int(s, 0);
        sqlite3_finalize(s);
    }
    if (version != Store::kSchemaVersion) {
        sqlite3_close(db);
        return fail("unsupported trace.db schema version " + std::to_string(version));
    }

    auto impl = std::make_unique<StoreImpl>();
    impl->opts = opts;
    if (impl->opts.queue_capacity == 0) impl->opts.queue_capacity = 1;
    if (impl->opts.batch_rows == 0) impl->opts.batch_rows = 1000;
    if (impl->opts.batch_ms == 0) impl->opts.batch_ms = 1;

    // Process identity map and next proc_id, from the rows already on disk.
    if (PrepareStmt(db, "SELECT proc_id, pid, create_time FROM processes", &s, &e)) {
        while (sqlite3_step(s) == SQLITE_ROW) {
            const int64_t id = sqlite3_column_int64(s, 0);
            const ProcKey key_row{static_cast<uint32_t>(sqlite3_column_int64(s, 1)),
                                  static_cast<uint64_t>(sqlite3_column_int64(s, 2))};
            impl->procs.emplace(key_row, id);
            impl->next_proc_id = std::max(impl->next_proc_id, id + 1);
        }
        sqlite3_finalize(s);
    }

    // Previous state: a 'running' row means the previous writer died without Close().
    StoreState prior = StoreState::kStopped;
    std::string prior_name;
    if (PrepareStmt(db, "SELECT v FROM meta WHERE k='state'", &s, &e)) {
        if (sqlite3_step(s) == SQLITE_ROW) {
            prior_name = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
        }
        sqlite3_finalize(s);
    }
    ParseStateName(prior_name, &prior);
    std::string reason_text;
    if (PrepareStmt(db, "SELECT v FROM meta WHERE k='reason'", &s, &e)) {
        if (sqlite3_step(s) == SQLITE_ROW) {
            reason_text = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
        }
        sqlite3_finalize(s);
    }
    StoreState now_state = StoreState::kRunning;
    std::string now_reason;
    if (prior == StoreState::kCapped) {
        now_state = StoreState::kCapped;
        now_reason = reason_text.empty() ? "cap" : reason_text;
    } else if (prior == StoreState::kRunning || prior == StoreState::kInterrupted) {
        now_state = StoreState::kInterrupted;
        now_reason = "writer_lost";
    }
    if (!ExecMeta(db, "state", StoreStateName(now_state), &e) || !ExecMeta(db, "reason", now_reason, &e)) {
        sqlite3_close(db);
        return fail("update meta: " + e);
    }

    impl->dir = dir;
    impl->dir_key = key;
    impl->db_path_utf8 = Utf8FromWide(db_path);
    impl->state = now_state;
    impl->reason = now_reason;
    impl->db = db;
    impl->writer = std::thread(WriterMain, std::ref(*impl));
    return std::unique_ptr<Store>(new Store(std::move(impl)));
}

bool Store::Enqueue(EventRow ev)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) {
        ++im.refused_closed;
        return false;
    }
    if (im.state == StoreState::kCapped) {
        ++im.refused_cap;
        CoalesceGapLocked(im, ev.seq);
        return false;
    }
    if (im.accepted_events >= im.opts.max_events) {
        SetStateLocked(im, StoreState::kCapped, "cap");
        im.work_cv.notify_all();
        ++im.refused_cap;
        CoalesceGapLocked(im, ev.seq);
        return false;
    }
    if (im.queued_events >= im.opts.queue_capacity) {
        ++im.dropped_queue;
        CoalesceGapLocked(im, ev.seq);
        return false;
    }
    const int64_t proc_id = EnsureProcLocked(im, ev.proc.pid, ev.proc.create_time, 0, 0, "stub");
    detail::PendingEvent pe;
    pe.ev = std::move(ev);
    pe.proc_id = proc_id;
    im.queue.push_back(std::move(pe));
    ++im.queued_events;
    ++im.accepted_events;
    ++im.ops_enqueued;
    if (im.queued_events >= im.opts.batch_rows) im.work_cv.notify_one();
    return true;
}

int64_t Store::UpsertProcess(const ProcessRow& row)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) return 0;
    int64_t parent_id = 0;
    if (row.parent_pid != 0) {
        parent_id = EnsureProcLocked(im, row.parent_pid, row.parent_create_time, 0, 0, "stub");
    }
    const ProcKey key{row.pid, row.create_time};
    int64_t id = 0;
    const auto it = im.procs.find(key);
    if (it != im.procs.end()) {
        id = it->second;
    } else {
        id = im.next_proc_id++;
        im.procs.emplace(key, id);
    }
    detail::PendingProc pp;
    pp.proc_id = id;
    pp.parent_proc_id = parent_id;
    pp.row = row;
    im.queue.push_back(std::move(pp));
    ++im.ops_enqueued;
    return id;
}

bool Store::SetProcessExit(uint32_t pid, uint64_t create_time, uint64_t exit_seq, int32_t exit_status)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) return false;
    const int64_t id = EnsureProcLocked(im, pid, create_time, 0, 0, "stub");
    detail::PendingProc pp;
    pp.proc_id = id;
    pp.exit_update = true;
    pp.row.exit_seq = exit_seq;
    pp.row.exit_status = exit_status;
    im.queue.push_back(std::move(pp));
    ++im.ops_enqueued;
    return true;
}

bool Store::LinkPayload(uint64_t seq, uint64_t payload_id, const std::string& path, uint64_t offset, uint64_t len,
                        const std::string& sha256)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) return false;
    detail::PendingPayload pl;
    pl.seq = seq;
    pl.payload_id = payload_id;
    pl.path = path;
    pl.offset = offset;
    pl.len = len;
    pl.sha = sha256;
    im.queue.push_back(std::move(pl));
    ++im.ops_enqueued;
    return true;
}

bool Store::SetSyscallCount(int64_t pid_id, uint32_t ssn, const std::string& name, uint64_t count)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) return false;
    detail::PendingSyscallCount c;
    c.pid_id = pid_id;
    c.ssn = ssn;
    c.name = name;
    c.count = count;
    im.queue.push_back(std::move(c));
    ++im.ops_enqueued;
    return true;
}

void Store::AddGap(uint64_t from_seq, uint64_t to_seq, uint64_t records)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) {
        ++im.refused_closed;
        return;
    }
    im.queue.push_back(detail::PendingGap{from_seq, to_seq, records});
    ++im.ops_enqueued;
}

void Store::SetMeta(const std::string& key, const std::string& value)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) return;
    im.queue.push_back(detail::PendingMeta{key, value});
    ++im.ops_enqueued;
}

void Store::MarkState(StoreState state, const std::string& reason)
{
    StoreImpl& im = *impl_;
    std::lock_guard<std::mutex> lk(im.mu);
    if (im.closed) return;
    SetStateLocked(im, state, reason);
    im.work_cv.notify_all();
}

void Store::Flush()
{
    StoreImpl& im = *impl_;
    std::unique_lock<std::mutex> lk(im.mu);
    if (im.writer_exited) return;
    FlushGapLocked(im);
    const uint64_t target = im.ops_enqueued;
    im.flush_target = std::max(im.flush_target, target);
    im.work_cv.notify_all();
    im.done_cv.wait(lk, [&] { return im.ops_done >= target || im.writer_exited; });
}

bool Store::Close(std::string* err)
{
    StoreImpl& im = *impl_;
    {
        std::lock_guard<std::mutex> lk(im.mu);
        if (im.closed) return im.write_errors.load() == 0;
        im.closed = true;
        FlushGapLocked(im);
        if (im.state == StoreState::kRunning) {
            SetStateLocked(im, StoreState::kStopped, im.reason);
        }
        im.stop = true;
    }
    im.work_cv.notify_all();
    if (im.writer.joinable()) im.writer.join();
    UnregisterActive(im.dir_key);
    const bool clean = im.write_errors.load() == 0;
    if (!clean) {
        std::lock_guard<std::mutex> lk(im.mu);
        SetErr(err, im.last_error);
    }
    return clean;
}

StoreStats Store::Stats() const
{
    const StoreImpl& im = *impl_;
    StoreStats s;
    {
        std::lock_guard<std::mutex> lk(im.mu);
        s.state = im.state;
        s.reason = im.reason;
        s.events_accepted = im.accepted_events;
        s.events_queued = im.queued_events;
        s.dropped_queue = im.dropped_queue;
        s.refused_cap = im.refused_cap;
        s.refused_closed = im.refused_closed;
        s.last_error = im.last_error;
    }
    s.queue_capacity = im.opts.queue_capacity;
    s.events_stored = im.events_stored.load();
    s.duplicate_seq = im.duplicate_seq.load();
    s.commits = im.commits.load();
    s.db_bytes = im.db_bytes.load();
    s.write_errors = im.write_errors.load();
    return s;
}

const std::wstring& Store::dir() const
{
    return impl_->dir;
}

std::wstring Store::DbPath() const
{
    return DbPathFor(impl_->dir);
}

bool Store::SaveProfile(const std::string& name, const std::string& json, std::string* err)
{
    std::string e;
    if (!ValidProfileName(name, &e)) {
        SetErr(err, e);
        return false;
    }
    TraceProfile p;
    if (!ParseProfileJson(json, &p, &e)) {
        SetErr(err, e);
        return false;
    }
    p.name = name;
    p.builtin = false;
    if (!ValidateProfile(&p, &e)) {
        SetErr(err, e);
        return false;
    }
    const std::string canonical = ProfileToJson(p);

    sqlite3* db = nullptr;
    if (!OpenExistingRw(impl_->dir, &db, &e)) {
        SetErr(err, e);
        return false;
    }
    sqlite3_stmt* s = nullptr;
    bool ok = PrepareStmt(db, "INSERT OR REPLACE INTO profiles(name,json) VALUES(?,?)", &s, &e);
    if (ok) {
        BindText(s, 1, name);
        BindText(s, 2, canonical);
        ok = sqlite3_step(s) == SQLITE_DONE;
        if (!ok) e = SqliteError(db);
        sqlite3_finalize(s);
    }
    sqlite3_close(db);
    if (!ok) SetErr(err, e);
    return ok;
}

bool Store::DeleteProfile(const std::string& name, std::string* err)
{
    if (FindBuiltinProfile(name)) {
        SetErr(err, "built-in profiles cannot be deleted");
        return false;
    }
    sqlite3* db = nullptr;
    std::string e;
    if (!OpenExistingRw(impl_->dir, &db, &e)) {
        SetErr(err, e);
        return false;
    }
    sqlite3_stmt* s = nullptr;
    bool ok = PrepareStmt(db, "DELETE FROM profiles WHERE name=?", &s, &e);
    int changes = 0;
    if (ok) {
        BindText(s, 1, name);
        ok = sqlite3_step(s) == SQLITE_DONE;
        if (ok) changes = sqlite3_changes(db);
        if (!ok) e = SqliteError(db);
        sqlite3_finalize(s);
    }
    sqlite3_close(db);
    if (ok && changes == 0) {
        SetErr(err, "no such profile");
        return false;
    }
    if (!ok) SetErr(err, e);
    return ok;
}

void Store::SetWriterPausedForTest(bool paused)
{
    StoreImpl& im = *impl_;
    {
        std::lock_guard<std::mutex> lk(im.mu);
        im.paused = paused;
    }
    im.work_cv.notify_all();
}

std::string Store::SystemOnlySddl()
{
    return "D:P(A;OICI;GA;;;SY)";
}

bool Store::ApplySystemOnlyAcl(const std::wstring& dir, std::string* err)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;GA;;;SY)", SDDL_REVISION_1, &sd,
                                                             nullptr)) {
        SetErr(err, Win32Error(GetLastError()));
        return false;
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present) {
        LocalFree(sd);
        SetErr(err, "SDDL has no DACL");
        return false;
    }
    std::wstring target = dir;
    const DWORD rc = SetNamedSecurityInfoW(target.data(), SE_FILE_OBJECT,
                                           DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                           nullptr, nullptr, dacl, nullptr);
    LocalFree(sd);
    if (rc != ERROR_SUCCESS) {
        SetErr(err, Win32Error(rc));
        return false;
    }
    return true;
}

PurgeResult Store::Purge(const std::wstring& root, uint32_t older_than_days)
{
    PurgeResult r;
    constexpr uint64_t kTicksPerDay = 86400ull * 10000000ull;
    const uint64_t now = NowFileTime();
    const uint64_t days = older_than_days;
    const uint64_t cutoff = now > days * kTicksPerDay ? now - days * kTicksPerDay : 0;

    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(root, ec)) {
        std::error_code ec2;
        if (!entry.is_directory(ec2)) continue;
        const std::filesystem::path session = entry.path();
        const std::wstring db_path = DbPathFor(session.wstring());
        if (!std::filesystem::exists(db_path, ec2)) continue;
        if (IsActive(DirKey(session.wstring()))) {
            ++r.sessions_skipped_active;
            continue;
        }
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(db_path.c_str(), GetFileExInfoStandard, &fad)) {
            ++r.errors;
            continue;
        }
        const uint64_t written = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                                 fad.ftLastWriteTime.dwLowDateTime;
        if (written >= cutoff) continue;

        uint64_t bytes = 0;
        std::error_code ec3;
        for (const auto& f : std::filesystem::recursive_directory_iterator(session, ec3)) {
            std::error_code ec4;
            if (f.is_regular_file(ec4)) {
                const auto sz = f.file_size(ec4);
                if (!ec4) bytes += static_cast<uint64_t>(sz);
            }
        }
        std::error_code ec5;
        std::filesystem::remove_all(session, ec5);
        if (ec5) {
            ++r.errors;
        } else {
            ++r.sessions_removed;
            r.bytes_removed += bytes;
        }
    }
    if (ec) ++r.errors;
    return r;
}

// ------------------------------------------------------------------ Reader ----

Reader::~Reader()
{
    Close();
}

Reader::Reader(Reader&& other) noexcept : db_(other.db_)
{
    other.db_ = nullptr;
}

Reader& Reader::operator=(Reader&& other) noexcept
{
    if (this != &other) {
        Close();
        db_ = other.db_;
        other.db_ = nullptr;
    }
    return *this;
}

void Reader::Close()
{
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Reader::OpenDir(const std::wstring& dir, Reader* out, std::string* err)
{
    sqlite3* db = nullptr;
    std::string e;
    if (!OpenExistingRw(dir, &db, &e)) {
        SetErr(err, e);
        return false;
    }
    // Read-only by contract; query_only enforces it at the SQL level.
    if (sqlite3_exec(db, "PRAGMA query_only=ON", nullptr, nullptr, nullptr) != SQLITE_OK ||
        !RegisterSqlFunctions(db)) {
        SetErr(err, SqliteError(db));
        sqlite3_close(db);
        return false;
    }
    sqlite3_stmt* s = nullptr;
    int version = -1;
    if (PrepareStmt(db, "PRAGMA user_version", &s, &e)) {
        if (sqlite3_step(s) == SQLITE_ROW) version = sqlite3_column_int(s, 0);
        sqlite3_finalize(s);
    }
    if (version != Store::kSchemaVersion) {
        SetErr(err, "unsupported trace.db schema version " + std::to_string(version));
        sqlite3_close(db);
        return false;
    }
    out->Close();
    out->db_ = db;
    return true;
}

}  // namespace pry::trace
