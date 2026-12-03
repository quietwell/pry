// agent/src/trace/trace_store.hpp — proc_trace target-side SQLite store (M2a).
//
// One session = one directory (C:\ProgramData\pry\trace\<session_id>\) holding
// trace.db (SQLite, WAL, schema from contracts section 4) and blobs\ (M5).
//
// Writer model: producers call Enqueue/UpsertProcess/... which never block on I/O.
// They append to a bounded in-memory queue under a short mutex. A single writer
// thread drains the queue and commits batches (>= batch_rows rows or batch_ms).
// A full queue drops the event and counts it; caps end the session with
// state=capped, reason=cap. Every loss is recorded in the gaps table, so query
// coverage never overstates completeness.
//
// Crash safety: a batch is one transaction. After a hard kill the WAL rolls back
// the in-flight batch and Open() sees only whole batches.

#pragma once

#include "src/trace/trace_types.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct sqlite3;

namespace pry::trace {

struct StoreImpl;   // defined in trace_store.cpp

enum class StoreState : uint8_t {
    kRunning = 0,
    kStopped = 1,
    kCapped = 2,        // max_events or max_bytes reached (reason 'cap')
    kInterrupted = 3,   // found 'running' on Open(): the previous writer died
};
const char* StoreStateName(StoreState state);

struct StoreOptions {
    std::string session_id;
    std::string label;
    uint64_t max_events = 5'000'000;
    uint64_t max_bytes = 2ull * 1024 * 1024 * 1024;   // checked after each commit
    uint32_t retention_days = 7;
    size_t queue_capacity = size_t{1} << 18;          // events; producers beyond it are dropped
    uint32_t batch_rows = 1000;                       // commit when this many events are queued
    uint32_t batch_ms = 200;                          // ... or after this long
    bool system_only_acl = true;                      // protected SDDL on the directory (SYSTEM only)
    uint32_t cache_kib = 64 * 1024;                   // writer page cache (PRAGMA cache_size)
    uint32_t wal_autocheckpoint_pages = 4000;         // WAL checkpoint cadence in pages
};

struct StoreStats {
    StoreState state = StoreState::kRunning;
    std::string reason;
    uint64_t events_accepted = 0;     // accepted into the queue (committed or pending)
    uint64_t events_stored = 0;       // committed
    uint64_t events_queued = 0;       // waiting for the writer
    uint64_t queue_capacity = 0;
    uint64_t dropped_queue = 0;       // refused: queue full (recorded in gaps)
    uint64_t refused_cap = 0;         // refused: session capped (recorded in gaps)
    uint64_t refused_closed = 0;      // refused: session closed
    uint64_t duplicate_seq = 0;       // INSERT OR IGNORE hits (should stay 0)
    uint64_t commits = 0;
    uint64_t db_bytes = 0;            // trace.db pages + WAL, as of the last commit
    uint64_t write_errors = 0;        // failed batches (their events became gaps)
    std::string last_error;
};

struct PurgeResult {
    uint64_t sessions_removed = 0;
    uint64_t sessions_skipped_active = 0;
    uint64_t bytes_removed = 0;
    uint64_t errors = 0;
};

// Read-only connection to one session's trace.db. Queries open one per request.
// Not thread-safe; use one Reader per thread.
class Reader {
public:
    Reader() = default;
    ~Reader();
    Reader(Reader&& other) noexcept;
    Reader& operator=(Reader&& other) noexcept;
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    // Opens <dir>\trace.db. Works while a writer is active and after Close().
    static bool OpenDir(const std::wstring& dir, Reader* out, std::string* err);

    sqlite3* db() const { return db_; }
    bool is_open() const { return db_ != nullptr; }
    void Close();

private:
    sqlite3* db_ = nullptr;
};

class Store {
public:
    static constexpr int kSchemaVersion = 1;

    // Create: makes the directory (SYSTEM-only DACL when opts.system_only_acl),
    // creates trace.db and starts the writer. Fails if trace.db already exists.
    static std::unique_ptr<Store> Create(const std::wstring& dir, const StoreOptions& opts,
                                         std::string* err);
    // Open: reopens an existing session (WAL recovery). A session still marked
    // 'running' is re-marked 'interrupted' because its writer is gone.
    static std::unique_ptr<Store> Open(const std::wstring& dir, const StoreOptions& opts,
                                       std::string* err);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    // Non-blocking. Returns false when the event was refused (counted, recorded as a gap).
    // Unknown (pid, create_time) gets a 'stub' processes row so the event stays attributable.
    bool Enqueue(EventRow ev);

    // Non-blocking. Returns the processes.proc_id for the key (creating or updating
    // the row). An unseen parent gets a 'stub' row. Returns 0 after Close().
    int64_t UpsertProcess(const ProcessRow& row);

    // Records the exit of (pid, create_time). Returns false after Close().
    bool SetProcessExit(uint32_t pid, uint64_t create_time, uint64_t exit_seq, int32_t exit_status);

    // Records lost records explicitly (e.g. driver META gap). Recorded as-is.
    void AddGap(uint64_t from_seq, uint64_t to_seq, uint64_t records);

    void SetMeta(const std::string& key, const std::string& value);
    void MarkState(StoreState state, const std::string& reason);

    // M5: links a captured payload (driver PayloadId) to the event row `seq`: sets
    // events.payload_sha / payload_len and records payload_map(seq, path, offset, len, sha).
    // The payload_map table is created on the first link. Non-blocking; false after Close().
    bool LinkPayload(uint64_t seq, uint64_t payload_id, const std::string& path, uint64_t offset, uint64_t len,
                     const std::string& sha256);
    // M7: upserts the cumulative count of one (process, SSN) of the syscall tier. `pid_id` is the
    // processes.proc_id that UpsertProcess returned for the process. The syscall_counts table is
    // created on the first write. Non-blocking; false after Close().
    bool SetSyscallCount(int64_t pid_id, uint32_t ssn, const std::string& name, uint64_t count);

    // Blocks until everything enqueued so far is committed (or the writer is gone).
    void Flush();

    // Flushes, stops the writer, checkpoints the WAL and closes trace.db. Idempotent.
    // State becomes 'stopped' unless the session is capped or interrupted.
    bool Close(std::string* err = nullptr);

    StoreStats Stats() const;
    const std::wstring& dir() const;
    std::wstring DbPath() const;

    // Custom profiles (profiles table). Own short-lived connection, so it works
    // before and after Close(). The JSON is validated; built-in names are reserved.
    bool SaveProfile(const std::string& name, const std::string& json, std::string* err);
    bool DeleteProfile(const std::string& name, std::string* err);

    // Test hook: while paused the writer takes no rows, so queue-full behaviour is
    // deterministic. Flush() blocks while paused.
    void SetWriterPausedForTest(bool paused);

    // SDDL applied to session directories: protected DACL, SYSTEM full control only.
    static std::string SystemOnlySddl();
    static bool ApplySystemOnlyAcl(const std::wstring& dir, std::string* err);

    // Retention janitor: removes session directories under `root` whose trace.db
    // was last written more than `older_than_days` ago. Never touches a session
    // that is open in this process. Only directories holding a trace.db are removed.
    static PurgeResult Purge(const std::wstring& root, uint32_t older_than_days);

private:
    explicit Store(std::unique_ptr<StoreImpl> impl);
    std::unique_ptr<StoreImpl> impl_;
};

}  // namespace pry::trace
