// agent/src/trace/trace_session_mgr.hpp — proc_trace session manager (M2b).
//
// Owns the driver trace sessions and their stores. One manager per agent
// process (the Trace gRPC service holds it). Responsibilities:
//   * Start / Stop / Heartbeat / Status / Purge of agent-side sessions, each
//     backed by a driver slot (1..4) and a Store directory under the trace root.
//   * ONE drain pass (DrainOnce) reads the driver ring with TRACE_READ, decodes
//     the records, drops the agent's own processes, routes each record to the
//     store of its driver slot and records gaps. It never blocks on SQLite:
//     Store::Enqueue and friends are non-blocking.
//   * Session lifecycle: caps and lease expiry end a session from the drain pass;
//     a stop waits for the drain pass to reach the driver's stop boundary, then
//     finalises the store.
//   * Restart safety: a store still marked running when the manager starts was
//     orphaned by a previous agent; it is marked interrupted and every driver
//     slot is stopped (best effort).
//   * Profiles: an agent-wide library (profiles.db under the trace root), since
//     the proto's profile RPCs carry no session id.
//
// Threads: the drain pass and the enrichment and janitor threads are started
// when TraceManagerOptions::run_threads is set. With it clear, tests drive
// DrainOnce() themselves; Stop() then pumps the drain pass while it waits.
//
// Lock order: drain_mu_ (serialises drain passes and session starts) before
// mu_ (session tables). Store calls are made under mu_ only when non-blocking.

#pragma once

#include "pry_abi.h"

#include "src/trace/trace_driver.hpp"
#include "src/trace/trace_store.hpp"
#include "src/trace/trace_syscall.hpp"
#include "src/trace/trace_syscall_etw.hpp"
#include "src/trace/trace_syscall_source.hpp"
#include "src/trace/trace_types.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace pry::trace {

class ITraceDriver;
struct DecodedEvent;    // trace_decode.hpp

// The driver has four trace slots (PRY_TRACE_MAX_SESSIONS); slot 0 is unused.
constexpr uint32_t kMaxDriverSlots = 4;

// Agent-side limits. Defaults follow contracts section 5 (TraceConfig).
struct TraceLimits {
    uint32_t max_sessions = 4;                   // never above the driver's 4 slots
    uint64_t default_max_events = 5'000'000;
    uint64_t hard_max_events = 50'000'000;
    uint64_t default_max_bytes = 2ull << 30;
    uint64_t hard_max_bytes = 16ull << 30;
    uint32_t default_lease_ms = 30000;
    uint32_t default_ring_mib = 16;
    uint32_t default_retention_days = 7;
    uint32_t max_retention_days = 365;
};

struct TraceManagerOptions {
    std::wstring root;                   // empty = DefaultTraceRoot()
    TraceLimits limits;
    bool system_only_acl = true;         // SYSTEM-only DACL on the root and every session directory
    bool run_threads = true;             // false: tests call DrainOnce(); Stop() pumps instead
    uint32_t self_pid = 0;               // 0 = this process
    bool scan_process_table = true;      // startup scan for umagent and their children
    uint32_t janitor_period_s = 3600;
    uint32_t stop_timeout_ms = 10000;    // how long Stop waits for the drain pass to finalise
    size_t enrich_queue_cap = 4096;
    uint64_t enrich_max_file_bytes = 256ull * 1024 * 1024;
    // M7 syscall tier. syscall.hal_etw_enabled is the agent flag --allow-hal-etw; the rest is the
    // source's own configuration (build allow-list, cache directory, test seams).
    SyscallSourceOptions syscall;
    std::shared_ptr<IEtwSystemLogger> etw;   // null = the Windows system logger (tests inject a fake)
};

// C:\ProgramData\pry\trace (ProgramData from the environment, C:\ProgramData otherwise).
std::wstring DefaultTraceRoot();

// Session ids name a directory: letters, digits, '_' and '-', 1..64 characters.
bool ValidSessionId(const std::string& id);

struct TraceStartSpec {
    std::vector<std::string> image_globs;   // leaf glob, or full path glob when it has a backslash
    std::vector<uint32_t> pids;
    std::vector<std::string> classes;       // empty = proc, thread, image
    bool follow_children = true;
    bool match_existing = true;
    uint32_t lease_ms = 0;                  // 0 = default; clamped to 2000..600000
    uint32_t ring_mib = 0;                  // 0 = default; clamped to 1..64
    uint64_t max_events = 0;                // 0 = default; clamped to the hard limit
    uint64_t max_bytes = 0;                 // 0 = default; clamped to the hard limit
    uint32_t retention_days = 0;            // 0 = default
    std::string label;                      // up to 256 bytes
    // M5: bytes captured per FILE write event (0 = off). Needs the file class; the driver cap is
    // kFilePayloadCaptureMax. Set from the START option "capture_file_write" (services_trace.cpp).
    uint64_t capture_file_write = 0;
    std::vector<std::string> option_keys;   // refused when present: unknown option names
    // M7 syscall tier (START options syscall_source, syscall_profile, syscall_accept_cost, syscall_ssn_store).
    bool syscall_requested = false;         // syscall_source=hal_etw given
    SyscallPreset syscall_preset = SyscallPreset::kStandard;
    bool syscall_accept_cost = false;
    std::vector<std::string> syscall_ssn_store;   // custom preset: syscall names to store
    std::vector<std::string> syscall_options;     // names of syscall_* options given (refused without syscall_source)
};

// The driver's per-event payload cap (PRY_TRACE_FILE_PAYLOAD_MAX in comm/abi/trace.h).
constexpr uint64_t kFilePayloadCaptureMax = 4ull * 1024 * 1024;

struct StartOutcome {
    bool ok = false;
    ErrorInfo error;
    std::string session_id;
    uint32_t driver_session = 0;
    uint64_t start_seq = 0;
    uint32_t adopted_existing = 0;
    std::vector<std::string> classes_registered;
    std::vector<std::string> classes_unavailable;
};

struct StopOutcome {
    bool ok = false;
    ErrorInfo error;
    std::string session_id;
    uint64_t events_stored = 0;
    uint64_t bytes_stored = 0;
    uint64_t dropped = 0;
    uint32_t tracked_at_stop = 0;
    std::string reason_stopped;
};

struct HeartbeatOutcome {
    bool ok = false;
    ErrorInfo error;
    std::string session_id;
    uint32_t remaining_ms = 0;
};

struct SessionCaps {
    uint64_t max_events = 0;
    uint64_t max_bytes = 0;
    uint32_t retention_days = 0;
    uint32_t lease_ms = 0;
    uint32_t ring_mib = 0;
};

// One session as Status reports it. state is running | stopped | capped |
// interrupted | lease_expired.
struct SessionInfo {
    std::string session_id;
    std::string label;
    std::string state;
    std::string reason_stopped;
    uint64_t events_stored = 0;
    uint64_t bytes_stored = 0;
    uint64_t dropped = 0;
    uint64_t gaps = 0;
    uint32_t tracked_pids = 0;
    uint64_t unknown_records = 0;       // stored by the fallback path (see trace_decode.hpp)
    std::vector<std::string> classes_registered;
    int64_t start_time_100ns = 0;
    uint32_t lease_remaining_ms = 0;
    SessionCaps caps;
    uint32_t driver_session = 0;
    uint64_t start_seq = 0;
    uint64_t last_seq = 0;
    uint64_t events_emitted = 0;
    uint64_t events_filtered = 0;
    // Coverage and loss counters (driver-wide where noted).
    uint64_t payload_dropped = 0;               // FILE payload captures the driver refused (driver DroppedPayloads, cumulative)
    std::vector<uint64_t> informer_dropped;     // driver informer drops: FILE, REG, HANDLE, OBJECT; empty when not reported
    std::vector<std::string> coverage_notes;    // coverage limits in plain words; empty when nothing is known to be missing
    // Driver counters (driver-wide). A value the driver's reply did not carry is 0.
    uint64_t irql_skips = 0;                    // STATS IrqlSkips
    uint64_t locked_fallbacks = 0;              // STATS LockedFallbacks (reply of 216+ bytes)
    uint32_t informer_partial_mask = 0;         // STATS InformerPartialMask: PRY_TRACE_CLASS_BIT(c) per partial informer
    uint32_t supported_class_mask = 0;          // STATS SupportedClassMask (reply of 220+ bytes)
    uint32_t active_informer_mask = 0;          // live only: a running session reports the fresh STATS mask; ended sessions 0
    uint32_t proc_variant = 0;                  // NOTIFY_STATS ProcVariant: 0 none, 1 Ex routine, 2 classic
    // M7 syscall tier. Empty syscall_state = the session did not ask for the tier.
    std::string syscall_state;                  // armed | stopped | lease_expired
    std::string syscall_preset;
    std::string syscall_refuse_reason;          // driver's last refusal kind (live sessions), else empty
    uint64_t syscall_events_stored = 0;         // STORE events routed to this session
    uint64_t syscall_counted_total = 0;         // sum of this session's per-(process, SSN) counts
    uint64_t syscall_kmode_dropped = 0;         // driver-wide: nested kernel-mode calls, counted and not emitted
    uint64_t syscall_ring_dropped = 0;          // driver-wide: STORE events the staging ring refused
    uint64_t syscall_toctou = 0;                // STORE events with an unresolved handle or buffer
};

// The driver counters one snapshot read. A field the driver's reply did not carry stays zero,
// and its *_reported flag stays false. Persisted at stop (see FinalizeSession) so a stopped
// session still reports what the driver showed while it was attached.
struct DriverCounters {
    bool reported = false;                      // STATS answered at all
    uint64_t irql_skips = 0;
    uint64_t locked_fallbacks = 0;
    uint32_t informer_partial_mask = 0;
    bool supported_reported = false;
    uint32_t supported_class_mask = 0;
    bool informers_reported = false;
    uint32_t active_informer_mask = 0;
    bool dropped_reported = false;
    std::vector<uint64_t> informer_dropped;     // FILE, REG, HANDLE, OBJECT; filled when dropped_reported
    uint64_t payload_dropped = 0;               // driver DroppedPayloads (cumulative, driver-wide)
    bool variant_reported = false;
    uint32_t proc_variant = 0;                  // 0 none, 1 Ex routine, 2 classic
};

struct StatusOutcome {
    bool ok = true;
    ErrorInfo error;
    std::vector<SessionInfo> sessions;
    uint64_t ring_capacity_bytes = 0;
    uint64_t ring_used_bytes = 0;
    uint64_t dropped_records_total = 0;
    uint64_t dropped_bytes_total = 0;
    uint64_t next_seq = 0;
    // Driver-wide ActiveInformerMask, read by a fresh STATS call at status time (0 when the
    // driver does not report it). Ended sessions do not carry it: their informers are detached.
    uint32_t active_informer_mask = 0;
};

struct PurgeOutcome {
    bool ok = true;
    ErrorInfo error;
    std::vector<std::string> session_ids;   // purged, or would be purged when dry_run
    uint64_t bytes_freed = 0;
    uint64_t blobs_removed = 0;
    bool dry_run = false;
};

// Drain-pass counters, for diagnostics and tests.
struct TraceDrainCounters {
    uint64_t batches = 0;
    uint64_t records = 0;             // decoded records handed to the router
    uint64_t routed = 0;              // records stored (events, process rows, gaps)
    uint64_t unknown_records = 0;     // stored by the fallback: no decoder or unknown op
    uint64_t malformed_payloads = 0;  // stored by the fallback: known op, damaged payload
    uint64_t gap_records = 0;         // META gap records seen
    uint64_t unrouted = 0;            // slot with no live session
    uint64_t stale = 0;               // record older than its session's start_seq
    uint64_t self_filtered = 0;       // agent, umagent and their children
    uint64_t path_filtered = 0;       // events about the trace root itself
    uint64_t read_failures = 0;
    uint64_t parse_malformed = 0;
    uint64_t parse_truncated = 0;
    uint64_t enrich_done = 0;
    uint64_t enrich_dropped = 0;
    uint64_t cap_stops = 0;           // driver STOP issued because a store reached its cap
    uint64_t lease_expired = 0;       // META lease_expired seen for a live session
    uint64_t recovered_on_start = 0;  // stores found running and marked interrupted
    // M5 payload capture
    uint64_t payload_records = 0;     // payload records read from the driver
    uint64_t payload_linked = 0;      // payload links queued (blob stored, event linked)
    uint64_t payload_blobs = 0;       // blob files written
    uint64_t payload_dedupe = 0;      // payloads whose blob already existed
    uint64_t payload_unlinked = 0;    // payloads or events that aged out or whose session ended first
    uint64_t payload_evicted = 0;     // waiting payloads/events refused by the bounds
    uint64_t payload_errors = 0;      // blob write failures
};

class TraceSessionManager {
public:
    TraceSessionManager(std::unique_ptr<ITraceDriver> driver, TraceManagerOptions opts);
    ~TraceSessionManager();
    TraceSessionManager(const TraceSessionManager&) = delete;
    TraceSessionManager& operator=(const TraceSessionManager&) = delete;

    StartOutcome Start(const TraceStartSpec& spec);
    StopOutcome Stop(const std::string& session_id, bool keep_ring, const std::string& reason);
    HeartbeatOutcome Heartbeat(const std::string& session_id, uint32_t lease_ms);
    StatusOutcome Status(const std::string& session_id);
    // Sessions armed on the driver right now (phase running). An unload is refused while non-zero.
    size_t ArmedSessionCount() const;
    PurgeOutcome Purge(const std::string& session_id, bool dry_run);

    // Session directory for the read RPCs. Validates the id and that trace.db exists.
    bool ResolveSession(const std::string& session_id, std::wstring* dir, ErrorInfo* err) const;
    std::wstring Root() const { return root_; }
    const TraceLimits& limits() const { return opts_.limits; }

    // Agent-wide profile library. Built-in names are refused by the callers.
    bool SaveProfile(const TraceProfile& profile, ErrorInfo* err);
    bool DeleteProfile(const std::string& name, ErrorInfo* err);
    bool LoadProfile(const std::string& name, TraceProfile* out) const;
    std::vector<TraceProfile> ListProfiles(ErrorInfo* err) const;

    // Runs one drain pass. Returns true when the driver returned records.
    bool DrainOnce();
    TraceDrainCounters Counters() const;

    // The classes a session reports as registered. `recorded` is the list stored
    // at START. For a live session the driver's ActiveInformerMask filters it when
    // the driver reports one (an informer that is not active is not registered).
    std::vector<std::string> EffectiveClasses(const std::string& session_id,
                                              const std::vector<std::string>& recorded) const;

private:
    enum class Phase : uint8_t { kRunning, kStopping, kFinalizing, kFinalized };

    // M7 state of one session (mu_). Set by Start, Stop/CapStop/lease expiry (DisarmSyscall) and the poll.
    struct SyscallLive {
        bool requested = false;
        std::string state;                  // armed | stopped | lease_expired
        std::string preset;
        std::string unnamed;                // "0x5a, 0x61": SSNs the map left unnamed (count-only, labelled ssn_0x<hex>)
        uint32_t store_rules = 0;
        uint32_t count_only_rules = 0;
        uint64_t stored = 0;                // STORE events routed to the session's store
        uint64_t toctou = 0;
        std::vector<SyscallCounterRow> counts;   // last snapshot (armed) or the final counters (disarmed)
        SyscallStatsReply stats;            // driver-wide, last read
        bool stats_valid = false;
    };

    struct LiveSession {
        std::string id;
        uint32_t slot = 0;
        std::wstring dir;
        std::shared_ptr<Store> store;        // released to the finalizer; null afterwards
        Phase phase = Phase::kRunning;
        std::string stop_reason;
        uint64_t start_seq = 0;
        uint64_t boundary = 0;               // first seq the driver emitted after the stop; 0 = unknown
        std::chrono::steady_clock::time_point boundary_at{};
        bool lease_expired_seen = false;
        uint32_t lease_ms = 0;
        std::chrono::steady_clock::time_point last_heartbeat{};
        uint32_t adopted = 0;
        uint32_t ring_mib = 0;
        SessionCaps caps;
        std::string label;
        std::vector<std::string> classes_registered;
        std::vector<std::string> classes_unavailable;
        int64_t start_time_100ns = 0;
        uint32_t tracked_at_stop = 0;
        std::unordered_set<uint32_t> known_pids;   // pids with a create record in this session
        uint64_t unknown_records = 0;              // fallback-stored records (mu_)
        // Final counters, filled by the finalizer.
        uint64_t events_stored = 0;
        uint64_t bytes_stored = 0;
        uint64_t dropped = 0;
        // Driver counters read just before this session's driver STOP (mu_). The informers detach at
        // STOP, so a read after it would show the partial mask already cleared.
        bool at_stop_set = false;
        DriverCounters at_stop;
        SyscallLive syscall;                       // M7 (mu_)
    };
    using SessionPtr = std::shared_ptr<LiveSession>;

    struct FinalizeJob {
        SessionPtr session;
        std::shared_ptr<Store> store;
        std::string reason;
    };

    struct EnrichJob {
        std::shared_ptr<Store> store;
        uint32_t pid = 0;
        uint64_t create_time = 0;
        std::wstring image;              // DOS path
        std::string reason;              // re-sent with the upsert (UpsertProcess overwrites reason)
        uint32_t parent_pid = 0;
        uint64_t parent_create_time = 0;
    };

    // M5 payload linkage. A payload record (PAYLOAD_READ) and the FILE event that names it
    // (PayloadId in the event's detail) can arrive in either order; whichever comes second
    // creates a PayloadLink. The links are executed at the end of the pass: blob write, then
    // Store::LinkPayload. Both maps are bounded and aged out by pass count.
    struct PayloadLink {
        std::shared_ptr<Store> store;
        std::wstring dir;
        uint64_t seq = 0;
        uint64_t payload_id = 0;
        std::string path;
        uint64_t offset = 0;
        std::vector<uint8_t> bytes;
    };
    struct WaitingEvent {
        std::shared_ptr<Store> store;
        std::wstring dir;
        uint64_t seq = 0;
        std::string path;
        uint64_t offset = 0;
        uint64_t pass = 0;
    };
    struct WaitingBytes {
        std::vector<uint8_t> bytes;
        uint64_t pass = 0;
    };

    // Drain pass helpers (drain_mu_ held).
    void RouteRecord(const DecodedEvent& ev, std::vector<FinalizeJob>* finalize,
                     std::vector<uint32_t>* cap_slots, std::vector<EnrichJob>* enrich,
                     std::vector<PayloadLink>* links);
    void DrainPayloads(std::vector<PayloadLink>* links);             // PAYLOAD_READ (takes mu_ briefly)
    void NoteEventPayload(const LiveSession& s, const DecodedEvent& ev, std::vector<PayloadLink>* links);  // mu_ held
    void ExecutePayloadLinks(std::vector<PayloadLink>* links);       // no mu_: blob writes and link enqueues
    // True when (pid, create time) is one of the agent's own processes. mu_ held. Identity is
    // pid plus create time; a 0 on either side matches on the pid alone.
    bool SelfFiltered(uint32_t pid, uint64_t create_time) const;
    // Reads the STATS block (global) and its capability tail. Returns false when the
    // driver did not answer; the tail then holds the fallback defaults.
    bool ReadCaps(PRY_TRACE_STATS_OUT* gs, TraceStatsTail* tail, std::string* err) const;
    // Fresh driver counters: one STATS (with the tail), NOTIFY_STATS and the payload counter.
    DriverCounters ReadCounters() const;
    // Counters from a STATS reply that was already read (Status reads it once for everything).
    DriverCounters CountersFrom(bool have_stats, const TraceStatsTail& tail) const;
    // Periodic snapshot for sessions that end without a manager STOP (lease expiry). Throttled to
    // one read per second. drain_mu_ held.
    void RefreshSnapshot();
    // M7: one counter poll per second while a syscall session is armed (drain_mu_ held).
    void RefreshSyscallSnapshot();
    // M7: a refused restore of an arm (STUCK or disarm_refused) is retried while no live session owns the arm
    // (drain_mu_ held, at most once a second).
    void RetryPendingDisarm();
    // M7: CaptureSyscall reads the armed session's counters before its driver STOP (the counter blocks
    // belong to the tracked processes); ReleaseSyscall restores the hook after the driver STOP (and runs on
    // lease expiry, where the driver has already let go). No mu_ held.
    void CaptureSyscall(LiveSession& s);
    void ReleaseSyscall(LiveSession& s, const std::string& state);
    // M7: writes the counts and the syscall metadata into the store (before Close). No mu_ held.
    void WriteSyscallCounts(Store& st, const LiveSession& s);
    bool UnderRoot(const std::wstring& dos_path) const;
    void FinalizeSession(FinalizeJob job);              // drain_mu_ held; no mu_
    void CapStop(uint32_t slot);                        // drain_mu_ held; no mu_
    void RunDrainThread();
    void RunEnrichThread();
    void RunJanitorThread();
    void RecoverStoresOnStart();
    void ScanProcessTable();

    std::unique_ptr<ITraceDriver> driver_;
    TraceManagerOptions opts_;
    std::wstring root_;
    std::shared_ptr<IEtwSystemLogger> etw_;                      // the syscall tier's ETW seam
    std::unique_ptr<SyscallSourceManager> syscall_;              // M7: null when there is no driver
    std::chrono::steady_clock::time_point last_syscall_poll_{};  // drain thread only (drain_mu_)
    std::chrono::steady_clock::time_point last_disarm_retry_{};  // drain thread only (drain_mu_)

    mutable std::mutex drain_mu_;        // serialises drain passes and session starts
    mutable std::mutex mu_;              // session tables, self pids, counters
    std::condition_variable finalize_cv_;
    std::condition_variable wake_cv_;
    std::condition_variable enrich_cv_;

    std::map<std::string, SessionPtr> sessions_;     // live, not yet finalised
    SessionPtr by_slot_[kMaxDriverSlots + 1];        // index = driver slot (1..4)
    // The agent's own processes: the agent itself and the pry images (pry_umagent.exe, pry_agent.exe,
    // driver_mapper.exe, mapper.exe, drv_exerciser.exe), by pid -> create time (0 = unknown) (mu_).
    // Descendants are never added: an ordinary child of an agent process is traced.
    std::unordered_map<uint32_t, uint64_t> self_procs_;
    std::deque<EnrichJob> enrich_q_;
    std::unordered_map<uint64_t, WaitingEvent> payload_events_;   // payload id -> event waiting for its bytes (mu_)
    std::unordered_map<uint64_t, WaitingBytes> payload_bytes_;    // payload id -> bytes waiting for their event (mu_)
    uint64_t payload_bytes_held_ = 0;                             // bytes in payload_bytes_ (mu_)
    uint64_t drain_pass_ = 0;                                     // passes that read payloads (mu_)
    uint64_t slot_capture_[kMaxDriverSlots + 1] = {};             // capture cap last configured per slot (drain_mu_)
    std::atomic<uint64_t> payload_dropped_driver_{0};             // driver DroppedPayloads from the last PAYLOAD_READ
    DriverCounters last_counters_;                                // latest periodic snapshot (mu_)
    std::chrono::steady_clock::time_point last_counters_at_{};    // when it was taken (drain_mu_)
    uint64_t last_seq_seen_ = 0;                     // highest driver seq read so far
    uint32_t idle_ms_ = 5;                           // adaptive wait, drain thread only
    TraceDrainCounters ctr_;

    std::atomic<bool> stop_{false};
    std::thread drain_thread_;
    std::thread enrich_thread_;
    std::thread janitor_thread_;
    mutable std::mutex profiles_mu_;     // guards the profiles.db library
};

} // namespace pry::trace
