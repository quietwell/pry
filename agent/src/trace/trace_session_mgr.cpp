// agent/src/trace/trace_session_mgr.cpp — proc_trace session manager (M2b). See the header.

#include "src/trace/trace_session_mgr.hpp"

#include "src/trace/path_norm.hpp"
#include "src/trace/trace_decode.hpp"
#include "src/trace/trace_driver.hpp"
#include "src/trace/trace_enrich.hpp"
#include "src/trace/trace_ops.hpp"
#include "src/trace/trace_profile.hpp"
#include "src/trace/trace_records.hpp"
#include "src/trace/trace_store_payload.hpp"

#include <sqlite3.h>

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <random>
#include <set>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace pry::trace {

namespace {

using Clock = std::chrono::steady_clock;

// M5 payload linkage bounds: waiting events, waiting bytes (total), and the number of drain
// passes a half-matched payload or event is kept for before it is counted as unlinked.
constexpr size_t kMaxWaitingEvents = 65536;
constexpr uint64_t kMaxWaitingBytes = 64ull * 1024 * 1024;
constexpr uint64_t kPayloadWaitPasses = 2000;

// Known-process table per session (for the child/root reason). Bounded so a
// hostile flood of process creates cannot grow it without limit.
constexpr size_t kKnownPidCap = size_t{1} << 20;

std::string NowText()
{
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    const uint64_t ticks = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    return std::to_string(ticks);
}

uint64_t NowFileTime()
{
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

std::string RandomHex8()
{
    static thread_local std::mt19937 gen{std::random_device{}()};
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", static_cast<unsigned>(gen()));
    return buf;
}

// The agent's own images, by lower-case leaf name. Processes with these leaves are agent-owned.
// Their children are not: an ordinary child of an agent process is traced like any other process.
bool IsAgentImageLeaf(const std::wstring& lower_leaf)
{
    static const wchar_t* const kLeaves[] = {L"pry_agent.exe", L"pry_umagent.exe", L"driver_mapper.exe",
                                             L"mapper.exe", L"drv_exerciser.exe"};
    for (const wchar_t* leaf : kLeaves) {
        if (lower_leaf == leaf) return true;
    }
    return false;
}

// FILETIME create time of a live process, or 0 when it cannot be read. Identity of a process is
// (pid, create time): a reused pid has a different create time.
uint64_t ProcessCreateTime(uint32_t pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    uint64_t out = 0;
    if (GetProcessTimes(h, &created, &exited, &kernel, &user)) {
        out = (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    }
    CloseHandle(h);
    return out;
}

std::wstring LowerW(std::wstring s)
{
    for (auto& c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + (L'a' - L'A'));
    }
    return s;
}

std::wstring LeafW(const std::wstring& path)
{
    const size_t slash = path.find_last_of(L'\\');
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

bool StartsWithCIW(const std::wstring& text, const std::wstring& prefix)
{
    if (prefix.empty() || text.size() < prefix.size()) return false;
    return LowerW(text.substr(0, prefix.size())) == LowerW(prefix);
}

std::string Join(const std::vector<std::string>& items, const char* sep)
{
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) out += sep;
        out += items[i];
    }
    return out;
}

// Class names (trace_ops) for the bits set in a driver SupportedClassMask.
std::string SupportedClassNames(uint32_t mask)
{
    std::vector<std::string> names;
    for (uint16_t cls = 1; cls <= 8; ++cls) {
        if (mask & ClassBit(cls)) names.push_back(std::string(ClassName(cls)));
    }
    return names.empty() ? std::string("none") : Join(names, ", ");
}

// Live informer filter: keeps the names whose class bit is in `active`.
// The classes still registered: the informer classes the driver reports active, plus SYSCALL and OBJECT while
// the session's syscall source is armed (the informer mask never carries them).
std::vector<std::string> FilterByActive(const std::vector<std::string>& names, uint32_t active, bool syscall_live)
{
    std::vector<std::string> out;
    for (const auto& n : names) {
        const auto cls = ClassFromName(n);
        if (!cls) continue;
        const bool source_class = *cls == PRY_TRC_SYSCALL || *cls == PRY_TRC_OBJECT;
        if ((active & ClassBit(*cls)) || (source_class && syscall_live)) out.push_back(n);
    }
    return out;
}

std::vector<std::string> Split(const std::string& text, char sep)
{
    std::vector<std::string> out;
    if (text.empty()) return out;
    size_t start = 0;
    for (;;) {
        const size_t at = text.find(sep, start);
        if (at == std::string::npos) {
            out.push_back(text.substr(start));
            break;
        }
        out.push_back(text.substr(start, at - start));
        start = at + 1;
    }
    return out;
}

uint64_t DirFileBytes(const std::wstring& dir)
{
    uint64_t total = 0;
    std::error_code ec;
    for (const auto& f : std::filesystem::recursive_directory_iterator(dir, ec)) {
        std::error_code ec2;
        if (f.is_regular_file(ec2)) {
            const auto sz = f.file_size(ec2);
            if (!ec2) total += static_cast<uint64_t>(sz);
        }
    }
    return total;
}

uint64_t CountBlobFiles(const std::wstring& dir)
{
    uint64_t n = 0;
    std::error_code ec;
    for (const auto& f : std::filesystem::directory_iterator(std::filesystem::path(dir) / L"blobs", ec)) {
        std::error_code ec2;
        if (f.is_regular_file(ec2)) ++n;
    }
    return n;
}

// Last write time of trace.db, FILETIME units; 0 when unknown.
uint64_t DbLastWrite(const std::wstring& dir)
{
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    const std::wstring db = dir + L"\\trace.db";
    if (!GetFileAttributesExW(db.c_str(), GetFileExInfoStandard, &fad)) return 0;
    return (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) | fad.ftLastWriteTime.dwLowDateTime;
}

bool DbExists(const std::wstring& dir)
{
    std::error_code ec;
    return std::filesystem::exists(std::filesystem::path(dir) / L"trace.db", ec);
}

// Driver failures carry a prefix the manager maps onto the gRPC error kinds.
std::string ClassifyDriverErr(const std::string& err)
{
    if (err.rfind("driver_abi_mismatch", 0) == 0) return "abi";
    if (err.rfind("driver_absent", 0) == 0 || err.find("CreateFile") != std::string::npos ||
        err.find("device gone") != std::string::npos) {
        return "unavailable";
    }
    return "failed";
}

ErrorInfo Err(const char* kind, std::string message)
{
    return ErrorInfo{kind, std::move(message)};
}

// ---------------------------------------------------------- sqlite helpers ----

std::string ReadMetaValue(sqlite3* db, const char* key)
{
    std::string out;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT v FROM meta WHERE k=?", -1, &st, nullptr) != SQLITE_OK) return out;
    sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* v = sqlite3_column_text(st, 0);
        if (v) out = reinterpret_cast<const char*>(v);
    }
    sqlite3_finalize(st);
    return out;
}

uint64_t ParseU64(const std::string& text, uint64_t fallback)
{
    if (text.empty()) return fallback;
    uint64_t v = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return fallback;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    return v;
}

// Everything Status and Purge need from a session directory, read through a
// read-only Reader so it works for stopped and interrupted sessions alike.
struct DiskFacts {
    bool readable = false;
    std::unordered_map<std::string, std::string> meta;
    uint64_t last_seq = 0;
    uint64_t events = 0;
    uint64_t gap_count = 0;
    uint64_t gap_records = 0;
    std::string Get(const char* key) const
    {
        const auto it = meta.find(key);
        return it == meta.end() ? std::string() : it->second;
    }
};

DiskFacts ReadDiskFacts(const std::wstring& dir, bool count_events)
{
    DiskFacts f;
    Reader r;
    std::string err;
    if (!Reader::OpenDir(dir, &r, &err)) return f;
    f.readable = true;
    sqlite3* db = r.db();

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT k, v FROM meta", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char* k = sqlite3_column_text(st, 0);
            const unsigned char* v = sqlite3_column_text(st, 1);
            if (k) f.meta[reinterpret_cast<const char*>(k)] = v ? reinterpret_cast<const char*>(v) : "";
        }
    }
    sqlite3_finalize(st);

    st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*), COALESCE(SUM(records),0) FROM gaps", -1, &st, nullptr) ==
        SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            f.gap_count = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
            f.gap_records = static_cast<uint64_t>(sqlite3_column_int64(st, 1));
        }
    }
    sqlite3_finalize(st);

    st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(seq),0) FROM events", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) f.last_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
    }
    sqlite3_finalize(st);

    if (count_events) {
        st = nullptr;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM events", -1, &st, nullptr) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) f.events = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
        }
        sqlite3_finalize(st);
    }
    return f;
}

// Public state name for a stored state + reason. 'running' on disk without a
// live session means the previous agent died: it is reported as interrupted.
std::string ApiState(const std::string& raw_state, const std::string& reason, bool live)
{
    if (raw_state == "running") return live ? "running" : "interrupted";
    if (raw_state == "stopped") return reason == "lease_expired" ? "lease_expired" : "stopped";
    if (raw_state == "capped") return "capped";
    if (raw_state == "interrupted") return "interrupted";
    return raw_state.empty() ? "unknown" : raw_state;
}

SessionCaps CapsFrom(const DiskFacts& f)
{
    SessionCaps c;
    c.max_events = ParseU64(f.Get("max_events"), 0);
    c.max_bytes = ParseU64(f.Get("max_bytes"), 0);
    c.retention_days = static_cast<uint32_t>(ParseU64(f.Get("retention_days"), 0));
    c.lease_ms = static_cast<uint32_t>(ParseU64(f.Get("lease_ms"), 0));
    c.ring_mib = static_cast<uint32_t>(ParseU64(f.Get("ring_mib"), 0));
    return c;
}

// Coverage limits in plain words, from the driver counters. Empty when nothing is known to be
// missing. file_partial: the FILE informer covers only the volumes that existed at START.
std::vector<std::string> CoverageNotes(bool file_partial, const std::vector<uint64_t>& dropped,
                                       uint64_t payload_dropped)
{
    std::vector<std::string> notes;
    if (file_partial) notes.push_back("file: volumes mounted after session start are not traced");
    static const char* const kNames[] = {"file", "reg", "handle", "object"};
    for (size_t i = 0; i < dropped.size() && i < kStatsInformerSlots; ++i) {
        if (dropped[i] != 0) {
            notes.push_back(std::string(kNames[i]) + ": " + std::to_string(dropped[i]) +
                            " record(s) dropped by the driver informer");
        }
    }
    if (payload_dropped != 0) {
        notes.push_back("file: " + std::to_string(payload_dropped) +
                        " payload capture(s) refused by the driver (ring full or copy failed)");
    }
    return notes;
}

// The driver counters as STOP-time meta keys (snap_*). Read back by DescribeOnDisk, so a
// stopped session keeps what the driver showed while it was still attached.
void WriteCounterMeta(Store& st, const DriverCounters& c)
{
    st.SetMeta("snap_reported", c.reported ? "1" : "0");
    st.SetMeta("snap_irql_skips", std::to_string(c.irql_skips));
    st.SetMeta("snap_locked_fallbacks", std::to_string(c.locked_fallbacks));
    st.SetMeta("snap_partial_mask", std::to_string(c.informer_partial_mask));
    st.SetMeta("snap_supported_reported", c.supported_reported ? "1" : "0");
    st.SetMeta("snap_supported_mask", std::to_string(c.supported_class_mask));
    st.SetMeta("snap_informers_reported", c.informers_reported ? "1" : "0");
    st.SetMeta("snap_dropped_reported", c.dropped_reported ? "1" : "0");
    std::string dropped;
    for (size_t i = 0; i < c.informer_dropped.size(); ++i) {
        if (i) dropped.push_back(',');
        dropped += std::to_string(c.informer_dropped[i]);
    }
    st.SetMeta("snap_informer_dropped", dropped);
    st.SetMeta("snap_payload_dropped", std::to_string(c.payload_dropped));
    st.SetMeta("snap_variant_reported", c.variant_reported ? "1" : "0");
    st.SetMeta("snap_proc_variant", std::to_string(c.proc_variant));
}

SessionInfo DescribeOnDisk(const std::wstring& dir, const std::string& id)
{
    SessionInfo info;
    info.session_id = id;
    const DiskFacts f = ReadDiskFacts(dir, /*count_events=*/true);
    info.label = f.Get("label");
    info.state = ApiState(f.Get("state").empty() ? "unknown" : f.Get("state"), f.Get("reason"), false);
    info.reason_stopped = f.Get("reason");
    info.events_stored = ParseU64(f.Get("events_stored"), f.events);
    {
        std::error_code ec;
        const auto db_size = std::filesystem::file_size(std::filesystem::path(dir) / L"trace.db", ec);
        const auto wal_size = std::filesystem::file_size(std::filesystem::path(dir) / L"trace.db-wal", ec);
        info.bytes_stored = static_cast<uint64_t>(db_size) + static_cast<uint64_t>(wal_size);
    }
    info.dropped = f.gap_records;
    info.gaps = f.gap_count;
    info.classes_registered = Split(f.Get("classes_registered"), ',');
    info.unknown_records = ParseU64(f.Get("unknown_records"), 0);
    info.start_time_100ns = static_cast<int64_t>(ParseU64(f.Get("started_100ns"), ParseU64(f.Get("created_100ns"), 0)));
    info.caps = CapsFrom(f);
    info.driver_session = static_cast<uint32_t>(ParseU64(f.Get("driver_session"), 0));
    info.start_seq = ParseU64(f.Get("start_seq"), 0);
    info.last_seq = f.last_seq;
    // Driver counters at stop (WriteCounterMeta). A value the driver did not report was stored as 0.
    info.irql_skips = ParseU64(f.Get("snap_irql_skips"), 0);
    info.locked_fallbacks = ParseU64(f.Get("snap_locked_fallbacks"), 0);
    info.informer_partial_mask = static_cast<uint32_t>(ParseU64(f.Get("snap_partial_mask"), 0));
    info.supported_class_mask = static_cast<uint32_t>(ParseU64(f.Get("snap_supported_mask"), 0));
    // The ActiveInformerMask is never persisted: an ended session's informers are detached, so the
    // only truthful value is 0 (the driver-wide mask is read live, see Status).
    info.active_informer_mask = 0;
    info.proc_variant = static_cast<uint32_t>(ParseU64(f.Get("snap_proc_variant"), 0));
    info.payload_dropped = ParseU64(f.Get("snap_payload_dropped"), 0);
    info.syscall_state = f.Get("syscall_state");
    info.syscall_refuse_reason = f.Get("syscall_refuse_reason");   // a refused restore of the arm (stuck, disarm_refused)
    info.syscall_preset = f.Get("syscall_preset");
    info.syscall_events_stored = ParseU64(f.Get("syscall_events_stored"), 0);
    info.syscall_counted_total = ParseU64(f.Get("syscall_counted_total"), 0);
    info.syscall_kmode_dropped = ParseU64(f.Get("syscall_kmode_dropped"), 0);
    info.syscall_ring_dropped = ParseU64(f.Get("syscall_ring_dropped"), 0);
    info.syscall_toctou = ParseU64(f.Get("syscall_toctou"), 0);
    if (f.Get("snap_dropped_reported") == "1") {
        for (const std::string& v : Split(f.Get("snap_informer_dropped"), ',')) {
            info.informer_dropped.push_back(ParseU64(v, 0));
        }
    }
    info.coverage_notes = CoverageNotes((info.informer_partial_mask & PRY_TRACE_CLASS_BIT(PRY_TRC_FILE)) != 0,
                                        info.informer_dropped, info.payload_dropped);
    if (!f.Get("syscall_unnamed_ssns").empty()) {
        info.coverage_notes.push_back("syscall: SSNs without a name in this build are counted only, as ssn_0x<hex>: " +
                                      f.Get("syscall_unnamed_ssns"));
    }
    return info;
}

} // namespace

// ---------------------------------------------------------------- public ----

std::wstring DefaultTraceRoot()
{
    wchar_t buf[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    const std::wstring base = (n > 0 && n < MAX_PATH) ? std::wstring(buf) : std::wstring(L"C:\\ProgramData");
    return base + L"\\pry\\trace";
}

bool ValidSessionId(const std::string& id)
{
    if (id.empty() || id.size() > 64) return false;
    for (size_t i = 0; i < id.size(); ++i) {
        const char c = id[i];
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (i == 0 && !alnum) return false;
        if (!(alnum || c == '_' || c == '-')) return false;
    }
    return true;
}

TraceSessionManager::TraceSessionManager(std::unique_ptr<ITraceDriver> driver, TraceManagerOptions opts)
    : driver_(std::move(driver)), opts_(std::move(opts))
{
    if (opts_.limits.max_sessions > kMaxDriverSlots) opts_.limits.max_sessions = kMaxDriverSlots;
    root_ = opts_.root.empty() ? DefaultTraceRoot() : opts_.root;
    while (root_.size() > 3 && root_.back() == L'\\') root_.pop_back();

    std::error_code ec;
    std::filesystem::create_directories(root_, ec);
    if (opts_.system_only_acl) {
        std::string acl_err;
        Store::ApplySystemOnlyAcl(root_, &acl_err);   // best effort; the root may already carry it
    }

    {
        // The agent itself: its identity is its pid and, for the real process, its create time.
        // A test may inject a pid (self_pid); its create time is then unknown and matches by pid.
        const uint32_t self = opts_.self_pid ? opts_.self_pid : GetCurrentProcessId();
        self_procs_[self] = opts_.self_pid ? 0 : ProcessCreateTime(self);
    }
    // M7: the syscall tier (ETW trigger, SSN map, driver arm). Needs the driver; without one, no tier.
    if (driver_) {
        etw_ = opts_.etw ? opts_.etw : std::shared_ptr<IEtwSystemLogger>(MakeWindowsEtwSystemLogger());
        SyscallSourceOptions so = opts_.syscall;
        if (so.cache_dir.empty()) so.cache_dir = root_ + L"\\syscall_ssnmap";
        syscall_ = std::make_unique<SyscallSourceManager>(*driver_, *etw_, std::move(so));
    }
    if (opts_.scan_process_table) ScanProcessTable();
    RecoverStoresOnStart();

    // The driver may still hold sessions from the previous agent whose lease has
    // not lapsed yet. Stop every slot (STOP of an inactive slot succeeds).
    if (driver_ && driver_->AbiVersion() != 0) {
        for (uint32_t slot = 1; slot <= kMaxDriverSlots; ++slot) {
            PRY_TRACE_STOP_OUT out{};
            std::string err;
            driver_->Stop(slot, 0, &out, &err);
        }
    }
    // M7: a PryTrace* logger left by an earlier agent has no session: stop it.
    if (syscall_) syscall_->CleanOrphans();

    if (opts_.run_threads) {
        drain_thread_ = std::thread(&TraceSessionManager::RunDrainThread, this);
        enrich_thread_ = std::thread(&TraceSessionManager::RunEnrichThread, this);
        janitor_thread_ = std::thread(&TraceSessionManager::RunJanitorThread, this);
    }
}

TraceSessionManager::~TraceSessionManager()
{
    stop_.store(true);
    wake_cv_.notify_all();
    enrich_cv_.notify_all();
    if (drain_thread_.joinable()) drain_thread_.join();
    if (enrich_thread_.joinable()) enrich_thread_.join();
    if (janitor_thread_.joinable()) janitor_thread_.join();

    // Shut down whatever is still running: stop the driver slot, then finalise.
    std::vector<FinalizeJob> jobs;
    {
        std::lock_guard<std::mutex> dl(drain_mu_);
        std::vector<SessionPtr> live;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto& kv : sessions_) live.push_back(kv.second);
        }
        for (const auto& s : live) {
            DriverCounters pre = ReadCounters();   // before the STOP detaches the informers
            {
                std::lock_guard<std::mutex> lk(mu_);
                s->at_stop = std::move(pre);
                s->at_stop_set = true;
            }
            PRY_TRACE_STOP_OUT out{};
            std::string err;
            driver_->Stop(s->slot, 0, &out, &err);
            FinalizeJob job;
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (s->phase == Phase::kFinalized || s->phase == Phase::kFinalizing) continue;
                s->phase = Phase::kFinalizing;
                job.session = s;
                job.store = std::move(s->store);
                job.reason = "agent_shutdown";
            }
            if (job.session) FinalizeSession(std::move(job));
        }
    }
    // M7: the driver slots are stopped, so the syscall holds are released. Disarm the hook (restores the
    // slot) and stop the ETW trigger: no logger outlives the agent.
    if (syscall_) syscall_->ShutdownAll();
}

// ------------------------------------------------------------------- Start ----

StartOutcome TraceSessionManager::Start(const TraceStartSpec& spec)
{
    StartOutcome out;
    auto fail = [&out](const char* kind, std::string message) -> StartOutcome {
        out.ok = false;
        out.error = Err(kind, std::move(message));
        return out;
    };

    // ---- validation: no side effects yet ----
    if (!spec.option_keys.empty()) {
        return fail("bad_arg", "unknown option '" + spec.option_keys.front() +
                                   "': no trace options are defined in this agent");
    }
    if (spec.image_globs.empty() && spec.pids.empty()) {
        return fail("bad_arg", "nothing to trace: give image_globs and/or pids");
    }
    if (spec.image_globs.size() > 4) return fail("bad_arg", "at most 4 image_globs (driver limit)");
    if (spec.pids.size() > 16) return fail("bad_arg", "at most 16 pids (driver limit)");
    if (spec.label.size() > 256) return fail("bad_arg", "label longer than 256 bytes");

    std::vector<std::wstring> globs;
    for (const auto& g : spec.image_globs) {
        if (g.empty()) return fail("bad_arg", "empty image glob");
        std::wstring w = WideFromUtf8(g);
        if (w.size() > 127) return fail("bad_arg", "image glob longer than 127 characters");
        globs.push_back(std::move(w));
    }
    for (uint32_t pid : spec.pids) {
        if (pid == 0) return fail("bad_arg", "pid 0 cannot be traced");
    }

    // Class names map through the one table in trace_ops (ClassFromName). META is
    // always on in the driver and cannot be requested.
    std::vector<std::string> requested = spec.classes;
    if (requested.empty()) requested = {"proc", "thread", "image"};
    std::vector<uint16_t> wanted;
    for (const auto& raw : requested) {
        const auto cls = ClassFromName(raw);
        if (!cls || *cls == PRY_TRC_META) return fail("bad_arg", "unknown class '" + raw + "'");
        if (std::find(wanted.begin(), wanted.end(), *cls) == wanted.end()) wanted.push_back(*cls);
    }

    // M7: the syscall class and the syscall source option are one decision: a syscall session starts
    // a logger, so it must say so. A session without the class never starts one.
    const bool wants_syscall = std::find(wanted.begin(), wanted.end(), PRY_TRC_SYSCALL) != wanted.end();
    if (spec.syscall_requested && !wants_syscall) {
        return fail("bad_arg", "syscall_source=hal_etw needs the syscall class in classes");
    }
    if (wants_syscall && !spec.syscall_requested) {
        return fail("bad_arg", "the syscall class needs the option syscall_source=hal_etw");
    }
    if (!spec.syscall_requested && !spec.syscall_options.empty()) {
        return fail("bad_arg", "option " + spec.syscall_options.front() + " needs syscall_source=hal_etw");
    }
    // OBJECT records come from the syscall source: the class needs the same option.
    if (!spec.syscall_requested && std::find(wanted.begin(), wanted.end(), PRY_TRC_OBJECT) != wanted.end()) {
        return fail("bad_arg", "the object class needs syscall_source=hal_etw: its records come from the syscall source");
    }

    const TraceLimits& lim = opts_.limits;
    const uint32_t lease = std::clamp<uint32_t>(spec.lease_ms ? spec.lease_ms : lim.default_lease_ms, 2000u,
                                                600000u);
    const uint32_t ring = std::clamp<uint32_t>(spec.ring_mib ? spec.ring_mib : lim.default_ring_mib, 1u, 64u);
    const uint64_t max_events = std::clamp<uint64_t>(spec.max_events ? spec.max_events : lim.default_max_events,
                                                     1u, lim.hard_max_events);
    const uint64_t max_bytes = std::clamp<uint64_t>(spec.max_bytes ? spec.max_bytes : lim.default_max_bytes,
                                                    uint64_t{1} << 20, lim.hard_max_bytes);
    const uint32_t retention = std::clamp<uint32_t>(
        spec.retention_days ? spec.retention_days : lim.default_retention_days, 1u, lim.max_retention_days);

    // ---- driver readiness ----
    const uint32_t abi = driver_ ? driver_->AbiVersion() : 0;
    if (abi == 0) {
        return fail("unavailable", "driver_absent: no pry driver answers; load pry_driver.sys and retry");
    }
    if (abi != kTraceAbiVersion) {
        return fail("abi", "driver_abi_mismatch: driver ABI " + std::to_string(abi) + " != agent ABI " +
                               std::to_string(kTraceAbiVersion) + "; load the matching driver");
    }

    // What the driver can trace. A class outside its SupportedClassMask is never
    // sent in ClassMask and is reported as unavailable. A driver that does not
    // report the mask gets the M1 set (proc, thread, image).
    TraceStatsTail caps_tail;
    {
        PRY_TRACE_STATS_OUT gs{};
        std::string caps_err;
        // A failed STATS read is an error with the driver's text (the NTSTATUS / Win32 code), never the default
        // mask: the default would report every informer class as "unavailable" and hide the real failure.
        if (!ReadCaps(&gs, &caps_tail, &caps_err)) {
            return fail("unavailable", "driver capability query failed (TRACE_STATS): " +
                                           (caps_err.empty() ? std::string("no reply") : caps_err));
        }
    }
    // M7: SYSCALL and OBJECT are served by the syscall source, which is armed before the START of the session.
    // The driver accepts those bits in START only while armed, and its STATS mask does not carry them, so their
    // availability is the driver's capability instead: a SYSCALL_STATS call answers on every driver that has the
    // tier, armed or not.
    bool syscall_capable = false;
    std::string syscall_probe_err;
    if (wants_syscall) {
        SyscallStatsReply probe;
        syscall_capable = driver_->SyscallStats(&probe, &syscall_probe_err);
    }
    uint32_t mask = 0;
    for (uint16_t cls : wanted) {
        const std::string name(ClassName(cls));
        if (cls == PRY_TRC_SYSCALL || cls == PRY_TRC_OBJECT) {
            if (syscall_capable) {
                mask |= ClassBit(cls);
                out.classes_registered.push_back(name);
            } else {
                out.classes_unavailable.push_back(name);
            }
            continue;
        }
        if (caps_tail.supported_class_mask & ClassBit(cls)) {
            mask |= ClassBit(cls);
            out.classes_registered.push_back(name);
        } else {
            out.classes_unavailable.push_back(name);
        }
    }
    if (wants_syscall && !syscall_capable) {
        out.error = Err("classes_unavailable",
                        "this driver has no syscall source (SYSCALL_STATS failed: " +
                            (syscall_probe_err.empty() ? std::string("no reply") : syscall_probe_err) +
                            "); the hal_etw source needs a driver built with the SYSCALL IOCTLs");
        return out;
    }
    if (mask == 0) {
        out.error = Err("classes_unavailable",
                        "this driver cannot trace: " + Join(out.classes_unavailable, ", ") +
                            " (the driver supports: " + SupportedClassNames(caps_tail.supported_class_mask) + ")");
        return out;
    }
    // M5: payload capture is a FILE-class feature; the driver must have registered that class.
    const bool file_registered = (mask & ClassBit(PRY_TRC_FILE)) != 0;
    if (spec.capture_file_write > 0 && !file_registered) {
        return fail("classes_unavailable", "capture_file_write needs the file class, which this driver does not "
                                           "provide");
    }
    if (spec.capture_file_write > kFilePayloadCaptureMax) {
        return fail("bad_arg", "capture_file_write above the driver cap of " +
                                   std::to_string(kFilePayloadCaptureMax) + " bytes");
    }

    // Starts are serialised with the drain pass: no record can be routed to a
    // slot between the driver's START and the session table update.
    std::lock_guard<std::mutex> dl(drain_mu_);

    uint32_t slot = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (sessions_.size() >= lim.max_sessions) {
            return fail("session_limit", "all " + std::to_string(lim.max_sessions) +
                                             " trace sessions are in use; stop one first");
        }
        for (uint32_t s = 1; s <= kMaxDriverSlots; ++s) {
            if (!by_slot_[s]) {
                slot = s;
                break;
            }
        }
    }
    if (slot == 0) return fail("session_limit", "no free driver trace slot");

    std::string id;
    std::wstring dir;
    for (int attempt = 0; attempt < 16; ++attempt) {
        id = "trc-" + RandomHex8();
        dir = root_ + L"\\" + WideFromUtf8(id);
        std::error_code ec;
        if (!std::filesystem::exists(dir, ec)) break;
        id.clear();
    }
    if (id.empty()) return fail("failed", "could not allocate a session id");

    // ---- the syscall arm, then the store directory and the driver START ----
    // M7: the source is armed BEFORE the store exists, so a refusal (store names, gates, the driver's checks) creates
    // nothing on disk. The START of a syscall-class session needs the arm already held (SYSCALL_ARM, comm/abi/trace.h).
    SyscallArmOutcome arm;
    if (spec.syscall_requested) {
        if (!syscall_) return fail("unavailable", "the syscall source is not available in this agent");
        SyscallArmSpec as;
        as.session_id = id;
        as.driver_slot = slot;
        as.preset = spec.syscall_preset;
        as.accept_cost = spec.syscall_accept_cost;
        as.file_informer = (mask & ClassBit(PRY_TRC_FILE)) != 0;
        as.reg_informer = (mask & ClassBit(PRY_TRC_REG)) != 0;
        as.object_class = (mask & ClassBit(PRY_TRC_OBJECT)) != 0;
        as.custom_names = spec.syscall_ssn_store;
        arm = syscall_->Arm(as);
        if (!arm.ok) {
            std::string kind = arm.error_kind == "bad_arg" ? std::string("bad_arg") : SyscallRefuseKind(arm.refuse);
            if (kind.empty()) kind = "unknown";
            std::string message = arm.detail;
            const std::string hint = SyscallRefuseHint(arm.refuse);
            if (arm.error_kind != "bad_arg" && !hint.empty()) message += " (" + hint + ")";
            return fail(kind.c_str(), message);
        }
    }

    StoreOptions so;
    so.session_id = id;
    so.label = spec.label;
    so.max_events = max_events;
    so.max_bytes = max_bytes;
    so.retention_days = retention;
    so.system_only_acl = opts_.system_only_acl;
    std::string err;
    std::shared_ptr<Store> store(Store::Create(dir, so, &err).release());
    if (!store) {
        if (spec.syscall_requested) syscall_->Disarm(id);   // the arm is undone; nothing else exists yet
        return fail("failed", "create store: " + err);
    }

    PRY_TRACE_START_IN in{};
    in.SessionId = slot;
    in.ClassMask = mask;
    in.Flags = (spec.follow_children ? PRY_TRACE_F_FOLLOW_CHILDREN : 0u) |
               (spec.match_existing ? PRY_TRACE_F_MATCH_EXISTING : 0u);
    in.LeaseMs = lease;
    in.RingMiB = ring;
    in.GlobCount = static_cast<UINT32>(globs.size());
    in.PidCount = static_cast<UINT32>(spec.pids.size());
    for (size_t i = 0; i < globs.size(); ++i) {
        const std::wstring& w = globs[i];
        const size_t n = std::min<size_t>(w.size(), PRY_TRACE_GLOB_CCH - 1);
        for (size_t k = 0; k < n; ++k) in.Glob[i][k] = w[k];
        in.Glob[i][n] = L'\0';
    }
    for (size_t i = 0; i < spec.pids.size(); ++i) in.Pid[i] = spec.pids[i];

    PRY_TRACE_START_OUT sout{};
    if (!driver_->Start(in, &sout, &err)) {
        // A STUCK driver refuses the START with STATUS_DEVICE_BUSY (reason 18): the syscall tier reports stuck.
        if (spec.syscall_requested && (sout.Status == kNtStatusDeviceBusy || err.find("80000011") != std::string::npos)) {
            syscall_->Disarm(id);   // best effort: a stuck driver may refuse the restore as well
            store->Close(nullptr);
            store.reset();
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
            return fail("stuck", "driver START refused while the driver is stuck (reason 18): new syscall arms are "
                                  "refused until it drains");
        }
        if (spec.syscall_requested) syscall_->Disarm(id);   // no session holds the arm: restore it
        store->Close(nullptr);
        store.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        return fail(ClassifyDriverErr(err).c_str(), "driver START failed: " + err);
    }
    // The session's table entry and metadata. Used on success, and by keep_running when a failed unwind leaves
    // the driver's slot running.
    auto publish = [&]() {
        auto s = std::make_shared<LiveSession>();
        s->id = id;
        s->slot = slot;
        s->dir = dir;
        s->store = store;
        s->phase = Phase::kRunning;
        s->start_seq = sout.StartSeq;
        s->adopted = sout.AdoptedExisting;
        s->lease_ms = lease;
        s->ring_mib = ring;
        s->caps = SessionCaps{max_events, max_bytes, retention, lease, ring};
        s->label = spec.label;
        s->classes_registered = out.classes_registered;
        s->classes_unavailable = out.classes_unavailable;
        if (spec.syscall_requested) {
            s->syscall.requested = true;
            s->syscall.state = "armed";
            s->syscall.preset = SyscallPresetName(spec.syscall_preset);
            if (!arm.unnamed_ssns.empty()) s->syscall.unnamed = FormatSsnList(arm.unnamed_ssns);
            s->syscall.store_rules = arm.store_rules;
            s->syscall.count_only_rules = arm.count_only_rules;
        }
        s->start_time_100ns = static_cast<int64_t>(NowFileTime());
        s->last_heartbeat = Clock::now();

        std::string request = "{\"image_globs\":[";
        for (size_t i = 0; i < spec.image_globs.size(); ++i) {
            if (i) request += ",";
            request += JsonQuote(spec.image_globs[i]);
        }
        request += "],\"pids\":[";
        for (size_t i = 0; i < spec.pids.size(); ++i) {
            if (i) request += ",";
            request += std::to_string(spec.pids[i]);
        }
        request += "],\"classes\":[";
        for (size_t i = 0; i < out.classes_registered.size(); ++i) {
            if (i) request += ",";
            request += JsonQuote(out.classes_registered[i]);
        }
        request += "],\"follow_children\":" + std::string(spec.follow_children ? "true" : "false") +
                   ",\"match_existing\":" + std::string(spec.match_existing ? "true" : "false") +
                   ",\"adopted_existing\":" + std::to_string(sout.AdoptedExisting) + "}";
        store->SetMeta("driver_session", std::to_string(slot));
        store->SetMeta("start_seq", std::to_string(sout.StartSeq));
        store->SetMeta("started_100ns", NowText());
        store->SetMeta("lease_ms", std::to_string(lease));
        store->SetMeta("ring_mib", std::to_string(ring));
        store->SetMeta("classes_registered", Join(out.classes_registered, ","));
        store->SetMeta("classes_unavailable", Join(out.classes_unavailable, ","));
        store->SetMeta("supported_class_mask", std::to_string(caps_tail.supported_class_mask));
        store->SetMeta("request", request);
        std::lock_guard<std::mutex> lk(mu_);
        sessions_[id] = s;
        by_slot_[slot] = s;
    };
    // A failed unwind after the START: the driver refused the STOP, so the slot still runs and the arm is still
    // held. The session stays registered (Stop ends it, and releases the arm and the trigger); the store is kept.
    auto keep_running = [&](const char* kind, const std::string& why, const std::string& stop_err) {
        publish();
        out.session_id = id;
        out.driver_session = slot;
        out.start_seq = sout.StartSeq;
        out.adopted_existing = sout.AdoptedExisting;
        return fail(kind, why + "; the driver did not stop session " + id + " (" + stop_err +
                              "), so it keeps running: Stop it to release the syscall arm");
    };

    // M7: the post-START smoke check (exact counts of the agent's own calls). A failed check stops the slot
    // (driver STOP first), then restores the arm; the session never runs without a verified hook.
    if (spec.syscall_requested) {
        std::string verr;
        if (!syscall_->Verify(slot, &verr)) {
            PRY_TRACE_STOP_OUT stop_out{};
            std::string stop_err;
            if (!driver_->Stop(slot, 0, &stop_out, &stop_err)) return keep_running("calibration_failed", verr, stop_err);
            syscall_->Disarm(id);
            store->Close(nullptr);
            store.reset();
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
            return fail("calibration_failed", verr);
        }
    }
    // M5: the slot's capture cap is configured when this session asks for capture, and reset to 0
    // when an earlier capture session left one in the slot, so it never applies to a session that
    // did not ask for it. A plain FILE session needs no config call. A failed config stops the slot
    // again: a session that asked for capture must not run without it.
    if (file_registered && (spec.capture_file_write > 0 || slot_capture_[slot] != 0)) {
        PRY_TRACE_PAYLOAD_CONFIG_OUT cfg{};
        std::string cfg_err;
        if (!driver_->ConfigPayload(slot, static_cast<uint32_t>(spec.capture_file_write), &cfg, &cfg_err)) {
            PRY_TRACE_STOP_OUT stop_out{};
            std::string stop_err;
            const std::string why = "payload capture config failed: " + cfg_err;
            if (!driver_->Stop(slot, 0, &stop_out, &stop_err)) return keep_running("unavailable", why, stop_err);
            if (spec.syscall_requested) syscall_->Disarm(id);
            store->Close(nullptr);
            store.reset();
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
            return fail("unavailable", why);
        }
        slot_capture_[slot] = spec.capture_file_write;
    }

    publish();
    out.ok = true;
    out.session_id = id;
    out.driver_session = slot;
    out.start_seq = sout.StartSeq;
    out.adopted_existing = sout.AdoptedExisting;
    out.error = ErrorInfo{};
    return out;
}

// -------------------------------------------------------------------- Stop ----

StopOutcome TraceSessionManager::Stop(const std::string& session_id, bool keep_ring, const std::string& reason_in)
{
    StopOutcome out;
    out.session_id = session_id;
    auto fail = [&out](const char* kind, std::string message) -> StopOutcome {
        out.ok = false;
        out.error = Err(kind, std::move(message));
        return out;
    };
    if (!ValidSessionId(session_id)) return fail("bad_arg", "invalid session id");
    const std::string reason = reason_in.empty() ? std::string("user") : reason_in;

    SessionPtr s;
    {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = sessions_.find(session_id);
        if (it != sessions_.end()) s = it->second;
    }
    if (!s) {
        const std::wstring dir = root_ + L"\\" + WideFromUtf8(session_id);
        if (DbExists(dir)) return fail("not_running", "session is not running");
        return fail("not_found", "no such session");
    }

    bool need_driver_stop = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        need_driver_stop = s->phase == Phase::kRunning;
    }
    if (need_driver_stop) {
        // Counters as the informers stand now: the STOP below detaches them (partial mask, drops).
        DriverCounters pre = ReadCounters();
        {
            std::lock_guard<std::mutex> lk(mu_);
            s->at_stop = std::move(pre);
            s->at_stop_set = true;
        }
        CaptureSyscall(*s);   // M7: counters are read while the driver still tracks the processes
        PRY_TRACE_STOP_OUT dout{};
        std::string err;
        if (!driver_->Stop(s->slot, keep_ring ? PRY_TRACE_STOP_F_KEEP : 0u, &dout, &err)) {
            return fail(ClassifyDriverErr(err).c_str(),
                        "driver STOP failed; the session is still running and Stop can be retried: " + err);
        }
        ReleaseSyscall(*s, "stopped");   // M7: the hook is restored after the session released it
        // The driver's next seq bounds what this session can still receive: every
        // record below it was emitted before the stop took effect.
        PRY_TRACE_STATS_OUT st{};
        uint64_t boundary = 0;
        if (driver_->Stats(0, &st, &err)) boundary = st.NextSeq;
        std::lock_guard<std::mutex> lk(mu_);
        if (s->phase == Phase::kRunning) {
            s->phase = Phase::kStopping;
            s->stop_reason = reason;
            s->boundary = boundary ? boundary : last_seq_seen_ + 1;
            s->boundary_at = Clock::now();
            s->tracked_at_stop = dout.TrackedAtStop;
        }
    }

    // Wait for the drain pass to reach the boundary and finalise the store.
    const auto deadline = Clock::now() + std::chrono::milliseconds(opts_.stop_timeout_ms);
    for (;;) {
        {
            std::unique_lock<std::mutex> lk(mu_);
            if (s->phase == Phase::kFinalized) break;
            if (opts_.run_threads) {
                finalize_cv_.wait_for(lk, std::chrono::milliseconds(50),
                                      [&] { return s->phase == Phase::kFinalized; });
                if (s->phase == Phase::kFinalized) break;
            }
        }
        if (!opts_.run_threads) {
            DrainOnce();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (Clock::now() >= deadline) break;
    }

    // Timed out: finalise from here. The drain pass runs under drain_mu_, so take it.
    {
        std::lock_guard<std::mutex> dl(drain_mu_);
        FinalizeJob job;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (s->phase == Phase::kStopping) {
                s->phase = Phase::kFinalizing;
                job.session = s;
                job.store = std::move(s->store);
                job.reason = s->stop_reason;
            }
        }
        if (job.session) FinalizeSession(std::move(job));
    }
    {
        std::unique_lock<std::mutex> lk(mu_);
        finalize_cv_.wait_for(lk, std::chrono::seconds(30), [&] { return s->phase == Phase::kFinalized; });
        if (s->phase != Phase::kFinalized) return fail("internal", "session did not finalise");
    }

    out.ok = true;
    out.events_stored = s->events_stored;
    out.bytes_stored = s->bytes_stored;
    out.dropped = s->dropped;
    out.tracked_at_stop = s->tracked_at_stop;
    out.reason_stopped = s->stop_reason.empty() ? reason : s->stop_reason;
    out.error = ErrorInfo{};
    return out;
}

// ---------------------------------------------------------------- Heartbeat ----

HeartbeatOutcome TraceSessionManager::Heartbeat(const std::string& session_id, uint32_t lease_in)
{
    HeartbeatOutcome out;
    out.session_id = session_id;
    auto fail = [&out](const char* kind, std::string message) -> HeartbeatOutcome {
        out.ok = false;
        out.error = Err(kind, std::move(message));
        return out;
    };
    if (!ValidSessionId(session_id)) return fail("bad_arg", "invalid session id");

    SessionPtr s;
    uint32_t lease_now = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = sessions_.find(session_id);
        if (it != sessions_.end()) s = it->second;
        if (s) {
            if (s->phase != Phase::kRunning) return fail("not_running", "session is stopping");
            lease_now = s->lease_ms;
        }
    }
    if (!s) {
        const std::wstring dir = root_ + L"\\" + WideFromUtf8(session_id);
        if (DbExists(dir)) return fail("not_running", "session is not running");
        return fail("not_found", "no such session");
    }

    const uint32_t lease = lease_in ? std::clamp<uint32_t>(lease_in, 2000u, 600000u) : lease_now;
    PRY_TRACE_HEARTBEAT_OUT hout{};
    std::string err;
    if (!driver_->Heartbeat(s->slot, lease, &hout, &err)) {
        if (hout.Status == kNtStatusNotFound) {
            return fail("not_running", "the driver already disarmed this session (its lease lapsed)");
        }
        return fail(ClassifyDriverErr(err).c_str(), err);
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        s->lease_ms = lease;
        s->last_heartbeat = Clock::now();
    }
    out.ok = true;
    out.remaining_ms = hout.RemainingMs;
    out.error = ErrorInfo{};
    return out;
}

// ------------------------------------------------------------------ Status ----

size_t TraceSessionManager::ArmedSessionCount() const
{
    std::lock_guard<std::mutex> lk(mu_);
    size_t n = 0;
    for (const auto& kv : sessions_) {
        if (kv.second->phase == Phase::kRunning) ++n;
    }
    return n;
}

StatusOutcome TraceSessionManager::Status(const std::string& session_id)
{
    StatusOutcome out;
    if (!session_id.empty() && !ValidSessionId(session_id)) {
        out.ok = false;
        out.error = Err("bad_arg", "invalid session id");
        return out;
    }

    PRY_TRACE_STATS_OUT gs{};
    TraceStatsTail caps_tail;
    std::string err;
    const bool have_stats = ReadCaps(&gs, &caps_tail, &err);
    if (have_stats) {
        out.ring_capacity_bytes = gs.RingCapacity;
        out.ring_used_bytes = gs.RingUsed;
        out.dropped_records_total = gs.DroppedRecords;
        out.dropped_bytes_total = gs.DroppedBytes;
        out.next_seq = gs.NextSeq;
    }
    // Driver counters from the reply above. Informer drops are reported only by a 256-byte reply.
    const DriverCounters fresh = CountersFrom(have_stats, caps_tail);
    out.active_informer_mask = fresh.active_informer_mask;   // driver-wide, live

    std::vector<SessionPtr> live;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& kv : sessions_) live.push_back(kv.second);
    }
    std::set<std::string> live_ids;
    for (const auto& s : live) {
        live_ids.insert(s->id);
        if (!session_id.empty() && s->id != session_id) continue;

        SessionInfo info;
        info.session_id = s->id;
        info.label = s->label;
        StoreStats st{};
        if (s->store) st = s->store->Stats();
        std::string reason;
        {
            std::lock_guard<std::mutex> lk(mu_);
            reason = s->phase == Phase::kRunning ? std::string() : s->stop_reason;
        }
        if (s->store) {
            info.state = ApiState(st.state == StoreState::kRunning ? "running"
                                  : st.state == StoreState::kStopped ? "stopped"
                                  : st.state == StoreState::kCapped  ? "capped"
                                                                    : "interrupted",
                                  st.reason.empty() ? reason : st.reason, /*live=*/true);
        } else {
            info.state = "stopped";
        }
        info.reason_stopped = reason.empty() ? st.reason : reason;
        info.events_stored = st.events_stored;
        info.bytes_stored = st.db_bytes;
        const DiskFacts f = ReadDiskFacts(s->dir, /*count_events=*/false);
        info.dropped = f.gap_records;
        info.gaps = f.gap_count;
        info.last_seq = f.last_seq;
        info.tracked_pids = have_stats ? gs.Session[s->slot - 1].Tracked : 0;
        bool use_stop = false;
        bool ended = false;
        bool sys_live = false;
        std::string unnamed_ssns;
        DriverCounters at_stop;
        {
            std::lock_guard<std::mutex> lk(mu_);
            info.unknown_records = s->unknown_records;
            if (s->syscall.requested) unnamed_ssns = s->syscall.unnamed;
            sys_live = s->syscall.requested && s->syscall.state == "armed";
            if (s->syscall.requested) {
                info.syscall_state = s->syscall.state;
                info.syscall_preset = s->syscall.preset;
                info.syscall_events_stored = s->syscall.stored;
                info.syscall_toctou = s->syscall.toctou;
                for (const auto& row : s->syscall.counts) info.syscall_counted_total += row.count;
                // A refused restore: the arm is still held, so the typed refusal is the session's reason.
                if (s->syscall.state == "stuck" || s->syscall.state == "disarm_refused") {
                    info.syscall_refuse_reason = s->syscall.state;
                }
                if (s->syscall.stats_valid) {
                    info.syscall_kmode_dropped = s->syscall.stats.kmode_dropped;
                    info.syscall_ring_dropped = s->syscall.stats.ring_dropped;
                    if (info.syscall_refuse_reason.empty() && s->syscall.stats.refuse != 0) {
                        info.syscall_refuse_reason = SyscallRefuseKind(SyscallRefuseFromDriverReason(s->syscall.stats.refuse));
                    }
                }
            }
            // Ended: no longer running (stopping, finalizing or finalized). Its informers are detached.
            ended = s->phase != Phase::kRunning;
            // An ended session shows the counters the driver reported before its STOP (persisted
            // counters only; never the active mask, see ended below).
            use_stop = s->at_stop_set && ended;
            if (use_stop) at_stop = s->at_stop;
        }
        // A running session lists the classes its informers still register (the driver's live
        // ActiveInformerMask). An ended session lists what it registered at START.
        info.classes_registered = !ended && have_stats && caps_tail.informers_reported
                                      ? FilterByActive(s->classes_registered, caps_tail.active_informer_mask, sys_live)
                                      : s->classes_registered;
        const DriverCounters& c = use_stop ? at_stop : fresh;
        info.start_time_100ns = s->start_time_100ns;
        info.lease_remaining_ms = have_stats ? gs.Session[s->slot - 1].LeaseRemainingMs : 0;
        info.caps = s->caps;
        info.driver_session = s->slot;
        info.start_seq = s->start_seq;
        info.events_emitted = have_stats ? gs.Session[s->slot - 1].EventsEmitted : 0;
        info.events_filtered = have_stats ? gs.Session[s->slot - 1].EventsFiltered : 0;
        info.payload_dropped = c.payload_dropped;
        info.informer_dropped = c.dropped_reported ? c.informer_dropped : std::vector<uint64_t>();
        info.irql_skips = c.irql_skips;
        info.locked_fallbacks = c.locked_fallbacks;
        info.informer_partial_mask = c.informer_partial_mask;
        info.supported_class_mask = c.supported_class_mask;
        // Live only: a running session carries the fresh mask; an ended one has no attached informers.
        info.active_informer_mask = ended ? 0 : fresh.active_informer_mask;
        info.proc_variant = c.proc_variant;
        info.coverage_notes = CoverageNotes((c.informer_partial_mask & PRY_TRACE_CLASS_BIT(PRY_TRC_FILE)) != 0,
                                            info.informer_dropped, info.payload_dropped);
        // The driver's counters and class masks are unknown when the STATS read failed: say so, do not show zeros.
        if (!have_stats) info.coverage_notes.push_back("driver stats unavailable (TRACE_STATS): " + err);
        if (!unnamed_ssns.empty()) {
            info.coverage_notes.push_back(
                "syscall: SSNs without a name in this build are counted only, as ssn_0x<hex>: " + unnamed_ssns);
        }
        out.sessions.push_back(std::move(info));
    }

    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(root_, ec)) {
        std::error_code ec2;
        if (!entry.is_directory(ec2)) continue;
        const std::string name = Utf8FromWide(entry.path().filename().wstring());
        if (!ValidSessionId(name) || live_ids.count(name)) continue;
        if (!session_id.empty() && name != session_id) continue;
        if (!DbExists(entry.path().wstring())) continue;
        out.sessions.push_back(DescribeOnDisk(entry.path().wstring(), name));
    }

    if (!session_id.empty() && out.sessions.empty()) {
        out.ok = false;
        out.error = Err("not_found", "no such session");
        return out;
    }
    // A refused restore that a later DISARM confirmed (this agent process) is history: the stored "stuck" /
    // "disarm_refused" of that session no longer says the hook is held.
    if (syscall_) {
        for (auto& info : out.sessions) {
            if ((info.syscall_state == "stuck" || info.syscall_state == "disarm_refused") &&
                syscall_->RestoredAfterRefusal(info.session_id)) {
                info.syscall_state = "stopped";
                info.syscall_refuse_reason.clear();
            }
        }
    }
    std::sort(out.sessions.begin(), out.sessions.end(),
              [](const SessionInfo& a, const SessionInfo& b) { return a.session_id < b.session_id; });
    out.ok = true;
    return out;
}

// ------------------------------------------------------------------- Purge ----

PurgeOutcome TraceSessionManager::Purge(const std::string& session_id, bool dry_run)
{
    PurgeOutcome out;
    out.dry_run = dry_run;
    auto fail = [&out](const char* kind, std::string message) -> PurgeOutcome {
        out.ok = false;
        out.error = Err(kind, std::move(message));
        return out;
    };

    if (!session_id.empty()) {
        if (!ValidSessionId(session_id)) return fail("bad_arg", "invalid session id");
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (sessions_.count(session_id)) {
                return fail("active_session", "session is running; stop it before purging");
            }
        }
        const std::wstring dir = root_ + L"\\" + WideFromUtf8(session_id);
        if (!DbExists(dir)) return fail("not_found", "no such session");
        out.bytes_freed = DirFileBytes(dir);
        out.blobs_removed = CountBlobFiles(dir);
        if (!dry_run) {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
            if (ec) return fail("internal", "remove session directory: " + ec.message());
        }
        out.session_ids.push_back(session_id);
        out.ok = true;
        out.error = ErrorInfo{};
        return out;
    }

    // Every stopped (or interrupted) session older than its retention period.
    // A running session is never purged.
    const uint64_t now = NowFileTime();
    std::set<std::string> live_ids;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& kv : sessions_) live_ids.insert(kv.first);
    }
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(root_, ec)) {
        std::error_code ec2;
        if (!entry.is_directory(ec2)) continue;
        const std::string name = Utf8FromWide(entry.path().filename().wstring());
        if (!ValidSessionId(name) || live_ids.count(name)) continue;
        const std::wstring dir = entry.path().wstring();
        if (!DbExists(dir)) continue;
        // A 'running' store that is not live here was left by a crashed agent. It
        // was marked interrupted at startup, so it is purgeable like any other.
        const DiskFacts f = ReadDiskFacts(dir, /*count_events=*/false);
        const uint64_t days = ParseU64(f.Get("retention_days"), opts_.limits.default_retention_days);
        const uint64_t written = DbLastWrite(dir);
        constexpr uint64_t kTicksPerDay = 86400ull * 10000000ull;
        if (written == 0 || written + days * kTicksPerDay > now) continue;
        out.session_ids.push_back(name);
        out.bytes_freed += DirFileBytes(dir);
        out.blobs_removed += CountBlobFiles(dir);
        if (!dry_run) {
            std::error_code ec3;
            std::filesystem::remove_all(dir, ec3);
            if (ec3) {
                out.ok = false;
                out.error = Err("internal", "remove " + name + ": " + ec3.message());
                return out;
            }
        }
    }
    out.ok = true;
    out.error = ErrorInfo{};
    return out;
}

// ------------------------------------------------------- read-path resolution ----

bool TraceSessionManager::ResolveSession(const std::string& session_id, std::wstring* dir, ErrorInfo* err) const
{
    if (!ValidSessionId(session_id)) {
        if (err) *err = Err("bad_arg", "invalid session id");
        return false;
    }
    const std::wstring d = root_ + L"\\" + WideFromUtf8(session_id);
    if (!DbExists(d)) {
        if (err) *err = Err("not_found", "no such session");
        return false;
    }
    if (dir) *dir = d;
    return true;
}

// ----------------------------------------------------------- profile library ----

namespace {

bool OpenProfilesDb(const std::wstring& root, sqlite3** db, std::string* err)
{
    const std::string path = Utf8FromWide(root + L"\\profiles.db");
    if (sqlite3_open_v2(path.c_str(), db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        if (err) *err = sqlite3_errmsg(*db);
        sqlite3_close(*db);
        *db = nullptr;
        return false;
    }
    sqlite3_busy_timeout(*db, 5000);
    if (sqlite3_exec(*db, "CREATE TABLE IF NOT EXISTS profiles(name TEXT PRIMARY KEY, json TEXT)", nullptr,
                     nullptr, nullptr) != SQLITE_OK) {
        if (err) *err = sqlite3_errmsg(*db);
        sqlite3_close(*db);
        *db = nullptr;
        return false;
    }
    return true;
}

} // namespace

bool TraceSessionManager::SaveProfile(const TraceProfile& profile, ErrorInfo* err)
{
    std::lock_guard<std::mutex> pl(profiles_mu_);
    std::string e;
    if (FindBuiltinProfile(profile.name)) {
        if (err) *err = Err("builtin", "built-in profile names cannot be replaced");
        return false;
    }
    if (!ValidProfileName(profile.name, &e)) {
        if (err) *err = Err("bad_arg", e);
        return false;
    }
    TraceProfile p = profile;
    p.builtin = false;
    if (!ValidateProfile(&p, &e)) {
        if (err) *err = Err("bad_arg", e);
        return false;
    }
    const std::string json = ProfileToJson(p);
    sqlite3* db = nullptr;
    if (!OpenProfilesDb(root_, &db, &e)) {
        if (err) *err = Err("failed", e);
        return false;
    }
    sqlite3_stmt* st = nullptr;
    bool ok = sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO profiles(name,json) VALUES(?,?)", -1, &st, nullptr) ==
              SQLITE_OK;
    if (ok) {
        sqlite3_bind_text(st, 1, p.name.data(), static_cast<int>(p.name.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, json.data(), static_cast<int>(json.size()), SQLITE_TRANSIENT);
        ok = sqlite3_step(st) == SQLITE_DONE;
    }
    if (!ok) e = sqlite3_errmsg(db);
    sqlite3_finalize(st);
    sqlite3_close(db);
    if (!ok && err) *err = Err("failed", e);
    return ok;
}

bool TraceSessionManager::DeleteProfile(const std::string& name, ErrorInfo* err)
{
    std::lock_guard<std::mutex> pl(profiles_mu_);
    if (FindBuiltinProfile(name)) {
        if (err) *err = Err("builtin", "built-in profiles cannot be deleted");
        return false;
    }
    std::string e;
    sqlite3* db = nullptr;
    if (!OpenProfilesDb(root_, &db, &e)) {
        if (err) *err = Err("failed", e);
        return false;
    }
    sqlite3_stmt* st = nullptr;
    bool ok = sqlite3_prepare_v2(db, "DELETE FROM profiles WHERE name=?", -1, &st, nullptr) == SQLITE_OK;
    int changes = 0;
    if (ok) {
        sqlite3_bind_text(st, 1, name.data(), static_cast<int>(name.size()), SQLITE_TRANSIENT);
        ok = sqlite3_step(st) == SQLITE_DONE;
        changes = sqlite3_changes(db);
    }
    if (!ok) e = sqlite3_errmsg(db);
    sqlite3_finalize(st);
    sqlite3_close(db);
    if (!ok) {
        if (err) *err = Err("failed", e);
        return false;
    }
    if (changes == 0) {
        if (err) *err = Err("not_found", "no such profile");
        return false;
    }
    return true;
}

bool TraceSessionManager::LoadProfile(const std::string& name, TraceProfile* out) const
{
    if (const TraceProfile* b = FindBuiltinProfile(name)) {
        if (out) *out = *b;
        return true;
    }
    std::lock_guard<std::mutex> pl(profiles_mu_);
    std::string e;
    sqlite3* db = nullptr;
    if (!OpenProfilesDb(root_, &db, &e)) return false;
    sqlite3_stmt* st = nullptr;
    bool found = false;
    std::string json;
    if (sqlite3_prepare_v2(db, "SELECT json FROM profiles WHERE name=?", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, name.data(), static_cast<int>(name.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char* j = sqlite3_column_text(st, 0);
            json = j ? reinterpret_cast<const char*>(j) : "";
            found = true;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    if (!found) return false;
    TraceProfile p;
    if (!ParseProfileJson(json, &p, &e)) return false;
    p.name = name;
    p.builtin = false;
    if (out) *out = std::move(p);
    return true;
}

std::vector<TraceProfile> TraceSessionManager::ListProfiles(ErrorInfo* err) const
{
    std::vector<TraceProfile> out;
    std::lock_guard<std::mutex> pl(profiles_mu_);
    std::string e;
    sqlite3* db = nullptr;
    if (!OpenProfilesDb(root_, &db, &e)) {
        if (err) *err = Err("failed", e);
        return out;
    }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT name, json FROM profiles ORDER BY name", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char* n = sqlite3_column_text(st, 0);
            const unsigned char* j = sqlite3_column_text(st, 1);
            TraceProfile p;
            const std::string json = j ? reinterpret_cast<const char*>(j) : "";
            if (ParseProfileJson(json, &p, &e)) {
                p.name = n ? reinterpret_cast<const char*>(n) : "";
                p.builtin = false;
                out.push_back(std::move(p));
            }
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return out;
}

TraceDrainCounters TraceSessionManager::Counters() const
{
    std::lock_guard<std::mutex> lk(mu_);
    return ctr_;
}

bool TraceSessionManager::ReadCaps(PRY_TRACE_STATS_OUT* gs, TraceStatsTail* tail, std::string* err) const
{
    if (tail) *tail = TraceStatsTail{};
    if (!driver_) return false;
    return driver_->StatsEx(0, gs, tail, err);
}

DriverCounters TraceSessionManager::CountersFrom(bool have_stats, const TraceStatsTail& tail) const
{
    DriverCounters c;
    c.payload_dropped = payload_dropped_driver_.load();
    if (have_stats) {
        c.reported = true;
        c.irql_skips = tail.irql_skips;
        c.locked_fallbacks = tail.locked_fallbacks;
        c.informer_partial_mask = tail.informer_partial_mask;
        c.supported_reported = tail.supported_reported;
        c.supported_class_mask = tail.supported_reported ? tail.supported_class_mask : 0;
        c.informers_reported = tail.informers_reported;
        c.active_informer_mask = tail.informers_reported ? tail.active_informer_mask : 0;
        if (tail.dropped_reported) {
            c.dropped_reported = true;
            c.informer_dropped.assign(tail.informer_dropped, tail.informer_dropped + kStatsInformerSlots);
        }
    }
    uint32_t variant = 0;
    std::string err;
    if (driver_ && driver_->NotifyProcVariant(&variant, &err)) {
        c.variant_reported = true;
        c.proc_variant = variant;
    }
    return c;
}

DriverCounters TraceSessionManager::ReadCounters() const
{
    PRY_TRACE_STATS_OUT gs{};
    TraceStatsTail tail;
    std::string err;
    const bool have = ReadCaps(&gs, &tail, &err);
    return CountersFrom(have, tail);
}

void TraceSessionManager::RefreshSnapshot()
{
    // drain_mu_ held. Only while a session is live: an idle agent does not poll the driver.
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (sessions_.empty()) return;
    }
    const auto now = std::chrono::steady_clock::now();
    if (last_counters_at_ != std::chrono::steady_clock::time_point{} &&
        now - last_counters_at_ < std::chrono::seconds(1)) {
        return;
    }
    last_counters_at_ = now;
    DriverCounters c = ReadCounters();
    std::lock_guard<std::mutex> lk(mu_);
    last_counters_ = std::move(c);
}

std::vector<std::string> TraceSessionManager::EffectiveClasses(const std::string& session_id,
                                                               const std::vector<std::string>& recorded) const
{
    bool sys_live = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = sessions_.find(session_id);
        if (it == sessions_.end()) return recorded;   // not live: the START record stands
        sys_live = it->second->syscall.requested && it->second->syscall.state == "armed";
    }
    PRY_TRACE_STATS_OUT gs{};
    TraceStatsTail tail;
    std::string err;
    if (!ReadCaps(&gs, &tail, &err) || !tail.informers_reported) return recorded;
    return FilterByActive(recorded, tail.active_informer_mask, sys_live);
}

// ------------------------------------------------------------ drain pass ----

bool TraceSessionManager::DrainOnce()
{
    std::lock_guard<std::mutex> dl(drain_mu_);
    RefreshSnapshot();
    RefreshSyscallSnapshot();
    RetryPendingDisarm();
    {
        std::lock_guard<std::mutex> lk(mu_);
        bool any = false;
        for (const auto& kv : sessions_) {
            if (kv.second->phase == Phase::kRunning || kv.second->phase == Phase::kStopping) {
                any = true;
                break;
            }
        }
        if (!any) return false;
    }

    // M5: payload bytes are read before the events of this pass. A payload is appended to the
    // driver ring before its event is emitted, so the event of a payload read here is matched in
    // this pass or the next. The links run at the end of the pass.
    std::vector<PayloadLink> links;
    DrainPayloads(&links);

    DriverReadBatch batch;
    std::string err;
    if (!driver_->Read(0, &batch, &err)) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            ++ctr_.read_failures;
        }
        ExecutePayloadLinks(&links);
        return false;
    }

    std::vector<DecodedEvent> recs;
    ParseStats ps;
    ParseTraceRecords(batch.records.data(), batch.records.size(), batch.hdr.Count, &recs, &ps);

    std::vector<FinalizeJob> finalize;
    std::vector<uint32_t> cap_slots;
    std::vector<EnrichJob> enrich;
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++ctr_.batches;
        ctr_.records += recs.size();
        ctr_.parse_malformed += ps.malformed + ps.bad_seq;
        ctr_.parse_truncated += ps.truncated_strings + ps.odd_strings;
        if (batch.hdr.LastSeq > last_seq_seen_) last_seq_seen_ = batch.hdr.LastSeq;

        for (const auto& r : recs) RouteRecord(r, &finalize, &cap_slots, &enrich, &links);

        // Stopping sessions whose boundary the pass has reached, or whose lease
        // expiry record arrived, are finalised now.
        const auto now = Clock::now();
        for (auto& kv : sessions_) {
            LiveSession& s = *kv.second;
            if (s.phase != Phase::kStopping) continue;
            bool done = s.lease_expired_seen;
            if (!done && s.boundary != 0 && last_seq_seen_ + 1 >= s.boundary) done = true;
            if (!done && s.boundary != 0 && batch.hdr.Count == 0 && now - s.boundary_at >= std::chrono::seconds(1)) {
                done = true;   // ring empty long after the stop: the tail was lost or never existed
            }
            if (!done) continue;
            FinalizeJob job;
            job.session = kv.second;
            job.store = std::move(s.store);
            job.reason = s.stop_reason.empty() ? std::string("user") : s.stop_reason;
            s.phase = Phase::kFinalizing;
            finalize.push_back(std::move(job));
        }

        // A store that reached its cap refuses further events. Stop its driver slot.
        for (const auto& kv : sessions_) {
            const LiveSession& s = *kv.second;
            if (s.phase == Phase::kRunning && s.store && s.store->Stats().state == StoreState::kCapped) {
                cap_slots.push_back(s.slot);
            }
        }

        for (auto& e : enrich) {
            if (enrich_q_.size() >= opts_.enrich_queue_cap) {
                ++ctr_.enrich_dropped;
                continue;
            }
            enrich_q_.push_back(std::move(e));
        }
    }
    if (!enrich.empty()) enrich_cv_.notify_all();
    ExecutePayloadLinks(&links);

    // M7: a syscall session whose lease lapsed was disarmed by the driver itself. Release the trigger
    // and keep the last counts (the driver's counters may already be gone).
    std::vector<SessionPtr> lapsed;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& kv : sessions_) {
            const LiveSession& ls = *kv.second;
            if (ls.lease_expired_seen && ls.syscall.requested && ls.syscall.state == "armed") lapsed.push_back(kv.second);
        }
    }
    for (const auto& sp : lapsed) ReleaseSyscall(*sp, "lease_expired");

    std::sort(cap_slots.begin(), cap_slots.end());
    cap_slots.erase(std::unique(cap_slots.begin(), cap_slots.end()), cap_slots.end());
    for (uint32_t slot : cap_slots) CapStop(slot);
    for (auto& job : finalize) FinalizeSession(std::move(job));

    return !recs.empty() || batch.hdr.Count > 0;
}

bool TraceSessionManager::SelfFiltered(uint32_t pid, uint64_t create_time) const
{
    // Called under mu_. Only the agent's own processes match. A child of an agent process is
    // not agent-owned, whatever its parent is: it is traced like any other process.
    if (pid == 0) return false;
    const auto it = self_procs_.find(pid);
    if (it == self_procs_.end()) return false;
    return it->second == 0 || create_time == 0 || it->second == create_time;
}

void TraceSessionManager::RefreshSyscallSnapshot()
{
    if (!syscall_ || !syscall_->Armed()) return;
    const auto now = Clock::now();
    if (now - last_syscall_poll_ < std::chrono::seconds(1)) return;
    last_syscall_poll_ = now;
    std::vector<SyscallCounterRow> rows;
    SyscallStatsReply stats;
    std::string err;
    if (!syscall_->Snapshot(&rows, &stats, &err)) return;
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& kv : sessions_) {
        LiveSession& ls = *kv.second;
        if (!ls.syscall.requested || ls.syscall.state != "armed") continue;
        ls.syscall.counts = std::move(rows);
        ls.syscall.stats = stats;
        ls.syscall.stats_valid = true;
        return;
    }
}

void TraceSessionManager::RetryPendingDisarm()
{
    if (!syscall_ || !syscall_->Armed() || syscall_->PendingRefuse() == SyscallRefuse::kNone) return;
    const auto now = std::chrono::steady_clock::now();
    if (last_disarm_retry_ != std::chrono::steady_clock::time_point{} &&
        now - last_disarm_retry_ < std::chrono::seconds(1)) {
        return;
    }
    last_disarm_retry_ = now;
    {
        // A live syscall session owns the arm: its own Stop releases it.
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& kv : sessions_) {
            if (kv.second->syscall.requested && kv.second->syscall.state == "armed") return;
        }
    }
    syscall_->Disarm("");   // success releases the trigger; a refusal keeps the typed reason
}

void TraceSessionManager::CaptureSyscall(LiveSession& s)
{
    if (!syscall_) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!s.syscall.requested || s.syscall.state != "armed") return;
    }
    std::vector<SyscallCounterRow> rows;
    SyscallStatsReply stats;
    std::string err;
    if (!syscall_->Snapshot(&rows, &stats, &err)) return;
    std::lock_guard<std::mutex> lk(mu_);
    s.syscall.counts = std::move(rows);
    s.syscall.stats = stats;
    s.syscall.stats_valid = true;
}

void TraceSessionManager::ReleaseSyscall(LiveSession& s, const std::string& state)
{
    if (!syscall_) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!s.syscall.requested || s.syscall.state != "armed") return;
    }
    // The owner's driver STOP has returned, so the driver no longer holds the arm for it. A refused restore keeps the
    // arm and the trigger (the source does that): the session's state is the typed refusal, and the drain pass
    // retries the restore.
    const SyscallDisarmOutcome d = syscall_->Disarm(s.id);
    std::lock_guard<std::mutex> lk(mu_);
    s.syscall.state = d.ok ? state : SyscallRefuseKind(d.refuse == SyscallRefuse::kNone ? SyscallRefuse::kDisarmRefused
                                                                                         : d.refuse);
}

void TraceSessionManager::WriteSyscallCounts(Store& st, const LiveSession& s)
{
    std::vector<SyscallCounterRow> rows;
    std::string state;
    std::string preset;
    std::string unnamed;
    uint64_t stored = 0, toctou = 0, kmode = 0, ring = 0;
    uint32_t store_rules = 0, count_only_rules = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        rows = s.syscall.counts;
        state = s.syscall.state;
        preset = s.syscall.preset;
        unnamed = s.syscall.unnamed;
        stored = s.syscall.stored;
        toctou = s.syscall.toctou;
        if (s.syscall.stats_valid) {
            kmode = s.syscall.stats.kmode_dropped;
            ring = s.syscall.stats.ring_dropped;
        }
        store_rules = s.syscall.store_rules;
        count_only_rules = s.syscall.count_only_rules;
    }
    // A count belongs to a process identity (pid, create time). The process row is upserted with an
    // empty reason, so an existing row keeps its reason and a new one stays unlabelled.
    std::map<std::pair<uint32_t, uint64_t>, int64_t> proc_ids;
    uint64_t total = 0;
    for (const SyscallCounterRow& row : rows) {
        const auto key = std::make_pair(row.pid, row.create_time);
        auto it = proc_ids.find(key);
        if (it == proc_ids.end()) {
            ProcessRow pr;
            pr.pid = row.pid;
            pr.create_time = row.create_time;
            it = proc_ids.emplace(key, st.UpsertProcess(pr)).first;
        }
        if (it->second == 0) continue;
        st.SetSyscallCount(it->second, row.ssn, SyscallNameFor(row.ssn), row.count);
        total += row.count;
    }
    st.SetMeta("syscall_state", state);
    st.SetMeta("syscall_refuse_reason", (state == "stuck" || state == "disarm_refused") ? state : std::string());
    st.SetMeta("syscall_preset", preset);
    st.SetMeta("syscall_unnamed_ssns", unnamed);
    st.SetMeta("syscall_store_rules", std::to_string(store_rules));
    st.SetMeta("syscall_count_only_rules", std::to_string(count_only_rules));
    st.SetMeta("syscall_events_stored", std::to_string(stored));
    st.SetMeta("syscall_toctou", std::to_string(toctou));
    st.SetMeta("syscall_counted_total", std::to_string(total));
    st.SetMeta("syscall_kmode_dropped", std::to_string(kmode));
    st.SetMeta("syscall_ring_dropped", std::to_string(ring));
}

bool TraceSessionManager::UnderRoot(const std::wstring& dos_path) const
{
    return StartsWithCIW(dos_path, root_) &&
           (dos_path.size() == root_.size() || dos_path[root_.size()] == L'\\');
}

void TraceSessionManager::RouteRecord(const DecodedEvent& ev, std::vector<FinalizeJob>* finalize,
                                      std::vector<uint32_t>* cap_slots, std::vector<EnrichJob>* enrich,
                                      std::vector<PayloadLink>* links)
{
    (void)finalize;
    (void)cap_slots;
    if (ev.seq > last_seq_seen_) last_seq_seen_ = ev.seq;

    // Gap records are global: every live session whose records could have been
    // among the lost ones records the gap.
    if (ev.gap.present) {
        ++ctr_.gap_records;
        if (ev.gap.last_lost_seq > last_seq_seen_) last_seq_seen_ = ev.gap.last_lost_seq;
        for (const auto& kv : sessions_) {
            LiveSession& s = *kv.second;
            if (!s.store || (s.phase != Phase::kRunning && s.phase != Phase::kStopping)) continue;
            if (ev.gap.last_lost_seq < s.start_seq) continue;
            s.store->AddGap(ev.gap.first_lost_seq, ev.gap.last_lost_seq, ev.gap.dropped_records);
        }
        return;
    }

    if (ev.session == 0 || ev.session > kMaxDriverSlots) {
        ++ctr_.unrouted;
        return;
    }
    const SessionPtr session = by_slot_[ev.session];
    if (!session || !session->store || (session->phase != Phase::kRunning && session->phase != Phase::kStopping)) {
        ++ctr_.unrouted;
        return;
    }
    LiveSession& s = *session;
    if (ev.seq < s.start_seq) {
        ++ctr_.stale;             // emitted before this session started (a reused slot)
        return;
    }

    // Process-table effects are decoded by the class decoder; the router applies them
    // with the session state (reason, known pids, self filter).
    const bool is_create = ev.proc.kind == ProcUpdate::Kind::kCreate;
    const bool is_adopted = ev.proc.kind == ProcUpdate::Kind::kAdopted;
    const bool is_exit = ev.proc.kind == ProcUpdate::Kind::kExit;
    // A new process running one of the agent's own images is agent-owned, by identity (pid and
    // create time from the record). Its children are not learned: they are ordinary processes.
    if ((is_create || is_adopted) && ev.pid != 0 && IsAgentImageLeaf(LowerW(LeafW(ev.path_w)))) {
        self_procs_[ev.pid] = ev.proc_create_time;
    }
    // Agent-owned activity is dropped for every driver class except META: the agent's own
    // process and the pry images, by identity. Their exit forgets them.
    if (ev.cls != PRY_TRC_META && SelfFiltered(ev.pid, ev.proc_create_time)) {
        if (is_exit) self_procs_.erase(ev.pid);
        ++ctr_.self_filtered;
        return;
    }
    // Events about the trace root itself (our own store writes) are not traced.
    if (ev.skip_under_root && UnderRoot(ev.path_w)) {
        ++ctr_.path_filtered;
        return;
    }

    EventRow e;
    e.seq = ev.seq;
    e.time_100ns = static_cast<int64_t>(ev.time_100ns);
    e.proc = ProcKey{ev.pid, ev.proc_create_time};
    e.tid = ev.tid;
    e.cls = static_cast<TraceClass>(ev.cls);
    e.op = ev.op;
    e.status = ev.status;
    e.flags = ev.flags;
    e.path = ev.path;
    e.path2 = ev.path2;
    e.detail_json = ev.detail_json;
    e.preview = ev.preview;
    e.payload_len = ev.payload.len;
    if (ev.payload.wanted) e.payload_sha = ev.payload.sha256;

    if (is_create) {
        const bool parent_known = s.known_pids.count(ev.proc.row.parent_pid) != 0;
        ProcessRow pr = ev.proc.row;
        pr.reason = parent_known ? "child" : "root";
        pr.start_seq = ev.seq;
        s.store->UpsertProcess(pr);
        if (s.known_pids.size() < kKnownPidCap) s.known_pids.insert(ev.pid);
        e.detail_json = JsonWithField(ev.detail_json, "parent_known", parent_known ? "true" : "false");
        s.store->Enqueue(e);
        ++ctr_.routed;
        if (enrich && ev.pid != 0) {
            EnrichJob job;
            job.store = s.store;
            job.pid = ev.pid;
            job.create_time = ev.proc_create_time;
            job.image = ev.path_w;
            job.reason = pr.reason;
            job.parent_pid = pr.parent_pid;
            job.parent_create_time = pr.parent_create_time;
            enrich->push_back(std::move(job));
        }
        return;
    }

    if (is_exit) {
        s.store->SetProcessExit(ev.pid, ev.proc_create_time, ev.seq, ev.proc.exit_status);
        s.known_pids.erase(ev.pid);
        s.store->Enqueue(e);
        ++ctr_.routed;
        return;
    }

    if (is_adopted) {
        ProcessRow pr = ev.proc.row;
        pr.reason = "adopted";
        pr.start_seq = ev.seq;
        s.store->UpsertProcess(pr);
        if (s.known_pids.size() < kKnownPidCap) s.known_pids.insert(ev.pid);
    }

    if (ev.cls == PRY_TRC_META && ev.op == PRY_TRACE_OP_META_LEASE_EXPIRED) {
        s.lease_expired_seen = true;
        s.stop_reason = "lease_expired";
        ++ctr_.lease_expired;
        if (s.phase == Phase::kRunning) s.phase = Phase::kStopping;
    }

    if (ev.unknown) {
        ++s.unknown_records;
        if (ev.malformed) {
            ++ctr_.malformed_payloads;
        } else {
            ++ctr_.unknown_records;
        }
    }
    if (ev.cls == PRY_TRC_SYSCALL) {
        ++s.syscall.stored;
        if (ev.flags & kRecSyscallToctou) ++s.syscall.toctou;
    }
    s.store->Enqueue(e);
    ++ctr_.routed;
    if (ev.payload.wanted && ev.payload.id != 0) NoteEventPayload(s, ev, links);
}

void TraceSessionManager::NoteEventPayload(const LiveSession& s, const DecodedEvent& ev,
                                           std::vector<PayloadLink>* links)
{
    // mu_ held. The event is already queued in its store, so a link queued later follows it.
    const uint64_t id = ev.payload.id;
    const auto it = payload_bytes_.find(id);
    if (it != payload_bytes_.end()) {
        PayloadLink link;
        link.store = s.store;
        link.dir = s.dir;
        link.seq = ev.seq;
        link.payload_id = id;
        link.path = ev.path;
        link.offset = ev.payload.offset;
        link.bytes = std::move(it->second.bytes);
        payload_bytes_held_ -= link.bytes.size();
        payload_bytes_.erase(it);
        links->push_back(std::move(link));
        return;
    }
    if (payload_events_.size() >= kMaxWaitingEvents) {
        ++ctr_.payload_evicted;
        return;
    }
    WaitingEvent w;
    w.store = s.store;
    w.dir = s.dir;
    w.seq = ev.seq;
    w.path = ev.path;
    w.offset = ev.payload.offset;
    w.pass = drain_pass_;
    payload_events_[id] = std::move(w);
}

void TraceSessionManager::DrainPayloads(std::vector<PayloadLink>* links)
{
    // drain_mu_ held. Reads PAYLOAD_READ only while a slot is configured for capture (its ring
    // may hold bytes), or while bytes are still waiting for their event. A FILE session without
    // capture never touches the payload ring. slot_capture_ is guarded by drain_mu_.
    {
        std::lock_guard<std::mutex> lk(mu_);
        ++drain_pass_;
        bool any_capture = false;
        for (uint32_t slot = 1; slot <= kMaxDriverSlots; ++slot) {
            if (slot_capture_[slot] != 0) any_capture = true;
        }
        if (!any_capture && payload_events_.empty() && payload_bytes_.empty()) return;
    }

    DriverPayloadBatch pb;
    std::string perr;
    if (!driver_->ReadPayloads(0, &pb, &perr)) {
        // A driver without the ring reports "unavailable" on every pass; that is not a failure.
        if (perr.rfind("unavailable", 0) != 0) {
            std::lock_guard<std::mutex> lk(mu_);
            ++ctr_.payload_errors;
        }
    } else {
        payload_dropped_driver_.store(pb.hdr.DroppedPayloads);
        const std::vector<uint8_t>& raw = pb.records;
        size_t off = 0;
        uint32_t count = 0;
        while (off + sizeof(PRY_TRACE_PAYLOAD_REC) <= raw.size() && count < pb.hdr.Count) {
            uint32_t size = 0, length = 0, pid = 0, flags = 0;
            uint64_t id = 0, rec_offset = 0;
            std::memcpy(&size, raw.data() + off, 4);
            std::memcpy(&length, raw.data() + off + 4, 4);
            std::memcpy(&id, raw.data() + off + 8, 8);
            std::memcpy(&pid, raw.data() + off + 16, 4);
            std::memcpy(&flags, raw.data() + off + 20, 4);
            std::memcpy(&rec_offset, raw.data() + off + 24, 8);
            if (size < sizeof(PRY_TRACE_PAYLOAD_REC) || size > raw.size() - off ||
                length > size - sizeof(PRY_TRACE_PAYLOAD_REC)) {
                break;     // damaged framing: nothing after it can be trusted
            }
            ++count;
            const size_t adv = size;
            if (flags & PRY_TRACE_PAYLOAD_F_FILLER) {
                off += adv;
                continue;
            }
            std::vector<uint8_t> bytes(raw.begin() + static_cast<std::ptrdiff_t>(off + sizeof(PRY_TRACE_PAYLOAD_REC)),
                                       raw.begin() + static_cast<std::ptrdiff_t>(off + sizeof(PRY_TRACE_PAYLOAD_REC) +
                                                                                 length));
            off += adv;
            (void)pid;
            (void)rec_offset;

            std::lock_guard<std::mutex> lk(mu_);
            ++ctr_.payload_records;
            const auto ev = payload_events_.find(id);
            if (ev != payload_events_.end()) {
                PayloadLink link;
                link.store = ev->second.store;
                link.dir = ev->second.dir;
                link.seq = ev->second.seq;
                link.payload_id = id;
                link.path = ev->second.path;
                link.offset = ev->second.offset;
                link.bytes = std::move(bytes);
                payload_events_.erase(ev);
                links->push_back(std::move(link));
            } else if (payload_bytes_.size() >= kMaxWaitingEvents ||
                       payload_bytes_held_ + bytes.size() > kMaxWaitingBytes) {
                ++ctr_.payload_evicted;
            } else {
                payload_bytes_held_ += bytes.size();
                WaitingBytes w;
                w.bytes = std::move(bytes);
                w.pass = drain_pass_;
                payload_bytes_[id] = std::move(w);
            }
        }
    }

    // Age out what never met its partner (the event was dropped, or the session ended first).
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = payload_events_.begin(); it != payload_events_.end();) {
        if (drain_pass_ - it->second.pass > kPayloadWaitPasses) {
            ++ctr_.payload_unlinked;
            it = payload_events_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = payload_bytes_.begin(); it != payload_bytes_.end();) {
        if (drain_pass_ - it->second.pass > kPayloadWaitPasses) {
            payload_bytes_held_ -= it->second.bytes.size();
            ++ctr_.payload_unlinked;
            it = payload_bytes_.erase(it);
        } else {
            ++it;
        }
    }
}

void TraceSessionManager::ExecutePayloadLinks(std::vector<PayloadLink>* links)
{
    // drain_mu_ held, mu_ not held: file I/O and store calls stay outside the table lock.
    for (auto& link : *links) {
        if (!link.store) {
            std::lock_guard<std::mutex> lk(mu_);
            ++ctr_.payload_unlinked;
            continue;
        }
        const std::string sha = PayloadSha256Hex(link.bytes.data(), link.bytes.size());
        bool created = false;
        std::string werr;
        if (!WriteBlob(link.dir, sha, link.bytes.data(), link.bytes.size(), &created, &werr)) {
            std::lock_guard<std::mutex> lk(mu_);
            ++ctr_.payload_errors;
            continue;
        }
        const bool queued = link.store->LinkPayload(link.seq, link.payload_id, link.path, link.offset,
                                                    link.bytes.size(), sha);
        std::lock_guard<std::mutex> lk(mu_);
        if (!queued) {
            ++ctr_.payload_unlinked;
        } else {
            ++ctr_.payload_linked;
            if (created) {
                ++ctr_.payload_blobs;
            } else {
                ++ctr_.payload_dedupe;
            }
        }
    }
    links->clear();
}

void TraceSessionManager::FinalizeSession(FinalizeJob job)
{
    LiveSession& s = *job.session;
    // The counters a stopped session keeps: taken before its STOP when the manager stopped it,
    // else the latest periodic snapshot (lease expiry, shutdown without a STOP read).
    DriverCounters counters;
    {
        std::lock_guard<std::mutex> lk(mu_);
        counters = s.at_stop_set ? s.at_stop : last_counters_;
    }
    if (job.store) {
        Store& st = *job.store;
        if (st.Stats().state == StoreState::kRunning) st.MarkState(StoreState::kStopped, job.reason);
        st.SetMeta("stopped_100ns", NowText());
        st.SetMeta("unknown_records", std::to_string(s.unknown_records));
        WriteCounterMeta(st, counters);
        if (s.syscall.requested) WriteSyscallCounts(st, s);
        std::string err;
        st.Close(&err);
        const StoreStats after = st.Stats();
        const DiskFacts f = ReadDiskFacts(s.dir, /*count_events=*/false);
        std::lock_guard<std::mutex> lk(mu_);
        s.events_stored = after.events_stored;
        s.bytes_stored = after.db_bytes;
        s.dropped = f.gap_records;
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        s.store.reset();
        s.phase = Phase::kFinalized;
        if (by_slot_[s.slot] == job.session) by_slot_[s.slot] = nullptr;
        sessions_.erase(s.id);
    }
    finalize_cv_.notify_all();
}

void TraceSessionManager::CapStop(uint32_t slot)
{
    // M7: a syscall session's counters are read before its slot stops; the hook is restored after.
    SessionPtr sp;
    {
        std::lock_guard<std::mutex> lk(mu_);
        sp = by_slot_[slot];
    }
    if (sp) CaptureSyscall(*sp);
    // Counters before the STOP detaches the informers (see Stop).
    const DriverCounters pre = ReadCounters();
    PRY_TRACE_STOP_OUT out{};
    std::string err;
    if (!driver_->Stop(slot, PRY_TRACE_STOP_F_KEEP, &out, &err)) return;   // retried on the next pass
    if (sp) ReleaseSyscall(*sp, "stopped");
    PRY_TRACE_STATS_OUT st{};
    uint64_t boundary = 0;
    if (driver_->Stats(0, &st, &err)) boundary = st.NextSeq;
    std::lock_guard<std::mutex> lk(mu_);
    const SessionPtr s = by_slot_[slot];
    if (!s || s->phase != Phase::kRunning) return;
    s->at_stop = pre;
    s->at_stop_set = true;
    s->phase = Phase::kStopping;
    s->stop_reason = "cap";
    s->boundary = boundary ? boundary : last_seq_seen_ + 1;
    s->boundary_at = Clock::now();
    s->tracked_at_stop = out.TrackedAtStop;
    ++ctr_.cap_stops;
}

// ---------------------------------------------------------------- threads ----

void TraceSessionManager::RunDrainThread()
{
    while (!stop_.load()) {
        if (DrainOnce()) {
            idle_ms_ = 5;
            continue;
        }
        std::unique_lock<std::mutex> lk(mu_);
        wake_cv_.wait_for(lk, std::chrono::milliseconds(idle_ms_), [&] { return stop_.load(); });
        idle_ms_ = std::min<uint32_t>(idle_ms_ * 2, 50);
    }
}

void TraceSessionManager::RunEnrichThread()
{
    for (;;) {
        EnrichJob job;
        {
            std::unique_lock<std::mutex> lk(mu_);
            enrich_cv_.wait(lk, [&] { return stop_.load() || !enrich_q_.empty(); });
            if (enrich_q_.empty()) return;          // stop requested and nothing left
            job = std::move(enrich_q_.front());
            enrich_q_.pop_front();
        }
        ProcessRow pr;
        pr.pid = job.pid;
        pr.create_time = job.create_time;
        pr.parent_pid = job.parent_pid;
        pr.parent_create_time = job.parent_create_time;
        pr.reason = job.reason;                     // UpsertProcess overwrites reason; re-send the same one
        std::string hash_err;
        if (!job.image.empty()) {
            std::string sha;
            if (Sha256File(job.image, opts_.enrich_max_file_bytes, &sha, &hash_err)) pr.image_sha256 = sha;
        }
        const ProcessIdentity id = QueryProcessIdentity(job.pid);
        if (id.ok) pr.user_sid = id.user_sid;
        pr.integrity = id.integrity_rid;
        if (job.store && (!pr.image_sha256.empty() || !pr.user_sid.empty() || pr.integrity)) {
            job.store->UpsertProcess(pr);
        }
        std::lock_guard<std::mutex> lk(mu_);
        ++ctr_.enrich_done;
    }
}

void TraceSessionManager::RunJanitorThread()
{
    for (;;) {
        std::error_code ec;
        std::filesystem::create_directories(root_, ec);
        Store::Purge(root_, opts_.limits.default_retention_days);
        std::unique_lock<std::mutex> lk(mu_);
        wake_cv_.wait_for(lk, std::chrono::seconds(opts_.janitor_period_s), [&] { return stop_.load(); });
        if (stop_.load()) return;
    }
}

void TraceSessionManager::RecoverStoresOnStart()
{
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(root_, ec)) {
        std::error_code ec2;
        if (!entry.is_directory(ec2)) continue;
        const std::wstring dir = entry.path().wstring();
        if (!DbExists(dir)) continue;
        std::string name = Utf8FromWide(entry.path().filename().wstring());
        const DiskFacts f = ReadDiskFacts(dir, /*count_events=*/false);
        if (!f.readable || f.Get("state") != "running") continue;
        StoreOptions so;
        so.session_id = name;
        so.system_only_acl = opts_.system_only_acl;
        std::string err;
        std::unique_ptr<Store> st = Store::Open(dir, so, &err);   // marks the store interrupted
        if (st) {
            st->Close(nullptr);
            ++ctr_.recovered_on_start;
        }
    }
}

void TraceSessionManager::ScanProcessTable()
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    std::vector<std::tuple<uint32_t, uint32_t, std::wstring>> rows;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            rows.emplace_back(static_cast<uint32_t>(pe.th32ProcessID), static_cast<uint32_t>(pe.th32ParentProcessID),
                              std::wstring(pe.szExeFile));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    // The pry images that are already running are agent-owned, by identity. Their children are
    // not: a process started by an agent process is an ordinary process and is traced.
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [pid, ppid, exe] : rows) {
        (void)ppid;
        if (!IsAgentImageLeaf(LowerW(exe))) continue;
        if (self_procs_.count(pid) == 0) self_procs_[pid] = ProcessCreateTime(pid);
    }
}

} // namespace pry::trace
