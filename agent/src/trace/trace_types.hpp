// agent/src/trace/trace_types.hpp — proc_trace target-side data model (M2a).
//
// Plain structs shared by the store (writer), the query engine (reader) and
// the M2b gRPC adapter. No protobuf, no SQLite, no Windows headers here.
// Wire semantics: docs/plans/2026-12-01-proc-trace-contracts.md section 3.
// Storage layout: section 4 (trace_store.hpp).

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pry::trace {

// Record class. Values mirror PRY_TRC_* in comm/abi/trace.h.
enum class TraceClass : uint16_t {
    kNone = 0,
    kProc = 1,
    kThread = 2,
    kImage = 3,
    kFile = 4,
    kReg = 5,
    kHandle = 6,
    kObject = 7,
    kSyscall = 8,
    kMeta = 9,
};

// Record flags. Mirror PRY_TRACE_RF_* in comm/abi/trace.h.
constexpr uint32_t kRecTruncated = 0x1;
constexpr uint32_t kRecRemote = 0x2;
constexpr uint32_t kRecPre = 0x4;
constexpr uint32_t kRecPost = 0x8;
constexpr uint32_t kRecInferred = 0x10;
// Agent-side bit, never sent by the driver: the record was stored by the
// fallback path (no class decoder, unknown op, or malformed payload). Its
// detail_json carries the payload as a hex preview.
constexpr uint32_t kRecUnknown = 0x40000000u;
// Agent-side FILE bits (M5), set by dec/dec_file.cpp from the set_information info class:
// 0x100 = disposition change (FileDispositionInformation, ...Ex), 0x200 = rename.
constexpr uint32_t kRecFileDispose = 0x100u;
constexpr uint32_t kRecFileRename = 0x200u;
// Agent-side HANDLE bit (M6), set by dec/dec_handle.cpp when the payload carries
// PRY_TRACE_HANDLE_F_ACCESS_SUSPICIOUS (a cross-process handle with injection-grade access).
// Profile rules test it with flags_any.
constexpr uint32_t kRecAccessSuspicious = 0x400u;
// Agent-side SYSCALL bit (M7), set by dec/dec_syscall.cpp when the driver's record carries
// SYSCALL_FLAG_TOCTOU_OR_UNRESOLVED: a handle, buffer or name could not be resolved at decode
// time (or changed before it was read). The row's args are still exact; the resolved fields are not.
constexpr uint32_t kRecSyscallToctou = 0x800u;
// Agent-side SYSCALL bit (ABI 19 round 3), set when the TOCTOU TLV's reason is PRY_SYS_TR_PARTIAL_NAME: the file
// name is relative to the open's root (FileObject->FileName), not a full path. detail_json carries the hint.
constexpr uint32_t kRecSyscallPartialName = 0x1000u;

// Process identity is (pid, FILETIME create time); pid alone is reused.
struct ProcKey {
    uint32_t pid = 0;
    uint64_t create_time = 0;

    bool operator==(const ProcKey& o) const { return pid == o.pid && create_time == o.create_time; }
    bool operator!=(const ProcKey& o) const { return !(*this == o); }
};

// One event as handed to Store::Enqueue. `proc` is resolved to a processes.proc_id
// by the store (an unknown process gets a 'stub' processes row).
struct EventRow {
    uint64_t seq = 0;
    int64_t time_100ns = 0;          // FILETIME units (events.ts)
    ProcKey proc;
    uint32_t tid = 0;
    TraceClass cls = TraceClass::kNone;
    uint16_t op = 0;
    int32_t status = 0;              // NTSTATUS; 0 when not meaningful
    uint32_t flags = 0;              // kRec* bits
    std::string path;                // UTF-8; callers normalise NT paths first (path_norm.hpp)
    std::string path2;
    std::string detail_json;
    std::string payload_sha;         // lowercase hex sha256, "" if none
    uint64_t payload_len = 0;
    std::vector<uint8_t> preview;
    std::vector<uint8_t> stack;
};

// One processes table row. `parent` is resolved to parent_proc_id by the store;
// an unseen parent gets a 'stub' row so the parent pid is never lost.
struct ProcessRow {
    uint32_t pid = 0;
    uint64_t create_time = 0;
    uint32_t parent_pid = 0;
    uint64_t parent_create_time = 0;
    std::string image;
    std::string cmdline;
    uint64_t start_seq = 0;
    uint64_t exit_seq = 0;           // 0 while running
    int32_t exit_status = 0;
    uint32_t integrity = 0;          // integrity RID
    std::string user_sid;
    std::string image_sha256;
    std::string reason;              // root | child | adopted | stub | unknown
};

// A range of records known to be lost (gaps table row).
struct GapRow {
    uint64_t from_seq = 0;
    uint64_t to_seq = 0;
    uint64_t records = 0;
};

// Filter over stored events. Mirrors TraceFilter. Empty list = no constraint.
struct TraceFilter {
    std::vector<std::string> classes;       // class names (proc, file, ...)
    std::vector<std::string> ops;           // op names, resolved per class
    std::vector<std::string> path_globs;    // '*' and '?' only, ASCII case-insensitive.
                                            // Containing '\' => full-path match, else leaf-name match.
    std::vector<std::string> path_excludes; // same glob semantics; matching rows are removed
    std::vector<uint32_t> pids;
    std::vector<uint32_t> tids;
    std::vector<std::string> results;       // success | failure | NTSTATUS name or 0xHEX
    uint64_t from_seq = 0;                  // inclusive
    uint64_t to_seq = 0;                    // inclusive; 0 = unbounded
    int64_t from_time = 0;                  // inclusive, 100ns units; 0 = unbounded
    int64_t to_time = 0;                    // inclusive; 0 = unbounded
    std::string text;                       // substring (or glob if text_is_glob) over
                                            // path, path2, detail_json, image, cmdline
    bool text_is_glob = false;
};

enum class RuleAction : uint8_t {
    kInclude = 0,
    kExclude = 1,
    kCollapse = 2,
};

// One profile rule. Rules are tried in order; the first whose conditions all match
// decides the action. No match = include.
struct ProfileRule {
    RuleAction action = RuleAction::kInclude;
    std::string cls;                        // "" = any class
    std::vector<std::string> ops;           // "" = any op of the class
    std::string path_glob;                  // "" = any path (same glob rules as TraceFilter)
    std::string result;                     // "" | success | failure | NTSTATUS name
    uint32_t flags_any = 0;                 // extension: 0 = no condition, else (flags & mask) != 0
    std::string reason;                     // suppressed-counter key for exclude/collapse
};

struct TraceProfile {
    std::string name;
    bool builtin = false;
    std::vector<ProfileRule> rules;
    uint32_t collapse_window_ms = 0;        // 0 = 1000 ms when a collapse rule exists
    std::vector<std::string> dedupe_keys;   // collapse key; empty = proc,cls,op,path,status
};

// One output row. For collapsed rows `repeat` > 1, `time_100ns` is the first member,
// `last_time_100ns` the last member and `last_seq` the last member's seq (cursor basis).
struct TraceRow {
    uint64_t id = 0;                        // = seq of the first member
    int64_t time_100ns = 0;
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint64_t proc_create_time = 0;
    std::string cls;
    std::string op;
    int32_t status = 0;
    std::string result;                     // SUCCESS or symbolic NTSTATUS (or 0xHEX)
    std::string path;
    std::string path2;
    std::string detail_json;
    uint32_t flags = 0;
    uint32_t repeat = 1;
    int64_t last_time_100ns = 0;
    uint64_t last_seq = 0;
    bool has_payload = false;
    uint64_t payload_len = 0;
    std::vector<uint8_t> preview;
    std::vector<std::string> stack;         // reserved (M4)
};

struct CountItem {
    std::string key;
    uint64_t count = 0;
};

struct ErrorInfo {
    std::string kind;                       // bad_arg | not_found | failed
    std::string message;
};

// Query: profile-filtered, paged event listing. Mirrors TraceQueryRequest.
struct QueryRequest {
    TraceFilter filter;
    std::string profile = "overview";       // builtin or custom profile name
    std::optional<TraceProfile> inline_profile;     // when set, `profile` is ignored
    std::vector<std::string> fields;        // projection; empty = compact default; {"all"} = everything
    std::string cursor;                     // opaque; from a previous next_cursor
    uint32_t limit = 50;                    // clamped to [1, 500]; 0 = default 50
    bool summary_only = false;              // counts only, no rows
};

// Envelope shared by Query and Find.
struct QueryResult {
    bool ok = true;
    ErrorInfo error;
    std::string profile_applied;
    uint64_t shown = 0;                     // rows in this page
    uint64_t total_matching = 0;            // raw stored events matching the filter
    uint64_t output_total = 0;              // rows the profile yields across all pages
    uint64_t collapsed = 0;                 // events folded into collapsed rows (sum of repeat-1)
    std::vector<CountItem> suppressed;      // per reason: excluded rows + collapsed-away rows
    uint64_t dropped = 0;                   // sum of gap records for the whole session
    std::vector<GapRow> gaps;               // session gaps (bounded to 100 entries)
    uint64_t gaps_total = 0;
    std::string coverage = "unknown";       // complete | partial | unknown
    std::string next_cursor;                // "" when no more rows
    std::string hint;                       // e.g. how to widen when rows were suppressed
    std::vector<TraceRow> rows;
};

struct FindRequest {
    std::string needle;                     // substring, or glob when glob = true
    bool glob = false;
    TraceFilter filter;                     // additional constraints
    std::string profile = "full";
    std::vector<std::string> fields;
    std::string cursor;
    uint32_t limit = 50;
};

struct EventResult {
    bool ok = true;
    ErrorInfo error;
    bool found = false;
    TraceRow row;                           // full detail incl. preview and stack
    std::string image;
    std::string cmdline;
    uint32_t parent_pid = 0;
    std::string coverage = "unknown";
};

struct SummaryRequest {
    TraceFilter filter;
    uint32_t top_n = 20;                    // clamped to [1, 100]
};

struct ProcessSummary {
    uint32_t pid = 0;
    uint64_t create_time = 0;
    uint32_t parent_pid = 0;
    std::string image;
    std::string cmdline;
    uint64_t start_seq = 0;
};

struct SummaryResult {
    bool ok = true;
    ErrorInfo error;
    uint64_t total_events = 0;
    std::vector<CountItem> by_class;
    std::vector<CountItem> by_op;           // key "cls.op"
    std::vector<CountItem> top_paths;
    std::vector<CountItem> files_written;
    std::vector<CountItem> files_deleted;
    std::vector<CountItem> reg_writes;
    std::vector<CountItem> modules_loaded;
    std::vector<CountItem> failures_by_status;
    std::vector<ProcessSummary> child_processes;
    uint64_t processes_total = 0;
    uint64_t dropped = 0;
    std::vector<GapRow> gaps;
    uint64_t gaps_total = 0;
    std::string coverage = "unknown";
    // M7: count-only syscalls per (process, syscall), most frequent first. Key "<image>(<pid>) <name>".
    std::vector<CountItem> syscall_counts_top;
};

struct TreeRequest {
    uint32_t root_pid = 0;                  // 0 = all roots
    uint64_t root_create_time = 0;          // 0 = any instance of root_pid
    uint32_t max_depth = 16;
    uint32_t max_nodes = 500;
};

struct TreeNode {
    uint32_t pid = 0;
    uint64_t create_time = 0;
    uint32_t parent_pid = 0;
    std::string image;
    std::string cmdline;
    std::string reason;
    uint64_t start_seq = 0;
    int64_t start_time_100ns = 0;
    uint64_t exit_seq = 0;
    int64_t exit_time_100ns = 0;
    int32_t exit_status = 0;
    bool exited = false;
    std::vector<TreeNode> children;
};

struct TreeResult {
    bool ok = true;
    ErrorInfo error;
    uint64_t total_processes = 0;
    uint64_t shown_nodes = 0;
    bool truncated = false;
    std::vector<TreeNode> roots;
    uint64_t dropped = 0;
    std::string coverage = "unknown";
};

struct TimelineRequest {
    TraceFilter filter;
    uint32_t bucket_ms = 0;                 // 0 = automatic
    uint32_t max_buckets = 120;             // clamped to [1, 1000]
};

struct TimelineBucket {
    int64_t start_time_100ns = 0;
    uint64_t total = 0;
    std::vector<CountItem> counts_by_class;
};

struct TimelineResult {
    bool ok = true;
    ErrorInfo error;
    uint32_t bucket_ms = 0;                 // effective bucket size
    uint64_t total_events = 0;
    std::vector<TimelineBucket> buckets;
    std::string coverage = "unknown";
};

}  // namespace pry::trace
