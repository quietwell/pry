// agent/src/trace/trace_query.hpp — proc_trace query engine (M2a).
//
// Every call runs on a Reader (read-only SQLite connection, one read snapshot per
// call). All user values reach SQL as bound parameters; structural SQL is fixed
// text. Results carry coverage / dropped / gaps so completeness is never overstated.
//
// Profiles (trace_profile.hpp) are applied by one streaming pass over the matching
// rows in seq order: collapse runs are tracked in O(1) memory, so a 5M-event trace
// is never materialised. Totals (total_matching, output_total, suppressed, collapsed)
// always cover the whole matching set; only the returned rows are paged.

#pragma once

#include "src/trace/trace_store.hpp"
#include "src/trace/trace_types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace pry::trace {

// Profile-filtered, paged event listing (TraceQueryRequest).
QueryResult Query(const Reader& reader, const QueryRequest& req);

// Substring or glob over path, path2, detail_json, image, cmdline (TraceFindRequest).
QueryResult Find(const Reader& reader, const FindRequest& req);

// Rollups: counts per class/op, top paths, file/registry/module/child rollups, failures by status.
SummaryResult Summary(const Reader& reader, const SummaryRequest& req);

// Process tree from the processes table, with start/exit times and exit status.
TreeResult Tree(const Reader& reader, const TreeRequest& req);

// Time-bucketed counts per class.
TimelineResult Timeline(const Reader& reader, const TimelineRequest& req);

// One event in full (preview, stack, process context).
EventResult Event(const Reader& reader, uint64_t seq);

// Custom profiles stored in this session. Built-in names are not listed here.
std::vector<std::string> ListCustomProfiles(const Reader& reader, std::string* err);
bool LoadCustomProfile(const Reader& reader, const std::string& name, TraceProfile* out, std::string* err);

// Limit clamp: 0 -> 50, values above 500 -> 500.
uint32_t ClampLimit(uint32_t requested);

// Opaque cursor = decimal seq of the last row returned (its last member for collapsed rows).
std::string EncodeCursor(uint64_t seq);
bool DecodeCursor(const std::string& cursor, uint64_t* seq);

}  // namespace pry::trace
