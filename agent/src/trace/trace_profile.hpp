// agent/src/trace/trace_profile.hpp — proc_trace profiles: built-ins as data, custom
// profile JSON codec and validation (M2a).
//
// Semantics (spec PROC_TRACE.md 5b): rules are evaluated in order, first match
// decides (include / exclude / collapse). No match means include. Built-in
// profiles put their protective include rules (failures, writes, process/thread,
// image loads, ...) before any exclude or collapse rule, so they can never hide them.

#pragma once

#include "src/trace/trace_types.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace pry::trace {

// Built-in profile by name (overview, full, persistence, injection, ransomware),
// case-insensitive. nullptr when the name is not built in.
const TraceProfile* FindBuiltinProfile(std::string_view name);
const std::vector<std::string>& BuiltinProfileNames();

// Checks class/op/result tokens, fills default reasons, normalises canonical names.
bool ValidateProfile(TraceProfile* profile, std::string* err);

// Strict JSON codec for custom profiles. Unknown keys are rejected.
// Format: {"name":"x","collapse_window_ms":1000,"dedupe_keys":["path"],
//          "rules":[{"action":"exclude","cls":"reg","ops":["query_value"],
//                    "path_glob":"","result":"","reason":"benign-query","flags_any":0}]}
bool ParseProfileJson(std::string_view json, TraceProfile* out, std::string* err);
std::string ProfileToJson(const TraceProfile& profile);

// Custom profile names: 1..64 chars of [A-Za-z0-9_.-], not a built-in name.
bool ValidProfileName(std::string_view name, std::string* err);

}  // namespace pry::trace
