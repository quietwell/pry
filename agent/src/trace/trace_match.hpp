// agent/src/trace/trace_match.hpp — glob and case-insensitive matching shared by
// the SQL filter layer (registered as SQLite functions) and the profile engine.
//
// Glob syntax is deliberately the same as the driver-side FsRtlIsNameInExpression
// subset: '*' matches any run of characters (including '\'), '?' matches exactly
// one character, everything else is literal. Matching is ASCII case-insensitive
// (Windows paths); non-ASCII bytes compare exactly. '[' is literal.
//
// A pattern containing '\' matches the whole path. A pattern without '\' matches
// the leaf name (text after the last '\'); this is what "*.exe" means in a filter.

#pragma once

#include <string>
#include <string_view>

namespace pry::trace {

inline char AsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

// ASCII case-insensitive equality.
bool EqualsCI(std::string_view a, std::string_view b);

// Glob over the complete text.
bool GlobMatchCI(std::string_view pattern, std::string_view text);

// Text after the last '\' (the whole text when there is none).
std::string_view LeafName(std::string_view path);

// True when the pattern contains a path separator, i.e. it matches the full path.
bool GlobIsFullPath(std::string_view pattern);

// Pattern rule used by filters and profiles: full-path match when the pattern
// contains '\', leaf-name match otherwise.
bool GlobMatchPath(std::string_view pattern, std::string_view path);

// Escape a literal for LIKE ... ESCAPE '\' (escapes '\', '%' and '_').
std::string LikeEscape(std::string_view literal);

}  // namespace pry::trace
