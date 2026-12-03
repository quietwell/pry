// agent/src/trace/trace_match.cpp — glob and case-insensitive matching (see trace_match.hpp).

#include "src/trace/trace_match.hpp"

namespace pry::trace {

bool EqualsCI(std::string_view a, std::string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (AsciiLower(a[i]) != AsciiLower(b[i])) return false;
    }
    return true;
}

namespace {

// Case-insensitive comparison of `seg` against text[pos...].
bool MatchAtCI(std::string_view text, size_t pos, std::string_view seg)
{
    if (pos > text.size() || text.size() - pos < seg.size()) return false;
    for (size_t i = 0; i < seg.size(); ++i) {
        if (AsciiLower(text[pos + i]) != AsciiLower(seg[i])) return false;
    }
    return true;
}

// Leftmost case-insensitive occurrence of `seg` inside text[from, to), or npos.
size_t FindCI(std::string_view text, size_t from, size_t to, std::string_view seg)
{
    if (seg.empty()) return from;
    if (to < from || to - from < seg.size()) return std::string_view::npos;
    const size_t last = to - seg.size();
    const char first = AsciiLower(seg[0]);
    for (size_t i = from; i <= last; ++i) {
        if (AsciiLower(text[i]) == first && MatchAtCI(text, i, seg)) return i;
    }
    return std::string_view::npos;
}

}  // namespace

bool GlobMatchCI(std::string_view pattern, std::string_view text)
{
    if (pattern.find('?') == std::string_view::npos) {
        // Star-only patterns: literal head, literal tail, and middle literals that must occur
        // in order. Greedy leftmost placement is exact for '*'-only globs and needs no
        // backtracking, which matters because profile rules run on every row.
        const size_t first_star = pattern.find('*');
        if (first_star == std::string_view::npos) {
            return text.size() == pattern.size() && EqualsCI(pattern, text);
        }
        const size_t last_star = pattern.rfind('*');
        const std::string_view head = pattern.substr(0, first_star);
        const std::string_view tail = pattern.substr(last_star + 1);
        if (text.size() < head.size() + tail.size()) return false;
        if (!MatchAtCI(text, 0, head)) return false;
        const size_t end = text.size() - tail.size();
        if (!MatchAtCI(text, end, tail)) return false;
        size_t pos = head.size();
        size_t p = first_star + 1;
        while (p <= last_star) {
            const size_t next = pattern.find('*', p);   // <= last_star by construction
            const std::string_view seg = pattern.substr(p, next - p);
            if (!seg.empty()) {
                const size_t at = FindCI(text, pos, end, seg);
                if (at == std::string_view::npos) return false;
                pos = at + seg.size();
            }
            if (next == last_star) break;
            p = next + 1;
        }
        return pos <= end;
    }

    // Patterns with '?': iterative wildcard match with single-star backtracking. Linear in
    // practice and never recursive.
    size_t pi = 0;
    size_t ti = 0;
    size_t star = std::string_view::npos;
    size_t mark = 0;
    while (ti < text.size()) {
        if (pi < pattern.size() && pattern[pi] == '*') {
            star = pi++;
            mark = ti;
        } else if (pi < pattern.size() &&
                   (pattern[pi] == '?' || AsciiLower(pattern[pi]) == AsciiLower(text[ti]))) {
            ++pi;
            ++ti;
        } else if (star != std::string_view::npos) {
            pi = star + 1;
            ti = ++mark;
        } else {
            return false;
        }
    }
    while (pi < pattern.size() && pattern[pi] == '*') ++pi;
    return pi == pattern.size();
}

std::string_view LeafName(std::string_view path)
{
    const size_t pos = path.rfind('\\');
    return pos == std::string_view::npos ? path : path.substr(pos + 1);
}

bool GlobIsFullPath(std::string_view pattern)
{
    return pattern.find('\\') != std::string_view::npos;
}

bool GlobMatchPath(std::string_view pattern, std::string_view path)
{
    return GlobIsFullPath(pattern) ? GlobMatchCI(pattern, path)
                                   : GlobMatchCI(pattern, LeafName(path));
}

std::string LikeEscape(std::string_view literal)
{
    std::string out;
    out.reserve(literal.size() + 8);
    for (char c : literal) {
        if (c == '\\' || c == '%' || c == '_') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

}  // namespace pry::trace
