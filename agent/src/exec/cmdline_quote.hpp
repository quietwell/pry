// agent/src/exec/cmdline_quote.hpp — build a CreateProcess command line
// whose arguments round-trip through CommandLineToArgvW / the MSVC CRT
// argv parser unchanged.
//
// Rules (MSDN "Parsing C++ command-line arguments"): inside a quoted
// argument, 2n backslashes before a quote are n literal backslashes and the
// quote ends the argument, 2n+1 backslashes + quote are n backslashes and a
// literal quote; backslashes not followed by a quote are literal. So:
//   * a run of n backslashes followed by `"` is emitted as 2n+1 backslashes
//     plus `\"`'s quote;
//   * a run of n backslashes at the very end (before our closing quote) is
//     emitted as 2n backslashes;
//   * every other character is copied.
// Arguments are always quoted (the agent always did; it keeps empty
// arguments and embedded whitespace intact).
//
// argv[0] (the executable) follows different rules — no escape processing,
// quotes only delimit — so it goes through QuoteExe, which only wraps.
// Not for cmd.exe /c or powershell -Command bodies: those shells re-parse
// the raw line with their own rules (use RunShellEncoded for PowerShell;
// BuildExeCommandLine handles cmd.exe /c).
//
// cmd.exe lines. cmd takes the text after /c (or /k) raw, and without /s it
// keeps or strips the quotes depending on what is between them, so every line
// that runs a command is
//     cmd.exe /d /s /c "<command>"
// /s always strips exactly that outer pair, /d skips the AutoRun registry
// commands, and <command> goes in as typed, nothing escaped. One exception: a
// command that is nothing but the unquoted path of an existing program or
// script with spaces in it gets a second pair (""C:\a b\x.cmd""), so that it
// still runs. Whoever builds such a line elsewhere (a detached command line)
// follows the same rule.
#pragma once

#include <cwctype>
#include <filesystem>
#include <string>
#include <vector>

namespace pry {

inline std::wstring QuoteArg(const std::wstring& arg)
{
    std::wstring out = L"\"";
    for (auto it = arg.begin();; ++it) {
        size_t backslashes = 0;
        while (it != arg.end() && *it == L'\\') {
            ++it;
            ++backslashes;
        }
        if (it == arg.end()) {
            out.append(backslashes * 2, L'\\');
            break;
        }
        if (*it == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(backslashes, L'\\');
            out.push_back(*it);
        }
    }
    out.push_back(L'"');
    return out;
}

inline std::wstring QuoteExe(const std::wstring& exe)
{
    return L"\"" + exe + L"\"";
}

inline std::wstring ToLowerCopy(std::wstring s)
{
    for (auto& ch : s) ch = (wchar_t)std::towlower(ch);
    return s;
}

// One word of a cmd.exe line: wrapped only when cmd would otherwise split or
// interpret it. cmd has no escape for a quote inside quotes, so one is left
// as the caller wrote it.
inline std::wstring QuoteCmdWord(const std::wstring& arg)
{
    if (!arg.empty() && arg.find_first_of(L" \t&|<>^()@,;=%!'`\"") == std::wstring::npos)
        return arg;
    if (arg.size() >= 2 && arg.front() == L'"' && arg.back() == L'"') return arg;
    return L"\"" + arg + L"\"";
}

// What follows `cmd.exe /d /s /c `. A relative path is looked up in workDir,
// as cmd does.
inline std::wstring CmdCommandTail(const std::wstring& command, const std::wstring& workDir)
{
    if (command.find(L'"') == std::wstring::npos &&
        command.find_first_of(L" \t") != std::wstring::npos) {
        for (const wchar_t* ext : {L"", L".com", L".exe", L".bat", L".cmd"}) {
            std::error_code ec;
            if (std::filesystem::is_regular_file(std::filesystem::path(workDir) / (command + ext),
                                                 ec)) {
                return L"\"\"" + command + L"\"\"";
            }
        }
    }
    return L"\"" + command + L"\"";
}

// The command line for `exe args...`. For cmd.exe /c (or /k), quoting each
// argument the argv way broke every call with a second quoted argument
// (`/c x.cmd "a b"`): there the whole tail is one command line (see the top of
// this file). A single argument after /c is a complete command line and goes
// in verbatim.
inline std::wstring BuildExeCommandLine(const std::wstring& exe,
                                        const std::vector<std::wstring>& args,
                                        const std::wstring& workDir = {})
{
    std::wstring line = QuoteExe(exe);
    const std::wstring base = ToLowerCopy(exe.substr(exe.find_last_of(L"\\/") + 1));
    size_t sw = args.size();
    if (base == L"cmd.exe" || base == L"cmd") {
        for (size_t i = 0; i < args.size(); ++i) {
            const std::wstring a = ToLowerCopy(args[i]);
            if (a == L"/c" || a == L"/k") { sw = i; break; }
            if (a.empty() || a[0] != L'/') break;  // not a cmd switch
        }
    }
    if (sw == args.size()) {
        for (const auto& a : args) line += L" " + QuoteArg(a);
        return line;
    }
    bool d = false, s = false;
    for (size_t i = 0; i < sw; ++i) {
        line += L" " + args[i];
        d = d || ToLowerCopy(args[i]) == L"/d";
        s = s || ToLowerCopy(args[i]) == L"/s";
    }
    if (sw + 1 == args.size()) return line + L" " + args[sw];
    if (!d) line += L" /d";
    if (!s) line += L" /s";
    line += L" " + args[sw];
    if (sw + 2 == args.size()) return line + L" " + CmdCommandTail(args[sw + 1], workDir);
    std::wstring tail;
    for (size_t i = sw + 1; i < args.size(); ++i) {
        if (!tail.empty()) tail += L" ";
        tail += QuoteCmdWord(args[i]);
    }
    return line + L" \"" + tail + L"\"";
}

} // namespace pry
