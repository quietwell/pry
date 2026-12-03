// Unit tests for driver_mapper's diagnostics layer: the CLI contract
// (cli_args.cpp) and the persistent --log file (mapper_log.cpp). No
// helper driver, no kernel access, no target.
//
// The parsing policy under test: the historical "unknown argument"
// contract (the offending argument is reported, parsing stops, values
// parsed before it are kept), a flag missing its value reports the flag
// itself, and repeated options take the last value.
//
// The logging policy under test:
//   * an unopenable log fails cleanly and every record becomes a no-op;
//   * every record is flushed to disk before the call returns - a reader
//     sees it while the log is still open (the RPC-kill/bugcheck case);
//   * narrow and wide records both land as UTF-8 through one sink - no
//     FILE stream, so no narrow/wide stream orientation can be clobbered;
//   * reopening APPENDS: a --cleanup run never truncates the map run's
//     records.

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "cli_args.hpp"
#include "mapper_log.hpp"

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool cond, const char* test, const char* what)
{
    g_checks++;
    if (!cond) {
        g_failures++;
        printf("FAIL %s: %s\n", test, what);
    }
}

std::wstring TempPath(const wchar_t* suffix)
{
    wchar_t dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, dir);
    return std::wstring(dir) + L"pry_mapper_log_test_" +
           std::to_wstring(GetCurrentProcessId()) + suffix;
}

// Read a file that may still be open in another (this) process: the
// writer shares read+append, so share write here to coexist with it.
std::string ReadAll(const std::wstring& path)
{
    std::string out;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return out;
    }
    char buf[512];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        out.append(buf, got);
    }
    CloseHandle(h);
    return out;
}

void TestParseArgs()
{
    const char* T = "ParseArgs";
    prymap::CliArgs a;
    std::wstring bad;

    // full map line
    const wchar_t* full[] = {L"driver_mapper.exe", L"--image", L"C:\\p\\pry_driver.sys",
                       L"--helper", L"C:\\p\\driver_helper.sys", L"--log",
                       L"C:\\p\\driver_mapper.log", L"--quiet"};
    Check(prymap::ParseArgs(8, full, &a, &bad), T, "full map line parses");
    Check(a.image == L"C:\\p\\pry_driver.sys", T, "--image value");
    Check(a.helper == L"C:\\p\\driver_helper.sys", T, "--helper value");
    Check(a.log == L"C:\\p\\driver_mapper.log", T, "--log value");
    Check(a.quiet && !a.cleanup, T, "--quiet sets quiet");

    // cleanup line with a log
    const wchar_t* clean[] = {L"driver_mapper.exe", L"--cleanup", L"--log", L"x.log"};
    Check(prymap::ParseArgs(4, clean, &a, &bad), T, "cleanup line parses");
    Check(a.cleanup && a.image.empty() && a.log == L"x.log" && !a.quiet, T,
          "--cleanup with --log");

    // empty command line -> defaults, no error
    const wchar_t* none[] = {L"driver_mapper.exe"};
    Check(prymap::ParseArgs(1, none, &a, &bad), T, "empty command line parses");
    Check(a.image.empty() && a.helper.empty() && a.log.empty() && a.ntImage.empty() &&
              !a.cleanup && !a.checkSymbols && !a.quiet,
          T, "empty command line gives defaults");

    // repeated options: the last value wins
    const wchar_t* repeat[] = {L"driver_mapper.exe", L"--image", L"first.sys", L"--image",
                         L"second.sys"};
    Check(prymap::ParseArgs(5, repeat, &a, &bad), T, "repeated option parses");
    Check(a.image == L"second.sys", T, "last --image wins");

    // unknown argument: parse stops and reports the offending argument;
    // earlier values are kept, later options are not seen
    const wchar_t* unknown[] = {L"driver_mapper.exe", L"--image", L"keep.sys", L"--bogus",
                          L"--log", L"never.log"};
    Check(!prymap::ParseArgs(6, unknown, &a, &bad), T, "unknown argument fails the parse");
    Check(bad == L"--bogus", T, "the offending argument is reported");
    Check(a.image == L"keep.sys", T, "earlier values are kept");
    Check(a.log.empty(), T, "parsing stops at the offending argument");

    // check-symbols diagnostic line
    const wchar_t* check[] = {L"driver_mapper.exe", L"--check-symbols", L"--nt-image",
                        L"C:\\w\\ntoskrnl.exe", L"--log", L"x.log"};
    Check(prymap::ParseArgs(6, check, &a, &bad), T, "check-symbols line parses");
    Check(a.checkSymbols && a.ntImage == L"C:\\w\\ntoskrnl.exe" && a.log == L"x.log", T,
          "--check-symbols with --nt-image");
    Check(a.image.empty() && !a.cleanup && !a.quiet, T,
          "check-symbols leaves the map fields at defaults");

    // bare --check-symbols: the nt image defaults to the system copy
    const wchar_t* bare[] = {L"driver_mapper.exe", L"--check-symbols"};
    Check(prymap::ParseArgs(2, bare, &a, &bad), T, "bare --check-symbols parses");
    Check(a.checkSymbols && a.ntImage.empty(), T, "no --nt-image leaves the default image");

    // a flag missing its value reports the flag itself
    const wchar_t* noImage[] = {L"driver_mapper.exe", L"--image"};
    Check(!prymap::ParseArgs(2, noImage, &a, &bad), T, "missing value fails the parse");
    Check(bad == L"--image", T, "missing --image value reports the flag");
    const wchar_t* noLog[] = {L"driver_mapper.exe", L"--log"};
    Check(!prymap::ParseArgs(2, noLog, &a, &bad), T, "missing --log value fails the parse");
    Check(bad == L"--log", T, "missing --log value reports the flag");
    const wchar_t* noNt[] = {L"driver_mapper.exe", L"--nt-image"};
    Check(!prymap::ParseArgs(2, noNt, &a, &bad), T, "missing --nt-image value fails the parse");
    Check(bad == L"--nt-image", T, "missing --nt-image value reports the flag");

    // --symbol-path: captured for BOTH map and check-symbols, empty when
    // absent (env/default behavior preserved), last value wins, a missing
    // value reports the flag. Values are kept opaque here - the parser
    // never echoes them.
    const wchar_t* symMap[] = {L"driver_mapper.exe", L"--image", L"a.sys",
                               L"--symbol-path", L"C:\\pdbs"};
    Check(prymap::ParseArgs(5, symMap, &a, &bad), T, "--symbol-path parses in map mode");
    Check(a.symbolPath == L"C:\\pdbs", T, "--symbol-path value");
    const wchar_t* symCheck[] = {L"driver_mapper.exe", L"--check-symbols",
                                 L"--symbol-path", L"D:\\pdb cache"};
    Check(prymap::ParseArgs(4, symCheck, &a, &bad), T,
          "--symbol-path parses in check-symbols mode");
    Check(a.symbolPath == L"D:\\pdb cache", T, "--symbol-path keeps a spaced value");
    Check(a.symbolPath != L"never.log" && a.log.empty(), T,
          "--symbol-path does not disturb the other options");
    const wchar_t* symRepeat[] = {L"driver_mapper.exe", L"--check-symbols",
                                  L"--symbol-path", L"one", L"--symbol-path", L"two"};
    Check(prymap::ParseArgs(6, symRepeat, &a, &bad), T,
          "repeated --symbol-path parses");
    Check(a.symbolPath == L"two", T, "last --symbol-path wins");
    const wchar_t* symNone[] = {L"driver_mapper.exe", L"--check-symbols"};
    Check(prymap::ParseArgs(2, symNone, &a, &bad), T, "bare check-symbols parses");
    Check(a.symbolPath.empty(), T,
          "no --symbol-path keeps the env/default symbol path");
    const wchar_t* noSym[] = {L"driver_mapper.exe", L"--symbol-path"};
    Check(!prymap::ParseArgs(2, noSym, &a, &bad), T,
          "missing --symbol-path value fails the parse");
    Check(bad == L"--symbol-path", T,
          "missing --symbol-path value reports the flag");
}

void TestLogOpenFails()
{
    const char* T = "LogOpenFails";
    // The parent directory does not exist: Open must fail cleanly, and
    // every record call on the still-closed log must be a safe no-op.
    prymap::MapperLog log;
    std::string err;
    Check(!log.Open(TempPath(L"_no_such_dir\\log.txt"), &err), T,
          "open under a missing directory fails");
    Check(!err.empty(), T, "the open failure carries an error");
    Check(!log.IsOpen(), T, "the log stays closed after a failed open");
    log.Log("narrow record on a closed log: %d\n", 1);
    log.Log(L"wide record on a closed log: %ls\n", L"noop");
    Check(true, T, "record calls on a closed log do not crash");
}

void TestLogWritesAndFlushes()
{
    const char* T = "LogWritesAndFlushes";
    std::wstring path = TempPath(L"_write.log");
    DeleteFileW(path.c_str());
    prymap::MapperLog log;
    std::string err;
    Check(log.Open(path, &err), T, err.empty() ? "open for write" : err.c_str());

    log.Log("plain %s %d\n", "ascii", 7);
    log.Log(L"wide caf\u00e9\n");
    log.Log("no trailing newline");

    // The whole point of the flush-per-record policy: a reader sees every
    // record while the log is still open - no process teardown needed.
    std::string content = ReadAll(path);
    Check(content.find("plain ascii 7\n") != std::string::npos, T,
          "narrow record is on disk before close");
    Check(content.find("wide caf\xC3\xA9\n") != std::string::npos, T,
          "wide record lands as UTF-8");
    Check(content.find("no trailing newline\n") != std::string::npos, T,
          "a trailing newline is added");
    log.Close();
    DeleteFileW(path.c_str());
}

void TestLogAppends()
{
    const char* T = "LogAppends";
    std::wstring path = TempPath(L"_append.log");
    DeleteFileW(path.c_str());
    std::string err;
    {
        prymap::MapperLog mapRun;
        Check(mapRun.Open(path, &err), T, err.empty() ? "first open" : err.c_str());
        mapRun.Log("map run record\n");
    }
    {
        // The post-mortem --cleanup run: reopening must append, never
        // truncate the killed map run's records.
        prymap::MapperLog cleanupRun;
        Check(cleanupRun.Open(path, &err), T, err.empty() ? "second open" : err.c_str());
        cleanupRun.Log("cleanup record\n");
        cleanupRun.Close();
    }
    std::string content = ReadAll(path);
    Check(content == "map run record\ncleanup record\n", T,
          "reopening appends - earlier records survive");
    DeleteFileW(path.c_str());
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    TestParseArgs();
    TestLogOpenFails();
    TestLogWritesAndFlushes();
    TestLogAppends();
    printf("driver_mapper log tests: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
