#pragma once

// driver_mapper's command line, parsed in one pass with the historical
// contract: an unrecognized argument - or a flag missing its value -
// stops the parse and is reported back as the offending argument ("unknown
// argument: %s"). Repeated options take the last value. No defaults are
// resolved here (the caller maps an empty helper to driver_helper.sys
// beside the exe and decides what an empty image means). Mode precedence
// is decided by the caller too: --cleanup runs before --check-symbols,
// which runs before map mode (the parser never rejects combinations).

#include <string>

namespace prymap {

struct CliArgs {
    std::wstring image;    // --image <path>    (required for map mode)
    std::wstring helper;   // --helper <path>   (empty: driver_helper.sys next to the exe)
    std::wstring log;      // --log <path>      (empty: no file log)
    std::wstring ntImage;  // --nt-image <path> (check-symbols only; empty:
                           // %SystemRoot%\System32\ntoskrnl.exe; ignored by map mode)
    std::wstring symbolPath; // --symbol-path <path> (map + check-symbols; empty:
                           // _PRY_SYMBOL_PATH / _NT_SYMBOL_PATH / default per
                           // nt_symbols.hpp). Used VERBATIM as the explicit
                           // symbol search path - it can hold credentials
                           // (srv*https://user:pass@...), so its VALUE is never
                           // logged, only its source.
    bool cleanup = false;  // --cleanup         (sweep stale helper leftovers only)
    bool checkSymbols = false; // --check-symbols (diagnostic-only: resolve the
                           // kernel function-table symbols from the nt image's
                           // PDB and report; no helper, no system change)
    bool quiet = false;    // --quiet           (suppress console output, never the log)
};

// Parse argv[1..argc). On failure returns false and sets *badArg to the
// offending argument (the flag itself when its value is missing); *out
// keeps every option parsed before it. Callers decide what to print -
// values are never reported here, so a stray secret in argv is not echoed
// into diagnostics beyond the console line the caller chooses to print.
bool ParseArgs(int argc, const wchar_t* const* argv, CliArgs* out, std::wstring* badArg);

} // namespace prymap
