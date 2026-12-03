#include "cli_args.hpp"

#include <cstring>

namespace prymap {

bool ParseArgs(int argc, const wchar_t* const* argv, CliArgs* out, std::wstring* badArg)
{
    out->image.clear();
    out->helper.clear();
    out->log.clear();
    out->ntImage.clear();
    out->symbolPath.clear();
    out->cleanup = false;
    out->checkSymbols = false;
    out->quiet = false;
    badArg->clear();

    for (int i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--image") && i + 1 < argc) {
            out->image = argv[++i];
        } else if (!wcscmp(argv[i], L"--helper") && i + 1 < argc) {
            out->helper = argv[++i];
        } else if (!wcscmp(argv[i], L"--log") && i + 1 < argc) {
            out->log = argv[++i];
        } else if (!wcscmp(argv[i], L"--nt-image") && i + 1 < argc) {
            out->ntImage = argv[++i];
        } else if (!wcscmp(argv[i], L"--symbol-path") && i + 1 < argc) {
            out->symbolPath = argv[++i];
        } else if (!wcscmp(argv[i], L"--cleanup")) {
            out->cleanup = true;
        } else if (!wcscmp(argv[i], L"--check-symbols")) {
            out->checkSymbols = true;
        } else if (!wcscmp(argv[i], L"--quiet")) {
            out->quiet = true;
        } else {
            *badArg = argv[i];
            return false;
        }
    }
    return true;
}

} // namespace prymap
