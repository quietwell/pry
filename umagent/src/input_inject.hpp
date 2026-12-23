#pragma once

// umagent/src/input_inject.hpp — what an Input request does to a desktop.
//
// No gRPC here: the same code runs inside the umagent (interactive run) and
// inside the short-lived helper a session-0 umagent starts in the user's
// session.

#include "pry.pb.h"

#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "session_launch.hpp"

namespace um {
namespace input {

enum class Kind : uint8_t { Click = 1, Type = 2, Key = 3, Scroll = 4 };

using Cancelled = std::function<bool()>;

// The virtual screen, in physical pixels.
struct Screen {
    int x = 0;
    int y = 0;
    int w = 0;
    int h = 0;
};

// SendInput's absolute coordinate for pixel `pos` of an axis that starts at
// `origin` and has `extent` pixels.
LONG ToAbsolute(int pos, int origin, int extent);

// The events of one request. "" on success, else why nothing is to be sent.
std::string BuildClick(const pry::InputClickRequest& req, const Screen& screen,
                       std::vector<INPUT>* out);
std::string BuildKey(const pry::InputKeyRequest& req, std::vector<INPUT>* out);
std::string BuildScroll(const pry::InputScrollRequest& req, const Screen& screen,
                        std::vector<INPUT>* out);
// One batch per character of `text`, for the keyboard layout `layout`.
std::vector<std::vector<INPUT>> TypeBatches(const std::wstring& text, HKL layout);

// The longest a request may run. Refuses a Type that cannot finish in time.
std::string TimeBudget(Kind kind, const std::string& request, DWORD* ms);

// One SendInput call for the whole batch, or one per wheel notch. When not
// all of it goes in, whatever it left pressed is released.
using Sender = UINT(WINAPI*)(UINT, LPINPUT, int);
std::string Send(std::vector<INPUT>& events, Sender send = ::SendInput);

// Runs one serialized request on the calling process's desktop.
std::string Perform(Kind kind, const std::string& request, const Cancelled& cancelled);

// Runs it in a helper process instead: `exe helperSwitch <pipe> <pipe>`,
// started with `token` on the user's desktop. The request goes over the pipe
// (typed text may be a secret). The helper is killed at `timeoutMs` or when
// `cancelled` says so.
std::string RunInHelper(const pry::session::Token& token, const std::wstring& exe,
                        const wchar_t* helperSwitch, Kind kind, const std::string& request,
                        DWORD timeoutMs, const Cancelled& cancelled);

// The helper's side; argv holds the two inherited pipe handles.
int HelperMain(int argc, char** argv);

}  // namespace input
}  // namespace um
