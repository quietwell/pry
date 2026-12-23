"""``desktop_manage``: wait_window and scroll, capture answers that say why
there is no window, and version checks that ask the machine, not one view."""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest
from test_window_tree import _build, _call, _call_raw, _FakeClient

from pry.agent_client.client import AgentClient, _record_routed
from pry.agent_client.umagent import InputMixin
from pry.mcp.tools import screen

_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGA"
    "WjR9awAAAABJRU5ErkJggg==")
_GENERIC = "screen_worker failed or timed out"


def _win(hwnd: int, pid: int, process: str, title: str, z: int, **extra) -> dict:
    return {"hwnd": hex(hwnd), "pid": pid, "tid": pid + 1,
            "process_name": process, "process_path": "C:\\Apps\\" + process,
            "title": title, "class_name": "Cls", "z_order": z,
            "visible": True, "cloaked": False, "minimized": False,
            "exstyle": "0x0",
            "rect": {"x": 100, "y": 100, "width": 400, "height": 300},
            "client_rect": {"x": 108, "y": 131, "width": 384, "height": 261},
            **extra}


NOTEPAD = _win(0x111, 11, "Notepad.exe", "Untitled - Notepad", 1)
CALC = _win(0x222, 22, "CalculatorApp.exe", "Calculator", 2)


def _listing(rows: list[dict]) -> str:
    groups: dict[int, dict] = {}
    for w in rows:
        groups.setdefault(w["pid"], {"pid": w["pid"],
                                     "process_name": w["process_name"],
                                     "windows": []})["windows"].append(w)
    return json.dumps({"processes": list(groups.values())})


class _Desk(_FakeClient):
    """One listing per ``frames`` entry; the last one repeats."""

    feature_version = AgentClient.feature_version
    fallback = None

    def __init__(self, *frames: list, walk: int = 3, input_version: int = 1,
                 ack: dict | None = None, capture: dict | None = None) -> None:
        super().__init__()
        self.frames = list(frames) or [[]]
        self.walk, self.input_version = walk, input_version
        self.ack = ack or {"ok": True}
        self.capture = capture or {"ok": False, "error": _GENERIC}
        self.sent: list[tuple[str, dict]] = []

    async def status(self):
        return {"window_walk_version": self.walk,
                "input_version": self.input_version}

    async def list_windows(self, **kw):
        self.list_calls.append(kw)
        rows = self.frames.pop(0) if len(self.frames) > 1 else self.frames[0]
        return {"ok": True, "windows_json": _listing(rows)}

    async def capture_screen(self, **kw):
        self.captured = kw
        return dict(self.capture)

    async def input_click(self, **kw):
        self.sent.append(("click", kw))
        return dict(self.ack)

    async def input_type(self, **kw):
        self.sent.append(("type", kw))
        return dict(self.ack)

    async def input_key(self, **kw):
        self.sent.append(("key", kw))
        return dict(self.ack)

    async def input_scroll(self, **kw):
        self.sent.append(("scroll", kw))
        return dict(self.ack)


@pytest.fixture(autouse=True)
def _fast_polls(monkeypatch):
    monkeypatch.setattr(screen, "_WAIT_POLL_S", 0.01, raising=False)


async def _run(tmp_path, monkeypatch, client, **args) -> dict:
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    return await _call(server, args)


# ---- version checks ask the machine -------------------------------------

@pytest.mark.parametrize("args", [
    {"action": "windows"}, {"action": "window_tree"},
    {"action": "window_props", "hwnd": "0x10"}])
async def test_walk_version_of_the_sibling_view_counts(
        tmp_path, monkeypatch, args):
    # ListWindows is rerouted to the kernel view; the umagent's own status
    # says nothing about it.
    client = _Desk([NOTEPAD], walk=0)
    client.fallback = _Desk(walk=3)
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call_raw(server, args)
    assert body["ok"] is True, body
    assert "redeploy" not in json.dumps(body)


# ---- capture: why there is no window -------------------------------------

async def test_capture_of_no_window_lists_what_is_there(tmp_path, monkeypatch):
    others = [_win(0x900 + i, 90 + i, f"app{i}.exe", f"Window {i}", 10 + i)
              for i in range(20)]
    client = _Desk([NOTEPAD, *others, CALC])
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", process_name="calc.exe")
    assert body["ok"] is False and body["kind"] == "window_not_found", body
    assert body["criteria"] == {"process_name": "calc.exe"}
    rows = body["visible_windows"]
    assert len(rows) == 15 and body["visible_windows_total"] == 22
    assert rows[0] == {"hwnd": "0x222", "pid": 22,
                       "process_name": "CalculatorApp.exe",
                       "title": "Calculator"}


@pytest.mark.parametrize("target", [
    {"window_title": "notepad"}, {"pid": 11}, {"hwnd": "0x111"}])
async def test_capture_of_a_minimized_window_says_so(
        tmp_path, monkeypatch, target):
    client = _Desk([dict(NOTEPAD, minimized=True)])
    body = await _run(tmp_path, monkeypatch, client, action="capture", **target)
    assert body["kind"] == "window_minimized", body
    assert body["window"]["hwnd"] == "0x111"
    assert "restore" in body["hint"]


async def test_capture_failure_of_an_existing_window(tmp_path, monkeypatch):
    body = await _run(tmp_path, monkeypatch, _Desk([NOTEPAD]),
                      action="capture", process_name="notepad")
    assert body["kind"] == "capture_failed", body
    assert _GENERIC in body["error"] and "0x111" in body["hint"]


async def test_capture_of_a_missing_hwnd(tmp_path, monkeypatch):
    body = await _run(tmp_path, monkeypatch, _Desk([NOTEPAD]),
                      action="capture", hwnd="0x999")
    assert body["kind"] == "window_not_found", body
    assert body["criteria"] == {"hwnd": "0x999"}


async def test_capture_says_when_only_hidden_windows_match(
        tmp_path, monkeypatch):
    client = _Desk([dict(NOTEPAD, visible=False), CALC])
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", process_name="notepad")
    assert body["kind"] == "window_not_found", body
    assert "hidden" in body["error"]


async def test_capture_keeps_the_error_when_nothing_can_be_listed(
        tmp_path, monkeypatch):
    client = _Desk()

    async def locked(**_kw):
        return {"ok": False, "error": "machine locked or logged off"}

    client.list_windows = locked
    body = await _run(tmp_path, monkeypatch, client, action="capture", pid=11)
    assert body["ok"] is False and body["kind"] == "error", body
    assert _GENERIC in body["error"]


# ---- capture: which window the pixels are of ------------------------------

def _shot(rows: list[dict]) -> dict:
    return {"ok": True, "image_data": _PNG, "width": 1, "height": 1,
            "target_name": "", "windows_json": _listing(rows)}


async def test_capture_names_the_window_even_an_untitled_one(
        tmp_path, monkeypatch):
    # the agent's resolver takes untitled windows, the default listing does not
    bar = _win(0x301, 30, "explorer.exe", "", 0)
    files = _win(0x302, 30, "explorer.exe", "Downloads", 1)
    client = _Desk(capture=_shot([bar, files]))
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", process_name="explorer")
    assert body["ok"] is True, body
    assert body["target_name"] == "explorer.exe (hwnd=0x301)"
    assert client.captured["include_hidden"] is True
    assert [w["hwnd"] for g in body["processes"] for w in g["windows"]] \
        == ["0x302"]
    assert body["total_windows"] == 1


async def test_capture_names_the_hwnd_target(tmp_path, monkeypatch):
    client = _Desk(capture=_shot([NOTEPAD, CALC]))
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", hwnd="0x222")
    assert body["target_name"] == "Calculator (hwnd=0x222)", body


async def test_capture_does_not_guess_between_case_matches(
        tmp_path, monkeypatch):
    # an agent that matches case-sensitively skips the first of these
    tips = _win(0x401, 40, "chrome.exe", "notepad tips", 0)
    client = _Desk(capture=_shot([tips, NOTEPAD]))
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", window_title="Notepad")
    assert body["ok"] is True and body["target_name"] == "", body


async def test_capture_refuses_the_stale_frame_of_a_minimized_window(
        tmp_path, monkeypatch):
    client = _Desk(capture=_shot([dict(NOTEPAD, minimized=True)]))
    body = await _run(tmp_path, monkeypatch, client, action="capture", pid=11)
    assert body["ok"] is False and body["kind"] == "window_minimized", body


async def test_capture_prefers_a_match_that_is_not_minimized(
        tmp_path, monkeypatch):
    # as the agent does: a minimized window only when no other matches
    parked = _win(0x501, 11, "Notepad.exe", "a.txt - Notepad", 0,
                  minimized=True)
    client = _Desk([parked, NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", process_name="notepad")
    assert body["kind"] == "capture_failed", body
    assert body["window"]["hwnd"] == "0x111"
    client.capture = _shot([parked, NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client,
                      action="capture", process_name="Notepad")
    assert body["ok"] is True, body
    assert body["target_name"] == "Untitled - Notepad (hwnd=0x111)"


# ---- wait_window ----------------------------------------------------------

async def test_wait_window_until_it_appears(tmp_path, monkeypatch):
    client = _Desk([], [], [NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client,
                      action="wait_window", process_name="NOTEPAD")
    assert body["ok"] is True, body
    assert body["met"] is True and body["timed_out"] is False
    assert body["polls"] == 3 and body["already_there"] is False
    [row] = body["items"]
    assert row["hwnd"] == "0x111" and row["process_name"] == "Notepad.exe"
    assert "exstyle" not in row and "process_path" not in row
    assert "visible_windows" not in body
    # no name filter goes to the agent: old ones match case-sensitively
    assert not client.list_calls[0].get("process_name")


async def test_wait_window_already_there(tmp_path, monkeypatch):
    body = await _run(tmp_path, monkeypatch, _Desk([NOTEPAD]),
                      action="wait_window", process_name="notepad.exe",
                      window_title="untitled", pid=11)
    assert body["met"] is True and body["already_there"] is True, body
    assert body["polls"] == 1


async def test_wait_window_until_it_is_gone(tmp_path, monkeypatch):
    client = _Desk([NOTEPAD], [NOTEPAD], [CALC])
    body = await _run(tmp_path, monkeypatch, client,
                      action="wait_window", window_title="notepad", gone=True)
    assert body["met"] is True and body["condition"] == "gone", body
    assert body["polls"] == 3 and body["already_there"] is True
    assert body["items"] == []


async def test_wait_window_criteria_are_anded_and_a_miss_shows_the_desktop(
        tmp_path, monkeypatch):
    body = await _run(tmp_path, monkeypatch, _Desk([NOTEPAD, CALC]),
                      action="wait_window", process_name="notepad",
                      window_title="calc", timeout_s=0.03)
    assert body["ok"] is True, body
    assert body["met"] is False and body["timed_out"] is True
    assert body["items"] == []
    assert {w["hwnd"] for w in body["visible_windows"]} == {"0x111", "0x222"}


async def test_wait_window_query_matches_title_or_class(tmp_path, monkeypatch):
    client = _Desk([dict(CALC, class_name="ApplicationFrameWindow")])
    body = await _run(tmp_path, monkeypatch, client,
                      action="wait_window", query="applicationframe")
    assert body["met"] is True, body


async def test_wait_window_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(screen, "_WAIT_MAX_S", 0.05, raising=False)
    body = await _run(tmp_path, monkeypatch, _Desk([]),
                      action="wait_window", pid=5, timeout_s=500)
    assert body["timed_out"] is True and body["waited_s"] < 2, body


async def test_wait_window_needs_a_criterion(tmp_path, monkeypatch):
    client = _Desk([NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client, action="wait_window")
    assert body["kind"] == "bad_arg", body
    assert not client.list_calls


@pytest.mark.parametrize("gone", [False, True])
async def test_wait_window_failed_listing_is_an_error(
        tmp_path, monkeypatch, gone):
    client = _Desk()

    async def locked(**_kw):
        return {"ok": False, "error": "machine locked or logged off"}

    client.list_windows = locked
    body = await _run(tmp_path, monkeypatch, client,
                      action="wait_window", pid=11, gone=gone)
    assert body["ok"] is False and "locked" in body["error"], body
    assert "met" not in body


async def test_wait_window_unreadable_listing_is_not_gone(
        tmp_path, monkeypatch):
    client = _Desk()

    async def garbled(**_kw):
        return {"ok": True, "windows_json": ""}

    client.list_windows = garbled
    body = await _run(tmp_path, monkeypatch, client,
                      action="wait_window", pid=11, gone=True)
    assert body["ok"] is False and "met" not in body, body


async def test_wait_window_reports_a_reroute_once(tmp_path, monkeypatch):
    client = _Desk([], [], [], [NOTEPAD])
    listing = client.list_windows

    async def rerouted(**kw):
        _record_routed("/pry.Agent/ListWindows", "lab.user", "lab.kernel")
        return await listing(**kw)

    client.list_windows = rerouted
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call_raw(server, {"action": "wait_window", "pid": 11})
    assert len(body["routed_via"]) == 1, body


async def test_wait_window_old_agent_is_partial(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch, _Desk([], walk=1))
    body = await _call_raw(server, {"action": "wait_window", "pid": 11,
                                    "gone": True})
    assert body["coverage"]["status"] == "partial", body


async def test_wait_window_says_when_rows_are_cut(tmp_path, monkeypatch):
    client = _Desk([NOTEPAD, CALC])
    body = await _run(tmp_path, monkeypatch, client,
                      action="wait_window", query="a", limit=1)
    assert body["matched"] == 2 and len(body["items"]) == 1, body


# ---- scroll ----------------------------------------------------------------

async def test_scroll_at_a_point(tmp_path, monkeypatch):
    client = _Desk()
    body = await _run(tmp_path, monkeypatch, client,
                      action="scroll", x=800, y=400, dy=3, dx=-1, modifiers=2)
    assert body["ok"] is True, body
    [(verb, sent)] = client.sent
    assert verb == "scroll"
    assert (sent["x"], sent["y"], sent["dy"], sent["dx"], sent["modifiers"]) \
        == (800, 400, 3, -1, 2)
    assert not client.list_calls


@pytest.mark.parametrize("args", [
    {}, {"dy": 101}, {"dx": -101},
    {"dy": 1, "x": 5}, {"dy": 1, "hwnd": "0x111", "x": 5, "y": 5}])
async def test_scroll_bad_args_send_nothing(tmp_path, monkeypatch, args):
    client = _Desk([NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client, action="scroll", **args)
    assert body["kind"] == "bad_arg", body
    assert not client.sent


async def test_scroll_a_window_at_its_centre(tmp_path, monkeypatch):
    client = _Desk([NOTEPAD, CALC])
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call_raw(server, {"action": "scroll", "hwnd": "0x111",
                                    "dy": -2})
    assert body["ok"] is True, body
    assert (body["data"]["x"], body["data"]["y"]) == (300, 250)
    assert (client.sent[0][1]["x"], client.sent[0][1]["y"]) == (300, 250)
    assert "lies over" not in json.dumps(body)


async def test_scroll_warns_about_a_window_on_top(tmp_path, monkeypatch):
    overlay = _win(0x501, 50, "overlay.exe", "hud", 0, exstyle="0x80020")
    dialog = _win(0x502, 51, "dialog.exe", "Save?", 1)
    client = _Desk([overlay, dialog, dict(NOTEPAD, z_order=2)])
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call_raw(server, {"action": "scroll", "hwnd": "0x111",
                                    "dy": 1})
    [warning] = [w for w in body["warnings"] if "lies over" in w]
    assert "0x502" in warning and "0x501" not in warning, body


@pytest.mark.parametrize("window,kind", [
    (dict(NOTEPAD, minimized=True), "window_minimized"),
    (dict(NOTEPAD, cloaked=True), "window_not_found"),
    (CALC, "window_not_found")])
async def test_scroll_a_window_that_is_not_on_screen(
        tmp_path, monkeypatch, window, kind):
    client = _Desk([window])
    body = await _run(tmp_path, monkeypatch, client,
                      action="scroll", hwnd="0x111", dy=1)
    assert body["kind"] == kind, body
    assert not client.sent


async def test_scroll_needs_a_new_umagent(tmp_path, monkeypatch):
    client = _Desk(input_version=0)
    body = await _run(tmp_path, monkeypatch, client, action="scroll", dy=1)
    assert body["kind"] == "agent_version", body
    assert "update_target.py" in body["hint"]
    assert not client.sent


@pytest.mark.parametrize("delay_ms,timeout", [(0, None), (100, 40.0)])
async def test_slow_typing_gets_the_time_it_needs(delay_ms, timeout):
    # a cancelled call stops the helper part way through the text
    seen = []

    class _Client(InputMixin):
        input = SimpleNamespace(Type="Type")
        _timeout = 10.0

        async def _call(self, fn, req, timeout=None):
            seen.append(timeout)
            return SimpleNamespace(status=SimpleNamespace(
                ok=True, error="", errno_code=0, kind=""))

    await _Client().input_type("x" * 300, delay_ms=delay_ms)
    assert seen == [timeout]


async def test_input_scroll_wire_request():
    calls = []

    class _Client(InputMixin):
        input = SimpleNamespace(Scroll="Scroll")

        async def _call(self, fn, req):
            calls.append((fn, req))
            return SimpleNamespace(status=SimpleNamespace(
                ok=True, error="", errno_code=0, kind=""))

    res = await _Client().input_scroll(x=4, y=5, dy=2, dx=-3, modifiers=2,
                                       force=True)
    assert res["ok"] is True
    [(fn, req)] = calls
    assert fn == "Scroll"
    assert (req.x, req.y, req.dy, req.dx, req.modifiers, req.force) \
        == (4, 5, 2, -3, 2, True)


# ---- click / type / key ----------------------------------------------------

async def test_click_in_a_windows_client_area(tmp_path, monkeypatch):
    client = _Desk([NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client,
                      action="click", hwnd="0x111", x=10, y=20)
    assert body["ok"] is True, body
    assert (client.sent[0][1]["x"], client.sent[0][1]["y"]) == (118, 151)
    assert (body["x"], body["y"]) == (118, 151)


@pytest.mark.parametrize("args", [{}, {"x": 384, "y": 5}, {"x": 5, "y": 261}])
async def test_click_outside_the_client_area_is_refused(
        tmp_path, monkeypatch, args):
    client = _Desk([NOTEPAD])
    body = await _run(tmp_path, monkeypatch, client,
                      action="click", hwnd="0x111", **args)
    assert body["kind"] == "bad_arg", body
    assert not client.sent


_INPUTS = [{"action": "click", "x": 1, "y": 2},
           {"action": "type", "text": "hello"},
           {"action": "key", "key": "Ctrl+A"}]
_SESSION_0 = {"ok": False, "error": "input: umagent not in active session"}


@pytest.mark.parametrize("args", _INPUTS)
async def test_session_failure_of_an_old_umagent(tmp_path, monkeypatch, args):
    client = _Desk(input_version=0, ack=_SESSION_0)
    body = await _run(tmp_path, monkeypatch, client, **args)
    assert body["kind"] == "agent_version", body
    assert "update_target.py" in body["hint"]
    assert client.sent, "not refused up front"


@pytest.mark.parametrize("args", _INPUTS)
async def test_old_interactive_umagent_still_works(
        tmp_path, monkeypatch, args):
    body = await _run(tmp_path, monkeypatch, _Desk(input_version=0), **args)
    assert body["ok"] is True, body


async def test_click_left_of_the_primary_monitor_needs_a_newer_umagent(
        tmp_path, monkeypatch):
    """Older umagents drop the move for a negative coordinate and would
    click wherever the cursor is."""
    client = _Desk(input_version=0)
    body = await _run(tmp_path, monkeypatch, client,
                      action="click", x=-500, y=100)
    assert body["ok"] is False and body["kind"] == "agent_version", body
    assert "update_target.py" in body["hint"]
    assert not client.sent


async def test_click_left_of_the_primary_monitor_with_a_new_umagent(
        tmp_path, monkeypatch):
    client = _Desk()
    body = await _run(tmp_path, monkeypatch, client,
                      action="click", x=-500, y=100)
    assert body["ok"] is True, body
    assert (client.sent[0][1]["x"], client.sent[0][1]["y"]) == (-500, 100)


async def test_session_failure_of_a_new_umagent_is_not_a_version_problem(
        tmp_path, monkeypatch):
    body = await _run(tmp_path, monkeypatch, _Desk(ack=_SESSION_0),
                      action="key", key="Enter")
    assert body["ok"] is False and body["kind"] == "input_failed", body


@pytest.mark.parametrize("ack", [
    {"agent_kind": "desktop_locked", "error": "input: the desktop is locked"},
    # the helper's own line, which carries no kind
    {"error": "input: the desktop is locked or shows a secure prompt; unlock "
              "it or answer the prompt at the machine, then retry"},
])
async def test_locked_desktop_has_its_own_kind(tmp_path, monkeypatch, ack):
    body = await _run(tmp_path, monkeypatch, _Desk(ack={"ok": False, **ack}),
                      action="click", x=1, y=2)
    assert body["kind"] == "desktop_locked", body
    assert "locked" in body["error"]


async def test_typed_text_stays_out_of_logs_and_errors(tmp_path, monkeypatch):
    secret = "hunter2-Sup3rSecret"
    client = _Desk(ack={"ok": False, "error": "input: SendInput failed"})
    ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call_raw(server, {"action": "type", "text": secret})
    assert body["ok"] is False
    assert secret not in json.dumps(body)
    assert ctx.session.tool_log
    for call in ctx.session.tool_log:
        assert secret not in json.dumps([call.args, call.error], default=str)


# ---- surface ----------------------------------------------------------------

async def test_new_verbs_are_published_with_help(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch, _Desk())
    tools = {t.name: t for t in await server.list_tools()}
    props = tools["desktop_manage"].parameters["properties"]
    assert {"wait_window", "scroll"} <= set(props["action"]["enum"])
    for name in ("gone", "timeout_s", "dy", "dx"):
        assert props[name].get("description"), name
    for verb in ("wait_window", "scroll"):
        body = await _call(server, {"action": "actions", "verb": verb})
        assert "example" in json.dumps(body), body
