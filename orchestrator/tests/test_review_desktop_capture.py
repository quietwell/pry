"""``desktop_manage``: a window capture needs a window, and a cut-off child
walk is disclosed when windows are grouped by thread."""
from __future__ import annotations

import json

from test_window_tree import _build, _call, _FakeClient


class _Client(_FakeClient):
    truncated = False

    async def capture_screen(self, **kw):
        self.captured = kw
        return {"ok": False, "error": "stop here"}

    async def list_windows(self, **_kw):
        return {"ok": True, "windows_json": json.dumps({"processes": [
            {"pid": 1, "process_name": "a.exe", "windows": [
                {"hwnd": "0x1", "tid": 5, "children": [],
                 "children_truncated": self.truncated}]}]})}


async def test_window_mode_without_a_window_is_refused(tmp_path, monkeypatch):
    client = _Client()
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call(server, {"action": "capture", "mode": "window"})
    assert body["kind"] == "bad_arg" and "hwnd=" in body["error"]
    assert not hasattr(client, "captured")
    await _call(server, {"action": "capture", "mode": "window", "pid": 4})
    assert client.captured["mode"] == "window"
    await _call(server, {"action": "capture"})
    assert client.captured["mode"] == "desktop"


async def test_window_by_thread_discloses_a_cut_off_walk(
        tmp_path, monkeypatch):
    client = _Client()
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    args = {"action": "window_by_thread", "include_children": True}
    for client.truncated in (True, False):
        raw = await server.call_tool("desktop_manage", args)
        body = raw.structured_content or json.loads(raw.content[0].text)
        assert body["ok"] is True, body
        if client.truncated:
            assert body["coverage"]["status"] == "partial"
            assert "cut off" in " ".join(body["warnings"])
        else:
            assert "coverage" not in body and not body.get("warnings")
