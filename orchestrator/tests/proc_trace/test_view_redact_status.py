"""proc_trace: per-class row rendering, registry secret redaction, coverage wording from
the newer loss fields, and status mapping with and without those fields.

The unit cases call the helpers directly; the end-to-end cases run trace_manage against
the fake agent, which now reports the loss fields because the proto has them.
"""
from __future__ import annotations

import json

import pytest

from pry._redact import REDACTION_TOKEN
from pry.trace import models as M
from pry.trace import redact as R
from pry.trace import view as V

from .fake_trace import FakeEvent, TraceHarness
from .test_trace_verbs import call, finish, mk, start_session


# ------------------------------------------------------------------- view --

def test_file_rename_shows_both_paths() -> None:
    display, brief = V.describe_row("file", "set_information", "C:\\a.txt", "C:\\b.txt", {})
    assert display == "C:\\a.txt -> C:\\b.txt" and brief == {}


def test_file_write_shows_its_path_and_offsets() -> None:
    display, brief = V.describe_row("file", "write", "C:\\a.bin", "",
                                    {"offset": 4096, "length": 512, "payload_id": 7})
    assert display == "C:\\a.bin"
    assert brief == {"offset": 4096, "length": 512}


def test_registry_value_shows_key_value_and_preview() -> None:
    display, brief = V.describe_row("reg", "set_value", "HKCU\\Software\\Run", "Updater",
                                    {"type": "REG_SZ", "preview_text": "C:\\u.exe",
                                     "data_truncated": True})
    assert display == 'HKCU\\Software\\Run [Updater] = "C:\\u.exe"'
    assert brief["value_name"] == "Updater" and brief["value_type"] == "REG_SZ"
    assert brief["value_preview"] == '"C:\\u.exe"' and brief["data_truncated"] is True


def test_registry_binary_value_shows_a_short_hex_preview() -> None:
    display, brief = V.describe_row("reg", "query_value", "HKLM\\X", "Blob",
                                    {"type": "REG_BINARY", "preview_hex": "AB" * 40})
    assert display.endswith("= hex:" + "AB" * 14 + "A...")      # 32 characters, cut with "..."
    assert brief["value_preview"] == "hex:" + "AB" * 14 + "A..."


def test_registry_delete_and_key_operations_have_no_preview() -> None:
    assert V.describe_row("reg", "delete_value", "HKCU\\A", "v", {})[0] == "HKCU\\A [v]"
    assert V.describe_row("reg", "rename_key", "HKCU\\A", "HKCU\\B", {})[0] == "HKCU\\A -> HKCU\\B"
    display, brief = V.describe_row("reg", "open_key", "HKCU\\A", "", {"desired_access": "0x1"})
    assert display == "HKCU\\A" and brief == {"key": "HKCU\\A"}


def test_secret_registry_value_is_withheld_in_the_display_and_brief() -> None:
    display, brief = V.describe_row("reg", "set_value", "HKCU\\App", "ApiKey",
                                    {"preview_text": REDACTION_TOKEN}, value_secret=True)
    assert display == f"HKCU\\App [ApiKey] = {REDACTION_TOKEN}"
    assert brief["value_preview"] == REDACTION_TOKEN and brief["value_name"] == "ApiKey"


def test_handle_shows_source_target_access_and_suspicious() -> None:
    display, brief = V.describe_row(
        "handle", "process_handle", "C:\\victim.exe(4242)", "C:\\evil.exe(1000)",
        {"object": "process", "operation": "create",
         "access_names": ["PROCESS_VM_WRITE", "PROCESS_CREATE_THREAD"], "suspicious": True,
         "remote": True})
    assert display == ("C:\\evil.exe(1000) -> C:\\victim.exe(4242) "
                       "[PROCESS_VM_WRITE, PROCESS_CREATE_THREAD] SUSPICIOUS")
    assert brief["source"] == "C:\\evil.exe(1000)" and brief["target"] == "C:\\victim.exe(4242)"
    assert brief["suspicious"] is True and brief["remote"] is True


def test_handle_access_falls_back_to_the_mask_when_no_names_are_given() -> None:
    _display, brief = V.describe_row("handle", "process_handle", "T(1)", "S(2)",
                                     {"object": "process", "original_access": 0x20 | 0x2})
    assert brief["access"] == ["PROCESS_CREATE_THREAD", "PROCESS_VM_WRITE"]
    assert brief["suspicious"] is False


def test_unnamed_access_bits_are_shown_in_hex() -> None:
    assert V.process_access_names(0x80000000 | 0x20) == ["PROCESS_VM_WRITE", "0x80000000"]
    assert V.process_access_names("not a number") == []


def test_thread_handle_without_names_shows_no_access_names() -> None:
    display, brief = V.describe_row("handle", "thread_handle", "T(1)", "S(2)",
                                    {"object": "thread", "original_access": 0x10})
    assert brief["access"] == [] and display == "S(2) -> T(1)"


def test_unrendered_classes_keep_their_path_and_text_detail_has_no_brief() -> None:
    assert V.describe_row("proc", "create", "C:\\a.exe", "", {}) == ("C:\\a.exe", {})
    assert V.describe_row("file", "write", "C:\\a", "", "not json") == ("C:\\a", {})


# ------------------------------------------------------------- redaction --

@pytest.mark.parametrize("name, secret", [
    ("ApiKey", True), ("api_key", True), ("Password", True), ("ConnectionString", True),
    ("connection string", True), ("AccessToken", True), ("Key", True), ("Credential", True),
    ("Updater", False), ("KeyboardLayout", False), ("", False),
])
def test_value_names_that_look_secret(name, secret) -> None:
    assert R.value_name_is_secret(name) is secret


def test_registry_data_under_a_secret_value_name_is_withheld_unless_values_revealed() -> None:
    detail = json.dumps({"type": "REG_SZ", "preview_text": "Server=db;Password=pw-9",
                         "preview_hex": "5365"})
    obj, n = R.redact_detail(detail, frozenset(), value_name="ConnectionString")
    assert obj["preview_text"] == REDACTION_TOKEN and obj["preview_hex"] == REDACTION_TOKEN
    assert obj["type"] == "REG_SZ" and n >= 2
    shown, _n = R.redact_detail(detail, frozenset({"values"}), value_name="ConnectionString")
    assert shown["preview_text"] == "Server=db;Password=pw-9"


def test_registry_data_under_an_ordinary_value_name_is_not_withheld() -> None:
    detail = json.dumps({"type": "REG_SZ", "preview_text": "C:\\u.exe"})
    obj, n = R.redact_detail(detail, frozenset(), value_name="Updater")
    assert obj["preview_text"] == "C:\\u.exe" and n == 0


def test_a_key_path_alone_does_not_hide_its_values() -> None:
    # "KeyboardLayout" is a key path, not a value name: nothing under it is hidden
    detail = json.dumps({"type": "REG_DWORD", "preview_text": "1"})
    obj, _n = R.redact_detail(detail, frozenset(), value_name="")
    assert obj["preview_text"] == "1"


def test_preview_is_withheld_for_a_secret_value() -> None:
    assert R.redact_preview(b"hunter2", frozenset(), withhold=True) == (REDACTION_TOKEN, "", 1)
    text, hexed, n = R.redact_preview(b"hunter2", frozenset({"values"}), withhold=True)
    assert text == "hunter2" and hexed and n == 0


# ----------------------------------------------- rows end to end (tool path) --

async def test_registry_secret_is_hidden_in_rows_and_revealed_only_by_values(tmp_path) -> None:
    secret_detail = json.dumps({"type": "REG_SZ", "preview_text": "Server=db;Password=pw-9"})
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["reg"]))["session"]
            h.agent.sessions[sid].events.extend([
                FakeEvent(seq=1, cls="reg", op="set_value", path="HKCU\\Software\\App",
                          path2="ConnectionString", detail=secret_detail, t_offset=1,
                          preview=b"Server=db;Password=pw-9"),
                FakeEvent(seq=2, cls="reg", op="set_value", path="HKCU\\Software\\App",
                          path2="Updater", detail=json.dumps({"type": "REG_SZ",
                                                              "preview_text": "C:\\u.exe"}),
                          t_offset=2),
            ])
            hidden = await call(srv, {"action": "events", "session_id": sid, "profile": "full",
                                      "verbosity": "full"})
            shown = await call(srv, {"action": "events", "session_id": sid, "profile": "full",
                                     "verbosity": "full", "reveal": ["values"]})
        finally:
            await finish(ctx, client)
    dumped = json.dumps(hidden)
    assert "pw-9" not in dumped and "Password=" not in dumped
    secret_row, plain_row = hidden["data"]["rows"]
    assert secret_row["path"] == f"HKCU\\Software\\App [ConnectionString] = {REDACTION_TOKEN}"
    assert secret_row["brief"]["value_preview"] == REDACTION_TOKEN
    assert secret_row["preview_text"] == REDACTION_TOKEN
    assert plain_row["path"] == 'HKCU\\Software\\App [Updater] = "C:\\u.exe"'
    assert "pw-9" in json.dumps(shown)


async def test_handle_and_rename_rows_render_their_class_view(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file", "handle"]))["session"]
            h.agent.sessions[sid].events.extend([
                FakeEvent(seq=1, cls="file", op="set_information", path="C:\\a.txt",
                          path2="C:\\b.txt", t_offset=1),
                FakeEvent(seq=2, cls="handle", op="process_handle",
                          path="C:\\victim.exe(4242)", path2="C:\\evil.exe(1000)", t_offset=2,
                          detail=json.dumps({"object": "process", "operation": "create",
                                             "access_names": ["PROCESS_VM_WRITE"],
                                             "suspicious": True})),
            ])
            body = await call(srv, {"action": "events", "session_id": sid, "profile": "full"})
        finally:
            await finish(ctx, client)
    rename, handle = body["data"]["rows"]
    assert rename["path"] == "C:\\a.txt -> C:\\b.txt" and rename["repeat"] == 1
    assert handle["path"] == ("C:\\evil.exe(1000) -> C:\\victim.exe(4242) "
                              "[PROCESS_VM_WRITE] SUSPICIOUS")
    assert set(body["data"]["rows"][0]) == {"id", "t", "pid", "tid", "cls", "op", "res",
                                            "path", "repeat"}


# ------------------------------------------------------- coverage wording --

async def _events_body(srv, sid: str) -> dict:
    return await call(srv, {"action": "events", "session_id": sid, "profile": "full"})


async def test_a_clean_session_reports_complete_with_no_loss(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            body = await _events_body(srv, sid)
        finally:
            await finish(ctx, client)
    assert body["data"]["coverage"] == "complete" and body["coverage"]["status"] == "complete"
    assert body["data"]["coverage_notes"] == []
    loss = dict(body["data"]["loss"])
    syscall = loss.pop("syscall")          # reported False before the proto has the syscall fields
    assert loss == {"known": True, "unknown_records": 0, "payload_dropped": 0,
                    "informer_dropped": 0, "informer_dropped_by": {}, "scope": M.LOSS_SCOPE}
    assert syscall["reported"] is False or (syscall["counted_total"] == 0
                                            and syscall["toctou"] == 0)


async def test_payload_loss_makes_events_partial_and_says_so(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            h.agent.sessions[sid].payload_dropped = 2
            body = await _events_body(srv, sid)
        finally:
            await finish(ctx, client)
    assert body["data"]["coverage"] == "partial" and body["coverage"]["status"] == "partial"
    assert "records_lost" in body["coverage"]["limits"]
    assert body["data"]["loss"]["payload_dropped"] == 2
    assert "NOT the whole" in body["data"]["hint"] and "complete" not in body["data"]["hint"].lower()


async def test_coverage_notes_are_listed_and_make_the_answer_partial(tmp_path) -> None:
    note = "partial FILE coverage: volumes mounted after the session started are not traced"
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file"]))["session"]
            h.agent.sessions[sid].coverage_notes = [note]
            body = await _events_body(srv, sid)
            summary = await call(srv, {"action": "summary", "session_id": sid})
            status = await call(srv, {"action": "status"})
        finally:
            await finish(ctx, client)
    assert body["data"]["coverage"] == "partial" and body["data"]["coverage_notes"] == [note]
    assert "coverage_notes" in body["coverage"]["limits"]
    assert note in body["data"]["hint"]
    assert summary["data"]["coverage"] == "partial" and summary["data"]["coverage_notes"] == [note]
    assert status["data"]["coverage"] == "partial" and status["data"]["partial_sessions"] == [sid]
    assert status["coverage"]["status"] == "partial"


async def test_status_carries_informer_drops_per_informer(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            sid = (await start_session(srv, classes=["file", "reg", "handle"]))["session"]
            fake = h.agent.sessions[sid]
            fake.unknown_records = 3
            fake.informer_dropped = [0, 2, 0, 0]          # FILE, REG, HANDLE, OBJECT
            status = await call(srv, {"action": "status", "session_id": sid})
        finally:
            await finish(ctx, client)
    (view,) = status["data"]["sessions"]
    assert view["unknown_records"] == 3 and view["informer_dropped"] == 2
    assert view["informer_dropped_by"] == {"file": 0, "reg": 2, "handle": 0, "object": 0}
    assert status["data"]["coverage"] == "partial"
    assert "informer" in status["data"]["hint"]


async def test_an_agent_without_the_loss_fields_is_zero_loss_not_an_error(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        original = client.trace_status

        async def older_agent(session_id: str = "") -> dict:
            res = await original(session_id)
            for s in res.get("sessions") or []:
                for key in ("unknown_records", "payload_dropped", "informer_dropped",
                            "coverage_notes"):
                    s.pop(key, None)
            return res

        setattr(client, "trace_status", older_agent)      # instance override: the older-agent answer
        try:
            sid = (await start_session(srv, classes=["proc"]))["session"]
            h.agent.sessions[sid].payload_dropped = 5          # the old agent cannot say so
            status = await call(srv, {"action": "status", "session_id": sid})
            body = await _events_body(srv, sid)
        finally:
            await finish(ctx, client)
    (view,) = status["data"]["sessions"]
    assert view["unknown_records"] == 0 and view["informer_dropped"] == 0
    assert view["coverage_notes"] == []
    assert body["data"]["loss"]["known"] is True and body["data"]["coverage"] == "complete"


async def test_profile_list_describes_the_presets(tmp_path) -> None:
    async with TraceHarness() as h:
        client = await h.client()
        srv, ctx = mk(tmp_path, client)
        try:
            body = await call(srv, {"action": "profile_list"})
        finally:
            await finish(ctx, client)
    rows = {r["name"]: r for r in body["data"]["profiles"]}
    for preset in ("persistence", "injection", "ransomware"):
        assert rows[preset]["builtin"] is True and rows[preset]["description"]
        assert rows[preset]["description"] == M.PROFILE_PRESETS[preset]


# ----------------------------------------------------------- loss helpers --

def test_session_loss_reads_lists_scalars_and_bad_values_safely() -> None:
    loss = M.session_loss({"unknown_records": "4", "payload_dropped": None,
                           "informer_dropped": [1, 0, 0, 3],
                           "coverage_notes": ["  a   note  ", "", None, "x" * 500]})
    assert loss["unknown_records"] == 4 and loss["payload_dropped"] == 0
    assert loss["informer_dropped"] == 4
    assert loss["informer_dropped_by"] == {"file": 1, "reg": 0, "handle": 0, "object": 3}
    assert loss["coverage_notes"] == ["a note", "x" * 200]       # blanks and None dropped, cut at 200
    assert M.session_loss({"informer_dropped": 7})["informer_dropped"] == 7
    assert M.session_loss({"unknown_records": "many"})["unknown_records"] == 0
    assert M.session_loss(None) == M.empty_loss()


def test_partial_wording_never_says_complete() -> None:
    loss = M.session_loss({"payload_dropped": 1, "coverage_notes": ["gap in FILE"]})
    status, limits = M.coverage_status("complete", loss=loss)
    assert status == "partial" and {"records_lost", "coverage_notes"} <= set(limits)
    hint = M.coverage_hint(status, loss=loss)
    assert "NOT the whole" in hint and "gap in FILE" in hint and "complete" not in hint.lower()
    assert M.coverage_status("unknown", loss=loss)[0] == "unknown"
    assert M.coverage_status("complete", loss=M.empty_loss()) == ("complete", [])
