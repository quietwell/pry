"""proc_trace: redaction, export naming/streams and profile helpers (pure units)."""
from __future__ import annotations

import json

import pytest

from pry.trace import models
from pry.trace.export import ExportError, StreamSink, confine, safe_name, validate_sha256
from pry.trace.profiles import diff_counts, validate_profile
from pry.trace.redact import (REVEAL_CATEGORIES, normalize_reveal, redact_cmdline,
                              redact_detail, redact_path, redact_preview)

from pry._redact import REDACTION_TOKEN

NONE = frozenset()


# ------------------------------------------------------------------ redaction --

@pytest.mark.parametrize("cmd, secret", [
    ("mysql.exe -pHunter2 -u root", "Hunter2"),
    ("tool.exe --password hunter3 --verbose", "hunter3"),
    ("tool.exe --password=hunter4", "hunter4"),
    ("ps.exe -Password 'hunter5'", "hunter5"),
    ("curl.exe -H Authorization: Bearer abcdef0123456789", "abcdef0123456789"),
    ("x.exe --token abc-def-ghi", "abc-def-ghi"),
])
def test_command_line_secrets_are_redacted(cmd: str, secret: str) -> None:
    out, n = redact_cmdline(cmd, NONE)
    assert secret not in out and REDACTION_TOKEN in out and n >= 1


def test_plain_command_line_is_untouched() -> None:
    out, n = redact_cmdline("notepad.exe C:\\Users\\bob\\notes.txt", NONE)
    assert out == "notepad.exe C:\\Users\\bob\\notes.txt" and n == 0


def test_long_base64_blob_is_redacted() -> None:
    blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbg=="
    out, n = redact_cmdline(f"powershell -EncodedCommand {blob}", NONE)
    assert blob not in out and n >= 1


def test_query_token_in_a_path_is_redacted() -> None:
    out, n = redact_path("https://h.example/x?token=s3cr3tvalue&a=1", NONE)
    assert "s3cr3tvalue" not in out and "a=1" in out and n >= 1
    out2, n2 = redact_path("C:\\cache\\x.bin?api_key=abc123xyz", NONE)
    assert "abc123xyz" not in out2 and n2 >= 1


def test_paths_are_returned_unchanged_when_revealed() -> None:
    value = "C:\\cache\\x.bin?api_key=abc123xyz"
    assert redact_path(value, frozenset({"paths"})) == (value, 0)


def test_detail_object_keys_and_registry_data_are_redacted() -> None:
    detail = json.dumps({"password": "pw-value", "cmdline": "tool.exe -pHunter9",
                         "note": "ok", "nested": [{"token": "tok-value"}]})
    obj, n = redact_detail(detail, NONE)
    assert obj["password"] == REDACTION_TOKEN and obj["note"] == "ok"
    assert "Hunter9" not in obj["cmdline"] and obj["nested"][0]["token"] == REDACTION_TOKEN
    assert n >= 3


def test_registry_value_data_under_a_sensitive_name_is_redacted() -> None:
    detail = json.dumps({"path": "HKCU\\Software\\Vendor\\Credentials", "name": "pw",
                         "data": "hunter-registry", "type": "REG_SZ"})
    obj, n = redact_detail(detail, NONE)
    assert obj["data"] == REDACTION_TOKEN and obj["type"] == "REG_SZ" and n >= 1


def test_non_json_detail_is_scrubbed_as_text() -> None:
    obj, n = redact_detail("Authorization: Basic dXNlcjpwYXNz", NONE)
    assert "dXNlcjpwYXNz" not in obj and n >= 1


def test_reveal_categories_un_redact_their_own_fields_only() -> None:
    detail = json.dumps({"password": "pw-value", "cmdline": "tool.exe -pHunter9"})
    obj, _ = redact_detail(detail, frozenset({"cmdline"}))
    assert obj["password"] == REDACTION_TOKEN and "Hunter9" in obj["cmdline"]
    raw, n = redact_detail(detail, frozenset({"detail"}))
    assert raw == detail and n == 0
    cmd, n2 = redact_cmdline("tool.exe -pHunter9", frozenset({"cmdline"}))
    assert cmd == "tool.exe -pHunter9" and n2 == 0


def test_preview_text_is_scrubbed_and_hex_withheld_by_default() -> None:
    raw = b"user=bob password=Passw0rdLong123 " + bytes([0, 1, 2])
    text, hexed, n = redact_preview(raw, NONE)
    assert "Passw0rdLong123" not in text and hexed == "" and n >= 0
    assert "user=bob" in text
    text2, hexed2, n2 = redact_preview(raw, frozenset({"values"}))
    assert text2.startswith("user=bob") and hexed2 == raw.hex() and n2 == 0


def test_normalize_reveal_rules() -> None:
    assert normalize_reveal(None) == frozenset()
    assert normalize_reveal("cmdline, detail") == frozenset({"cmdline", "detail"})
    assert normalize_reveal(["ALL"]) == frozenset(REVEAL_CATEGORIES)
    with pytest.raises(ValueError):
        normalize_reveal(["passwords"])
    with pytest.raises(PermissionError):
        normalize_reveal(["cmdline"], allow_reveal=False)
    assert normalize_reveal([], allow_reveal=False) == frozenset()


# --------------------------------------------------------------------- export --

@pytest.mark.parametrize("raw, expect", [
    ("events.jsonl", "events.jsonl"),
    ("../../evil.txt", "evil.txt"),
    ("..\\..\\evil.txt", "evil.txt"),
    ("C:\\Windows\\x.bin", "x.bin"),
    ("CON", "_CON"),
    (".hidden", "hidden"),
])
def test_safe_name_reduces_hostile_names(raw: str, expect: str) -> None:
    name, changed = safe_name(raw, fallback="export.bin")
    assert name == expect
    assert changed is (name != raw)


def test_safe_name_falls_back_when_nothing_is_left() -> None:
    assert safe_name("../..", fallback="export.jsonl") == ("export.jsonl", True)
    assert safe_name("", fallback="x") == ("x", True)


def test_confine_refuses_escape(tmp_path) -> None:
    export = tmp_path / "export"
    export.mkdir()
    assert confine(export, "ok.jsonl").parent == export.resolve()
    with pytest.raises(ExportError):
        confine(export, "../escape.txt")


def test_stream_sink_writes_in_order_and_renames_on_finish(tmp_path) -> None:
    sink = StreamSink(tmp_path / "out.bin", cap=100)
    sink.write(b"abc", 0)
    sink.write(b"de", 3)
    info = sink.finish()
    assert (tmp_path / "out.bin").read_bytes() == b"abcde"
    assert info["bytes"] == 5 and not (tmp_path / "out.bin.partial").exists()


def test_stream_sink_refuses_gaps_and_overruns_and_aborts_cleanly(tmp_path) -> None:
    sink = StreamSink(tmp_path / "a.bin", cap=4)
    sink.write(b"ab", 0)
    with pytest.raises(ExportError) as gap:
        sink.write(b"cd", 5)
    assert gap.value.kind == "integrity"
    with pytest.raises(ExportError) as big:
        sink.write(b"cdef", 2)
    assert big.value.kind == "too_large"
    sink.abort()
    assert not (tmp_path / "a.bin.partial").exists() and not (tmp_path / "a.bin").exists()


def test_validate_sha256() -> None:
    good = "a" * 64
    assert validate_sha256(good.upper()) == good
    for bad in ("", "../x", "g" * 64, "a" * 63):
        with pytest.raises(ValueError):
            validate_sha256(bad)


# -------------------------------------------------------------------- profiles --

def test_validate_profile_normalises_a_good_profile() -> None:
    prof, problem = validate_profile({"rules": [{"action": "exclude", "cls": "reg",
                                                 "ops": ["query"], "reason": "noisy"}],
                                      "collapse_window_ms": 250, "dedupe_keys": ["cls"]},
                                     name="mine")
    assert problem == "" and prof["name"] == "mine" and prof["builtin"] is False
    assert prof["rules"][0]["action"] == "exclude" and prof["collapse_window_ms"] == 250


@pytest.mark.parametrize("obj, name, fragment", [
    ({"rules": []}, "overview", "builtin"),
    ({"rules": []}, "bad name!", "profile name"),
    ({"rules": [{"action": "delete"}]}, "p1", "action"),
    ({"rules": [{"action": "include", "cls": "network"}]}, "p1", "cls"),
    ({"rules": [{"action": "include", "extra": 1}]}, "p1", "unknown key"),
    ({"rules": [{"action": "include"}] * 65}, "p1", "at most"),
    ({"rules": [], "dedupe_keys": ["secret"]}, "p1", "dedupe_keys"),
    ({"rules": [], "collapse_window_ms": 10**9}, "p1", "collapse_window_ms"),
    ({"rules": [], "surprise": 1}, "p1", "unknown profile key"),
    ("not an object", "p1", "JSON object"),
    ({"name": "a", "rules": []}, "b", "different"),
])
def test_validate_profile_refusals(obj, name, fragment) -> None:
    prof, problem = validate_profile(obj, name=name)
    assert prof is None and fragment in problem


def test_diff_counts_reports_what_the_profile_hid() -> None:
    profiled = {"total_matching": 7, "collapsed": 2,
                "suppressed": [{"reason": "handle-benign", "count": 3}]}
    full = {"total_matching": 10, "collapsed": 0, "suppressed": []}
    out = diff_counts("overview", profiled, full)
    assert out["hidden_by_profile"] == 3 and out["matching_full"] == 10
    assert out["suppressed_by_profile"] == [{"reason": "handle-benign", "count": 3}]
    assert out["suppressed_by_full"] == [] and out["collapsed_by_profile"] == 2


def test_filetime_to_iso_is_utc_and_refuses_unset_values() -> None:
    assert models.filetime_to_iso(0) == "" and models.filetime_to_iso(None) == ""
    assert models.filetime_to_iso(-5) == "" and models.filetime_to_iso("junk") == ""
    assert models.filetime_to_iso(116444736000000000) == "1970-01-01T00:00:00.000Z"


def test_coverage_status_demotes_on_loss_and_never_claims_complete_unknown() -> None:
    assert models.coverage_status("complete") == ("complete", [])
    assert models.coverage_status("complete", dropped=3) == ("partial", ["ring_overwrite"])
    assert models.coverage_status("complete", gaps=1) == ("partial", ["gaps_recorded"])
    status, limits = models.coverage_status("")
    assert status == "unknown" and "coverage_not_established" in limits
    assert models.coverage_hint("complete") == ""
    assert "NOT" in models.coverage_hint("partial", dropped=2)
