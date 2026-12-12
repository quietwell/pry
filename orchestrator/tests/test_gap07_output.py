"""Item 7 — command output handling.

The capability was already there: ``file_manage(action='grep_artifact')``
does regex-with-context over a spilled artifact locally. The defect was
discoverability — ``_spill.py``'s ``replay_hint`` named only
``read_artifact(offset=0)``, so at the one moment a caller held a
truncated multi-megabyte command output, it told them to page through it
from the first byte.

Covered here:

* 7a — the hint is content-type aware and names ``grep_artifact`` for
  text payloads (and does NOT suggest grep over a hex blob).
* 7b — ``read_slice`` can read from the END (``tail_lines`` /
  ``tail_bytes``), line-aligned, without the caller learning the size.
* 7c — ``apply_output_filter`` filters inline and never becomes the only
  copy of the output.
"""
from __future__ import annotations

import json

import pytest

from pry.mcp._spill import (_replay_hint, maybe_spill, read_slice,
                            store_text)
from pry.mcp.tools.exec_ import _filter_text, apply_output_filter


# ----------------------------------------------------------- 7a ----

def test_replay_hint_text_names_grep_artifact():
    """The whole point: a spilled command output must advertise search."""
    h = _replay_hint("ab" * 32, "text")
    assert "grep_artifact" in h
    assert "tail_lines=50" in h
    assert "offset=0" in h


def test_replay_hint_jsonl_keeps_row_paging():
    h = _replay_hint("ab" * 32, "jsonl")
    assert "page=0" in h and "page_size=64" in h
    assert "grep_artifact" not in h


def test_replay_hint_binary_does_not_suggest_grep():
    """Regex over a hex blob is the wrong advice."""
    for ct in ("hex", "bin", "json"):
        h = _replay_hint("ab" * 32, ct)
        assert "grep_artifact" not in h, ct
        assert "offset=0" in h, ct


def test_spilled_stdout_hint_is_searchable(tmp_path):
    """End to end through maybe_spill: a big stdout spills as text and
    the envelope's replay_hint names grep_artifact."""
    env = {"ok": True, "tool": "exec_manage", "action": "run_cmd",
           "data": {"stdout": "x" * 200_000, "exit_code": 0}}
    assert maybe_spill(env, budget_bytes=4096, spill_dir=tmp_path) is not None
    art = env["artifact"]
    assert art["content_type"] == "text"
    assert art["field"] == "stdout"
    assert "grep_artifact" in art["replay_hint"]
    assert art["sha256"] in art["replay_hint"]


# ----------------------------------------------------------- 7b ----

def _write_lines(tmp_path, n: int) -> str:
    text = "\n".join(f"line {i:05d}" for i in range(n)) + "\n"
    return store_text(text, tmp_path)["sha256"]


def test_tail_lines_reads_from_the_end(tmp_path):
    sha = _write_lines(tmp_path, 1000)
    out = read_slice(sha, tmp_path, tail_lines=5)
    assert out["tail"] is True
    lines = out["text"].splitlines()
    assert lines == [f"line {i:05d}" for i in range(995, 1000)]
    assert out["lines_returned"] == 5
    assert out["from_offset"] > 0
    assert out["size"] > out["length"]


def test_tail_lines_is_line_aligned(tmp_path):
    """The first line returned must be whole, not a fragment."""
    sha = _write_lines(tmp_path, 500)
    out = read_slice(sha, tmp_path, tail_lines=3)
    assert out["text"].startswith("line 00497")


def test_tail_lines_larger_than_file_returns_all(tmp_path):
    sha = _write_lines(tmp_path, 4)
    out = read_slice(sha, tmp_path, tail_lines=999)
    assert out["from_offset"] == 0
    assert len(out["text"].splitlines()) == 4


def test_tail_bytes_is_exact(tmp_path):
    sha = store_text("abcdefghij", tmp_path)["sha256"]
    out = read_slice(sha, tmp_path, tail_bytes=4)
    assert out["text"] == "ghij"
    assert out["from_offset"] == 6


def test_tail_with_offset_is_bad_arg(tmp_path):
    sha = _write_lines(tmp_path, 10)
    with pytest.raises(ValueError, match="mutually exclusive"):
        read_slice(sha, tmp_path, offset=5, tail_lines=2)


def test_plain_ranged_read_unchanged(tmp_path):
    """The pre-existing contract must not shift."""
    sha = store_text("0123456789", tmp_path)["sha256"]
    out = read_slice(sha, tmp_path, offset=2, length=3)
    assert out["text"] == "234"
    assert out["offset"] == 2
    assert "tail" not in out
    assert out["next_offset"] == 5


# ----------------------------------------------------------- 7c ----

def test_filter_text_grep_keeps_matching_lines():
    text = "\n".join(["alpha", "ERROR one", "beta", "ERROR two", "gamma"])
    out, lin, lout, m = _filter_text(text, grep="ERROR", grep_context=0,
                                     tail_lines=0)
    assert lin == 5
    assert m == 2
    assert out.splitlines() == ["ERROR one", "ERROR two"]
    assert lout == 2


def test_filter_text_context_merges_without_duplicates():
    text = "\n".join(["a", "HIT", "b", "HIT", "c"])
    out, _lin, lout, m = _filter_text(text, grep="HIT", grep_context=1,
                                      tail_lines=0)
    # Windows round both hits overlap on "b" — it must appear once.
    assert out.splitlines() == ["a", "HIT", "b", "HIT", "c"]
    assert lout == 5
    assert m == 2


def test_filter_text_tail_applies_after_grep():
    text = "\n".join(f"HIT {i}" for i in range(10))
    out, _lin, lout, _m = _filter_text(text, grep="HIT", grep_context=0,
                                       tail_lines=3)
    assert out.splitlines() == ["HIT 7", "HIT 8", "HIT 9"]
    assert lout == 3


def test_filter_no_match_is_empty_and_says_so(tmp_path):
    r = {"stdout": "\n".join(f"line {i}" for i in range(5000))}
    apply_output_filter(r, grep="NOPE_NOT_PRESENT", spill_dir=tmp_path)
    assert r["stdout"] == ""
    f = r["filter"]
    assert f["matches"] == 0
    assert f["lines_out"] == 0
    assert f["lines_in"] == 5000
    # An empty filter result must never read as empty command output.
    assert "empty FILTER result" in f["hint"]
    assert "grep_artifact" in f["hint"]


def test_filter_stores_the_unfiltered_output(tmp_path):
    """A filter must never be the only copy."""
    full = "\n".join(f"line {i}" for i in range(5000))
    r = {"stdout": full}
    apply_output_filter(r, grep="line 4999", spill_dir=tmp_path)
    assert r["stdout"] == "line 4999"
    sha = r["filter"]["unfiltered"]["stdout"]["sha256"]
    # The complete output is retrievable.
    back = read_slice(sha, tmp_path, offset=0)
    assert back["text"] == full


def test_filter_leaves_small_output_alone_but_reports_it(tmp_path):
    r = {"stdout": "one\ntwo\nthree"}
    apply_output_filter(r, grep="two", spill_dir=tmp_path)
    assert r["stdout"] == "two"
    # Too small to be worth a stored copy — and the note says so rather
    # than implying a sha exists.
    assert "unfiltered" not in r["filter"]
    assert "no full copy was stored" in r["filter"]["note"]


def test_filter_is_a_noop_without_args(tmp_path):
    r = {"stdout": "untouched\noutput"}
    before = dict(r)
    apply_output_filter(r, spill_dir=tmp_path)
    assert r == before
    assert "filter" not in r


def test_filter_applies_per_field_independently(tmp_path):
    """A pattern that hits only stderr must not silently empty stdout's
    accounting — both fields are filtered and both are reported."""
    r = {"stdout": "a\nb\nKEEP\n", "stderr": "x\ny\n"}
    apply_output_filter(r, grep="KEEP", spill_dir=tmp_path)
    assert r["stdout"] == "KEEP"
    assert r["stderr"] == ""
    assert set(r["filter"]["fields"]) == {"stdout", "stderr"}
    assert r["filter"]["lines_in"] == 5


def test_filter_covers_detached_tail_and_console_fields(tmp_path):
    for field in ("tail", "stdout_tail", "stderr_tail", "data",
                  "partial_output"):
        r = {field: "a\nHIT\nb"}
        apply_output_filter(r, grep="HIT", spill_dir=tmp_path)
        assert r[field] == "HIT", field
        assert field in r["filter"]["fields"]


def test_filter_line_cap(tmp_path):
    """A pattern matching everything must not defeat the point."""
    from pry.mcp.tools.exec_ import _FILTER_LINE_CAP
    r = {"stdout": "\n".join(f"x{i}" for i in range(_FILTER_LINE_CAP + 500))}
    apply_output_filter(r, grep="x", spill_dir=tmp_path)
    assert len(r["stdout"].splitlines()) == _FILTER_LINE_CAP


def test_filtered_result_fits_a_small_budget(tmp_path):
    """The round-trip saving: a filtered result must not spill."""
    full = "\n".join(f"line {i} of noise" for i in range(50_000))
    r = {"stdout": full, "exit_code": 0}
    apply_output_filter(r, grep="line 49999", spill_dir=tmp_path)
    env = {"ok": True, "tool": "exec_manage", "action": "run_cmd", "data": r}
    # Well under a typical budget now, so maybe_spill leaves it inline.
    assert len(json.dumps(env, default=str)) < 4096
    maybe_spill(env, budget_bytes=4096, spill_dir=tmp_path)
    assert env["data"]["stdout"] == "line 49999 of noise"
    assert "artifact" not in env
