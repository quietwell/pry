"""``file_manage(action='search' | 'wait')`` and tail reads of row/line spills.

* search: regex over a file on the target, last matches, encodings, binary,
  partial scans, wildcards, errors, a regex that never finishes
* wait: file appears / disappears / gets a matching line, across split
  writes, rotation and a lost agent
* read_artifact: tail_lines / tail_bytes / length on ``.jsonl`` / ``.listing``
"""
from __future__ import annotations

import asyncio
import codecs
import json as _json
import os
import time
from pathlib import Path

import grpc
import pytest
from test_review_files_exec import _call, _client, _err, _Fake, _server

from pry.agent_client._errors import AgentRpcError
from pry.mcp._spill import FIT_KEY, maybe_spill, read_page

_MiB = 1024 * 1024


class _Disk(_Fake):
    """The agent's file RPCs over the local disk, with its error texts."""

    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.reads: list[tuple] = []
        self.denied: set[str] = set()
        self.lost = False

    def _check(self, path: str) -> None:
        if self.lost:
            raise AgentRpcError("unavailable", "connection reset",
                                code=grpc.StatusCode.UNAVAILABLE)
        if path in self.denied:
            from pry.agent_client.files import RemoteFileError
            raise RemoteFileError(
                "CreateFileW(open for read) (5) Access is denied.")

    async def file_read_tail(self, path: str, nbytes: int) -> dict:
        from pry.agent_client.files import RemoteFileError
        self._check(path)
        self.reads.append(("tail", path, nbytes))
        p = Path(path)
        if p.is_dir():
            raise RemoteFileError("ReadFile failed gle=1")
        try:
            data = p.read_bytes()
        except FileNotFoundError:
            raise RemoteFileError(
                "CreateFileW(open for read) (2) The system cannot find the "
                "file specified.") from None
        nbytes = min(nbytes, 4 * _MiB)
        cut = data[-nbytes:]
        return {"data": cut, "size": len(data),
                "offset": len(data) - len(cut), "via_snapshot": False}

    async def file_read_range(self, path: str, offset: int, length: int,
                              local_path: str) -> int:
        self._check(path)
        self.reads.append(("range", path, offset, length))
        data = Path(path).read_bytes()[offset: offset + length]
        Path(local_path).write_bytes(data)
        return len(data)

    async def file_list_dir(self, path: str, recursive: bool = False,
                            max_entries: int = 2000) -> list[dict]:
        if self.lost:           # a locked or unreadable file still lists
            self._check(path)
        p = Path(path)
        if p.is_file():
            raise RuntimeError("list dir (267) The directory name is invalid.")
        if not p.is_dir():
            raise RuntimeError(
                "list dir (3) The system cannot find the path specified.")
        return [{"name": str(q), "dir": q.is_dir(),
                 "size": q.stat().st_size if q.is_file() else 0,
                 "mtime_unix": int(q.stat().st_mtime)}
                for q in sorted(p.iterdir())][:max_entries]


@pytest.fixture
async def env(tmp_path, monkeypatch):
    ctx, server = await _server(tmp_path, monkeypatch, cls=_Disk)
    box = tmp_path / "target"
    box.mkdir()
    return ctx, server, box


def _write(path: Path, data: bytes | str) -> Path:
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    return path


def _append(path: Path, data: bytes) -> None:
    with path.open("ab") as fh:
        fh.write(data)


async def _search(server, path, pattern, **kw) -> dict:
    return await _call(server, "file_manage", action="search",
                       path=str(path), pattern=pattern, **kw)


def _rows(body: dict) -> list[dict]:
    assert body["ok"] is True, body
    rows = body["data"]["items"]
    # the compact renderer may hand rows back as text lines
    assert all(isinstance(r, dict) for r in rows), body
    return rows


# --------------------------------------------------------------------------- #
# search
# --------------------------------------------------------------------------- #

async def test_search_returns_line_numbers_and_text(env) -> None:
    _, server, box = env
    log = _write(box / "a.log", "boot\r\nERROR one\r\nfine\r\nWARN two\r\n")
    body = await _search(server, log, "ERROR|WARN")
    assert [(r["line"], r["text"]) for r in _rows(body)] == [
        (2, "ERROR one"), (4, "WARN two")]
    assert body["data"]["match_total"] == 2
    assert body["coverage"]["status"] == "complete"
    # no context unless asked: the shared param defaults to 3 for grep_artifact
    assert not any("before" in r or "after" in r for r in _rows(body))


async def test_search_keeps_the_last_matches_in_file_order(env) -> None:
    _, server, box = env
    log = _write(box / "a.log", "".join(f"hit {i}\n" for i in range(1, 121)))
    body = await _search(server, log, "hit")
    assert [r["line"] for r in _rows(body)] == list(range(71, 121))
    assert body["data"]["match_total"] == 120
    assert body["summary"]["truncated"] is True

    body = await _search(server, log, "hit", max_matches=3)
    assert [r["text"] for r in _rows(body)] == ["hit 118", "hit 119",
                                                "hit 120"]
    # limit= alone means "the last N", like the other list verbs
    body = await _search(server, log, "hit", limit=2)
    assert [r["line"] for r in _rows(body)] == [119, 120]


async def test_search_says_when_max_matches_is_capped(env, monkeypatch) -> None:
    ctx, server, box = env
    monkeypatch.setenv("PRY_MCP_MAX_ITEMS", "4")
    log = _write(box / "a.log", "hit\n" * 9)
    body = await _search(server, log, "hit", max_matches=100)
    assert [r["line"] for r in _rows(body)] == [6, 7, 8, 9]
    assert any("capped at 4" in w for w in body["warnings"]), body


async def test_search_context_when_passed(env) -> None:
    _, server, box = env
    log = _write(box / "a.log", "a\nb\nhit\nc\nd\n")
    row = _rows(await _search(server, log, "hit", context=1))[0]
    assert (row["before"], row["after"]) == (["b"], ["c"])


async def test_search_cuts_a_long_line_around_the_match(env) -> None:
    _, server, box = env
    log = _write(box / "a.log", "x" * 5000 + "NEEDLE" + "y" * 3000 + "\n")
    text = _rows(await _search(server, log, "NEEDLE"))[0]["text"]
    assert "NEEDLE" in text and len(text) < 460
    assert text.startswith("[+") and text.endswith("chars]")


@pytest.mark.parametrize("raw", [
    "start\r\nnaïve NEEDLE\r\n".encode("utf-8"),
    codecs.BOM_UTF8 + "naïve NEEDLE\n".encode("utf-8"),
    codecs.BOM_UTF16_LE + "start\r\nnaïve NEEDLE\r\n".encode("utf-16-le"),
    codecs.BOM_UTF16_BE + "start\r\nnaïve NEEDLE\r\n".encode("utf-16-be"),
    "start\r\nnaïve NEEDLE\r\n".encode("utf-16-le"),
    "start\r\nnaïve NEEDLE\r\n".encode("cp1252"),
], ids=["utf8", "utf8-bom", "utf16le-bom", "utf16be-bom", "utf16le", "cp1252"])
async def test_search_decodes_the_usual_log_encodings(env, raw) -> None:
    _, server, box = env
    log = _write(box / "a.log", raw)
    rows = _rows(await _search(server, log, "^naïve NEEDLE$"))
    assert [r["text"] for r in rows] == ["naïve NEEDLE"]


async def test_search_binary_file_reports_byte_offsets(env) -> None:
    _, server, box = env
    blob = bytes(64) + b"MZ-MARK" + bytes(range(256)) + b"\x00" * 100
    f = _write(box / "a.bin", blob)
    body = await _search(server, f, "MZ-MARK")
    row = _rows(body)[0]
    assert row["offset"] == 64 and "MZ-MARK" in row["text"]
    assert row["text"].isprintable()
    assert body["data"]["encoding"] == "binary"


async def test_search_binary_offsets_are_file_offsets_in_a_partial_scan(env) -> None:
    _, server, box = env
    f = _write(box / "a.bin", bytes(5000) + b"MZ-MARK" + bytes(100))
    body = await _search(server, f, "MZ-MARK", tail_bytes=300)
    assert [r["offset"] for r in _rows(body)] == [5000], body
    assert body["coverage"]["status"] == "partial"
    assert "line_numbers" not in body["data"]


async def test_search_of_the_tail_only_says_so(env) -> None:
    _, server, box = env
    log = _write(box / "a.log", "NEEDLE early\n" + "filler line\n" * 500
                 + "NEEDLE late\n")
    body = await _search(server, log, "NEEDLE|^ller", tail_bytes=1000)
    rows = _rows(body)
    # the line the cut lands in is dropped, not matched as a fragment
    assert [r["text"] for r in rows] == ["NEEDLE late"]
    assert "line" not in rows[0] and 80 < rows[0]["line_in_scan"] < 90
    assert body["coverage"]["status"] == "partial"
    assert "tail_only" in body["coverage"]["limits"]
    assert body["data"]["size"] == log.stat().st_size
    assert body["data"]["scanned_bytes"] < 1100


async def test_search_reads_a_big_tail_as_a_range(env, monkeypatch) -> None:
    ctx, server, box = env
    monkeypatch.setattr("pry.mcp._remote_text.TAIL_RPC_MAX", 64)
    log = _write(box / "a.log", "filler\n" * 100 + "NEEDLE\n")
    rows = _rows(await _search(server, log, "NEEDLE"))
    assert [r["line"] for r in rows] == [101]
    assert [r[0] for r in _client(ctx).reads] == ["tail", "range"]


def test_scan_finds_matches_across_chunk_borders(tmp_path, monkeypatch) -> None:
    from pry.mcp import _regex_worker as worker
    monkeypatch.setattr(worker, "CHUNK", 16)
    monkeypatch.setattr(worker, "OVERLAP", 8)
    want = [f"line {i:03d} NEEDLE {'é' * (i % 7)}" for i in range(40)]
    for encoding in ("utf-8", "utf-16-le"):
        f = _write(tmp_path / "t", "\n".join(want).encode(encoding))
        out = worker.scan({"file": str(f), "pattern": "NEEDLE", "keep": 100,
                           "context": 0, "partial": False})
        assert out["match_total"] == 40, encoding
        assert [r["text"] for r in out["rows"]] == want, encoding
    f = _write(tmp_path / "b", bytes(32) + (b"\x01\x02NEEDLE\x00" * 20))
    out = worker.scan({"file": str(f), "pattern": "NEEDLE", "keep": 100,
                       "context": 0, "partial": False})
    assert out["encoding"] == "binary"
    assert [r["offset"] for r in out["rows"]] == [34 + 9 * i
                                                  for i in range(20)]


async def test_search_wildcard_newest_first(env) -> None:
    _, server, box = env
    old = _write(box / "old.log", "hit old1\nhit old2\n")
    new = _write(box / "new.log", "hit new1\n")
    _write(box / "other.txt", "hit not me\n")
    os.utime(old, (1_600_000_000, 1_600_000_000))
    os.utime(new, (1_700_000_000, 1_700_000_000))
    body = await _search(server, box / "*.LOG", "hit")
    assert [(r["file"], r["text"]) for r in _rows(body)] == [
        ("new.log", "hit new1"), ("old.log", "hit old1"),
        ("old.log", "hit old2")]
    assert body["data"]["files_scanned"] == 2
    assert body["coverage"]["status"] == "complete"
    # the newest file's matches are the last ones kept
    body = await _search(server, box / "*.log", "hit", max_matches=2)
    assert [r["text"] for r in _rows(body)] == ["hit new1", "hit old2"]
    assert body["data"]["match_total"] == 3


async def test_search_wildcard_caps_the_files(env) -> None:
    _, server, box = env
    for i in range(53):
        f = _write(box / f"f{i:02d}.log", "hit\n")
        os.utime(f, (1_600_000_000 + 10 * i,) * 2)
    body = await _search(server, box / "f*.log", "hit")
    assert body["data"]["files_scanned"] == 50
    assert body["data"]["files_left_out"] == 3
    assert body["coverage"]["status"] == "partial"
    assert _rows(body)[0]["file"] == "f52.log"


async def test_search_no_match_is_complete(env) -> None:
    _, server, box = env
    for name, data in (("a.log", "nothing\n"), ("empty.log", "")):
        body = await _search(server, _write(box / name, data), "hit")
        assert _rows(body) == [] and body["data"]["match_total"] == 0
        assert body["coverage"]["status"] == "complete", body


@pytest.mark.parametrize("make, pattern, kind, words", [
    (lambda box: box / "nope.log", "x", "file_not_found", "list_dir"),
    (lambda box: box, "x", "bad_arg", "directory"),
    (lambda box: _write(box / "a.log", "x"), "(", "bad_arg", "regex"),
    (lambda box: _write(box / "a.log", "x"), "", "bad_arg", "pattern"),
    (lambda box: box / "no" / "*.log", "x", "path_not_found", "list_dir"),
], ids=["missing", "directory", "bad-regex", "no-pattern", "no-folder"])
async def test_search_errors(env, make, pattern, kind, words) -> None:
    _, server, box = env
    body = await _search(server, make(box), pattern)
    assert body["ok"] is False, body
    assert _err(body)["kind"] == kind, body
    assert words in _json.dumps(body["error"]), body


async def test_search_access_denied(env) -> None:
    ctx, server, box = env
    log = _write(box / "a.log", "x")
    _client(ctx).denied.add(str(log))
    body = await _search(server, log, "x")
    assert _err(body)["kind"] == "access_denied", body


async def test_search_regex_that_never_finishes(env, monkeypatch) -> None:
    _, server, box = env
    monkeypatch.setattr("pry.mcp._remote_text.REGEX_TIMEOUT_S", 1.5)
    log = _write(box / "a.log", "a" * 60 + "!\n")
    ticks = 0

    async def tick() -> None:
        nonlocal ticks
        while True:
            await asyncio.sleep(0.05)
            ticks += 1

    task = asyncio.create_task(tick())
    started = time.monotonic()
    body = await _search(server, log, "(a+)+$")
    task.cancel()
    assert time.monotonic() - started < 15
    assert body["ok"] is False and _err(body)["kind"] == "bad_arg", body
    assert "did not finish" in _json.dumps(body["error"])
    assert ticks > 10          # the event loop kept running meanwhile


# --------------------------------------------------------------------------- #
# wait
# --------------------------------------------------------------------------- #

@pytest.fixture
def fast_poll(monkeypatch):
    monkeypatch.setattr("pry.mcp._remote_text.WAIT_POLL_S", 0.05)


async def _wait(server, path, pattern: str = "", **kw) -> dict:
    body = await _call(server, "file_manage", action="wait", path=str(path),
                       pattern=pattern, **kw)
    return body


async def _while_waiting(server, path, steps, pattern: str = "", **kw) -> dict:
    """Run the wait with ``steps`` (callables) applied one after another."""
    async def drive() -> None:
        for step in steps:
            await asyncio.sleep(0.4)
            step()

    task = asyncio.create_task(drive())
    body = await _wait(server, path, pattern, **kw)
    await task
    return body


async def test_wait_until_the_file_exists(env, fast_poll) -> None:
    _, server, box = env
    log = box / "late.log"
    body = await _while_waiting(server, log, [lambda: _write(log, "x")],
                                timeout_s=10)
    d = body["data"]
    assert (d["met"], d["timed_out"], d["matched_existing"]) == (True, False,
                                                                 False)
    assert d["waited_s"] >= 0.3 and d["size"] == 1

    d = (await _wait(server, log))["data"]
    assert d["met"] is True and d["matched_existing"] is True


async def test_wait_times_out_without_an_error(env, fast_poll) -> None:
    _, server, box = env
    body = await _wait(server, box / "never.log", timeout_s=0.3)
    assert body["ok"] is True
    assert (body["data"]["met"], body["data"]["timed_out"]) == (False, True)

    d = (await _wait(server, box / "never.log", "x", timeout_s=0.3))["data"]
    assert (d["met"], d["next_offset"], d["note"]) == (False, 0,
                                                       "the file does not exist")


async def test_wait_is_capped(env, fast_poll, monkeypatch) -> None:
    _, server, box = env
    monkeypatch.setattr("pry.mcp._remote_text.WAIT_MAX_S", 0.3)
    started = time.monotonic()
    body = await _wait(server, box / "never.log", timeout_s=500)
    assert body["data"]["timed_out"] is True
    assert time.monotonic() - started < 5


async def test_wait_until_gone(env, fast_poll) -> None:
    _, server, box = env
    lock = _write(box / "a.lock", "pid 4\n")
    body = await _while_waiting(server, lock, [lock.unlink], gone=True,
                                timeout_s=10)
    assert body["data"]["met"] is True

    lock = _write(box / "a.lock", "pid 4\n")
    body = await _wait(server, lock, gone=True, timeout_s=0.2)
    d = body["data"]
    assert d["met"] is False and d["tail"] == ["pid 4"]


async def test_wait_match_in_existing_content_is_flagged(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log", "boot\nREADY\nidle\n")
    d = (await _wait(server, log, "READY"))["data"]
    assert d["met"] is True and d["matched_existing"] is True
    assert [m["text"] for m in d["matches"]] == ["READY"]
    assert d["next_offset"] == d["size"] == log.stat().st_size

    # continuing from next_offset does not see the old line again
    d = (await _wait(server, log, "READY", from_offset=d["next_offset"],
                     timeout_s=0.3))["data"]
    assert d["met"] is False
    assert d["tail"] == ["boot", "READY", "idle"]
    d2 = (await _while_waiting(
        server, log, [lambda: _append(log, b"READY again\n")], "READY",
        from_offset=d["next_offset"], timeout_s=10))["data"]
    assert [m["text"] for m in d2["matches"]] == ["READY again"]
    assert d2["matched_existing"] is False


async def test_wait_from_the_end_ignores_what_is_there(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log", "READY old\n")
    d = (await _wait(server, log, "READY", from_offset=-1,
                     timeout_s=0.3))["data"]
    assert d["met"] is False
    d = (await _while_waiting(
        server, log, [lambda: _append(log, b"READY new\n")], "READY",
        from_offset=-1, timeout_s=10))["data"]
    assert [m["text"] for m in d["matches"]] == ["READY new"]


async def test_wait_joins_a_line_split_across_reads(env, fast_poll) -> None:
    _, server, box = env
    log = box / "a.log"
    word = "café READY\n".encode()
    cut = word.index(b"\xc3") + 1       # inside the two-byte character
    d = (await _while_waiting(server, log, [
        lambda: _write(log, b"boot\n" + word[:cut]),
        lambda: _append(log, word[cut:]),
    ], "^café READY$", timeout_s=10))["data"]
    assert [m["text"] for m in d["matches"]] == ["café READY"]
    assert d["matched_existing"] is False


async def test_wait_counts_an_unterminated_last_line(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log", "a\nexit code 0")
    d = (await _wait(server, log, "exit code \\d"))["data"]
    assert d["met"] is True and d["next_offset"] == log.stat().st_size

    # not matched: the next wait starts at that line's first byte
    d = (await _wait(server, log, "exit code 0 done", timeout_s=0.2))["data"]
    assert d["next_offset"] == 2


async def test_wait_reads_utf16(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log",
                 codecs.BOM_UTF16_LE + "boot\r\n".encode("utf-16-le"))
    d = (await _while_waiting(
        server, log, [lambda: _append(log, "READY\r\n".encode("utf-16-le"))],
        "^READY$", timeout_s=10))["data"]
    assert [m["text"] for m in d["matches"]] == ["READY"]
    assert d["next_offset"] == log.stat().st_size


async def test_wait_starts_over_when_the_log_is_truncated(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log", "old line one\nold line two\n")
    d = (await _while_waiting(
        server, log, [lambda: _write(log, "READY\n")], "READY",
        timeout_s=10))["data"]
    assert d["met"] is True and d["rotated"] is True
    assert d["next_offset"] == 6


async def test_wait_starts_over_when_the_file_is_replaced(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log", "old\n")
    d = (await _while_waiting(
        server, log, [lambda: _write(log, "READY\nand much more text\n")],
        "^READY", timeout_s=10))["data"]
    assert d["met"] is True and d["rotated"] is True


async def test_wait_reads_only_new_bytes(env, fast_poll) -> None:
    ctx, server, box = env
    log = _write(box / "a.log", "x" * 100 + "\n" * 1 + "y\n" * 100_000)
    d = (await _while_waiting(
        server, log, [lambda: _append(log, b"READY\n")], "READY",
        from_offset=-1, timeout_s=10))["data"]
    assert d["met"] is True
    assert max(r[2] for r in _client(ctx).reads) < 100_000


async def test_wait_lost_agent_is_an_error(env, fast_poll) -> None:
    ctx, server, box = env
    log = _write(box / "a.log", "boot\n")

    def drop() -> None:
        _client(ctx).lost = True

    body = await _while_waiting(server, log, [drop], "READY", timeout_s=10)
    assert body["ok"] is False, body
    assert _err(body)["kind"] == "channel_unavailable", body
    assert body["data"]["next_offset"] == 5


@pytest.mark.parametrize("args, kind", [
    (dict(pattern="("), "bad_arg"),
    (dict(pattern="x", gone=True), "bad_arg"),
    (dict(pattern="x", from_offset=-5), "bad_arg"),
], ids=["bad-regex", "gone+pattern", "negative-offset"])
async def test_wait_bad_args(env, args, kind) -> None:
    _, server, box = env
    body = await _wait(server, box / "a.log", **args)
    assert body["ok"] is False and _err(body)["kind"] == kind, body


async def test_wait_content_behind_a_passing_lock_is_still_existing(
        env, fast_poll, monkeypatch) -> None:
    from pry.agent_client.files import RemoteFileError
    ctx, server, box = env
    log = _write(box / "a.log", "DONE\n")
    client = _client(ctx)
    read, calls = client.file_read_tail, []

    async def locked_once(path: str, nbytes: int) -> dict:
        calls.append(path)
        if len(calls) == 1:
            raise RemoteFileError("sharing_locked: in use (gle=32)")
        return await read(path, nbytes)

    monkeypatch.setattr(client, "file_read_tail", locked_once)
    d = (await _wait(server, log, "DONE", timeout_s=2))["data"]
    assert (d["met"], d["matched_existing"]) == (True, True), d


async def test_wait_takes_one_path_not_a_wildcard(env) -> None:
    _, server, box = env
    body = await _wait(server, box / "*.log", "x")
    assert _err(body)["kind"] == "bad_arg", body


async def test_wait_pattern_on_a_directory_or_denied_file(env, fast_poll) -> None:
    ctx, server, box = env
    body = await _wait(server, box, "x", timeout_s=0.3)
    assert _err(body)["kind"] == "bad_arg", body
    log = _write(box / "a.log", "x")
    _client(ctx).denied.add(str(log))
    body = await _wait(server, log, "x", timeout_s=0.3)
    assert _err(body)["kind"] == "access_denied", body


async def test_only_params_a_verb_reads_go_unremarked(env, fast_poll) -> None:
    _, server, box = env
    log = _write(box / "a.log", "x\n")
    body = await _search(server, log, "x", context=1, max_matches=2,
                         tail_bytes=100, limit=2)
    assert body["ok"] is True and not _ignored(body), body
    body = await _wait(server, log, "x", timeout_s=1, from_offset=0,
                       gone=False)
    assert body["ok"] is True and not _ignored(body), body
    body = await _wait(server, log, "x", context=2)
    assert "context" in _ignored(body), body
    body = await _search(server, log, "x", timeout_s=5)
    assert "timeout_s" in _ignored(body), body


def _ignored(body: dict) -> str:
    return " ".join(w for w in body.get("warnings", []) if "ignored" in w)


# --------------------------------------------------------------------------- #
# the client methods, over a real channel
# --------------------------------------------------------------------------- #

async def test_tail_and_range_reads_over_grpc(tmp_path) -> None:
    from test_grpc_harness import Harness

    from pry.agent_client.files import RemoteFileError
    from pry.generated import pry_pb2 as pb

    h = Harness()
    data = b"0123456789"

    async def log_tail(request, context):
        if request.path != "a":
            return pb.LogTailResponse(status=pb.OpStatus(
                ok=False, error="CreateFileW(open for read) (2) missing"))
        return pb.LogTailResponse(
            status=pb.OpStatus(ok=True), data=data[-request.bytes:],
            total_size=len(data), tail_offset=len(data) - request.bytes)

    async def download(request, context):
        # a log still being written: the checksum is of a longer file
        yield pb.DownloadChunk(header=pb.DownloadHeader(
            size=len(data), sha256="0" * 64))
        yield pb.DownloadChunk(data=data[request.offset:])

    h.files.LogTail = log_tail
    h.files.Download = download
    async with h:
        c = await h.client()
        try:
            got = await c.file_read_tail("a", 4)
            assert (got["data"], got["size"], got["offset"]) == (b"6789", 10, 6)
            with pytest.raises(RemoteFileError) as ei:
                await c.file_read_tail("b", 4)
            assert ei.value.win32 == 2
            out = tmp_path / "r.bin"
            assert await c.file_read_range("a", 0, 0, str(out)) == 10
            assert out.read_bytes() == data
        finally:
            await c.close()


# --------------------------------------------------------------------------- #
# read_artifact: tail_lines / tail_bytes / length on rows and listings
# --------------------------------------------------------------------------- #

def _spill(tmp_path: Path, env_data: dict) -> str:
    out = maybe_spill({"ok": True, "data": env_data}, budget_bytes=200,
                      spill_dir=tmp_path)
    return out["artifact"]["sha256"]


def _rows_spill(tmp_path: Path, n: int = 100) -> str:
    return _spill(tmp_path, {"items": [{"i": i, "pad": "x" * 40}
                                       for i in range(n)]})


def _listing_spill(tmp_path: Path, n: int = 100) -> str:
    raw = "".join(f"0x{i:04x}  insn {i}\n" for i in range(n)).encode()
    sha = "ab" * 32
    (tmp_path / f"{sha}.listing").write_bytes(raw)
    return sha


def _page(sha: str, tmp_path: Path, *, budget: int = 0, **kw) -> dict:
    env = {"ok": True, "data": read_page(sha, tmp_path, budget=budget, **kw)}
    env["data"].pop(FIT_KEY)(env)
    return env["data"]


def test_tail_lines_of_a_rows_spill(tmp_path) -> None:
    sha = _rows_spill(tmp_path)
    data = _page(sha, tmp_path, tail_lines=3)
    assert [r["i"] for r in data["items"]] == [97, 98, 99]
    assert (data["offset"], data["item_count"], data["item_total"]) == (97, 3,
                                                                       100)
    assert data["next_offset"] is None and data["tail"] is True

    # over the budget, the newest rows stay
    data = _page(sha, tmp_path, tail_lines=50, budget=1200)
    kept = [r["i"] for r in data["items"]]
    assert 3 < len(kept) < 50 and kept == list(range(100 - len(kept), 100))
    assert data["offset"] == kept[0] and "note" in data


def test_tail_lines_of_a_listing_spill(tmp_path) -> None:
    sha = _listing_spill(tmp_path)
    data = _page(sha, tmp_path, tail_lines=2)
    assert data["text"] == "0x0062  insn 98\n0x0063  insn 99\n"
    assert (data["offset"], data["lines_returned"]) == (98, 2)
    assert data["next_offset"] is None and data["tail"] is True

    data = _page(sha, tmp_path, tail_lines=50, budget=600)
    lines = data["text"].splitlines()
    assert 3 < len(lines) < 50 and lines[-1] == "0x0063  insn 99"
    assert data["offset"] == 100 - len(lines) and "note" in data

    # a listing is text, so a byte tail works as for .txt
    data = _page(sha, tmp_path, tail_bytes=16)
    assert data["text"] == "0x0063  insn 99\n"


@pytest.mark.parametrize("make, args, words", [
    (_rows_spill, dict(length=100), "page_size"),
    (_rows_spill, dict(tail_bytes=100), "tail_lines"),
    (_rows_spill, dict(tail_lines=2, offset=3), "mutually exclusive"),
    (_rows_spill, dict(tail_lines=2, page=1), "mutually exclusive"),
    (_listing_spill, dict(length=100), "page_size"),
    (_listing_spill, dict(tail_lines=2, offset=3), "mutually exclusive"),
])
def test_what_a_rows_or_lines_spill_cannot_do_is_refused(
        tmp_path, make, args, words) -> None:
    sha = make(tmp_path)
    with pytest.raises(ValueError, match=words):
        read_page(sha, tmp_path, budget=0, **args)


async def test_read_artifact_tail_through_the_tool(env) -> None:
    ctx, server, _ = env
    spill = ctx.cfg.spill_dir()
    spill.mkdir(parents=True, exist_ok=True)
    sha = _rows_spill(spill)
    body = await _call(server, "file_manage", action="read_artifact",
                       sha256=sha, tail_lines=2)
    assert body["data"]["offset"] == 98, body
    body = await _call(server, "file_manage", action="read_artifact",
                       sha256=sha, length=10)
    assert _err(body)["kind"] == "bad_arg", body
