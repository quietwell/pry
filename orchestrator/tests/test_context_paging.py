"""Reading a result back and listing findings, through the real tool call.

``read_artifact`` and ``evidence_get`` are how a caller gets the rest of a
spilled answer, so their own answers are cut to the response budget, never
spilled again. ``knowledge_manage(action='list')`` answers newest first.
"""
from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest
from _multi_fakes import _build_ctx_and_server

from pry.mcp._spill import _serialize_jsonl
from pry.mcp.evidence import store as ev_store

BUDGET = 32 * 1024


@pytest.fixture
async def env(tmp_path, monkeypatch):
    monkeypatch.delenv("PRY_MCP_MAX_BYTES", raising=False)
    monkeypatch.delenv("PRY_MCP_SPILL_DIR", raising=False)
    monkeypatch.delenv("PRY_ARTIFACTS_DIR", raising=False)
    monkeypatch.delenv("PRY_IDA_JOB_CHUNK_BYTES", raising=False)
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    ctx.cfg.spill_dir().mkdir(parents=True, exist_ok=True)
    yield ctx, server
    ctx.ledger.close()


async def _call(server, tool: str, args: dict) -> dict:
    res = await server.call_tool(tool, args)
    body = getattr(res, "structured_content", None)
    return body if isinstance(body, dict) else json.loads(res.content[0].text)


async def _read(server, sha: str, **args) -> dict:
    return await _call(server, "file_manage",
                       {"action": "read_artifact", "sha256": sha, **args})


def _seed(ctx, ext: str, raw: bytes) -> str:
    sha = hashlib.sha256(raw).hexdigest()
    (ctx.cfg.spill_dir() / f"{sha}{ext}").write_bytes(raw)
    return sha


def _seed_rows(ctx, rows: list[dict]) -> str:
    raw, offsets = _serialize_jsonl(rows)
    sha = _seed(ctx, ".jsonl", raw)
    (ctx.cfg.spill_dir() / f"{sha}.idx").write_text(json.dumps(offsets))
    return sha


def _size(body: dict) -> int:
    return len(json.dumps(body, default=str))


def _assert_delivered(ctx, body: dict, files: int, budget: int = BUDGET):
    """In budget, nothing spilled, nothing retained, no warnings."""
    assert body["ok"] is True, body
    assert "artifact" not in body and "evidence" not in body
    assert "spilled" not in body.get("summary", {})
    assert not body.get("warnings"), body["warnings"]
    assert _size(body) <= budget, _size(body)
    assert len(list(ctx.cfg.spill_dir().iterdir())) == files
    assert ctx.ledger.evidence_records() == []


async def _walk(ctx, server, sha: str, budget: int = BUDGET, **args):
    """Every page, following ``next`` exactly as given."""
    files = len(list(ctx.cfg.spill_dir().iterdir()))
    body = await _read(server, sha, **args)
    for _ in range(2000):
        _assert_delivered(ctx, body, files, budget)
        yield body
        nxt = body.get("next")
        if not nxt:
            return
        step = nxt["page"]
        assert (step["tool"], step["action"]) == ("file_manage",
                                                  "read_artifact")
        body = await _call(server, step["tool"], dict(step["args"]))
    raise AssertionError("paging never ends")


def _text_file() -> bytes:
    rnd = random.Random(7)
    lines = []
    for i in range(2600):
        tail = rnd.choice(["plain ascii", "caf\u00e9 \u00e9t\u00e9",
                           "\u6f22\u5b57\u6f22\u5b57", "\U0001f512\U0001f511",
                           'quote " back \\ tab\t'])
        lines.append(f"{i:05d} {tail} {'x' * rnd.randrange(40)}")
    return ("\r\n".join(lines) + "\n").encode("utf-8")


# ---------------------------------------------------------------- byte pages --

async def test_ranged_read_returns_what_was_asked(env):
    ctx, server = env
    raw = b"".join(b"%07d\n" % i for i in range(16384))     # 128 KiB
    sha = _seed(ctx, ".txt", raw)
    body = await _read(server, sha, offset=4096, length=20000)
    _assert_delivered(ctx, body, 1)
    data = body["data"]
    assert data["text"].encode() == raw[4096:24096]
    assert (data["offset"], data["length"], data["next_offset"]) == (
        4096, 20000, 24096)
    assert "note" not in data


async def test_default_page_is_moderate(env):
    ctx, server = env
    sha = _seed(ctx, ".txt", b"0123456789abcde\n" * 8192)
    body = await _read(server, sha)
    _assert_delivered(ctx, body, 1, 16 * 1024)
    assert _size(body) > 15 * 1024
    assert body["data"]["next_offset"] == body["data"]["length"]


@pytest.mark.parametrize("args", [{}, {"length": 60000},
                                  {"max_bytes": 3000}])
async def test_text_pages_rebuild_the_file(env, args):
    ctx, server = env
    raw = _text_file()
    sha = _seed(ctx, ".txt", raw)
    got = bytearray()
    async for body in _walk(ctx, server, sha,
                            args.get("max_bytes", BUDGET), **args):
        data = body["data"]
        chunk = data["text"].encode("utf-8")
        assert data["offset"] == len(got)
        assert data["length"] == len(chunk)
        assert "\ufffd" not in data["text"]
        got += chunk
    assert bytes(got) == raw


async def test_cut_request_says_so(env):
    ctx, server = env
    sha = _seed(ctx, ".txt", b"0123456789abcde\n" * 8192)
    body = await _read(server, sha, length=100000)
    _assert_delivered(ctx, body, 1)
    data = body["data"]
    assert 20000 < data["length"] < 100000
    assert data["next_offset"] == data["length"]
    assert "budget" in data["note"]
    assert body["next"]["page"]["args"]["length"] == 100000


async def test_hex_pages_rebuild_the_file(env):
    ctx, server = env
    raw = random.Random(3).randbytes(131072)
    sha = _seed(ctx, ".bin", raw)
    got = bytearray()
    async for body in _walk(ctx, server, sha):
        data = body["data"]
        chunk = bytes.fromhex(data["hex"])
        assert data["offset"] == len(got)
        assert data["length"] == len(chunk)
        got += chunk
    assert bytes(got) == raw


async def test_invalid_utf8_still_makes_progress(env):
    ctx, server = env
    raw = (b"ok \xff\xfe \xe2 " + b"\x80" * 50 + b"\xf0\x9f z") * 800
    sha = _seed(ctx, ".txt", raw)
    end = 0
    async for body in _walk(ctx, server, sha, 3000, max_bytes=3000):
        data = body["data"]
        assert data["offset"] == end and data["length"] > 0
        end += data["length"]
    assert end == len(raw)


@pytest.mark.parametrize("length", [1, 2, 3])
async def test_length_below_one_character_still_advances(env, length):
    ctx, server = env
    raw = "\U0001f512\u6f22\u00e9a".encode() * 3
    sha = _seed(ctx, ".txt", raw)
    got = ""
    async for body in _walk(ctx, server, sha, length=length):
        got += body["data"]["text"]
    assert got.encode() == raw


@pytest.mark.parametrize("args", [{"max_bytes": -1}, {"verbosity": "raw"}])
async def test_budget_off_returns_everything(env, args):
    ctx, server = env
    raw = b"0123456789abcde\n" * 8192
    sha = _seed(ctx, ".txt", raw)
    body = await _read(server, sha, **args)
    _assert_delivered(ctx, body, 1, 10**7)
    assert body["data"]["text"].encode() == raw
    assert body["data"]["next_offset"] is None and "next" not in body


@pytest.mark.parametrize("args", [{"tail_lines": 2000},
                                  {"tail_bytes": 90000}])
async def test_tail_that_does_not_fit_keeps_the_end(env, args):
    ctx, server = env
    raw = _text_file()
    sha = _seed(ctx, ".txt", raw)
    body = await _read(server, sha, **args)
    _assert_delivered(ctx, body, 1)
    data = body["data"]
    off = data["offset"]
    assert data["from_offset"] == off
    assert raw[off - 1:off] == b"\n"
    assert data["text"].encode() == raw[off:]
    assert data["length"] == len(raw) - off
    assert data["lines_returned"] == raw[off:].count(b"\n")
    assert data["next_offset"] is None
    assert "budget" in data["note"]


@pytest.mark.parametrize("tail_bytes", [1, 2, 3])
async def test_tail_shorter_than_the_last_character(env, tail_bytes):
    ctx, server = env
    sha = _seed(ctx, ".txt", "ab\U0001f512".encode())
    body = await _read(server, sha, tail_bytes=tail_bytes)
    assert body["data"]["text"] == "\U0001f512"
    assert (body["data"]["offset"], body["data"]["length"]) == (2, 4)


async def test_tail_of_one_huge_line(env):
    ctx, server = env
    raw = "first\n".encode() + ("\u6f22" * 40000).encode() + b"END\n"
    sha = _seed(ctx, ".txt", raw)
    body = await _read(server, sha, tail_lines=1)
    _assert_delivered(ctx, body, 1)
    data = body["data"]
    assert data["text"].endswith("END\n") and "\ufffd" not in data["text"]
    assert data["text"].encode() == raw[data["offset"]:]


async def test_small_row_survives_a_budget_below_the_envelope(env):
    ctx, server = env
    sha = _seed_rows(ctx, [{"i": 0}, {"i": 1}])
    body = await _read(server, sha, max_bytes=100)
    assert body["data"]["items"] == [{"i": 0}]
    assert body["data"]["next_offset"] == 1


async def test_dumped_file_outside_spill(env):
    ctx, server = env
    raw = random.Random(5).randbytes(70000)
    dumps = Path(ctx.cfg.artifacts_dir()) / "dumps"
    dumps.mkdir(parents=True, exist_ok=True)
    (dumps / "x.sys").write_bytes(raw)
    got = bytearray()
    async for body in _walk(ctx, server, hashlib.sha256(raw).hexdigest()):
        got += bytes.fromhex(body["data"]["hex"])
    assert bytes(got) == raw


# ------------------------------------------------------------------ row pages --

def _rows(n: int = 200, width: int = 900) -> list[dict]:
    return [{"i": i, "blob": "x" * width} for i in range(n)]


@pytest.mark.parametrize("args", [{}, {"page_size": 50}, {"max_bytes": 6000}])
async def test_row_pages_neither_skip_nor_repeat(env, args):
    ctx, server = env
    rows = _rows()
    sha = _seed_rows(ctx, rows)
    got: list[dict] = []
    async for body in _walk(ctx, server, sha,
                            args.get("max_bytes", BUDGET), **args):
        data = body["data"]
        assert data["item_count"] == len(data["items"]) > 0
        assert data["item_total"] == 200
        assert data["offset"] == len(got)
        got += data["items"]
        assert data["next_offset"] == (len(got) if len(got) < 200 else None)
    assert got == rows


async def test_cut_row_page_offers_no_next_page(env):
    ctx, server = env
    sha = _seed_rows(ctx, _rows())
    body = await _read(server, sha, page=0, page_size=64)
    data = body["data"]
    assert data["item_count"] < 64
    assert "next_page" not in data
    assert body["next"]["page"]["args"]["offset"] == data["item_count"]


async def test_page_and_page_size_keep_working(env):
    ctx, server = env
    sha = _seed_rows(ctx, _rows())
    body = await _read(server, sha, page=2, page_size=10)
    data = body["data"]
    assert [r["i"] for r in data["items"]] == list(range(20, 30))
    assert (data["page"], data["next_page"], data["next_offset"]) == (2, 3, 30)


@pytest.mark.parametrize("row", [
    {"id": "F-1", "blob": "y" * 100_000},
    {"id": "F-1", "many": ["ab"] * 30_000},
], ids=["long-value", "many-values"])
async def test_one_row_over_budget_is_shortened(env, row):
    ctx, server = env
    sha = _seed_rows(ctx, [row, {"id": "F-2"}])
    body = await _read(server, sha)
    _assert_delivered(ctx, body, 2)
    data = body["data"]
    assert data["item_count"] == 1 and data["next_offset"] == 1
    assert "shortened" in data["note"]
    assert "F-1" in json.dumps(data["items"])
    body = await _read(server, sha, offset=1)
    assert body["data"]["items"] == [{"id": "F-2"}]


def _listing() -> bytes:
    return "".join(f"{0x1000 + i:08x}  mov rax, [rbx+{i}]  ; \u00e9\n"
                   for i in range(3000)).encode()


@pytest.mark.parametrize("args", [{}, {"max_bytes": 5000}, {"offset": 17}])
async def test_listing_pages_rebuild_the_file(env, args):
    ctx, server = env
    raw = _listing()
    sha = _seed(ctx, ".listing", raw)
    skip = len(b"".join(raw.splitlines(True)[:args.get("offset", 0)]))
    got = ""
    async for body in _walk(ctx, server, sha,
                            args.get("max_bytes", BUDGET), **args):
        data = body["data"]
        assert data["item_count"] == len(data["text"].encode()) > 0
        got += data["text"]
    assert got.encode() == raw[skip:]


async def test_listing_page_param_still_works(env):
    ctx, server = env
    raw = _listing()
    sha = _seed(ctx, ".listing", raw)
    first = (await _read(server, sha, page=0, page_size=2048))["data"]
    second = (await _read(server, sha, page=1, page_size=2048))["data"]
    assert first["next_page"] == 1
    assert (first["text"] + second["text"]).encode() == raw[
        :first["item_count"] + second["item_count"]]
    assert abs(first["item_count"] - 2048) < 4


# --------------------------------------------------------------- evidence_get --

def _retain(ctx, data: dict) -> str:
    return ev_store.retain(
        request={"action": "x"}, data=data,
        artifacts_root=Path(ctx.cfg.artifacts_dir()), ledger=ctx.ledger,
        tool="memory_manage", action="pattern_scan")["evidence_id"]


async def _evidence(server, ev: str, **args) -> dict:
    return await _call(server, "knowledge_manage",
                       {"action": "evidence_get", "evidence_id": ev, **args})


@pytest.mark.parametrize("field,value", [
    ("matches", _rows()),
    ("text", "\U0001f512" * 9000),
], ids=["rows", "characters"])
async def test_evidence_get_is_cut_not_spilled(env, field, value):
    ctx, server = env
    ev = _retain(ctx, {field: value})
    got = []
    off = 0
    while True:
        body = await _evidence(server, ev, offset=off, limit=4096)
        assert "artifact" not in body and "evidence" not in body
        assert _size(body) <= BUDGET
        page, summary = body["data"]["content"], body["summary"]
        assert summary["item_count"] == len(page) > 0
        assert summary["item_total"] == len(value)
        got.append(page)
        off += len(page)
        if off >= len(value):
            assert "next_cursor" not in summary
            break
        assert summary["truncated"] is True
        assert summary["next_cursor"] == f"offset:{off}"
    assert [x for p in got for x in p] == list(value)
    assert len(ctx.ledger.evidence_records()) == 1
    assert list(ctx.cfg.spill_dir().iterdir()) == []


async def test_evidence_get_shortens_one_huge_row(env):
    ctx, server = env
    ev = _retain(ctx, {"matches": [{"id": "F-1", "blob": "y" * 100_000},
                                   {"id": "F-2"}]})
    body = await _evidence(server, ev)
    assert "artifact" not in body and _size(body) <= BUDGET
    assert body["summary"]["item_count"] == 1
    assert body["summary"]["next_cursor"] == "offset:1"
    assert body["data"]["content"][0]["id"] == "F-1"
    assert "shortened" in body["data"]["note"]


# ------------------------------------------------------------- findings list --

def _file_findings(ctx, monkeypatch, stamps: list[float]) -> list[str]:
    sid = ctx.ledger.start_session("t")
    ids = []
    for i, ts in enumerate(stamps):
        monkeypatch.setattr("time.time", lambda ts=ts: ts)
        ids.append(ctx.ledger.record(sid, "info", f"t{i}", "d"))
    monkeypatch.undo()
    return ids


async def _list(server, **args) -> dict:
    return await _call(server, "knowledge_manage", {"action": "list", **args})


@pytest.mark.parametrize("args", [{}, {"since": "0"}])
async def test_list_is_newest_first_and_pages(env, monkeypatch, args):
    ctx, server = env
    ids = _file_findings(ctx, monkeypatch,
                         [10.0, 30.0, 20.0, 20.0, 20.0, 40.0])
    seen: list[str] = []
    for off in range(0, 6, 2):
        body = await _list(server, limit=2, offset=off, verbosity="full",
                           **args)
        assert body["summary"]["item_total"] == 6
        rows = body["data"]["items"]
        assert len(rows) == 2
        seen += [r["id"] for r in rows]
    # ties on `created`: the later row first
    assert seen == [ids[5], ids[1], ids[4], ids[3], ids[2], ids[0]]


async def test_other_callers_keep_oldest_first(env, monkeypatch):
    ctx, _server = env
    ids = _file_findings(ctx, monkeypatch, [30.0, 10.0, 20.0])
    assert [f.id for f in ctx.ledger.list_findings()] == [
        ids[1], ids[2], ids[0]]


async def test_list_help_says_newest_first(env):
    _ctx, server = env
    body = await _call(server, "knowledge_manage",
                       {"action": "actions", "verb": "list"})
    assert "newest first" in json.dumps(body).lower()


# --- the same trap in neighbouring calls ------------------------------------

@pytest.mark.parametrize("ext", [".txt", ".sys"])
async def test_read_by_sha_pages_like_read_artifact(env, ext):
    ctx, server = env
    raw = bytes(random.Random(5).choices(b"abcdefgh \n", k=120_000))
    if ext == ".txt":
        sha = _seed(ctx, ext, raw)
    else:
        sha = hashlib.sha256(raw).hexdigest()
        dumped = Path(ctx.cfg.artifacts_dir()) / "dumps" / f"x{ext}"
        dumped.parent.mkdir(parents=True, exist_ok=True)
        dumped.write_bytes(raw)
    got, offset = b"", 0
    while offset is not None:
        body = await _call(server, "file_manage", {
            "action": "read", "side": "orchestrator", "sha256": sha,
            "offset": offset, "length": 50_000})
        assert "artifact" not in body and _size(body) <= BUDGET + 1024
        data = body["data"]
        piece = (data["text"].encode() if "text" in data
                 else bytes.fromhex(data["hex"]))
        assert len(piece) == data["length"] > 0
        got, offset = got + piece, data["next_offset"]
    assert got == raw


async def test_the_way_back_from_a_spilled_text_is_a_real_page(env):
    ctx, server = env
    (Path(ctx.cfg.artifacts_dir()) / "big.txt").write_text("x" * 60_000)
    big = await _call(server, "file_manage", {
        "action": "read", "side": "orchestrator", "remote_path": "big.txt"})
    args = big["evidence"]["continuation"]["args"]
    page = await _call(server, "knowledge_manage",
                       {"action": "evidence_get", **args})
    assert len(page["data"]["content"]) == 4096


@pytest.mark.parametrize("args", [
    {"action": "search", "q": "needle"},
    {"action": "list", "q": "needle"},
])
async def test_search_has_a_second_page(env, args):
    ctx, server = env
    sid = ctx.ledger.start_session("t")
    for i in range(7):
        ctx.ledger.record(sid, "info", f"needle {i}", "x")
    seen, offset = [], 0
    while offset < 7:
        body = await _call(server, "knowledge_manage",
                           {**args, "limit": 3, "offset": offset})
        assert body["summary"]["item_total"] == 7
        rows = body["data"]["items"]
        assert rows
        seen += [json.dumps(r, sort_keys=True) for r in rows]
        offset += len(rows)
    assert len(set(seen)) == 7
