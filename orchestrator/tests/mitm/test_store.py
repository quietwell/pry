"""Tests for pry.mitm.store.FlowStore (no mitmproxy needed)."""
from __future__ import annotations

import inspect
import sqlite3
import threading
from pathlib import Path

import pytest

from pry.mitm.store import LIST_LIMIT_MAX, FlowStore


def _flow(**overrides):
    """Keyword arguments for add_flow() with sensible defaults."""
    kwargs = dict(
        session_id="sess-a",
        ts=1_000_000.0,
        client_ip="10.0.0.5",
        scheme="https",
        host="api.example.com",
        port=443,
        method="GET",
        path="/v1/items?x=1",
        url="https://api.example.com/v1/items?x=1",
        status_code=200,
        req_headers=[["Host", "api.example.com"], ["Accept", "*/*"]],
        resp_headers=[["Content-Type", "application/json"], ["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]],
        req_body=None,
        resp_body=b'{"ok": true}',
        resp_content_type="application/json",
        duration_ms=12.5,
        tls_version="TLSv1.3",
        server_cert_subject="CN=api.example.com",
    )
    kwargs.update(overrides)
    return kwargs


@pytest.fixture
def store(tmp_path: Path):
    s = FlowStore(tmp_path / "flows.db")
    yield s
    s.close()


def test_creates_parent_dir_and_schema_version(tmp_path: Path):
    db = tmp_path / "nested" / "dir" / "flows.db"
    s = FlowStore(db)
    try:
        assert db.exists()
        conn = sqlite3.connect(str(db))
        try:
            (version,) = conn.execute("SELECT version FROM schema_version").fetchone()
            assert version == 1
        finally:
            conn.close()
    finally:
        s.close()


def test_wal_busy_timeout_and_synchronous_pragmas(store: FlowStore):
    conn = store._conn
    assert conn is not None
    assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL


def test_add_and_get_round_trip_with_binary_bodies(store: FlowStore):
    req_body = bytes(range(256)) + b"\x00\x00\xff"
    resp_body = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    fid = store.add_flow(
        **_flow(
            req_body=req_body,
            resp_body=resp_body,
            req_content_type="application/octet-stream",
            req_body_truncated=True,
            resp_body_truncated=False,
            error="",
        )
    )
    row = store.get(fid)
    assert row is not None
    assert row["id"] == fid
    assert row["seq"] == fid
    assert row["session_id"] == "sess-a"
    assert row["ts"] == 1_000_000.0
    assert row["client_ip"] == "10.0.0.5"
    assert row["scheme"] == "https"
    assert row["host"] == "api.example.com"
    assert row["port"] == 443
    assert row["method"] == "GET"
    assert row["path"] == "/v1/items?x=1"
    assert row["url"] == "https://api.example.com/v1/items?x=1"
    assert row["status_code"] == 200
    assert row["req_body"] == req_body
    assert isinstance(row["req_body"], bytes)
    assert row["resp_body"] == resp_body
    assert row["req_content_type"] == "application/octet-stream"
    assert row["resp_content_type"] == "application/json"
    assert row["req_body_truncated"] is True
    assert row["resp_body_truncated"] is False
    assert row["error"] == ""
    assert row["duration_ms"] == 12.5
    assert row["tls_version"] == "TLSv1.3"
    assert row["server_cert_subject"] == "CN=api.example.com"


def test_headers_preserve_order_and_duplicates(store: FlowStore):
    fid = store.add_flow(**_flow())
    row = store.get(fid)
    assert row is not None
    assert row["resp_headers"] == [
        ["Content-Type", "application/json"],
        ["Set-Cookie", "a=1"],
        ["Set-Cookie", "b=2"],
    ]
    assert all(isinstance(pair, list) and len(pair) == 2 for pair in row["resp_headers"])


def test_null_body_and_status_round_trip(store: FlowStore):
    fid = store.add_flow(**_flow(status_code=None, resp_body=None, resp_headers=[]))
    row = store.get(fid)
    assert row is not None
    assert row["status_code"] is None
    assert row["resp_body"] is None
    assert row["resp_headers"] == []


def test_empty_bytes_body_stays_empty_not_none(store: FlowStore):
    fid = store.add_flow(**_flow(resp_body=b""))
    row = store.get(fid)
    assert row is not None
    assert row["resp_body"] == b""


def test_get_missing_returns_none(store: FlowStore):
    assert store.get(9999) is None


def test_add_flow_rejects_non_bytes_body(store: FlowStore):
    with pytest.raises(TypeError):
        store.add_flow(**_flow(resp_body="not bytes"))


def test_ids_are_monotonic_and_list_is_ascending(store: FlowStore):
    ids = [store.add_flow(**_flow(path=f"/p{i}")) for i in range(5)]
    assert ids == sorted(ids)
    assert len(set(ids)) == 5
    rows = store.list()
    assert [r["id"] for r in rows] == ids
    assert [r["path"] for r in rows] == [f"/p{i}" for i in range(5)]


def test_ids_not_reused_after_purge(store: FlowStore):
    first = store.add_flow(**_flow(ts=1.0))
    store.purge_older_than(0, now=10.0)
    assert store.count() == 0
    second = store.add_flow(**_flow(ts=10.0))
    assert second > first
    assert store.last_seq() == second


def test_since_seq_and_last_seq(store: FlowStore):
    assert store.last_seq() == 0
    ids = [store.add_flow(**_flow(path=f"/p{i}")) for i in range(4)]
    assert store.last_seq() == ids[-1]
    later = store.list(since_seq=ids[1])
    assert [r["id"] for r in later] == ids[2:]


def test_limit_and_offset(store: FlowStore):
    ids = [store.add_flow(**_flow(path=f"/p{i}")) for i in range(6)]
    assert [r["id"] for r in store.list(limit=2)] == ids[:2]
    assert [r["id"] for r in store.list(limit=2, offset=4)] == ids[4:]
    assert store.list(limit=0) == []
    with pytest.raises(ValueError):
        store.list(limit=-1)


def test_limit_is_capped_at_1000(store: FlowStore):
    total = LIST_LIMIT_MAX + 5
    for i in range(total):
        store.add_flow(**_flow(path=f"/p{i}"))
    rows = store.list(limit=5000)
    assert len(rows) == LIST_LIMIT_MAX
    assert rows[0]["path"] == "/p0"


def test_session_filter_and_count(store: FlowStore):
    store.add_flow(**_flow(session_id="sess-a"))
    store.add_flow(**_flow(session_id="sess-a"))
    store.add_flow(**_flow(session_id="sess-b"))
    assert store.count() == 3
    assert store.count("sess-a") == 2
    assert store.count("sess-b") == 1
    assert store.count("nope") == 0
    assert len(store.list(session_id="sess-b")) == 1


def test_host_filter_exact_case_insensitive(store: FlowStore):
    store.add_flow(**_flow(host="api.example.com"))
    store.add_flow(**_flow(host="other.test"))
    store.add_flow(**_flow(host="EXAMPLE.com"))
    hosts = [r["host"] for r in store.list(host="Api.Example.COM")]
    assert hosts == ["api.example.com"]
    assert [r["host"] for r in store.list(host="example.com")] == ["EXAMPLE.com"]


def test_host_wildcard_matches_apex_and_subdomains_not_lookalikes(store: FlowStore):
    store.add_flow(**_flow(host="example.com"))
    store.add_flow(**_flow(host="a.b.example.com"))
    store.add_flow(**_flow(host="evilexample.com"))
    store.add_flow(**_flow(host="example.com.evil.net"))
    hosts = [r["host"] for r in store.list(host="*.example.com")]
    assert hosts == ["example.com", "a.b.example.com"]


def test_status_filters(store: FlowStore):
    codes = [200, 204, 301, 404, 503, None]
    for i, code in enumerate(codes):
        store.add_flow(**_flow(status_code=code, path=f"/s{i}", error="boom" if i == 5 else ""))
    def paths(**kw):
        return [r["path"] for r in store.list(**kw)]
    assert paths(status=200) == ["/s0"]
    assert paths(status="2xx") == ["/s0", "/s1"]
    assert paths(status="3xx") == ["/s2"]
    assert paths(status="4xx") == ["/s3"]
    assert paths(status="5xx") == ["/s4"]
    assert paths(status="error") == ["/s5"]
    with pytest.raises(ValueError):
        store.list(status="bogus")


def test_update_flow_fills_in_response(store: FlowStore):
    fid = store.add_flow(**_flow(status_code=None, resp_body=None, resp_headers=[], duration_ms=None))
    store.update_flow(
        fid,
        status_code=418,
        resp_body=b"teapot",
        resp_headers=[["X-A", "1"], ["X-A", "2"]],
        resp_body_truncated=True,
        duration_ms=3.0,
    )
    row = store.get(fid)
    assert row is not None
    assert row["status_code"] == 418
    assert row["resp_body"] == b"teapot"
    assert row["resp_headers"] == [["X-A", "1"], ["X-A", "2"]]
    assert row["resp_body_truncated"] is True
    assert row["duration_ms"] == 3.0
    assert row["host"] == "api.example.com"  # untouched


def test_update_flow_unknown_field_raises(store: FlowStore):
    fid = store.add_flow(**_flow())
    with pytest.raises(ValueError):
        store.update_flow(fid, not_a_field=1)
    with pytest.raises(ValueError):
        store.update_flow(fid, id=77)
    with pytest.raises(ValueError):
        store.update_flow(fid, seq=77)


def test_update_flow_missing_id_is_noop(store: FlowStore):
    store.update_flow(424242, status_code=500)
    assert store.count() == 0


def test_purge_older_than_deletes_only_old_flows(store: FlowStore):
    now = 1_000_000_000.0
    day = 86400.0
    store.add_flow(**_flow(ts=now - 10 * day, path="/old"))
    store.add_flow(**_flow(ts=now - 8 * day, path="/old2"))
    store.add_flow(**_flow(ts=now - 6 * day, path="/keep"))
    store.add_flow(**_flow(ts=now, path="/new"))
    deleted = store.purge_older_than(7, now=now)
    assert deleted == 2
    assert [r["path"] for r in store.list()] == ["/keep", "/new"]
    assert store.purge_older_than(7, now=now) == 0


def test_purge_rejects_negative_days(store: FlowStore):
    with pytest.raises(ValueError):
        store.purge_older_than(-1)


def test_two_instances_on_same_file_see_each_others_writes(tmp_path: Path):
    db = tmp_path / "shared.db"
    writer = FlowStore(db)  # e.g. the mitmdump process
    reader = FlowStore(db)  # e.g. the orchestrator process
    try:
        fid = writer.add_flow(**_flow(path="/from-writer"))
        assert reader.get(fid) is not None
        assert [r["path"] for r in reader.list()] == ["/from-writer"]
        reader.update_flow(fid, status_code=201)
        assert writer.get(fid)["status_code"] == 201
        fid2 = reader.add_flow(**_flow(path="/from-reader"))
        assert writer.last_seq() == fid2
        assert writer.count() == 2
    finally:
        writer.close()
        reader.close()


def test_concurrent_writers_from_threads_and_processes_simulated(tmp_path: Path):
    db = tmp_path / "hammer.db"
    shared = FlowStore(db)
    other = FlowStore(db)  # second connection, like a second process
    errors: list[BaseException] = []
    per_thread = 50

    def worker(store: FlowStore, tag: str) -> None:
        try:
            for i in range(per_thread):
                store.add_flow(**_flow(path=f"/{tag}/{i}"))
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(shared if n % 2 == 0 else other, f"t{n}"))
        for n in range(8)
    ]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert not errors, errors
        assert shared.count() == 8 * per_thread
        ids = [r["id"] for r in shared.list(limit=1000)]
        assert len(ids) == len(set(ids))
    finally:
        shared.close()
        other.close()


def test_close_twice_is_fine_and_use_after_close_raises(tmp_path: Path):
    s = FlowStore(tmp_path / "c.db")
    s.close()
    s.close()
    with pytest.raises(RuntimeError):
        s.count()


def test_add_flow_signature_has_expected_keywords():
    params = inspect.signature(FlowStore.add_flow).parameters
    assert "req_headers" in params and params["req_headers"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["req_body_truncated"].default is False
    assert params["duration_ms"].default is None
