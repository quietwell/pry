"""SQLite flow store for the lab HTTPS-interception feature.

The mitmdump process (the addon) writes flows and the orchestrator process
reads them. Each process opens its own :class:`FlowStore` on the same file.
The database runs in WAL mode so a reader never blocks the writer, and
``busy_timeout`` makes a briefly locked database wait instead of failing.

Bodies are stored raw and unredacted. Redaction happens at read time in the
caller, never here.

Within one process a single :class:`FlowStore` may be shared by several
threads: every operation runs under one lock on one connection.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
BUSY_TIMEOUT_MS = 5000
LIST_LIMIT_MAX = 1000

_TEXT_FIELDS = frozenset(
    {
        "session_id",
        "client_ip",
        "scheme",
        "host",
        "method",
        "path",
        "url",
        "req_content_type",
        "resp_content_type",
        "error",
        "tls_version",
        "server_cert_subject",
    }
)
_HEADER_FIELDS = frozenset({"req_headers", "resp_headers"})
_BODY_FIELDS = frozenset({"req_body", "resp_body"})
_BOOL_FIELDS = frozenset({"req_body_truncated", "resp_body_truncated"})
_FLOAT_FIELDS = frozenset({"ts", "duration_ms"})
_INT_FIELDS = frozenset({"port", "status_code"})

# Every settable field, i.e. the keyword arguments of add_flow().
FLOW_FIELDS = frozenset(
    _TEXT_FIELDS | _HEADER_FIELDS | _BODY_FIELDS | _BOOL_FIELDS | _FLOAT_FIELDS | _INT_FIELDS
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id            TEXT    NOT NULL,
    ts                    REAL    NOT NULL,
    client_ip             TEXT    NOT NULL DEFAULT '',
    scheme                TEXT    NOT NULL DEFAULT '',
    host                  TEXT    NOT NULL DEFAULT '',
    port                  INTEGER NOT NULL DEFAULT 0,
    method                TEXT    NOT NULL DEFAULT '',
    path                  TEXT    NOT NULL DEFAULT '',
    url                   TEXT    NOT NULL DEFAULT '',
    status_code           INTEGER,
    req_headers           TEXT    NOT NULL DEFAULT '[]',
    resp_headers          TEXT    NOT NULL DEFAULT '[]',
    req_body              BLOB,
    resp_body             BLOB,
    req_content_type      TEXT    NOT NULL DEFAULT '',
    resp_content_type     TEXT    NOT NULL DEFAULT '',
    req_body_truncated    INTEGER NOT NULL DEFAULT 0,
    resp_body_truncated   INTEGER NOT NULL DEFAULT 0,
    error                 TEXT    NOT NULL DEFAULT '',
    duration_ms           REAL,
    tls_version           TEXT    NOT NULL DEFAULT '',
    server_cert_subject   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS flows_session_id ON flows (session_id, id);
CREATE INDEX IF NOT EXISTS flows_host ON flows (host);
CREATE INDEX IF NOT EXISTS flows_ts ON flows (ts);
"""


def _encode_field(name: str, value: Any) -> Any:
    """Convert one Python value to the form stored in SQLite; raises on bad types."""
    if name in _TEXT_FIELDS:
        if not isinstance(value, str):
            raise TypeError(f"{name} must be str, got {type(value).__name__}")
        return value
    if name in _HEADER_FIELDS:
        pairs = []
        for pair in value:
            key, val = pair
            if not isinstance(key, str) or not isinstance(val, str):
                raise TypeError(f"{name} entries must be [str, str] pairs")
            pairs.append([key, val])
        return json.dumps(pairs)
    if name in _BODY_FIELDS:
        if value is None:
            return None
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        raise TypeError(f"{name} must be bytes or None, got {type(value).__name__}")
    if name in _BOOL_FIELDS:
        return 1 if value else 0
    if name in _FLOAT_FIELDS:
        return None if value is None else float(value)
    if name in _INT_FIELDS:
        return None if value is None else int(value)
    raise ValueError(f"unknown flow field: {name}")


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "seq": row["id"],
        "session_id": row["session_id"],
        "ts": row["ts"],
        "client_ip": row["client_ip"],
        "scheme": row["scheme"],
        "host": row["host"],
        "port": row["port"],
        "method": row["method"],
        "path": row["path"],
        "url": row["url"],
        "status_code": row["status_code"],
        "req_headers": json.loads(row["req_headers"]),
        "resp_headers": json.loads(row["resp_headers"]),
        "req_body": row["req_body"],
        "resp_body": row["resp_body"],
        "req_content_type": row["req_content_type"],
        "resp_content_type": row["resp_content_type"],
        "req_body_truncated": bool(row["req_body_truncated"]),
        "resp_body_truncated": bool(row["resp_body_truncated"]),
        "error": row["error"],
        "duration_ms": row["duration_ms"],
        "tls_version": row["tls_version"],
        "server_cert_subject": row["server_cert_subject"],
    }


def _where(
    session_id: str | None, host: str | None, status: str | int | None, since_seq: int
) -> tuple[str, list[Any]]:
    """The WHERE clause shared by ``list`` and ``count``, with its values."""
    clauses = ["id > ?"]
    params: list[Any] = [int(since_seq)]
    if session_id is not None:
        clauses.append("session_id = ?")
        params.append(session_id)
    if host is not None:
        clause, args = _host_clause(host)
        clauses.append(clause)
        params.extend(args)
    if status is not None:
        clause, args = _status_clause(status)
        clauses.append(clause)
        params.extend(args)
    return " AND ".join(clauses), params


def _host_clause(host: str) -> tuple[str, list[Any]]:
    """SQL for an exact (case-insensitive) host, or ``*.example.com``.

    The wildcard form matches the apex ``example.com`` and every subdomain.
    Look-alikes such as ``evilexample.com`` do not match.
    """
    name = host.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    if name.startswith("*."):
        base = name[2:]
        if not base:
            raise ValueError("host wildcard needs a domain after '*.'")
        suffix = "." + base
        return (
            "(lower(host) = ? OR substr(lower(host), -?) = ?)",
            [base, len(suffix), suffix],
        )
    return "lower(host) = ?", [name]


def _status_clause(status: str | int) -> tuple[str, list[Any]]:
    """SQL for an exact status code, a ``2xx``-style class, or ``error``."""
    if isinstance(status, bool):
        raise ValueError("status must be an int, a class like '4xx', or 'error'")
    if isinstance(status, int):
        return "status_code = ?", [status]
    text = str(status).strip().lower()
    if text == "error":
        return "error <> ''", []
    if len(text) == 3 and text[0] in "12345" and text[1:] == "xx":
        low = int(text[0]) * 100
        return "status_code >= ? AND status_code < ?", [low, low + 100]
    if text.isdigit():
        return "status_code = ?", [int(text)]
    raise ValueError(f"unsupported status filter: {status!r}")


class FlowStore:
    """Thread-safe SQLite store of intercepted flows (one row per flow)."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            str(self.path),
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            check_same_thread=False,
            isolation_level=None,  # autocommit; explicit BEGIN where needed
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            conn = self._conn
            conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript(_SCHEMA)
            self._check_schema_version(conn)

    @staticmethod
    def _check_schema_version(conn: sqlite3.Connection) -> None:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
            current = row[0]
            if current is None:
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
            elif current > SCHEMA_VERSION:
                raise RuntimeError(
                    f"flow store schema v{current} is newer than this build (v{SCHEMA_VERSION})"
                )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    def _require_open(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("FlowStore is closed")
        return self._conn

    def add_flow(
        self,
        *,
        session_id: str,
        ts: float,
        client_ip: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        path: str,
        url: str,
        status_code: int | None,
        req_headers: list[list[str]],
        resp_headers: list[list[str]],
        req_body: bytes | None,
        resp_body: bytes | None,
        req_content_type: str = "",
        resp_content_type: str = "",
        req_body_truncated: bool = False,
        resp_body_truncated: bool = False,
        error: str = "",
        duration_ms: float | None = None,
        tls_version: str = "",
        server_cert_subject: str = "",
    ) -> int:
        """Insert one flow and return its id (also its ``seq``)."""
        values = {
            "session_id": session_id,
            "ts": ts,
            "client_ip": client_ip,
            "scheme": scheme,
            "host": host,
            "port": port,
            "method": method,
            "path": path,
            "url": url,
            "status_code": status_code,
            "req_headers": req_headers,
            "resp_headers": resp_headers,
            "req_body": req_body,
            "resp_body": resp_body,
            "req_content_type": req_content_type,
            "resp_content_type": resp_content_type,
            "req_body_truncated": req_body_truncated,
            "resp_body_truncated": resp_body_truncated,
            "error": error,
            "duration_ms": duration_ms,
            "tls_version": tls_version,
            "server_cert_subject": server_cert_subject,
        }
        names = list(values)
        encoded = tuple(_encode_field(name, values[name]) for name in names)
        sql = (
            f"INSERT INTO flows ({', '.join(names)}) "
            f"VALUES ({', '.join('?' for _ in names)})"
        )
        with self._lock:
            cur = self._require_open().execute(sql, encoded)
            return int(cur.lastrowid)  # type: ignore[arg-type]

    def update_flow(self, flow_id: int, **fields: Any) -> None:
        """Overwrite the given fields of one flow.

        Unknown field names raise ValueError. An id that does not exist is
        a silent no-op.
        """
        unknown = sorted(set(fields) - FLOW_FIELDS)
        if unknown:
            raise ValueError(f"unknown flow field(s): {', '.join(unknown)}")
        if not fields:
            return
        names = list(fields)
        encoded = [_encode_field(name, fields[name]) for name in names]
        assignments = ", ".join(f"{name} = ?" for name in names)
        with self._lock:
            self._require_open().execute(
                f"UPDATE flows SET {assignments} WHERE id = ?", (*encoded, int(flow_id))
            )

    def get(self, flow_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = (
                self._require_open()
                .execute("SELECT * FROM flows WHERE id = ?", (int(flow_id),))
                .fetchone()
            )
        return None if row is None else _row_to_dict(row)

    def list(
        self,
        *,
        session_id: str | None = None,
        host: str | None = None,
        status: str | int | None = None,
        since_seq: int = 0,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Flows with ``id > since_seq`` in ascending id order.

        ``limit`` is capped at ``LIST_LIMIT_MAX`` (1000).
        """
        limit = int(limit)
        offset = int(offset)
        if limit < 0 or offset < 0:
            raise ValueError("limit and offset must be >= 0")
        where, params = _where(session_id, host, status, since_seq)
        params.extend([min(limit, LIST_LIMIT_MAX), offset])
        sql = f"SELECT * FROM flows WHERE {where} ORDER BY id ASC LIMIT ? OFFSET ?"
        with self._lock:
            rows = self._require_open().execute(sql, params).fetchall()
        return [_row_to_dict(row) for row in rows]

    def count(
        self,
        session_id: str | None = None,
        *,
        host: str | None = None,
        status: str | int | None = None,
        since_seq: int = 0,
    ) -> int:
        """How many flows :meth:`list` would return without a limit."""
        where, params = _where(session_id, host, status, since_seq)
        with self._lock:
            row = (
                self._require_open()
                .execute(f"SELECT COUNT(*) FROM flows WHERE {where}", params)
                .fetchone()
            )
        return int(row[0])

    def last_seq(self) -> int:
        """Highest id ever assigned (0 if none). Survives purges, since ids are AUTOINCREMENT."""
        with self._lock:
            row = (
                self._require_open()
                .execute(
                    "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'flows'), 0)"
                )
                .fetchone()
            )
        return int(row[0])

    def purge_older_than(self, days: float, *, now: float | None = None) -> int:
        """Delete flows whose ``ts`` is older than ``days`` days. Returns the count deleted."""
        if days < 0:
            raise ValueError("days must be >= 0")
        current = time.time() if now is None else now
        cutoff = current - float(days) * 86400.0
        with self._lock:
            cur = self._require_open().execute("DELETE FROM flows WHERE ts < ?", (cutoff,))
            return int(cur.rowcount)

    def close(self) -> None:
        """Close the connection. Safe to call more than once."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
