"""Tests for pry.mitm.addon (policy and hook behaviour with fake flows).

The fakes mirror the attribute shape of mitmproxy's HTTPFlow, client/server
connections and TLS hook data. Tests that need the real mitmproxy package are
guarded with pytest.importorskip("mitmproxy").
"""
from __future__ import annotations

import asyncio
import copy
import importlib.util
import inspect
import json
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

import pry.mitm.addon as addon_module
from pry.mitm.addon import (
    CONFIG_ENV,
    AddonConfig,
    PryMitmAddon,
    build_record,
    normalize_ip,
    truncate,
)
from pry.mitm.store import FlowStore

NOW = 1_000_000.0
FAR_FUTURE = 4_102_444_800.0  # 2100-01-01
ADDON_LOGGER = "pry.mitm.addon"


# --------------------------------------------------------------------------
# Fakes shaped like mitmproxy objects
# --------------------------------------------------------------------------


@dataclass
class FakeHeaders:
    fields: tuple = ()  # mitmproxy Headers.fields: tuple of (bytes, bytes)


@dataclass
class FakeRequest:
    host: str = "api.example.com"
    method: str = "POST"
    scheme: str = "https"
    port: int = 443
    path: str = "/v1/items?x=1"
    headers: FakeHeaders = field(default_factory=FakeHeaders)
    raw_content: bytes | None = b'{"q":1}'
    timestamp_start: float | None = 1000.0

    @property
    def pretty_host(self) -> str:
        return self.host

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}{self.path}"


@dataclass
class FakeResponse:
    status_code: int = 200
    headers: FakeHeaders = field(default_factory=FakeHeaders)
    raw_content: bytes | None = b""
    timestamp_end: float | None = 1000.25


@dataclass
class FakeCert:
    subject: list = field(default_factory=list)


@dataclass
class FakeServerConn:
    certificate_list: list = field(default_factory=list)
    tls_version: str | None = None
    address: Any = None


@dataclass
class FakeClientConn:
    peername: Any = ("10.0.0.5", 51515)
    tls_version: str | None = None
    sni: str | None = None
    error: str | None = None


@dataclass
class FakeError:
    msg: str
    timestamp: float = 1000.5


@dataclass
class FakeFlow:
    id: str
    client_conn: FakeClientConn
    server_conn: FakeServerConn
    request: FakeRequest
    response: FakeResponse | None = None
    error: FakeError | None = None
    killed: bool = False

    def kill(self) -> None:
        self.killed = True


@dataclass
class FakeServerAddr:
    address: Any = None


@dataclass
class FakeContext:
    client: FakeClientConn
    server: FakeServerAddr


@dataclass
class FakeTlsData:
    conn: FakeClientConn
    context: FakeContext


@dataclass
class FakeClientHello:
    sni: str | None = None


@dataclass
class FakeClientHelloData:
    context: FakeContext
    client_hello: FakeClientHello
    ignore_connection: bool = False


def make_flow(
    *,
    flow_id: str = "flow-1",
    client_ip: str = "10.0.0.5",
    host: str = "api.example.com",
    status: int = 200,
    resp: bool = True,
    err: str | None = None,
    req_body: bytes | None = b'{"q":1}',
    resp_body: bytes | None = b"0123456789" * 4,
) -> FakeFlow:
    request = FakeRequest(
        host=host,
        headers=FakeHeaders(
            (
                (b"Content-Type", b"application/json"),
                (b"X-Dup", b"1"),
                (b"X-Dup", b"2"),
            )
        ),
        raw_content=req_body,
        timestamp_start=1000.0,
    )
    response = None
    if resp:
        response = FakeResponse(
            status_code=status,
            headers=FakeHeaders(
                (
                    (b"Content-Type", b"text/plain"),
                    (b"Set-Cookie", b"a=1"),
                    (b"Set-Cookie", b"b=2"),
                )
            ),
            raw_content=resp_body,
            timestamp_end=1000.25,
        )
    server = FakeServerConn(
        certificate_list=[FakeCert(subject=[("CN", "api.example.com"), ("O", "Example Inc")])],
        tls_version="TLSv1.3",
    )
    client = FakeClientConn(peername=(client_ip, 51515), tls_version="TLSv1.3", sni=host)
    return FakeFlow(
        id=flow_id,
        client_conn=client,
        server_conn=server,
        request=request,
        response=response,
        error=FakeError(err) if err is not None else None,
    )


def make_config(tmp_path: Path, **overrides: Any) -> AddonConfig:
    values: dict[str, Any] = dict(
        session_id="sess-1",
        db_path=str(tmp_path / "flows.db"),
        allowed_client_ips=["10.0.0.5"],
        scope_domains=["example.com"],
        expires_epoch=FAR_FUTURE,
        body_cap_bytes=16,
    )
    values.update(overrides)
    return AddonConfig(**values)


@pytest.fixture
def store(tmp_path: Path):
    s = FlowStore(tmp_path / "flows.db")
    yield s
    s.close()


@pytest.fixture
def shutdowns() -> list[str]:
    return []


@pytest.fixture
def make_addon(tmp_path: Path, store: FlowStore, shutdowns: list[str]):
    def _make(config: AddonConfig | None = None, *, with_store: bool = True) -> PryMitmAddon:
        return PryMitmAddon(
            config or make_config(tmp_path),
            store=store if with_store else None,
            clock=lambda: NOW,
            shutdown=lambda: shutdowns.append("down"),
        )

    return _make


def _rows(store: FlowStore) -> list[dict[str, Any]]:
    return store.list(limit=1000)


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------


def test_config_load_reads_all_keys_and_normalizes_scope(tmp_path: Path):
    path = tmp_path / "mitm.json"
    path.write_text(
        json.dumps(
            {
                "session_id": "sess-9",
                "db_path": str(tmp_path / "x.db"),
                "allowed_client_ips": ["10.0.0.5", "::ffff:192.168.1.7"],
                "scope_domains": ["*.Example.com.", "Lab.Test"],
                "expires_epoch": 1234.5,
                "body_cap_bytes": 4096,
            }
        ),
        encoding="utf-8",
    )
    cfg = AddonConfig.load(path)
    assert cfg.session_id == "sess-9"
    assert cfg.db_path == str(tmp_path / "x.db")
    assert cfg.allowed_client_ips == ["10.0.0.5", "::ffff:192.168.1.7"]
    assert cfg.scope_domains == ["example.com", "lab.test"]
    assert cfg.expires_epoch == 1234.5
    assert cfg.body_cap_bytes == 4096


_GOOD_CONFIG = {
    "session_id": "s",
    "db_path": "p.db",
    "allowed_client_ips": ["10.0.0.5"],
    "scope_domains": ["example.com"],
    "expires_epoch": 1.0,
    "body_cap_bytes": 1,
}


@pytest.mark.parametrize(
    "override",
    [
        {"session_id": ""},
        {"db_path": None},
        {"allowed_client_ips": "10.0.0.5"},
        {"allowed_client_ips": ["10.0.0.0/24"]},  # exact IPs only, no CIDR
        {"scope_domains": [""]},
        {"expires_epoch": True},
        {"expires_epoch": "soon"},
        {"body_cap_bytes": -1},
        {"body_cap_bytes": 1.5},
    ],
)
def test_config_load_rejects_bad_values(tmp_path: Path, override: dict[str, Any]):
    path = tmp_path / "mitm.json"
    path.write_text(json.dumps({**_GOOD_CONFIG, **override}), encoding="utf-8")
    with pytest.raises(ValueError):
        AddonConfig.load(path)


@pytest.mark.parametrize("missing", list(_GOOD_CONFIG))
def test_config_load_rejects_missing_key(tmp_path: Path, missing: str):
    body = {k: v for k, v in _GOOD_CONFIG.items() if k != missing}
    path = tmp_path / "mitm.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(ValueError, match=missing):
        AddonConfig.load(path)


def test_config_load_rejects_non_object(tmp_path: Path):
    path = tmp_path / "mitm.json"
    path.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError):
        AddonConfig.load(path)


# --------------------------------------------------------------------------
# Client allow-list
# --------------------------------------------------------------------------

ALLOWED = ["10.0.0.5", "::ffff:192.168.1.7", "fe80::1"]


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("10.0.0.5", True),
        (" 10.0.0.5 ", True),
        ("10.0.0.50", False),
        ("10.0.0.0", False),
        ("10.0.0.5.1", False),
        ("::ffff:10.0.0.5", True),  # IPv4-mapped form of an allowed IPv4 client
        ("::ffff:10.0.0.6", False),
        ("192.168.1.7", True),  # allowed as a mapped IPv6 entry
        ("::ffff:192.168.1.7", True),
        ("10.0.0.5%eth0", True),  # %scope stripped
        ("FE80::1", True),
        ("fe80::1%12", True),
        ("fe80::2", False),
        ("", False),
        ("not-an-ip", False),
    ],
)
def test_client_allowed_table(tmp_path: Path, ip: str, expected: bool):
    cfg = make_config(tmp_path, allowed_client_ips=list(ALLOWED))
    assert cfg.client_allowed(ip) is expected
    assert PryMitmAddon(cfg, clock=lambda: NOW).client_allowed(ip) is expected


def test_empty_allow_list_denies_everyone(tmp_path: Path):
    cfg = make_config(tmp_path, allowed_client_ips=[])
    assert cfg.client_allowed("10.0.0.5") is False


def test_normalize_ip_unwraps_mapped_and_strips_scope():
    assert normalize_ip("::ffff:1.2.3.4") == "1.2.3.4"
    assert normalize_ip("fe80::1%eth0") == "fe80::1"
    assert normalize_ip("2001:DB8::1") == "2001:db8::1"
    assert normalize_ip("example.com") is None


# --------------------------------------------------------------------------
# Scope
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", True),
        ("EXAMPLE.COM", True),
        ("example.com.", True),
        ("Example.Com.", True),
        ("api.example.com", True),
        ("deep.a.b.example.com", True),
        ("evilexample.com", False),  # look-alike must not match
        ("xexample.com", False),
        ("example.com.evil.net", False),
        ("example.co", False),
        ("example.org", False),
        ("", False),
        ("   ", False),
    ],
)
def test_in_scope_table(tmp_path: Path, host: str, expected: bool):
    cfg = make_config(tmp_path, scope_domains=["example.com"])
    assert cfg.in_scope(host) is expected


def test_wildcard_scope_entry_matches_apex_and_subdomains(tmp_path: Path):
    cfg = make_config(tmp_path, scope_domains=["*.example.com"])
    assert cfg.in_scope("example.com") is True
    assert cfg.in_scope("a.example.com") is True
    assert cfg.in_scope("evilexample.com") is False


def test_no_scope_domains_means_nothing_in_scope(tmp_path: Path):
    cfg = make_config(tmp_path, scope_domains=[])
    assert cfg.in_scope("example.com") is False


# --------------------------------------------------------------------------
# Expiry, truncation, record building
# --------------------------------------------------------------------------


def test_expired_uses_explicit_now_and_clock(tmp_path: Path):
    cfg = make_config(tmp_path, expires_epoch=NOW + 10)
    addon = PryMitmAddon(cfg, clock=lambda: NOW)
    assert addon.expired() is False
    assert addon.expired(now=NOW + 9.9) is False
    assert addon.expired(now=NOW + 10) is True
    assert addon.expired(now=NOW + 11) is True
    later = PryMitmAddon(cfg, clock=lambda: NOW + 10)
    assert later.expired() is True


@pytest.mark.parametrize(
    ("body", "cap", "expected"),
    [
        (None, 4, (None, False)),
        (b"", 4, (b"", False)),
        (b"abcd", 4, (b"abcd", False)),
        (b"abcde", 4, (b"abcd", True)),
        (b"abc", 0, (b"", True)),
        (b"", 0, (b"", False)),
        (b"abc", -5, (b"", True)),
    ],
)
def test_truncate_table(body, cap, expected):
    assert truncate(body, cap) == expected


def test_build_record_feeds_add_flow_directly(store: FlowStore):
    record = build_record(
        session_id="s",
        ts=5.0,
        client_ip="10.0.0.5",
        scheme="https",
        host="api.example.com",
        port=443,
        method="GET",
        path="/",
        url="https://api.example.com/",
        status_code=200,
        req_headers=[("Accept", "a"), ("Accept", "b")],
        resp_headers=[("Content-Type", "text/plain")],
        req_body=None,
        resp_body=b"x" * 10,
        body_cap_bytes=4,
    )
    expected_keys = set(inspect.signature(FlowStore.add_flow).parameters) - {"self"}
    assert set(record) == expected_keys
    fid = store.add_flow(**record)
    row = store.get(fid)
    assert row["req_headers"] == [["Accept", "a"], ["Accept", "b"]]
    assert row["resp_body"] == b"xxxx"
    assert row["resp_body_truncated"] is True
    assert row["req_body_truncated"] is False
    assert row["resp_content_type"] == "text/plain"


# --------------------------------------------------------------------------
# Flow recording
# --------------------------------------------------------------------------


def test_response_writes_expected_row(make_addon, store: FlowStore):
    addon = make_addon()
    addon.response(make_flow())
    rows = _rows(store)
    assert len(rows) == 1
    row = rows[0]
    assert row["session_id"] == "sess-1"
    assert row["ts"] == 1000.0
    assert row["client_ip"] == "10.0.0.5"
    assert row["scheme"] == "https"
    assert row["host"] == "api.example.com"
    assert row["port"] == 443
    assert row["method"] == "POST"
    assert row["path"] == "/v1/items?x=1"
    assert row["url"] == "https://api.example.com/v1/items?x=1"
    assert row["status_code"] == 200
    assert row["req_headers"] == [
        ["Content-Type", "application/json"],
        ["X-Dup", "1"],
        ["X-Dup", "2"],
    ]
    assert row["resp_headers"] == [
        ["Content-Type", "text/plain"],
        ["Set-Cookie", "a=1"],
        ["Set-Cookie", "b=2"],
    ]
    assert row["req_body"] == b'{"q":1}'
    assert row["req_body_truncated"] is False
    # cap is 16 bytes: the 40-byte response body is cut and flagged
    assert row["resp_body"] == (b"0123456789" * 4)[:16]
    assert row["resp_body_truncated"] is True
    assert row["req_content_type"] == "application/json"
    assert row["resp_content_type"] == "text/plain"
    assert row["duration_ms"] == pytest.approx(250.0)
    assert row["tls_version"] == "TLSv1.3"
    assert row["server_cert_subject"] == "CN=api.example.com, O=Example Inc"
    assert row["error"] == ""


def test_response_hook_does_not_modify_the_flow(make_addon):
    addon = make_addon()
    flow = make_flow()
    before = copy.deepcopy(flow)
    addon.response(flow)
    assert flow == before
    assert flow.killed is False


def test_error_only_flow_is_recorded_with_error_text(make_addon, store: FlowStore):
    addon = make_addon()
    addon.error(make_flow(resp=False, err="client disconnected"))
    (row,) = _rows(store)
    assert row["status_code"] is None
    assert row["error"] == "client disconnected"
    assert row["duration_ms"] == pytest.approx(500.0)


def test_error_after_response_updates_the_same_row(make_addon, store: FlowStore):
    addon = make_addon()
    flow = make_flow(flow_id="same")
    addon.response(flow)
    flow.error = FakeError("stream aborted")
    addon.error(flow)
    rows = _rows(store)
    assert len(rows) == 1
    assert rows[0]["status_code"] == 200
    assert rows[0]["error"] == "stream aborted"


def test_tls_failed_client_records_handshake_error(make_addon, store: FlowStore):
    addon = make_addon()
    client = FakeClientConn(
        peername=("10.0.0.5", 4000),
        sni="api.example.com",
        error="remote error: tls alert certificate unknown",
    )
    ctx = FakeContext(client=client, server=FakeServerAddr(address=("api.example.com", 443)))
    addon.tls_failed_client(FakeTlsData(conn=client, context=ctx))
    (row,) = _rows(store)
    assert row["error"] == (
        "client_tls_handshake_failed: remote error: tls alert certificate unknown"
    )
    assert row["host"] == "api.example.com"
    assert row["port"] == 443
    assert row["scheme"] == "https"
    assert row["status_code"] is None
    assert row["req_headers"] == []


@pytest.mark.parametrize(
    ("client_ip", "sni", "target"),
    [
        ("203.0.113.9", "api.example.com", ("api.example.com", 443)),  # client not allowed
        ("10.0.0.5", "evilexample.com", ("evilexample.com", 443)),  # host out of scope
        ("10.0.0.5", None, ("203.0.113.9", 443)),  # no name at all
    ],
)
def test_tls_failed_client_writes_nothing_when_not_admitted(
    make_addon, store: FlowStore, client_ip, sni, target
):
    addon = make_addon()
    client = FakeClientConn(peername=(client_ip, 1), sni=sni, error="handshake failed")
    ctx = FakeContext(client=client, server=FakeServerAddr(address=target))
    addon.tls_failed_client(FakeTlsData(conn=client, context=ctx))
    assert store.count() == 0


def test_disallowed_client_is_dropped_and_writes_nothing(make_addon, store: FlowStore, caplog):
    addon = make_addon()
    client = FakeClientConn(peername=("203.0.113.9", 1234))
    with caplog.at_level("WARNING", logger=ADDON_LOGGER):
        addon.client_connected(client)
    assert client.error == "client not allowed"
    messages = [r.getMessage() for r in caplog.records if r.name == ADDON_LOGGER]
    assert messages == ["mitm: refused client 203.0.113.9 (not in allowed_client_ips)"]

    addon.response(make_flow(client_ip="203.0.113.9"))
    addon.error(make_flow(client_ip="203.0.113.9", resp=False, err="x"))
    assert store.count() == 0


def test_allowed_client_is_left_alone(make_addon):
    addon = make_addon()
    for peer in (("10.0.0.5", 1), ("::ffff:10.0.0.5", 1)):
        client = FakeClientConn(peername=peer)
        addon.client_connected(client)
        assert client.error is None


def test_out_of_scope_host_writes_nothing(make_addon, store: FlowStore):
    addon = make_addon()
    addon.response(make_flow(host="evilexample.com"))
    addon.response(make_flow(host="other.test", flow_id="flow-2"))
    addon.error(make_flow(host="other.test", flow_id="flow-3", resp=False, err="x"))
    assert store.count() == 0


def test_in_scope_subdomain_is_recorded(make_addon, store: FlowStore):
    addon = make_addon()
    addon.response(make_flow(host="deep.api.example.com"))
    assert [r["host"] for r in _rows(store)] == ["deep.api.example.com"]


def test_store_failure_never_breaks_traffic(tmp_path: Path, shutdowns, caplog):
    class BrokenStore:
        def add_flow(self, **kwargs):
            raise sqlite3.OperationalError("disk I/O error")

        def update_flow(self, flow_id, **kwargs):
            raise sqlite3.OperationalError("disk I/O error")

        def close(self):
            pass

    addon = PryMitmAddon(
        make_config(tmp_path), store=BrokenStore(), clock=lambda: NOW, shutdown=lambda: None
    )
    with caplog.at_level("ERROR", logger=ADDON_LOGGER):
        addon.response(make_flow())  # must not raise
    assert "could not store flow" in caplog.text


# --------------------------------------------------------------------------
# TLS interception decision (tls_clienthello)
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sni", "target", "intercept"),
    [
        ("api.example.com", "10.1.2.3", True),  # transparent: IP target, name from SNI
        ("api.example.com", "api.example.com", True),
        ("api.example.com", None, True),
        (None, "api.example.com", True),  # no SNI, CONNECT target is in scope
        ("evil.test", "evil.test", False),
        ("evil.test", "api.example.com", False),  # every known name must be in scope
        ("api.example.com", "evil.test", False),
        ("evilexample.com", None, False),
        (None, "203.0.113.9", False),  # no name at all: pass through
        (None, None, False),
    ],
)
def test_tls_clienthello_decides_interception(
    make_addon, sni, target, intercept: bool
):
    addon = make_addon()
    data = FakeClientHelloData(
        context=FakeContext(
            client=FakeClientConn(peername=("10.0.0.5", 1)),
            server=FakeServerAddr(address=None if target is None else (target, 443)),
        ),
        client_hello=FakeClientHello(sni=sni),
    )
    addon.tls_clienthello(data)
    assert data.ignore_connection is (not intercept)


# --------------------------------------------------------------------------
# Lifecycle and TTL
# --------------------------------------------------------------------------


def test_expired_session_refuses_clients_kills_flows_and_shuts_down_once(
    tmp_path: Path, store: FlowStore, shutdowns: list[str]
):
    addon = PryMitmAddon(
        make_config(tmp_path, expires_epoch=NOW - 1),
        store=store,
        clock=lambda: NOW,
        shutdown=lambda: shutdowns.append("down"),
    )
    client = FakeClientConn(peername=("10.0.0.5", 1))
    addon.client_connected(client)
    assert client.error == "mitm session expired"

    flow = make_flow()
    addon.request(flow)
    assert flow.killed is True
    addon.client_connected(FakeClientConn(peername=("10.0.0.5", 2)))
    assert shutdowns == ["down"]


def test_request_before_expiry_is_not_touched(make_addon, shutdowns: list[str]):
    addon = make_addon()
    flow = make_flow()
    addon.request(flow)
    assert flow.killed is False
    assert shutdowns == []


async def test_ttl_timer_shuts_down_without_any_traffic(tmp_path: Path):
    calls: list[str] = []
    addon = PryMitmAddon(
        make_config(tmp_path, expires_epoch=time.time() + 0.05),
        store=None,
        shutdown=lambda: calls.append("down"),
    )
    addon.running()
    await asyncio.sleep(0.5)
    assert calls == ["down"]
    addon.done()


async def test_done_cancels_timer_and_closes_store(tmp_path: Path):
    calls: list[str] = []
    store = FlowStore(tmp_path / "d.db")
    addon = PryMitmAddon(
        make_config(tmp_path, expires_epoch=time.time() + 3600),
        store=store,
        shutdown=lambda: calls.append("down"),
    )
    addon.running()
    await asyncio.sleep(0)
    addon.done()
    assert calls == []
    with pytest.raises(RuntimeError):
        store.count()


# --------------------------------------------------------------------------
# Module entry point (`mitmdump -s addon.py`)
# --------------------------------------------------------------------------


def _load_fresh_copy(monkeypatch, name: str):
    """Execute addon.py as a new module. Registered in sys.modules so dataclasses resolve."""
    spec = importlib.util.spec_from_file_location(name, addon_module.__file__)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    return module


def test_module_imports_without_mitmproxy_and_fails_closed(monkeypatch):
    monkeypatch.setitem(sys.modules, "mitmproxy", None)  # any import of it now raises
    monkeypatch.delenv(CONFIG_ENV, raising=False)
    module = _load_fresh_copy(monkeypatch, "pry_mitm_addon_without_mitmproxy")
    assert isinstance(module.addons, list) and len(module.addons) == 1
    fail_closed = module.addons[0]
    assert fail_closed.store is None
    assert fail_closed.expired() is True
    assert fail_closed.client_allowed("10.0.0.5") is False


def test_module_reads_config_from_env_and_opens_store(monkeypatch, tmp_path: Path):
    monkeypatch.setitem(sys.modules, "mitmproxy", None)
    cfg_path = tmp_path / "mitm.json"
    cfg_path.write_text(
        json.dumps({**_GOOD_CONFIG, "db_path": str(tmp_path / "env.db"), "session_id": "from-env"}),
        encoding="utf-8",
    )
    monkeypatch.setenv(CONFIG_ENV, str(cfg_path))
    module = _load_fresh_copy(monkeypatch, "pry_mitm_addon_env")
    addon = module.addons[0]
    try:
        assert addon.config.session_id == "from-env"
        assert isinstance(addon.store, FlowStore)
        assert (tmp_path / "env.db").exists()
    finally:
        addon.done()


# --------------------------------------------------------------------------
# Real mitmproxy (skipped when the optional `mitm` extra is not installed)
# --------------------------------------------------------------------------


def test_hook_names_exist_in_installed_mitmproxy():
    pytest.importorskip("mitmproxy")
    import mitmproxy.proxy.layer  # noqa: F401  registers next_layer
    import mitmproxy.proxy.layers.tls  # noqa: F401  registers tls_* hooks
    import mitmproxy.proxy.server_hooks  # noqa: F401  registers client_connected
    from mitmproxy import hooks

    for name in (
        "client_connected",
        "tls_clienthello",
        "tls_failed_client",
        "request",
        "response",
        "error",
        "running",
        "done",
    ):
        assert name in hooks.all_hooks, name


def _real_client_hello(sni: str):
    """A genuine TLS ClientHello record for ``sni``, produced by the stdlib ssl module."""
    import ssl

    ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def test_real_client_hello_sni_drives_tls_decision(make_addon):
    pytest.importorskip("mitmproxy")
    from mitmproxy.proxy.layers.tls import parse_client_hello
    from mitmproxy.tls import ClientHelloData

    addon = make_addon()
    for sni, ignored in (("api.example.com", False), ("evil.test", True)):
        hello = parse_client_hello(_real_client_hello(sni))
        assert hello is not None and hello.sni == sni
        data = ClientHelloData(
            context=FakeContext(
                client=FakeClientConn(peername=("10.0.0.5", 1)),
                server=FakeServerAddr(address=("203.0.113.20", 443)),
            ),
            client_hello=hello,
        )
        addon.tls_clienthello(data)
        assert data.ignore_connection is ignored, sni


def test_real_client_connection_refused_sets_error(make_addon):
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tflow

    addon = make_addon()
    conn = tflow.tclient_conn()
    conn.peername = ("203.0.113.9", 1234)
    addon.client_connected(conn)
    assert conn.error == "client not allowed"

    allowed = tflow.tclient_conn()
    allowed.peername = ("10.0.0.5", 1234)
    addon.client_connected(allowed)
    assert allowed.error is None


def test_real_mitmproxy_flow_is_recorded_without_change(tmp_path: Path):
    pytest.importorskip("mitmproxy")
    from mitmproxy.test import tflow

    store = FlowStore(tmp_path / "real.db")
    addon = PryMitmAddon(
        make_config(tmp_path, body_cap_bytes=8),
        store=store,
        clock=lambda: NOW,
        shutdown=lambda: None,
    )
    try:
        flow = tflow.tflow(resp=True)
        flow.client_conn.peername = ("10.0.0.5", 40000)
        flow.request.host = "api.example.com"
        flow.request.headers["Host"] = "api.example.com"  # pretty_host prefers the Host header
        flow.request.headers["X-Dup"] = "1"
        flow.request.headers.add("X-Dup", "2")
        flow.response.raw_content = b"0123456789ABCDEF"
        before = (flow.response.raw_content, list(flow.response.headers.items(multi=True)))

        addon.response(flow)

        (row,) = store.list()
        assert row["host"] == "api.example.com"
        assert row["status_code"] == 200
        assert row["resp_body"] == b"01234567"
        assert row["resp_body_truncated"] is True
        assert [k for k, _ in row["req_headers"]].count("X-Dup") == 2
        assert (flow.response.raw_content, list(flow.response.headers.items(multi=True))) == before
    finally:
        store.close()


# ---- renew channel: expires.txt beside the config extends the TTL ----------

def test_expiry_file_extends_but_never_shortens(tmp_path):
    from pry.mitm.addon import AddonConfig, PryMitmAddon
    cfg = AddonConfig(session_id="s", db_path="", allowed_client_ips=["10.0.0.9"],
                      scope_domains=["example.com"], expires_epoch=1000.0)
    f = tmp_path / "expires.txt"
    a = PryMitmAddon(cfg, clock=lambda: 1500.0, expiry_file=f)
    assert a.expired() is True                    # no file: configured expiry applies
    f.write_text("3000")
    assert a.expired() is False and cfg.expires_epoch == 3000.0
    f.write_text("100")                           # shortening is ignored
    assert a.expired() is False and cfg.expires_epoch == 3000.0
    f.write_text("garbage")                       # garbled -> keep
    assert a.expired() is False


def test_addon_from_env_wires_expiry_file_next_to_config(tmp_path, monkeypatch):
    import json

    from pry.mitm import addon as mod
    cfgp = tmp_path / "addon.json"
    cfgp.write_text(json.dumps({"session_id": "s", "db_path": str(tmp_path / "f.db"),
                                "allowed_client_ips": ["10.0.0.9"],
                                "scope_domains": ["example.com"],
                                "expires_epoch": 1.0, "body_cap_bytes": 10}))
    a = mod.addon_from_env({mod.CONFIG_ENV: str(cfgp)})
    assert a._expiry_file == tmp_path / "expires.txt"
    a.done()
