"""mitmdump addon for the lab HTTPS-interception feature (observe-only).

Launched as::

    PRY_MITM_CONFIG=<config.json> mitmdump -s <path to this file> ...

``config.json`` carries the per-session policy; see :class:`AddonConfig`.

The addon never modifies a request or a response. Its side effects are:
dropping disallowed clients, leaving out-of-scope TLS connections
uninterpreted, killing flows and stopping the proxy once the session TTL is
reached, and writing one row per flow to the session's FlowStore.

The policy is written as plain functions and methods that take no mitmproxy
objects, so it is unit-testable without the optional ``mitm`` extra. mitmproxy
is imported only inside :func:`_shutdown_master`, and hook arguments are used
duck-typed, so this module imports cleanly without mitmproxy installed.

mitmproxy hooks used (names as derived by ``mitmproxy.hooks.Hook``; checked
against the mitmproxy 12.3.1 sources):

* ``client_connected(client)``: setting ``client.error`` closes the connection
  before any data is relayed (``proxy/server.py``, ``handle_client``).
* ``tls_clienthello(data)``: setting ``data.ignore_connection = True`` passes
  the TLS connection through as opaque TCP with no interception and no flow
  (``proxy/layers/tls.py``). This is how out-of-scope TLS is handled.
* ``tls_failed_client(data)``: the client's TLS handshake failed, as it does
  for certificate-pinning clients. There is no HTTP flow in that case, so the
  row is written here with the error text.
* ``request(flow)``: after TTL expiry, ``flow.kill()`` the flow.
* ``response(flow)`` and ``error(flow)``: one row per flow.
* ``running()``: starts an asyncio task that calls ``ctx.master.shutdown()``
  at ``expires_epoch``, even when there is no traffic.
* ``done()``: closes the FlowStore.

Known limit: a plain-HTTP request (no CONNECT, no TLS) to an out-of-scope
host is still relayed by mitmproxy's HTTP layer. Its flow is not stored, but
it is not passed through as opaque TCP either. A ``next_layer`` override would
do that, but the default NextLayer addon runs first and has already built
layers by then, and replacing them leaves stale entries in ``context.layers``.
"""

from __future__ import annotations

import asyncio
import collections
import ipaddress
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from pry.mitm.store import FlowStore
except ImportError:  # mitmdump -s may load this file outside an installed pry package
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pry.mitm.store import FlowStore

CONFIG_ENV = "PRY_MITM_CONFIG"
_CONFIG_KEYS = (
    "session_id",
    "db_path",
    "allowed_client_ips",
    "scope_domains",
    "expires_epoch",
    "body_cap_bytes",
)
_EXPIRY_POLL_MAX_S = 30.0
_ROW_MAP_MAX = 10_000

log = logging.getLogger("pry.mitm.addon")


# --------------------------------------------------------------------------
# Pure helpers (no mitmproxy, no I/O)
# --------------------------------------------------------------------------


def normalize_ip(value: object) -> str | None:
    """Canonical IP text, or None if ``value`` is not an IP address.

    Strips surrounding whitespace and a ``%scope`` suffix, and unwraps
    IPv4-mapped IPv6 (``::ffff:1.2.3.4`` becomes ``1.2.3.4``).
    """
    if not isinstance(value, str):
        return None
    text = value.strip().split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def normalize_host(value: object) -> str:
    """Lowercase, trimmed, with one trailing dot removed. '' if not a string."""
    if not isinstance(value, str):
        return ""
    name = value.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    return name


def _normalize_scope(value: object) -> str:
    name = normalize_host(value)
    if name.startswith("*."):
        name = name[2:]
    elif name.startswith("."):
        name = name[1:]
    return name


def host_in_scope(host: object, scope_domains: Iterable[str]) -> bool:
    """True if ``host`` equals a scope domain or is a subdomain of one.

    Matching is case-insensitive and ignores a trailing dot. ``evilexample.com``
    does not match ``example.com``.
    """
    name = normalize_host(host)
    if not name:
        return False
    for domain in scope_domains:
        base = _normalize_scope(domain)
        if base and (name == base or name.endswith("." + base)):
            return True
    return False


def truncate(body: bytes | None, cap: int) -> tuple[bytes | None, bool]:
    """Keep at most ``cap`` bytes. Returns ``(stored_bytes, was_truncated)``."""
    if body is None:
        return None, False
    limit = max(0, int(cap))
    if len(body) > limit:
        return bytes(body[:limit]), True
    return bytes(body), False


def _text(value: object) -> str:
    """Text safe for SQLite and JSON: undecodable bytes become backslash escapes."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "backslashreplace")
    return str(value).encode("utf-8", "backslashreplace").decode("utf-8")


def _content_type(headers: Sequence[tuple[str, str]]) -> str:
    for name, value in headers:
        if name.lower() == "content-type":
            return value
    return ""


def build_record(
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
    req_headers: Sequence[tuple[str, str]],
    resp_headers: Sequence[tuple[str, str]],
    req_body: bytes | None,
    resp_body: bytes | None,
    body_cap_bytes: int,
    error: str = "",
    duration_ms: float | None = None,
    tls_version: str = "",
    server_cert_subject: str = "",
) -> dict[str, Any]:
    """Keyword arguments for FlowStore.add_flow, with bodies capped.

    Header order and duplicates are kept, as ``[name, value]`` lists.
    """
    req_b, req_truncated = truncate(req_body, body_cap_bytes)
    resp_b, resp_truncated = truncate(resp_body, body_cap_bytes)
    req_pairs = [(_text(k), _text(v)) for k, v in req_headers]
    resp_pairs = [(_text(k), _text(v)) for k, v in resp_headers]
    return {
        "session_id": session_id,
        "ts": float(ts),
        "client_ip": _text(client_ip),
        "scheme": _text(scheme),
        "host": _text(host),
        "port": int(port),
        "method": _text(method),
        "path": _text(path),
        "url": _text(url),
        "status_code": None if status_code is None else int(status_code),
        "req_headers": [[k, v] for k, v in req_pairs],
        "resp_headers": [[k, v] for k, v in resp_pairs],
        "req_body": req_b,
        "resp_body": resp_b,
        "req_content_type": _content_type(req_pairs),
        "resp_content_type": _content_type(resp_pairs),
        "req_body_truncated": req_truncated,
        "resp_body_truncated": resp_truncated,
        "error": _text(error),
        "duration_ms": None if duration_ms is None else float(duration_ms),
        "tls_version": _text(tls_version),
        "server_cert_subject": _text(server_cert_subject),
    }


def _require_str(raw: Mapping[str, Any], key: str) -> str:
    value = raw[key]
    if not isinstance(value, str) or not value:
        raise ValueError(f"mitm config '{key}' must be a non-empty string")
    return value


def _require_str_list(raw: Mapping[str, Any], key: str) -> list[str]:
    value = raw[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"mitm config '{key}' must be a list of strings")
    return list(value)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


@dataclass
class AddonConfig:
    """Per-session policy, loaded from the JSON file named by PRY_MITM_CONFIG.

    * ``allowed_client_ips``: exact IP matches only (no CIDR). Clients from any
      other address are dropped before any data is relayed.
    * ``scope_domains``: the only hosts that are TLS-intercepted and recorded.
      Each entry matches itself and its subdomains. ``*.example.com`` is read
      as ``example.com``.
    * ``expires_epoch``: Unix time at which the proxy stops.
    * ``body_cap_bytes``: per-body bytes stored. Larger bodies are cut and
      flagged ``*_body_truncated``.
    """

    session_id: str
    db_path: str
    allowed_client_ips: list[str] = field(default_factory=list)
    scope_domains: list[str] = field(default_factory=list)
    expires_epoch: float = 0.0
    body_cap_bytes: int = 262_144

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> AddonConfig:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("mitm config must be a JSON object")
        missing = [key for key in _CONFIG_KEYS if key not in raw]
        if missing:
            raise ValueError(f"mitm config is missing: {', '.join(missing)}")

        allowed = _require_str_list(raw, "allowed_client_ips")
        for entry in allowed:
            if normalize_ip(entry) is None:
                raise ValueError(f"mitm config allowed_client_ips has a non-IP entry: {entry!r}")

        scopes = _require_str_list(raw, "scope_domains")
        normalized_scopes = []
        for entry in scopes:
            name = _normalize_scope(entry)
            if not name:
                raise ValueError("mitm config scope_domains has an empty entry")
            normalized_scopes.append(name)

        expires = raw["expires_epoch"]
        if isinstance(expires, bool) or not isinstance(expires, (int, float)):
            raise ValueError("mitm config 'expires_epoch' must be a number")

        cap = raw["body_cap_bytes"]
        if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
            raise ValueError("mitm config 'body_cap_bytes' must be an int >= 0")

        return cls(
            session_id=_require_str(raw, "session_id"),
            db_path=_require_str(raw, "db_path"),
            allowed_client_ips=allowed,
            scope_domains=normalized_scopes,
            expires_epoch=float(expires),
            body_cap_bytes=cap,
        )

    @classmethod
    def deny_all(cls) -> AddonConfig:
        """Fail-closed config used when PRY_MITM_CONFIG is missing.

        It is already expired and allows no clients, so nothing is relayed.
        """
        return cls(
            session_id="",
            db_path="",
            allowed_client_ips=[],
            scope_domains=[],
            expires_epoch=0.0,
            body_cap_bytes=0,
        )

    def client_allowed(self, ip: str) -> bool:
        wanted = normalize_ip(ip)
        if wanted is None:
            return False
        return any(normalize_ip(allowed) == wanted for allowed in self.allowed_client_ips)

    def in_scope(self, host: str) -> bool:
        return host_in_scope(host, self.scope_domains)


# --------------------------------------------------------------------------
# mitmproxy-facing addon
# --------------------------------------------------------------------------


def _shutdown_master() -> None:
    from mitmproxy import ctx  # lazy: keeps the module importable without mitmproxy

    ctx.master.shutdown()


def _peer_ip(connection: Any) -> str:
    peer = getattr(connection, "peername", None)
    if not peer:
        return ""
    raw = str(peer[0])
    return normalize_ip(raw) or raw


def _target_host(context: Any) -> str | None:
    address = getattr(context.server, "address", None)
    if not address:
        return None
    host = address[0]
    return host if isinstance(host, str) and host else None


def _target_port(context: Any) -> int:
    address = getattr(context.server, "address", None)
    if address and len(address) > 1 and isinstance(address[1], int):
        return address[1]
    return 443


def _is_ip_literal(host: str) -> bool:
    return normalize_ip(host) is not None


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    if headers is None:
        return []
    fields = getattr(headers, "fields", None)  # mitmproxy: tuple of (bytes, bytes)
    if fields is None:
        return [(_text(k), _text(v)) for k, v in headers.items(multi=True)]
    return [(_text(k), _text(v)) for k, v in fields]


def _subject_text(cert: Any) -> str:
    subject = getattr(cert, "subject", None) or []
    return ", ".join(f"{k}={v}" for k, v in subject)


def _flow_kwargs(flow: Any, *, session_id: str, client_ip: str, body_cap_bytes: int) -> dict[str, Any]:
    request = flow.request
    response = getattr(flow, "response", None)
    err = getattr(flow, "error", None)
    client = flow.client_conn
    server = getattr(flow, "server_conn", None)

    started = getattr(request, "timestamp_start", None)
    ended = None
    if response is not None and getattr(response, "timestamp_end", None):
        ended = response.timestamp_end
    elif err is not None:
        ended = getattr(err, "timestamp", None)
    duration_ms = (ended - started) * 1000.0 if started and ended else None

    certs = getattr(server, "certificate_list", None) or []
    return build_record(
        session_id=session_id,
        ts=started if started else time.time(),
        client_ip=client_ip,
        scheme=request.scheme,
        host=request.pretty_host,
        port=request.port,
        method=request.method,
        path=request.path,
        url=request.url,
        status_code=response.status_code if response is not None else None,
        req_headers=_header_pairs(request.headers),
        resp_headers=_header_pairs(response.headers) if response is not None else [],
        req_body=request.raw_content,
        resp_body=response.raw_content if response is not None else None,
        body_cap_bytes=body_cap_bytes,
        error=(getattr(err, "msg", None) or str(err)) if err is not None else "",
        duration_ms=duration_ms,
        tls_version=getattr(client, "tls_version", None) or "",
        server_cert_subject=_subject_text(certs[0]) if certs else "",
    )


def _kill(flow: Any) -> None:
    try:
        flow.kill()
    except Exception:  # already killed or not killable: nothing more to do
        log.debug("mitm: flow could not be killed", exc_info=True)


class PryMitmAddon:
    """Observe-only mitmproxy addon. See the module docstring for the hooks."""

    def __init__(
        self,
        config: AddonConfig,
        *,
        store: FlowStore | None = None,
        clock: Callable[[], float] = time.time,
        shutdown: Callable[[], None] | None = None,
        expiry_file: str | os.PathLike[str] | None = None,
    ) -> None:
        self.config = config
        # Optional renew channel: the orchestrator writes a later expiry
        # (Unix seconds) here after the target accepted a renew. Only ever
        # extends; a missing/garbled file keeps the configured expiry.
        self._expiry_file = Path(expiry_file) if expiry_file else None
        self.store = store
        self._clock = clock
        self._shutdown = shutdown if shutdown is not None else _shutdown_master
        self._stop_requested = False
        self._expiry_task: asyncio.Task[None] | None = None
        self._row_ids: collections.OrderedDict[str, int] = collections.OrderedDict()

    # -- policy (pure) ------------------------------------------------------

    def client_allowed(self, ip: str) -> bool:
        return self.config.client_allowed(ip)

    def in_scope(self, host: str) -> bool:
        return self.config.in_scope(host)

    def _refresh_expiry(self) -> None:
        if self._expiry_file is None:
            return
        try:
            later = float(self._expiry_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return
        if later > self.config.expires_epoch:
            self.config.expires_epoch = later

    def expired(self, now: float | None = None) -> bool:
        self._refresh_expiry()
        current = self._clock() if now is None else now
        return current >= self.config.expires_epoch

    def tls_intercept_allowed(self, sni: str | None, target: str | None) -> bool:
        """Whether a TLS connection may be intercepted.

        Every hostname known for the connection (SNI and the CONNECT or
        transparent target) must be in scope, and at least one must exist.
        IP-literal targets are not names, so they are ignored here.
        """
        names = [n for n in (sni, target) if n]
        hostnames = [n for n in names if not _is_ip_literal(n)]
        if not hostnames:
            return False
        return all(self.in_scope(n) for n in hostnames)

    def _admit(self, client_ip: str, host: str) -> bool:
        return self.client_allowed(client_ip) and self.in_scope(host)

    # -- lifecycle ----------------------------------------------------------

    def running(self) -> None:
        if self._expiry_task is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            log.error("mitm: no running event loop; TTL timer not scheduled")
            return
        self._expiry_task = loop.create_task(self._expire_when_due())

    async def _expire_when_due(self) -> None:
        while not self.expired():      # expired() re-reads the renew file
            remaining = self.config.expires_epoch - self._clock()
            await asyncio.sleep(min(max(remaining, 0.0), _EXPIRY_POLL_MAX_S))
        self._stop("session TTL reached")

    def _stop(self, reason: str) -> None:
        if self._stop_requested:
            return
        self._stop_requested = True
        log.warning("mitm session %s stopping: %s", self.config.session_id, reason)
        try:
            self._shutdown()
        except Exception:
            log.exception("mitm: could not shut the proxy down")

    def done(self) -> None:
        if self._expiry_task is not None:
            self._expiry_task.cancel()
        if self.store is not None:
            self.store.close()

    # -- connection-level hooks --------------------------------------------

    def client_connected(self, client: Any) -> None:
        ip = _peer_ip(client)
        if self.expired():
            self._stop("session TTL reached")
            client.error = "mitm session expired"
            return
        if not self.client_allowed(ip):
            log.warning("mitm: refused client %s (not in allowed_client_ips)", ip or "<unknown>")
            client.error = "client not allowed"

    def tls_clienthello(self, data: Any) -> None:
        sni = getattr(data.client_hello, "sni", None)
        target = _target_host(data.context)
        if not self.tls_intercept_allowed(sni, target):
            data.ignore_connection = True

    def tls_failed_client(self, data: Any) -> None:
        context = data.context
        client_ip = _peer_ip(context.client)
        host = getattr(context.client, "sni", None) or _target_host(context) or ""
        if not self._admit(client_ip, host):
            return
        cause = getattr(data.conn, "error", None) or "unknown"
        kwargs = build_record(
            session_id=self.config.session_id,
            ts=self._clock(),
            client_ip=client_ip,
            scheme="https",
            host=host,
            port=_target_port(context),
            method="",
            path="",
            url="",
            status_code=None,
            req_headers=[],
            resp_headers=[],
            req_body=None,
            resp_body=None,
            body_cap_bytes=self.config.body_cap_bytes,
            error=f"client_tls_handshake_failed: {cause}",
            tls_version=getattr(context.client, "tls_version", None) or "",
        )
        self._persist(None, kwargs)

    # -- flow-level hooks ---------------------------------------------------

    def request(self, flow: Any) -> None:
        if self.expired():
            self._stop("session TTL reached")
            _kill(flow)

    def response(self, flow: Any) -> None:
        self._record_flow(flow)

    def error(self, flow: Any) -> None:
        self._record_flow(flow)

    def _record_flow(self, flow: Any) -> None:
        if self.store is None:
            return
        client_ip = _peer_ip(flow.client_conn)
        if not self._admit(client_ip, flow.request.pretty_host):
            return
        kwargs = _flow_kwargs(
            flow,
            session_id=self.config.session_id,
            client_ip=client_ip,
            body_cap_bytes=self.config.body_cap_bytes,
        )
        self._persist(str(flow.id), kwargs)

    def _persist(self, key: str | None, kwargs: dict[str, Any]) -> None:
        """Write a new row, or update the row already written for this flow key.

        Never raises: a storage fault must not break the traffic being observed.
        """
        if self.store is None:
            return
        try:
            row_id = self._row_ids.get(key) if key is not None else None
            if row_id is None:
                row_id = self.store.add_flow(**kwargs)
                if key is not None:
                    self._remember(key, row_id)
            else:
                self.store.update_flow(row_id, **kwargs)
        except Exception:
            log.exception("mitm: could not store flow %s", key or "<tls failure>")

    def _remember(self, key: str, row_id: int) -> None:
        self._row_ids[key] = row_id
        self._row_ids.move_to_end(key)
        while len(self._row_ids) > _ROW_MAP_MAX:
            self._row_ids.popitem(last=False)


# --------------------------------------------------------------------------
# Module entry point: `mitmdump -s addon.py`
# --------------------------------------------------------------------------


def addon_from_env(environ: Mapping[str, str] | None = None) -> PryMitmAddon:
    env = os.environ if environ is None else environ
    path = env.get(CONFIG_ENV, "")
    if not path:
        log.error("mitm: %s is not set; refusing every client", CONFIG_ENV)
        return PryMitmAddon(AddonConfig.deny_all())
    config = AddonConfig.load(path)
    # <session_dir>/addon.json sits beside <session_dir>/expires.txt (renew channel)
    return PryMitmAddon(config, store=FlowStore(config.db_path),
                        expiry_file=Path(path).with_name("expires.txt"))


addons = [addon_from_env()]
