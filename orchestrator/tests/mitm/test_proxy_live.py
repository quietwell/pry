"""Real mitmdump on loopback: supervisor + addon + store + CA wired together.

No VM, no root-store changes: the client is plain HTTP through the proxy
(in-scope host fails upstream DNS => an error row; out-of-scope is relayed and
NOT recorded) plus a refused-client run. Skipped when mitmdump is not installed.
"""
from __future__ import annotations

import asyncio
import http.server
import socket
import threading
import time
import uuid

import pytest

from pry.mitm import ca
from pry.mitm.proxy import ProxySupervisor, find_mitmdump
from pry.mitm.store import FlowStore

pytestmark = pytest.mark.skipif(find_mitmdump() is None, reason="mitmdump (extra 'mitm') not installed")


def _free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class _Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a): pass


def _via_proxy(port: int, url: str, host: str) -> str:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    buf = b""
    try:
        while True:
            d = s.recv(4096)
            if not d: break
            buf += d
    except OSError:
        pass
    s.close()
    return buf.decode("latin-1")


async def _run(tmp_path, allowed):
    sid = uuid.uuid4().hex
    base = tmp_path / sid
    bundle = ca.generate_ca(base / "ca", sid, ["svc.example.test"], 600)
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = _free_port()
    sup = ProxySupervisor(session_id=sid, session_dir=base, confdir=bundle.confdir,
                          db_path=base / "flows.db", listen_host="127.0.0.1", listen_port=port,
                          allowed_client_ips=allowed, scope_domains=["svc.example.test"],
                          expires_epoch=time.time() + 600)
    try:
        await sup.start()
        assert sup.running and await sup.health()
        loop = asyncio.get_running_loop()
        out_scope = await loop.run_in_executor(
            None, _via_proxy, port, f"http://127.0.0.1:{origin.server_address[1]}/x", "127.0.0.1")
        in_scope = await loop.run_in_executor(
            None, _via_proxy, port, "http://svc.example.test/y", "svc.example.test")
        await asyncio.sleep(1.0)
        rows = FlowStore(base / "flows.db").list(limit=50)
        return out_scope, in_scope, rows, sup.stderr_tail
    finally:
        await sup.stop()
        origin.shutdown()
        ca.destroy_session_dir(base / "ca")
        assert not sup.running


async def test_allowed_client_scope_and_recording(tmp_path):
    out_scope, in_scope, rows, _ = await _run(tmp_path, ["127.0.0.1"])
    assert "200" in out_scope.splitlines()[0] and out_scope.endswith("ok")   # relayed untouched
    assert not any(r["host"] == "127.0.0.1" for r in rows)                  # out of scope: not recorded
    hits = [r for r in rows if r["host"] == "svc.example.test"]
    assert hits and hits[0]["path"].startswith("/y")                          # in scope: recorded


async def test_disallowed_client_is_dropped_and_nothing_recorded(tmp_path):
    out_scope, in_scope, rows, _ = await _run(tmp_path, ["10.255.255.1"])
    assert "200" not in (out_scope.splitlines() or [""])[0]
    assert "ok" != out_scope[-2:]
    assert rows == []
