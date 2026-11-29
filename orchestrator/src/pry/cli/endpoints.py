"""Where the orchestrator listens, and how to ask it things.

Shared by every command that talks to a running orchestrator: the MCP
URL clients should use, the dashboard URL, and a tiny JSON GET that
sends the bearer token when ``mcp.auth_token`` is set.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

_ANY = ("0.0.0.0", "", "::", "[::]")


def _local(bind: str) -> str:
    """Address a local client dials for a listener bound to ``bind``."""
    return "127.0.0.1" if bind in _ANY else bind


@dataclass(frozen=True)
class Endpoints:
    mcp_host: str
    mcp_port: int
    mcp_path: str
    dashboard: str | None        # URL, or None when disabled
    token: str

    @classmethod
    def from_config(cls, cfg: Any) -> "Endpoints":
        m, d = cfg.mcp, cfg.dashboard
        host = _local(m.bind)
        dash: str | None = None
        if d.enabled:
            # server.py serves the dashboard on its own port when that
            # address differs from the MCP one, else at the MCP root.
            if (d.bind, int(d.port)) != (m.bind, int(m.port)):
                dash = f"http://{_local(d.bind)}:{d.port}/"
            else:
                dash = f"http://{host}:{m.port}/"
        return cls(host, int(m.port), m.path or "/mcp", dash,
                   str(m.auth_token or ""))

    @property
    def base(self) -> str:
        return f"http://{self.mcp_host}:{self.mcp_port}"

    @property
    def mcp_url(self) -> str:
        return self.base + self.mcp_path

    def dashboard_url(self, with_token: bool = False) -> str | None:
        if self.dashboard and with_token and self.token:
            return f"{self.dashboard}?token={self.token}"
        return self.dashboard


class FetchError(Exception):
    pass


def get_json(ep: Endpoints, path: str, timeout: float = 3.0) -> Any:
    req = urllib.request.Request(ep.base + path)
    if ep.token:
        req.add_header("Authorization", f"Bearer {ep.token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        hint = " (wrong or missing mcp.auth_token?)" if exc.code in (401, 403) else ""
        raise FetchError(f"{path}: HTTP {exc.code}{hint}") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise FetchError(f"{path}: {reason}") from None
