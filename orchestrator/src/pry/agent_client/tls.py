"""TLS plaintext-capture methods (observe-only, umagent / agent).

Thin async wrapper around the generated ``pry.TlsInspect`` gRPC stub.
Mirrors the shape used by ``NetMixin`` — one coroutine per RPC, early
degrade when the agent view predates the TlsInspect service
(``self.tls is None``), and a flat dict return so the orchestrator tool
layer doesn't need to touch proto types.

Observe-only: ``tls_install`` always sends ``TLS_HOOK_OBSERVE``. The
SPOOF / BLOCK modes exist on the wire as reserved values only.

The ``tls_manage`` MCP tool owns the actuator gate
(``security.allow_tls_capture``); this mixin is the same code path
regardless, and the agent-side RPC refuses on its own if it was skipped.
"""

from __future__ import annotations

import base64
from typing import Any

from ..generated import pry_pb2 as pb


class TlsMixin:
    """gRPC facade over ``pry.TlsInspect`` (observe-only)."""

    def _tls_missing(self, verb: str) -> dict[str, Any]:
        return {
            "ok": False,
            "kind": "agent_version",
            "error": (f"tls_manage {verb}: older agent/umagent "
                      "(TlsInspect service missing)"),
            "hint": "rebuild+redeploy the agent (TlsInspect service)",
        }

    async def tls_install(self, *, pid: int, pack: str,
                          target_symbol: str = "", target_va: int = 0,
                          max_capture_bytes: int = 0) -> dict[str, Any]:
        """Install an observe-only hook in *pid*.

        ``pack`` is ``schannel`` | ``openssl`` | ``nss`` or ``''`` for an
        explicit ``target_symbol`` / ``target_va``.
        """
        if getattr(self, "tls", None) is None:
            return self._tls_missing("install")
        if not hasattr(pb, "TlsHookInstallRequest"):
            return self._tls_missing("install")
        req = pb.TlsHookInstallRequest(
            pid=int(pid or 0),
            pack=str(pack or ""),
            target_symbol=str(target_symbol or ""),
            target_va=int(target_va or 0),
            mode=pb.TLS_HOOK_OBSERVE,
            max_capture_bytes=int(max_capture_bytes or 0),
        )
        msg = await self._call(self.tls.Install, req)
        if not msg.status.ok:
            return {"ok": False, "kind": "tls_install_failed",
                    "error": msg.status.error, "hook_id": 0,
                    "resolved_va": 0, "resolved_symbol": ""}
        return {
            "ok": True,
            "error": "",
            "hook_id": int(msg.hook_id),
            "resolved_va": int(msg.resolved_va),
            "resolved_symbol": msg.resolved_symbol,
        }

    async def tls_remove(self, *, hook_id: int) -> dict[str, Any]:
        """Remove one hook. Returns the agent's ``OpStatus`` as ok/error."""
        if getattr(self, "tls", None) is None:
            return self._tls_missing("remove")
        if not hasattr(pb, "TlsHookRemoveRequest"):
            return self._tls_missing("remove")
        req = pb.TlsHookRemoveRequest(hook_id=int(hook_id or 0))
        msg = await self._call(self.tls.Remove, req)
        if not msg.ok:
            return {"ok": False, "kind": "tls_remove_failed",
                    "error": msg.error}
        return {"ok": True, "error": ""}

    async def tls_list(self, *, pid: int = 0) -> dict[str, Any]:
        """Installed hooks; ``pid=0`` lists hooks in every process."""
        if getattr(self, "tls", None) is None:
            return self._tls_missing("list")
        if not hasattr(pb, "TlsHookListRequest"):
            return self._tls_missing("list")
        req = pb.TlsHookListRequest(pid=int(pid or 0))
        msg = await self._call(self.tls.List, req)
        if not msg.status.ok:
            return {"ok": False, "kind": "tls_list_failed",
                    "error": msg.status.error, "hooks": []}
        return {
            "ok": True,
            "hooks": [{
                "hook_id": int(h.hook_id),
                "pid": int(h.pid),
                "va": int(h.va),
                "symbol": h.symbol,
                "pack": h.pack,
                "mode": h.mode,
                "captures": int(h.captures),
                "active": bool(h.active),
            } for h in msg.hooks],
        }

    async def tls_poll(self, *, hook_id: int = 0, since_seq: int = 0,
                       limit: int = 0) -> dict[str, Any]:
        """Drain captured plaintext records newer than ``since_seq``.

        ``hook_id=0`` polls every hook. ``captured`` bytes are returned as
        ``captured_b64`` so the dict stays JSON-safe.
        """
        if getattr(self, "tls", None) is None:
            return self._tls_missing("stream")
        if not hasattr(pb, "TlsCapturePollRequest"):
            return self._tls_missing("stream")
        req = pb.TlsCapturePollRequest(
            hook_id=int(hook_id or 0),
            since_seq=int(since_seq or 0),
            limit=int(limit or 0),
        )
        msg = await self._call(self.tls.Poll, req)
        if not msg.status.ok:
            return {"ok": False, "kind": "tls_poll_failed",
                    "error": msg.status.error, "records": [],
                    "last_seq": 0, "dropped": 0}
        return {
            "ok": True,
            "records": [{
                "seq": int(r.seq),
                "hook_id": int(r.hook_id),
                "pid": int(r.pid),
                "tid": int(r.tid),
                "direction": r.direction,
                "byte_len": int(r.byte_len),
                "captured_b64": base64.b64encode(bytes(r.captured)).decode("ascii"),
                "truncated": bool(r.truncated),
            } for r in msg.records],
            "last_seq": int(msg.last_seq),
            "dropped": int(msg.dropped),
        }
