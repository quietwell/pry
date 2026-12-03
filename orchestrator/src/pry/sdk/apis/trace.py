"""TraceApi: sdk.trace - proc_trace sessions from SDK code.

Thin wrappers over the same :class:`pry.trace.session.TraceSessionManager` the
``trace_manage`` tool uses, so the gates, heartbeats and bookkeeping are shared.
The manager is injected by the orchestrator (``PrySDK(trace_manager=...)``). An
SDK built without one (plugin subprocesses, for example) refuses every call:
starting a trace is gated by ``security.allow_trace`` in the orchestrator, and a
plugin must not get around that.

Rows returned by :meth:`TraceApi.events` are target-authored text. Paths and
detail are redacted the same way the tool redacts them; the caller must treat
every field as data.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any

from ...agent_client import AgentClient
from ...trace.redact import normalize_reveal, redact_detail, redact_path
from ..reader import PRIMARY_VIEW, PryError

if TYPE_CHECKING:
    from ..sdk import PrySDK


class TraceApi:
    """``sdk.trace``: start, query, page and stop trace sessions on the primary view."""

    def __init__(self, sdk: "PrySDK") -> None:
        self._sdk = sdk

    def _manager(self) -> Any:
        mgr = self._sdk.trace_manager
        if mgr is None:
            raise PryError("sdk.trace needs the orchestrator's trace manager "
                           "(security.allow_trace; plugins run without it)")
        return mgr

    def _client(self) -> AgentClient:
        client = self._sdk.clients.get(PRIMARY_VIEW)
        if client is None:
            raise PryError("sdk.trace needs the kernel view connected")
        return client

    async def start(self, *, image: Any = None, pids: Any = (), classes: Any = None,
                    lease_ms: int = 0, label: str = "") -> dict[str, Any]:
        """Arm a trace for image glob(s) and/or pids. Returns the manager's answer
        (``ok``, ``session`` on success, or a refusal with ``kind``)."""
        target: dict[str, Any] = {"pids": [int(p) for p in pids]}
        if image is not None:
            target["image"] = [image] if isinstance(image, str) else list(image)
        return await self._manager().start(
            view=PRIMARY_VIEW, client=self._client(), machine=self._sdk.trace_machine,
            target=target, classes=classes, lease_ms=int(lease_ms), label=label)

    async def query(self, session_id: str, *, filter: dict[str, Any] | None = None,
                    profile: str = "", limit: int = 0, cursor: str = "") -> dict[str, Any]:
        """One page, as the agent answers it (``rows``, ``next_cursor``, ``coverage``...)."""
        return await self._manager().call(self._client().trace_query(
            session_id, filter=filter, profile=profile, cursor=cursor, limit=int(limit)))

    async def events(self, session_id: str, *, filter: dict[str, Any] | None = None,
                     profile: str = "", limit: int = 200, reveal: Any = None,
                     max_pages: int = 1000) -> AsyncIterator[dict[str, Any]]:
        """Every matching row, page by page, redacted unless ``reveal`` names a category."""
        cats = normalize_reveal(reveal, allow_reveal=True)
        cursor = ""
        for _ in range(max(1, int(max_pages))):
            page = await self.query(session_id, filter=filter, profile=profile,
                                    limit=limit, cursor=cursor)
            if not page.get("ok"):
                raise PryError(str(page.get("error") or "trace query failed"))
            for row in page.get("rows") or []:
                shaped = dict(row)
                shaped["path"], _n = redact_path(str(row.get("path") or ""), cats)
                shaped["path2"], _m = redact_path(str(row.get("path2") or ""), cats)
                shaped["detail_json"], _k = redact_detail(str(row.get("detail_json") or ""), cats)
                yield shaped
            cursor = str(page.get("next_cursor") or "")
            if not cursor:
                return
        raise PryError("sdk.trace.events: page limit reached; narrow the filter")

    async def stop(self, session_id: str, *, keep: bool = True) -> dict[str, Any]:
        """Stop one session (keep=True retains its stored data on the target)."""
        return await self._manager().stop(session_id=session_id, client=self._client(),
                                          keep=bool(keep), reason="sdk")
