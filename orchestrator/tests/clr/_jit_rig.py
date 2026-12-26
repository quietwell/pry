"""An orchestrator for the tests of ``jit_snapshot``, ``jit_diff`` and ``export_symbols``."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import _catalog

from pry.mcp.tools import build_server


class Verbs:
    """The tool with these views, and ``store`` as its artifacts folder."""

    def __init__(self, store: Path, **views: Any) -> None:
        self.ctx = _catalog._minimal_context()
        self.ctx.cfg.artifacts.dir = str(store)
        self.exports = store / "clr" / "exports"
        self.snapshots = store / "clr" / "jit"
        for view, client in views.items():
            self.ctx.session.clients[view.replace("_", ".")] = client
        self.server = build_server(self.ctx)

    async def call(self, action: str, **args: Any) -> dict:
        if {"pid"} & set(args):
            args.setdefault("name", "lab.user")
        res = await self.server.call_tool("clr_manage", {"action": action, **args})
        return res.structured_content

    async def ok(self, action: str, **args: Any) -> dict:
        body = await self.call(action, **args)
        assert body["ok"], body
        return body

    async def refused(self, kind: str, action: str, **args: Any) -> str:
        body = await self.call(action, **args)
        assert not body["ok"] and body["error"]["kind"] == kind, body
        return body["error"]["error"]

    async def between(self, before: str, after: str, **args: Any) -> dict:
        """A diff as if the two were made in this order."""
        for moment, name in enumerate((before, after), 1_700_000_000):
            say(self.snapshots / f"{name}.jit", moment=moment)
        return await self.ok("jit_diff", before=before, after=after, **args)

    async def close(self) -> None:
        await self.ctx.close_clr()


def say(file: Path, **changes: Any) -> None:
    """Changes what a stored snapshot says about itself."""
    magic, about, table = file.read_bytes().split(b"\n", 2)
    about = json.dumps({**json.loads(about), **changes}).encode()
    file.write_bytes(b"\n".join((magic, about, table)))


def items(body: dict) -> list[dict]:
    return body["data"]["items"]


def changes(body: dict, **wanted: Any) -> list[tuple[str, str]]:
    """What a diff says about the methods that have these columns."""
    return [(row["change"], row["method"]) for row in items(body)
            if all(row.get(key) == value for key, value in wanted.items())]
