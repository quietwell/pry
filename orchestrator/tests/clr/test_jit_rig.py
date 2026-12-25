"""The verbs of ``_jit.py`` called as ``clr_manage`` would call them.

They are not verbs of the tool yet, so :class:`Verbs` has a copy of its path: the target,
the page, the verb, the refusal. Once they are, it goes, and the tests call the tool."""
from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import _catalog

from pry.mcp.tools.clr import _jit
from pry.mcp.tools.clr._common import TIMEOUT_S, Look, Page
from pry.mcp.tools.mem.heap_open import Refused

VERBS = {"jit_snapshot": _jit.jit_snapshot, "jit_diff": _jit.jit_diff,
         "export_symbols": _jit.export_symbols}


class Verbs:
    """An orchestrator with these views, and ``store`` as its artifacts folder."""

    def __init__(self, store: Path, **views: Any) -> None:
        self.ctx = _catalog._minimal_context()
        self.ctx.cfg.artifacts.dir = str(store)
        self.exports = store / "clr" / "exports"
        self.snapshots = store / "clr" / "jit"
        for view, client in views.items():
            self.ctx.session.clients[view.replace("_", ".")] = client

    async def call(self, action: str, *, pid: int = 0, path: str = "", name: str = "lab.user",
                   runtime: int = -1, timeout_s: float = TIMEOUT_S, options: Any = None,
                   filter: Any = "", fields: list[str] | None = None, limit: int = 0,
                   offset: int = 0, summary: bool = False, **own: Any) -> dict:
        try:
            if action == "jit_diff" and not pid and not path:
                look = _jit.stored_look(self.ctx, action, timeout_s=timeout_s, options=options)
            else:
                look = await Look.at(self.ctx, action, pid=pid, path=path, sha256="", name=name,
                                     timeout_s=timeout_s, options=options)
            page = Page(limit=limit, offset=offset, fields=fields, filter=filter,
                        summary=summary)
            return json.loads(await VERBS[action](look, page, runtime=runtime, **own))
        except Refused as refusal:
            return json.loads(refusal.body)

    async def ok(self, action: str, **args: Any) -> dict:
        body = await self.call(action, **args)
        assert body["ok"], body
        return body

    async def refused(self, kind: str, action: str, **args: Any) -> str:
        body = await self.call(action, **args)
        assert not body["ok"] and body["kind"] == kind, body
        return body["error"]

    async def close(self) -> None:
        await self.ctx.close_clr()


def items(body: dict) -> list[dict]:
    return body["data"]["items"]


def changes(body: dict, **wanted: Any) -> list[tuple[str, str]]:
    """What a diff says about the methods that have these columns."""
    return [(row["change"], row["method"]) for row in items(body)
            if all(row.get(key) == value for key, value in wanted.items())]


def test_the_verbs_take_what_their_help_describes():
    assert list(_jit.HELP) == list(VERBS)
    described = set()
    for action, verb in VERBS.items():
        look, page, runtime, *own = inspect.signature(verb).parameters.values()
        assert (look.name, page.name, runtime.name) == ("look", "page", "runtime")
        assert all(one.kind is one.KEYWORD_ONLY for one in (runtime, *own))
        assert all(one.default is not one.empty for one in own)
        described |= {one.name for one in own}
        about = _jit.HELP[action]
        assert set(about) == {"one_liner", "key_args", "options", "example"}
        assert all(one.name in about["key_args"] for one in own)
        assert f"clr_manage(action='{action}'" in about["example"]
    assert described == set(_jit.PARAMS)
    assert all("\n" not in text and len(text) < 200 for text in _jit.PARAMS.values())
