"""object_manage(action='enum'): the limit is for what is shown, not for what
is read."""

from __future__ import annotations

import json
from types import SimpleNamespace

from pry.mcp.tools.mem.obj_browse import handle_obj_enum

NAMES = [f"drv{i}" for i in range(150)] + ["Beep"]


class _Client:
    async def obj_enum(self, path, depth=1, max_entries=4096):
        rows = [{"name": n, "type": "Driver", "address": 0xFFFF800000000000 + i}
                for i, n in enumerate(NAMES)]
        return {"ok": True, "truncated": len(rows) > max_entries,
                "entries": rows[:max_entries]}


async def _enum(**kw) -> dict:
    ctx = SimpleNamespace(cfg=SimpleNamespace(mcp_max_items=lambda: 256))
    args = {"path": "\\Driver", "depth": 1, "max_results": 64, "filter": "",
            "summary": False, "fields": None, "limit": 0, "offset": 0, **kw}
    out = await handle_obj_enum(ctx, _Client(), **args)
    body = getattr(out, "structured_content", None) or out
    return json.loads(body) if isinstance(body, str) else body


async def test_a_filter_searches_every_entry():
    body = await _enum(filter="beep")
    rows = body.get("items") or body["data"]["items"]
    assert [r["name"] for r in rows] == ["Beep"]
    assert body["coverage"]["status"] == "complete"


async def test_the_total_is_the_real_one():
    body = await _enum()
    assert body["summary"]["item_total"] == 151
    assert body["summary"]["item_count"] == 64
