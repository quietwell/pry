"""Memory answers that are cut short, or built on memory that could not be
read, must not claim to be complete: pattern scan jobs, import/export tables
and pool scans.
"""
from __future__ import annotations

import asyncio
import struct
from types import SimpleNamespace

import pytest

from pry.agent_client.mem import MemMixin, ModuleRows

from .test_review_memory import PAGE, _data, env  # noqa: F401 - env is a fixture

BASE = 0x10000000


async def _pattern_job(env, size: int, **kw) -> tuple[dict, dict]:  # noqa: F811
    start = _data(await env.mem(
        "scan_start", pid=4242, base=hex(BASE), size=size,
        pattern="41 42 43 44", **kw))
    for _ in range(200):
        status = await env.mem("scan_status", scan_id=start["scan_id"])
        if status["data"]["status"] != "running":
            break
        await asyncio.sleep(0.01)
    return status, await env.mem("scan_result", scan_id=start["scan_id"])


async def test_pattern_job_that_read_everything_is_complete(env):  # noqa: F811
    env.c.regions[BASE] = bytearray(4 * PAGE)
    status, result = await _pattern_job(env, 4 * PAGE)
    assert status["data"]["status"] == "done"
    assert status["coverage"]["status"] == result["coverage"]["status"] == "complete"
    assert result["data"]["items"] == []


async def test_pattern_job_at_its_cap_is_partial(env):  # noqa: F811
    env.c.regions[BASE] = bytearray(b"ABCD" * PAGE)
    status, result = await _pattern_job(env, 4 * PAGE, max_results=3)
    assert status["data"]["status"] == "capped"
    assert len(result["data"]["items"]) == 3
    assert result["coverage"]["status"] == "partial"
    assert "max_results_reached" in result["coverage"]["limits"]
    assert any("max_results=3" in w for w in result["warnings"])


async def test_pattern_job_that_left_guard_pages_out_is_partial(env):  # noqa: F811
    from pry.mcp.tools.mem import scan
    env.c.regions[BASE] = bytearray(PAGE)
    status, _ = await _pattern_job(env, PAGE)
    scan._SCANS[status["data"]["scan_id"]]["guarded_skipped"] = True
    for verb in ("scan_status", "scan_result"):
        body = await env.mem(verb, scan_id=status["data"]["scan_id"])
        assert body["coverage"]["limits"] == ["guard_pages_skipped"], verb
        assert any("PAGE_GUARD" in w for w in body["warnings"]), verb


async def test_pattern_job_with_unreadable_pages_is_partial(env):  # noqa: F811
    env.c.regions[BASE] = bytearray(PAGE)
    env.c.regions[BASE + 2 * PAGE] = bytearray(PAGE)
    _status, result = await _pattern_job(env, 3 * PAGE)
    assert result["data"]["items"] == []
    assert result["coverage"]["status"] == "partial"
    assert "unreadable_pages" in result["coverage"]["limits"]


# ------------------------------------------------- import/export tables ----

def _headers(import_rva: int) -> bytearray:
    """A PE32+ header whose import directory is at *import_rva* (0: none)."""
    page = bytearray(PAGE)
    page[0x3C:0x40] = struct.pack("<I", 0x80)
    page[0x80:0x84] = b"PE\0\0"
    page[0x98:0x9A] = struct.pack("<H", 0x20B)
    page[0x98 + 112 + 8:0x98 + 112 + 16] = struct.pack("<II", import_rva, 0x40)
    return page


@pytest.mark.parametrize("version, rows, header, want", [
    (2, ModuleRows([{"name": "a"}]), None, "complete"),
    (2, ModuleRows([{"name": "a"}], "descriptor 3 unreadable"), None, "partial"),
    (2, ModuleRows(), None, "complete"),
    # Agents up to 0.0.4 cannot say that rows are missing. For no rows at
    # all the module's header settles it.
    (1, ModuleRows([{"name": "a"}]), None, "partial"),
    (1, ModuleRows(), _headers(0), "complete"),
    (1, ModuleRows(), _headers(0x3000), "partial"),
    (1, ModuleRows(), None, "partial"),
], ids=["whole", "cut", "none", "old-agent-rows", "old-agent-really-none",
        "old-agent-discarded", "old-agent-no-header"])
async def test_imports_coverage(env, version, rows, header, want):  # noqa: F811
    async def feature_version(_name):
        return version

    env.c.feature_version = feature_version
    env.c.umods = [{"name": "x.dll", "path": "C:\\x.dll", "base": BASE,
                    "size": 4 * PAGE}]
    if header is not None:
        env.c.regions[BASE] = header

    async def imports(pid, module, kernel=False, **kw):
        return rows

    env.c.mem_imports = imports
    body = await env.mod("imports", pid=4242, module="x.dll")
    assert body["ok"] is True
    assert body["coverage"]["status"] == want, body
    if want == "partial":
        assert body["coverage"]["limits"] == ["import_table_unreadable"]
        assert any("file on disk" in w for w in body["warnings"])


async def test_client_keeps_the_agents_note_about_a_cut_table():
    from pry.generated import pry_pb2 as pb

    async def call(_method, _req):
        msg = pb.ModuleExportsResponse(entries=[pb.ExportEntry(name="f")])
        msg.status.ok = True
        msg.status.error = "incomplete: names table unreadable"
        return msg

    client = SimpleNamespace(_call=call, memory=SimpleNamespace(ModuleExports=None))
    rows = await MemMixin.mem_exports(client, 4, "x.dll")
    assert len(rows) == 1 and "names table" in rows.incomplete


# ------------------------------------------------------------- pool scan ----

@pytest.mark.parametrize("mask, want", [(b"", b"xxx"), (b"x?x", b"x?x")])
async def test_pool_scan_without_a_mask_matches_exactly(mask, want):
    sent = {}

    async def call(_method, req):
        sent["mask"] = req.mask
        raise RuntimeError("stop here")

    client = SimpleNamespace(_call=call, kernel=SimpleNamespace(PoolScan=None),
                             memory=SimpleNamespace(PoolScan=None))
    with pytest.raises(RuntimeError, match="stop here"):
        await MemMixin.pool_scan(client, pattern=b"\x01\x02\x03", mask=mask)
    assert sent["mask"] == want
