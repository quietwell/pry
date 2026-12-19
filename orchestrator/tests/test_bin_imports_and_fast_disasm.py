"""bin_manage imports on a live image and the single-function
disasm_func / cfg fast path."""
from __future__ import annotations

import struct

import pytest

import _pefixture as fx
from test_bin_manage import _call, _ctx

from pry.analysis import pe as _pe
from pry.mcp.tools import bin as _bin
from pry.mcp.tools import bin_engine as _be


def _seed(ctx, data: bytes, name: str = "fix.exe") -> str:
    from pathlib import Path
    (Path(ctx.cfg.artifacts.dir) / name).write_bytes(data)
    return name


def _image_layout(data: bytes) -> bytes:
    """File-layout fixture PE -> the loader's image layout."""
    img = _pe.parse(data, layout="file")
    out = bytearray(img.size_of_image)
    out[:0x400] = data[:0x400]
    for s in img.sections:
        raw = data[s.raw_off:s.raw_off + s.raw_size]
        out[s.va:s.va + len(raw)] = raw
    return bytes(out)


async def test_imports_help_no_longer_says_grouped(tmp_path):
    _c, server = await _ctx(tmp_path)
    body = await _call(server, "bin_manage", {"action": "actions", "verb": "imports"})
    text = str(body)
    assert "grouped by DLL" not in text
    assert "module_manage" in text


async def test_info_reports_delayed_count(tmp_path):
    ctx, server = await _ctx(tmp_path)
    path = _seed(ctx, fx.build_pe(imports={"K32.dll": ["A", "B"]}))
    body = await _call(server, "bin_manage", {"action": "info", "path": path})
    assert body["imports_total"] == 2
    assert body["imports_delayed"] == 0


def test_live_imports_carry_the_bound_slot_value(tmp_path):
    data = _image_layout(fx.build_pe(imports={"K32.dll": ["A", "B"]}))
    img = _pe.parse(data, layout="image")
    # bind the first slot like the loader would
    first = img.imports[0]["entries"][0]
    buf = bytearray(data)
    struct.pack_into("<Q", buf, first["thunk_rva"], 0x7FFE12345678)
    img = _pe.parse(bytes(buf), layout="image")

    class _Cfg:
        def mcp_max_items(self):
            return 0

    class _C:
        cfg = _Cfg()

    from pry import analysis as _an
    out = _bin._dispatch_bin(
        _C(), _an, "imports", bytes(buf), img, img.image_base,
        min_len=5, buckets=64, target="", func="", compare_path="",
        reachability="", max_functions=0, max_instructions=0, limit=0,
        offset=0, fields=None, filter="", summary=False,
        verbosity="full", origin="memory:user:pid=1:fix.exe",
        live_pid=1, live_module="fix.exe")
    body = getattr(out, "structured_content", None) or out
    if isinstance(body, str):
        import json
        body = json.loads(body)
    rows = body["data"]["items"]
    assert any(str(r.get("iat_value", "")).lower() == "0x7ffe12345678"
               for r in rows)
    assert body["data"]["see_also"]["tool"] == "module_manage"


async def test_disasm_func_single_function_on_big_image(tmp_path,
                                                        monkeypatch):
    pytest.importorskip("capstone")
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)   # every image is "big"
    with _be._CACHE_LOCK:
        _be._ANALYSIS_CACHE.clear()
    ctx, server = await _ctx(tmp_path)
    code = b"\x55\x48\x89\xE5\x31\xC0\x5D\xC3"        # push/mov/xor/pop/ret
    path = _seed(ctx, fx.build_pe(code=code))
    body = await _call(server, "bin_manage", {"action": "disasm_func", "path": path,
                                "func": hex(fx.IMAGE_BASE + fx.TEXT_RVA)})
    assert body.get("kind") != "analysis_running"
    assert body["mode"] == "single_function"
    assert any("ret" in str(line) for line in body["lines"])


async def test_unresolvable_name_still_queues_the_job(tmp_path, monkeypatch):
    pytest.importorskip("capstone")
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    ctx, server = await _ctx(tmp_path)
    path = _seed(ctx, fx.build_pe(code=b"\xC3"))
    body = await _call(server, "bin_manage", {"action": "disasm_func", "path": path,
                                "func": "no_such_symbol"})
    assert body.get("mode") != "single_function"
