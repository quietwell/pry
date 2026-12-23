"""bin_manage imports on a live image and the single-function
disasm_func / cfg fast path."""
from __future__ import annotations

import asyncio
import struct

import _pefixture as fx
import pytest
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


class _Live:
    """A target whose module changes a data byte with every read."""

    def __init__(self, code: bytes) -> None:
        self.reads = 0
        self.code = code

    async def mem_modules(self, pid, kernel=False):
        return [{"name": "live.sys", "path": "live.sys", "base": fx.IMAGE_BASE,
                 "size": len(self.image())}]

    def image(self) -> bytes:
        out = bytearray(_image_layout(fx.build_pe(code=self.code)))
        *_rest, data = _pe.parse(bytes(out), layout="image").sections
        flags = 0x188 + 40 * len(_rest) + 36
        struct.pack_into("<I", out, flags, data.characteristics | _pe.SEC_W)
        out[data.va + 0x1F0] = self.reads & 0xFF
        return bytes(out)

    async def mem_read(self, pid, base, size, space, partial=False, want_meta=False):
        self.reads += 1
        return self.image()[:size], {}


async def _live(tmp_path, monkeypatch, code: bytes, big: bool):
    pytest.importorskip("capstone")
    if big:
        monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    monkeypatch.setattr(_be, "_ANALYSIS_CACHE", _be.OrderedDict())
    monkeypatch.setattr(_be, "_AJOBS", _be.OrderedDict())
    ctx, server = await _ctx(tmp_path)
    target = _Live(code)
    monkeypatch.setattr(ctx.session, "require_client", lambda _name="": target)
    monkeypatch.setattr(ctx.session, "resolve_view_name", lambda name="": "lab.kernel")

    async def ask(action: str, **kw) -> dict:
        return await _call(server, "bin_manage", {
            "action": action, "module": "live.sys", "source": "memory",
            "kernel": True, **kw})
    return target, ask


async def test_a_big_live_module_is_analysed_once(tmp_path, monkeypatch):
    """Its data differs with every read: known by its bytes, each call would
    start another build and none would ever be found again."""
    _target, ask = await _live(tmp_path, monkeypatch, b"\x31\xC0\xC3", big=True)
    first = await ask("funcs")
    assert first["kind"] == "analysis_running" and "refresh=true" in first["hint"]
    for _ in range(100):
        body = await ask("funcs")
        if body.get("kind") != "analysis_running":
            break
        await asyncio.sleep(0.02)
    assert body["items"] and len(_be._AJOBS) == 1


async def test_a_live_function_is_shown_as_it_is_now(tmp_path, monkeypatch):
    """A hook written after the analysis must not be hidden by it."""
    target, ask = await _live(tmp_path, monkeypatch, b"\x31\xC0\xC3", big=True)
    await ask("analyze")
    await _be._AJOBS["a%04d" % _be._AJOB_SEQ[0]]["task"]
    target.code = b"\x0F\x0B"               # ud2
    body = await ask("disasm_func", func=hex(fx.IMAGE_BASE + fx.TEXT_RVA))
    assert "ud2" in str(body["lines"])


async def test_a_small_live_module_is_known_by_its_code(tmp_path, monkeypatch):
    target, ask = await _live(tmp_path, monkeypatch, b"\x31\xC0\xC3", big=False)
    await ask("funcs")
    await ask("funcs")
    assert len(_be._ANALYSIS_CACHE) == 1
    target.code = b"\x31\xC0\x90\xC3"
    await ask("funcs")
    assert len(_be._ANALYSIS_CACHE) == 2


async def test_funcs_lists_every_function_and_says_when_it_does_not(tmp_path):
    pytest.importorskip("capstone")
    ctx, server = await _ctx(tmp_path)
    path = _seed(ctx, fx.build_pe(
        code=b"\x31\xC0\xC3".ljust(16, b"\xCC") * 6,
        pdata=[(fx.TEXT_RVA + 16 * i, fx.TEXT_RVA + 16 * i + 3) for i in range(6)]))
    ask = {"action": "funcs", "path": path}
    result = await server.call_tool("bin_manage", ask)
    whole = result.structured_content
    found = whole["data"]["functions"]
    assert found == 6 and whole["summary"]["item_total"] == found
    cut = (await server.call_tool("bin_manage", {**ask, "max_functions": 3})
           ).structured_content
    assert cut["summary"]["item_total"] == 3
    assert cut["coverage"]["status"] == "partial"
    assert "max_functions" in cut["coverage"]["limits"]


def test_funcs_has_no_silent_cap():
    """ntoskrnl has 38 000 functions; a filter over the first 20 000 of them
    would miss a match without a word."""
    import inspect

    from pry.mcp.tools import bin as b
    assert "max_functions: int = 20000" not in inspect.getsource(b)


async def test_two_modules_of_one_name_are_told_apart_by_their_path(
        tmp_path, monkeypatch):
    """A 32-bit process has two ntdll.dll; the 64-bit one was read, without a
    word. And ``live.sys`` is not ``notlive.sys``."""
    target, ask = await _live(tmp_path, monkeypatch, b"\x31\xC0\xC3", big=False)
    size = len(target.image())
    rows = [("notlive.sys", r"C:\x\notlive.sys", 0x1000),
            ("live.sys", r"C:\Windows\System32\live.sys", fx.IMAGE_BASE),
            ("live.sys", r"C:\Windows\SysWOW64\live.sys", 0x2000)]

    async def modules(pid, kernel=False):
        return [{"name": n, "path": p, "base": b, "size": size}
                for n, p, b in rows]
    monkeypatch.setattr(target, "mem_modules", modules)
    body = await ask("info")
    assert body["kind"] == "ambiguous_module" and len(body["candidates"]) == 2
    assert "SysWOW64" in body["hint"]
    body = await ask("info", module=r"system32\live.sys")
    assert int(str(body["image_base"]), 0) == fx.IMAGE_BASE, body
    del rows[2]
    assert (await ask("info")).get("kind") != "ambiguous_module"
