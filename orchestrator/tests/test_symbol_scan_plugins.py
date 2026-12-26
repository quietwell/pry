"""callback_scan, pidddb_scan, driver_trace_scan and sigscan with the replies
the real SDK gives. ``symbols.resolve`` also returns a ``symbol_source`` text,
which all three PDB scanners added to a base address.
"""
from __future__ import annotations

import importlib.util
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from pry.sdk import PryError

_PLUGINS = Path(__file__).resolve().parents[2] / "plugins"
_NT = 0xFFFFF80000400000
_POOL = 0xFFFFC00000100000
_RVAS = {
    "PspCreateProcessNotifyRoutine": 0x1000,
    "PspCreateThreadNotifyRoutine": 0x1400,
    "PspLoadImageNotifyRoutine": 0x1800,
    "KeBugCheckReasonCallbackListHead": 0x1C00,
    "CallbackListHead": 0x1C40,
    "PiDDBCacheTable": 0x2000,
}


def _load(name: str):
    spec = importlib.util.spec_from_file_location(
        f"plugin_{name}", _PLUGINS / name / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Memory:
    def __init__(self) -> None:
        self.pages = {_NT: bytearray(0x4000), _POOL: bytearray(0x4000)}

    def put(self, addr: int, data: bytes) -> None:
        for start, page in self.pages.items():
            if start <= addr < start + len(page):
                page[addr - start:addr - start + len(data)] = data

    def put_u64(self, addr: int, value: int) -> None:
        self.put(addr, struct.pack("<Q", value))

    async def read(self, _pid, addr, size, **_kw) -> bytes:
        for start, page in self.pages.items():
            if start <= addr and addr + size <= start + len(page):
                return bytes(page[addr - start:addr - start + size])
        raise PryError(f"unreadable {addr:#x}")


def _sdk(mem: _Memory, rvas: dict | None = None):
    known = _RVAS if rvas is None else rvas
    module = {"name": "ntoskrnl.exe", "base": hex(_NT), "size": "0x4000"}

    async def find(_name, kernel=True):
        return module

    async def mods(*_a, **_kw):
        return [module, {"name": "edr.sys", "base": hex(_POOL), "size": "0x1000"}]

    return SimpleNamespace(
        nt_build=26100, artifacts_dir="", mem=mem,
        mods=SimpleNamespace(find=find, list=mods),
        symbols=SimpleNamespace(resolve=lambda _path, names: {
            "symbol_source": "pdb", **{n: known[n] for n in names if n in known}}))


@pytest.fixture()
def binary(tmp_path) -> str:
    path = tmp_path / "ntoskrnl.exe"
    path.write_bytes(b"MZ")
    return str(path)


def _with_callbacks() -> _Memory:
    mem = _Memory()
    for head in ("KeBugCheckReasonCallbackListHead", "CallbackListHead"):
        mem.put_u64(_NT + _RVAS[head], _NT + _RVAS[head])       # empty list
    # process notify slot 40 (beyond the 8 it used to read), all four
    # reference bits set in the pointer
    block = _POOL + 0x2000
    mem.put_u64(_NT + 0x1000 + 40 * 8, block | 0xF)
    mem.put_u64(block + 8, _POOL + 0x123)
    # registry callback: Function at +0x28
    node = _POOL + 0x3000
    mem.put_u64(_NT + _RVAS["CallbackListHead"], node)
    mem.put_u64(node, _NT + _RVAS["CallbackListHead"])
    mem.put_u64(node + 0x28, 0xFFFFF80099990000)
    return mem


async def test_callback_scan_finds_and_attributes(binary):
    out = await _load("callback_scan").run(
        _sdk(_with_callbacks()), {"binary_path": binary})
    assert [(e["group"], e["callback"], e["owner"]) for e in out["entries"]] == [
        ("process_notify", hex(_POOL + 0x123), "edr.sys"),
        ("registry_notify", hex(0xFFFFF80099990000), "")]
    assert out["entries"][0]["index"] == 40
    assert out["status"] == "scanned" and out["unattributed"] == 1


async def test_callback_scan_admits_what_it_could_not_read(binary):
    rvas = {k: v for k, v in _RVAS.items() if k != "CallbackListHead"}
    out = await _load("callback_scan").run(
        _sdk(_with_callbacks(), rvas), {"binary_path": binary})
    assert out["status"] == "partial" and out["severity"] == "warning"
    assert "CallbackListHead: not in the PDB" in out["notes"]
    mem = _Memory()
    mem.pages.pop(_NT)
    out = await _load("callback_scan").run(_sdk(mem), {"binary_path": binary})
    assert out["ok"] is False and out["status"] == "failed"


async def test_pidddb_scan_locates_by_symbol():
    out = await _load("pidddb_scan").run(_sdk(_Memory()), {
        "recipe": "pidddb_cache_table", "source": "pdb", "binary_path": "x",
        "max_entries": 16, "name_filter": ""})
    assert out["status"] == "scanned"
    assert out["table_base"] == hex(_NT + _RVAS["PiDDBCacheTable"])
    assert out["symbols"] == {"PiDDBCacheTable": out["table_base"]}


async def test_trace_scan_reports_a_broken_recipe(monkeypatch):
    mod = _load("driver_trace_scan")

    async def broken(*_a):
        raise PryError("boom")

    async def fine(*_a):
        return {"status": "scanned", "summary": "ok"}

    params = {"recipe": "all", "name_filter": ""}
    for name in mod._SCANNERS:
        monkeypatch.setitem(mod._SCANNERS, name, fine)
    monkeypatch.setitem(mod._SCANNERS, "pidddb_cache_table", broken)
    out = await mod.run(_sdk(_Memory()), params)
    assert (out["ok"], out["status"], out["severity"]) == (True, "partial", "warning")
    assert "piddb: error (PryError: boom)" in out["summary"]
    out = await mod.run(_sdk(_Memory()), params | {"recipe": "pidddb_cache_table"})
    assert (out["ok"], out["status"]) == (False, "failed")


@pytest.mark.parametrize("text, want", [
    ("4D 5A 90", (b"\x4d\x5a\x90", "xxx")),
    ("4D5A90", (b"\x4d\x5a\x90", "xxx")),
    ("4D 5A ?? 00", (b"\x4d\x5a\x00\x00", "xx?x")),
    ("4D5A??00", (b"\x4d\x5a\x00\x00", "xx?x")),
    ("4D ? 6?", (b"\x4d\x00\x60", "x?H")),
])
def test_sigscan_accepts_every_documented_form(text, want):
    assert _load("sigscan")._parse_pattern(text) == want


@pytest.mark.parametrize("text", ["", "4D5", "zz"])
def test_sigscan_rejects_nonsense(text):
    with pytest.raises(PryError):
        _load("sigscan")._parse_pattern(text)


async def test_trace_scan_that_scanned_nothing_does_not_say_scanned(monkeypatch):
    mod = _load("driver_trace_scan")

    async def none(*_a):
        return {"status": "no_recipe"}

    for name in mod._SCANNERS:
        monkeypatch.setitem(mod._SCANNERS, name, none)
    out = await mod.run(_sdk(_Memory()), {"recipe": "all", "name_filter": ""})
    assert (out["status"], out["severity"]) == ("not_scanned", "warning")
    assert len(out["not_scanned"]) == 6 and out["failed"] == []


async def test_callback_scan_rejects_an_unknown_group(binary):
    with pytest.raises(PryError, match="process_notify"):
        await _load("callback_scan").run(_sdk(_Memory()), {
            "binary_path": binary, "include_lists": ["process"]})
