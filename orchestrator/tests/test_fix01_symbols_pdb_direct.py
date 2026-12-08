"""Fix plan §1 — load the PDB directly for dumped images.

dbghelp cannot read the CodeView record of a pry VA-layout module dump,
so ``SymLoadModuleExW(dump)`` only ever yields exports and the matching
PDB is never opened. The verified fix loads the PDB file itself as the
module (image base + SizeOfImage). Covered here:

* ``_size_of_image`` and ``_image_base`` on minimal in-memory PE headers
  (PE32/PE32+);
* a mocked ``DbgHelp``: ``resolve_rvas`` passes the ``.pdb`` path (not
  the image) with the image's SizeOfImage and ImageBase, propagates
  ``symbol_source``, and falls back to the image only when ``ensure_pdb``
  raises;
* the loader contract behind the RVA-drift defect: the load requests the
  image's base + SizeOfImage, RVAs and the unload follow the base
  dbghelp actually used, and a resident module at that base is reused;
* the export-only warning + ``lookup`` confidence downgrade in
  ``symbols_manage``;
* ``symbols_manage info`` load state (symbol_source/pdb_path/type_info/
  num_syms);
* the explicit cached-PDB apply in ``ida_bridge.openclose`` (fake shim,
  no IDA);
* a skip-gated integration test over local ``artifacts/dumps/ntoskrnl.exe``
  + ``artifacts/symbols``: exact RVAs from the plan's known-good table,
  ``_KTHREAD`` size 1216, and a call-order/determinism check.

Everything below uses fixtures/fakes only — no network, no lab machine.
"""
from __future__ import annotations

import asyncio
import ctypes
import json
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

from pry import symbols as _sym
from pry.caller import CLIENT_ID
from pry.clients import ClientRegistry
from pry.config import PryConfig, TargetConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.leases import LeaseManager
from pry.mcp.tools import Context, build_server
from pry.ownership import OwnershipRegistry
from pry.session import Session
from pry.symbols import (
    SymbolError,
    _image_base,
    _size_of_image,
    resolve_rvas,
    type_layout,
)

# Smallest structurally valid MSF 7.0 PDB (see tests/test_symbols.py).
_MINI_PDB = (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
             + (512).to_bytes(4, "little") + (1).to_bytes(4, "little")
             + (1).to_bytes(4, "little")).ljust(512, b"\x00")

_GUID = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
_STORE_REL = "ci.pdb/0403020106050807090A0B0C0D0E0F103/ci.pdb"

_EXPORT_WARNING = (
    "symbols came from the export table only — PDB not loaded; "
    "internal names and types are unavailable")


# --------------------------------------------------------------------------- #
# minimal PE builder (tests/test_symbols.py's _write_minipe plus the
# SizeOfImage field _size_of_image reads — the old helper left it 0)
# --------------------------------------------------------------------------- #

def _write_minipe(path: Path, guid: bytes = _GUID, age: int = 3,
                  pdb_name: bytes = b"ci.pdb",
                  size_of_image: int = 0x4000,
                  image_base: int = 0x140000000) -> None:
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\0\0"
    buf[0x44:0x46] = (0x8664).to_bytes(2, "little")  # machine
    buf[0x46:0x48] = (1).to_bytes(2, "little")       # num sections
    buf[0x54:0x56] = (0xF0).to_bytes(2, "little")    # opt header size
    opt = 0x58
    buf[opt:opt + 2] = (0x20B).to_bytes(2, "little")  # PE32+
    buf[opt + 24:opt + 32] = image_base.to_bytes(8, "little")
    buf[opt + 56:opt + 60] = size_of_image.to_bytes(4, "little")
    dd = opt + 112
    dbg_rva = 0x1000
    buf[dd + 48:dd + 52] = dbg_rva.to_bytes(4, "little")
    buf[dd + 52:dd + 56] = (28).to_bytes(4, "little")
    sec = opt + 0xF0
    buf[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")  # VA
    buf[sec + 16:sec + 20] = (0x1000).to_bytes(4, "little")  # raw size
    buf[sec + 20:sec + 24] = (0x200).to_bytes(4, "little")   # raw ptr
    entry = bytearray(28)
    entry[12:16] = (2).to_bytes(4, "little")      # IMAGE_DEBUG_TYPE_CODEVIEW
    entry[16:20] = (0x40).to_bytes(4, "little")   # SizeOfData
    entry[24:28] = (0x240).to_bytes(4, "little")  # PointerToRawData
    rsds = b"RSDS" + guid + age.to_bytes(4, "little") + pdb_name + b"\0"
    buf[0x200:0x200 + 28] = entry
    buf[0x240:0x240 + len(rsds)] = rsds
    path.write_bytes(bytes(buf))


def _seed_cache(cache: Path) -> Path:
    cached = cache / _STORE_REL
    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_bytes(_MINI_PDB)
    return cached


class _FakeDbgHelp:
    """Records the (module, size, image_base) each query loads; canned
    results."""

    def __init__(self, source: str = "pdb") -> None:
        self.calls: list[tuple[str, str, int, int]] = []
        self.source = source

    def resolve(self, pdb_path: str, names: list[str],
                image_size: int, image_base: int = 0) -> dict[str, Any]:
        self.calls.append(("resolve", pdb_path, image_size, image_base))
        return {"FakeFunc": 0x1234, "symbol_source": self.source}

    def lookup(self, pdb_path: str, rva: int,
               image_size: int, image_base: int = 0) -> dict[str, Any]:
        self.calls.append(("lookup", pdb_path, image_size, image_base))
        return {"found": True, "name": "FakeFunc", "rva": 0x1200,
                "displacement": 0x34, "symbol_source": self.source}

    def type_layout(self, pdb_path: str, type_name: str, image_size: int,
                    image_base: int = 0,
                    max_depth: int = 3) -> dict[str, Any]:
        self.calls.append(("layout", pdb_path, image_size, image_base))
        return {"ok": True, "name": type_name, "tag": "udt", "size": 1216,
                "members": [], "symbol_source": self.source}

    def module_info(self, pdb_path: str, image_size: int,
                    image_base: int = 0) -> dict[str, Any]:
        self.calls.append(("info", pdb_path, image_size, image_base))
        return {"symbol_source": self.source, "pdb_path": str(pdb_path),
                "type_info": self.source == "pdb", "num_syms": 3390}


# --------------------------------------------------------------------------- #
# _size_of_image
# --------------------------------------------------------------------------- #

def test_size_of_image_pe32_plus(tmp_path) -> None:
    pe = tmp_path / "a.dll"
    _write_minipe(pe, size_of_image=0x1450000)
    assert _size_of_image(pe) == 0x1450000


def test_size_of_image_pe32(tmp_path) -> None:
    buf = bytearray(0xA0)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\0\0"
    opt = 0x58
    buf[opt:opt + 2] = (0x10B).to_bytes(2, "little")  # PE32
    buf[opt + 56:opt + 60] = (0x21000).to_bytes(4, "little")
    pe = tmp_path / "b.dll"
    pe.write_bytes(bytes(buf))
    assert _size_of_image(pe) == 0x21000


def test_size_of_image_rejects_non_pe_and_zero(tmp_path) -> None:
    bad = tmp_path / "x.bin"
    bad.write_bytes(b"not a pe")
    with pytest.raises(SymbolError):
        _size_of_image(bad)
    zero = tmp_path / "z.dll"
    _write_minipe(zero, size_of_image=0)
    with pytest.raises(SymbolError, match="SizeOfImage"):
        _size_of_image(zero)


def test_image_base_pe32_plus_and_pe32(tmp_path) -> None:
    pe = tmp_path / "a.dll"
    _write_minipe(pe, image_base=0xFFFFF807BB000000)
    assert _image_base(pe) == 0xFFFFF807BB000000

    buf = bytearray(0xA0)  # minimal PE32
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
    buf[0x40:0x44] = b"PE\0\0"
    opt = 0x58
    buf[opt:opt + 2] = (0x10B).to_bytes(2, "little")  # PE32
    buf[opt + 28:opt + 32] = (0x400000).to_bytes(4, "little")
    pe32 = tmp_path / "b.dll"
    pe32.write_bytes(bytes(buf))
    assert _image_base(pe32) == 0x400000


def test_image_base_rejects_non_pe(tmp_path) -> None:
    bad = tmp_path / "x.bin"
    bad.write_bytes(b"not a pe")
    with pytest.raises(SymbolError):
        _image_base(bad)


# --------------------------------------------------------------------------- #
# DbgHelp mocked: pdb path + size reach the loader, source propagates
# --------------------------------------------------------------------------- #

def test_resolve_rvas_loads_the_pdb_not_the_image(tmp_path, monkeypatch) -> None:
    pe = tmp_path / "fake.sys"
    _write_minipe(pe, size_of_image=0x4000)
    cache = tmp_path / "symbols"
    cached = _seed_cache(cache)
    fake = _FakeDbgHelp(source="pdb")
    monkeypatch.setattr(_sym, "_dbghelp", lambda: fake)

    res = resolve_rvas(pe, ["FakeFunc"], cache, allow_download=False)

    assert fake.calls == [("resolve", str(cached), 0x4000, 0x140000000)], \
        fake.calls
    assert res["FakeFunc"] == 0x1234
    assert res["symbol_source"] == "pdb"


def test_lookup_and_layout_use_the_pdb_too(tmp_path, monkeypatch) -> None:
    pe = tmp_path / "fake.sys"
    _write_minipe(pe, size_of_image=0x4000)
    cache = tmp_path / "symbols"
    _seed_cache(cache)
    fake = _FakeDbgHelp(source="pdb")
    monkeypatch.setattr(_sym, "_dbghelp", lambda: fake)

    hit = _sym.lookup_rva(pe, 0x1234, cache, allow_download=False)
    lay = type_layout(pe, "_KTHREAD", cache, allow_download=False)

    assert [c[0] for c in fake.calls] == ["lookup", "layout"]
    for _kind, mod, size, base in fake.calls:
        assert mod.endswith(".pdb") and size == 0x4000
        assert base == 0x140000000  # the image's own base, not a scratch one
    assert hit["symbol_source"] == "pdb"
    assert lay["symbol_source"] == "pdb"


def test_export_fallback_only_when_ensure_pdb_raises(tmp_path, monkeypatch) -> None:
    """No cached PDB and no download -> the image itself is loaded with
    size 0 (the _load_module export-only fallback) and the result says
    so via symbol_source."""
    pe = tmp_path / "fake.sys"
    _write_minipe(pe)
    fake = _FakeDbgHelp(source="export")
    monkeypatch.setattr(_sym, "_dbghelp", lambda: fake)

    res = resolve_rvas(pe, ["FakeFunc"], tmp_path / "empty-cache",
                       allow_download=False)

    assert fake.calls == [("resolve", str(pe), 0, 0x140000000)], fake.calls
    assert res["symbol_source"] == "export"


def test_module_info_wrapper_reports_load_state(tmp_path, monkeypatch) -> None:
    pe = tmp_path / "fake.sys"
    _write_minipe(pe, size_of_image=0x4000)
    cache = tmp_path / "symbols"
    _seed_cache(cache)
    fake = _FakeDbgHelp(source="pdb")
    monkeypatch.setattr(_sym, "_dbghelp", lambda: fake)

    state = _sym.module_info(pe, cache, allow_download=False)

    assert state == {"symbol_source": "pdb",
                     "pdb_path": str(cache / _STORE_REL),
                     "type_info": True, "num_syms": 3390}
    assert fake.calls == [("info", str(cache / _STORE_REL), 0x4000,
                           0x140000000)]


def test_module_info_degrades_to_none_on_load_failure(
        tmp_path, monkeypatch) -> None:
    pe = tmp_path / "fake.sys"
    _write_minipe(pe, size_of_image=0x4000)
    cache = tmp_path / "symbols"
    _seed_cache(cache)

    class _Boom(_FakeDbgHelp):
        def module_info(self, pdb_path, image_size, image_base=0):
            raise SymbolError("SymLoadModuleExW(x) failed: 87")

    monkeypatch.setattr(_sym, "_dbghelp", lambda: _Boom())
    assert _sym.module_info(pe, cache, allow_download=False) == {
        "symbol_source": "none", "pdb_path": "",
        "type_info": False, "num_syms": 0}


# --------------------------------------------------------------------------- #
# DbgHelp loader contract (RVA-drift defect): the image's base +
# SizeOfImage go to SymLoadModuleExW (fix plan §1 / Appendix A), and the
# RVA math plus the unload follow the base dbghelp ACTUALLY used — never
# the requested one — so repeated calls are deterministic.
# --------------------------------------------------------------------------- #

class _FakeDll:
    """Pretend dbghelp.dll so a DbgHelp instance can be driven without
    the real DLL. ``load_ret`` is what SymLoadModuleExW returns (0 =
    failure); ``addr``/``modbase`` back the canned symbol."""

    def __init__(self, load_ret: int = 0x20000000,
                 module_at_requested: bool = False) -> None:
        self.load_ret = load_ret
        self.module_at_requested = module_at_requested
        self.load_args: tuple = ()
        self.unloaded: list[int] = []
        self.queried_addr = 0
        self.addr = 0x20000000 + 0xDADC0
        self.modbase = 0x20000000

    def SymInitializeW(self, *a) -> int:
        return 1

    def SymSetSearchPathW(self, *a) -> int:
        return 1

    def SymLoadModuleExW(self, handle, hfile, image, module, base, size,
                         hfile2, flags) -> int:
        self.load_args = (image, module, base, size)
        return self.load_ret

    def SymGetModuleInfoW64(self, handle, base, ref) -> int:
        info = ref._obj
        info.BaseOfImage = base
        info.SymType = 3  # SymPdb
        return 1 if (self.module_at_requested or base == self.modbase) else 0

    def SymFromNameW(self, handle, name, ref) -> int:
        sym = ref._obj
        sym.Address = self.addr
        sym.ModBase = self.modbase
        return 1

    def SymFromAddrW(self, handle, addr, disp_ref, ref) -> int:
        self.queried_addr = addr
        sym = ref._obj
        sym.Address = self.addr
        sym.ModBase = self.modbase
        disp_ref._obj.value = 0
        return 1

    def SymUnloadModule64(self, handle, base) -> int:
        self.unloaded.append(base)
        return 1


def _bare_dbghelp(dll: _FakeDll) -> Any:
    """A DbgHelp instance with its DLL swapped for ``dll`` — no real
    dbghelp involved."""
    dh = _sym.DbgHelp.__new__(_sym.DbgHelp)
    dh._dll = dll
    dh._kernel32 = None
    dh._handle = ctypes.c_void_p(0x1234)
    dh._initialized = True
    dh._search_path = ""
    dh._lock = threading.Lock()
    return dh


def test_loader_passes_the_image_base_and_size_and_rva_uses_actual_base() -> None:
    """Regression (RVA-drift defect): SymLoadModuleExW's return is the
    base the module really sits at. RVAs must be computed against it —
    and the module unloaded at it — even when dbghelp placed the module
    somewhere else than requested."""
    dll = _FakeDll(load_ret=0x20000000)  # dbghelp rebased the module
    dh = _bare_dbghelp(dll)

    res = dh.resolve(r"C:\cache\ntkrnlmp.pdb", ["KiServiceTable"],
                     0x1450000, 0xFFFFF807BB000000)

    # fix plan §1 method: PDB path as ImageName, the image's base as
    # BaseOfDll and its SizeOfImage as DllSize.
    assert dll.load_args == (r"C:\cache\ntkrnlmp.pdb", None,
                             0xFFFFF807BB000000, 0x1450000)
    # symbol came back at 0x20000000 + 0xdadc0 -> 0-relative PE RVA,
    # identical to what the load at the requested base would give.
    assert res["KiServiceTable"] == 0xDADC0
    assert res["symbol_source"] == "pdb"
    # unload at the base actually used — unloading the requested one
    # fails silently and leaks module state that later calls drift on.
    assert dll.unloaded == [0x20000000]


def test_lookup_queries_against_the_base_actually_used() -> None:
    dll = _FakeDll(load_ret=0x20000000)
    dll.addr = 0x20000000 + 0x6C1840
    dh = _bare_dbghelp(dll)

    hit = dh.lookup(r"C:\cache\ntkrnlmp.pdb", 0x6C1840,
                    0x1450000, 0xFFFFF807BB000000)

    assert hit["found"] and hit["rva"] == 0x6C1840
    assert dll.queried_addr == 0x20000000 + 0x6C1840
    assert dll.unloaded == [0x20000000]


def test_loader_reuses_a_module_already_at_the_image_base() -> None:
    """A module already resident exactly at the requested base makes
    SymLoadModuleExW return 0; the loader must reuse it instead of
    failing, so repeated calls stay deterministic even when dbghelp
    session state has accumulated."""
    dll = _FakeDll(load_ret=0, module_at_requested=True)
    dll.addr = 0xFFFFF807BB000000 + 0xDADC0
    dll.modbase = 0xFFFFF807BB000000
    dh = _bare_dbghelp(dll)

    res = dh.resolve(r"C:\cache\ntkrnlmp.pdb", ["KiServiceTable"],
                     0x1450000, 0xFFFFF807BB000000)

    assert res["KiServiceTable"] == 0xDADC0
    assert dll.unloaded == [0xFFFFF807BB000000]


# --------------------------------------------------------------------------- #
# symbols_manage: export-only warning + lookup confidence downgrade + info
# --------------------------------------------------------------------------- #

class _FakeAgentClient:
    def __init__(self, host: str, port: int, token: str,
                 timeout_ms: int, max_inflight: int = 16) -> None:
        self.host = host
        self.port = port

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def status(self) -> dict[str, Any]:
        return {"ok": True, "endpoint": f"{self.host}:{self.port}",
                "driver_state": "loaded", "driver_present": True}


async def _server(tmp_path, monkeypatch):
    monkeypatch.setattr("pry.session.AgentClient", _FakeAgentClient)
    monkeypatch.setattr("pry.mcp.tools.AgentClient", _FakeAgentClient)

    async def _noop_probe(host: str, port: int, timeout_s: float = 3.0) -> None:
        return None

    monkeypatch.setattr("pry.session._probe_tcp", _noop_probe)
    cfg = PryConfig()
    cfg.security.authorized_targets = ["127.0.0.0/8"]
    cfg.target = TargetConfig(host="127.0.0.1", port=1)
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    cfg.artifacts.pdb_cache = str(tmp_path / "artifacts" / "symbols")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    session = Session(cfg)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida),
                       tmp_path / "artifacts")
    clients_reg = ClientRegistry()
    ctx = Context(cfg=cfg, session=session, ledger=ledger, bridge=bridge,
                  clients=clients_reg,
                  leases=LeaseManager(publish_event=lambda ev:
                                      asyncio.create_task(
                                          clients_reg.publish(ev))),
                  ownership=OwnershipRegistry())
    return ctx, build_server(ctx)


async def _call_env(server, tool: str, args: dict) -> dict:
    """Full envelope body (data/error merged on top of the envelope
    fields, so envelope-level `warnings` stay visible)."""
    token = CLIENT_ID.set("peer-B")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = json.loads(text) if text else {}
    if not isinstance(body, dict):
        return body
    merged = dict(body)
    if isinstance(body.get("data"), dict):
        merged.update(body["data"])
    return merged


async def test_export_only_symbols_warn_and_lookup_goes_low_confidence(
        tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    pe = tmp_path / "fake.sys"
    _write_minipe(pe)

    monkeypatch.setattr(_sym, "resolve_rvas", lambda *a, **k: {
        "FakeFunc": 0x1234, "symbol_source": "export"})
    body = await _call_env(server, "symbols_manage", {
        "action": "resolve", "path": str(pe), "names": ["FakeFunc"]})
    assert body["ok"] is True
    assert body["symbol_source"] == "export"
    assert _EXPORT_WARNING in body["warnings"]

    monkeypatch.setattr(_sym, "lookup_rva", lambda *a, **k: {
        "found": True, "name": "FakeFunc", "rva": 0x1200,
        "displacement": 0x34, "symbol_source": "export"})
    body = await _call_env(server, "symbols_manage", {
        "action": "lookup", "path": str(pe), "rva": "0x1234"})
    assert body["ok"] is True
    assert body["symbol_source"] == "export"
    # export-only always means low confidence, even with a small
    # displacement.
    assert body["confidence"] == "low"
    assert _EXPORT_WARNING in body["warnings"]


async def test_pdb_symbols_do_not_warn(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    pe = tmp_path / "fake.sys"
    _write_minipe(pe)
    monkeypatch.setattr(_sym, "resolve_rvas", lambda *a, **k: {
        "FakeFunc": 0x1234, "symbol_source": "pdb"})
    body = await _call_env(server, "symbols_manage", {
        "action": "resolve", "path": str(pe), "names": ["FakeFunc"]})
    assert body["ok"] is True
    assert body["symbol_source"] == "pdb"
    assert _EXPORT_WARNING not in (body.get("warnings") or [])


async def test_info_reports_load_state(tmp_path, monkeypatch) -> None:
    ctx, server = await _server(tmp_path, monkeypatch)
    pe = tmp_path / "fake.sys"
    _write_minipe(pe)
    monkeypatch.setattr(_sym, "module_info", lambda *a, **k: {
        "symbol_source": "pdb",
        "pdb_path": r"C:\cache\ci.pdb",
        "type_info": True, "num_syms": 3390})
    body = await _call_env(server, "symbols_manage",
                           {"action": "info", "path": str(pe)})
    assert body["ok"] is True
    assert body["pdb_name"] == "ci.pdb"
    assert body["symbol_source"] == "pdb"
    assert body["pdb_path"] == r"C:\cache\ci.pdb"
    assert body["type_info"] is True
    assert body["num_syms"] == 3390


# --------------------------------------------------------------------------- #
# ida_bridge: cached PDB applied to the session on open
# --------------------------------------------------------------------------- #

# Fake shim offering idb_open + exec_idapython; the executed IDAPython
# PDB plugin source is written to <tmp>/snippet.txt so the test can inspect it.
_FAKE_IDA_SERVER = '''
import json, sys
OUT = {out!r}
APPLIED = False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    rid = msg["id"]
    method = msg.get("method", "")
    params = msg.get("params", {{}}) or {{}}
    if method == "initialize":
        result = {{"protocolVersion": "2024-11-05", "capabilities": {{}},
                  "serverInfo": {{"name": "fake-idalib-mcp"}}}}
    elif method == "tools/list":
        result = {{"tools": [
            {{"name": "idb_open", "description": "open"}},
            {{"name": "idb_list", "description": "list"}},
            {{"name": "exec_idapython", "description": "run IDAPython"}},
        ]}}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {{}}) or {{}}
        if name == "idb_open":
            text = "opened session sid_" + str(args.get("preferred_session_id", "x"))
        elif name == "exec_idapython":
            source = str(args.get("source", ""))
            if "load_and_run_plugin" in source:
                APPLIED = True
                with open(OUT, "w", encoding="utf-8") as fh:
                    fh.write(source)
                value = True
            else:
                value = {{"checked": 1, "matched": int(APPLIED),
                          "imagebase": 0x400000}}
            text = json.dumps({{"ok": True, "result": value}})
        else:
            text = "called " + str(name)
        result = {{"content": [{{"type": "text", "text": text}}],
                  "isError": False}}
    else:
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid,
                          "error": {{"code": -32601,
                                    "message": "unknown method"}}}}) + "\\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid,
                                  "result": result}}) + "\\n")
    sys.stdout.flush()
'''


async def test_open_applies_cached_pdb_via_netnode(
        tmp_path, monkeypatch) -> None:
    fake = tmp_path / "fake_idalib_mcp.py"
    fake.write_text(_FAKE_IDA_SERVER.format(out=str(tmp_path / "snippet.txt")),
                    encoding="utf-8")
    cfg = IdaConfigLite(command=[sys.executable, str(fake)])
    b = IdaBridge(cfg, tmp_path / "artifacts")

    # A pry-dump-shaped PE with its matching PDB already cached under the
    # bridge's artifacts/symbols (the orchestrator pdb cache layout).
    binary = tmp_path / "victim.exe"
    _write_minipe(binary, size_of_image=0x4000)
    cached = _seed_cache(tmp_path / "artifacts" / "symbols")
    # The cache fixture is a placeholder, not a valid DbgHelp PDB. Supply a
    # canary here and let the fake shim model it becoming visible after apply.
    import pry.symbols as _s
    monkeypatch.setattr(_s, "enumerate_symbols", lambda *a, **k: {
        "symbols": [{"rva": 0x1000, "name": "CanaryFunction",
                     "tag": "function", "size": 1}], "symbol_source": "pdb"})
    try:
        envelope = await b.open_database(binary, "victim")
        assert envelope["status"] == "ready"
        assert envelope["pdb"] == "matched"
        assert envelope["pdb_detail"]["canaries_matched"] == 1
        snippet = (tmp_path / "snippet.txt").read_text(encoding="utf-8")
        assert "$ pdb" in snippet
        assert "load_and_run_plugin" in snippet
        assert "supset" in snippet
        assert repr(str(cached)) in snippet
    finally:
        await b.stop()


async def test_open_without_cached_pdb_reports_missing(
        tmp_path, monkeypatch) -> None:
    """No reachable PDB -> nothing is applied and the envelope says missing."""
    fake = tmp_path / "fake_idalib_mcp.py"
    fake.write_text(_FAKE_IDA_SERVER.format(out=str(tmp_path / "snippet.txt")),
                    encoding="utf-8")
    cfg = IdaConfigLite(command=[sys.executable, str(fake)])
    b = IdaBridge(cfg, tmp_path / "artifacts")

    binary = tmp_path / "victim.exe"
    _write_minipe(binary, size_of_image=0x4000)
    # ensure_pdb with allow_download=True would try MSDL — stub the fetch
    # so the test stays offline.
    import pry.symbols as _s

    def _no_net(*a, **k):
        raise SymbolError("pdb download disabled: test")

    monkeypatch.setattr(_s, "ensure_pdb", _no_net)
    try:
        envelope = await b.open_database(binary, "victim")
        assert envelope["status"] == "ready"
        assert envelope["pdb"] == "missing"
        assert not (tmp_path / "snippet.txt").exists()
    finally:
        await b.stop()


# --------------------------------------------------------------------------- #
# integration (local artifacts only)
# --------------------------------------------------------------------------- #

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DUMP = _REPO_ROOT / "artifacts" / "dumps" / "ntoskrnl.exe"
_CACHE = _REPO_ROOT / "artifacts" / "symbols"
# build 26200.9457, ntkrnlmp.pdb GUID C29EBFB0...3F9E age 1
_KNOWN_GUID_PREFIX = "C29EBFB0"
# Fix plan §1 known-good table (ground-truth-proven against live kernel
# memory): name -> true 0-relative PE RVA.
_KNOWN_RVAS = {
    "KiSystemCall64": 0x6C1840,
    "KiServiceTable": 0xDADC0,
    "KeServiceDescriptorTable": 0x12018C0,
    "HalPrivateDispatchTable": 0xE007D0,
    "EtwpLogKernelEvent": 0x273800,
}


@pytest.mark.skipif(not (_DUMP.is_file() and _CACHE.is_dir()),
                    reason="artifacts/dumps/ntoskrnl.exe or "
                           "artifacts/symbols not present locally")
def test_integration_pdb_direct_resolution() -> None:
    info = _sym.read_pdb_info(_DUMP)
    if not info.guid.startswith(_KNOWN_GUID_PREFIX):
        pytest.skip(f"local dump is {info.guid}, not the 26200.9457 "
                    "build the size assertion pins")
    # exact RVAs per the plan's known-good table
    rvas = resolve_rvas(_DUMP, list(_KNOWN_RVAS), _CACHE,
                        allow_download=False)
    assert rvas.get("symbol_source") == "pdb"
    for nm, want in _KNOWN_RVAS.items():
        assert rvas.get(nm) == want, \
            f"{nm}: got {rvas.get(nm)!r}, want {want:#x}"
    lay = type_layout(_DUMP, "_KTHREAD", _CACHE, allow_download=False)
    assert lay.get("ok"), lay
    assert lay["size"] == 1216
    assert lay.get("symbol_source") == "pdb"
    # the lookup path (lookup_batch's building block) agrees: each RVA
    # resolves back to its name with zero displacement
    for nm, want in _KNOWN_RVAS.items():
        hit = _sym.lookup_rva(_DUMP, want, _CACHE, allow_download=False)
        assert hit.get("found") and hit.get("name") == nm, hit
        assert hit.get("rva") == want and hit.get("displacement") == 0
    # determinism: per-symbol calls in sequence agree with the combined
    # call (no call-order drift), and two identical calls return
    # identical values
    for nm, want in _KNOWN_RVAS.items():
        single = resolve_rvas(_DUMP, [nm], _CACHE, allow_download=False)
        assert single.get(nm) == want, \
            f"{nm} (single call): got {single.get(nm)!r}, want {want:#x}"
    again = resolve_rvas(_DUMP, list(_KNOWN_RVAS), _CACHE,
                         allow_download=False)
    assert again == rvas
    lay2 = type_layout(_DUMP, "_KTHREAD", _CACHE, allow_download=False)
    assert lay2.get("size") == lay["size"]
