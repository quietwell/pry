"""IDA ready-path PDB apply, verification and name-fallback regression tests."""
from __future__ import annotations

import asyncio
from pathlib import Path

from pry.config import PryConfig
from pry.ida_bridge import IdaBridge, IdaConfigLite


def _bridge(tmp_path, monkeypatch):
    bridge = IdaBridge(IdaConfigLite(), tmp_path)

    async def probe(_name):
        return {"functions_count": 3, "analysis_state": "idle"}

    monkeypatch.setattr(bridge, "_probe_ida_status", probe)
    return bridge


async def test_pending_ready_poll_applies_once(tmp_path, monkeypatch):
    bridge = _bridge(tmp_path, monkeypatch)
    path = tmp_path / "module.dll"
    path.write_bytes(b"MZ")
    gate = asyncio.Event()

    async def slow_open():
        await gate.wait()
        return "sid"

    task = asyncio.create_task(slow_open())
    bridge._pending_opens["module"] = (task, str(path))
    bridge._session_paths["module"] = str(path)
    bridge._sessions["module"] = "sid"
    calls = []

    async def apply(name, binary_path):
        calls.append((name, binary_path))
        await asyncio.sleep(0)
        return "matched"

    monkeypatch.setattr(bridge, "_apply_cached_pdb", apply)
    assert (await bridge.open_status("module"))["status"] == "pending"
    gate.set()
    await task
    ready_a, ready_b = await asyncio.gather(
        bridge.open_status("module"), bridge.open_status("module"))
    assert ready_a["pdb"] == ready_b["pdb"] == "matched"
    assert ready_a["pdb_detail"] == {}
    assert (await bridge.open_status("module"))["pdb"] == "matched"
    assert calls == [("module", path)]


async def test_config_uses_symbol_settings(tmp_path, monkeypatch):
    cfg = PryConfig()
    cfg.artifacts.dir = str(tmp_path)
    cfg.artifacts.pdb_cache = str(tmp_path / "different_cache")
    cfg.symbols.allow_download = False
    cfg.symbols.servers = ["https://example.test/symbols"]
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida, cfg), tmp_path)
    bridge._tools["exec_idapython"] = {}
    seen = []

    def fake_ensure(*args):
        seen.append(args)
        return tmp_path / "module.pdb"

    from pry import symbols as sym
    monkeypatch.setattr(sym, "ensure_pdb", fake_ensure)

    async def resolve(_name):
        return {"database": "sid"}

    async def call(_tool, _args):
        return '{"ok":true,"result":true}'

    monkeypatch.setattr(bridge, "resolve_database", resolve)
    monkeypatch.setattr(bridge, "call_tool", call)
    assert await bridge._apply_cached_pdb("module", Path("module.dll")) == "matched"
    assert seen == [("module.dll", str(cfg.pdb_cache_dir()),
                     False, cfg.symbols.servers)]
