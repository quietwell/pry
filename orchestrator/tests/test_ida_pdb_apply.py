"""IDA ready-path PDB apply, verification and name-fallback regression tests."""
from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path

import pytest

from pry import symbols as sym
from pry.config import PryConfig
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.ida_bridge.errors import IdaBridgeError
from pry.ida_bridge.openclose import _ida_symbol_rows, _pdb_canaries, _pdb_name_chunks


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

    async def apply(name, binary_path, *, force=False):
        calls.append((name, binary_path))
        await asyncio.sleep(0)
        return {"status": "matched", "detail": {"canaries_matched": 16}}

    monkeypatch.setattr(bridge, "_apply_cached_pdb", apply)
    assert (await bridge.open_status("module"))["status"] == "pending"
    gate.set()
    await task
    ready_a, ready_b = await asyncio.gather(
        bridge.open_status("module"), bridge.open_status("module"))
    assert ready_a["pdb"] == ready_b["pdb"] == "matched"
    assert ready_a["pdb_detail"]["canaries_matched"] == 16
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
    monkeypatch.setattr(sym, "enumerate_symbols", lambda *a, **k: {
        "symbols": [], "symbol_source": "pdb"})
    assert (await bridge._apply_cached_pdb(
        "module", Path("module.dll")))["status"] == "failed"
    assert seen == [("module.dll", str(cfg.pdb_cache_dir()),
                     False, cfg.symbols.servers)]


def _fake_pdb(tmp_path, monkeypatch, *, count=16, plugin_ok=True,
              plugin_matches=0, preexisting_matches=0):
    bridge = _bridge(tmp_path, monkeypatch)
    bridge._tools["exec_idapython"] = {}
    bridge._session_auto["module"] = True
    binary = tmp_path / "module.dll"
    binary.write_bytes(b"MZ")
    rows = [{"rva": 0x1000 + i * 0x10, "name": f"Function{i:05d}",
             "size": 0x10, "tag": "function"} for i in range(count)]
    monkeypatch.setattr(sym, "ensure_pdb",
                        lambda *a: tmp_path / "module.pdb")
    monkeypatch.setattr(sym, "enumerate_symbols",
                        lambda *a, **kw: {"symbols": rows,
                                          "symbol_source": "pdb"})
    monkeypatch.setattr(sym, "_image_base", lambda *a: 0x400000)
    calls = []
    fallback_seen = False
    plugin_seen = False

    async def resolve(_name, **_kwargs):
        return {"database": "sid"}

    async def call(_tool, args):
        nonlocal fallback_seen, plugin_seen
        source = args["source"]
        calls.append(source)
        if "load_and_run_plugin" in source:
            fallback_seen = False
            plugin_seen = True
            result = plugin_ok
        elif "ida_name.set_name" in source:
            fallback_seen = True
            literal = source.split("rows = ", 1)[1].split("\n", 1)[0]
            result = len(ast.literal_eval(literal))
        else:
            result = {"checked": min(16, count), "matched": (
                min(16, count) if fallback_seen
                else plugin_matches if plugin_seen
                else preexisting_matches), "imagebase": 0x500000}
        return json.dumps({"ok": True, "result": result})

    async def fresh(_name):
        return {"restored": False}

    monkeypatch.setattr(bridge, "resolve_database", resolve)
    monkeypatch.setattr(bridge, "call_tool", call)
    monkeypatch.setattr(bridge, "_probe_ida_status", fresh)
    return bridge, binary, rows, calls


async def test_plugin_success_requires_canaries(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(
        tmp_path, monkeypatch, plugin_matches=16)
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "matched"
    assert state["detail"]["plugin_ok"] is True
    assert state["detail"]["preexisting_canaries_matched"] == 0
    assert state["detail"]["canaries_matched"] == 16
    assert state["detail"]["imagebase_mismatch"] == {
        "pe": 0x400000, "ida": 0x500000}
    assert not any("ida_name.set_name" in s for s in calls)


async def test_preexisting_names_do_not_prove_plugin_types(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(
        tmp_path, monkeypatch, plugin_matches=16, preexisting_matches=16)
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "names_only"
    assert state["detail"]["preexisting_canaries_matched"] == 16
    assert state["detail"]["fallback_names_applied"] == 0
    assert not any("ida_name.set_name" in s for s in calls)


async def test_plugin_true_without_names_falls_back_chunked(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(
        tmp_path, monkeypatch, count=9000)
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "names_only"
    assert state["detail"]["plugin_ok"] is True
    assert state["detail"]["plugin_canaries_matched"] == 0
    assert state["detail"]["fallback_names_applied"] == 9000
    assert state["detail"]["canaries_matched"] == 16
    assert len([s for s in calls if "ida_name.set_name" in s]) == 3
    assert all("SN_PUBLIC" in s for s in calls if "ida_name.set_name" in s)
    assert not any("SN_FORCE" in s for s in calls if "ida_name.set_name" in s)
    assert "types are not applied" in state["detail"]["hint"]


async def test_missing_and_no_exec(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)

    def missing(*_args):
        raise sym.SymbolError("PDB not cached")

    monkeypatch.setattr(sym, "ensure_pdb", missing)
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "missing" and not calls
    bridge._pdb_state.clear()
    bridge._tools.clear()
    assert (await bridge._ensure_pdb_applied("module", binary))["status"] == "unknown"
    assert not calls


async def test_no_auto_skips_wait_and_function_creation(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)
    bridge._session_auto["module"] = False
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "names_only"
    assert state["detail"]["function_creation_skipped"] is True
    plugin_source = next(s for s in calls if "load_and_run_plugin" in s)
    assert "ida_auto.auto_wait()" not in plugin_source
    fallback = next(s for s in calls if "ida_name.set_name" in s)
    assert "is_func and False" in fallback


async def test_fallback_can_be_disabled(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)
    bridge.cfg.pdb_name_fallback = False
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "failed"
    assert not any("ida_name.set_name" in s for s in calls)


async def test_close_clears_state_and_reopen_reapplies(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)
    bridge._sessions["module"] = "sid"
    bridge._session_paths["module"] = str(binary)
    bridge._tools["idb_close"] = {}
    real_call = bridge.call_tool

    async def call(tool, args):
        if tool == "idb_close":
            return '{"closed":true}'
        return await real_call(tool, args)

    monkeypatch.setattr(bridge, "call_tool", call)
    await bridge._ensure_pdb_applied("module", binary)
    first = len(calls)
    await bridge.close_database("module")
    assert not bridge._pdb_state
    await bridge._ensure_pdb_applied("module", binary)
    assert len(calls) > first


async def test_shared_session_reuses_pdb_state(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)
    bridge._sessions["module"] = "sid"
    bridge._session_paths["module"] = str(binary)
    bridge._sessions_owner["module"] = "first"

    async def started():
        return None

    monkeypatch.setattr(bridge, "ensure_started", started)
    monkeypatch.setattr(bridge, "_require_tool", lambda *a: None)
    await bridge._ensure_pdb_applied("module", binary)
    first = len(calls)
    joined = await bridge.open_database_async(
        binary, preferred_name="module", owner="second", share=True)
    assert joined["shared"] and joined["pdb"] == "names_only"
    assert len(calls) == first


async def test_apply_pdb_forces_reapply(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)
    bridge._sessions["module"] = "sid"
    bridge._session_paths["module"] = str(binary)

    async def started():
        return None

    monkeypatch.setattr(bridge, "ensure_started", started)
    await bridge._ensure_pdb_applied("module", binary)
    first = len(calls)
    reply = json.loads(await bridge.ida_manage("apply_pdb", "module"))
    assert reply["pdb"] == "names_only"
    assert reply["pdb_detail"]["preexisting_canaries_matched"] == 16
    assert len(calls) > first


async def test_apply_pdb_rejects_missing_session_and_image_override(
        tmp_path, monkeypatch):
    bridge, binary, _, _ = _fake_pdb(tmp_path, monkeypatch)

    async def started():
        return None

    monkeypatch.setattr(bridge, "ensure_started", started)
    with pytest.raises(IdaBridgeError, match="requires 'name'"):
        await bridge.ida_manage("apply_pdb")
    with pytest.raises(IdaBridgeError, match="no live session"):
        await bridge.ida_manage("apply_pdb", "module")
    bridge._sessions["module"] = "sid"
    bridge._session_paths["module"] = str(binary)
    with pytest.raises(IdaBridgeError, match="path= override"):
        await bridge.ida_manage("apply_pdb", "module", {"path": "other.dll"})


def test_pdb_canary_prefers_decorated_public_and_chunks():
    rows = [{"rva": 0x10, "name": "CVisual::Move", "tag": "function"},
            {"rva": 0x10, "name": "?Move@CVisual@@QEAAXXZ",
             "tag": "public_symbol"},
            {"rva": 0x20, "name": "__imp_Foo", "tag": "function"}]
    assert _ida_symbol_rows(rows)[0] == (
        0x10, "?Move@CVisual@@QEAAXXZ", True)
    assert _pdb_canaries(rows) == [(0x10, "?Move@CVisual@@QEAAXXZ")]
    assert len(list(_pdb_name_chunks(
        [(i, f"Name{i}", True) for i in range(9000)]))) == 3


def test_pdb_canaries_use_unique_publics_when_functions_are_demangled():
    rows = [{"rva": i * 0x100, "name": f"CVisual::Method<{i}>",
             "tag": "function"} for i in range(20)]
    rows.extend({"rva": 0x5000 + i * 0x100,
                 "name": f"?Method{i}@CVisual@@QEAAXXZ",
                 "tag": "public_symbol"} for i in range(20))
    rows.extend([{"rva": 0x9000, "name": "?Same@@YAXXZ",
                  "tag": "public_symbol"},
                 {"rva": 0x9100, "name": "?Same@@YAXXZ",
                  "tag": "public_symbol"}])
    canaries = _pdb_canaries(rows)
    assert len(canaries) == 16
    assert all(name.startswith("?Method") for _, name in canaries)


def _restored(bridge, monkeypatch, calls, scripted):
    """Make the fake a database that was opened from an existing .i64."""
    real_call = bridge.call_tool

    async def call(tool, args):
        for marker, result in scripted.items():
            if marker in args["source"]:
                calls.append(args["source"])
                return json.dumps({"ok": True, "result": result})
        return await real_call(tool, args)

    async def status(_name):
        return {"ok": True, "restored": True}

    monkeypatch.setattr(bridge, "_probe_ida_status", status)
    monkeypatch.setattr(bridge, "call_tool", call)


async def test_reopening_keeps_names_the_analyst_chose(tmp_path, monkeypatch):
    # 13 of 16: the PDB was applied before, three functions renamed since.
    bridge, binary, _, calls = _fake_pdb(
        tmp_path, monkeypatch, plugin_matches=16, preexisting_matches=13)
    _restored(bridge, monkeypatch, calls, {})
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "names_only"
    assert "your own names" in state["detail"]["hint"]
    assert not any("load_and_run_plugin" in s for s in calls)


async def test_applying_over_saved_work_puts_own_names_back(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(
        tmp_path, monkeypatch, plugin_matches=16)
    _restored(bridge, monkeypatch, calls, {
        "kept = {": 5, "'_pry_kept_names', {}": 2})
    state = await bridge._ensure_pdb_applied("module", binary)
    assert state["status"] == "matched"
    assert state["detail"]["own_names_kept"] == 2
    order = [next(i for i, s in enumerate(calls) if m in s) for m in (
        "kept = {", "load_and_run_plugin", "'_pry_kept_names', {}")]
    assert order == sorted(order)


async def test_second_name_does_not_apply_again(tmp_path, monkeypatch):
    """Two names, one database: a second apply undid the first one's renames."""
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)
    bridge._sessions.update(a="sid", b="sid")
    await bridge._ensure_pdb_applied("a", binary)
    first = len(calls)
    await bridge._ensure_pdb_applied("b", binary)
    assert len(calls) == first
    bridge._drop_session("a")
    assert "sid" in bridge._pdb_state       # b still uses it
    bridge._drop_session("b")
    assert "sid" not in bridge._pdb_state


async def test_unknown_status_protects_the_names(tmp_path, monkeypatch):
    bridge, binary, _, calls = _fake_pdb(tmp_path, monkeypatch)

    async def no_answer(_name):
        return {"status": "pending"}

    _restored(bridge, monkeypatch, calls, {})
    monkeypatch.setattr(bridge, "_probe_ida_status", no_answer)
    await bridge._ensure_pdb_applied("module", binary)
    assert bridge._PDB_KEEP_NAMES in calls and bridge._PDB_RESTORE_NAMES in calls
