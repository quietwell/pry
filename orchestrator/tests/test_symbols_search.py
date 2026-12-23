"""PDB symbol search: pure filters, cached enumeration and MCP paging."""
from __future__ import annotations

import json

import pytest
from test_symbols_manage import _call, _server

from pry import symbols as sym
from pry.caller import CLIENT_ID


def _row(name, rva, tag="function", size=5):
    return {"name": name, "rva": rva, "tag": tag, "size": size}


def test_search_filters_and_dedupe():
    rows = [_row("CWindow::Paint", 3), _row("CWindow::Move", 4),
            _row("Global", 5, "data"), _row("Public", 6, "public_symbol")]
    assert sym.search_symbols(rows, "udwm!*cwindow::*") == rows[:2]
    assert sym.search_symbols(rows, "*Window*", "paint$") == rows[:1]
    assert sym.search_symbols(rows, tags=("public",)) == rows[3:]
    assert sym.search_symbols(rows, "cwindow::*", case_sensitive=True) == []
    with pytest.raises(ValueError, match="invalid regex"):
        sym.search_symbols(rows, regex="[")
    assert sym._dedupe_symbols([
        _row("Public", 7, "public_symbol", 0),
        _row("A", 4), _row("Public", 7, "data", 8),
        _row("A", 4, "public_symbol", 0)
    ]) == [_row("A", 4), _row("Public", 7, "data", 8)]


def test_enumeration_cache_key_includes_decoration_and_mtime(tmp_path, monkeypatch):
    pdb = tmp_path / "module.pdb"
    pdb.write_bytes(b"pdb")
    monkeypatch.setattr(sym, "_module_source",
                        lambda *a: (str(pdb), 123, 0x10000))
    count = []

    class Fake:
        def enumerate(self, *args, **kwargs):
            count.append(kwargs)
            return {"symbols": [], "symbol_source": "pdb", "num_syms": 0}

    monkeypatch.setattr(sym, "_dbghelp", lambda: Fake())
    sym._enum_cache.clear()
    sym.enumerate_symbols("image")
    sym.enumerate_symbols("image")
    sym.enumerate_symbols("image", undecorate=False)
    assert len(count) == 2
    assert count[1] == {"undecorate": False}
    sym._enum_cache.clear()


async def _full(server, args):
    token = CLIENT_ID.set("peer-B")
    try:
        result = await server.call_tool("symbols_manage", args)
    finally:
        CLIENT_ID.reset(token)
    return getattr(result, "structured_content", None) or json.loads(
        result.content[0].text)


async def test_mcp_search_paging_summary_and_va(tmp_path, monkeypatch):
    _, server = await _server(tmp_path, monkeypatch)
    pe = tmp_path / "foo.dll"
    pe.write_bytes(b"MZ")
    rows = [_row(f"Func{i:04d}", i * 0x10) for i in range(500)]
    calls = []

    def fake(*args, **kwargs):
        calls.append(kwargs)
        return {"symbols": rows, "symbol_source": "pdb", "num_syms": 500}

    monkeypatch.setattr(sym, "enumerate_symbols", fake)
    base = {"action": "search", "path": str(pe)}
    first = await _full(server, base)
    assert first["ok"] and first["summary"]["item_count"] == 200, first.get("error")
    assert first["summary"]["item_total"] == 500
    assert first["summary"]["next_cursor"] == "offset:200"
    assert first["coverage"]["status"] == "complete"
    second = await _full(server, {**base, "cursor": first["summary"]["next_cursor"],
                                  "fields": ["name", "rva"]})
    assert second["data"]["items"][0]["name"] == "Func0200"
    assert "size" not in second["data"]["items"][0]
    total = await _full(server, {**base, "summary": True, "mask": "func0*",
                                 "sym_kind": "function"})
    assert total["summary"]["item_total"] == 500
    assert total["data"]["items"] == []
    va = await _full(server, {**base, "base": "0x100000", "limit": 1,
                              "decorated": True})
    assert va["data"]["items"][0]["va"] == "0x100000"
    assert va["data"]["module_base"] == "0x100000"
    assert calls[-1]["undecorate"] is False
    empty = await _full(server, {**base, "mask": "not-present*"})
    assert empty["data"]["items"] == []
    assert empty["coverage"]["status"] == "complete"
    assert "broader" in empty["data"]["hint"]


async def test_mcp_search_export_bad_regex_and_missing_image(tmp_path, monkeypatch):
    _, server = await _server(tmp_path, monkeypatch)
    pe = tmp_path / "foo.dll"
    pe.write_bytes(b"MZ")
    monkeypatch.setattr(sym, "enumerate_symbols", lambda *a, **k: {
        "symbols": [_row("Export", 0x100, "public_symbol")],
        "symbol_source": "export", "num_syms": 1})
    data = await _full(server, {"action": "search", "path": str(pe),
                                "sym_kind": "public"})
    assert data["coverage"]["status"] == "partial", data
    assert data["coverage"]["limits"] == ["export_only"]
    assert any("export table" in w for w in data["warnings"])
    assert len(data["data"]["items"]) == 1
    err = await _call(server, "symbols_manage",
                      {"action": "search", "path": str(pe), "regex": "["})
    assert not err["ok"] and err["kind"] == "bad_arg"
    missing = await _call(server, "symbols_manage", {"action": "search"})
    assert missing["kind"] == "module_not_found"
