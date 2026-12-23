"""What ``bin_manage`` says about functions in an image without .pdata: how
each was found, how much code that covers, and that an address outside the
inventory is still shown when asked for."""

from __future__ import annotations

import json

import _pefixture as fx
import pytest

from pry import analysis as _an
from pry.analysis import pe
from pry.mcp.tools import bin_engine

TEXT = fx.IMAGE_BASE + fx.TEXT_RVA
CALLED, UNUSED, DATA = TEXT + 0x10, TEXT + 0x20, TEXT + 0x40

# entry calls CALLED; nothing refers to UNUSED; DATA is zeros
_CODE = bytearray(b"\xcc" * 0x40 + bytes(0x10))
_CODE[0x00:0x06] = b"\xe8\x0b\x00\x00\x00\xc3"
_CODE[0x10:0x12] = b"\x90\xc3"
_CODE[0x20:0x26] = b"\x85\xc9\x74\x01\x90\xc3"
_PE = fx.build_pe(code=bytes(_CODE))


class _Cfg:
    def mcp_max_items(self):
        return 0


class _Ctx:
    cfg = _Cfg()


def _ask(action: str, **kw) -> dict:
    args = {"target": "", "func": "", "compare_path": "", "reachability": "",
            "max_functions": 0, "max_instructions": 0, "limit": 0,
            "offset": 0, "fields": None, "filter": "", "summary": False,
            "verbosity": "full", **kw}
    out = bin_engine.dispatch(_Ctx(), _an, action, _PE,
                              pe.parse(_PE, layout="file"), 0, **args)
    body = getattr(out, "structured_content", None) or out
    return json.loads(body) if isinstance(body, str) else body


def _data(body: dict) -> dict:
    return body.get("data", body)


def _va(value) -> int:
    return int(value, 0) if isinstance(value, str) else value


def test_funcs_says_how_a_function_was_found():
    body = _ask("funcs")
    rows = {_va(r["va"]): r for r in _data(body)["items"]}
    assert set(rows) == {TEXT, CALLED}
    assert rows[CALLED]["found_by"] == "call"
    assert "found_by" not in rows[TEXT]         # the header names it
    said = json.dumps(body)
    assert "nothing refers to is not listed" in said
    assert '"code_reached"' in said


@pytest.mark.parametrize("action", ["disasm_func", "cfg"])
def test_an_unlisted_address_is_decoded_when_asked_for(action):
    out = _data(_ask(action, func=hex(UNUSED)))
    assert _va(out["start"]) == UNUSED
    assert out["mode"] == "single_function"
    assert "not in the function inventory" in out["note"]


@pytest.mark.parametrize("func", [hex(DATA), "no_such_name"])
def test_what_is_no_code_is_refused(func):
    out = _ask("disasm_func", func=func)
    assert out["ok"] is False
    said = json.dumps(out)
    assert "func_not_found" in said and "code_reached" in said
