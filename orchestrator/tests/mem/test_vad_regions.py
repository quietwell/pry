"""VAD / regions verbs: allocation-protection semantics, mem_type
derivation (incl. old drivers without ext_valid), dict filters that never
silently ignore a key, the QueryRegions verb with a fake client, the compact
renderers and the hex-aware string filter.

Pure Python — hand-written fake client, no server contact.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

_ORCH_DIR = Path(__file__).resolve().parents[2]
if str(_ORCH_DIR) not in sys.path:
    sys.path.insert(0, str(_ORCH_DIR))

from src.pry.mcp._decode_enums import (  # noqa: E402
    attach_decoded_list,
    decode_protect,
    vad_mem_type,
)
from src.pry.mcp._envelope.paging import _filter_rows  # noqa: E402
from src.pry.mcp._envelope.render import (  # noqa: E402
    _text_line_regions,
    _text_line_vad,
)
from src.pry.mcp.tools._runtime.row_filters import (  # noqa: E402
    FilterError,
    _apply_region_filter,
    _apply_vad_filter,
    _vad_summary,
)
from src.pry.mcp.tools.mem import regions as _regions  # noqa: E402
from src.pry.mcp.tools.mem import vad as _vad  # noqa: E402

PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
MEM_COMMIT, MEM_RESERVE, MEM_FREE = 0x1000, 0x2000, 0x10000
MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE = 0x20000, 0x40000, 0x1000000


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class _Cfg:
    def mcp_max_items(self) -> int:
        return 256


class _Ctx:
    cfg = _Cfg()


# ----------------------------------------------------------- fake clients --

NEW_VADS = [  # a driver with ext_valid (wire shape, uint64 as strings)
    {"start": "140695000000000", "end": "140695000040960", "protect": PAGE_EXECUTE_READ,
     "vad_type": 2, "commit_charge": "10", "ext_valid": True,
     "private_memory": False, "raw_protection": 3, "mem_commit": False},
    {"start": 0x10000, "end": 0x20000, "protect": PAGE_READWRITE, "vad_type": 0,
     "commit_charge": 16, "ext_valid": True, "private_memory": True,
     "raw_protection": 4, "mem_commit": True},
    {"start": 0x30000, "end": 0x31000, "protect": PAGE_READWRITE, "vad_type": 0,
     "commit_charge": 1, "ext_valid": True, "private_memory": False,
     "raw_protection": 4, "mem_commit": False},
]
OLD_VADS = [  # older driver: Reserved == 0 -> ext_valid false
    {"start": 0x10000, "end": 0x20000, "protect": 0x08, "vad_type": 0,
     "commit_charge": 16},
]


class _VadClient:
    def __init__(self, rows):
        self._rows = rows

    async def vad_list(self, pid, *, limit=0, offset=0):
        return list(self._rows)


def _as_env(res):
    """Handlers answer a dict envelope (the guard finalizes it) or, on the
    early bad_arg paths, a JSON string — accept both."""
    if isinstance(res, dict):
        return res
    sc = getattr(res, "structured_content", None)
    if isinstance(sc, dict):
        return sc
    return json.loads(res)


def _vad_env(rows, **kw):
    args = dict(pid=1, filter="", summary=False, fields=None, limit=0,
                offset=0, max_results=0, addr=0)
    args.update(kw)
    return _as_env(_run(_vad.handle_vad(_Ctx(), _VadClient(rows), **args)))


# ------------------------------------------------------------ mem_type ----

def test_vad_mem_type_derivation():
    assert vad_mem_type(2, False, True) == "image"
    assert vad_mem_type(2, None, False) == "image"
    assert vad_mem_type(0, True, True) == "private"
    assert vad_mem_type(0, False, True) == "mapped"
    assert vad_mem_type(0, None, False) == "private_or_mapped"
    assert vad_mem_type(5, None, True) == "VadLargePages"


def test_normalize_vad_row_new_driver():
    r = _vad.normalize_vad_row(NEW_VADS[1])
    assert r["alloc_protect"] == PAGE_READWRITE
    assert r["mem_type"] == "private" and r["private"] is True
    assert r["size"] == 0x10000 and r["raw_protection"] == 4
    assert r["mem_commit"] is True
    assert "protect" not in r
    # uint64 strings from proto_to_dict
    r0 = _vad.normalize_vad_row(NEW_VADS[0])
    assert r0["start"] == 140695000000000 and r0["mem_type"] == "image"


def test_normalize_vad_row_old_driver_is_private_or_mapped():
    r = _vad.normalize_vad_row(OLD_VADS[0])
    assert r["mem_type"] == "private_or_mapped"
    assert "private" not in r


# ------------------------------------------------------------ vad verb ----

def test_vad_envelope_new_driver_decoded_and_note():
    env = _vad_env(NEW_VADS)
    items = env["data"]["items"]
    assert items[1]["alloc_protect_decoded"] == "PAGE_READWRITE"
    assert items[0]["vad_type_decoded"] == "VadImageMap"
    assert any("ALLOCATION-time" in n for n in env["data"]["notes"])
    assert not env.get("warnings")


def test_vad_envelope_old_driver_warns_legacy_table():
    env = _vad_env(OLD_VADS)
    assert any("legacy protection table" in w for w in env["warnings"])


def test_vad_summary_counts_by_mem_type():
    rows = [_vad.normalize_vad_row(e) for e in NEW_VADS]
    s = _vad_summary(rows)
    assert s["by_mem_type"] == {"image": 1, "private": 1, "mapped": 1}
    assert s["by_alloc_protect"]["PAGE_READWRITE"] == 2


def test_vad_address_param_returns_containing_vad():
    env = _vad_env(NEW_VADS, addr=0x10500)
    assert [r["start"] for r in env["data"]["items"]] == ["0x10000"]


@pytest.mark.parametrize("flt, expect_starts", [
    ({"address": "0x10500"}, [0x10000]),
    ({"start": 0x2FFFF, "end": 0x30001}, [0x30000]),
    ({"range": [0x10000, 0x30001]}, [0x10000, 0x30000]),
    ({"mem_type": "mapped"}, [0x30000]),
    ({"mem_type": ["image", "private"]}, [140695000000000, 0x10000]),
    ({"vad_type": "image"}, [140695000000000]),
    ({"vad_type": [0]}, [0x10000, 0x30000]),
    ({"alloc_protect": "READWRITE"}, [0x10000, 0x30000]),
    ({"protect": "EXECUTE"}, [140695000000000]),
    ({"min_size": 0x10000}, [0x10000]),
])
def test_apply_vad_filter_keys(flt, expect_starts):
    rows = [_vad.normalize_vad_row(e) for e in NEW_VADS]
    got = sorted(r["start"] for r in _apply_vad_filter(rows, flt))
    assert got == sorted(expect_starts)


def test_vad_private_label_matches_private_or_mapped_rows():
    rows = [_vad.normalize_vad_row(OLD_VADS[0])]
    assert _apply_vad_filter(rows, {"mem_type": "mapped"}) == rows
    assert _apply_vad_filter(rows, {"mem_type": "image"}) == []


def test_vad_unknown_filter_key_is_bad_arg_not_ignored():
    env = _vad_env(NEW_VADS, filter={"addr_range": [0, 1]})
    assert env["ok"] is False
    assert env["error"]["kind"] == "bad_arg"
    assert "addr_range" in json.dumps(env["error"])
    assert "mem_type" in json.dumps(env["error"])  # accepted keys listed


def test_vad_bad_vad_type_label_raises_filter_error():
    rows = [_vad.normalize_vad_row(e) for e in NEW_VADS]
    with pytest.raises(FilterError):
        _apply_vad_filter(rows, {"vad_type": "bogus"})


def test_vad_hex_string_filter_matches_address_fields():
    # the string filter runs while addresses are still ints: a hex needle
    # must match their hex rendering (0x7ff6... style)
    env = _vad_env(NEW_VADS, filter="0x10000")
    starts = [r["start"] for r in env["data"]["items"]]
    assert "0x10000" in starts


# ------------------------------------------------------ hex string filter --

def test_filter_rows_hex_needle_matches_int_fields_only_when_hex():
    rows = [{"start": 0x7FF612340000}, {"start": 0x10000}]
    assert _filter_rows(rows, "0x7ff6") == [rows[0]]
    assert _filter_rows(rows, "0X7FF6") == [rows[0]]
    # non-hex needles keep the old str(row) substring behaviour
    assert _filter_rows([{"name": "abc"}, {"name": "xyz"}], "abc") == [{"name": "abc"}]
    # bools / negatives are not rendered as addresses
    assert _filter_rows([{"flag": True}], "0x1") == []


# -------------------------------------------------------- compact render --

def test_text_line_vad_decoded_names():
    rows = attach_decoded_list(
        [_vad.normalize_vad_row(NEW_VADS[1])], "vad")
    (line,) = _text_line_vad(rows)
    assert "alloc=PAGE_READWRITE" in line
    assert "type=private(VadNone)" in line
    assert "private" in line.split("type=")[1]


def test_text_line_vad_image():
    rows = attach_decoded_list([_vad.normalize_vad_row(NEW_VADS[0])], "vad")
    (line,) = _text_line_vad(rows)
    assert "type=image(VadImageMap)" in line


def test_text_line_regions():
    rows = attach_decoded_list([{
        "base": 0x1000, "end": 0x3000, "protect": PAGE_EXECUTE_READ,
        "allocation_protect": PAGE_READWRITE, "state": MEM_COMMIT,
        "type": MEM_IMAGE, "mem_type": "image", "mapped_file": "\\Device\\x.dll",
    }], "region")
    (line,) = _text_line_regions(rows)
    assert "prot=PAGE_EXECUTE_READ" in line and "alloc=PAGE_READWRITE" in line
    assert "COMMIT" in line and "image" in line and "x.dll" in line


# ------------------------------------------------------------ regions verb --

REGION_ROWS = [
    {"base": "4096", "size": "8192", "allocation_base": "4096",
     "allocation_protect": PAGE_READWRITE, "protect": PAGE_EXECUTE_READ,
     "state": MEM_COMMIT, "type": MEM_PRIVATE},
    {"base": "140695000000000", "size": "4096", "allocation_base": "140695000000000",
     "allocation_protect": 0x80, "protect": PAGE_EXECUTE_READ,
     "state": MEM_COMMIT, "type": MEM_IMAGE, "mapped_file": "\\Device\\HarddiskVolume3\\a.exe"},
    {"base": "262144", "size": "4096", "allocation_base": "262144",
     "allocation_protect": PAGE_READWRITE, "protect": PAGE_READWRITE,
     "state": MEM_COMMIT, "type": MEM_MAPPED},
]


class _RegionClient:
    def __init__(self, rows=REGION_ROWS, source="virtualquery", reason="",
                 exc=None):
        self.rows, self.source, self.reason, self.exc = rows, source, reason, exc
        self.calls = []

    async def query_regions(self, pid, **kw):
        self.calls.append((pid, kw))
        if self.exc:
            raise self.exc
        return {"regions": list(self.rows), "source": self.source,
                "source_reason": self.reason, "total": len(self.rows)}


def _regions_env(client, **kw):
    args = dict(pid=1, addr=0, size=0, filter="", want_names=False,
                summary=False, fields=None, limit=0, offset=0, max_results=0)
    args.update(kw)
    return _as_env(_run(_regions.handle_regions(_Ctx(), client, **args)))


def test_regions_rows_decoded_and_typed():
    env = _regions_env(_RegionClient())
    items = env["data"]["items"]
    assert [r["mem_type"] for r in items] == ["private", "image", "mapped"]
    assert items[0]["protect_decoded"] == "PAGE_EXECUTE_READ"
    assert items[0]["allocation_protect_decoded"] == "PAGE_READWRITE"
    assert items[0]["state_decoded"] == "MEM_COMMIT"
    assert items[1]["type_decoded"] == "MEM_IMAGE"
    assert env["data"]["source"] == "virtualquery"


def test_regions_protect_filter_answers_image_rx_vs_private_rx():
    env = _regions_env(_RegionClient(),
                       filter={"protect": "EXECUTE", "mem_type": "private"})
    items = env["data"]["items"]
    assert len(items) == 1 and items[0]["mem_type"] == "private"


def test_regions_address_window_is_forwarded_and_contained():
    c = _RegionClient()
    env = _regions_env(c, addr=0x1800)
    assert c.calls[0][1]["address"] == 0x1800 and c.calls[0][1]["size"] == 1
    assert env["ok"] is True
    # filter.address alone also becomes a one-byte window
    c2 = _RegionClient()
    _regions_env(c2, filter={"address": "0x1800"})
    assert c2.calls[0][1]["address"] == 0x1800


def test_regions_state_filter_implies_include_flags():
    c = _RegionClient()
    _regions_env(c, filter={"state": "free"})
    assert c.calls[0][1]["include_free"] is True
    c2 = _RegionClient()
    _regions_env(c2, filter={"include_reserve": True})
    assert c2.calls[0][1]["include_reserve"] is True


def test_regions_vad_source_is_flagged_not_pretended():
    rows = [{"base": "4096", "size": "4096", "allocation_protect": PAGE_READWRITE,
             "vad_type": 0, "private_memory": True, "ext_valid": True,
             "state": MEM_COMMIT, "protect": 0, "type": 0}]
    env = _regions_env(_RegionClient(rows, source="vad", reason="OpenProcess gle=5"))
    assert env["data"]["source"] == "vad"
    assert any("NOT live" in w and "gle=5" in w for w in env["warnings"])
    (row,) = env["data"]["items"]
    assert "protect" not in row and "state" not in row
    assert row["mem_type"] == "private"


def test_regions_unknown_filter_key_bad_arg():
    env = _regions_env(_RegionClient(), filter={"bogus": 1})
    assert env["ok"] is False and env["error"]["kind"] == "bad_arg"


def test_regions_old_agent_unimplemented_is_not_supported():
    env = _regions_env(_RegionClient(exc=AttributeError("query_regions")))
    assert env["ok"] is False and env["error"]["kind"] == "not_supported"


def test_regions_pid_required():
    env = _regions_env(_RegionClient(), pid=0)
    assert env["error"]["kind"] == "bad_arg"


def test_regions_summary():
    env = _regions_env(_RegionClient(), summary=True)
    s = env["data"]["summary"]
    assert s["by_mem_type"] == {"private": 1, "image": 1, "mapped": 1}
    assert s["committed_bytes"] == 8192 + 4096 + 4096


def test_apply_region_filter_type_ints_and_state():
    rows = [_regions.normalize_region_row(e, source="virtualquery")
            for e in REGION_ROWS]
    assert len(_apply_region_filter(rows, {"type": "MEM_IMAGE"})) == 1
    assert len(_apply_region_filter(rows, {"type": MEM_MAPPED})) == 1
    assert len(_apply_region_filter(rows, {"state": "committed"})) == 3
    assert _apply_region_filter(rows, {"state": "free"}) == []
    with pytest.raises(FilterError):
        _apply_region_filter(rows, {"nope": 1})
