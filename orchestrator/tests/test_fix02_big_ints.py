"""Fix plan §2 — 64-bit integers lose precision in responses.

JSON clients parse numbers as IEEE doubles, so any integer past
2**53 - 1 silently loses bits on the wire. The fix is two-layered:

* ``protect_big_ints`` — a universal safety net run by ``finalize``
  (also at verbosity="raw") that hex-stringifies such ints and reports
  a ``summary.big_ints_hexified`` count;
* explicit type-stable sites (§2.3): MSR ``value`` hex + ``value_int``
  mirror, ``decode_buffer`` u64/ptr hex strings, and the address keys
  ``module_base``/``symbol_va``/``return_value``/``stub_va``/
  ``target_va`` in ``HEX_ADDRESS_KEYS``.
"""
from __future__ import annotations

import struct

from pry.mcp._envelope import EnvelopeOpts, finalize
from pry.mcp._hex_addresses import HEX_ADDRESS_KEYS, protect_big_ints
from pry.mcp.conversions import decode_buffer
from pry.mcp.tools.cpu import _format_msr_rows

_JS_SAFE = (1 << 53) - 1


# --------------------------------------------------------------------------- #
# protect_big_ints
# --------------------------------------------------------------------------- #

def test_protect_big_ints_exact_shape() -> None:
    obj = {"a": 2**64 - 1, "b": [1, 2**60], "c": True, "d": -(2**60)}
    out, n = protect_big_ints(obj)
    assert out == {
        "a": "0xffffffffffffffff",
        "b": [1, "0x1000000000000000"],
        "c": True,
        "d": "-0x1000000000000000",
    }
    assert n == 3


def test_protect_big_ints_boundary_and_types() -> None:
    out, n = protect_big_ints({"small": _JS_SAFE, "just_over": _JS_SAFE + 1,
                               "neg_small": -_JS_SAFE,
                               "flag": False, "flt": 1.5, "s": "2"})
    assert out["small"] == _JS_SAFE          # round-trips fine — untouched
    assert out["just_over"] == "0x20000000000000"
    assert out["neg_small"] == -_JS_SAFE
    assert out["flag"] is False              # bool never hexified
    assert out["flt"] == 1.5 and out["s"] == "2"
    assert n == 1


def test_protect_big_ints_walks_nested_tuples() -> None:
    out, n = protect_big_ints({"t": (1, 2**60)})
    assert out["t"] == (1, "0x1000000000000000")
    assert n == 1


# --------------------------------------------------------------------------- #
# finalize
# --------------------------------------------------------------------------- #

def _env_with_big() -> dict:
    return {"ok": True, "kind": "test",
            "data": {"addr": 2**63, "small": 7}}


def test_finalize_hexifies_big_ints_and_counts() -> None:
    env = finalize(_env_with_big())
    assert env["data"]["addr"] == "0x8000000000000000"
    assert env["data"]["small"] == 7
    assert env["summary"]["big_ints_hexified"] == 1
    assert "size_bytes" in env["summary"]


def test_finalize_raw_is_wire_safe_too() -> None:
    env = finalize(_env_with_big(), opts=EnvelopeOpts(verbosity="raw"))
    assert env["data"]["addr"] == "0x8000000000000000"
    assert env["summary"]["big_ints_hexified"] == 1


def test_finalize_no_count_when_nothing_converted() -> None:
    env = finalize({"ok": True, "kind": "test", "data": {"n": 5}})
    assert env["data"]["n"] == 5
    assert "big_ints_hexified" not in env.get("summary", {})


def test_value_int_mirror_stripped_at_normal_kept_at_full() -> None:
    row = {"core": 0, "value": "0x1234", "value_int": 0x1234}
    normal = finalize({"ok": True, "kind": "test", "data": {"rows": [dict(row)]}})
    assert "value_int" not in normal["data"]["rows"][0]
    assert normal["data"]["rows"][0]["value"] == "0x1234"
    full = finalize({"ok": True, "kind": "test", "data": {"rows": [dict(row)]}},
                    opts=EnvelopeOpts(verbosity="full"))
    assert full["data"]["rows"][0]["value_int"] == 0x1234


def test_huge_int_mirror_is_hex_stringified_at_full() -> None:
    """A mirror of a kernel address can't survive a JSON double either —
    wire safety wins over the _int mirror semantics past 2**53."""
    row = {"core": 0, "value": "0xfffff80000000000",
           "value_int": 0xFFFFF80000000000}
    full = finalize({"ok": True, "kind": "test", "data": {"rows": [dict(row)]}},
                    opts=EnvelopeOpts(verbosity="full"))
    assert full["data"]["rows"][0]["value_int"] == "0xfffff80000000000"


# --------------------------------------------------------------------------- #
# type-stable sites (§2.3)
# --------------------------------------------------------------------------- #

def test_decode_buffer_u64_and_ptr_hex_i64_decimal() -> None:
    raw = struct.pack("<QqQ", 2**64 - 1, -5, 0x1000)
    out = decode_buffer(raw, ["u64", "i64", "ptr"])
    assert out["values"] == ["0xffffffffffffffff", -5, "0x1000"]


def test_decode_buffer_all_ffs_u64() -> None:
    assert decode_buffer(b"\xff" * 8, "u64")["values"] == \
        ["0xffffffffffffffff"]


def test_msr_row_value_is_hex_with_int_mirror() -> None:
    rows = _format_msr_rows(0xC0000082, [
        {"core": 0, "value": 0xFFFFF80000000000, "nt_status": 0}])
    assert rows[0]["value"] == "0xfffff80000000000"
    assert rows[0]["value_int"] == 0xFFFFF80000000000
    assert rows[0]["read_ok"] is True


def test_hex_address_keys_cover_the_new_sites() -> None:
    for key in ("module_base", "symbol_va", "return_value", "stub_va",
                "target_va"):
        assert key in HEX_ADDRESS_KEYS, key
    # "value" is generic and deliberately absent — protect_big_ints
    # covers it instead.
    assert "value" not in HEX_ADDRESS_KEYS
