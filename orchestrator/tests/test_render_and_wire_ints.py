"""Compact renderer, thread decoders, uint64 wire ints, envelope order.

* ``_text_line_kv`` flattens one-level dict columns instead of dropping
  them;
* KWAIT_REASON / KTHREAD_STATE names;
* ``proto_to_dict`` returns 64-bit fields as ints, not decimal strings;
* ``summary`` precedes ``data`` on the wire.
"""
from __future__ import annotations

from pry.agent_client.wire import proto_to_dict
from pry.generated import pry_pb2 as pb
from pry.mcp._decode_enums import (decode_thread_state, decode_wait_reason,
                                   name_thread_row)
from pry.mcp._envelope.build import envelope_ok, finalize
from pry.mcp._envelope.opts import EnvelopeOpts
from pry.mcp._envelope.paging import list_envelope
from pry.mcp._envelope.render import _text_line_kv, _text_line_threads


def test_kv_flattens_one_level_dicts_and_error_sentinels():
    (line,) = _text_line_kv([{
        "tid": 8,
        "com_apartment": {"type": "STA", "flags": ["a", "b"], "teb_rfo_hex": 0},
        "rpc_usage": {"error": "wct_timeout"},
        "deep": {"x": {"y": 1}},
    }])
    assert "tid=8" in line
    assert "com_apartment.type=STA" in line
    assert "com_apartment.flags=a|b" in line
    assert "rpc_usage=!wct_timeout" in line
    assert "deep" not in line                 # deeper nesting still dropped


def test_thread_line_names_state_and_wait():
    row = name_thread_row({"tid": 1, "pid": 2, "state": 5, "wait_reason": 37,
                           "base_priority": 8, "start_va": 0x7FF0,
                           "in_module": True, "module": "ntdll.dll",
                           "context_regs": {"rip": 1}})
    (line,) = _text_line_threads([row])
    assert "state=Waiting" in line
    assert "wait=WrAlertByThreadId(37)" in line
    assert "prio=8" in line and "[ntdll.dll]" in line
    assert "context_regs" not in line


def test_decoders_fall_back_to_the_number():
    assert decode_wait_reason(6) == "UserRequest"
    assert decode_wait_reason(99) == "99"
    assert decode_thread_state(2) == "Running"


def test_proto_to_dict_keeps_uint64_as_int():
    d = proto_to_dict(pb.IatEntry(dll="a.dll", name="f",
                                  iat_slot=0x7FF754B83C90,
                                  resolved=0x7FFEBABC0000))
    assert d["iat_slot"] == 0x7FF754B83C90
    assert isinstance(d["resolved"], int)
    assert d["dll"] == "a.dll"                 # strings untouched


def test_proto_to_dict_nested_and_repeated():
    msg = pb.VadResponse(entries=[pb.VadEntry(start=0x1000, end=0x2000)])
    d = proto_to_dict(msg)
    assert d["entries"][0]["start"] == 0x1000
    assert isinstance(d["entries"][0]["end"], int)


def test_summary_precedes_data():
    env = list_envelope([{"i": n} for n in range(100)], tool="t",
                        action="a", limit=10)
    keys = list(env)
    assert keys.index("summary") < keys.index("data")
    assert env["summary"]["item_total"] == 100
    assert env["summary"]["next_cursor"] == "offset:10"


def test_finalize_reseats_a_late_summary():
    env = envelope_ok({"x": 1}, kind="k", tool="t", action="a")
    assert "summary" not in env
    finalize(env, opts=EnvelopeOpts())
    keys = list(env)
    assert keys.index("summary") < keys.index("data")


def test_kv_hex_suffix_columns_render_as_hex():
    (line,) = _text_line_kv([{"com": {"type": "STA", "teb_rfo_hex": 0x137E0C0}}])
    assert "com.teb_rfo_hex=0x137e0c0" in line
