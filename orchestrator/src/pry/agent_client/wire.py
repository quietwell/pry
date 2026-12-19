"""Proto <-> dict wire helpers for the agent client."""

from __future__ import annotations

from typing import Any

from ..generated import pry_pb2 as pb


def status_dict(st: pb.OpStatus) -> dict[str, Any]:
    # typed agent-set ``kind``
    # slug when present. Empty on older agents; callers that
    # want kind=... branching fall through to substring matching
    # (``_map_agent_error_kind`` in the pointer_map/dissect handlers).
    out: dict[str, Any] = {"ok": st.ok, "error": st.error,
                            "errno_code": st.errno_code}
    agent_kind = getattr(st, "kind", "") or ""
    if agent_kind:
        out["agent_kind"] = agent_kind
    return out


def envelope(msg: Any, keys: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": msg.status.ok, "error": msg.status.error}
    for key in keys:
        v = getattr(msg, key)
        if isinstance(v, (int, float, str, bytes, bool)):
            out[key] = v
        elif hasattr(v, "SerializeToString"):
            out[key] = proto_to_dict(v)
    return out


def proto_to_dict(msg: Any) -> dict[str, Any]:
    from google.protobuf.json_format import MessageToDict

    # including_default_value_fields=True: without it, MessageToDict OMITS
    # any proto3 field at its default value, so a DebugEvent whose enum kind
    # is BREAKPOINT_SW (=0) comes back with no `kind` at all. Downstream
    # code then can't tell a bp hit from a random event.
    try:
        d = MessageToDict(msg, preserving_proto_field_name=True,
                          including_default_value_fields=True)
    except TypeError:
        # newer protobuf renamed the flag
        d = MessageToDict(msg, preserving_proto_field_name=True,
                          always_print_fields_with_no_presence=True)
    d.pop("status", None)
    _restore_int64(msg.DESCRIPTOR, d)
    return d


def _is_int64(fd: Any) -> bool:
    return fd.cpp_type in (fd.CPPTYPE_INT64, fd.CPPTYPE_UINT64)


def _to_int(v: Any) -> Any:
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            return v
    return v


def _restore_int64(desc: Any, d: dict[str, Any]) -> None:
    """Undo the proto3 JSON mapping's 64-bit-int-as-string rule in place.

    ``MessageToDict`` renders every int64/uint64/fixed64 as a decimal
    STRING, so addresses arrived as ``"140700255008432"``: the hexify pass
    (ints only) and the compact renderers passed them through unreadable.
    Walk the descriptor so only genuine 64-bit fields convert (a decimal-
    looking text field stays text); recurse through nested messages,
    repeated fields and maps. Wire safety for values past 2**53 is the
    envelope's ``protect_big_ints`` job, not this one's."""
    for fd in desc.fields:
        key = fd.name
        if key not in d:
            continue
        v = d[key]
        if fd.message_type is not None and fd.message_type.GetOptions().map_entry:
            vfd = fd.message_type.fields_by_name.get("value")
            if isinstance(v, dict) and vfd is not None:
                if _is_int64(vfd):
                    for mk in list(v):
                        v[mk] = _to_int(v[mk])
                elif vfd.message_type is not None:
                    for mv in v.values():
                        if isinstance(mv, dict):
                            _restore_int64(vfd.message_type, mv)
            continue
        if fd.message_type is not None:
            if isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        _restore_int64(fd.message_type, item)
            elif isinstance(v, dict):
                _restore_int64(fd.message_type, v)
            continue
        if _is_int64(fd):
            d[key] = [_to_int(x) for x in v] if isinstance(v, list) \
                else _to_int(v)


def _summarize_req(req: Any) -> dict[str, Any]:
    """Compact request preview for the recent-ops ring: pick short scalar
    fields (address, pid, size, path) and skip large blobs (bytes, streams)."""
    if req is None:
        return {}
    out: dict[str, Any] = {"type": type(req).__name__}
    for name in ("pid", "address", "size", "space", "path", "module",
                 "remote_path", "local_path", "kind", "slot", "kernel"):
        if hasattr(req, name):
            v = getattr(req, name)
            if isinstance(v, (bool, int, str)) and (not isinstance(v, str)
                                                    or len(v) <= 200):
                if isinstance(v, int) and name in ("address", "base"):
                    out[name] = hex(v)
                else:
                    out[name] = v
    return out
