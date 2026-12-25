"""Frames between pry and the helper: a 12-byte header, then the payload."""
from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from enum import IntEnum

MAX_PAYLOAD = 16 << 20
MAX_SPANS = 64            # of one READ
MAX_READ = 8 << 20        # bytes of one READ, all spans together

_HEADER = struct.Struct("<IBBHI")     # length, type, 0, 0, id
_READ = struct.Struct("<II")          # call id, count
_SPAN = struct.Struct("<QI")          # address, size
_DATA = struct.Struct("<B3xI")        # status, 0, count
_GOT = struct.Struct("<I")


class FrameType(IntEnum):
    CALL = 1
    RESULT = 2
    READ = 3
    DATA = 4
    CANCEL = 5
    HELLO = 7


@dataclass(frozen=True)
class Frame:
    type: FrameType
    id: int
    payload: bytes


class FrameError(Exception):
    """The other side broke the protocol; the connection is of no more use."""


def encode(type_: FrameType, id_: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise FrameError(f"a payload of {len(payload)} bytes is over the limit")
    return _HEADER.pack(len(payload), type_, 0, 0, id_) + payload


def decode_read(payload: bytes) -> tuple[int, list[tuple[int, int]]]:
    """The call a READ belongs to and its ``(address, size)`` spans."""
    if len(payload) < _READ.size:
        raise FrameError("a READ is cut short")
    call_id, count = _READ.unpack_from(payload)
    if count > MAX_SPANS:
        raise FrameError(f"a READ of {count} spans is over the limit")
    if len(payload) != _READ.size + count * _SPAN.size:
        raise FrameError(f"a READ of {count} spans has {len(payload)} bytes")
    spans = list(_SPAN.iter_unpack(payload[_READ.size:]))
    if sum(size for _, size in spans) > MAX_READ:
        raise FrameError("a READ asks for more bytes than allowed")
    return call_id, spans


def encode_data(status: int, parts: list[bytes]) -> bytes:
    """The payload that answers a READ, one part per span."""
    out = [_DATA.pack(status, len(parts))]
    for part in parts:
        out += (_GOT.pack(len(part)), part)
    return b"".join(out)


async def read_frame(stream: asyncio.StreamReader) -> Frame:
    """The next frame. EOFError when the stream ends, inside a frame or not."""
    try:
        header = await stream.readexactly(_HEADER.size)
        length, kind, zero8, zero16, id_ = _HEADER.unpack(header)
        if length > MAX_PAYLOAD:
            raise FrameError(f"a frame claims {length} bytes")
        if zero8 or zero16:
            raise FrameError("a reserved header field is not zero")
        try:
            type_ = FrameType(kind)
        except ValueError:
            raise FrameError(f"unknown frame type {kind}") from None
        return Frame(type_, id_, await stream.readexactly(length))
    except ConnectionError as exc:
        raise EOFError(str(exc)) from None
