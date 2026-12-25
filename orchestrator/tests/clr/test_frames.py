"""The wire format between pry and the .NET helper (contract C1)."""
from __future__ import annotations

import asyncio
import struct

import pytest

from pry.clr import frames
from pry.clr.frames import Frame, FrameError, FrameType


def _stream(*pieces: bytes, end: bool = True) -> asyncio.StreamReader:
    stream = asyncio.StreamReader()
    for piece in pieces:
        stream.feed_data(piece)
    if end:
        stream.feed_eof()
    return stream


def test_header_layout():
    data = frames.encode(FrameType.CANCEL, 0x01020304, b"abc")
    assert data == bytes.fromhex("03000000 05 00 0000 04030201") + b"abc"


async def test_round_trip_several():
    stream = _stream(frames.encode(FrameType.CALL, 1, b"{}")
                     + frames.encode(FrameType.CANCEL, 1)
                     + frames.encode(FrameType.HELLO, 0, b"x" * 70000))
    assert await frames.read_frame(stream) == Frame(FrameType.CALL, 1, b"{}")
    assert await frames.read_frame(stream) == Frame(FrameType.CANCEL, 1, b"")
    assert await frames.read_frame(stream) == Frame(FrameType.HELLO, 0, b"x" * 70000)
    with pytest.raises(EOFError):
        await frames.read_frame(stream)


async def test_split_at_every_byte():
    stream = _stream(end=False)
    reading = asyncio.create_task(frames.read_frame(stream))
    for byte in frames.encode(FrameType.RESULT, 7, b"payload"):
        assert not reading.done()
        stream.feed_data(bytes([byte]))
        await asyncio.sleep(0)
    assert await reading == Frame(FrameType.RESULT, 7, b"payload")


@pytest.mark.parametrize("cut", [0, 1, 11, 12, 15])
async def test_end_inside_a_frame(cut: int):
    whole = frames.encode(FrameType.RESULT, 7, b"payload")
    with pytest.raises(EOFError):
        await frames.read_frame(_stream(whole[:cut]))


@pytest.mark.parametrize("header", [
    struct.pack("<IBBHI", frames.MAX_PAYLOAD + 1, 2, 0, 0, 1),     # oversized
    struct.pack("<IBBHI", 0xFFFFFFFF, 2, 0, 0, 1),
    struct.pack("<IBBHI", 0, 6, 0, 0, 1),                          # unknown types
    struct.pack("<IBBHI", 0, 0, 0, 0, 1),
    struct.pack("<IBBHI", 0, 2, 1, 0, 1),                          # reserved fields
    struct.pack("<IBBHI", 0, 2, 0, 1, 1),
])
async def test_bad_header(header: bytes):
    with pytest.raises(FrameError):
        await frames.read_frame(_stream(header, end=False))        # without waiting for more


async def test_largest_payload():
    payload = bytes(frames.MAX_PAYLOAD)
    assert (await frames.read_frame(_stream(frames.encode(
        FrameType.RESULT, 1, payload)))).payload == payload
    with pytest.raises(FrameError):
        frames.encode(FrameType.RESULT, 1, payload + b"x")


def _read(call_id: int, spans: list[tuple[int, int]], count: int | None = None) -> bytes:
    return struct.pack("<II", call_id, len(spans) if count is None else count) + b"".join(
        struct.pack("<QI", *span) for span in spans)


def test_decode_read():
    spans = [(0x7FF8_0000_1000, 0x1000), (2**64 - 1, 1), (0, 0)]
    assert frames.decode_read(_read(5, spans)) == (5, spans)
    assert frames.decode_read(_read(5, [])) == (5, [])
    assert len(frames.decode_read(_read(5, [(0, 0x20000)] * 64))[1]) == 64


@pytest.mark.parametrize("payload", [
    b"", b"\0" * 7,
    _read(1, [(0, 1)], count=2),
    _read(1, [(0, 1)] * 2, count=1),
    _read(1, [(0, 1)]) + b"x",
    _read(1, [(0, 1)] * 65),
    _read(1, [], count=0xFFFFFFFF),
    _read(1, [(0, 0x20000)] * 63 + [(0, 0x20001)]),
])
def test_bad_read(payload: bytes):
    with pytest.raises(FrameError):
        frames.decode_read(payload)


def test_encode_data():
    assert frames.encode_data(0, [b"ab", b"", b"c"]) == (
        bytes.fromhex("00 000000 03000000 02000000") + b"ab"
        + bytes.fromhex("00000000 01000000") + b"c")
    assert frames.encode_data(2, []) == bytes.fromhex("02 000000 00000000")
