"""What the NT and segment heap walkers share."""
from __future__ import annotations

import struct
from bisect import bisect_left
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from typing import TypeVar

from .offsets import Layouts
from .reader import Reader

_MAX_NODES = 1 << 16
_T = TypeVar("_T")


class Bad(Exception):
    """A structure does not check out: the heap changed under the read, or it
    is not laid out as this code expects."""


def u16(data: bytes, at: int) -> int:
    return struct.unpack_from("<H", data, at)[0]


def u32(data: bytes, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


def u64(data: bytes, at: int) -> int:
    return struct.unpack_from("<Q", data, at)[0]


@dataclass
class Target:
    """The process being read: its memory, its ntdll's layouts and the keys
    the heap encodes its metadata with."""
    mem: Reader
    layouts: Layouts
    lfh_key: int = 0          # NT heap LFH (RtlpLFHKey)
    heap_key: int = 0         # segment heap (RtlpHpHeapGlobals.HeapKey)
    hp_lfh_key: int = 0       # segment heap LFH (RtlpHpHeapGlobals.LfhKey)
    teb: int = 0              # any thread's, when the way to the heaps is the PEB

    def fields(self, type_name: str) -> dict[str, int]:
        return self.layouts.fields[type_name]

    def size(self, type_name: str) -> int:
        return self.layouts.sizes[type_name]

    async def struct(self, address: int, type_name: str) -> bytes:
        return await self.mem.get(address, self.size(type_name))

    async def u64(self, address: int) -> int:
        return u64(await self.mem.get(address, 8), 0)


async def list_nodes(t: Target, head: int) -> AsyncIterator[int]:
    """The entries of a LIST_ENTRY chain, head excluded."""
    node = await t.u64(head)
    seen: set[int] = set()
    while node != head:
        if node in seen or len(seen) >= _MAX_NODES:
            raise Bad("broken list")
        seen.add(node)
        yield node
        node = await t.u64(node)


class Asked:
    """The addresses a walk is asked about."""

    __slots__ = ("_vas",)

    def __init__(self, vas: list[int]) -> None:
        self._vas = vas                 # in order

    def __iter__(self) -> Iterator[int]:
        return iter(self._vas)

    def __bool__(self) -> bool:
        return bool(self._vas)

    @property
    def top(self) -> int:
        """The highest one; -1 when there is none."""
        return self._vas[-1] if self._vas else -1

    def within(self, lo: int, hi: int) -> Asked:
        return Asked(self._vas[bisect_left(self._vas, lo):bisect_left(self._vas, hi)])

    def without(self, spans: dict[int, int]) -> Asked:
        """Less those in the ``start -> size`` spans."""
        return Asked([va for va in self._vas
                      if not any(at <= va < at + size for at, size in spans.items())])

    def slots(self, start: int, stride: int, count: int) -> dict[int, Asked]:
        """By index of the equal slots at ``start`` they lie in."""
        found: dict[int, list[int]] = {}
        for va in self.within(start, start + count * stride):
            found.setdefault((va - start) // stride, []).append(va)
        return {index: Asked(vas) for index, vas in found.items()}


class Everything(Asked):
    """In place of the addresses: the start of whatever a walk comes to, so
    that it answers once for every block between ``lo`` and ``hi``."""

    __slots__ = ("_lo", "_hi")

    def __init__(self, lo: int, hi: int) -> None:
        self._lo, self._hi = lo, hi

    def __iter__(self) -> Iterator[int]:
        return iter((self._lo,) if self else ())

    def __bool__(self) -> bool:
        return self._lo < self._hi

    @property
    def top(self) -> int:
        return self._hi - 1

    def within(self, lo: int, hi: int) -> Asked:
        return Everything(max(lo, self._lo), min(hi, self._hi))

    def without(self, spans: dict[int, int]) -> Asked:
        return self

    def slots(self, start: int, stride: int, count: int) -> dict[int, Asked]:
        return {i: Everything(start + i * stride, start + (i + 1) * stride)
                for i in range(count)}


@dataclass(frozen=True)
class Check:
    """Bytes an answer rests on and what they said; read again before the
    answer is given."""
    address: int
    size: int
    decode: Callable[[bytes], object]
    seen: object


def checked(address: int, raw: bytes, decode: Callable[[bytes], _T]) -> tuple[Check, _T]:
    seen = decode(raw)
    return Check(address, len(raw), decode, seen), seen


@dataclass
class Answer:
    """What one address is, inside a heap's memory."""
    verdict: str                    # busy | free | heap_internal | in_heap
    via: str = ""                   # backend | lfh | vs | large | virtual
    block: int | None = None
    block_size: int = 0
    user_base: int | None = None
    user_size: int = 0
    checks: tuple[Check, ...] = ()


@dataclass
class Range:
    """Memory a heap owns, and how to look into it: ``parse(target, asked,
    answers)`` adds each address's answer as it gets there, so a walk that
    breaks off keeps what it reached."""
    lo: int
    hi: int
    parse: Callable[[Target, Asked, dict[int, Answer]], Awaitable[None]]
    kind: str                       # segment | virtual | large | heap (its own structures)

    @property
    def segment_base(self) -> int | None:
        return self.lo if self.kind == "segment" else None


@dataclass
class Heap:
    address: int
    type: str = ""                  # nt | segment
    executable: bool = False
    committed: int = 0              # bytes
    ranges: list[Range] = field(default_factory=list)
    problem: str = ""               # why not all of its ranges are known
