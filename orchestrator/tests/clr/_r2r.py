"""Which method each piece of code in a ReadyToRun image belongs to, from the tables of the
image itself (docs/design/coreclr/botr/readytorun-format.md of dotnet/runtime).

It is the judge over ``method_at``: it asks neither the runtime, nor Microsoft's debugging
DLL, nor any code of the helper.
"""
from __future__ import annotations

import bisect
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

RUNTIME_FUNCTIONS, METHOD_ENTRIES, INSTANCE_ENTRIES, HOT_COLD_MAP = 102, 103, 109, 120
_UPDATE_CONTEXT, _OWNER_TYPE, _MEMBER_REF, _ARGUMENTS = 0x80, 0x40, 0x10, 0x04


def has_code(memory: bytes) -> bool:
    """Whether an image as it is mapped has more than IL."""
    return memory[_native_header(memory):][:4] == b"RTR\0"


def _native_header(memory: bytes) -> int:
    pe = struct.unpack_from("<I", memory, 0x3C)[0]
    is_64 = struct.unpack_from("<H", memory, pe + 24)[0] == 0x20B
    cor = struct.unpack_from("<I", memory, pe + 24 + (112 if is_64 else 96) + 14 * 8)[0]
    return struct.unpack_from("<I", memory, cor + 64)[0]


@dataclass(frozen=True)
class Function:
    """The code of one method: its main part, and the funclets and cold parts behind it."""
    first: int                      # index into the table of functions
    rid: int                        # 0x06000000 | rid is the token of the method
    is_instance: bool               # of a generic type or method, for certain arguments


@dataclass
class Image:
    """``memory``: the image as it is mapped, from its base on."""
    memory: bytes
    sections: dict[int, tuple[int, int]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        assert has_code(self.memory)
        header = _native_header(self.memory)
        count = struct.unpack_from("<I", self.memory, header + 12)[0]
        for kind, start, size in struct.iter_unpack(
                "<III", self.memory[header + 16:header + 16 + 12 * count]):
            self.sections[kind] = (start, size)
        pe = struct.unpack_from("<I", self.memory, 0x3C)[0]
        self.is_64 = struct.unpack_from("<H", self.memory, pe + 24)[0] == 0x20B
        start, size = self.sections[RUNTIME_FUNCTIONS]
        rows = list(struct.iter_unpack("<III" if self.is_64 else "<II",
                                       self.memory[start:start + size]))
        while rows and rows[-1][0] in (0, 0xFFFFFFFF):
            rows.pop()              # the table ends with a guard
        self.begins = [row[0] for row in rows]
        # x64 has the end in the table; on x86 the unwind data starts with the length
        self.ends = [row[1] if self.is_64 else row[0] + struct.unpack_from(
            "<I", self.memory, row[1])[0] for row in rows]
        self.methods = {f.first: f for f in (*self._plain(), *self._instances())}
        self._firsts = sorted(self.methods)
        self.cold = self._cold()

    def at(self, rva: int) -> int | None:
        """The function (its index) that has this byte; None between two of them."""
        index = bisect.bisect_right(self.begins, rva) - 1
        return index if index >= 0 and rva < self.ends[index] else None

    def owner(self, index: int) -> Function | None:
        """The method of a function: a funclet follows the main part of its method."""
        index = self.cold.get(index, index)
        found = bisect.bisect_right(self._firsts, index) - 1
        return self.methods[self._firsts[found]] if found >= 0 else None

    def _cold(self) -> dict[int, int]:
        """Of each function in a cold part, the first function of its method."""
        start, size = self.sections.get(HOT_COLD_MAP, (0, 0))
        pairs = list(struct.iter_unpack("<II", self.memory[start:start + size // 8 * 8]))
        out = {}
        for i, (cold, hot) in enumerate(pairs):
            end = pairs[i + 1][0] if i + 1 < len(pairs) else len(self.begins)
            out.update(dict.fromkeys(range(cold, end), hot))
        return out

    # ------------------------------------------------ the native format ----

    def _unsigned(self, at: int) -> tuple[int, int]:
        b = self.memory[at]
        for size in range(4):
            if not b >> size & 1:
                raw = int.from_bytes(self.memory[at:at + size + 1], "little")
                return raw >> (size + 1), at + size + 1
        return struct.unpack_from("<I", self.memory, at + 1)[0], at + 5

    def _signed(self, at: int) -> tuple[int, int]:
        value, end = self._unsigned(at)
        bits = min(end - at, 5) * 7 if end - at < 5 else 32
        return value - (1 << bits) if value >> (bits - 1) & 1 else value, end

    def _function(self, at: int) -> int:
        entry, _ = self._unsigned(at)
        return entry >> 2 if entry & 1 else entry >> 1

    def _plain(self) -> Iterator[Function]:
        """MethodDefEntryPoints: a NativeArray, indexed by the row of the method."""
        if METHOD_ENTRIES not in self.sections:
            return
        head, base = self._unsigned(self.sections[METHOD_ENTRIES][0])
        width = 1 << (head & 3)
        for row in range(head >> 2):
            slot = base + row // 16 * width
            at: int | None = base + int.from_bytes(self.memory[slot:slot + width], "little")
            bit = 8
            while bit and at is not None:
                value, after = self._unsigned(at)
                if row & bit:
                    at = at + (value >> 2) if value & 2 else None
                elif value & 1:
                    at = after
                else:
                    at = None
                # a leaf that stands for only one of the rows below it
                if at is None and value & 3 == 0 and value >> 2 == row & 15:
                    at = after
                    break
                bit >>= 1
            if at is not None:
                yield Function(self._function(at), row + 1, False)

    def _instances(self) -> Iterator[Function]:
        """InstanceEntryPoints: a NativeHashtable of signatures, each with its function."""
        if INSTANCE_ENTRIES not in self.sections:
            return
        start = self.sections[INSTANCE_ENTRIES][0]
        head = self.memory[start]
        base, width = start + 1, 1 << (head & 3)

        def bucket(index: int) -> int:
            at = base + index * width
            return base + int.from_bytes(self.memory[at:at + width], "little")

        for index in range(1 << (head >> 2)):
            at, end = bucket(index), bucket(index + 1)
            while at < end:
                delta, after = self._signed(at + 1)
                yield self._instance(at + 1 + delta)
                at = after

    def _instance(self, at: int) -> Function:
        flags, at = self._packed(at)
        if flags & _OWNER_TYPE:
            at = self._skip(at)
        assert not flags & (_MEMBER_REF | _UPDATE_CONTEXT), "a method of another image"
        rid, at = self._packed(at)
        if flags & _ARGUMENTS:
            count, at = self._packed(at)
            for _ in range(count):
                at = self._skip(at)
        return Function(self._function(at), rid, True)

    # ------------------------------------------------ signatures (ECMA-335, II.23.2) ----

    def _packed(self, at: int) -> tuple[int, int]:
        b = self.memory[at]
        if not b & 0x80:
            return b, at + 1
        if not b & 0x40:
            return (b & 0x3F) << 8 | self.memory[at + 1], at + 2
        return int.from_bytes(self.memory[at:at + 4], "big") & 0x1FFFFFFF, at + 4

    def _skip(self, at: int) -> int:
        """The end of the type that starts here."""
        code = self.memory[at]
        at += 1
        if code in (0x0F, 0x10, 0x1D, 0x45, 0x3D):      # a pointer, by reference, [], pinned
            return self._skip(at)
        if code in (0x11, 0x12, 0x13, 0x1E):            # a type by its token; !n; !!n
            return self._packed(at)[1]
        if code == 0x3F:                                # a type of another module
            return self._skip(self._packed(at)[1])
        if code == 0x15:                                # generic<...>
            count, at = self._packed(self._skip(at))
            for _ in range(count):
                at = self._skip(at)
            return at
        if code == 0x14:                                # an array with a rank, sizes, bounds
            _, at = self._packed(self._skip(at))
            for _ in range(2):
                count, at = self._packed(at)
                for _ in range(count):
                    _, at = self._packed(at)
            return at
        assert code <= 0x0E or code in (0x16, 0x18, 0x19, 0x1C, 0x3E), hex(code)
        return at
