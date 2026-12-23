"""Fill the engine's instruction table without building ``CsInsn`` objects.

Capstone's C decoder is cheap; a ``CsInsn`` with its copies of the detail and
operand structs is not, and a full-image analysis needs hundreds of thousands
of instructions. The reader here takes the fields straight out of the
``cs_insn`` array with ``struct``, at the offsets capstone's own ctypes
classes declare, and hands identical instruction bytes the same text,
operands and groups.

That leans on the binding's internals, so :func:`open_reader` compares it
with the ordinary ``CsInsn`` path once per process and uses the ordinary path
when the two disagree.

A reader is called as ``reader(data, addr, count, table)``: it adds up to
*count* instructions of *data*, loaded at *addr*, to *table* (address ->
:class:`~.engine.Insn`) and stops before an address the table already holds.
"""

from __future__ import annotations

import ctypes
import logging
import struct
from typing import Callable

from .engine import IMM, MEM, REG, Insn, _Decoder

log = logging.getLogger("pry.analysis.csfast")

Reader = Callable[[bytes, int, int, "dict[int, Insn]"], None]

_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")
_I32 = struct.Struct("<i")
_I64 = struct.Struct("<q")
_PTR = _U64 if ctypes.sizeof(ctypes.c_void_p) == 8 else _U32

_fast_ok: bool | None = None            # None until the self-test has run

# Register, immediate, both memory forms, a prefix, groups, implicit and
# memory writes, and repeated bytes (one of them relative) so that sharing is
# compared too.
_PROBE = bytes.fromhex(
    "488b0d11223344" "488b84cbf0ffffff" "4883c0ff" "65488b042530000000"
    "e811000000" "e811000000" "488b0d11223344" "f0480fb10a" "f7e1"
    "48890424" "0f05" "c3")


class _FastReader:
    def __init__(self, dec: _Decoder) -> None:
        cs = dec._cs
        self._cs = cs
        self._eng = dec._eng
        self._addr_mask = dec.addr_mask
        insn, detail = cs._cs_insn, cs._cs_detail
        x86, op, mem = cs.x86.CsX86, cs.x86.X86Op, cs.x86.X86OpMem
        self._insn_size = ctypes.sizeof(insn)
        self._at_address = insn.address.offset
        self._at_size = insn.size.offset
        self._at_bytes = insn.bytes.offset
        self._at_mnemonic = insn.mnemonic.offset
        self._at_op_str = insn.op_str.offset
        self._at_detail = insn.detail.offset
        self._at_groups = detail.groups.offset
        self._at_group_count = detail.groups_count.offset
        self._at_written = detail.regs_write.offset
        self._at_written_count = detail.regs_write_count.offset
        self._at_op_count = detail.arch.offset + x86.op_count.offset
        self._at_operands = detail.arch.offset + x86.operands.offset
        self._op_size = ctypes.sizeof(op)
        self._at_type = op.type.offset
        self._at_value = op.value.offset
        self._at_access = op.access.offset
        self._at_base = mem.base.offset
        self._at_index = mem.index.offset
        self._at_scale = mem.scale.offset
        self._at_disp = mem.disp.offset
        # Only as far as the last x86 operand: the rest of the union is unused.
        self._detail_size = self._at_operands + x86.operands.size
        self._templates: dict[bytes, tuple] = {}
        self._mnemonics: dict[bytes, str] = {}
        self._registers: dict[int, str | None] = {}
        self._groups: dict[bytes, frozenset] = {}
        self._writes: dict[tuple, tuple] = {}

    def __call__(self, data: bytes, addr: int, count: int,
                 table: dict[int, Insn]) -> None:
        if type(data) is not bytes:      # a live read arrives as a bytearray
            data = bytes(data)
        cs = self._cs
        array = ctypes.POINTER(cs._cs_insn)()
        found = cs._cs.cs_disasm(self._eng.csh, data, len(data), addr, count,
                                 ctypes.byref(array))
        if not found:
            status = cs._cs.cs_errno(self._eng.csh)
            if status != cs.CS_ERR_OK:
                raise cs.CsError(status)
            return
        try:
            size_of = self._insn_size
            raw = ctypes.string_at(array, size_of * found)
            at_address, at_size = self._at_address, self._at_size
            at_bytes = self._at_bytes
            templates = self._templates
            for base in range(0, size_of * found, size_of):
                address = _U64.unpack_from(raw, base + at_address)[0]
                if address in table:
                    break
                size = _U16.unpack_from(raw, base + at_size)[0]
                key = raw[base + at_bytes:base + at_bytes + size]
                parts = templates.get(key)
                if parts is None:
                    parts = self._parse(raw, base)
                    # A relative branch prints its target, so its text and
                    # operand depend on where it sits.
                    if "branch_relative" not in parts[3]:
                        templates[key] = parts
                table[address] = Insn(address, size, *parts)
        finally:
            cs._cs.cs_free(array, found)

    def _parse(self, raw: bytes, base: int) -> tuple:
        """(mnemonic, op_str, operands, groups, registers written) of the
        instruction at *base*."""
        start = base + self._at_mnemonic
        word = raw[start:raw.find(b"\0", start)]
        mnemonic = self._mnemonics.get(word)
        if mnemonic is None:
            mnemonic = self._mnemonics[word] = word.decode("ascii")
        start = base + self._at_op_str
        op_str = raw[start:raw.find(b"\0", start)].decode("ascii")
        det = ctypes.string_at(
            _PTR.unpack_from(raw, base + self._at_detail)[0],
            self._detail_size)

        x86 = self._cs.x86
        ops = []
        written = [self._register(_U16.unpack_from(
            det, self._at_written + 2 * n)[0])
            for n in range(det[self._at_written_count])]
        for n in range(det[self._at_op_count]):
            at = self._at_operands + n * self._op_size
            kind = _U32.unpack_from(det, at + self._at_type)[0]
            value = at + self._at_value
            stored = det[at + self._at_access] & self._cs.CS_AC_WRITE
            if stored and kind == x86.X86_OP_MEM:
                written.append("mem")
            elif stored and kind == x86.X86_OP_REG:
                written.append(self._register(
                    _U32.unpack_from(det, value)[0]))
            if kind == x86.X86_OP_REG:
                ops.append({"kind": REG, "reg": self._register(
                    _U32.unpack_from(det, value)[0])})
            elif kind == x86.X86_OP_IMM:
                ops.append({"kind": IMM,
                            "imm": _I64.unpack_from(det, value)[0]})
            elif kind == x86.X86_OP_MEM:
                ops.append({
                    "kind": MEM,
                    "base": self._register(_U32.unpack_from(
                        det, value + self._at_base)[0]) or None,
                    "index": self._register(_U32.unpack_from(
                        det, value + self._at_index)[0]) or None,
                    "scale": _I32.unpack_from(det, value + self._at_scale)[0],
                    "disp": _I64.unpack_from(det, value + self._at_disp)[0],
                })

        at = self._at_groups
        ids = det[at:at + det[self._at_group_count]]
        groups = self._groups.get(ids)
        if groups is None:
            groups = self._groups[ids] = frozenset(
                self._eng.group_name(g) for g in ids)
        if "branch_relative" in groups:
            for o in ops:
                if o["kind"] == IMM:
                    o["imm"] &= self._addr_mask
        writes = tuple(written)
        return (mnemonic, op_str, tuple(ops), groups,
                self._writes.setdefault(writes, writes))

    def _register(self, number: int) -> str | None:
        try:
            return self._registers[number]
        except KeyError:
            name = self._registers[number] = self._eng.reg_name(number)
            return name


def _capstone_reader(dec: _Decoder) -> Reader:
    """The same table filled through ``CsInsn``: slower, no layout knowledge."""
    def read(data: bytes, addr: int, count: int,
             table: dict[int, Insn]) -> None:
        for ins in dec.decode(data, addr, count):
            if ins.addr in table:
                break
            ins.ops = tuple(ins.ops)
            ins.groups = frozenset(ins.groups)
            table[ins.addr] = ins
    return read


def _self_test() -> bool:
    dec = _Decoder(64)
    want: dict[int, Insn] = {}
    got: dict[int, Insn] = {}
    _capstone_reader(dec)(_PROBE, 0x140001000, 32, want)
    try:
        _FastReader(dec)(_PROBE, 0x140001000, 32, got)
    except Exception:           # a binding whose structs are not these
        log.debug("struct reader raised", exc_info=True)
        return False
    return got == want


def open_reader(dec: _Decoder) -> Reader:
    """A reader for *dec*'s engine. It caches by instruction bytes, so use one
    per analysis and drop it afterwards."""
    global _fast_ok
    if _fast_ok is None:
        _fast_ok = _self_test()
        if not _fast_ok:
            log.warning("capstone struct reader failed its self-test; "
                        "analysis uses CsInsn objects and is several times "
                        "slower")
    return _FastReader(dec) if _fast_ok else _capstone_reader(dec)
