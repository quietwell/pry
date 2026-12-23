"""Where functions start: the evidence besides the calls the engine walks.

From the strongest on: what the file names (:func:`named`), jumps that cannot
stay inside their function, the funclets of x86 C++ exception tables, and
code whose address is taken (:class:`Finder`). The __try scope tables of x86
name no functions: their code belongs to the function that pushes them
(:func:`scope_code`).
"""

from __future__ import annotations

import struct
from bisect import bisect_left, bisect_right
from typing import Iterable, Iterator

from .engine import (_CALLS, _JCC, _JMPS, IMM, Block, Engine, Function,
                     ImageView, Insn)
from .jumptables import MAX_CASES

# no compiler writes tables this long: a higher count is not one
MAX_STATES, MAX_TRIES, MAX_CATCHES, MAX_SCOPES = 4096, 256, 64, 256
_FUNCINFO_MAGIC = {0x19930520, 0x19930521, 0x19930522}

_PADDING = (b"\xcc", b"\x90")
_SHORT_BRANCHES = {bytes([op]) for op in (0xEB, *range(0x70, 0x80))}
_ENDS = _CALLS | _JMPS | _JCC | {"ret", "retn", "bnd ret"}
# what compiled code does not hold, data read as code soon does
_ODD = frozenset("""
    aaa aad aam aas arpl bound clc cli cmc daa das enter fnop hlt in insb insd
    insw int int1 int3 into iret iretd jecxz lahf lcall lds les ljmp loop
    loope loopne outsb outsd outsw out popal pushal rdpmc retf sahf salc stc
    std sti sysenter sysexit sysret ud0 ud1 ud2 wait xlatb""".split())


def named(view: ImageView,
          seeds: Iterable[int]) -> Iterator[tuple[int, str]]:
    """(address, origin) of what the file and the caller name as functions,
    the strongest evidence first."""
    img = view.img
    for va in view.pdata_starts:
        yield va, "pdata"
    if img is not None and img.entry_rva:
        yield view.base_va + img.entry_rva, "entry"
    # exported data can lie between the code: a word the loader patches is an
    # address, and no function starts with zeros
    patched = {view.base_va + rva for rva in img.relocations()} \
        if img is not None else ()
    for va in view.names:
        if va not in patched and view.read(va, 2) != b"\0\0":
            yield va, "export"
    if img is not None:
        base = view.stored_base
        for origin, rvas in (("tls", img.tls_callbacks(base)),
                             ("guard", img.guard_functions(base)),
                             ("seh", img.safe_seh_handlers(base))):
            for rva in rvas:
                yield view.base_va + rva, origin
    for va in seeds:
        yield va, "seed"


def covered(functions: dict[int, Function]) -> list[tuple[int, int]]:
    """The address ranges the blocks of *functions* take up, merged."""
    out: list[tuple[int, int]] = []
    for start, end in sorted((b.start, b.end) for f in functions.values()
                             for b in f.blocks.values()):
        if out and start <= out[-1][1]:
            out[-1] = out[-1][0], max(out[-1][1], end)
        else:
            out.append((start, end))
    return out


def _dwords(view: ImageView, va: int, count: int) -> tuple[int, ...]:
    """Up to *count* dwords at *va*, fewer where the image ends."""
    raw = view.read(va, 4 * count)
    return struct.unpack(f"<{len(raw) // 4}I", raw[:len(raw) & ~3])


def scope_code(view: ImageView, table: int) -> list[int]:
    """The filters and handlers in the x86 __try scope table at *table*, none
    when there is no such table."""
    head = _dwords(view, table, 4)
    if len(head) < 4:
        return []
    top = 0xFFFFFFFF
    # _except_handler4 puts the cookie offsets in front and counts the levels
    # from -2, _except_handler3 from -1
    if head[0] >= 0xFFFF0000 <= head[2] and head[1] < 0x10000 > head[3]:
        table, top = table + 16, 0xFFFFFFFE
    out: list[int] = []
    for n in range(MAX_SCOPES):
        entry = _dwords(view, table + 12 * n, 3)
        if len(entry) < 3 or not (entry[0] == top or entry[0] < n):
            break
        code = [view.pointer(v) for v in entry[1:] if v]
        if not entry[2] or not all(map(view.is_exec, code)):
            break
        out += code
    return out


def _first_jumps(fn: Function) -> set[int]:
    """The jumps *fn* gets to from its start before any other jump."""
    out: set[int] = set()
    seen: set[int] = set()
    work = [fn.start]
    while work:
        b = fn.blocks.get(work.pop())
        if b is None or b.start in seen or not b.insns:
            continue
        seen.add(b.start)
        if b.insns[-1].mnemonic in _JMPS:
            out.add(b.insns[-1].addr)
        else:
            work.extend(d for d, kind in b.edges
                        if kind in ("jump", "fallthrough"))
    return out


def _unframed(block: Block) -> bool:
    """The jump ending *block* comes right after its frame is taken down."""
    if len(block.insns) < 2:
        return False
    before = block.insns[-2]
    return before.mnemonic == "leave" \
        or before.mnemonic == "pop" and before.op_str == "ebp"


def _funclets(view: ImageView, table: int) -> Iterator[tuple[int, str]]:
    """(address, origin) of what the x86 C++ FuncInfo at *table* runs."""
    head = _dwords(view, table, 5)
    if len(head) < 5:
        return
    _magic, states, unwind_map, tries, try_map = head
    if states > MAX_STATES or tries > MAX_TRIES:
        return
    for n in range(states):
        entry = _dwords(view, view.pointer(unwind_map) + 8 * n, 2)
        if len(entry) < 2:
            break
        if entry[1]:
            yield view.pointer(entry[1]), "unwind"
    for n in range(tries):
        block = _dwords(view, view.pointer(try_map) + 20 * n, 5)
        if len(block) < 5:
            break
        for m in range(min(block[3], MAX_CATCHES)):
            handler = _dwords(view, view.pointer(block[4]) + 16 * m, 4)
            if len(handler) < 4:
                break
            if handler[3]:
                yield view.pointer(handler[3]), "catch"


class Finder:
    """What the recovered code and the image's data lead to, past the calls."""

    def __init__(self, engine: Engine) -> None:
        self.engine, self.view = engine, engine.view
        self.width = engine.bits // 8
        img = self.view.img
        self.guard = bool(img and img.guard_functions(self.view.stored_base))
        self.section_starts = {self.view.base_va + s.va for s in img.sections} \
            if img else {self.view.base_va}
        # the words the loader patches
        self.slots = {self.view.base_va + rva for rva in img.relocations()} \
            if img else set()
        self.data: set[int] = set()     # code that a data section points to
        self.code: set[int] = set()     # code that an instruction names
        self.in_text: dict[int, list[int]] = {}     # code -> pointers in .text
        self.parts: set[int] = set()    # inside a function, whoever names it
        self.returned: dict[int, int] = {}      # code -> who returns it
        self.funcinfo: set[int] = set()
        self._tables_read: set[int] = set()
        self._seen = 0                  # recovered functions looked at
        # direct jumps to a target that may turn out to be a function
        self._jumps: list[tuple[Function, Block, int]] = []
        for at in self.slots or self._data_words():
            va = self._pointer(at)
            if va is None:
                continue
            self._note_funcinfo(va)
            if engine.bits == 32 and self.view.is_exec(at):
                # a scope table the code pushes: its function may come later
                self.parts.update(scope_code(self.view, va))
            if self.view.is_exec(va):
                if self.view.is_exec(at):
                    self.in_text.setdefault(va, []).append(at)
                else:
                    self.data.add(va)

    def _data_words(self) -> Iterator[int]:
        """The aligned words of the sections that do not execute."""
        img = self.view.img
        if img is None:
            return
        left = len(img.data)        # sections may claim the same bytes
        for s in img.sections:
            if not s.exec:
                size = min(s.raw_size, left)
                left -= size
                at = self.view.base_va + s.va
                yield from range(at, at + size - self.width + 1, self.width)

    def _pointer(self, at: int) -> int | None:
        raw = self.view.read(at, self.width)
        if len(raw) < self.width:
            return None
        return self.view.pointer(int.from_bytes(raw, "little"))

    def _note_funcinfo(self, va: int) -> None:
        if self.engine.bits == 32 and not va & 3:
            head = _dwords(self.view, va, 1)
            if head and head[0] & 0x1FFFFFFF in _FUNCINFO_MAGIC:
                self.funcinfo.add(va)

    # -- what recovered code says ---------------------------------------------

    def _read_new(self) -> None:
        """Look at the functions recovered since the last call."""
        recovered = self.engine._recovered
        family, x64 = self.view.family_of, self.engine.bits == 64
        for fn in recovered[self._seen:]:
            for b in fn.blocks.values():
                if b.insns and b.insns[-1].mnemonic in _JMPS:
                    target = b.insns[-1].imm()
                    # inside a .pdata range, whose start is known, is a part
                    # of that function
                    if target is not None and target != b.end \
                            and self.view.is_exec(target) \
                            and family(target) is None:
                        self._jumps.append((fn, b, target))
                for ins in b.insns:
                    if x64 and ins.mnemonic != "lea":
                        continue
                    va = self._named_by(ins)
                    if va is None:
                        continue
                    self._note_funcinfo(va)
                    if not self.view.is_exec(va):
                        continue
                    self.code.add(va)
                    if ins.op_str.startswith("eax,") \
                            and b.insns[-1].mnemonic == "ret":
                        self.returned[va] = fn.start
        self._seen = len(recovered)

    def _named_by(self, ins: Insn) -> int | None:
        """The address an instruction takes: an x86 immediate, what an x64
        rip-relative lea loads."""
        if self.engine.bits == 64:
            if ins.mnemonic == "lea":
                mem = ins.ops[1]
                if mem["base"] == "rip" and not mem["index"]:
                    return ins.end + mem["disp"]
            return None
        if ins.mnemonic in _ENDS:
            return None
        for op in ins.ops:
            if op["kind"] == IMM:
                # an image with relocations has one on each address: without,
                # it is a number
                if self.slots and ins.end - 4 not in self.slots:
                    return None
                return self.view.pointer(op["imm"] & self.engine._mask)
        return None

    # -- the evidence ---------------------------------------------------------

    def tails(self) -> list[tuple[int, str]]:
        """The targets of the direct jumps that must leave their function, the
        surest kind first: while a function still runs on into another one,
        that one's jumps look like its own."""
        self._read_new()
        starts, functions = self.engine._starts, self.engine.result.functions
        known = sorted(starts)
        stubs: list[tuple[int, str]] = []
        exits: list[tuple[int, str]] = []
        others: list[tuple[int, str]] = []
        self._jumps = [(fn, b, target) for fn, b, target in self._jumps
                       if target not in starts and functions[fn.start] is fn]
        for fn, b, target in self._jumps:
            jump = b.insns[-1]
            site = jump.addr
            if site == fn.start:
                kind = stubs
            elif self.view.family_of(site) is not None or _unframed(b) \
                    or fn.origin == "unwind" and site in _first_jumps(fn):
                kind = exits        # (family: x64, out of its unwind data)
            elif self._apart(fn, target, known):
                kind = others
            else:
                continue
            if not self._part_of(fn, jump, target):
                kind.append((target, "tail"))
        return stubs or exits or others

    def _apart(self, fn: Function, target: int, known: list[int]) -> bool:
        """*target* is laid out as a function of its own, not as a cold part of
        *fn*: aligned after an end, and another function lies between the two,
        or it lies before *fn*."""
        if target & 15 or self.view.read(target - 1, 1) \
                not in (*_PADDING, b"\xc3"):
            return False
        if target < fn.start:
            return True
        # fn's own __finally blocks and catch funclets lie inside it
        return any(known[i] not in fn.calls
                   and self.engine._starts[known[i]] != "catch"
                   for i in range(bisect_right(known, fn.start),
                                  bisect_left(known, target)))

    def _part_of(self, fn: Function, jump: Insn, va: int) -> bool:
        """The code at *va*, which *jump* leads to, belongs to *fn*: it goes
        straight back into it (a cold chunk, the condition of a loop), or on
        to jump through a table (a switch moved out of line: the bounds check
        is before *jump*)."""
        family = self.view.family_of
        site = jump.addr
        own = family(site)
        # a loop entered at its condition: a short jump over the body
        last = va - 1 if jump.size == 2 else site
        indexed = False
        for n, ins in enumerate(self.engine._insns_from(va)):
            m = ins.mnemonic
            if m in _JMPS or m in _JCC:
                back = ins.imm()
                if back is None:
                    return indexed and ins.ops[0]["kind"] == "reg"
                if own is None and fn.start < back <= last or own is not None \
                        and family(back) == own and back != fn.start:
                    return True
                if m in _JMPS:
                    break
            elif m in _ENDS and m not in _CALLS or n >= 16:
                break
            mem = ins.mem()
            indexed = indexed or bool(
                mem and mem["index"] and mem["scale"] == 4)
        return False

    def tables(self) -> list[tuple[int, str]]:
        """The funclets of the C++ FuncInfo tables that code and data name."""
        self._read_new()
        new = self.funcinfo - self._tables_read
        self._tables_read |= new
        return [found for table in sorted(new)
                for found in _funclets(self.view, table)]

    def pointers(self) -> Iterator[int]:
        """Code that is not called but has its address taken, lowest first, one
        at a time: the blocks of one rule out the next."""
        self._read_new()
        # A guard table lists every address-taken function, so beyond it only
        # data is believed, and only after padding.
        strong = self.data if self.guard else self.data | self.code
        weak = {} if self.guard else self.in_text
        entries = self._table_entries()
        inside = self.engine._covered
        for va in sorted((strong | weak.keys()) - self.engine._starts.keys()):
            self._read_new()
            # part of a function, or (a word the loader patches) a table
            if va in self.parts or va in entries or va in self.slots \
                    or inside(va) or self.view.family_of(va) is not None:
                continue
            # what a catch funclet returns is where its parent goes on
            if self.engine._starts.get(self.returned.get(va, -1)) == "catch":
                continue
            in_data = va in strong and self._follows_code(va, self.guard)
            in_code = not all(map(inside, weak.get(va, ()))) \
                and self._follows_code(va, True)
            if (in_data or in_code) and self._decodes(va):
                yield va

    def _table_entries(self) -> set[int]:
        """What the tables of the jumps that stayed unresolved point to."""
        out: set[int] = set()
        resolver = self.engine._switches
        for table in resolver.starts if resolver else ():
            for at in range(table, table + MAX_CASES * self.width, self.width):
                if self.slots and at not in self.slots:
                    break
                va = self._pointer(at)
                if va is None or not self.view.is_exec(va):
                    break
                out.add(va)
        return out

    def _follows_code(self, va: int, padding_only: bool) -> bool:
        """What lies before *va* can end a function."""
        read = self.view.read
        opcode, last = read(va - 2, 1), read(va - 1, 1)
        # cc or 90 right after a short branch is how far it goes
        padded = last in _PADDING and opcode not in _SHORT_BRANCHES
        if padded or padding_only:
            return padded
        return (last == b"\xc3" or read(va - 3, 1) == b"\xc2"      # ret, ret n
                or read(va - 2, 1) == b"\xeb"                       # jmp short
                or read(va - 5, 1) in (b"\xe9", b"\xe8")            # jmp, call
                or va in self.section_starts)

    def _decodes(self, va: int) -> bool:
        """*va* reads as the start of a function: it gets to a branch, a call
        or a return with nothing on the way that compiled code does not
        hold."""
        if self.view.read(va, 2) == b"\0\0":
            return False
        for n, ins in enumerate(self.engine._insns_from(va)):
            if ins.mnemonic in _ENDS:
                return True
            if n >= 60 or ins.mnemonic in _ODD:
                return False
        return False
