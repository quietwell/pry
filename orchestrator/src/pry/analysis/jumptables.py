"""Switch tables, read only as far as the code proves them.

A switch compiles to a bounds check and a jump through a table::

    cmp ecx, 5 / ja default
    movsxd rax, [rdx+rcx*4+table] / add rax, rdx / jmp rax

:meth:`Resolver.resolve` answers with every slot of that table or raises
:class:`Unproven`: the table's address is one constant on every path, the
bound holds on every path to the load, and every entry is a place this
function can jump to. A wrong edge is worse than a missing one, so nothing is
answered in part.

The proofs see the function as decoded so far: its entry, and the edges
between its blocks. The engine proves every table again on the finished graph.
"""

from __future__ import annotations

import struct
from itertools import count

from .engine import _JCC, Function, ImageView, Insn, Switch

MAX_CASES = 1024
MAX_PATH = 40                   # instructions walked back for a bound
MAX_BOUND_WALKS = 64 * MAX_PATH     # path extensions before giving up
MAX_DEF_WALK = 4000             # instructions walked back for a definition
MAX_X86_REACH = 0x100000        # a case block lies this near its function
MAX_STUB_REACH = 0x10000        # ... or this near its out-of-line jump

# conditional jumps after "cmp x, N" -> (the edge on which x is in range,
# what to add to N for the largest such x)
_RANGE = {"ja": ("fall", 0), "jae": ("fall", -1), "jnc": ("fall", -1),
          "jbe": ("taken", 0), "jb": ("taken", -1), "jc": ("taken", -1)}

# what capstone's register access data leaves out
_UNLISTED_WRITES = {"cmpxchg": ("rax", "mem"), "push": ("mem",),
                    "syscall": ("rax", "rcx", "r11"), "xlatb": ("rax",)}

# register name -> (the 64-bit register it is part of, its width)
_REGS: dict[str, tuple[str, int]] = {}
for _full, _parts in (
        ("rax", ("eax", "ax", "al", "ah")), ("rbx", ("ebx", "bx", "bl", "bh")),
        ("rcx", ("ecx", "cx", "cl", "ch")), ("rdx", ("edx", "dx", "dl", "dh")),
        ("rsi", ("esi", "si", "sil")), ("rdi", ("edi", "di", "dil")),
        ("rbp", ("ebp", "bp", "bpl")), ("rsp", ("esp", "sp", "spl")),
        *((f"r{n}", (f"r{n}d", f"r{n}w", f"r{n}b")) for n in range(8, 16))):
    for _name, _width in zip((_full, *_parts), (64, 32, 16, 8, 8)):
        _REGS[_name] = (_full, _width)
_HIGH = {"ah", "bh", "ch", "dh"}    # bits 8..15, not the low byte


class Unproven(Exception):
    """Why a jump stays unresolved, as the short code ``cfg`` reports."""


def _reg(name: str) -> tuple[str, int]:
    return _REGS.get(name) or (name, 64)


def _op(ins: Insn) -> str:
    return ins.mnemonic.rsplit(" ", 1)[-1]      # without "bnd", "lock", ...


def _written(ins: Insn) -> set[str]:
    """The 64-bit registers, "mem" and the flags *ins* writes."""
    out = {_reg(n)[0] for n in ins.writes}
    out.update(_UNLISTED_WRITES.get(_op(ins), ()))
    return out


def _size(ins: Insn) -> int:
    """Bytes of the instruction's memory operand."""
    for word, size in (("byte ptr", 1), ("dword ptr", 4), ("qword ptr", 8),
                       ("word ptr", 2)):
        if word in ins.op_str:
            return size
    return 0


class Graph:
    """The instructions of one function and how control gets to each."""

    def __init__(self, fn: Function) -> None:
        self.entry = fn.start
        self.insns: dict[int, Insn] = {}
        # address -> {(predecessor, "fall"|"taken"|"jmp"|"table")}
        self.preds: dict[int, set[tuple[int, str]]] = {}
        for b in fn.blocks.values():
            for i in b.insns:
                self.insns[i.addr] = i
            for a, c in zip(b.insns, b.insns[1:]):
                self.preds.setdefault(c.addr, set()).add((a.addr, "fall"))
        for b in fn.blocks.values():
            if not b.insns:
                continue
            last = b.insns[-1]
            conditional = _op(last) in _JCC
            for dst, kind in b.edges:
                if dst not in self.insns:
                    continue
                if kind == "fallthrough":
                    if dst != last.end:     # a call in mid-block
                        continue
                    via = "fall"
                elif kind in ("jump", "tail_call"):
                    via = "taken" if conditional else \
                        "table" if last.imm() is None else "jmp"
                else:
                    continue
                self.preds.setdefault(dst, set()).add((last.addr, via))


class Resolver:
    """Proves the switches of one image. ``starts`` gathers every table
    address the code names, so that no table is read into the next one."""

    def __init__(self, view: ImageView) -> None:
        self.view = view
        self.bits = view.bits
        self.mask = (1 << self.bits) - 1
        self.volatile = {"rax", "rcx", "rdx"}
        if self.bits == 64:
            self.volatile |= {"r8", "r9", "r10", "r11"}
        self.starts: set[int] = set()
        # jump -> the (start, end) of every table read for it
        self.spans: dict[int, list[tuple[int, int]]] = {}
        self._reloc: set[int] | None = None
        self._reloc_read = False
        self._busy: set[tuple[str, int]] = set()    # _value in progress
        self._indexed = False       # _value came across a table load

    def resolve(self, g: Graph, jump: int) -> Switch:
        jmp = g.insns[jump]
        load, table, size, signed, addend = self._shape(g, jmp)
        mem = jmp.ops[0] if load is jmp else load.ops[1]
        index, at = mem["index"], load.addr
        indexed, entry_bytes = None, 0
        try:
            top, default = self._bound(g, index, at)
            slots: list[int] = list(range(top + 1))
        except Unproven as why:
            byte_table = self._byte_table(g, index, at)
            if byte_table is None:
                raise why
            index, at, indexed, entry_bytes, slots, default = byte_table
        span = (max(slots) + 1) * size
        entries = self._entries(g.entry, jump, table, size, signed, addend,
                                sorted(set(slots)), span)
        spans = [(table, table + span)]
        if indexed is not None:
            spans.append((indexed, indexed + len(slots) * entry_bytes))
            self.starts.add(indexed)
        if any(lo < s < hi for lo, hi in spans for s in self.starts):
            raise Unproven("tables_overlap")
        self.spans[jump] = spans
        first, step = self._case_values(g, index, at)
        return Switch(jump, tuple(entries[n] for n in slots), default, first,
                      step, table, indexed)

    # ------------------------------------------------------------- shape --

    def _shape(self, g: Graph, jmp: Insn) -> tuple[Insn, int, int, bool, int]:
        """(load, table, entry size, signed, added to each entry)."""
        op = jmp.ops[0]
        if op["kind"] == "reg":
            self._busy.clear()
            self._indexed = False
            try:
                value = self._value(g, op["reg"], jmp.addr)
            except Unproven:
                if self._indexed:
                    raise
                # no table load behind it: a pointer
                raise Unproven("not_a_table") from None
            if value[0] != "load":
                raise Unproven("not_a_table")
            _kind, at, signed, size, addend = value
            load = g.insns[at]
            mem = load.ops[1]
        else:
            load, mem = jmp, op
            size, signed, addend = self.bits // 8, False, 0
            if not mem["index"] or mem["scale"] != size:
                raise Unproven("not_a_table")
        table = mem["disp"]
        if mem["base"]:
            if mem["base"] == "rip":
                raise Unproven("not_a_table")
            self._busy.clear()
            value = self._value(g, mem["base"], load.addr)
            if value[0] != "const":
                raise Unproven("base_unknown")
            table += value[1]
        table &= self.mask
        self.starts.add(table)
        return load, table, size, signed, addend

    def _defs(self, g: Graph, reg: str, at: int) -> list[Insn]:
        """The instructions whose value of *reg* can reach *at*."""
        seen: set[int] = set()
        work, out = [at], []
        while work:
            a = work.pop()
            preds = g.preds.get(a)
            if a == g.entry or not preds:
                raise Unproven("base_unknown")      # comes from the caller
            for p, _via in preds:
                if p in seen:
                    continue
                seen.add(p)
                if len(seen) > MAX_DEF_WALK:
                    raise Unproven("base_unknown")
                ins = g.insns[p]
                if _op(ins) == "call":
                    if reg in self.volatile:
                        raise Unproven("base_unknown")
                    work.append(p)
                elif reg in _written(ins):
                    out.append(ins)
                else:
                    work.append(p)
        return out

    def _value(self, g: Graph, name: str, at: int) -> tuple:
        """The one value of register *name* before *at*: ("const", v), or
        ("load", address, signed, size, addend) for a table entry."""
        reg = _reg(name)[0]
        if (reg, at) in self._busy or len(self._busy) > 12:
            raise Unproven("base_unknown")      # defined through itself
        self._busy.add((reg, at))
        found = {self._eval(g, ins, reg) for ins in self._defs(g, reg, at)}
        self._busy.discard((reg, at))
        if len(found) != 1:
            raise Unproven("base_unknown")
        return found.pop()

    def _eval(self, g: Graph, ins: Insn, reg: str) -> tuple:
        ops, m = ins.ops, _op(ins)
        if not ops or ops[0]["kind"] != "reg":
            raise Unproven("base_unknown")
        family, width = _reg(ops[0]["reg"])
        if family != reg or width < 32:
            raise Unproven("base_unknown")
        src = ops[1] if len(ops) > 1 else {"kind": ""}
        if m == "lea":
            base, index = src["base"], src["index"]
            if base == "rip" and not index:
                return ("const", (ins.end + src["disp"]) & self.mask)
            if not base and not index:
                return ("const", src["disp"] & self.mask)
            if base and (not index or src["scale"] == 1):
                other = self._value(g, index, ins.addr) if index \
                    else ("const", 0)
                return self._sum(self._value(g, base, ins.addr), other,
                                 src["disp"])
        elif m in ("mov", "movabs", "movsxd"):
            if src["kind"] == "imm":
                return ("const", src["imm"] & ((1 << width) - 1))
            if src["kind"] == "reg":
                return self._value(g, src["reg"], ins.addr)
            size = _size(ins)
            if src["index"] and src["scale"] == size and size in (4, 8):
                self._indexed = True
                return ("load", ins.addr, m == "movsxd", size, 0)
        elif m == "add" and src["kind"] in ("imm", "reg"):
            own = self._value(g, reg, ins.addr)     # the entry, as a rule
            other = ("const", src["imm"]) if src["kind"] == "imm" \
                else self._value(g, src["reg"], ins.addr)
            return self._sum(own, other, 0)
        raise Unproven("base_unknown")

    def _sum(self, a: tuple, b: tuple, disp: int) -> tuple:
        if a[0] == "const":
            a, b = b, a
        if b[0] != "const":
            raise Unproven("base_unknown")      # the sum of two entries
        if a[0] == "const":
            return ("const", (a[1] + b[1] + disp) & self.mask)
        return (*a[:4], (a[4] + b[1] + disp) & self.mask)

    # ------------------------------------------------------------- bounds --

    def _bound(self, g: Graph, index: str, at: int) -> tuple[int, int | None]:
        """The largest value register *index* can have at *at*, proven on
        every path back, and where larger values go (None: there is no such
        place, or not one)."""
        best, defaults, walks = -1, set(), 0
        stack: list[tuple[int, list]] = [(at, [])]
        while stack:
            a, path = stack.pop()
            preds = g.preds.get(a)
            if a == g.entry or not preds:
                raise Unproven("no_bound")
            for p, via in preds:
                walks += 1
                if walks > MAX_BOUND_WALKS:
                    raise Unproven("no_bound")
                trail = [(p, via), *path]
                found = self._along(g, trail, index)
                if found is not None:
                    best = max(best, found[0])
                    if found[1] is not None:
                        defaults.add(found[1])
                elif len(trail) >= MAX_PATH:
                    raise Unproven("no_bound")
                elif via == "table":
                    # what held before another switch need not hold in its
                    # cases
                    raise Unproven("bound_behind_switch")
                else:
                    stack.append((p, trail))
        if best < 0:
            raise Unproven("no_bound")
        return best, defaults.pop() if len(defaults) == 1 else None

    def _along(self, g: Graph, trail: list[tuple[int, str]],
               index: str) -> tuple[int, int | None] | None:
        """Run *trail* forward: (bound of *index* at its end, where larger
        values went), None when it proves none."""
        regs: dict[str, tuple[int, int]] = {}   # reg -> (value id, its bits)
        mem: dict[tuple, int] = {}              # address -> value id
        bounds: dict[tuple[int, int], tuple[int, int | None]] = {}
        excluded: dict[int, set[int]] = {}
        initial: dict[int, str] = {}            # ids from before the trail
        high: dict[int, int] = {}               # value id -> id of its ah
        flags: tuple[int, int, int] | None = None   # (value id, width, imm)
        ids = count()

        def get(name: str) -> tuple[int, int]:
            reg = _reg(name)[0]
            if reg not in regs:
                regs[reg] = (next(ids), self.bits)
                initial[regs[reg][0]] = reg
            if name in _HIGH:       # a value of its own
                return high.setdefault(regs[reg][0], next(ids)), 8
            return regs[reg]

        def cell(ins: Insn, op: dict) -> int:
            if "gs:" in ins.op_str or "fs:" in ins.op_str:
                return next(ids)
            if op["base"] == "rip":
                key: tuple = (ins.end + op["disp"], _size(ins))
            else:
                # with the bits: a cut copy is another address
                key = (get(op["base"]) if op["base"] else None,
                       get(op["index"]) if op["index"] else None,
                       op["scale"], op["disp"], _size(ins))
            if key not in mem:
                mem[key] = next(ids)
            return mem[key]

        for addr, via in trail:
            ins = g.insns[addr]
            m, ops = _op(ins), ins.ops
            if m in _JCC and flags:
                value, width, imm = flags
                if (m in ("je", "jz") and via == "fall") \
                        or (m in ("jne", "jnz") and via == "taken"):
                    excluded.setdefault(value, set()).add(imm)
                rule = _RANGE.get(m)
                if rule and rule[0] == via and 0 <= imm + rule[1] < MAX_CASES:
                    top = imm + rule[1]
                    held = bounds.get((value, width))
                    if held is None or top < held[0]:
                        bounds[(value, width)] = (
                            top, ins.end if via == "taken" else ins.imm())
            if m == "cmp" and ops[1]["kind"] == "imm":
                if ops[0]["kind"] == "reg":
                    value, zero_from = get(ops[0]["reg"])
                    # a copy of the low part of a value says nothing above it
                    flags = (value, min(_reg(ops[0]["reg"])[1], zero_from),
                             ops[1]["imm"])
                else:
                    flags = (cell(ins, ops[0]), _size(ins) * 8, ops[1]["imm"])
                continue
            written = _written(ins)
            if "rflags" in written or "eflags" in written:
                flags = None
            if m == "call":
                for reg in self.volatile:
                    regs[reg] = (next(ids), self.bits)
                mem.clear()
                flags = None
                continue
            # the new value of the destination, read before anything changes.
            # The first operand of test, div or push is not one, and after a
            # write to ah nothing is known about rax.
            dst = ops[0] if ops and ops[0]["kind"] == "reg" \
                and ops[0]["reg"] not in _HIGH \
                and _reg(ops[0]["reg"])[0] in written else None
            src = ops[1] if len(ops) > 1 else {"kind": ""}
            new: tuple[int, int] | None = None
            if m == "cdqe":
                value, zero_from = get("rax")
                dst, new = {"reg": "rax"}, (value, min(zero_from, 32))
            elif dst:
                family, width = _reg(dst["reg"])
                if m in ("mov", "movzx", "movsxd") and src["kind"] == "reg" \
                        and width >= 32:
                    value, zero_from = get(src["reg"])
                    new = (value, min(zero_from, width, _reg(src["reg"])[1]))
                elif m in ("mov", "movzx", "movsxd") \
                        and src["kind"] == "mem" and width >= 32:
                    bits = _size(ins) * 8
                    new = (cell(ins, src), bits if m == "movzx"
                           else 32 if bits == 32 else 64)
                elif m == "and" and src["kind"] == "imm" \
                        and 0 <= src["imm"] < MAX_CASES:
                    value = next(ids)
                    if width >= 32:
                        new = (value, width)
                        bounds[(value, 64)] = (src["imm"], None)
                    else:       # the rest of the register is what it was
                        new = (value, get(family)[1])
                        bounds[(value, width)] = (src["imm"], None)
                elif m == "shr" and src["kind"] == "imm" and width == 32 \
                        and 1 << (32 - src["imm"]) <= MAX_CASES:
                    value = next(ids)
                    new = (value, 32)
                    bounds[(value, 64)] = ((1 << (32 - src["imm"])) - 1, None)
                elif width == 32:
                    new = (next(ids), 32)
            if "mem" in written:
                mem.clear()
            for reg in written:
                regs[reg] = (next(ids), self.bits)
            if dst and new:
                regs[_reg(dst["reg"])[0]] = new

        value, zero_from = get(index)
        best: tuple[int, int | None] | None = None
        for (v, width), found in bounds.items():
            if v != value:
                continue
            if zero_from > width == 32 and v in initial \
                    and self._upper_zero(g, initial[v], trail[0][0]):
                zero_from = 32
            if zero_from <= width and (best is None or found[0] < best[0]):
                best = found
        if best is None:
            return None
        top = best[0]
        while top > 0 and top in excluded.get(value, ()):
            top -= 1
        return top, best[1]

    def _upper_zero(self, g: Graph, reg: str, at: int) -> bool:
        """Every definition of *reg* reaching *at* wrote its 32-bit half."""
        seen: set[int] = set()
        work = [at]
        while work:
            a = work.pop()
            preds = g.preds.get(a)
            if a == g.entry or not preds:
                return False
            for p, _via in preds:
                if p in seen:
                    continue
                seen.add(p)
                if len(seen) > MAX_DEF_WALK:
                    return False
                ins = g.insns[p]
                m = _op(ins)
                if m == "call":
                    if reg in self.volatile:
                        return False
                    work.append(p)
                elif reg not in _written(ins):
                    work.append(p)
                elif m != "cdqe":
                    # a sign extension from 32 bits will do: the bound keeps
                    # bit 31 clear
                    if m == "pop" or not ins.ops \
                            or ins.ops[0]["kind"] != "reg":
                        return False
                    family, width = _reg(ins.ops[0]["reg"])
                    if family != reg or width < 32 or (
                            width == 64 and m not in ("movsx", "movsxd")):
                        return False
        return True

    # --------------------------------------------------- two-level tables --

    def _byte_table(self, g: Graph, index: str, at: int):
        """For an index read from a byte (or word) table: (the index into that
        table, where it is read, the table, its entry size, its entries,
        where larger values go). None when the index is not such a read."""
        reg = _reg(index)[0]
        seen: set[int] = set()
        work, sites = [at], set()
        while work:
            a = work.pop()
            preds = g.preds.get(a)
            if a == g.entry or not preds:
                return None
            for p, _via in preds:
                if p in seen:
                    continue
                seen.add(p)
                if len(seen) > MAX_PATH * 4:
                    return None
                ins = g.insns[p]
                if _op(ins) == "call" and reg in self.volatile:
                    return None
                if reg in _written(ins) and _op(ins) != "cdqe":
                    sites.add(p)
                else:
                    work.append(p)
        if len(sites) != 1:
            return None
        read = g.insns[sites.pop()]
        if _op(read) != "movzx" or read.ops[1]["kind"] != "mem" \
                or _reg(read.ops[0]["reg"])[1] < 32:
            return None
        src, width = read.ops[1], _size(read)
        table = src["disp"]
        regs = [r for r in (src["base"], src["index"]) if r]
        if len(regs) == 2:          # one of the two holds a constant
            for n in (0, 1):
                self._busy.clear()
                try:
                    value = self._value(g, regs[n], read.addr)
                except Unproven:
                    continue
                if value[0] == "const":
                    scale = src["scale"] if regs[n] == src["index"] else 1
                    table += value[1] * scale
                    regs = [regs[1 - n]]
                    break
        if len(regs) != 1 or (regs[0] == src["index"]
                              and src["scale"] != width):
            return None
        top, default = self._bound(g, regs[0], read.addr)
        table &= self.mask
        raw = self.view.read(table, (top + 1) * width)
        if len(raw) != (top + 1) * width:
            raise Unproven("table_unmapped")
        entries = list(struct.unpack(f"<{top + 1}{'BH'[width - 1]}", raw))
        if max(entries) >= MAX_CASES:
            raise Unproven("entry_not_code")
        return regs[0], read.addr, table, width, entries, default

    # ------------------------------------------------------------ entries --

    def _entries(self, start: int, jump: int, table: int, size: int,
                 signed: bool, addend: int, used: list[int],
                 span: int) -> dict[int, int | None]:
        """Target of each entry in *used*, None for one marked impossible."""
        fmt = {(4, False): "<I", (4, True): "<i", (8, False): "<Q"}[
            (size, signed)]
        absolute = not addend and not signed
        relocated = self._relocated() if absolute else None
        out: dict[int, int | None] = {}
        for n in used:
            slot = table + n * size
            raw = self.view.read(slot, size)
            if len(raw) != size:
                raise Unproven("table_unmapped")
            if relocated is not None \
                    and slot - self.view.base_va not in relocated:
                raise Unproven("entry_not_relocated")
            entry = struct.unpack(fmt, raw)[0]
            if not entry and size == 4 and addend == self.view.base_va:
                out[n] = None       # MSVC: a value the code cannot have
                continue
            target = (addend + entry) & self.mask
            if not self.view.is_exec(target) or table <= target < table + span:
                raise Unproven("entry_not_code")
            if not self._belongs(target, start, jump):
                raise Unproven("entry_outside_function")
            out[n] = target
        if all(t is None for t in out.values()):
            raise Unproven("entry_not_code")
        return out

    def _belongs(self, target: int, start: int, jump: int) -> bool:
        family = self.view.family_of
        mine = family(jump)
        if mine is not None:
            return family(target) == mine
        home = family(start)
        if home is not None:
            # a dispatch moved out of line has no unwind data of its own: its
            # cases are beside it, or back in the function it came from
            return family(target) == home or family(target) is None \
                and abs(target - jump) < MAX_STUB_REACH
        # no unwind data here (x86, or a leaf): nearby, and not a function
        # that others import
        return family(target) is None \
            and abs(target - start) < MAX_X86_REACH \
            and (target == start or target not in self.view.names)

    def _relocated(self) -> set[int] | None:
        """RVAs the loader patches, None when the image does not say."""
        if not self._reloc_read:
            self._reloc_read = True
            img = self.view.img
            self._reloc = set(img.relocations() if img is not None else ()) \
                or None
        return self._reloc

    # -------------------------------------------------------- case values --

    def _case_values(self, g: Graph, index: str,
                     at: int) -> tuple[int | None, int]:
        """(first, step): the value the code switches on is ``first + slot *
        step``. Follows the index at *at* back through copies, additions and
        right shifts to where it comes from (a load, a call, an argument).
        first=None when paths disagree or a step on the way is not one of
        those."""
        unproven = None, 1
        found: set[tuple[int, int, int]] = set()
        start = (at, _reg(index)[0])
        seen: dict[tuple, tuple[int, int, int]] = {start: (1, 0, 64)}
        work = [start]
        while work:
            a, where = work.pop()
            mul, add, bits = seen[(a, where)]
            preds = g.preds.get(a, ())
            if a == g.entry or not preds:
                found.add((mul, add, bits))
            for p, _via in preds:
                step = self._undo(g.insns[p], where)
                if step is None:
                    return unproven
                if not step:            # this instruction made the value
                    found.add((mul, add, bits))
                    continue
                source, scale, delta, width = step
                state = (mul * scale, add * scale + delta, min(bits, width))
                key = (p, source)
                if key not in seen:
                    seen[key] = state
                    work.append(key)
                    if len(seen) > MAX_DEF_WALK:
                        return unproven
                elif seen[key] != state:    # differs by path or loop turn
                    return unproven
        if len(found) != 1:
            return unproven
        step_, first, bits = found.pop()
        first &= (1 << bits) - 1
        if bits >= 32 and first >= (1 << bits) - 0x10000:
            first -= 1 << bits      # a small negative case
        return first, step_

    def _undo(self, ins: Insn, where) -> tuple | None:
        """How to get from the value of *where* (a register, or a stack slot
        as (base, offset)) after *ins* to what it came from: () = *ins* made
        it, (source, scale, delta, width) = source*..., None = unknown."""
        same = (where, 1, 0, 64)
        m, ops = _op(ins), ins.ops
        if isinstance(where, tuple):
            base, disp = where
            if ops and ops[0]["kind"] == "mem" and "mem" in ins.writes \
                    and ops[0]["base"] and _reg(ops[0]["base"])[0] == base \
                    and ops[0]["disp"] == disp:
                return None             # spilled and reloaded: not followed
            return () if base in _written(ins) and m != "call" else same
        if m == "call":
            return () if where in self.volatile else same
        if where not in _written(ins) or m == "cdqe":
            return same
        if m == "pop":
            return ()
        if not ops or ops[0]["kind"] != "reg":
            return None
        family, width = _reg(ops[0]["reg"])
        src = ops[1] if len(ops) > 1 else None
        if family != where or ops[0]["reg"] in _HIGH \
                or src and src["kind"] == "reg" and src["reg"] in _HIGH:
            return None
        if m in ("mov", "movabs", "movzx", "movsx", "movsxd"):
            if src["kind"] == "reg":
                source, bits = _reg(src["reg"])
                return source, 1, 0, min(width, bits) if bits < 32 else 64
            if src["kind"] == "mem" and src["base"] and not src["index"] \
                    and _reg(src["base"])[0] in ("rsp", "rbp"):
                return (_reg(src["base"])[0], src["disp"]), 1, 0, 64
            return ()
        if m == "and":
            return ()                   # a masked value is what is switched on
        if m == "lea":
            base, index = src["base"], src["index"]
            if base == "rip" or not (base or index):
                return ()
            if base and index or index and src["scale"] != 1:
                return None
            return _reg(base or index)[0], 1, -src["disp"], width
        imm = src["imm"] if src and src["kind"] == "imm" else None
        if m in ("inc", "dec"):
            return where, 1, -1 if m == "inc" else 1, width
        if m in ("add", "sub") and imm is not None:
            return where, 1, imm if m == "sub" else -imm, width
        if m in ("shr", "sar", "ror") and (src is None or imm is not None):
            shift = 1 if imm is None else imm
            return (where, 1 << shift, 0, 64) if 0 < shift < 32 else None
        return None
