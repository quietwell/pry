"""Recursive-descent x86/x64 analysis engine — the knife-derived core.

Given a byte image (a :class:`pe.PeImage` or a raw code blob wrapped by
:func:`wrap_blob`) this recovers functions by flow analysis rather than
linear sweeps: what the file names (entry point, exports, .pdata, TLS
callbacks, the CFG and SafeSEH tables) and the caller's seeds start a
worklist, which the calls and the other evidence in :mod:`.starts` feed.
Each function's basic blocks, call edges, jump-table targets, and typed
xrefs are recovered by walking control flow, up to where the next known
start is.

Design contract (carried from knife):

* Bounded work: ``budget`` instructions total, :mod:`.jumptables` bounds
  each switch, block walk dies at unmapped/non-exec bytes. ``truncated`` on
  the result distinguishes "no more code" from "ran out of budget".
* Decoder width comes from the image (``ImageView.bits``) unless a
  caller names one.
* Never invent functions: each says what evidence it rests on
  (``Function.origin``). Nothing sweeps the gaps, so code that nothing
  refers to is not found, in an image without ``.pdata`` above all:
  absence from the functions means "not reached", not "not present".
* Never invent edges: a switch is followed only when :mod:`.jumptables`
  proves its whole table; any other indirect jump stays unresolved, with a
  reason, not a guess.
* IAT resolution: ``call/jmp [rip+x]`` and ``jmp [abs]`` whose slot is a
  known import thunk resolve to ``dll!name`` edges instead of anonymous
  addresses.
"""

from __future__ import annotations

import struct
from bisect import bisect_left, bisect_right
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

# ntoskrnl needs 4.3 million decoded instructions.
ANALYSIS_BUDGET = 6_000_000
MAX_BLOCKS_PER_FUNC = 8192
MAX_CALLERS_PER_PATHS = 512

# The engine reads a straight run through a window of this many bytes (see
# Engine._insns_from) and decodes it in short batches: a batch usually reaches
# the next branch and wastes little when the branch comes first.
_WINDOW = 0x400
_BATCH_BYTES = 0x100
_BATCH_INSNS = 24

# Normalized operand kinds the engine uses internally.
REG, IMM, MEM = "reg", "imm", "mem"


class AnalysisError(Exception):
    """Engine-level failure; carries a ``kind`` for the envelope."""

    def __init__(self, kind: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.kind = kind
        self.hint = hint


def _capstone():
    """Load capstone through the codegen soft-import (named error on miss)."""
    from ..codegen import _load_capstone
    return _load_capstone()


# ---------------------------------------------------------------------------
# Image views — normalize "a buffer + address space" for the engine.
# ---------------------------------------------------------------------------

class ImageView:
    """Byte image with VA↔offset mapping, exec flags, and a name table."""

    def __init__(self, img=None, *, data: bytes | None = None,
                 base_va: int = 0) -> None:
        self.img = img
        if img is not None:
            # `base_va` overrides the header's preferred ImageBase — the
            # live case (`source="memory"` parses a KASLR-rebased image
            # whose header still carries the linker base). Defaults to
            # the header base, keeping every existing caller identical.
            self.base_va = base_va or img.image_base
            self._data = img.data
        else:
            self.base_va = base_va
            self._data = data or b""
        # What the addresses stored in the image count from: the header's base
        # in a file, the load address where the loader has patched them.
        self.stored_base = img.image_base \
            if img is not None and img.layout == "file" else self.base_va
        self.names: dict[int, str] = {}     # va -> human name
        self.iat_slots: dict[int, str] = {}  # thunk-slot VA -> dll!name
        self.pdata_starts: list[int] = []
        self._families: tuple[list[int], list] | None = None  # see family_of
        if img is not None:
            # Parser-emitted VAs (exports, pdata) are preferred-base
            # relative; shift them onto this view's base.
            delta = self.base_va - img.image_base
            for d in img.imports:
                for e in d["entries"]:
                    nm = e["name"] or f"ord{e['ordinal']}"
                    slot_va = self.base_va + e["thunk_rva"]
                    self.iat_slots[slot_va] = f"{d['dll']}!{nm}"
            for e in img.exports:
                if not e.get("forwarder"):      # that one is a string
                    self.names[e["va"] + delta] = \
                        e["name"] or f"ord_{e['ordinal']}"
            for p in img.pdata:
                self.pdata_starts.append(p["begin_va"] + delta)
            if img.entry_rva:
                self.names.setdefault(self.base_va + img.entry_rva,
                                      "entry")

    # -- byte access ---------------------------------------------------------
    def off_of(self, va: int) -> int | None:
        if self.img is not None:
            return self.img.rva_to_off(va - self.base_va)
        off = va - self.base_va
        return off if 0 <= off < len(self._data) else None

    def read(self, va: int, size: int) -> bytes:
        off = self.off_of(va)
        if off is None:
            return b""
        return self._data[off:off + size]

    def pointer(self, stored: int) -> int:
        """The address in this view of a pointer as the image holds it."""
        return stored - self.stored_base + self.base_va

    def mapped(self, va: int) -> bool:
        return self.off_of(va) is not None

    def is_exec(self, va: int) -> bool:
        if self.img is None:
            return self.mapped(va)  # blob: everything readable is exec
        rva = va - self.base_va
        return self.img.is_exec_rva(rva)

    def exec_ranges(self) -> list[tuple[int, int]]:
        if self.img is None:
            return [(self.base_va, self.base_va + len(self._data))]
        out = []
        for s in self.img.sections:
            if s.exec:
                out.append((self.base_va + s.va,
                            self.base_va + s.va + max(s.vsize, s.raw_size)))
        return out

    def family_of(self, va: int) -> int | None:
        """Start of the first .pdata range of the function *va* lies in, None
        outside every range. A function split into several ranges has each
        later one chained to the first, so parts of one function agree."""
        if self._families is None:
            ranges = _pdata_families(self.img, self.base_va)
            self._families = [r[0] for r in ranges], ranges
        begins, ranges = self._families
        i = bisect_right(begins, va) - 1
        return ranges[i][2] if i >= 0 and va < ranges[i][1] else None

    def name_for(self, va: int) -> str:
        return self.names.get(va) or self.iat_slots.get(va) or ""

    @property
    def bits(self) -> int:
        """Decoder width for this image: 32 for an i386/ARM-32 PE, else
        64. A raw blob has no header to ask, so it stays 64 (what every
        caller got before this existed).

        Without this the decoder read a pe32/x86 ``.text`` in 64-bit
        mode — it still produces instructions, they are just the wrong
        ones, which is worse than failing.
        """
        img = self.img
        if img is None:
            return 64
        if getattr(img, "pe32_plus", False):
            return 64
        return 32 if img.machine in (0x014C, 0x01C0, 0x01C4) else 64


def _pdata_families(img, base_va: int) -> list[tuple[int, int, int]]:
    """(begin, end, begin of the first range) of every .pdata range, by
    address."""
    out = []
    for p in img.pdata if img is not None else ():
        begin, unwind = p["begin_rva"], p["unwind_rva"]
        for _hop in range(32):
            if unwind & 1:          # the entry names another entry
                at = unwind - 1
            else:
                head = img.read_rva(unwind, 4)
                if len(head) < 4 or not head[0] >> 3 & 4:  # UNW_FLAG_CHAININFO
                    break
                at = unwind + 4 + 2 * (head[2] + 1 & ~1)   # past the codes
            parent = img.read_rva(at, 12)
            if len(parent) < 12:
                break
            begin, _end, unwind = struct.unpack("<III", parent)
        out.append((base_va + p["begin_rva"], base_va + p["end_rva"],
                    base_va + begin))
    return sorted(out)


# ---------------------------------------------------------------------------
# Instruction normalization.
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class Insn:
    """One decoded instruction. Read-only: an analysis hands the same object
    to every block that runs through its address, and identical instruction
    bytes share ``ops`` and ``groups`` (tuple and frozenset there, list and
    set from :meth:`_Decoder.decode`). The operand dicts are shared too."""

    addr: int
    size: int
    mnemonic: str
    op_str: str
    ops: list[dict] | tuple[dict, ...] = field(default_factory=list)
    groups: set | frozenset = field(default_factory=set)
    # names of the registers written, implicit ones included, and "mem" for
    # a memory operand written
    writes: tuple[str, ...] = ()

    @property
    def end(self) -> int:
        return self.addr + self.size

    def imm(self) -> int | None:
        for o in self.ops:
            if o["kind"] == IMM:
                return o["imm"]
        return None

    def mem(self) -> dict | None:
        for o in self.ops:
            if o["kind"] == MEM:
                return o
        return None


class _Decoder:
    """Capstone → :class:`Insn`. detail=True gives real operand fields.

    ``bits=32`` decodes x86 (PE32) code; the default stays x64."""

    def __init__(self, bits: int = 64) -> None:
        cs = _capstone()
        self._cs = cs
        self.bits = bits
        # Capstone reports targets and displacements as signed numbers; this
        # turns one back into an address.
        self.addr_mask = 0xFFFFFFFF if bits == 32 else 0xFFFFFFFFFFFFFFFF
        self._eng = cs.Cs(cs.CS_ARCH_X86,
                          cs.CS_MODE_32 if bits == 32 else cs.CS_MODE_64)
        self._eng.detail = True
        self._riprel = cs.x86.X86_REG_RIP

    def decode(self, data: bytes, addr: int, count: int) -> list[Insn]:
        cs = self._cs
        out: list[Insn] = []
        for i, ins in enumerate(self._eng.disasm(data, addr)):
            if i >= count:
                break
            ops: list[dict] = []
            for op in ins.operands:
                if op.type == cs.x86.X86_OP_REG:
                    ops.append({"kind": REG,
                                "reg": ins.reg_name(op.reg)})
                elif op.type == cs.x86.X86_OP_IMM:
                    ops.append({"kind": IMM, "imm": op.imm})
                elif op.type == cs.x86.X86_OP_MEM:
                    ops.append({
                        "kind": MEM,
                        "base": ins.reg_name(op.mem.base) or None,
                        "index": ins.reg_name(op.mem.index) or None,
                        "scale": op.mem.scale,
                        "disp": op.mem.disp,
                    })
            written = [ins.reg_name(n) for n in ins.regs_write]
            for op in ins.operands:
                if op.access & cs.CS_AC_WRITE:
                    if op.type == cs.x86.X86_OP_REG:
                        written.append(ins.reg_name(op.reg))
                    elif op.type == cs.x86.X86_OP_MEM:
                        written.append("mem")
            groups = set()
            for g in ins.groups:
                try:
                    groups.add(ins.group_name(g))
                except Exception:
                    pass
            if "branch_relative" in groups:
                for o in ops:
                    if o["kind"] == IMM:
                        o["imm"] &= self.addr_mask
            out.append(Insn(addr=ins.address, size=ins.size,
                            mnemonic=ins.mnemonic, op_str=ins.op_str,
                            ops=ops, groups=groups, writes=tuple(written)))
        return out


# ---------------------------------------------------------------------------
# Analysis result.
# ---------------------------------------------------------------------------

@dataclass
class Block:
    start: int
    end: int = 0
    insns: list[Insn] = field(default_factory=list)
    # edge kinds: fallthrough|jump|call|tail_call|call_indirect|data
    edges: list[tuple[int, str]] = field(default_factory=list)


@dataclass(slots=True)
class Switch:
    """A switch whose jump table was proven: every slot of it, in order."""

    jump: int                       # VA of the indirect jump
    targets: tuple[int | None, ...]  # per slot; None = marked impossible
    default: int | None             # where values outside the table go
    first: int | None               # case value of slot 0, None: unproven
    step: int                       # case value of slot i = first + i*step
    table: int                      # VA of the jump table
    indexed: int | None             # VA of a two-level switch's byte table

    def cases(self) -> list[tuple[str, int]]:
        """(values, target) for each target other than the default, in slot
        order. The values are slot numbers when ``first`` is None."""
        first, step = (0, 1) if self.first is None else (self.first, self.step)
        values: dict[int, list[int]] = {}
        for n, target in enumerate(self.targets):
            if target is not None and target != self.default:
                values.setdefault(target, []).append(first + n * step)
        return [(_ranges(found), target) for target, found in values.items()]


def _ranges(values: list[int]) -> str:
    """"1, 3..5" for [1, 3, 4, 5]."""
    def num(v: int) -> str:
        return str(v) if -4096 < v < 4096 else f"{v:#x}"

    runs: list[list[int]] = []
    for v in values:
        if runs and v == runs[-1][1] + 1:
            runs[-1][1] = v
        else:
            runs.append([v, v])
    return ", ".join(num(a) if a == b else f"{num(a)}..{num(b)}"
                     for a, b in runs)


@dataclass
class Function:
    start: int
    name: str
    blocks: dict[int, Block] = field(default_factory=dict)
    calls: set = field(default_factory=set)       # direct callee VAs/names
    xrefs_in: set = field(default_factory=set)    # caller site VAs
    switches: list[Switch] = field(default_factory=list)  # in address order
    origin: str = ""       # the evidence that makes it a function, see starts

    @property
    def end(self) -> int:
        return max((b.end for b in self.blocks.values()), default=self.start)

    @property
    def size(self) -> int:
        return sum(b.end - b.start for b in self.blocks.values())

    def insns(self) -> Iterable[Insn]:
        for b in sorted(self.blocks.values(), key=lambda x: x.start):
            yield from b.insns


class Analysis:
    def __init__(self, view: ImageView) -> None:
        self.view = view
        self.functions: dict[int, Function] = {}
        self.xrefs_to: dict[Any, list[dict]] = {}
        self.xrefs_from: dict[int, list[dict]] = {}
        # function start -> the other ranges of its .pdata family it runs on
        # into (a jump or a fall-through, not a call)
        self.continues: dict[int, set[int]] = {}
        # function start -> {indirect jump: why it was not followed}
        self.unresolved: dict[int, dict[int, str]] = {}
        self.indirect_calls: list[int] = []
        self.data_refs: list[dict] = []
        self.truncated = False
        self.insns_decoded = 0
        # size of the executable sections, and the bytes of them in blocks
        self.code_bytes = 0
        self.reached_bytes = 0

    # -- xref bookkeeping ----------------------------------------------------
    def add_xref(self, dst: Any, src: int, kind: str) -> None:
        """One row per (site, target, kind): a site is decoded once for every
        block that runs through it."""
        made = self.xrefs_from.setdefault(src, [])
        for row in made:
            if row["to"] == dst and row["kind"] == kind:
                return
        made.append({"to": dst, "kind": kind})
        self.xrefs_to.setdefault(dst, []).append({"from": src, "kind": kind})

    # -- queries --------------------------------------------------------------
    def function_at(self, va: int) -> Function | None:
        for f in self.functions.values():
            for b in f.blocks.values():
                if b.start <= va < b.end:
                    return f
        return None

    def successors(self, f: "Function") -> set[int]:
        """Where control goes from *f* by direct edges: the functions it
        calls, and the other parts of itself it runs on into."""
        called = {c for c in f.calls if isinstance(c, int)}
        return called | self.continues.get(f.start, set())

    def roots(self) -> set[int]:
        """Call-graph roots: the entry point, exported functions, and
        recovered functions nothing calls directly (dispatch tables,
        callbacks — reached only indirectly)."""
        called: set[int] = set()
        for f in self.functions.values():
            # self-recursion doesn't make a function "called"
            called.update(self.successors(f) - {f.start})
        out = {va for va in self.functions if va not in called}
        view = self.view
        img = getattr(view, "img", None)
        if img is not None and img.entry_rva:
            entry = view.base_va + img.entry_rva
            if entry in self.functions:
                out.add(entry)
        # view.names holds exactly the exports + "entry" (ImageView).
        out.update(va for va in view.names if va in self.functions)
        return out

    def paths_to(self, target: int, *, max_paths: int = 8,
                 max_depth: int = 12) -> list[list[int]]:
        """Shortest direct-call chains ``[root, ..., target]`` from the
        call-graph roots (entry / exports / functions with no direct
        callers) down to *target*.

        Backward BFS over the caller map, so the first chains found are
        the shortest. A target that is itself a root yields ``[target]``
        (plus any longer chains through its callers). Indirect edges are
        not in the graph — an empty result does not mean unreachable.
        """
        roots = self.roots()
        # caller map: callee_va -> {caller function start}
        callers: dict[int, set[int]] = {}
        for f in self.functions.values():
            for callee in self.successors(f):
                callers.setdefault(callee, set()).add(f.start)
        if not callers.get(target) and target not in roots:
            return []
        paths: list[list[int]] = []
        if target in roots:
            paths.append([target])
        # Queue holds chains root-ward first: chain[0] is the current
        # head (closest to a root), chain[-1] is the target.
        q: deque[list[int]] = deque([[target]])
        best_depth: dict[int, int] = {target: 1}
        expansions = 0
        while q and len(paths) < max_paths and expansions < 50_000:
            chain = q.popleft()
            head = chain[0]
            if len(chain) >= max_depth:
                continue
            for up in sorted(callers.get(head, ())):
                if up in chain:
                    continue  # recursion / cycle
                depth = len(chain) + 1
                # Prune a node already reached by a strictly shorter
                # chain: equal-length alternatives still count.
                if best_depth.get(up, depth) < depth:
                    continue
                best_depth[up] = depth
                expansions += 1
                new_chain = [up] + chain
                if up in roots:
                    paths.append(new_chain)
                    if len(paths) >= max_paths:
                        break
                    continue
                q.append(new_chain)
        return paths


# ---------------------------------------------------------------------------
# The engine.
# ---------------------------------------------------------------------------

# "bnd" and "notrack" prefixes show up in the mnemonic
_CALLS = {"call", "bnd call", "notrack call"}
_JMPS = {"jmp", "bnd jmp", "notrack jmp"}
_TERMINATORS = {"ret", "retn", "retf", "bnd ret", "iret", "iretq", "int3",
                "ud2", "ljmp"}
_JCC = {"je", "jz", "jne", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge",
        "jl", "jle", "jo", "jno", "js", "jns", "jp", "jpe", "jnp", "jpo",
        "jc", "jnc", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne"}
_JCC |= {"bnd " + m for m in _JCC}


class Engine:
    def __init__(self, view: ImageView, *, budget: int = ANALYSIS_BUDGET,
                 bits: int = 0):
        self.view = view
        # bits=0 (the default) derives the width from the image header.
        # An explicit 32/64 still wins — reconstruct passes the arch it
        # compiled for.
        self.bits = int(bits) or view.bits
        self.dec = _Decoder(self.bits)
        self._mask = self.dec.addr_mask
        self.budget = budget
        self.result = Analysis(view)
        # every start known, with its evidence: a walk ends before another one
        self._starts: dict[int, str] = {}
        self._queue: deque[int] | None = None   # to recover, while analyzing
        self._recovered: list[Function] = []    # in the order it happened
        self._cover: dict[int, bytearray] = {}  # page -> its bytes in blocks
        self._absorbed: set[int] = set()        # starts that lay in a block
        # Decode state of the recovery in progress, see _insns_from.
        self._read: Callable[..., None] | None = None
        self._tables: dict[int, dict[int, Insn]] = {}
        self._switches: Any = None      # jumptables.Resolver, on first need

    def recover_function(self, start: int, *,
                         other_starts: Iterable[int] = ()) -> Function:
        """Recover just the function at *start* — no image-wide sweep.

        *other_starts* are known function starts (``.pdata``, exports):
        a jump to one of them ends the walk as a tail call instead of
        absorbing that function's blocks."""
        r = self.result
        for s in other_starts:
            if s != start:
                r.functions.setdefault(s, Function(start=s, name=""))
        if start not in r.functions:
            try:
                self._recover(start)
                self._drop_overlapping_tables()
            finally:
                self._drop_decodes()
            self._record_refs(r.functions[start])
        return r.functions[start]

    # -- public driver ---------------------------------------------------------
    def analyze(self, seeds: Iterable[int] | None = None) -> Analysis:
        """Recover what the file names and *seeds*, then everything they and
        their code lead to."""
        from . import starts
        r = self.result
        self._queue = deque()
        try:
            for va, origin in starts.named(self.view, seeds or ()):
                self._add_start(va, origin)
            self._discover()
            self._drop_overlapping_tables()
        finally:
            self._drop_decodes()
            self._queue = None
            self._recovered, self._cover = [], {}
        for fn in r.functions.values():
            self._record_refs(fn)
        self._reclassify_tail_jumps()
        r.code_bytes = sum(e - s for s, e in self.view.exec_ranges())
        r.reached_bytes = sum(e - s for s, e in starts.covered(r.functions))
        return r

    def _add_start(self, va: int, origin: str) -> None:
        old = self._starts.get(va)
        if old is None and self.view.is_exec(va):
            self._starts[va] = origin
            self._queue.append(va)
            if self._covered(va):
                self._absorbed.add(va)
        elif old == "pointer" != origin:    # anything says more than that
            self._starts[va] = origin
            fn = self.result.functions.get(va)
            if fn is not None:
                fn.origin = origin

    def _discover(self) -> None:
        """Recover the queued starts, and the ones that turn up, until there
        are no more or the budget is spent."""
        from . import starts
        r = self.result
        finder = starts.Finder(self)
        while True:
            self._drain()
            self._recover_cut()
            if r.insns_decoded >= self.budget:
                r.truncated = True
                return
            known = len(self._starts)
            for va, origin in finder.tails() + finder.tables():
                self._add_start(va, origin)
            if len(self._starts) > known:
                continue
            # the weakest evidence, one at a time: what one leads to rules out
            # the next
            for va in finder.pointers():
                self._add_start(va, "pointer")
                self._drain()
                if r.insns_decoded >= self.budget:
                    break
            if len(self._starts) == known:
                return

    def _drain(self) -> None:
        while self._queue and self.result.insns_decoded < self.budget:
            va = self._queue.popleft()
            if va not in self.result.functions:
                self._recover(va)

    def _mark(self, start: int, end: int) -> None:
        while start < end:
            at, stop = start & 0xFFF, min(end, (start | 0xFFF) + 1)
            page = self._cover.get(start >> 12)
            if page is None:
                page = self._cover[start >> 12] = bytearray(0x1000)
            page[at:at + stop - start] = b"\1" * (stop - start)
            start = stop

    def _covered(self, va: int) -> bool:
        """*va* lies in a block decoded so far."""
        page = self._cover.get(va >> 12)
        return page is not None and page[va & 0xFFF] != 0

    def _recover_cut(self) -> None:
        """Recover again each function that ran on into a start that was found
        after it."""
        if not self._absorbed:
            return
        r = self.result
        found, self._absorbed = sorted(self._absorbed), set()
        for start, fn in list(r.functions.items()):
            if any(va != start and self._other_start(va, fn)
                   and any(i.addr == va for i in b.insns)
                   for b in fn.blocks.values()
                   for va in found[bisect_left(found, b.start):
                                   bisect_left(found, b.end)]):
                r.insns_decoded -= sum(len(b.insns)
                                       for b in fn.blocks.values())
                r.unresolved.pop(start, None)
                self._recover(start)

    def _other_start(self, va: int, fn: Function) -> bool:
        """*va* is where another function starts, so *fn*'s walk ends before
        it. A later .pdata range of its own family is walked into all the
        same: the bounds of its switches need the blocks before."""
        if va == fn.start:
            return False
        if va not in self._starts:
            return va in self.result.functions  # told to recover_function
        family = self.view.family_of
        return self._starts[va] != "pdata" or va < fn.start \
            or family(va) != family(fn.start)

    # -- per-function recovery ---------------------------------------------------
    def _recover(self, start: int) -> None:
        r = self.result
        fn = Function(start=start,
                      name=self.view.name_for(start)
                      or f"sub_{start:X}",
                      origin=self._starts.get(start, "seed"))
        r.functions[start] = fn
        self._recovered.append(fn)
        worklist = [start]
        visited: set[int] = set()
        found: dict[int, Switch] = {}       # proven, by jump address
        tried: set[int] = set()
        scanned: set[int] = set()           # blocks read for scope tables
        complete = self._walk(fn, worklist, visited)
        while complete and (
                self._follow_switches(fn, found, tried, worklist)
                or self._follow_scopes(fn, scanned, worklist)):
            complete = self._walk(fn, worklist, visited)
        if found:
            self._check_switches(fn, found, complete)
            fn.switches = [found[va] for va in sorted(found)]

    def _walk(self, fn: Function, worklist: list[int],
              visited: set[int]) -> bool:
        """Decode the blocks *worklist* leads to; False when a limit stopped
        it with some left."""
        r = self.result
        while worklist:
            if r.insns_decoded >= self.budget:
                r.truncated = True
                return False
            if len(fn.blocks) >= MAX_BLOCKS_PER_FUNC:
                r.truncated = True
                return False
            bstart = worklist.pop()
            if bstart in visited or not self.view.is_exec(bstart):
                continue
            if self._other_start(bstart, fn):
                # Reached another function — it's a tail call, not a block
                # of this one.
                continue
            visited.add(bstart)
            block = self._decode_block(bstart, fn, worklist, visited)
            if block is not None:
                fn.blocks[bstart] = block
        return True

    def _follow_scopes(self, fn: Function, scanned: set[int],
                       worklist: list[int]) -> bool:
        """x86: queue the __except filters and handlers of the scope tables
        *fn* names. They are its own code, and nothing jumps to them."""
        if self.bits != 32:
            return False
        from . import starts
        before = len(worklist)
        for start, b in fn.blocks.items():
            if start in scanned:
                continue
            scanned.add(start)
            for ins in b.insns:
                if ins.mnemonic in ("push", "mov") and ins.imm() is not None:
                    table = self.view.pointer(ins.imm() & self._mask)
                    worklist.extend(starts.scope_code(self.view, table))
        return len(worklist) > before

    # -- switches ------------------------------------------------------------------
    def _follow_switches(self, fn: Function, found: dict[int, Switch],
                         tried: set[int], worklist: list[int]) -> bool:
        """Prove the table of every switch-shaped jump not tried yet and queue
        its targets; True when that found a table."""
        jumps: dict[int, list[Block]] = {}
        for b in fn.blocks.values():
            if b.edges and b.edges[-1][1] == "jump_indirect":
                last = b.insns[-1]
                op = last.ops[0]
                if last.addr not in tried \
                        and (op["kind"] == REG or op.get("index")):
                    jumps.setdefault(last.addr, []).append(b)
        if not jumps:
            return False
        from . import jumptables
        if self._switches is None:
            self._switches = jumptables.Resolver(self.view)
        graph = jumptables.Graph(fn)
        progress = False
        for va in sorted(jumps):
            tried.add(va)
            try:
                switch = self._switches.resolve(graph, va)
            except jumptables.Unproven as why:
                self.result.unresolved.setdefault(fn.start, {})[va] = str(why)
                continue
            found[va] = switch
            targets = list(dict.fromkeys(
                t for t in switch.targets if t is not None))
            for b in jumps[va]:
                b.edges.pop()
                b.edges.extend((t, "jump") for t in targets)
            worklist.extend(targets)
            progress = True
        return progress

    def _check_switches(self, fn: Function, found: dict[int, Switch],
                        complete: bool) -> None:
        """Every table again on the finished graph: the case blocks can lead
        back to a switch by a path that did not exist when it was proven."""
        from . import jumptables
        graph = jumptables.Graph(fn)
        for va, old in list(found.items()):
            why = "truncated" if not complete else ""
            if not why:
                try:
                    new = self._switches.resolve(graph, va)
                    if (new.table, new.targets) == (old.table, old.targets):
                        found[va] = new
                    else:
                        why = "unstable"
                except jumptables.Unproven as exc:
                    why = str(exc)
            if why:
                del found[va]
                self._drop_switch(fn, va, why)

    def _drop_switch(self, fn: Function, jump: int, why: str) -> None:
        for b in fn.blocks.values():
            if b.insns and b.insns[-1].addr == jump:
                b.edges = [e for e in b.edges if e[1] != "jump"]
                b.edges.append((f"indirect@{jump:X}", "jump_indirect"))
        self.result.unresolved.setdefault(fn.start, {})[jump] = why

    def _drop_overlapping_tables(self) -> None:
        """A table that runs into one found later was read too far."""
        if self._switches is None:
            return
        starts = sorted(self._switches.starts)
        for fn in self.result.functions.values():
            for switch in list(fn.switches):
                for lo, hi in self._switches.spans[switch.jump]:
                    i = bisect_right(starts, lo)
                    if i < len(starts) and starts[i] < hi:
                        fn.switches.remove(switch)
                        self._drop_switch(fn, switch.jump, "tables_overlap")
                        break
        self._switches = None

    def _decode_block(self, start: int, fn: Function,
                      worklist: list[int], visited: set[int]) -> Block | None:
        r = self.result
        is_exec = self.view.is_exec
        block = Block(start=start)
        va = start
        starts, functions = self._starts, r.functions
        for ins in self._insns_from(start):
            if not is_exec(ins.addr):
                break
            if (va in starts or va in functions) and self._other_start(va, fn):
                # ran into the next function, after a call that never returns
                # as a rule
                if block.edges[-1:] != [(va, "fallthrough")]:
                    block.edges.append((va, "fallthrough"))
                break
            block.insns.append(ins)
            r.insns_decoded += 1
            va = ins.end
            m = ins.mnemonic
            if m in _CALLS:
                self._handle_call(ins, fn, block)
            elif m in _JMPS:
                self._handle_jmp(ins, fn, block, worklist, visited)
                break
            elif m in _JCC:
                tgt = ins.imm()
                if tgt is not None:
                    block.edges.append((tgt, "jump"))
                    if tgt not in visited:
                        worklist.append(tgt)
                block.edges.append((ins.end, "fallthrough"))
                if ins.end not in visited:
                    worklist.append(ins.end)
                break
            elif m in _TERMINATORS:
                break
        block.end = va
        self._mark(start, va)
        return block

    # -- decoding ----------------------------------------------------------------
    def _insns_from(self, va: int) -> Iterator[Insn]:
        """The straight run at *va*, up to the first bytes that do not decode.
        Each address is decoded once, however many blocks run through it.

        The buffer is read in windows: a window starts where *va* maps and
        continues with the bytes that follow in the buffer. In a file layout
        those stop matching the addresses once the window runs past its
        section, so there is one table per VA-to-offset distance, not one per
        image.
        """
        view = self.view
        if self._read is None:
            from . import _csfast
            self._read = _csfast.open_reader(self.dec)
        while True:
            off = view.off_of(va)
            if off is None:
                return
            distance = off - va
            end = va + min(_WINDOW, len(view._data) - off)
            table = self._tables.setdefault(distance, {})
            first = va
            while True:
                ins = table.get(va)
                if ins is None:
                    at = va + distance
                    self._read(view._data[at:at + _BATCH_BYTES], va,
                               _BATCH_INSNS, table)
                    ins = table.get(va)
                if ins is None or va + ins.size > end:
                    break
                yield ins
                va = ins.end
            if va == first:     # nothing decodes here
                return

    def _drop_decodes(self) -> None:
        """Free the instruction tables and the reader's byte templates."""
        self._read = None
        self._tables = {}

    # -- instruction handlers ----------------------------------------------------
    def _record_refs(self, fn: Function) -> None:
        """The xrefs and data refs of *fn*. Read off its finished blocks, so a
        function recovered again leaves none behind."""
        r = self.result
        for b in fn.blocks.values():
            for ins in b.insns:
                self._collect_dataref(ins)
                m = ins.mnemonic
                if m in _CALLS:
                    dst = self._callee(ins)
                    if dst is None:
                        r.indirect_calls.append(ins.addr)
                    else:
                        r.add_xref(dst, ins.addr, "call")
                elif m in _JMPS and ins.imm() is None:
                    dst = self._callee(ins)
                    if dst is not None:
                        r.add_xref(dst, ins.addr, "call")

    def _collect_dataref(self, ins: Insn) -> None:
        mem = ins.mem()
        if not mem:
            return
        if mem["base"] == "rip" and not mem["index"]:
            target = ins.end + mem["disp"]
            if self.view.mapped(target) and not self.view.is_exec(target):
                self.result.data_refs.append(
                    {"from": ins.addr, "to": target})
                self.result.add_xref(target, ins.addr, "data")
        elif not mem["base"] and not mem["index"] and mem["disp"]:
            target = mem["disp"] & self._mask
            if self.view.mapped(target) and not self.view.is_exec(target):
                self.result.data_refs.append(
                    {"from": ins.addr, "to": target})
                self.result.add_xref(target, ins.addr, "data")

    def _callee(self, ins: Insn) -> int | str | None:
        """What a call or jmp names: its target, or dll!name through an import
        slot; None for any other pointer."""
        target = ins.imm()
        if target is not None:
            return target
        mem = ins.mem()
        if mem is None or mem["index"]:
            return None
        if mem["base"] == "rip":
            return self.view.iat_slots.get(ins.end + mem["disp"])
        if mem["base"]:
            return None
        return self.view.iat_slots.get(mem["disp"] & self._mask)

    def _handle_call(self, ins: Insn, fn: Function,
                     block: Block) -> None:
        dst = self._callee(ins)
        kind = "call"
        if dst is None:
            dst, kind = f"indirect@{ins.addr:X}", "call_indirect"
        block.edges.append((dst, kind))
        fn.calls.add(dst)
        block.edges.append((ins.end, "fallthrough"))
        # a call to the next instruction only reads eip
        if self._queue is not None and isinstance(dst, int) and dst != ins.end:
            self._add_start(dst, "call")
            if block.start <= dst < ins.addr:       # not marked as yet
                self._absorbed.add(dst)

    def _handle_jmp(self, ins: Insn, fn: Function, block: Block,
                    worklist: list[int], visited: set[int]) -> None:
        iv = ins.imm()
        if iv is not None:
            # Same-function loop/branch vs tail call: resolved post-pass;
            # optimistically treat as a block edge.
            block.edges.append((iv, "jump"))
            if iv not in visited:
                worklist.append(iv)
            return
        name = self._callee(ins)
        if name is not None:
            # import thunk: jmp qword [IAT] — a tail call into the dll
            block.edges.append((name, "tail_call"))
            fn.calls.add(name)
            return
        # a pointer, or a switch: _follow_switches decides
        block.edges.append((f"indirect@{ins.addr:X}", "jump_indirect"))

    # -- post-pass ------------------------------------------------------------------
    def _reclassify_tail_jumps(self) -> None:
        """A 'jump' edge whose target is another function's start is a tail
        call — fix the edge kind and record the call xref. Inside one .pdata
        family it is one function going on in another range: the edge stays a
        jump, and Analysis.continues keeps the way in."""
        r = self.result
        family = self.view.family_of
        starts = set(r.functions)
        for f in r.functions.values():
            tables = {s.jump for s in f.switches}   # a case is not a tail call
            for b in f.blocks.values():
                for i, (dst, kind) in enumerate(b.edges):
                    if kind not in ("jump", "fallthrough") \
                            or dst not in starts or dst == f.start:
                        continue
                    site = b.insns[-1].addr if b.insns else b.start
                    own = family(site)
                    if own is not None and own == family(dst):
                        if kind == "jump":
                            r.add_xref(dst, site, "jump")
                        if dst != own:  # back to the first range is a loop
                            r.continues.setdefault(f.start, set()).add(dst)
                    elif kind == "jump" and b.insns[-1].addr not in tables:
                        b.edges[i] = (dst, "tail_call")
                        f.calls.add(dst)
                        r.add_xref(dst, site, "call")
        for va, f in r.functions.items():
            f.xrefs_in = {x["from"] for x in r.xrefs_to.get(va, ())
                          if x["kind"] == "call"}


# ---------------------------------------------------------------------------
# Public helpers used by bin_manage / plugins.
# ---------------------------------------------------------------------------

def analyze_image(view: ImageView, *, seeds: Iterable[int] | None = None,
                  budget: int = ANALYSIS_BUDGET) -> Analysis:
    """One-shot: build an Engine on *view* and run recovery."""
    return Engine(view, budget=budget).analyze(seeds)


def wrap_blob(data: bytes, base_va: int = 0) -> ImageView:
    """Wrap a raw code blob (shellcode dump, in-memory region) as an
    ImageView so non-PE buffers analyze identically."""
    return ImageView(None, data=data, base_va=base_va)


def body_hash(fn: Function) -> str:
    """Normalized per-function fingerprint: mnemonic + operand *shape*
    (kind/width), immediates and displacements masked — a hot-patched
    function changes hash while a relocated copy doesn't."""
    import hashlib
    h = hashlib.sha256()
    for ins in fn.insns():
        h.update(ins.mnemonic.encode())
        for o in ins.ops:
            if o["kind"] == REG:
                h.update(f"r:{o['reg']}".encode())
            elif o["kind"] == IMM:
                h.update(b"i:*")
            else:
                h.update(f"m:{o.get('scale', 0)}:"
                         f"{1 if o.get('index') else 0}:"
                         f"{1 if o.get('base') else 0}".encode())
    return h.hexdigest()
