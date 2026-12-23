"""What the registers and stack slots of a driver function hold.

A forward data-flow over one function's blocks, for the values the driver
passes care about: constants (handler addresses), stack addresses, the
driver object, the IRP, its stack location and the IOCTL code. Only what holds
on every way into a block survives the join, so a reported fact is proven.
The one exception is ``assume_code``, see :meth:`Tracer.trace`.

A value is an int (a constant), a ``(kind, n)`` pair or ``("vec", lanes)``
for an SSE register. Kinds: ``sp``, ``drv``, ``irp``, ``irpsp``, ``req``
(anything else read from the request), ``dev`` (the device object and what is
read from it) are pointers, *n* bytes into the object (None: somewhere inside
it); ``code`` is the IOCTL code minus *n*; ``mem`` is data that is not the code:
read from a static, through an unknown pointer or behind a request pointer.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from .engine import _JCC, Function, ImageView, Insn

State = dict  # register name / stack offset / "flags" -> value

_POINTERS = ("sp", "drv", "irp", "irpsp", "req", "dev")
_NOT_CODE = ("dev", "mem")     # tags and states, whatever they are compared to
_REQUEST = ("irp", "irpsp", "req", "code")

_FAMILY: dict[str, str] = {}
_REG32: set[str] = set()
for _full, _d, _narrow in (
        [(f"r{c}x", f"e{c}x", (f"{c}x", f"{c}l", f"{c}h")) for c in "abcd"]
        + [(f"r{n}", f"e{n}", (n, f"{n}l")) for n in ("si", "di", "bp", "sp")]
        + [(f"r{n}", f"r{n}d", (f"r{n}w", f"r{n}b")) for n in range(8, 16)]):
    _FAMILY[_d] = _full
    _REG32.add(_d)
    for _n in _narrow:
        _FAMILY[_n] = _full

_VOLATILE = {8: ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"),
             4: ("rax", "rcx", "rdx")}
_XMM_VOLATILE = tuple(f"xmm{n}" for n in range(6))
_ARG_REGS = {8: ("rcx", "rdx", "r8", "r9"), 4: ("rcx", "rdx")}

VECTOR_MOVES = {"movaps", "movapd", "movups", "movupd", "movdqa", "movdqu"}
_EQUALITY = {"je", "jz", "jne", "jnz", "sete", "setne", "cmove", "cmovne"}
_KEEPS_FLAGS = {"mov", "movabs", "movzx", "movsx", "movsxd", "lea", "push",
                "pop", "nop", "jmp", "xchg", "not", "leave"} | VECTOR_MOVES
_WRITES_NOTHING = {"cmp", "test", "bt", "push", "jmp", "call", "nop", "ret"}
_IMPLICIT = {"cdqe": ("rax",), "cwde": ("rax",), "cbw": ("rax",),
             "cdq": ("rdx",), "cqo": ("rdx",), "mul": ("rax", "rdx"),
             "div": ("rax", "rdx"), "idiv": ("rax", "rdx"),
             "cpuid": ("rax", "rbx", "rcx", "rdx"), "rdtsc": ("rax", "rdx"),
             "rdmsr": ("rax", "rdx"), "cmpxchg": ("rax",)}
_SIZES = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}
# Where an alloca of unknown size moves the stack pointer: a region of its own.
_ALLOCA = 0x100000


def family(reg: str) -> str:
    """The 64-bit register *reg* is a part of."""
    return _FAMILY.get(reg, reg)


def kind(v: Any) -> str:
    return v[0] if isinstance(v, tuple) else ""


def size_of(ins: Insn) -> int:
    """Width of the memory operand, 0 when the instruction has none."""
    head, ptr, _ = ins.op_str.partition(" ptr")
    return _SIZES.get(head.split()[-1], 0) if ptr else 0


class Tracer:
    """Data-flow over the functions of one image."""

    def __init__(self, view: ImageView) -> None:
        self.view = view
        self.ptr = 4 if view.bits == 32 else 8
        self.mask = (1 << self.ptr * 8) - 1
        # IRP.Tail.Overlay.CurrentStackLocation and, in that
        # IO_STACK_LOCATION, Parameters.DeviceIoControl.IoControlCode
        self.irp_sp, self.sp_code = (0x60, 0x0C) if self.ptr == 4 \
            else (0xB8, 0x18)
        self.globals: set[int] = set()   # statics holding the driver object
        self._graphs: dict[int, dict] = {}

    # -- operands ------------------------------------------------------------
    def address(self, state: State, mem: dict, ins: Insn) -> Any:
        """An int, a ``(kind, n)`` pointer, or None."""
        base, index, disp = mem["base"], mem["index"], mem["disp"]
        if base == "rip":
            return ins.end + disp
        b = state.get(family(base)) if base else 0
        if index:
            i = state.get(family(index))
            if not isinstance(i, int):
                # an unknown index into the driver object: a loop over a table
                return ("drv", None) if kind(b) == "drv" else None
            disp += i * mem["scale"]
        if isinstance(b, int):
            return (b + disp) & self.mask
        if kind(b) in _POINTERS:
            return (b[0], None if b[1] is None else b[1] + disp)
        return None

    def _load(self, state: State, at: Any, size: int) -> Any:
        if isinstance(at, int):
            if at in self.view.iat_slots:
                return ("import", 0)
            return ("drv", 0) if at in self.globals else ("mem", 0)
        if at is None:
            return ("mem", 0)
        k = kind(at)
        if k == "sp":
            v = state.get(at[1])
            return v if size >= self.ptr else self._narrow(v)
        if k == "irp":
            return ("irpsp", 0) if at[1] == self.irp_sp else ("req", 0)
        if k == "irpsp":
            if at[1] == self.sp_code and size == 4:
                return ("code", 0)
            if at[1] in (self.ptr, 2 * self.ptr):
                return ("mem", 0)       # the two buffer lengths
            return ("req", 0)
        if k == "req" and size < self.ptr:
            return ("mem", 0)           # what a request pointer leads to
        return (k, 0) if k in ("req", "dev") else ("mem", 0)

    @staticmethod
    def _narrow(v: Any) -> Any:
        """What a 32-bit read or write keeps of a value on x64."""
        if isinstance(v, int):
            return v & 0xFFFFFFFF
        return v if kind(v) == "code" or kind(v) in _NOT_CODE else None

    def value(self, state: State, op: dict, ins: Insn) -> Any:
        if op["kind"] == "imm":
            return op["imm"] & self.mask
        if op["kind"] == "reg":
            reg = op["reg"]
            v = state.get(family(reg))
            if reg in _REG32:
                return v if self.ptr == 4 else self._narrow(v)
            return None if reg in _FAMILY else v
        return self._load(state, self.address(state, op, ins), size_of(ins))

    def _write(self, state: State, op: dict, v: Any, ins: Insn) -> None:
        if op["kind"] == "reg":
            reg = op["reg"]
            if reg in _REG32:
                v = v if self.ptr == 4 else self._narrow(v)
            elif reg in _FAMILY:
                v = None
            self._set(state, family(reg), v)
            return
        if op["kind"] != "mem":
            return          # an immediate is written nowhere (int 0x29)
        at = self.address(state, op, ins)
        if kind(at) == "sp" and at[1] is not None:
            size = size_of(ins) or self.ptr
            for k in range(at[1] - self.ptr + 1, at[1] + size):
                state.pop(k, None)
            if size == self.ptr:
                self._set(state, at[1], v)
            elif size == 4:
                self._set(state, at[1], self._narrow(v))
            elif kind(v) == "vec":
                for i, lane in enumerate(v[1]):
                    self._set(state, at[1] + i * self.ptr, lane)
        elif isinstance(at, int) and v == ("drv", 0):
            self.globals.add(at)

    @staticmethod
    def _set(state: State, key: Any, v: Any) -> None:
        if v is None:
            state.pop(key, None)
        else:
            state[key] = v

    # -- transfer ------------------------------------------------------------
    def step(self, state: State, ins: Insn, assume_code: bool = False) -> None:
        """Apply *ins* to *state*. ``state["flags"]`` is ``(value, site)`` of
        the last compare: the code that would set ZF, ``je``/``jne`` act on
        it."""
        m, ops = ins.mnemonic.removeprefix("lock "), ins.ops
        if m in _JCC or m.startswith("set") or m.startswith("cmov"):
            if m.startswith(("set", "cmov")) and ops:
                old = self.value(state, ops[0], ins)
                new = self.value(state, ops[1], ins) if len(ops) > 1 else None
                self._write(state, ops[0], old if old == new else None, ins)
            return
        if m not in _KEEPS_FLAGS:
            state.pop("flags", None)
        if m == "call":
            self._call(state)
        elif m in ("mov", "movabs"):
            self._write(state, ops[0], self.value(state, ops[1], ins), ins)
        elif m in ("movzx", "movsx", "movsxd"):
            v = self.value(state, ops[1], ins)
            if ops[1]["kind"] == "reg" and m != "movsxd":
                v = None
            self._write(state, ops[0], v, ins)
        elif m == "lea":
            self._lea(state, ins, assume_code)
        elif m in ("add", "sub", "inc", "dec"):
            self._arith(state, ins, assume_code)
        elif m == "and" and ops[0].get("reg") in ("rsp", "esp"):
            self._alloca(state)
        elif m == "cmp":
            self._compare(state, ins, assume_code)
        elif m == "test":
            v = self.value(state, ops[0], ins)
            if ops[0] == ops[1] and kind(v) == "code":
                state["flags"] = (v[1], ins.addr)
        elif m == "xor" and ops[0]["kind"] == "reg" and ops[0] == ops[1]:
            self._write(state, ops[0], 0, ins)
        elif m in ("push", "pop", "leave"):
            self._stack(state, ins)
        elif m == "xchg":
            a, b = (self.value(state, o, ins) for o in ops)
            self._write(state, ops[0], b, ins)
            self._write(state, ops[1], a, ins)
        elif m == "xadd":
            for op in ops:
                self._write(state, op, None, ins)
        elif m.startswith("rep"):
            moved = ("rcx", "rdi") if "stos" in m else ("rcx", "rsi", "rdi")
            for r in moved:
                state.pop(r, None)
        elif ops and any(o.get("reg", "").startswith("xmm") for o in ops):
            self._vector(state, ins)
        else:
            for r in _IMPLICIT.get(m, ()):
                state.pop(r, None)
            if m == "imul" and len(ops) == 1:
                state.pop("rax", None)
                state.pop("rdx", None)
            elif ops and m not in _WRITES_NOTHING:
                self._write(state, ops[0], None, ins)

    def _call(self, state: State) -> None:
        for r in _VOLATILE[self.ptr] + _XMM_VOLATILE:
            state.pop(r, None)
        sp = state.get("rsp")
        if sp and self.ptr == 8:    # the callee's home space
            for k in range(sp[1], sp[1] + 0x20, 8):
                state.pop(k, None)

    def _lea(self, state: State, ins: Insn, assume_code: bool) -> None:
        dst, mem = ins.ops[0], ins.ops[1]
        v = self.address(state, mem, ins)
        if v is None and mem["base"] and not mem["index"]:
            src = state.get(family(mem["base"]))
            if kind(src) == "code":
                v = ("code", (src[1] - mem["disp"]) & 0xFFFFFFFF)
            elif (assume_code and dst["reg"] in _REG32
                    and mem["disp"] <= -0x10000):
                v = ("code", -mem["disp"] & 0xFFFFFFFF)
        self._write(state, dst, v, ins)

    def _alloca(self, state: State) -> None:
        sp = state.get("rsp")
        if sp:
            state["rsp"] = ("sp", sp[1] - _ALLOCA)

    def _arith(self, state: State, ins: Insn, assume_code: bool) -> None:
        dst = ins.ops[0]
        step = 1 if ins.mnemonic in ("inc", "dec") else ins.imm()
        v = self.value(state, dst, ins) if dst["kind"] == "reg" else None
        if dst["kind"] != "reg":
            self._write(state, dst, None, ins)
            return
        if step is None:
            if dst["reg"] in ("rsp", "esp"):
                self._alloca(state)
                return
            v = state.get(family(dst["reg"]))
            self._write(state, dst,
                        ("drv", None) if kind(v) == "drv" else None, ins)
            return
        # in every case the result is "old value minus delta"
        delta = step if ins.mnemonic in ("sub", "dec") else -step
        if kind(v) == "code" or (
                v is None and assume_code and dst["reg"] in _REG32
                and ins.mnemonic in ("sub", "add")
                and delta & 0xFFFFFFFF >= 0x10000):
            bias = ((v[1] if v else 0) + delta) & 0xFFFFFFFF
            v = ("code", bias)
            state["flags"] = (bias, ins.addr)
        elif isinstance(v, int):
            v = (v - delta) & self.mask
        elif kind(v) in _POINTERS:
            v = v if v[1] is None else (v[0], v[1] - delta)
        else:
            v = None
        self._write(state, dst, v, ins)

    def _compare(self, state: State, ins: Insn, assume_code: bool) -> None:
        other = ins.ops[1]
        k = self.value(state, other, ins) \
            if other["kind"] in ("imm", "reg") else None
        if not isinstance(k, int):
            return
        op = ins.ops[0]
        v = self.value(state, op, ins)
        if kind(v) == "code":
            state["flags"] = ((v[1] + k) & 0xFFFFFFFF, ins.addr)
        elif (assume_code and not isinstance(v, int) and kind(v) not in _NOT_CODE
                and (op.get("reg") in _REG32 or size_of(ins) == 4)):
            state["flags"] = (k & 0xFFFFFFFF, ins.addr)

    def _stack(self, state: State, ins: Insn) -> None:
        if ins.mnemonic == "leave":
            self._set(state, "rsp", state.get("rbp"))
        v = None
        if ins.mnemonic == "push":
            v = self.value(state, ins.ops[0], ins)
        sp = state.get("rsp")
        if not sp:
            if ins.mnemonic == "pop":
                self._write(state, ins.ops[0], None, ins)
            return
        if ins.mnemonic == "push":
            state["rsp"] = ("sp", sp[1] - self.ptr)
            self._set(state, sp[1] - self.ptr, v)
            return
        state["rsp"] = ("sp", sp[1] + self.ptr)
        if ins.mnemonic == "leave":
            self._set(state, "rbp", state.get(sp[1]))
        else:
            self._write(state, ins.ops[0], state.get(sp[1]), ins)

    def _vector(self, state: State, ins: Insn) -> None:
        """Just enough SSE to see two or four equal or neighbouring table
        slots stored at once."""
        m, ops = ins.mnemonic, ins.ops
        dst = ops[0]
        lanes = 16 // self.ptr
        src = None
        if len(ops) > 1 and ops[1]["kind"] == "reg":
            src = state.get(ops[1]["reg"]) if ops[1]["reg"].startswith("xmm") \
                else self.value(state, ops[1], ins)
        out = None
        if dst["kind"] == "mem":
            if m in VECTOR_MOVES:
                out = src
            elif m in ("movq", "movsd") and kind(src) == "vec" \
                    and self.ptr == 8:
                out = src[1][0]
            self._write(state, dst, out, ins)
            return
        old = state.get(dst.get("reg"))
        if m in VECTOR_MOVES:
            out = src
        elif m in ("movq", "movd") and dst["reg"].startswith("xmm"):
            if (m == "movq") == (self.ptr == 8):
                out = ("vec", (src,) + (None,) * (lanes - 1))
        elif m in ("punpcklqdq", "movlhps", "unpcklpd") and self.ptr == 8:
            if kind(old) == "vec" and kind(src) == "vec":
                out = ("vec", (old[1][0], src[1][0]))
        elif m == "movddup" and kind(src) == "vec" and self.ptr == 8:
            out = ("vec", (src[1][0],) * 2)
        elif m == "pshufd" and kind(src) == "vec":
            if ins.imm() == (0 if self.ptr == 4 else 0x44):
                out = ("vec", (src[1][0],) * lanes)
        elif m in ("xorps", "pxor") and ops[0] == ops[1]:
            out = ("vec", (0,) * lanes)
        self._write(state, dst, out, ins)

    # -- functions -----------------------------------------------------------
    def call_args(self, state: State, *, tail: bool = False) -> State:
        """What a function called (or, *tail*, jumped to) from *state* finds
        in its argument registers and stack slots."""
        def passed(v: Any) -> bool:
            if isinstance(v, int):
                return self.view.is_exec(v)
            return kind(v) == "drv" or kind(v) in _REQUEST

        out = {r: state[r] for r in _ARG_REGS[self.ptr] if passed(state.get(r))}
        sp = state.get("rsp")
        if sp:
            shift = 0 if tail else self.ptr     # the return address
            for k, v in state.items():
                if isinstance(k, int) and passed(v):
                    at = k - sp[1] + shift
                    if self.ptr <= at < 0x80:
                        out[at] = v
        out["rsp"] = ("sp", 0)
        return out

    def dispatch_args(self) -> State:
        """Entry state of a dispatch routine ``(DeviceObject, Irp)``."""
        dev, irp = ("dev", 0), ("irp", 0)
        if self.ptr == 8:
            return {"rsp": ("sp", 0), "rcx": dev, "rdx": irp}
        return {"rsp": ("sp", 0), 4: dev, 8: irp}

    def entry_args(self) -> State:
        """Entry state of ``DriverEntry(DriverObject, RegistryPath)``."""
        drv = ("drv", 0)
        if self.ptr == 8:
            return {"rsp": ("sp", 0), "rcx": drv}
        return {"rsp": ("sp", 0), 4: drv}

    def _graph(self, fn: Function) -> dict:
        """``{block start: (instructions, successors)}``. The engine's blocks
        are straight runs that may pass another block's start: cut there.
        Only what a jump or fall-through reaches from the start: the engine
        also keeps the blocks of a tail-called function on occasion."""
        graph = self._graphs.get(fn.start)
        if graph is None:
            graph = self._graphs[fn.start] = {}
            for start, block in fn.blocks.items():
                insns: list[Insn] = []
                succ: list[int] = []
                for ins in block.insns:
                    if ins.addr != start and ins.addr in fn.blocks:
                        succ = [ins.addr]
                        break
                    insns.append(ins)
                else:
                    succ = [d for d, k in block.edges
                            if k == "jump" and d in fn.blocks]
                    if insns and insns[-1].mnemonic in _JCC \
                            and insns[-1].end in fn.blocks:
                        succ.append(insns[-1].end)
                graph[start] = (insns, succ)
            todo = [fn.start] if fn.start in graph else []
            seen = set(todo)
            while todo:
                for s in graph[todo.pop()][1]:
                    if s not in seen:
                        seen.add(s)
                        todo.append(s)
            graph = self._graphs[fn.start] = {s: graph[s] for s in seen}
        return graph

    def addresses(self, fn: Function) -> set[int]:
        """The instructions that are *fn*'s own."""
        return {i.addr for insns, _ in self._graph(fn).values()
                for i in insns}

    def trace(self, fn: Function, entry: State, *,
              assume_code: bool = False) -> Iterator[tuple[Insn, State]]:
        """``(instruction, state before it)`` in block order. The state is
        only valid until the next item.

        *assume_code* (for a dispatch routine) takes any 32-bit value that is
        compared with, or reduced by, a large constant to be the IOCTL code.
        """
        graph = self._graph(fn)
        before = {fn.start: dict(entry)}
        todo = [fn.start] if fn.start in graph else []
        while todo:
            start = todo.pop()
            insns, succ = graph[start]
            state = dict(before[start])
            for ins in insns:
                self.step(state, ins, assume_code)
            for s in succ:
                old = before.get(s)
                new = dict(state) if old is None else _meet(old, state)
                if new != old:
                    before[s] = new
                    todo.append(s)
        for start in sorted(graph):
            state = dict(before[start])
            for ins in graph[start][0]:
                yield ins, state
                self.step(state, ins, assume_code)

    def tested_value(self, state: State,
                     ins: Insn) -> tuple[int, int] | None:
        """``(code, compare site)`` when *ins* acts on the code being equal to
        a constant."""
        return state.get("flags") if ins.mnemonic in _EQUALITY else None


def _meet(a: State, b: State) -> State:
    out = {}
    for k, v in a.items():
        w = b.get(k)
        if v == w:
            out[k] = v
        elif kind(v) == "drv" and kind(w) == "drv":
            out[k] = ("drv", None)      # a pointer walking a table
    return out
