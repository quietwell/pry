"""Bare Unicorn backend — raw CPU, no Windows API veneer."""

from __future__ import annotations

import re
import time
from typing import Any

from ..codegen import CodegenUnavailable, _load_capstone, _load_unicorn
from .base import _Engine, _EventLog, callee_pops

# --- Unicorn backend (raw CPU) --------------------------------------------

# Names 32-bit mode does not have: unicorn takes a write to them and drops it.
_X64_ONLY_REGS = re.compile(
    r"r(ax|bx|cx|dx|si|di|sp|bp|ip|flags|\d+[dwb]?)|sil|dil|spl|bpl"
    r"|[fg]s_base|[xy]mm(8|9|1[0-5])")


class _UnicornEngine(_Engine):
    """Bare Unicorn engine — no OS emulation. Enough for shellcode that
    doesn't touch the Windows API.
    """

    kind = "unicorn"
    # Base VA for the shellcode region and initial stack. Kept low enough
    # to interoperate with typical x86 tests and high enough on x64 to
    # look "userlandy".
    _SHELLCODE_BASE_X64 = 0x140001000
    _SHELLCODE_BASE_X86 = 0x00401000
    _STACK_TOP_X64 = 0x00007FFF_00000000
    _STACK_TOP_X86 = 0x7FFF_0000
    _STACK_SIZE = 0x10000
    # Return address of the entry's stack frame: arriving there is the end of
    # the code. Nothing is mapped there.
    _SENTINEL_X64 = 0x00007FFF_FFFFF000
    _SENTINEL_X86 = 0xFFFF_F000
    # Unicorn executes and accesses guest memory through 52 bits of the
    # address only, so memory at a kernel VA has to sit at those bits.
    _VA_MASK = (1 << 52) - 1

    def __init__(self, arch: str) -> None:
        uc = _load_unicorn()
        self._uc_mod = uc
        self.arch = self.code_arch = arch
        x86 = uc.x86_const
        if arch == "x64":
            mode = uc.UC_MODE_64
            self._ptr = 8
            self._ip = x86.UC_X86_REG_RIP
            self._sp = x86.UC_X86_REG_RSP
            self._ax = x86.UC_X86_REG_RAX
            self._stack_top = self._STACK_TOP_X64
            self._sentinel = self._SENTINEL_X64
        elif arch == "x86":
            mode = uc.UC_MODE_32
            self._ptr = 4
            self._ip = x86.UC_X86_REG_EIP
            self._sp = x86.UC_X86_REG_ESP
            self._ax = x86.UC_X86_REG_EAX
            self._stack_top = self._STACK_TOP_X86
            self._sentinel = self._SENTINEL_X86
        else:
            raise ValueError(f"unicorn engine: unsupported arch {arch!r}")
        self._eng = uc.Uc(uc.UC_ARCH_X86, mode)
        self._hooks: dict[str, Any] = {}
        self._hook_seq = 0
        self._log = _EventLog()
        # What the hooks below noted during the current emu_start.
        self._block = (0, 0)          # last basic block entered
        self._jumped_from: int | None = None
        self._bad_address: int | None = None
        self._bad_stack: int | None = None
        self._syscall: int | None = None
        # Set when the code ended: which of "ip" / "sp" the next run resets.
        self._restart: set[str] = set()
        self._first_ip = 0            # start over here when nothing is loaded
        self._eng.hook_add(uc.UC_HOOK_BLOCK, self._on_block)
        self._eng.hook_add(uc.UC_HOOK_MEM_INVALID, self._on_bad_access)
        for insn in (x86.UC_X86_INS_SYSCALL, x86.UC_X86_INS_SYSENTER):
            self._eng.hook_add(uc.UC_HOOK_INSN, self._on_syscall, None, 1, 0,
                               insn)
        # Pre-map a stack so shellcode has somewhere to push.
        self._reset_stack()

    # --- register helpers -------------------------------------------------

    _X64_REGS = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "rip", "rflags",
    ]
    _X86_REGS = ["eax", "ebx", "ecx", "edx", "esi", "edi", "esp",
                  "ebp", "eip", "eflags"]

    def _reg_id(self, name: str) -> int:
        x86 = self._uc_mod.x86_const
        val = getattr(x86, f"UC_X86_REG_{name.upper()}", None)
        if (val is None or name.upper() in ("INVALID", "ENDING")
                or (self.arch == "x86"
                    and _X64_ONLY_REGS.fullmatch(name.lower()))):
            raise ValueError(f"unknown register {name!r} on {self.arch}")
        return val

    def _reset_stack(self) -> None:
        """Stack pointer and return sentinel, as a caller leaves them."""
        self.map_missing(self._stack_top - self._STACK_SIZE, self._STACK_SIZE)
        slot = self._stack_top - 0x100 - self._ptr
        self._eng.mem_write(slot,
                            self._sentinel.to_bytes(self._ptr, "little"))
        self._eng.reg_write(self._sp, slot)

    # --- shellcode loading ------------------------------------------------

    def load_shellcode(self, data: bytes, entry: int) -> int:
        if not entry:
            entry = (self._SHELLCODE_BASE_X64 if self.arch == "x64"
                      else self._SHELLCODE_BASE_X86)
        self.map_missing(entry, max(len(data), 1))
        self.mem_write(entry, data)
        self._reset_stack()
        self._eng.reg_write(self._ip, entry)
        self._restart.clear()
        self.entry = entry
        self.loaded = "shellcode"
        return entry

    def load_pe(self, path: str, cmdline: str = "") -> int:
        raise CodegenUnavailable("unicorn engine: load_pe requires "
                                  "the speakeasy backend (image loader "
                                  "+ import stubs)")

    # --- execution --------------------------------------------------------

    # Applied when a caller passes neither timeout_s nor max_ins: unicorn
    # treats 0/0 as "run forever", and a `jmp $` would then pin a worker
    # thread (and the session lock) for the life of the process.
    DEFAULT_RUN_TIMEOUT_S = 10.0

    def run(self, *, until: int = 0, max_ins: int = 0,
            timeout_s: float = 0.0) -> dict[str, Any]:
        if max_ins < 0 or timeout_s < 0:
            raise ValueError("max_ins and timeout_s cannot be negative")
        defaulted = not timeout_s and not max_ins
        if defaulted:
            timeout_s = self.DEFAULT_RUN_TIMEOUT_S
        out = self._run(int(until), int(max_ins), float(timeout_s),
                        "instruction_limit")
        if defaulted:
            out["limits_defaulted"] = {"timeout_s": timeout_s}
        return out

    def step(self, n: int = 1) -> dict[str, Any]:
        if n < 1:
            raise ValueError("step: n must be 1 or more")
        # A time limit costs unicorn a timer thread (~15 ms a call on
        # Windows): only a count large enough to take long gets one.
        timeout_s = self.DEFAULT_RUN_TIMEOUT_S if n > 100_000 else 0.0
        return self._run(0, int(n), timeout_s, "stepped")

    def _run(self, until: int, max_ins: int, timeout_s: float,
             used_up: str) -> dict[str, Any]:
        """``used_up`` is the halt_reason for having run ``max_ins``."""
        eng = self._eng
        if "sp" in self._restart:
            self._reset_stack()
        if "ip" in self._restart:
            eng.reg_write(self._ip, self.entry or self._first_ip)
        self._restart.clear()
        self._log.reset()
        begin = eng.reg_read(self._ip)
        started = time.monotonic()
        reason = error = None
        count = max_ins
        if until and begin == until:
            # One instruction off `until` first: the caller wants the next
            # arrival.
            reason, error = self._emulate(0, 1, timeout_s)
            if reason is None:
                if eng.reg_read(self._ip) == until:
                    reason = "until_reached"
                elif max_ins == 1:
                    reason = used_up
                elif max_ins:
                    count -= 1
        if reason is None:
            left = timeout_s and max(timeout_s - (time.monotonic() - started),
                                     0.001)
            reason, error = self._emulate(until, count, left)
            reason = reason or used_up
        if reason == "ok":
            self._restart = {"ip", "sp"}
        out: dict[str, Any] = {
            "halt_reason": reason,
            "start_ip": begin,
            "end_ip": eng.reg_read(self._ip),
            "duration_s": round(time.monotonic() - started, 6),
            **self._log.report(),
        }
        if error:
            out["errors"] = [error]
        if reason not in ("ok", "until_reached", "stepped"):
            out["warnings"] = [
                f"the emulated code did not run to completion: {reason}"]
        return out

    def _emulate(self, until: int, count: int, timeout_s: float,
                 ) -> tuple[str | None, dict[str, Any] | None]:
        """One ``emu_start``: why it stopped (None: ``count`` ran out) and,
        when the CPU faulted, the error row."""
        uc, eng = self._uc_mod, self._eng
        self._block = (0, 0)
        self._jumped_from = self._bad_address = None
        self._bad_stack = self._syscall = None
        # Translated blocks outlive a run, and do not see a count, hook,
        # `until` or host write that is newer than they are.
        eng.ctl_flush_tb()
        failure = None
        try:
            eng.emu_start(eng.reg_read(self._ip), until or self._sentinel,
                          timeout=int(timeout_s * 1_000_000), count=count)
        except uc.UcError as exc:
            failure = exc
        pc = eng.reg_read(self._ip)
        if self._syscall is not None:
            return "unhandled_interrupt: syscall", {
                "type": "unhandled_interrupt", "pc": self._syscall}
        if self._bad_stack is not None:
            return "invalid_read", {"type": "invalid_read", "pc": pc,
                                    "address": self._bad_stack}
        # Arriving somewhere counts even when nothing is mapped there.
        if failure is None or failure.errno == uc.UC_ERR_FETCH_UNMAPPED:
            if until and pc == until:
                return "until_reached", None
            if pc == self._sentinel:
                return "ok", None
        if failure is not None:
            return self._fault(failure, pc)
        if eng.query(uc.UC_QUERY_TIMEOUT):
            return "time_limit", None
        if count and not self._halted_at(pc):
            return None, None
        return "halted", None

    def _fault(self, failure: Any, pc: int) -> tuple[str, dict[str, Any]]:
        uc = self._uc_mod
        fetch = {uc.UC_ERR_FETCH_UNMAPPED: "invalid_fetch",
                 uc.UC_ERR_FETCH_PROT: "invalid_protect_fetch"}
        data = {uc.UC_ERR_READ_UNMAPPED: "invalid_read",
                uc.UC_ERR_WRITE_UNMAPPED: "invalid_write",
                uc.UC_ERR_READ_PROT: "invalid_protect_read",
                uc.UC_ERR_WRITE_PROT: "invalid_protect_write"}
        if failure.errno in fetch:
            kind = fetch[failure.errno]
            # rip is already at the target: name the instruction that went
            # there.
            source = self._jumped_from
            if source is None:
                last = self._last_insn()
                source = last.address if last else pc
            return (f"{kind}: {pc:#x}",
                    {"type": kind, "pc": source, "address": pc})
        if failure.errno in data:
            kind = data[failure.errno]
            row: dict[str, Any] = {"type": kind, "pc": pc}
            if self._bad_address is not None:
                row["address"] = self._full_va(self._bad_address)
            return kind, row
        if failure.errno == uc.UC_ERR_INSN_INVALID:
            kind = "invalid_instruction"
        elif failure.errno == uc.UC_ERR_EXCEPTION:
            kind = "unhandled_interrupt"
            # after an `int n` rip is already behind it
            last = self._last_insn()
            if (last and last.mnemonic.startswith("int")
                    and last.address + last.size == pc):
                pc = last.address
        else:
            kind = str(failure)
        return kind, {"type": kind, "pc": pc}

    def _halted_at(self, pc: int) -> bool:
        """Did a ``hlt`` just leave the CPU at *pc*? Unicorn returns from
        one as it does from a used-up count."""
        last = self._last_insn()
        return (last is not None and last.mnemonic == "hlt"
                and last.address + last.size == pc)

    def _disasm(self, code: bytes, address: int):
        cs = _load_capstone()
        mode = cs.CS_MODE_64 if self.arch == "x64" else cs.CS_MODE_32
        return cs.Cs(cs.CS_ARCH_X86, mode).disasm(code, address)

    def _code_at(self, address: int, limit: int) -> bytes:
        """Up to *limit* bytes from *address*, within its mapping."""
        masked = address & self._VA_MASK
        for begin, last, _prot in self._eng.mem_regions():
            if begin <= masked <= last:
                return self.mem_read(address, min(last + 1 - masked, limit))
        return b""

    def _last_insn(self):
        """Last instruction of the last basic block entered, or None."""
        address, size = self._block
        last = None
        for last in self._disasm(self._code_at(address, size), address):
            pass
        return last

    def _full_va(self, address: int) -> int:
        """The kernel address behind a masked one (see ``_VA_MASK``)."""
        if self.arch == "x64" and address >> 47 == 0x1F:
            return address | 0xFFF0_0000_0000_0000
        return address

    def _on_block(self, _uc, address: int, size: int, _user) -> None:
        self._block = (address, size)
        self._jumped_from = None

    def _on_bad_access(self, _uc, _access, address: int, _size, _value,
                       _user) -> bool:
        self._bad_address = address
        return False

    def _on_syscall(self, mu, _user) -> None:
        # No OS here to serve it: going on would fake its result.
        self._syscall = mu.reg_read(self._ip)
        mu.emu_stop()

    # --- regs -------------------------------------------------------------

    def read_regs(self) -> dict[str, int]:
        names = self._X64_REGS if self.arch == "x64" else self._X86_REGS
        return {r: int(self._eng.reg_read(self._reg_id(r))) for r in names}

    def write_regs(self, regs: dict[str, int]) -> None:
        todo = []
        for k, v in regs.items():
            try:
                iv = int(v, 0) if isinstance(v, str) else int(v)
            except Exception as exc:
                raise ValueError(f"regs: {k}={v!r} not a valid int/hex") from exc
            todo.append((k.lower(), self._reg_id(k), iv))
        # all of them are known good before the first one is written
        for name, reg, value in todo:
            self._eng.reg_write(reg, value)
            if name in ("rip", "eip", "ip"):
                self._restart.discard("ip")
                self._first_ip = value
            elif name in ("rsp", "esp", "sp"):
                self._restart.discard("sp")

    # --- memory -----------------------------------------------------------

    @staticmethod
    def _require_aligned(address: int) -> None:
        if address % 0x1000:
            raise ValueError("address must be page-aligned (0x1000)")

    def mem_map(self, address: int, size: int, prot: str = "rwx",
                label: str = "") -> None:
        uc = self._uc_mod
        p = 0
        if "r" in prot: p |= uc.UC_PROT_READ
        if "w" in prot: p |= uc.UC_PROT_WRITE
        if "x" in prot: p |= uc.UC_PROT_EXEC
        if p == 0:
            p = uc.UC_PROT_ALL
        self._require_aligned(address)
        # Round size up to page.
        size = (size + 0xFFF) & ~0xFFF
        self._eng.mem_map(address & self._VA_MASK, size, p)

    def map_missing(self, address: int, size: int) -> None:
        """Map (rwx) whatever pages under ``[address, address+size)`` are
        not mapped yet."""
        address &= self._VA_MASK
        at = address & ~0xFFF
        end = (address + size + 0xFFF) & ~0xFFF
        for begin, last, _prot in sorted(self._eng.mem_regions()):
            if last < at or begin >= end:
                continue
            if begin > at:
                self._eng.mem_map(at, begin - at)
            at = last + 1
        if at < end:
            self._eng.mem_map(at, end - at)

    def mem_unmap(self, address: int, size: int) -> None:
        uc = self._uc_mod
        self._require_aligned(address)
        size = (size + 0xFFF) & ~0xFFF
        try:
            self._eng.mem_unmap(address & self._VA_MASK, size)
        except uc.UcError as exc:
            if exc.errno != uc.UC_ERR_NOMEM:
                raise
            raise ValueError(
                f"0x{address:x}+0x{size:x} is not mapped throughout: nothing "
                "was unmapped") from exc

    def mem_read(self, address: int, size: int) -> bytes:
        return bytes(self._eng.mem_read(address & self._VA_MASK, size))

    def mem_write(self, address: int, data: bytes) -> int:
        self._eng.mem_write(address & self._VA_MASK, bytes(data))
        return len(data)

    # --- hooks ------------------------------------------------------------

    def add_hook(self, spec: dict[str, Any]) -> str:
        # Unicorn engine only supports address hooks (no API surface).
        uc = self._uc_mod
        kind = spec.get("kind", "addr")
        if kind != "addr":
            raise ValueError(f"unicorn engine: hook kind={kind!r} not "
                              "supported (use engine=speakeasy for API hooks)")
        addr = int(str(spec.get("address") or 0), 0)
        if not addr:
            raise ValueError("address hook: pass address=")
        action = spec.get("action", "log")
        if action not in ("log", "skip", "return"):
            raise ValueError(f"hook action {action!r}: log, skip or return")
        if spec.get("on", "pre") != "pre":
            raise ValueError("an address hook fires before its instruction: "
                             "only on='pre'")
        value = spec.get("return_value")
        if value is not None:
            value = int(str(value), 0) & ((1 << 8 * self._ptr) - 1)

        def _cb(mu, address, size, _user):
            self._log.add({"kind": "addr_hook", "address": address})
            # an earlier hook on this address may have moved execution on
            if action == "log" or mu.reg_read(self._ip) != address:
                return
            if action == "return":
                self._return_from(address, value)
                return
            if size > 15:   # unicorn has no size for what it cannot decode
                insn = next(
                    self._disasm(self._code_at(address, 15), address), None)
                size = insn.size if insn else 0
            if size:
                mu.reg_write(self._ip, address + size)

        h = self._eng.hook_add(uc.UC_HOOK_CODE, _cb, begin=addr, end=addr)
        self._hook_seq += 1
        hid = f"h{self._hook_seq:04d}"
        self._hooks[hid] = h
        return hid

    def _return_from(self, address: int, value: int | None) -> None:
        """What the ``ret`` of the function at *address* would do."""
        mu = self._eng
        sp = mu.reg_read(self._sp)
        try:
            target = int.from_bytes(self.mem_read(sp, self._ptr), "little")
        except self._uc_mod.UcError:
            self._bad_stack = sp
            mu.emu_stop()
            return
        # a stdcall function's `ret N` takes its arguments off too
        pops = (callee_pops(self._code_at(address, 0x10000), address, "x86")
                if self.arch == "x86" else 0)
        mu.reg_write(self._sp, sp + self._ptr + pops)
        if value is not None:
            mu.reg_write(self._ax, value)
        self._jumped_from = address
        mu.reg_write(self._ip, target)

    def remove_hook(self, hook_id: str) -> bool:
        h = self._hooks.pop(hook_id, None)
        if h is None:
            return False
        self._eng.hook_del(h)
        return True

    def uc_hook(self, hook_type: int, callback: Any) -> Any:
        """Register a raw Uc hook and return the engine handle.

        For analysis passes that need coverage the session-level hook
        registry doesn't model (``UC_HOOK_MEM_WRITE`` /
        ``UC_HOOK_MEM_UNMAPPED`` — see ``analysis/rop_emu.py``). Delete
        with :meth:`uc_hook_del`.
        """
        return self._eng.hook_add(hook_type, callback)

    def uc_hook_del(self, handle: Any) -> None:
        try:
            self._eng.hook_del(handle)
        except Exception:  # pragma: no cover
            pass

    # --- snapshots --------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        # The whole machine: CPU context and every mapping as unicorn has it.
        regions = [
            (begin, prot, bytes(self._eng.mem_read(begin, last + 1 - begin)))
            for begin, last, prot in self._eng.mem_regions()]
        return {"context": self._eng.context_save(), "regions": regions,
                "arch": self.arch, "entry": self.entry,
                "loaded": self.loaded, "first_ip": self._first_ip,
                "restart": set(self._restart)}

    def restore(self, snap: dict[str, Any]) -> None:
        for begin, last, _prot in list(self._eng.mem_regions()):
            self._eng.mem_unmap(begin, last + 1 - begin)
        for begin, prot, data in snap["regions"]:
            self._eng.mem_map(begin, len(data), prot)
            self._eng.mem_write(begin, data)
        self._eng.context_restore(snap["context"])
        self.entry = snap["entry"]
        self.loaded = snap["loaded"]
        self._first_ip = snap["first_ip"]
        self._restart = set(snap["restart"])

    def close(self) -> None:
        # Unicorn instances free on GC; drop the handle explicitly.
        self._eng = None
