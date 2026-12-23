"""Kernel-driver surface analysis — the static half of `knife drv`.

Recovers from a driver image (file or in-memory dump):

* plausibility — native subsystem OR imports from ntoskrnl/hal/ndis
* device names — ``\\Device\\`` / ``\\DosDevices\\`` / ``\\??\\`` / ``\\\\.\\``
  strings with xref counts and a ``created`` flag when a referencing
  function also calls ``IoCreateDevice*`` / ``IoCreateSymbolicLink``
* IRP dispatch — the driver object is followed from DriverEntry through its
  direct calls; stores into its ``MajorFunction`` table (single slots, loops
  and ``rep stos`` fills) are ``proven`` handlers. When that finds no
  device-control handler, a store of a function at its offset into an
  unidentified object is reported as ``heuristic``
* FastIoDispatch — the FAST_IO_DISPATCH table stored into the driver object
  (27 named slots)
* IOCTL surface — constants the code is tested for equality with and
  jump-table case values, inside the device-control handler(s) and what they
  pass the request on to, decoded via ``conversions.ioctl``
* kernel primitives — import-name match against the BYOVD-relevant API
  classes (physmem map, arbitrary R/W, callbacks, loader, io-port)
  resolved to real call sites via the engine's xref table

Reachability is evidence-honest: primitives are ``confirmed_direct`` when
a call site sits in a function reachable from entry/IRP roots by direct
edges, else ``unresolved``. Never "unreachable".
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter, deque
from typing import Any, Iterator

from ..mcp import _coverage
from .audit import reached
from .driver_flow import VECTOR_MOVES, State, Tracer, family, kind
from .engine import Analysis, Engine, Function, ImageView, Insn
from .reachability import Reachability

# _DRIVER_OBJECT x64 offsets (WDK; stable since Vista).
DO_DEVICE_OBJECT = 0x08
DO_DRIVER_START = 0x18
DO_DRIVER_SIZE = 0x20
DO_DRIVER_EXTENSION = 0x30
DO_DRIVER_NAME = 0x38      # UNICODE_STRING
DO_HARDWARE_DATABASE = 0x48
DO_FASTIO_DISPATCH = 0x50
DO_DRIVER_INIT = 0x58
DO_DRIVER_STARTIO = 0x60
DO_DRIVER_UNLOAD = 0x68
DO_MAJOR_FUNCTION_BASE = 0x70
DO_MAJOR_FUNCTION_COUNT = 28
# the 32-bit _DRIVER_OBJECT
DO32_FASTIO_DISPATCH = 0x28
DO32_MAJOR_FUNCTION_BASE = 0x38

_DEVICE_CONTROL_SLOTS = (14, 15)     # plain and internal

IRP_NAMES = [
    "IRP_MJ_CREATE", "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE", "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION", "IRP_MJ_QUERY_EA", "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS", "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION", "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL", "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL", "IRP_MJ_CLEANUP", "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY", "IRP_MJ_SET_SECURITY", "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA", "IRP_MJ_SET_QUOTA", "IRP_MJ_PNP",
]

FASTIO_SLOTS = [
    "SizeOfFastIoDispatch", "FastIoCheckIfPossible", "FastIoRead",
    "FastIoWrite", "FastIoQueryBasicInfo", "FastIoQueryStandardInfo",
    "FastIoLock", "FastIoUnlockSingle", "FastIoUnlockAll",
    "FastIoUnlockAllByKey", "FastIoDeviceControl",
    "AcquireFileForNtCreateSection", "ReleaseFileForNtCreateSection",
    "FastIoDetachDevice", "FastIoQueryNetworkOpenInfo",
    "AcquireForModWrite", "MdlRead", "MdlReadComplete",
    "PrepareMdlWrite", "MdlWriteComplete", "FastIoReadCompressed",
    "FastIoWriteCompressed", "MdlReadCompleteCompressed",
    "MdlWriteCompleteCompressed", "FastIoQueryOpen",
    "ReleaseForModWrite", "AcquireForCcFlush", "ReleaseForCcFlush",
]

# kernel-primitive classes → import names (the BYOVD-relevant subset of
# knife's ~150-entry ntapi catalog).
KERNEL_PRIMITIVES: dict[str, dict] = {
    "physical-mem": {
        "severity": 3,
        "apis": {"mmmapiospace", "mmmapiospaceex", "mmmaplockedpages",
                 "mmmaplockedpagesspecifycache", "mmgetphysicaladdress",
                 "zwmapviewofsection", "mmmapiospace"},
        "note": "maps physical memory — the classic arbitrary-read primitive"},
    "kernel-rw": {
        "severity": 3,
        "apis": {"mmcopyvirtualmemory", "zwreadvirtualmemory",
                 "zwwritevirtualmemory", "ntreadvirtualmemory",
                 "ntwritevirtualmemory", "kestackattachprocess",
                 "mmcopymemory", "memmove", "memcpy", "rtlcopymemory"},
        "note": "arbitrary kernel/process memory copy"},
    "loader": {
        "severity": 3,
        "apis": {"ntloaddriver", "zwloaddriver", "iocreatedriver",
                 "mmloadsystemimage", "zwsetsysteminformation",
                 "ntsetsysteminformation"},
        "note": "loads additional drivers — chained BYOVD"},
    "callback": {
        "severity": 3,
        "apis": {"obregistercallbacks", "obunregistercallbacks",
                 "pssetcreatprocessnotifyroutine",
                 "pssetcreatprocessnotifyroutineex",
                 "pssetcreatethreadnotifyroutine",
                 "pssetloadimagenotifyroutine", "cmregistercallback",
                 "cmregistercallbackex", "ioregisterbootdriverreinitialization",
                 "ioqueueworkitem", "keinitializedpc",
                 "iosetcompletionroutineex"},
        "note": "kernel callback registration — persistent kernel hooks"},
    "io-port": {
        "severity": 2,
        "apis": {"read_port_uchar", "read_port_ulong", "write_port_uchar",
                 "write_port_ulong", "halgetbusdata", "halsetbusdata"},
        "note": "raw I/O port access — SMBus/MSR-adjacent primitives"},
    "process": {
        "severity": 2,
        "apis": {"zwterminateprocess", "pslookupprocessbyprocessid",
                 "obopenobjectbypointer", "zwopenprocess",
                 "keattachprocess", "iobyname"} ,
        "note": "cross-process manipulation"},
    "registry": {
        "severity": 1,
        "apis": {"zwcreatekey", "zwsetvaluekey", "zwdeletekey",
                 "zwdeletevaluekey", "rtlcreateregistrykey",
                 "rtlwriteregistryvalue", "rtldeleteregistryvalue"},
        "note": "direct kernel registry writes"},
    "security": {
        "severity": 2,
        "apis": {"seaccesscheck", "obreferenceobjectbyhandle",
                 "zwduplicateobject", "ntduplicateobject"},
        "note": "object/token access surface"},
}

_DEVICE_RE = re.compile(
    r"^(?:\\Device\\|\\DosDevices\\|\\\?\?\\|\\\\\.\\).{1,120}$")

# How far calls are followed: below DriverEntry to find the table writes, and
# below a handler to follow the request.
MAX_ENTRY_DEPTH = 6
MAX_ENTRY_FUNCTIONS = 400
MAX_CODE_DEPTH = 3
MAX_CODE_FUNCTIONS = 256

# Imports of drivers whose requests arrive through another module's table.
_FRAMEWORKS = {
    "wdfversionbind": "KMDF driver: its I/O queue callbacks are registered "
                      "through WdfIoQueueCreate; not covered",
    "ndismregisterminiportdriver": "NDIS miniport: ndis.sys owns the "
                                   "dispatch table; not covered",
    "ndisregisterdeviceex": "NDIS driver: its dispatch routines are passed to "
                            "NdisRegisterDeviceEx; not covered",
    "storportinitialize": "StorPort miniport: storport.sys owns the dispatch "
                          "table; not covered",
    "scsiportinitialize": "SCSI miniport: scsiport.sys owns the dispatch "
                          "table; not covered",
    "ataportinitialize": "ATA miniport: ataport.sys owns the dispatch table; "
                         "not covered",
    "fltregisterfilter": "minifilter: requests reach it through filter "
                         "manager callbacks and communication-port messages; "
                         "not covered",
    "ksinitializedriver": "kernel-streaming driver: ks.sys sets its dispatch "
                          "table; not covered",
    "pcinitializeadapterdriver": "PortCls audio driver: portcls.sys sets its "
                                 "dispatch table; not covered",
    "videoportinitialize": "video miniport: videoprt.sys owns the dispatch "
                           "table; not covered",
    "classinitialize": "class driver: classpnp.sys sets its dispatch table; "
                       "not covered",
}


def plausibly_a_driver(img) -> tuple[bool, str]:
    """(.sys/.drv name) OR (native subsystem AND system-module imports)."""
    if img.subsystem == 1:
        return True, "native subsystem"
    sysmods = {"ntoskrnl.exe", "ntkrnlpa.exe", "ntkrnlmp.exe",
               "ntkrpamp.exe", "hal.dll", "halacpi.dll", "ndis.sys",
               "kdcom.dll", "bootvid.dll", "ci.dll", "clfs.sys",
               "tm.sys", "wdf01000.sys", "wpprecorder.sys"}
    for d in img.imports:
        if d["dll"].lower() in sysmods:
            return True, f"imports {d['dll']}"
    return False, "no native subsystem or kernel imports"


def _entry_function(view: ImageView, analysis: Analysis):
    """The DriverEntry function — the entry seed, or the function whose
    start is the image entry point."""
    img = view.img
    if img is None or not img.entry_rva:
        return None
    return analysis.functions.get(view.base_va + img.entry_rva)


class _Driver:
    """One image's functions — also those that only a data store or a call
    leads to — and the data-flow over them."""

    def __init__(self, view: ImageView, analysis: Analysis) -> None:
        self.view = view
        self.analysis = analysis
        self.flow = Tracer(view)
        self.ptr = self.flow.ptr
        self.table, self.fastio = \
            (DO_MAJOR_FUNCTION_BASE, DO_FASTIO_DISPATCH) if self.ptr == 8 \
            else (DO32_MAJOR_FUNCTION_BASE, DO32_FASTIO_DISPATCH)
        self._engine: Engine | None = None
        self._recovered: dict[int, Function] = {}

    def function(self, va: int) -> Function | None:
        fn = self.analysis.functions.get(va) or self._recovered.get(va)
        if fn is None and self.view.is_exec(va):
            known: Any = ()
            if self._engine is None:
                self._engine = Engine(self.view)
                known = self.analysis.functions
            fn = self._engine.recover_function(va, other_starts=known)
            self._recovered[va] = fn
        return fn

    def slot(self, offset: int) -> int | None:
        """The IRP major whose table entry is at *offset* into the object."""
        i, rest = divmod(offset - self.table, self.ptr)
        return i if not rest and 0 <= i < DO_MAJOR_FUNCTION_COUNT else None

    def starts_function(self, va: int) -> bool:
        """Code that is not the inside of a function starting elsewhere."""
        rva = va - self.view.base_va
        return self.view.is_exec(va) and not any(
            p["begin_rva"] < rva < p["end_rva"] for p in self.view.img.pdata)

    def target(self, fn: Function, state: State, ins: Insn) -> int | None:
        """Where *ins* calls, or jumps out of *fn* to, when that is known."""
        if ins.mnemonic not in ("call", "jmp") or not ins.ops \
                or ins.ops[0]["kind"] == "mem":
            return None
        va = self.flow.value(state, ins.ops[0], ins)
        if not isinstance(va, int) or not self.view.is_exec(va):
            return None
        if ins.mnemonic == "jmp" and (va == fn.start or (
                va in fn.blocks and va not in self.analysis.functions)):
            return None
        return va

    def guard_thunk(self, va: int) -> bool:
        """Control-flow guard's ``jmp [dispatch pointer]``: a call to it is a
        call through the pointer in rax."""
        slot = self.view.img.load_config.get("guard_cf_dispatch_va", 0)
        code = self.view.read(va, 6)
        if not slot or code[:2] != b"\xff\x25":
            return False
        disp = int.from_bytes(code[2:], "little", signed=True)
        return va + 6 + disp == slot - self.view.img.image_base \
            + self.view.base_va

    def table_stores(self, state: State,
                     ins: Insn) -> Iterator[tuple[int | None, Any]]:
        """``(offset into the driver object, value)`` for what *ins* writes
        there; offset None for a write at a moving position."""
        m, ops = ins.mnemonic, ins.ops
        if m.startswith("rep stos"):
            at, value, count = (state.get(r) for r in ("rdi", "rax", "rcx"))
            if kind(at) != "drv":
                return
            if at[1] is None or not isinstance(count, int):
                yield None, value
                return
            for i in range(min(count, 64)):
                yield at[1] + i * self.ptr, value
            return
        if len(ops) < 2 or ops[0]["kind"] != "mem":
            return
        values: tuple = ()
        if m == "mov":
            values = (self.flow.value(state, ops[1], ins),)
        elif m in VECTOR_MOVES and ops[1]["kind"] == "reg":
            lanes = state.get(ops[1]["reg"])
            if kind(lanes) == "vec":
                values = lanes[1]
        at = self.flow.address(state, ops[0], ins)
        if kind(at) != "drv":
            return
        for i, value in enumerate(values):
            yield None if at[1] is None else at[1] + i * self.ptr, value


def _proven_stores(drv: _Driver, entry: int) -> tuple[dict, int]:
    """Walk DriverEntry and what it calls, following the driver object:
    ``({slot: {handler: store site}}, fast-I/O table)``."""
    single: dict[int, dict[int, int]] = {}
    filled: dict[int, dict[int, int]] = {}   # weaker: a later store wins
    fastio = 0
    queue = deque([(entry, drv.flow.entry_args(), 0)])
    seen: set = set()
    while queue and len(seen) < MAX_ENTRY_FUNCTIONS:
        va, args, depth = queue.popleft()
        key = (va, frozenset(args.items()))
        if key in seen:
            continue
        seen.add(key)
        fn = drv.function(va)
        if fn is None:
            continue
        for ins, state in drv.flow.trace(fn, args):
            for offset, value in drv.table_stores(state, ins):
                if not isinstance(value, int) or not drv.view.mapped(value):
                    continue
                if offset == drv.fastio:
                    fastio = value
                elif drv.view.is_exec(value):
                    fill = offset is None or ins.mnemonic.startswith("rep")
                    slots = range(DO_MAJOR_FUNCTION_COUNT) if offset is None \
                        else (drv.slot(offset),)
                    for slot in slots:
                        if slot is not None:
                            (filled if fill else single).setdefault(
                                slot, {}).setdefault(value, ins.addr)
            target = drv.target(fn, state, ins)
            if target is not None and depth < MAX_ENTRY_DEPTH:
                queue.append((target, drv.flow.call_args(
                    state, tail=ins.mnemonic == "jmp"), depth + 1))
    return {**filled, **single}, fastio


_REQUEST = {"irp", "irpsp", "req", "code"}


def _handed_on(drv: _Driver, passed: State) -> set[str]:
    """What kinds of value *passed* gives a callee. On x64 a stack slot near
    rsp is as likely a local as a fifth argument: registers only."""
    return {kind(v) for k, v in passed.items()
            if isinstance(k, str) or drv.ptr == 4}


def _takes_irp(drv: _Driver, va: int) -> bool:
    """Whether *va* uses its second argument as an IRP, reading its stack
    location or handing it to a callee, and takes no third one: WMI callbacks
    get the IRP second too."""
    fn = drv.function(va)
    if fn is None:
        return False
    third = ("arg", 0) if drv.ptr == 8 else None
    args = drv.flow.dispatch_args() | ({"r8": third, "r9": third} if third else {})
    irp = False
    for ins, state in drv.flow.trace(fn, args):
        if third and any(state.get(family(reg)) == third for reg in _registers_read(ins)):
            return False
        mem = ins.mem()
        if mem and drv.flow.address(state, mem, ins) \
                == ("irp", drv.flow.irp_sp):
            irp = True
        if ins.mnemonic == "call" or (ins.mnemonic == "jmp" and (
                _through_pointer(ins) or drv.target(fn, state, ins))):
            if "irp" in _handed_on(drv, drv.flow.call_args(
                    state, tail=ins.mnemonic == "jmp")):
                irp = True
    return irp


def _registers_read(ins: Insn) -> Iterator[str]:
    """The registers *ins* names and depends on, not those it only sets."""
    if ins.mnemonic == "xor" and ins.ops[0] == ins.ops[1]:
        return
    only_sets = ins.mnemonic.startswith(("mov", "lea", "pop"))
    for i, op in enumerate(ins.ops):
        if op["kind"] == "mem":
            yield from filter(None, (op["base"], op["index"]))
        elif op["kind"] == "reg" and not (only_sets and i == 0):
            yield op["reg"]


def _heuristic_stores(drv: _Driver) -> dict[int, dict[int, int]]:
    """The wider rule: any function storing a dispatch routine where a
    device-control handler belongs, in an object that is no stack frame or
    static. Its other table-offset stores into the same register count too."""
    anchors = {drv.table + slot * drv.ptr for slot in _DEVICE_CONTROL_SLOTS}
    found: dict[int, dict[int, int]] = {}
    for fn in list(drv.analysis.functions.values()):
        if not any(i.mnemonic == "mov" and i.ops[0]["kind"] == "mem"
                   and i.ops[0]["disp"] in anchors
                   and i.ops[0]["base"] not in (None, "rip", "rsp", "esp")
                   for b in fn.blocks.values() for i in b.insns):
            continue
        stores = []
        for ins, state in drv.flow.trace(fn, {"rsp": ("sp", 0)}):
            if ins.mnemonic != "mov" or ins.ops[0]["kind"] != "mem":
                continue
            mem = ins.ops[0]
            if mem["index"] or mem["base"] in (None, "rip"):
                continue
            base = state.get(family(mem["base"]))
            if base is not None and kind(base) not in ("drv", "mem"):
                continue        # a stack frame, or part of a request
            value = drv.flow.value(state, ins.ops[1], ins)
            if isinstance(value, int) and drv.starts_function(value):
                stores.append((mem["base"], mem["disp"], value, ins.addr))
        bases = {base for base, offset, value, _a in stores
                 if offset in anchors and _takes_irp(drv, value)}
        for base, offset, value, site in stores:
            slot = drv.slot(offset)
            if base in bases and slot is not None:
                found.setdefault(slot, {}).setdefault(value, site)
    return found


def _framework(view: ImageView) -> str:
    imported = {e["name"].lower() for d in view.img.imports
                for e in d["entries"] if e["name"]}
    return next((why for api, why in _FRAMEWORKS.items() if api in imported),
                "")


def _discover(drv: _Driver) -> tuple[dict, int]:
    """``({slot: {handler: (store site, confidence)}}, fast-I/O table)``."""
    entry = _entry_function(drv.view, drv.analysis)
    proven, fastio = _proven_stores(drv, entry.start) if entry else ({}, 0)
    table = {slot: {va: (site, "proven") for va, site in handlers.items()}
             for slot, handlers in proven.items()}
    # A framework driver's requests do not come through this table: a match
    # by offset alone would be some other structure.
    if not any(s in table for s in _DEVICE_CONTROL_SLOTS) \
            and not _framework(drv.view):
        for slot, handlers in _heuristic_stores(drv).items():
            table.setdefault(slot, {va: (site, "heuristic")
                                    for va, site in handlers.items()})
    return table, fastio


def _is_code(value: int) -> bool:
    """False for what a large constant more often is: a small or negative
    number, an NTSTATUS, a four-character tag."""
    if not 0x10000 <= value < 0xFFFF0000 or value == 0x7FFFFFFF:
        return False
    if 0xC0000000 <= value <= 0xC0FFFFFF or 0x80000000 <= value <= 0x8000002F:
        return False
    return not all(0x20 <= b < 0x7F for b in value.to_bytes(4, "little"))


def _switch_cases(sw) -> Iterator[tuple[int, int]]:
    """``(case value, target)`` for the slots that are not the default."""
    skip = {sw.default, None}
    if sw.default not in sw.targets:
        # the table then has its own default block: the one most slots go to
        common = Counter(t for t in sw.targets if t is not None).most_common(1)
        if common and common[0][1] * 2 > len(sw.targets):
            skip.add(common[0][0])
    for i, target in enumerate(sw.targets):
        if target not in skip:
            yield (sw.first + i * sw.step) & 0xFFFFFFFF, target


def _harvest(drv: _Driver, handler: int) -> tuple[list[dict], dict]:
    """The codes a device-control routine selects on: ``(rows, gaps)``, gaps
    being ``{limit: {address, ...}}`` for what could not be read."""
    from ..mcp.conversions.ioctl import decode_ctl_code
    rows: dict[int, dict] = {}
    gaps: dict[str, set[int]] = {}

    def add(code: int, site: int, via: str, target: int | None) -> None:
        if not _is_code(code):
            return
        row = rows.get(code)
        if row is None:
            dec = decode_ctl_code(code)
            row = rows[code] = {
                "code": code, "code_hex": dec["code_hex"],
                "device_type": dec["device_type"],
                "device_type_name": dec["device_type_name"],
                "function": dec["function"],
                "method_name": dec["method_name"],
                "access_name": dec["access_name"],
                "method_neither": dec["method"] == 3,
                "via": via, "target": target, "sites": []}
        row["target"] = row["target"] or target
        if f"0x{site:X}" not in row["sites"]:
            row["sites"].append(f"0x{site:X}")

    def gap(limit: str, at: int) -> None:
        gaps.setdefault(limit, set()).add(at)

    queue = deque([(handler, drv.flow.dispatch_args(), 0)])
    seen: set = set()
    read: set[int] = set()      # functions whose tables were looked at
    while queue:
        va, args, depth = queue.popleft()
        key = (va, frozenset(args.items()))
        if key in seen:
            continue
        seen.add(key)
        if va not in read and len(read) >= MAX_CODE_FUNCTIONS:
            gap("function_limit", handler)
            continue
        fn = drv.function(va)
        if fn is None:
            continue
        for ins, state in drv.flow.trace(fn, args, assume_code=depth == 0):
            tested = drv.flow.tested_value(state, ins)
            if tested is not None:
                code, site = tested
                target = None
                if ins.mnemonic in ("je", "jz"):
                    target = ins.imm()
                elif ins.mnemonic in ("jne", "jnz"):
                    target = ins.end
                add(code, site, "compare", target)
            if ins.mnemonic not in ("call", "jmp"):
                continue
            passed = drv.flow.call_args(state, tail=ins.mnemonic == "jmp")
            handed = _handed_on(drv, passed)
            if not handed & _REQUEST:
                continue
            target = drv.target(fn, state, ins)
            if target is not None and drv.guard_thunk(target):
                gap("indirect_call", ins.addr)
            elif target is not None:
                if depth < MAX_CODE_DEPTH:
                    queue.append((target, passed, depth + 1))
                elif "code" in handed:
                    gap("depth_limit", ins.addr)
            elif (ins.mnemonic == "call" or _through_pointer(ins)) \
                    and _indirect(drv, state, ins):
                gap("indirect_call", ins.addr)
        if va in read:
            continue
        read.add(va)
        own = drv.flow.addresses(fn)
        for sw in fn.switches:
            if sw.jump not in own:
                continue
            if sw.first is None:
                gap("switch_values_unknown", sw.jump)
                continue
            for code, target in _switch_cases(sw):
                add(code, sw.jump, "switch", target)
        for block in fn.blocks.values():
            if any(k == "jump_indirect" for _dst, k in block.edges) \
                    and block.insns[-1].addr in own \
                    and not _through_pointer(block.insns[-1]):
                gap("unresolved_jump", block.insns[-1].addr)
    return list(rows.values()), gaps


def _through_pointer(ins: Insn) -> bool:
    """A transfer through one memory pointer; a jump of this form is a tail
    call, not a table."""
    mem = ins.mem()
    return mem is not None and not mem["index"]


def _outside(drv: _Driver, slot: int) -> bool:
    """A static pointer to another module. A dumped driver has lost its
    import names with INIT, but the bound addresses are still there."""
    held = drv.view.read(slot, drv.ptr)
    value = int.from_bytes(held, "little")
    return len(held) == drv.ptr and value >> (drv.ptr * 8 - 1) == 1 \
        and not drv.view.mapped(value)


def _indirect(drv: _Driver, state: State, ins: Insn) -> bool:
    """A call or jump through a pointer (an import is not one)."""
    if not ins.ops:
        return False
    op = ins.ops[0]
    if op["kind"] == "reg":
        v = drv.flow.value(state, op, ins)
        return not isinstance(v, int) and kind(v) != "import"
    if op["kind"] == "mem":
        at = drv.flow.address(state, op, ins)
        if not isinstance(at, int):
            return True
        return at not in drv.view.iat_slots and not _outside(drv, at)
    return False


def _parse_fastio(view: ImageView, table_va: int, ptr: int) -> list[dict]:
    """The FAST_IO_DISPATCH table at *table_va*, nothing when the driver only
    fills it at run time."""
    out: list[dict] = []
    for i, name in enumerate(FASTIO_SLOTS):
        b = view.read(table_va + i * ptr, ptr)
        if len(b) < ptr:
            break
        val = int.from_bytes(b, "little")
        if i == 0:
            continue  # SizeOfFastIoDispatch, which ipnat.sys has too small
        if val and not view.is_exec(val):
            break     # past the end of a shorter table, or never one
        out.append({"slot": name, "index": i,
                    "va": val, "resolved": bool(val)})
    return out if any(row["va"] for row in out) else []


def _owners(analysis: Analysis, addresses: set[int]) -> dict[int, int]:
    """``{address: start of the function holding it}``. One pass for all of
    them: ``Analysis.function_at`` walks every block for each."""
    wanted = sorted(addresses)
    out: dict[int, int] = {}
    for fn in analysis.functions.values():
        for block in fn.blocks.values():
            i = bisect_left(wanted, block.start)
            while i < len(wanted) and wanted[i] < block.end:
                out.setdefault(wanted[i], fn.start)
                i += 1
    return out


def _device_names(view: ImageView, analysis: Analysis) -> list[dict]:
    """Device-looking strings with xref counts and IoCreateDevice* proof."""
    from .extract import find_strings
    data = view._data
    create_apis = {"iocreatedevice", "iocreatedevicesecure",
                   "iocreatesymboliclink", "ioregisterdeviceinterface"}
    create_sites = set()
    for key, refs in analysis.xrefs_to.items():
        if isinstance(key, str) and key.split("!")[-1].lower() in create_apis:
            for r in refs:
                create_sites.add(r["from"])
    create_funcs = set(_owners(analysis, create_sites).values())
    names = []
    for s in find_strings(data, min_len=4, utf16=True):
        val = s["value"]
        if not _DEVICE_RE.match(val):
            continue
        va = -1
        if view.img is not None:
            va = view.img.off_to_va(s["offset"])
        else:
            va = view.base_va + s["offset"]
        names.append((val, va, s["kind"], analysis.xrefs_to.get(va, [])))
    owners = _owners(analysis, {r["from"] for *_n, refs in names for r in refs})
    out = []
    for val, va, encoding, refs in names:
        out.append({"value": val, "va": va if va >= 0 else None,
                    "kind": encoding, "xref_count": len(refs),
                    "created": any(owners.get(r["from"]) in create_funcs
                                   for r in refs)})
    return out


def _primitive_callsites(view: ImageView, analysis: Analysis,
                         handlers: set[int]) -> list[dict]:
    """Match kernel-primitive imports to real call sites. What only the
    dispatch *handlers* lead to is reached indirectly, through an IRP."""
    import_names = set()
    for d in (view.img.imports if view.img else []):
        for e in d["entries"]:
            if e["name"]:
                import_names.add(e["name"].lower())
    out = []
    for cls, meta in KERNEL_PRIMITIVES.items():
        for api in meta["apis"]:
            if api not in import_names:
                continue
            key = next((k for k in analysis.xrefs_to
                        if isinstance(k, str)
                        and k.split("!")[-1].lower() == api), None)
            sites = [r["from"] for r in
                     analysis.xrefs_to.get(key, [])] if key else []
            out.append({"api": api, "class": cls,
                        "severity": meta["severity"],
                        "note": meta["note"],
                        "call_sites": sites, "functions": []})
    direct = reached(analysis, view.names)
    indirect = reached(analysis, handlers)
    owners = _owners(analysis, {s for r in out for s in r["call_sites"]})
    for r in out:
        funcs = {owners[s] for s in r["call_sites"] if s in owners}
        r["call_sites"] = [f"0x{s:X}" for s in r["call_sites"]]
        r["functions"] = [f"0x{s:X}" for s in sorted(funcs)]
        r["reachability"] = (
            Reachability.CONFIRMED_DIRECT if funcs & direct
            else Reachability.CONFIRMED_INDIRECT if funcs & indirect
            else Reachability.UNRESOLVED).value
    out.sort(key=lambda r: (-r["severity"], r["class"], r["api"]))
    return out


def _surface(view: ImageView,
             analysis: Analysis) -> tuple[dict, _Driver | None]:
    """Shared body of driver_surface/ioctl_surface — returns the report
    dict plus the image's function map."""
    img = view.img
    out: dict[str, Any] = {"is_driver": False, "reason": "not a PE"}
    if img is None:
        return out, None
    is_drv, why = plausibly_a_driver(img)
    out["is_driver"] = is_drv
    out["reason"] = why
    out["entry_va"] = view.base_va + img.entry_rva
    out["devices"] = _device_names(view, analysis)
    drv = _Driver(view, analysis)
    table, fastio_va = _discover(drv)
    out["kernel_primitives"] = _primitive_callsites(view, analysis, {
        va for handlers in table.values()
        for va, (_site, confidence) in handlers.items()
        if confidence == "proven"})
    dispatch = []
    for slot, handlers in sorted(table.items()):
        for va, (site, confidence) in sorted(handlers.items()):
            fn = drv.function(va)
            dispatch.append({
                "slot": slot, "name": IRP_NAMES[slot], "handler_va": va,
                "handler_name": fn.name if fn else f"sub_{va:X}",
                "resolved": fn is not None,
                "confidence": confidence, "stored_at": f"0x{site:X}",
            })
    out["irp_dispatch"] = dispatch
    if fastio_va:
        out["fastio_dispatch_va"] = fastio_va
        out["fastio"] = _parse_fastio(view, fastio_va, drv.ptr)
    out["signed"] = bool(img.cert_size)
    out["cert_size"] = img.cert_size
    return out, drv


_HEURISTIC = ("handler(s) marked heuristic were found by a store at the "
              "MajorFunction offset into an object not proven to be the "
              "driver object: check them before relying on them")


def _no_handler(view: ImageView, what: str) -> str:
    return _framework(view) or (
        f"no store of a function into {what} of the driver object was found: "
        "this is not evidence that the driver handles no such request")


def _entry_discarded(view: ImageView, rows: list[dict]) -> dict[str, str]:
    """The gap for a driver read from memory whose DriverEntry is gone."""
    if any(r["confidence"] == "proven" for r in rows) or view.img is None \
            or not view.img.entry_rva \
            or any(view.read(view.base_va + view.img.entry_rva, 16)):
        return {}
    return {"entry_discarded": (
        "DriverEntry is not in memory any more (Windows discards the INIT "
        "section of a loaded driver), so the handlers it stored cannot be "
        "proven or found here: for the full answer analyse the driver's file "
        "(file_manage(action='download') takes the path that "
        "module_manage(action='get') shows, bin_manage(path=...) the result)")}


def _mark_partial(out: dict, gaps: dict[str, str]) -> None:
    """``{limit: plain reason}`` -> coverage and warnings."""
    if gaps:
        out["coverage"] = _coverage.coverage(
            "static-analysis", "partial", *gaps)
        out["warnings"] = list(gaps.values())


def driver_surface(view: ImageView, analysis: Analysis) -> dict:
    """`bin_manage irp_surface` — the static driver-attack-surface report."""
    out, drv = _surface(view, analysis)
    if drv is None:
        return out
    rows = out["irp_dispatch"]
    gaps = _entry_discarded(view, rows)
    if not rows:
        gaps["no_dispatch_handler"] = _no_handler(view, "MajorFunction")
    elif not any(r["slot"] in _DEVICE_CONTROL_SLOTS for r in rows) \
            and _framework(view):
        gaps["framework_driver"] = _framework(view)
    if any(r["confidence"] == "heuristic" for r in rows):
        gaps["heuristic_handler"] = _HEURISTIC
    _mark_partial(out, gaps)
    return out


_GAPS = {
    "unresolved_jump": "indirect jump(s) at {} in the dispatch code were not "
                       "resolved: codes selected there are not listed",
    "indirect_call": "the request is passed on through a function pointer at "
                     "{}: codes handled behind it are not listed",
    "switch_values_unknown": "the case values of the jump table(s) used at {} "
                             "could not be proven: their codes are not listed",
    "depth_limit": "the code is passed on at {}, deeper than the harvest "
                   "follows: what is handled there is not listed",
    "function_limit": "more functions receive the request from the handler(s) "
                      "at {} than were read",
}


def ioctl_surface(view: ImageView, analysis: Analysis) -> dict:
    """`bin_manage ioctl_surface` — the codes of the recovered
    IRP_MJ_DEVICE_CONTROL handler(s), plain and internal."""
    surface, drv = _surface(view, analysis)
    handlers = [dict(d) for d in surface.get("irp_dispatch", [])
                if d["slot"] in _DEVICE_CONTROL_SLOTS]
    iot: list[dict] = []
    found: dict[str, set[int]] = {}
    harvested: dict[int, int] = {}      # handler -> number of codes
    for h in handlers:
        va = h["handler_va"]
        if va not in harvested:     # one routine often serves both slots
            rows, missed = _harvest(drv, va)
            harvested[va] = len(rows)
            for row in rows:
                row["handler"] = h["handler_name"]
                row["handler_va"] = va
                iot.append(row)
            for limit, at in missed.items():
                found.setdefault(limit, set()).update(at)
        h["codes"] = harvested[va]
    out = {
        "is_driver": surface["is_driver"],
        "handlers": handlers,
        "ioctl_codes": iot,
        "method_neither_count": sum(1 for r in iot if r["method_neither"]),
        "note": ("codes are constants the code is tested for equality with "
                 "and jump-table case values, read in each device-control "
                 "handler and in the functions it passes the request to (at "
                 f"most {MAX_CODE_DEPTH} calls down); a code selected any "
                 "other way is not listed"),
    }
    gaps = _entry_discarded(view, handlers) | {
        limit: text.format(", ".join(
            f"0x{a:X}" for a in sorted(found[limit])[:8]))
        for limit, text in _GAPS.items() if limit in found}
    if drv is None:
        out["coverage"] = _coverage.coverage(
            "static-analysis", "unknown", "not_a_pe")
        return out
    if not handlers:
        gaps["no_dispatch_handler"] = _no_handler(
            view, "MajorFunction[IRP_MJ_DEVICE_CONTROL or "
                  "IRP_MJ_INTERNAL_DEVICE_CONTROL]")
    fast = next((r["va"] for r in surface.get("fastio", [])
                 if r["slot"] == "FastIoDeviceControl" and r["va"]), 0)
    if fast:
        gaps["fast_io_device_control"] = (
            f"FastIoDeviceControl is set (0x{fast:X}): codes handled only "
            "there are not listed")
    elif surface.get("fastio_dispatch_va") and not surface["fastio"]:
        gaps["fast_io_table_dynamic"] = (
            "the driver fills its FastIoDispatch table at run time: whether "
            "its FastIoDeviceControl handles codes too is not known")
    if handlers and not iot and not gaps:
        gaps["no_codes_found"] = (
            "handler found, but no code is compared or switched on in it or "
            "in the functions it passes the request to: it may forward the "
            "request unchanged, or select on the code in a way not read here")
    if any(h["confidence"] == "heuristic" for h in handlers):
        gaps["heuristic_handler"] = _HEURISTIC
    _mark_partial(out, gaps)
    return out
