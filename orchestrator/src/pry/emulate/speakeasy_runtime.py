"""The real C and C++ runtime for emulated programs, from this machine's
Windows.

Speakeasy answers a function it has no handler for with a made-up value.
Most programs survive that for a system call, but not for the runtime
they are built on: a made-up string, locale or window class crashes them.
Those libraries mostly compute, so their own code runs in the emulator, on
top of the Windows calls Speakeasy does have. The same goes for a DLL that
exports C++ classes (ulib, framedynos): nobody can make up an object.
Where they are missing (not a Windows machine, runtime not installed)
everything is as without them.

Only these: more real DLLs were tried and break as many programs as they
repair, because they expect a real Windows below.

The DLLs also know what Speakeasy guesses: how many arguments a function
without handler takes off the stack in 32-bit code, and whether a function
exists at all. And a C++ program needs its ``catch`` blocks, which
Speakeasy never enters in 64-bit code.
"""

from __future__ import annotations

import functools
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from ..codegen import _load_capstone

#: The C runtime: Speakeasy's handlers come first, they keep files, output
#: and the heap in one place.
_C_RUNTIME = ("ucrtbase", "msvcr", "vcruntime")
#: Libraries whose functions work on each other's objects: all or nothing.
_LIBRARIES = ("msvcp", "msvcirt", "concrt", "mfc", "atl")

#: Handlers of Speakeasy that answer without doing the work. Without the
#: real ones no C++ exception is ever caught.
_NO_HANDLER = {
    "__CxxFrameHandler", "__CxxFrameHandler2", "__CxxFrameHandler3",
    "__CxxFrameHandler4", "__current_exception",
    "__current_exception_context"}

#: Where to look for a function Speakeasy files under another DLL's name.
_OTHER_HOMES = ("kernelbase", "sechost", "combase", "ntdll")

_STATUS_UNWIND_CONSOLIDATE = 0x80000029
_EXCEPTION_INFORMATION = 0x20       # offset in a 64-bit EXCEPTION_RECORD


def system_folder(arch: str) -> Path | None:
    """The folder of this machine's DLLs for *arch*."""
    root = os.environ.get("SystemRoot")
    if os.name != "nt" or not root:
        return None
    return Path(root) / ("System32" if arch == "x64" else "SysWOW64")


@functools.lru_cache(maxsize=24)
def _parse(path: str, _changed: int) -> Any:
    from speakeasy.windows.loaders import PeLoader
    name = Path(path).name.lower()
    return PeLoader(path=path,
                    emu_path=f"C:\\Windows\\System32\\{name}").make_image()


class _Exports:
    """What a DLL exports, without loading it."""

    def __init__(self, path: str) -> None:
        import pefile
        self._pe = pe = pefile.PE(data=Path(path).read_bytes(),
                                  fast_load=True)
        pe.parse_data_directories([
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        self.is_x86 = pe.FILE_HEADER.Machine == 0x14C
        self.base = pe.OPTIONAL_HEADER.ImageBase
        #: name or ``ordinal_N`` -> address, or the DLL and name it forwards to
        self.functions: dict[str, int | tuple[str, str]] = {}
        table = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        for symbol in table.symbols if table else ():
            where: int | tuple[str, str] = symbol.address
            if symbol.forwarder:
                dll, _, name = symbol.forwarder.decode("latin-1").rpartition(
                    ".")
                where = dll.lower(), name.replace("#", "ordinal_")
            self.functions[f"ordinal_{symbol.ordinal}"] = where
            if symbol.name:
                self.functions[symbol.name.decode("latin-1")] = where

    def code(self, address: int) -> bytes:
        return bytes(self._pe.get_data(address, 0x4000))

    def import_at(self, slot: int) -> tuple[str, str] | None:
        """The DLL and function behind an import slot."""
        for entry in getattr(self._pe, "DIRECTORY_ENTRY_IMPORT", ()):
            for one in entry.imports:
                if one.address == slot:
                    return (entry.dll.decode("latin-1").lower(),
                            one.name.decode("latin-1") if one.name
                            else f"ordinal_{one.ordinal}")
        return None


@functools.lru_cache(maxsize=12)
def _read_exports(path: str, _changed: int) -> _Exports:
    return _Exports(path)


def _find(read: Callable[[str, int], Any], name: str,
          folders: list[Path]) -> Any:
    """*read* the DLL *name* from the first folder that has it, or None.
    Reading takes up to seconds, so once per file."""
    if not re.fullmatch(r"[\w-]+", name):
        return None
    from pefile import PEFormatError
    for folder in folders:
        path = folder / f"{name}.dll"
        try:
            return read(str(path), path.stat().st_mtime_ns)
        except (OSError, ValueError, PEFormatError):
            continue
    return None


class Runtime:
    """The runtime DLLs of one guest."""

    def __init__(self, emu: Any, program_folder: Path | None,
                 resolved: Callable[[int, str, str], None]) -> None:
        self._emu = emu
        self.arch = "x64" if emu.get_ptr_size() == 8 else "x86"
        # A runtime that is not installed may lie next to the program.
        self._folders = [f for f in (system_folder(self.arch), program_folder)
                         if f is not None]
        #: By name; None: not there, or does not load.
        self._modules: dict[str, Any] = {}
        #: The functions the guest got: address -> (DLL, function).
        self.functions: dict[int, tuple[str, str]] = {}
        self._resolved = resolved
        self._pops: dict[tuple[str, str], int | None] = {}
        #: DLLs that somebody here imports C++ classes from.
        self._classes: set[str] = set()

    # --- which code a call runs --------------------------------------------

    def install(self) -> None:
        """Get asked before Speakeasy when the guest needs a function."""
        from speakeasy.windows.api_registry import module_name
        emu = self._emu
        get_proc, resolve = emu.get_proc, emu.resolve_export
        load_library = emu.load_library

        def get_real_proc(dll, function):
            return (self._address(module_name(dll), function)
                    or get_proc(dll, function))

        def resolve_export(module, reference, **kwargs):
            if not kwargs and self._invented(module, reference):
                return 0
            # GetProcAddress, and a runtime this machine does not have
            if module.name == "msvcrt" and not self._is_real(module):
                for dll in ("msvcrt", "ucrtbase"):
                    address = self._address(dll, reference)
                    if address:
                        return address
            return resolve(module, reference, **kwargs)

        def load_real_library(name):
            real = None
            if self._kind(module_name(name)) == "library":
                real = self._module(module_name(name))
            # This also queues the start routine of what was just loaded.
            base = load_library(name)
            return real.base if real is not None else base

        load_image = emu.load_image

        def load_with_classes(image, at=None, *, is_input=False):
            self._classes |= {i.dll_name.lower() for i in image.imports
                              if i.func_name.startswith("?")}
            return load_image(image, at, is_input=is_input)

        emu.load_image = load_with_classes
        emu.get_proc = get_real_proc
        emu.resolve_export = resolve_export
        emu.load_library = load_real_library

    def _invented(self, module: Any, function: str | int) -> bool:
        """Whether GetProcAddress would hand out a function that this
        Windows does not have. Asking for one is how code finds out that it
        runs in Wine or an emulator."""
        emu = self._emu
        if (not isinstance(function, str) or function.startswith("ordinal_")
                or module._image.source != "synthetic"
                or emu.api_registry.lookup(module, function) is not None
                or self._has_handler(module.name, function)
                or emu.has_api_signature(module.name, function)):
            return False
        dll = _find(_read_exports, module.name.lower(), self._folders)
        return dll is not None and function not in dll.functions

    def _kind(self, dll: str) -> str:
        if dll.startswith(_LIBRARIES):
            return "library"
        if dll in self._classes and not self._emu.api.load_api_handler(dll):
            return "library"
        if dll.startswith((*_C_RUNTIME, "api-ms-win-crt-",
                           "api-ms-win-core-crt-")):
            return "c"
        return ""

    def _address(self, dll: str, function: str | int) -> int:
        """Where the real *function* is, or 0: Speakeasy answers it."""
        kind = self._kind(dll)
        if not kind or not isinstance(function, str):
            return 0
        if kind == "c" and self._has_handler(dll, function):
            return 0
        if dll.startswith("api-ms-win-crt-"):
            dll = "ucrtbase"
        elif dll.startswith("api-ms-win-"):
            dll = "msvcrt"
        module = self._module(dll)
        if module is None:
            return 0
        address = self._emu.resolve_export(module, function)
        if address and address not in self.functions:
            self.functions[address] = (dll, function)
            self._resolved(address, dll, function)
        return address

    def _has_handler(self, dll: str, function: str) -> bool:
        if function in _NO_HANDLER:
            return False
        emu = self._emu
        host = emu.get_import_host(dll, function)
        return bool(emu.get_api_handler(host, function)[1]
                    or emu.api.get_data_export_handler(host, function)[1])

    def _module(self, name: str) -> Any:
        if name in self._modules:
            return self._modules[name]
        self._modules[name] = None      # also while it loads
        image = _find(_parse, name, self._folders)
        if image is None:
            return None
        from speakeasy.errors import SpeakeasyError
        try:
            module = self._emu.load_image(
                replace(image, name=name, module_type="dll"))
        except (SpeakeasyError, ValueError):
            return None
        self._emu.module_loader.guest_dependencies.append(module)
        self._modules[name] = module
        self._start_now()
        return module

    def _start_now(self) -> None:
        """Before a run Speakeasy starts the DLLs itself. One that comes in
        later, by GetProcAddress, starts before that call returns."""
        emu = self._emu
        frame = emu.active_api_frame
        if emu.curr_run is None or frame is None:
            return
        handler = emu.api.load_api_handler("kernel32")
        for routine in emu.module_loader.collect_initializers():
            handler.setup_callback(routine.address, routine.args)
            frame.initializers[routine.address] = routine

    # --- what the answer says about it -------------------------------------

    def _loaded(self) -> Iterator[tuple[str, Any]]:
        return ((name, module) for name, module in self._modules.items()
                if module is not None)

    def _is_real(self, module: Any) -> bool:
        return any(module is real for _, real in self._loaded())

    def names(self) -> list[str]:
        return sorted(name for name, _ in self._loaded())

    def site(self, address: int) -> str:
        """``msvcp_win+0x1234`` for an address in one of the DLLs."""
        for name, module in self._loaded():
            if 0 <= address - module.base < module.image_size:
                return f"{name}+{address - module.base:#x}"
        return ""

    # --- 32-bit argument counts --------------------------------------------

    def argument_bytes(self, dll: str, function: str) -> int | None:
        """How much a 32-bit function takes off the stack; None: unknown."""
        key = (dll.lower(), function)
        if key not in self._pops:
            self._pops[key] = self._find_pops(*key, 0)
        return self._pops[key]

    def _find_pops(self, dll: str, function: str, depth: int) -> int | None:
        if depth > 4:
            return None
        homes = [dll]
        if not function.startswith("ordinal_"):
            homes += _OTHER_HOMES
        for home in homes:
            exports = _find(_read_exports, home.removesuffix(".dll"),
                            self._folders)
            if exports is None or not exports.is_x86:
                continue
            where = exports.functions.get(function)
            if isinstance(where, tuple):
                return self._find_pops(*where, depth + 1)
            if where is not None:
                return self._pops_at(exports, where, depth)
        return None

    def _pops_at(self, exports: _Exports, address: int,
                 depth: int) -> int | None:
        """The N of the ``ret N`` reached from *address*."""
        cs = _load_capstone()
        disassembler = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
        seen: set[int] = set()
        while address not in seen:
            seen.add(address)
            follow = None
            for ins in disassembler.disasm(exports.code(address), address):
                if ins.mnemonic == "ret":
                    return int(ins.op_str or "0", 0)
                if ins.mnemonic == "int3":
                    return None
                if ins.mnemonic == "jmp":
                    follow = ins.op_str
                    break
            if follow is None:
                return None
            if re.fullmatch(r"0x[0-9a-f]+", follow):
                address = int(follow, 16)
                continue
            # a stub: jmp dword ptr [import]
            slot = re.fullmatch(r"dword ptr \[(0x[0-9a-f]+)\]", follow)
            target = exports.import_at(int(slot[1], 16)) if slot else None
            return self._find_pops(*target, depth + 1) if target else None
        return None


# ---------------------------------------------------------------------------
# Changes to Speakeasy itself, once per process
# ---------------------------------------------------------------------------


def extend() -> None:
    """Make 64-bit ``catch`` blocks run and DLLs load faster."""
    from speakeasy.windows import seh64
    from speakeasy.windows.common import _PeParser
    if hasattr(seh64.unwind_to, "__wrapped__"):
        return
    # More than half the time of a load, for a table nothing reads.
    _PeParser.parse_exceptions_directory = lambda self, *_a, **_k: None
    seh64.unwind_to = _with_catch(seh64.unwind_to)


def _with_catch(unwind_to: Any) -> Any:
    """``RtlUnwindEx`` as C++ uses it: with STATUS_UNWIND_CONSOLIDATE the
    frames above the target stay in place while a routine named in the
    record runs the ``catch`` block, and that routine says where the
    function goes on."""
    from speakeasy.windows import guest_callbacks, seh, seh64, unwind

    @functools.wraps(unwind_to)
    def unwind_or_catch(emu, ctx, target_frame, target_ip, record,
                        return_value):
        fields = seh.read_record(emu, record) if record else None
        if (fields is None
                or fields.ExceptionCode != _STATUS_UNWIND_CONSOLIDATE):
            return (yield from unwind_to(emu, ctx, target_frame, target_ip,
                                         record, return_value))
        fields.ExceptionFlags |= seh.EXCEPTION_UNWINDING
        alloca = guest_callbacks.alloca
        record = alloca(emu, fields.get_bytes())
        unwound = alloca(emu, ctx.get_bytes())
        dispatcher = alloca(emu, bytes(seh64.DISPATCHER_CONTEXT.size))
        for frame, function, info in seh64.walk_frames(
                emu, ctx, unwind.UNW_FLAG_UHANDLER):
            arrived = info.establisher_frame == target_frame
            if info.handler:
                if arrived:
                    fields.ExceptionFlags |= seh.EXCEPTION_TARGET_UNWIND
                    emu.mem_write(record, fields.get_bytes())
                emu.mem_write(unwound, frame.get_bytes())
                emu.mem_write(dispatcher, seh64._dispatcher_context(
                    function, frame, info, unwound, target_ip))
                yield guest_callbacks.GuestCall(
                    info.handler,
                    (record, info.establisher_frame, unwound, dispatcher))
            if arrived:
                # An exception out of the catch block goes on from this frame.
                guest_callbacks.current(emu).context = alloca(
                    emu, frame.get_bytes())
                routine = int.from_bytes(emu.mem_read(
                    record + _EXCEPTION_INFORMATION, 8), "little")
                frame.Rip = yield guest_callbacks.GuestCall(routine, (record,))
                return seh.resume_at(emu, frame)
        raise seh.UnhandledException(seh64.STATUS_INVALID_UNWIND_TARGET,
                                     target_ip)

    return unwind_or_catch
