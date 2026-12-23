"""Speakeasy backend — Windows shellcode, programs and drivers.

Speakeasy brings the Windows side: loader, PEB/TEB, objects, files and
handlers for some 1700 APIs. This wrapper decides what an answer says
about it. Speakeasy keeps going where it knows nothing — an API it has no
handler for gets a made-up success value — and ends a run for good at
every limit. Here a made-up value is named, and a run that hit a limit
goes on when asked to. The C and C++ runtime of a program is the real one
(``speakeasy_runtime``).

Neither has a public interface in Speakeasy, so ``_adapt`` reaches into
the emulator. That is why pyproject pins the exact version.
"""

from __future__ import annotations

import functools
import logging
import threading
import time
from fnmatch import fnmatch
from importlib.metadata import version
from pathlib import Path
from typing import Any

from ..codegen import CodegenUnavailable, _load_speakeasy
from . import speakeasy_kernel, speakeasy_runtime
from .base import _Engine, _EventLog, callee_pops

SPEAKEASY_VERSION = "2.2.0"

#: What one guest may map. Speakeasy itself has no limit and lives in the
#: orchestrator: a guest asking for 4 GB took 12 GB of the host.
MEMORY_LIMIT = 512 << 20

DEFAULT_RUN_TIMEOUT_S = 10.0

#: API calls one run answers with: this many from its start and its end.
API_HEAD, API_TAIL = 40, 60
_ARG_CHARS = 160
#: Entry points and errors one run answers with.
_ROWS = 50

#: Limits as ``halt_reason`` names them; other errors keep their name.
_LIMITS = {"per_run_time_limit": "time_limit", "total_time_limit": "time_limit"}

#: Calls that end the process, and which argument is its exit code.
_EXITS = {"exitprocess": 0, "corexitprocess": 0, "rtlexituserprocess": 0,
          "exit": 0, "_exit": 0, "quick_exit": 0,
          "terminateprocess": 1, "ntterminateprocess": 1,
          "zwterminateprocess": 1}

#: What a real runtime DLL does all day for itself. Its other calls are the
#: program's doing (a window, a file) and belong in the answer.
_HOUSEKEEPING = frozenset("""
    entercriticalsection leavecriticalsection initializecriticalsection
    initializecriticalsectionex initializecriticalsectionandspincount
    deletecriticalsection acquiresrwlockexclusive releasesrwlockexclusive
    acquiresrwlockshared releasesrwlockshared initializesrwlock
    initoncebegininitialize initoncecomplete initonceexecuteonce
    tlsalloc tlsfree tlsgetvalue tlssetvalue
    flsalloc flsfree flsgetvalue flsgetvalue2 flssetvalue
    getlasterror setlasterror encodepointer decodepointer
    getprocessheap heapalloc heapfree heaprealloc heapsize
    localalloc localfree globalalloc globalfree
    malloc calloc realloc free _malloc_crt _calloc_crt
    ??2@yapeax_k@z ??3@yaxpeax@z ??2@yapaxi@z ??3@yaxpax@z
    memcpy memmove memset memcmp memcpy_s memmove_s
    strlen wcslen strcmp wcscmp strncmp wcsncmp strcpy_s wcscpy_s
    _lock _unlock _lock_locales _unlock_locales
    getcurrentthreadid getcurrentprocessid isprocessorfeaturepresent
""".split())

_IRP_NAMES = (
    "CREATE", "CREATE_NAMED_PIPE", "CLOSE", "READ", "WRITE",
    "QUERY_INFORMATION", "SET_INFORMATION", "QUERY_EA", "SET_EA",
    "FLUSH_BUFFERS", "QUERY_VOLUME_INFORMATION", "SET_VOLUME_INFORMATION",
    "DIRECTORY_CONTROL", "FILE_SYSTEM_CONTROL", "DEVICE_CONTROL",
    "INTERNAL_DEVICE_CONTROL", "SHUTDOWN", "LOCK_CONTROL", "CLEANUP",
    "CREATE_MAILSLOT", "QUERY_SECURITY", "SET_SECURITY", "POWER",
    "SYSTEM_CONTROL", "DEVICE_CHANGE", "QUERY_QUOTA", "SET_QUOTA", "PNP")


_HOOK_LOCK = threading.Lock()


def _share_safely() -> None:
    """Let sessions run at the same time. Speakeasy receives every new hook's
    id in one variable of the process: two sessions adding hooks at once mix
    them up, one callback is freed while the CPU still calls it, and the
    whole orchestrator dies."""
    from speakeasy.engines.unicorn_eng import EmuEngine
    if hasattr(EmuEngine.hook_add, "__wrapped__"):
        return
    hook_add = EmuEngine.hook_add

    @functools.wraps(hook_add)
    def one_at_a_time(*args, **kwargs):
        with _HOOK_LOCK:
            return hook_add(*args, **kwargs)

    EmuEngine.hook_add = one_at_a_time


class _SpeakeasyEngine(_Engine):
    kind = "speakeasy"

    def __init__(self, arch: str) -> None:
        self._lib = _load_speakeasy()
        have = version("speakeasy-emulator")
        if have != SPEAKEASY_VERSION:
            raise CodegenUnavailable("speakeasy-emulator", RuntimeError(
                f"version {SPEAKEASY_VERSION} is needed, {have} is installed"))
        # What the guest does ends up in the answer, not in the server's log.
        logging.getLogger("speakeasy").setLevel(logging.CRITICAL + 1)
        speakeasy_kernel.extend()
        speakeasy_runtime.extend()
        _share_safely()
        self.arch = self.code_arch = arch
        #: One Speakeasy object per load; it takes a single input.
        self._se: Any = None
        self._module: Any = None
        #: The real runtime DLLs; None in a driver.
        self._runtime: speakeasy_runtime.Runtime | None = None
        self._program_folder: Path | None = None
        self._log = _EventLog()
        self._hooks: dict[str, dict[str, Any]] = {}
        self._hook_seq = 0
        #: What the last load was asked for and could not do.
        self.load_notes: list[str] = []
        #: Every API call since the load, one line each.
        self.api_log: list[str] = []
        self._forget_run()

    def _forget_run(self) -> None:
        #: Registers set while nothing runs; the next start applies them.
        self._regs: dict[str, int] = {}
        #: The last run stopped inside the code and can go on there.
        self._paused = False
        #: Entry points that still had to run when a limit struck.
        self._waiting: list[Any] | None = None
        self._runs_done = 0
        self._shown: dict[int, int] = {}
        self._ran: list[Any] = []
        self._faked: set[str] = set()
        self._guessed: set[str] = set()
        self._refused = 0
        #: Limits of the call in progress.
        self._config: Any = None

    # --- loading ----------------------------------------------------------

    def load_shellcode(self, data: bytes, entry: int) -> int:
        """Load raw code, at *entry* when one is given."""
        self._program_folder = None
        offset = entry & 0xFFF
        page = entry - offset
        se = self._new_guest(base=page)
        # Whole pages, or it shares one with the emulator's own data.
        image = b"\0" * offset + data
        base = int(se.load_shellcode(
            data=image.ljust((len(image) + 0xFFF) & ~0xFFF, b"\0"),
            arch="amd64" if self.code_arch == "x64" else "x86",
            filename="shellcode"))
        if entry and base != page:
            se.shutdown()
            raise ValueError(f"0x{page:x} is already in use in the emulated "
                             "process — pick another entry")
        self.arch = self.code_arch
        self._adopt(se, "shellcode", base + offset, base)
        return self.entry

    def load_pe(self, path: str, cmdline: str = "") -> int:
        """Load a program, DLL or driver; returns its entry point."""
        file = Path(path)
        self._program_folder = file.absolute().parent
        se = self._new_guest(cmdline=cmdline)
        # As bytes: given a path, Speakeasy shows the guest every file next
        # to it.
        module = se.load_module(data=file.read_bytes(), filename=file.name)
        self.arch = "x64" if se.emu.get_ptr_size() == 8 else "x86"
        self._module = module
        self._adopt(se, "pe", int(module.get_ep()), int(module.base))
        if cmdline and se.emu.is_kernel_mode:
            self.load_notes.append(
                "cmdline was not applied: a driver has no command line")
        return self.entry

    def _new_guest(self, *, base: int = 0, cmdline: str = "") -> Any:
        off = {"enabled": False}
        config: dict[str, Any] = {
            # Collected for Speakeasy's own report, which is not used here:
            # each costs a hook per instruction or a copy of guest memory.
            "memory": {"accesses": False, "strings": False,
                       "final_contents": False, "dynamic_code_contents": off},
            "code": {"coverage": False}}
        if cmdline:
            config["process"] = {"command_line": cmdline}
        se = self._lib.Speakeasy(config, auto_mount=False)
        init_machine = se._init_machine

        def init(emu, arch):
            init_machine(emu, arch)
            self._adapt(emu, base)

        se._init_machine = init
        return se

    def _adopt(self, se: Any, loaded: str, entry: int, base: int) -> None:
        """Take over a guest that loaded: a clean slate, but for the hooks
        of the session."""
        if self._se is not None:
            self._se.shutdown()
        self._se = se
        self._runtime = getattr(se.emu, "pry_runtime", None)
        self.loaded = loaded
        self.entry = entry
        self.base = base
        self.load_notes = []
        self.api_log = []
        self._forget_run()
        for hook in self._hooks.values():
            hook["handles"] = []
            self._install(hook)

    def _guest(self) -> Any:
        if self._se is None:
            raise RuntimeError("nothing is loaded in this speakeasy session "
                               "— load_shellcode or load_pe first")
        return self._se.emu

    def _adapt(self, emu: Any, base: int) -> None:
        """Put this engine between the guest and Speakeasy where Speakeasy
        would hide something or run away."""
        from speakeasy.errors import OutOfMemoryError
        free_range, load_image = emu.get_valid_ranges, emu.load_image
        prepare, stop_at_limit = emu._prepare_run_context, emu._stop_at_limit
        cancel, call_api = emu._cancel_execution_runs, emu._call_api_implementation

        def room_for(size):
            used = sum(end - start + 1
                       for start, end, _ in emu.get_mem_regions())
            return used + size <= MEMORY_LIMIT

        def get_valid_ranges(size, addr=None, *, alignment=None):
            if not room_for(size):
                _release_freed(emu)
            if not room_for(size):
                self._refused = max(self._refused, size)
                raise OutOfMemoryError(
                    f"0x{size:x} bytes are more than the emulator has left")
            return free_range(size, addr, alignment=alignment)

        def load(image, at=None, *, is_input=False):
            return load_image(image, at or (base if is_input else 0) or None,
                              is_input=is_input)

        def prepare_run(run):
            regs = {}
            if self._config is not None:
                # The start of a DLL is not what a step or max_ins is about.
                emu.config = (_without_step_limit(self._config)
                              if run.type.value in _DLL_START
                              else self._config)
            if self._regs and run.type.value in (
                    "shellcode", "module_entry", "dll_entry", "driver_entry"):
                regs, self._regs = self._regs, {}
                run.start_addr = regs.pop(self._ip(), run.start_addr)
            prepare(run)
            for name, value in regs.items():
                emu.reg_write(name, value)
            self._ran.append(run)
            return run

        def cancel_runs(prepared=None):
            if self._waiting is None:
                self._waiting = list(emu.run_queue)
            cancel(prepared)

        def pause(kind, limits, run, debugger):
            if kind.value == "per_run_time_limit":
                # all_entries: this one had its share, on to the next
                stop_at_limit(kind, limits, run, debugger)
                return
            if self._waiting is None:
                self._waiting = list(emu.run_queue)
            stop_at_limit(kind, limits, run, debugger)
            # Speakeasy would start the next entry point now, over the stack
            # and the registers of this one.
            emu.run_queue.clear()

        def call(dll, name, frame):
            self._on_api(emu, dll, name, frame, call_api)

        emu.get_valid_ranges = get_valid_ranges
        emu.load_image = load
        emu._prepare_run_context = prepare_run
        emu._cancel_execution_runs = cancel_runs
        emu._stop_at_limit = pause
        emu._call_api_implementation = call
        # A list of all memory per run, for the report not used here.
        emu._capture_memory_layout = lambda run: None
        if emu.is_kernel_mode:
            speakeasy_kernel.complete_objects(emu)
        else:
            runtime = speakeasy_runtime.Runtime(
                emu, self._program_folder,
                lambda *function: self._hook_real(emu, *function))
            runtime.install()
            emu.pry_runtime = runtime

    # --- API calls --------------------------------------------------------

    def _on_api(self, emu: Any, dll: str, name: str, frame: Any,
                call_api: Any) -> None:
        from speakeasy.windows.api_resolution import (
            HandlerImplementation, SignatureImplementation, StubImplementation,
            UnsupportedImplementation)
        from speakeasy.winenv import arch as se_arch
        impl = emu.resolve_api_implementation(dll, name)
        argc, conv, known = 4, emu._get_stub_call_conv(dll, name), False
        if isinstance(impl, HandlerImplementation):
            argc, conv, known = impl.argc, impl.conv, True
        elif isinstance(impl, SignatureImplementation):
            argc, known = impl.sig.slot_count(emu.get_ptr_size()), True
            conv = (se_arch.CALL_CONV_CDECL if impl.sig.conv == "cdecl"
                    else se_arch.CALL_CONV_STDCALL)
        elif isinstance(impl, UnsupportedImplementation):
            declared = emu._lookup_api_declaration(dll, name)
            if declared is not None and declared.variadic:
                # printf-like: the caller clears the stack
                conv, known = se_arch.CALL_CONV_CDECL, True

        api = f"{dll}.{name}"
        # Windows' own programs import the CRT's as _o_exit
        code_at = _EXITS.get(name.lower().removeprefix("_o_"))
        if code_at is not None:
            # Speakeasy ends the run and forgets the code.
            args = emu.get_func_argv(conv, code_at + 1)
            if code_at == 0 or args[0] in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                emu.curr_run.exit_code = args[code_at] & 0xFFFFFFFF
        value = None
        if not known and self.arch == "x86" and self._runtime is not None:
            pops = self._runtime.argument_bytes(dll, name)
            if pops is not None:
                known = True
                argc, conv = ((pops // 4, se_arch.CALL_CONV_STDCALL) if pops
                              else (4, se_arch.CALL_CONV_CDECL))
        for hook in self._hooks.values():
            if hook["kind"] != "api" or not _names(hook, dll, name):
                continue
            self._log.add({"kind": "api_call", "api": api, "args": [
                hex(a) for a in emu.get_func_argv(conv, argc)]})
            if hook["action"] != "log":
                value = hook["value"]
        if value is None:
            if isinstance(impl, UnsupportedImplementation) and known:
                value = 0       # Speakeasy would end the run here
            elif isinstance(impl, StubImplementation) and emu.is_kernel_mode:
                # Speakeasy answers an API it has never heard of with 1. Most
                # kernel routines return an NTSTATUS: that is no success.
                value = 0
            elif isinstance(impl, StubImplementation) and known:
                value = 1       # its answer, but the right stack
            if not isinstance(impl, HandlerImplementation) and (
                    value is not None or not isinstance(
                        impl, UnsupportedImplementation)):
                self._faked.add(api)
            if value is None:
                call_api(dll, name, frame)
                return
        elif not known and self.arch == "x86":
            self._guessed.add(api)

        from speakeasy.winenv.api import sigfmt
        argv = emu.get_func_argv(conv, argc)
        ret = emu.get_ret_address()
        frame.argc, frame.convention, frame.result = argc, conv, value
        emu.log_api(frame.call_pc, api, value, sigfmt.get_slot_args(argv),
                    return_address=ret)
        emu.do_call_return(argc, ret, value, conv=conv)
        emu._check_api_limit(emu.curr_run, api)
        if not emu.is_run_complete:
            emu.enable_deferred_work_hook()

    # --- running ----------------------------------------------------------

    def run(self, *, until: int = 0, max_ins: int = 0, timeout_s: float = 0.0,
            all_entries: bool = False) -> dict[str, Any]:
        """Run until the code ends, *until* or a limit.

        ``all_entries`` also calls the exports of a DLL, and the IRP
        handlers and the unload routine of a driver, each for a fifth of the
        time at most: with made-up arguments some never return.
        """
        emu = self._guest()
        started = time.monotonic()
        config = emu.config
        run = emu.curr_run
        seconds = timeout_s or DEFAULT_RUN_TIMEOUT_S
        emu.config = self._config = config.model_copy(update={
            "limits": config.limits.model_copy(update={
                "instructions": max_ins, "total_time": seconds,
                "per_run_time": seconds / 5 if all_entries else 0}),
            "runs": config.runs.model_copy(update={"exports": all_entries})})
        notes = []
        failed = self._paused and run.error is not None \
            and run.error.type.value not in _RESUMABLE
        if failed:
            notes.append(
                f"went on at 0x{emu.get_pc():x}, where the last run failed; "
                "load again for a fresh start")
        elif self.loaded == "pe" and self._runs_done and not self._going_on():
            notes.append("ran again in the memory the last run left behind; "
                         "load_pe again for a fresh start")
        self._ran, self._faked, self._guessed = [], set(), set()
        self._log.reset()
        self._refused = 0
        reached = [False]
        skip_first = [bool(until) and self._paused and emu.get_pc() == until]

        def arrive(_emu, _address, _size):
            if skip_first[0]:
                skip_first[0] = False
                return
            reached[0] = True
            self._se.stop()

        gate = self._se.add_code_hook(arrive, until, until) if until else None
        # Code Unicorn translated in an earlier run knows no newer hook, and
        # limits are hooks too.
        emu.emu_eng.flush_translations()
        crash = ""
        try:
            start_ip = self._go(emu)
        except Exception as exc:
            start_ip = self.entry
            crash = f"internal_error: {type(exc).__name__}: {exc}"
        finally:
            if gate is not None:
                self._se.remove_hook(gate)
        self._runs_done += 1
        last = emu.curr_run
        self._paused = bool(reached[0] or (last is not None and last.error))
        return self._answer(emu, crash=crash, reached=reached[0], notes=notes,
                            start_ip=start_ip, all_entries=all_entries,
                            duration=time.monotonic() - started)

    def _going_on(self) -> bool:
        return self._paused or bool(self._waiting)

    def _go(self, emu: Any) -> int:
        """Start, or go on where the last run stopped; returns where."""
        waiting, self._waiting = self._waiting or [], None
        if not (self._paused or waiting):
            start = self._regs.get(self._ip(), self.entry)
            if self.loaded == "pe":
                self._se.run_module(self._module)
            else:
                self._se.run_shellcode(self.base, offset=self.entry - self.base)
            return start

        from speakeasy.profiler import ApiLoopTracker
        from speakeasy.windows.winemu import execution_scope
        run, start = emu.curr_run, emu.get_pc()
        emu.run_queue.extend(waiting)
        emu.is_emu_complete = emu._run_completed = False
        emu._native_exit = None

        def go_on(emu):
            if not self._paused:
                if emu._start_next_run() is not None:
                    emu._execute_runs()
                return
            # A fresh allowance: Speakeasy counts per run, not per call.
            run.error = None
            run.budget_instructions = 0
            run.execution_elapsed = 0.0
            run.api_loop = ApiLoopTracker()
            limits = emu.config.limits
            emu.config = emu.config.model_copy(update={
                "limits": limits.model_copy(update={
                    "api_calls": run.num_apis + _API_LIMIT})})
            first, run.start_addr = run.start_addr, start
            self._ran.append(run)
            try:
                emu._execute_runs()
            finally:
                run.start_addr = first

        execution_scope(go_on)(emu)
        emu.on_emu_complete()
        return start

    def step(self, n: int = 1) -> dict[str, Any]:
        out = self.run(max_ins=int(n or 1))
        if out["halt_reason"] == "instruction_limit":
            out["halt_reason"] = "stepped"
            out["warnings"] = out["warnings"][1:]
            if not out["warnings"]:
                del out["warnings"]
        return out

    # --- the answer -------------------------------------------------------

    def _answer(self, emu: Any, *, crash: str, reached: bool,
                notes: list[str], start_ip: int, all_entries: bool,
                duration: float) -> dict[str, Any]:
        entries = [row for run in self._ran
                   if (row := self._entry_row(emu, run, reached)).get(
                       "error") or run.type.value not in _DLL_START]
        errors = [row.pop("error") for row in entries if "error" in row]
        bad = next((row["halt_reason"] for row in entries
                    if row["halt_reason"] not in ("ok", "until_reached")), "")
        halt = (crash or ("until_reached" if reached else bad)
                or ("ok" if entries else "nothing_executed"))
        if halt == "ok" and self._waiting:
            halt = "time_limit"         # it struck between two entry points

        out: dict[str, Any] = {
            "halt_reason": halt, "start_ip": start_ip, "end_ip": emu.get_pc(),
            "duration_s": round(duration, 3)}
        if len(entries) == 1:
            out.update({k: v for k, v in entries[0].items()
                        if k in ("return_value", "exit_code")})
        elif entries:
            out["entries"] = entries[:_ROWS]
            if len(entries) > _ROWS:
                out["entries_total"] = len(entries)
        out.update(self._api_lines())
        if errors:
            out["errors"] = errors[:_ROWS]
        if self._faked:
            out["faked_apis"] = sorted(self._faked)
        if self._runtime is not None and self._runtime.names():
            out["real_dlls"] = self._runtime.names()
        if emu.is_kernel_mode:
            out["driver"] = self._driver(emu)
        fresh = [{"address": hex(code.base), "size": hex(code.size)}
                 for run in self._ran for code in run.dynamic_code.values()]
        if fresh:
            out["dynamic_code"] = fresh
        files = {f["path"]: f["size"] for run in self._ran
                 for f in run.dropped_files or []}
        if files:
            out["files_written"] = files
        out.update(self._log.report())

        warnings = []
        if halt not in ("ok", "until_reached"):
            more = ("; run again to go on"
                    if halt in ("instruction_limit", "time_limit") else "")
            warnings.append(
                f"the emulated code did not run to completion: {halt}{more}")
        if self._faked:
            warnings.append(
                f"{len(self._faked)} APIs exist in the emulator by name only "
                "and answered with a made-up success (faked_apis); on real "
                "Windows the code may take another path after them")
        if self._guessed:
            warnings.append(
                "the number of arguments of " + ", ".join(sorted(self._guessed))
                + " is unknown: the hook took 4 off the stack, which may be "
                "wrong")
        if self._refused:
            warnings.append(
                f"the code asked for {self._refused >> 20} MB of memory and "
                f"was told there is none: a guest gets {MEMORY_LIMIT >> 20} MB")
        if self._waiting:
            out["entries_waiting"] = len(self._waiting)
        warnings += notes
        if warnings:
            out["warnings"] = warnings
        return out

    def _entry_row(self, emu: Any, run: Any, reached: bool) -> dict[str, Any]:
        """How one entry point ended."""
        row: dict[str, Any] = {"entry": run.get_label(),
                               "address": hex(run.start_addr)}
        error = run.error
        if error is None:
            if reached and run is emu.curr_run:
                row["halt_reason"] = "until_reached"
                return row
            row["halt_reason"] = "ok"
            if run.type.value == "module_entry":
                row["exit_code"] = getattr(
                    run, "exit_code", (run.return_value or 0) & 0xFFFFFFFF)
            else:
                row["return_value"] = hex(run.return_value or 0)
            return row
        kind = getattr(error.type, "value", str(error.type))
        reason = row["halt_reason"] = _LIMITS.get(kind, kind)
        if reason in ("instruction_limit", "time_limit"):
            return row
        if error.api_name:
            row["halt_reason"] += f": {error.api_name}"
        detail = {"type": reason, "pc": error.pc, "address": error.address,
                  "instruction": error.instruction,
                  "detail": error.message or error.context_summary,
                  "api_name": error.api_name or error.last_api}
        if len(self._ran) > 1:
            detail["entry"] = row["entry"]
        row["error"] = {k: hex(v) if isinstance(v, int) else v
                        for k, v in detail.items() if v is not None}
        return row

    def _api_lines(self) -> dict[str, Any]:
        """The calls this run added to the record, as text lines."""
        lines: list[str] = []
        every: list[str] = []
        for run in self._ran:
            seen = self._shown.get(id(run), 0)
            self._shown[id(run)] = len(run.events)
            for event in run.events[seen:]:
                if event.event.value != "api":
                    continue
                args = []
                for arg in event.args:
                    text = arg.display
                    if len(text) > _ARG_CHARS:
                        text = text[:_ARG_CHARS] + "..."
                    if arg.type.value == "str" or (
                            arg.type.value == "text" and arg.name is None
                            and not text.startswith("0x")):
                        text = '"' + "".join(
                            c if c.isprintable()
                            else c.encode("unicode_escape").decode()
                            for c in text) + '"'
                    args.append(text)
                # A call through a thunk is known by its return address only.
                site = (hex(event.pos.pc) if event.pos.pc
                        else f"ret:{event.return_address or 0:#x}")
                housekeeping = False
                if self._runtime is not None:
                    inside = self._runtime.site(
                        event.pos.pc or event.return_address or 0)
                    housekeeping = bool(inside) and (
                        run.type.value in _DLL_START or event.api_name
                        .rpartition(".")[2].lower() in _HOUSEKEEPING)
                    site = inside or site
                line = f"{site} {event.api_name}({', '.join(args)})"
                if event.return_value is not None:
                    line += f" -> {event.return_value:#x}"
                if event.calls > 1:
                    line += f" x{event.calls}"
                if event.api_name in self._faked:
                    line += " [faked]"
                every.append(line)
                if not housekeeping:
                    lines.append(line)
        self.api_log += every
        out: dict[str, Any] = {"api_calls": lines}
        if len(lines) > API_HEAD + API_TAIL:
            left_out = len(lines) - API_HEAD - API_TAIL
            out = {"api_calls": [*lines[:API_HEAD], f"... {left_out} calls "
                                 "left out here ...", *lines[-API_TAIL:]],
                   "api_calls_total": len(lines), "truncated": True}
        if len(every) > len(lines):
            out["housekeeping_calls_left_out"] = len(every) - len(lines)
        return out

    @staticmethod
    def _driver(emu: Any) -> dict[str, Any]:
        """What the driver registered: its devices and who serves an IRP."""
        driver = emu.drivers[-1]
        driver.read_back()
        serves: dict[int, list[str]] = {}
        for name, address in zip(_IRP_NAMES, driver.mj_funcs):
            if address:
                serves.setdefault(address, []).append(name)
        out = {"devices": [device.name for device in driver.devices],
               "irp_handlers": {hex(at): ("all" if len(names) == len(_IRP_NAMES)
                                          else ", ".join(names))
                                for at, names in serves.items()}}
        if driver.on_unload:
            out["unload"] = hex(driver.on_unload)
        return out

    # --- registers and memory ---------------------------------------------

    def _ip(self) -> str:
        return "rip" if self.arch == "x64" else "eip"

    def read_regs(self) -> dict[str, int]:
        if self._se is None:
            return {}
        return {**self._se.emu.get_register_state(), **self._regs}

    def write_regs(self, regs: dict[str, int]) -> None:
        emu = self._guest()
        values = {name.lower(): int(v, 0) if isinstance(v, str) else int(v)
                  for name, v in regs.items()}
        for name in values:
            emu.reg_read(name)          # refuses a name it does not know
        for name, value in values.items():
            emu.reg_write(name, value)
        if not self._going_on():
            # A start sets up stack, arguments and instruction pointer anew.
            self._regs.update(values)

    def mem_map(self, address: int, size: int, prot: str = "rwx",
                label: str = "") -> None:
        emu = self._guest()
        if address % 0x1000:
            raise ValueError("address must be page-aligned (0x1000)")
        from speakeasy import common
        perms = 0
        for flag, bit in (("r", common.PERM_MEM_READ),
                          ("w", common.PERM_MEM_WRITE),
                          ("x", common.PERM_MEM_EXEC)):
            if flag in prot.lower():
                perms |= bit
        got = emu.mem_map(size, base=address, perms=perms, tag=label or "user")
        if got != address:
            # Speakeasy moves a mapping that collides; that is not what was
            # asked for, so take it back.
            self._drop_map(emu, emu.get_address_map(got))
            raise ValueError(f"0x{address:x} is already in use")

    def mem_unmap(self, address: int, size: int) -> None:
        emu = self._guest()
        region = emu.get_address_map(address)
        if region is None or region.base != address:
            raise ValueError(f"no mapping starts at 0x{address:x}")
        if region.size != (size + 0xFFF) & ~0xFFF:
            raise ValueError(f"only whole regions unmap: the one at "
                             f"0x{address:x} is 0x{region.size:x} bytes")
        self._drop_map(emu, region)

    @staticmethod
    def _drop_map(emu: Any, region: Any) -> None:
        # not mem_free(): that unmaps a whole allocator block
        emu.mem_unmap(region.base, region.size)
        emu.maps.remove(region)

    def mem_read(self, address: int, size: int) -> bytes:
        return bytes(self._guest().mem_read(address, size))

    def mem_write(self, address: int, data: bytes) -> int:
        self._guest().mem_write(address, bytes(data))
        return len(data)

    # --- hooks ------------------------------------------------------------

    def add_hook(self, spec: dict[str, Any]) -> str:
        kind = spec.get("kind", "api")
        action = spec.get("action", "log")
        raw = spec.get("return_value") or 0
        hook: dict[str, Any] = {
            "kind": kind, "action": action, "handles": [],
            "value": int(raw, 0) if isinstance(raw, str) else int(raw)}
        if kind == "api":
            module, bang, name = str(spec.get("api", "")).lower().partition("!")
            if not (module and bang and name):
                raise ValueError("api hook: format is 'module!name' "
                                 "(e.g. 'kernel32!VirtualAlloc', "
                                 "'*!Create*')")
            hook.update(module=module.removesuffix(".dll"), name=name)
        elif kind == "addr":
            raw = spec.get("address", 0)
            hook["address"] = int(raw, 0) if isinstance(raw, str) else int(raw)
        else:
            raise ValueError(f"unknown hook kind {kind!r}")
        if self._se is not None:
            self._install(hook)
        self._hook_seq += 1
        hook_id = f"h{self._hook_seq:04d}"
        self._hooks[hook_id] = hook
        return hook_id

    def _install(self, hook: dict[str, Any]) -> None:
        """``_on_api`` looks at every call for the API hooks; only a function
        of a real DLL needs one of its own."""
        if hook["kind"] != "addr":
            if self._runtime is not None:
                for address, function in self._runtime.functions.items():
                    self._hook_function(self._se.emu, hook, address, *function)
            return
        action = hook["action"]

        def arrive(emu, address, size):
            self._log.add({"kind": "addr_hook", "address": address})
            if action == "skip":
                emu.set_pc(address + size)
            elif action == "return":
                self._return_early(emu, address, hook["value"])

        hook["handles"] = [self._se.add_code_hook(
            arrive, hook["address"], hook["address"])]

    def _return_early(self, emu: Any, address: int, value: int) -> None:
        """Return from the function at *address* before it did anything."""
        emu.do_call_return(0, emu.get_ret_address(), value)
        block = emu.get_address_map(address)
        code = emu.mem_read(
            address, min(0x4000, block.base + block.size - address))
        emu.set_stack_ptr(emu.get_stack_ptr()
                          + callee_pops(code, address, self.arch))

    def _hook_real(self, emu: Any, address: int, dll: str, name: str) -> None:
        """The guest got a function of a real DLL: it needs the hooks that
        name it."""
        if self._se is not None and self._se.emu is emu:
            for hook in self._hooks.values():
                if hook["kind"] == "api":
                    self._hook_function(emu, hook, address, dll, name)

    def _hook_function(self, emu: Any, hook: dict[str, Any], address: int,
                       dll: str, name: str) -> None:
        if not _names(hook, dll, name):
            return

        def arrive(emu, address, _size):
            self._log.add({"kind": "api_call", "api": f"{dll}.{name}",
                           "args": [hex(a) for a in emu.get_func_argv(
                               emu._get_stub_call_conv(dll, name), 4)]})
            if hook["action"] != "log":
                self._return_early(emu, address, hook["value"])

        hook["handles"].append(self._se.add_code_hook(arrive, address, address))

    def remove_hook(self, hook_id: str) -> bool:
        hook = self._hooks.pop(hook_id, None)
        if hook is None:
            return False
        for handle in hook["handles"]:
            self._se.remove_hook(handle)
        return True

    # --- the rest ---------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        raise NotImplementedError(
            "a speakeasy session has no snapshots — load again for a fresh "
            "start, or use engine='unicorn'")

    def restore(self, snap: dict[str, Any]) -> None:
        raise NotImplementedError("a speakeasy session has no snapshots")

    def close(self) -> None:
        if self._se is not None:
            self._se.shutdown()
            self._se = self._module = self._runtime = None


def _names(hook: dict[str, Any], dll: str, name: str) -> bool:
    """Whether an API hook means this function, under any of its DLLs."""
    from speakeasy.windows.common import get_dll_hosts
    return fnmatch(name.lower(), hook["name"]) and any(
        fnmatch(host.lower(), hook["module"])
        for host in (dll, *get_dll_hosts(dll)))


def _without_step_limit(config: Any) -> Any:
    return config.model_copy(update={"limits": config.limits.model_copy(
        update={"instructions": 0})})


def _release_freed(emu: Any) -> None:
    """Really free what the guest freed. Speakeasy keeps it mapped, so that
    unpacked code can still be read after the run."""
    blocks: dict[int, list[Any]] = {}
    for region in emu.maps:
        blocks.setdefault(region.block_base, []).append(region)
    for base, regions in blocks.items():
        if all(region.free for region in regions):
            emu.mem_unmap(base, regions[0].block_size)
            for region in regions:
                emu.maps.remove(region)
    emu.block_base = 0


#: Reasons to stop that are not a failure of the code.
_RESUMABLE = ("instruction_limit", "per_run_time_limit", "total_time_limit",
              "api_call_limit", "api_loop_limit")

#: The runs that start the real DLLs, before the program itself.
_DLL_START = ("dependency_dll_entry", "dependency_tls_callback")

#: Speakeasy's own cap on the API calls of a run.
_API_LIMIT = 10_000
