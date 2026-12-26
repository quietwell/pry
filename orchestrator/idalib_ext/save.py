"""Save-safety patches + periodic checkpointing + exec_idapython.

Hosts the input-path record hook (``_record_input_path``), the
autoanalysis env gate (``_patch_no_auto``), and the always-on
save-target guard (``_patch_safe_save``) that redirects any
``save_database`` back onto ``<input>.i64``. ``idb_save`` is the
external tool, ``_install_periodic_saver`` its background sibling and
``idb_shutdown`` the save-and-close the shim runs before it stops us.

``exec_idapython`` lives here so it can share the ``_INPUT_PATH_FOR_SAVE``
module-level with the save helpers; it uses :func:`~idalib_ext.funcs._coerce_json_safe`
for the native-JSON result wrapping.
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
from collections.abc import Callable
from typing import Annotated, Any

import ida_pro_mcp.idalib_server as _core

from .funcs import _EXEC_RESULT_CAP_BYTES, _coerce_json_safe  # noqa: F401 - re-exported for monkeypatch parity


def exec_idapython(
    source: Annotated[str, "IDAPython source. Assign to `result` to return a value."],
) -> dict:
    """Run arbitrary IDAPython inside the analyst session.

    Captures stdout+stderr. If the script sets a local named ``result``,
    it comes back as a native JSON value (dict, list, int, str, bytes-as-hex,
    …) so callers no longer have to parse ``repr(...)`` on the far side.
    Use for one-off tasks (mass-rename, custom xref walks, struct
    extraction) — anything that would otherwise mean opening GUI IDA.

    Response fields:
      * ``result``        native value when JSON round-trips; ``repr``
                          fallback string when it doesn't. ``None`` when the
                          script never assigned ``result``.
      * ``result_native`` ``True`` when ``result`` is a JSON-native value
                          (dict/list/…); ``False`` when it's a ``repr``
                          fallback. Absent when ``result`` is ``None``.
      * ``result_type``   Python type name of the pre-coercion value
                          (``"dict"``, ``"bytes"``, ``"NoneType"``, …).
      * ``result_truncated`` present as ``True`` only when the native form
                          exceeded the 1 MiB response cap and we fell back
                          to a bounded ``repr``.

    Safety: same privileges as the shim; treat ``source`` like a shell
    command. No workspace sandbox — a bad script can trash the IDB.
    """
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    ns: dict[str, Any] = {"__name__": "__main__"}
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        try:
            exec(compile(source, "<exec_idapython>", "exec"), ns)
        except BaseException as exc:  # noqa: BLE001 - reflect all script errors
            return {"ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "stdout": buf_out.getvalue(),
                    "stderr": buf_err.getvalue()}
    result = ns.get("result")
    out: dict[str, Any] = {"ok": True,
                           "stdout": buf_out.getvalue(),
                           "stderr": buf_err.getvalue(),
                           "result_type": type(result).__name__}
    if result is None:
        out["result"] = None
    else:
        safe, native, truncated = _coerce_json_safe(result)
        out["result"] = safe
        out["result_native"] = native
        if truncated:
            out["result_truncated"] = True
    return out


_INPUT_PATH_FOR_SAVE: str = ""
# Where IDA keeps this database: <input>.i64 for a binary, the file itself
# when the caller opened a database directly.
_DB_PATH: str = ""
# True when the database came from disk, so it may hold an analyst's work.
_RESTORED = False

_DB_EXTENSIONS = (".i64", ".idb", ".i32", ".i5")


def _safe_save_target(explicit: str | None = None) -> tuple[str, str | None]:
    """Return (target_path, warning). Refuses to save on top of the
    input binary — that overwrites the .sys with IDA2-magic bytes and
    destroys the input (real bug hit during the EDID engagement).
    Rule: if the target equals the input path (case-insensitive), OR
    lacks a database extension (.i64/.idb/.i32/.i5), redirect to
    `<input>.i64`.
    """
    from pathlib import Path as _P
    inp = _INPUT_PATH_FOR_SAVE
    if inp.lower().endswith(_DB_EXTENSIONS):
        # The input IS the database; <input>.i64 would be a second copy that
        # the next open never looks at.
        inp, default_target = "", _DB_PATH or inp
    else:
        default_target = inp + ".i64" if inp else ""
    if explicit:
        t = str(_P(explicit).resolve())
        if inp and t.lower() == str(_P(inp).resolve()).lower():
            return default_target, ("save_target equals input; redirected to "
                                    f"{default_target}")
        if not t.lower().endswith(_DB_EXTENSIONS):
            return default_target, (f"save_target {t!r} lacks a database "
                                    f"extension; redirected to {default_target}")
        return t, None
    if not default_target:
        return "", "no input path recorded; cannot pick a safe default"
    return default_target, None


# The real saver, captured by _patch_safe_save before it installs the guard.
# ida_loader owns save_database; idalib's own ``idapro`` module has none.
_RAW_SAVE: Any = None
# Set once idb_shutdown has closed the database: nothing may touch it after.
_CLOSED: dict | None = None
# Outcome of the newest save, whoever asked for it (ida_status shows it).
_LAST_SAVE: dict | None = None
# True while the database may hold work that is not on disk yet. Starts True:
# a fresh analysis has never been saved.
_DIRTY = True
# How often to look whether the shim is still there.
_SHIM_POLL_S = 2.0

# Tools that cannot change the database. Anything else counts as a change.
_READ_ONLY_PREFIXES = (
    "get_", "list_", "search_", "decompile_", "disassemble_", "read_",
    "data_read_", "dbg_", "analyze_struct",
)
_READ_ONLY_TOOLS = frozenset({
    "ida_status", "ida_query_context", "convert_number", "paginate",
    "resolve_offset", "pattern_scan", "qword_value_scan", "type_info",
    "dump_layout", "idb_save", "idb_shutdown",
})


def _save_to(path: str) -> dict:
    """Write the database to *path* and report what really happened.

    Main thread only, like every IDA call. ``save_database`` answers False
    instead of raising when it could not write, so its result counts.
    """
    global _DIRTY, _LAST_SAVE
    import time as _time

    import ida_loader
    save = _RAW_SAVE or ida_loader.save_database
    started = _time.monotonic()
    out: dict[str, Any] = {"ok": False, "target": path}
    try:
        if not save(path, 0):
            out["error"] = f"IDA could not write {path}"
        else:
            out["bytes"] = os.path.getsize(path)
            out["ok"] = True
            # A copy somewhere else is no checkpoint: a crash is recovered
            # from the default path, so that one is still owed a save.
            home = _safe_save_target(None)[0] or path
            if os.path.normcase(os.path.abspath(path)) == \
                    os.path.normcase(os.path.abspath(home)):
                _DIRTY = False
    except Exception as exc:  # noqa: BLE001 - reported to the caller
        out["error"] = f"{type(exc).__name__}: {exc}"
    out["took_s"] = round(_time.monotonic() - started, 2)
    _LAST_SAVE = {**out, "at": _time.strftime("%Y-%m-%dT%H:%M:%S")}
    return out


def idb_save(
    reason: Annotated[str, "Free-text tag for the save event (shown in the log)"] = "",
    target: Annotated[str, "Optional save path; empty = <input>.i64. NEVER equals the input file."] = "",
) -> dict:
    """Force-checkpoint the current IDB to disk NOW.

    Safety: refuses (or redirects) any target that would overwrite the
    original input binary — a `save_database(input.sys)` writes packed
    IDA2 bytes over the .sys and destroys it. Default target is
    `<input>.i64`.

    Use before running a batch of destructive `exec_idapython` scripts,
    or right before a long autoanalysis pass — a shim/backend crash
    otherwise loses 20-40 min of work. The backend also saves by itself
    every `PRY_IDA_SAVE_EVERY_S` seconds (default 120) while there are
    unsaved changes.
    """
    import ida_auto
    state = ida_auto.get_auto_state()
    if state != ida_auto.AU_NONE:
        return {"ok": False, "state": int(state), "reason": reason,
                "error": "autoanalysis is inside a segment change "
                         "(state != AU_NONE); retry when idle"}
    path, warn = _safe_save_target(target or None)
    if not path:
        return {"ok": False, "reason": reason, "error": warn or "no target"}
    out = {"reason": reason, "state": int(state), **_save_to(path)}
    if warn:
        out["warning"] = warn
    return out


def idb_shutdown(
    save: Annotated[bool, "False throws away everything since the last save"] = True,
) -> dict:
    """Save and close the database. The shim calls this before it stops the
    process; use idb_close instead.

    A failed save leaves the database open, so the caller can still act.
    """
    global _CLOSED
    if _CLOSED is not None:  # an earlier call outlived its caller's timeout
        return _CLOSED
    out: dict[str, Any] = {"ok": True, "saved": False}
    if save:
        path, warn = _safe_save_target(None)
        if not path:
            return {"ok": False, "saved": False, "error": warn}
        out = _save_to(path)
        out["saved"] = out["ok"]
        if not out["ok"]:
            return out
    # False: the save above already wrote everything. This only drops IDA's
    # unpacked working files (.id0 and friends) next to the input.
    _core.idapro.close_database(False)
    _CLOSED = out
    return out


def _track_changes() -> None:
    """Note every tool call that may change the database, so the periodic
    saver leaves an unchanged one alone."""
    manager = _core.mcp._tool_manager
    orig = manager.call_tool

    async def _call(name: str, *args: Any, **kwargs: Any) -> Any:
        global _DIRTY
        try:
            return await orig(name, *args, **kwargs)
        finally:
            if (name not in _READ_ONLY_TOOLS
                    and not name.startswith(_READ_ONLY_PREFIXES)):
                _DIRTY = True

    manager.call_tool = _call


def _autosave_tick() -> float:
    """One periodic save if there is anything to save. Returns its duration."""
    if _CLOSED is not None or not _DIRTY:
        return 0.0
    import ida_auto
    if ida_auto.get_auto_state() != ida_auto.AU_NONE:
        return 0.0
    path, warn = _safe_save_target(None)
    if not path:
        _say(f"cannot save: {warn}")
        return 0.0
    out = _save_to(path)
    if not out["ok"]:
        _say(f"save failed: {out['error']}")
    return float(out["took_s"])


def _shim_watch() -> Callable[[], bool] | None:
    """A check whether the shim that started this process still runs, or
    None when it was started by hand."""
    pid = int(os.environ.get("PRY_IDA_SHIM_PID", "0") or "0")
    if not pid or os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    # A handle, not the pid: Windows gives a pid to the next process.
    handle = k32.OpenProcess(0x00100000, False, pid)    # SYNCHRONIZE
    if not handle:
        gone = ctypes.get_last_error() == 87            # no such process
        return (lambda: False) if gone else None
    return lambda: k32.WaitForSingleObject(handle, 0) != 0


def _say(text: str) -> None:
    """Log to stderr, which is a broken pipe once the shim is gone."""
    try:
        print(f"[pry-saver] {text}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


async def _leave_with_shim(alive: Callable[[], bool]) -> None:
    """Save and exit once the shim is gone, whatever ended it. Nobody can
    reach this process any more, and it holds the database's lock.

    This runs between calls, so a save or an analysis that was under way is
    finished first. If the database cannot be saved, the process exits
    without closing it: IDA's working files (.id0 and friends) then stay and
    IDA recovers from them.
    """
    import asyncio
    while alive():
        await asyncio.sleep(_SHIM_POLL_S)
    for _ in range(5):
        try:
            out = idb_shutdown(True)
        except Exception as exc:  # noqa: BLE001 - try again, then give up
            out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if out["ok"]:
            break
        _say(f"the shim is gone and saving failed: {out.get('error')}")
        await asyncio.sleep(_SHIM_POLL_S)
    os._exit(0 if out["ok"] else 1)


def _install_periodic_saver() -> None:
    """Save to `<input>.i64` every PRY_IDA_SAVE_EVERY_S seconds (0 = off)
    while there are unsaved changes, and once more when the shim is gone.

    Runs on the server's event loop, because IDA only answers on the main
    thread: a background thread died on its first IDA call. A failed save is
    logged and tried again. The pause grows with the time a save takes, so a
    huge database never spends more than about a tenth of its time saving.
    """
    import asyncio
    interval_s = float(os.environ.get("PRY_IDA_SAVE_EVERY_S", "120") or "120")
    shim_alive = _shim_watch()
    orig = _core.mcp.run_sse_async

    async def _loop() -> None:
        pause = interval_s
        while _CLOSED is None:
            await asyncio.sleep(pause)
            try:
                pause = max(interval_s, 10 * _autosave_tick())
            except Exception as exc:  # noqa: BLE001 - keep trying
                _say(f"{type(exc).__name__}: {exc}")

    async def _run(*args: Any, **kwargs: Any) -> Any:
        tasks = []
        if interval_s > 0:
            tasks.append(asyncio.create_task(_loop(), name="pry-idb-saver"))
        if shim_alive is not None:
            tasks.append(asyncio.create_task(
                _leave_with_shim(shim_alive), name="pry-idb-leave"))
        try:
            return await orig(*args, **kwargs)
        finally:
            for task in tasks:
                task.cancel()

    _core.mcp.run_sse_async = _run


def _patch_safe_save() -> None:
    """Last-line guard on save_database itself.

    idb_save and the periodic saver pick a safe target themselves, but any
    OTHER call site — a hook script, vanilla-server internals, an
    exec_idapython escape hatch — reaches the raw function, and
    save_database(<input>) overwrites the input binary with packed IDA2
    bytes (destroyed a .sys mid-analysis once already). Patch every module
    that exposes it so EVERY save lands on a database path:
      * target == input (resolved, case-insensitive) -> <input>.i64
      * target without a database extension          -> <input>.i64
      * empty/None target                            -> <input>.i64
    ``idc.save_database`` calls ida_loader's, so it is covered too.
    Hard-refuses only when no input path is recorded (nothing safe to
    redirect to). Redirects are logged to stderr (captured in the
    backend log).
    """
    global _RAW_SAVE
    import ida_loader
    orig = _RAW_SAVE = ida_loader.save_database

    def _save(outfile: str | None = None, *args: Any, **kwargs: Any):
        safe, warn = _safe_save_target(outfile if outfile else None)
        if not safe:
            raise RuntimeError(
                "pry save_database guard: refusing to save — no input "
                "path recorded and no safe database target given")
        if warn:
            print(f"[pry-guard] save_database redirected: {warn}",
                  file=sys.stderr, flush=True)
        return orig(safe, *args, **kwargs)

    ida_loader.save_database = _save
    # idaapi star-imports ida_loader; some idalib builds had their own copy.
    for mod in (sys.modules.get("idaapi"), _core.idapro):
        if hasattr(mod, "save_database"):
            mod.save_database = _save


def _record_input_path() -> None:
    """Patch idapro.open_database to remember the input path for our
    safe-save-target logic. Runs BEFORE _patch_no_auto's wrapper so
    the two decorators chain cleanly."""
    idapro = _core.idapro
    orig = idapro.open_database

    def _wrap(path: str, run_auto_analysis: bool = True):
        global _DB_PATH, _INPUT_PATH_FOR_SAVE, _RESTORED
        path = str(path)
        _INPUT_PATH_FOR_SAVE = path
        # .id0 is what a killed session leaves behind; IDA picks it up too.
        _RESTORED = (path.lower().endswith(_DB_EXTENSIONS)
                     or os.path.exists(path + ".i64")
                     or os.path.exists(path + ".id0"))
        rc = orig(path, run_auto_analysis=run_auto_analysis)
        try:
            import ida_loader
            _DB_PATH = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
        except Exception:  # noqa: BLE001 - the default target still works
            _DB_PATH = ""
        return rc

    idapro.open_database = _wrap


def _patch_no_auto() -> None:
    """Env-gate: `PRY_IDA_NO_AUTO=1` makes open_database skip autoanalysis.
    Speeds bring-up on huge drivers when the caller wants to control
    analysis manually (add_func on specific eas, then auto_wait)."""
    idapro = _core.idapro
    orig = idapro.open_database

    def _open(path: str, run_auto_analysis: bool = True) -> Any:
        if os.environ.get("PRY_IDA_NO_AUTO") == "1":
            run_auto_analysis = False
        return orig(path, run_auto_analysis=run_auto_analysis)

    idapro.open_database = _open
