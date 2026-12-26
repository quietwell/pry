"""Session registry + backend lifecycle: spawn, adopt, probe, reap, list,
close.  Every open IDA backend the shim knows about lives in ``SESSIONS``
here.

A backend is one IDA process holding one database. Several names can point at
it (two agents opening the same file), so it is only stopped when the last
name closes, and never before its database is saved.
"""
from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
import uuid
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import ClientSession
from mcp.client.sse import sse_client

from .backend import (
    POLL_INTERVAL_S,
    READY_TIMEOUT_S,
    _backend_cmd,
    _free_port,
    _prevalidate_pe,
)
from .logging import _log, _open_bounded_log, _tail_log, scratch_dir


# session_id -> state dict; path key -> session_id; alias name -> session_id
SESSIONS: dict[str, dict] = {}
BY_PATH: dict[str, str] = {}
ALIASES: dict[str, str] = {}
STACKS: list[AsyncExitStack] = []  # deliberately leaked until process exit
LOCKS: dict[str, asyncio.Lock] = {}


REG_LOCK = asyncio.Lock()

# How long a backend may take to answer a probe before it counts as busy.
PROBE_TIMEOUT_S = 3.0
# How long close waits for a call that is still running in the backend.
CLOSE_BUSY_WAIT_S = 10.0
# Packing a database of several GB takes minutes.
CLOSE_SAVE_TIMEOUT_S = float(os.environ.get("PRY_IDA_CLOSE_TIMEOUT_S", "900"))
# The SDK's defaults (5 s to post, 5 min of silence) drop the connection
# while IDA is merely busy: one long call stops its event loop. A backend
# that dies closes the socket, so nothing relies on these to notice.
SSE_TIMEOUT_S = 24 * 3600.0


def _sess_payload(sid: str) -> dict:
    st = SESSIONS[sid]
    return {
        "success": True,
        "session": {
            "session_id": sid,
            "input_path": st["path"],
            "filename": Path(st["path"]).name,
            "port": st["port"],
        },
        "message": f"Binary opened: {Path(st['path']).name} ({sid})",
    }


def _names_of(sid: str) -> list[str]:
    """Every name that still points at this backend."""
    return sorted(k for k, v in ALIASES.items() if v == sid)


def _find_sid(key: str) -> str | None:
    """Session id for a name or id. Only an EMPTY key may fall back to the
    one open session: guessing for a wrong name answers from the wrong
    database, or closes someone else's."""
    if not key:
        return next(iter(SESSIONS)) if len(SESSIONS) == 1 else None
    sid = ALIASES.get(key, key)
    return sid if sid in SESSIONS else None


def _unknown_session(where: str, key: str | None) -> RuntimeError:
    known = ", ".join(sorted(set(ALIASES) | set(SESSIONS))) or "none"
    return RuntimeError(f"{where}unknown session {key!r}; known sessions: {known}")


def _resolve(database: str | None) -> tuple[str, ClientSession]:
    sid = _find_sid(database or "")
    if sid is None:
        raise _unknown_session("", database)
    return sid, SESSIONS[sid]["session"]


def _kill(st: dict) -> None:
    proc = st.get("proc")
    if proc is not None and proc.returncode is None:
        try:
            # /T kills the whole launcher tree (idalib-mcp.exe -> venv
            # redirector -> real python); os.kill would orphan children.
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10)
        except Exception:  # noqa: BLE001 - best-effort teardown
            try:
                os.kill(proc.pid, signal.SIGTERM)
            except OSError:
                pass


def _exited(st: dict) -> bool:
    proc = st.get("proc")
    return proc is None or proc.returncode is not None


async def _probe(st: dict) -> str:
    """``alive``, ``busy`` or ``dead``.

    Busy means the process runs but does not answer yet: IDA is
    single-threaded, so one long call (also a cancelled one, which IDA
    finishes regardless) blocks every other. Only a dead backend may be
    reaped, because killing a busy one loses its unsaved work.
    """
    if _exited(st):
        return "dead"
    lock = st["lock"]
    if lock.locked():
        return "busy"
    try:
        async with lock:
            await asyncio.wait_for(st["session"].list_tools(),
                                   timeout=PROBE_TIMEOUT_S)
    except asyncio.TimeoutError:
        return "dead" if _exited(st) else "busy"
    except Exception:  # noqa: BLE001 - the connection itself is gone
        return "dead"
    return "alive"


async def _reap_dead(sid: str, st: dict) -> None:
    """Tear down a session's backend + log/pump. Caller has already
    removed sid from SESSIONS/BY_PATH/ALIASES under REG_LOCK.

    Awaits the pump task briefly before closing its log fh so a
    still-iterating `async for chunk in proc.stdout` never writes
    to a closed file (its broad except swallows the ValueError but
    the last log line is torn and the task is GC'd as 'Task was
    destroyed but it is pending!').
    """
    _kill(st)
    pm = st.get("pump")
    if pm is not None:
        try:
            await asyncio.wait_for(asyncio.shield(pm), timeout=3)
        except Exception:  # noqa: BLE001 - teardown races the pump
            pass
        pm.cancel()
    lf = st.get("log_fh")
    if lf is not None:
        try:
            lf.close()
        except Exception:  # noqa: BLE001
            pass


async def _open(input_path: str, run_auto_analysis: bool = True,
                preferred_session_id: str = "", mode: str = "", **_kw) -> str:
    resolved = str(Path(input_path).resolve())
    key = resolved.lower()
    # Pre-validate before any spawn: catches the nvlddmkm-style duplicate
    # `.text` case with an actionable error instead of an rc=1 crash.
    _prevalidate_pe(resolved)
    # In-flight spawn guard keyed by path: BY_PATH[key] isn't populated
    # until the backend finishes initializing (up to READY_TIMEOUT_S=230s),
    # so the later BY_PATH re-check only catches races against ALREADY-
    # finished spawns. Without this guard two concurrent opens for the
    # same path would both take the fresh-spawn branch, leaking one full
    # idalib backend. Different paths still spawn in parallel.
    async with REG_LOCK:
        spawn_lock = LOCKS.setdefault(key, asyncio.Lock())
    async with spawn_lock:
        return await _open_locked(resolved, key, run_auto_analysis,
                                  preferred_session_id)


async def _open_locked(resolved: str, key: str, run_auto_analysis: bool,
                       preferred_session_id: str) -> str:
    # Imported lazily to break the sessions <-> listing cycle at import
    # time; listing.py's module-level state already imports from us.
    from .listing import _maybe_populate_schemas

    # Adoption path: if we already have a session for this path, verify the
    # backend is still answering BEFORE handing it back. A stale entry
    # (backend crashed / port closed / SSE torn down out-of-band) would
    # otherwise poison every subsequent call on that sid. Probe outside
    # REG_LOCK so a hung backend cannot wedge concurrent opens.
    existing_sid: str | None = None
    existing_st: dict | None = None
    async with REG_LOCK:
        if key in BY_PATH:
            existing_sid = BY_PATH[key]
            existing_st = SESSIONS.get(existing_sid)
            if preferred_session_id and existing_st is not None:
                ALIASES[preferred_session_id] = existing_sid
    if existing_sid is not None and existing_st is not None:
        if await _probe(existing_st) != "dead":
            return json.dumps(_sess_payload(existing_sid))
        _log(f"shim: reaping stale backend sid={existing_sid} for {resolved}")
        async with REG_LOCK:
            # Only unregister if the mapping still points at THIS st;
            # a racing re-open may have already swapped in a fresh one.
            if SESSIONS.get(existing_sid) is existing_st:
                SESSIONS.pop(existing_sid, None)
                if BY_PATH.get(key) == existing_sid:
                    BY_PATH.pop(key, None)
                for k in [k for k, v in ALIASES.items() if v == existing_sid]:
                    ALIASES.pop(k, None)
                reap_this = True
            else:
                reap_this = False
        if reap_this:
            await _reap_dead(existing_sid, existing_st)
        # Fall through to the fresh-spawn path below.
    async with REG_LOCK:
        # Re-check: another caller may have raced ahead and (re-)populated
        # the mapping while we were probing/reaping.
        if key in BY_PATH:
            sid = BY_PATH[key]
            if preferred_session_id:
                ALIASES[preferred_session_id] = sid
            return json.dumps(_sess_payload(sid))
        # Never the caller's name: a name can be closed and given to another
        # file while a second name keeps this backend open, and an id that
        # spells the same would then route to the wrong database.
        sid = f"sess_{uuid.uuid4().hex[:8]}"
        ALIASES[preferred_session_id or sid] = sid
        log_path = scratch_dir() / f"pry_idalib_{preferred_session_id or sid}.log"
        if any(st.get("log_path") == log_path for st in SESSIONS.values()):
            log_path = scratch_dir() / f"pry_idalib_{sid}.log"

    port = _free_port()
    cmd = _backend_cmd(resolved, port)
    log_fh = _open_bounded_log(log_path)
    # `run_auto_analysis=False` -> env gate honored by our extension entry.
    # The vanilla idalib_server hardcodes autoanalysis on; on a 100 MB
    # driver that's 20-40 min per open.
    child_env = dict(os.environ)
    # So it saves and exits by itself if this process is ended.
    child_env["PRY_IDA_SHIM_PID"] = str(os.getpid())
    if not run_auto_analysis:
        child_env["PRY_IDA_NO_AUTO"] = "1"
    # stdin=DEVNULL: severs any inherited orchestrator/bridge pipe stdin
    # that would otherwise dangle on the backend. stdout=PIPE + stderr=STDOUT
    # feed the async pump task -> log file. Launcher chain bypassed by using
    # `python -m ida_pro_mcp.idalib_server` (one layer only).
    creationflags = 0
    if sys.platform == "win32":
        # New process group => backend does not share the shim's console
        # control handling; also avoids stdio-ancestry surprises when the
        # orchestrator itself was spawned as a stdio child of a bridge.
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        creationflags=creationflags, env=child_env,
    )

    async def _pump() -> None:
        try:
            assert proc.stdout is not None
            async for chunk in proc.stdout:
                log_fh.write(chunk)
                log_fh.flush()
        except Exception:  # noqa: BLE001 - backend teardown races the pump
            pass

    pump = asyncio.create_task(_pump())
    _log(f"shim: spawned backend pid={proc.pid} port={port} for {resolved}")

    # Cheap TCP-connect probe first; only enter the SSE context ONCE the
    # port is up. httpx-sse's aconnect_sse cleanup path raises GeneratorExit
    # on cancellation and crashes the task group -> the shim would die and
    # the bridge would report "supervisor exited before responding". By
    # avoiding aclose() on a live SSE stream in the retry loop we sidestep
    # that entirely.
    deadline = time.monotonic() + READY_TIMEOUT_S
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.returncode is not None:
            break
        try:
            _tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _tcp.settimeout(1.0)
            _tcp.connect(("127.0.0.1", port))
            _tcp.close()
        except OSError as exc:
            last_err = exc
            await asyncio.sleep(POLL_INTERVAL_S)
            continue
        break
    else:
        _kill({"proc": proc})
        try:
            await asyncio.wait_for(asyncio.shield(pump), timeout=3)
        except Exception:  # noqa: BLE001
            pass
        pump.cancel()
        log_fh.close()
        raise RuntimeError(
            f"idb_open: backend TCP port {port} never opened in "
            f"{READY_TIMEOUT_S}s: {last_err}. "
            + _tail_log(log_path))

    if proc.returncode is None:
        # Now build the SSE context ONCE; shield initialize from external
        # cancellation so a caller giving up doesn't tear the SSE stream
        # apart mid-flight (that's the GeneratorExit crash).
        stack = AsyncExitStack()
        try:
            r, w = await stack.enter_async_context(
                sse_client(f"http://127.0.0.1:{port}/sse",
                           timeout=SSE_TIMEOUT_S,
                           sse_read_timeout=SSE_TIMEOUT_S))
            sess = await stack.enter_async_context(ClientSession(r, w))
            await asyncio.wait_for(asyncio.shield(sess.initialize()),
                                   timeout=60)
        except Exception as exc:  # noqa: BLE001
            # Best-effort teardown; swallow aclose errors so they cannot
            # bubble up and crash the shim.
            try:
                await asyncio.wait_for(asyncio.shield(stack.aclose()), timeout=2)
            except Exception:  # noqa: BLE001
                pass
            _kill({"proc": proc})
            try:
                await asyncio.wait_for(asyncio.shield(pump), timeout=3)
            except Exception:  # noqa: BLE001
                pass
            pump.cancel()
            log_fh.close()
            raise RuntimeError(
                f"idb_open: SSE initialize failed: {exc}. "
                + _tail_log(log_path)) from exc
        STACKS.append(stack)  # intentionally never closed (process lifetime)
        async with REG_LOCK:
            SESSIONS[sid] = {"session": sess, "proc": proc, "port": port,
                             "path": resolved, "lock": asyncio.Lock(),
                             "log_fh": log_fh, "log_path": log_path,
                             "pump": pump}
            BY_PATH[key] = sid
            ALIASES.setdefault(preferred_session_id or sid, sid)
        # First successful session -> pull real per-tool schemas from the
        # backend so downstream `ida_manage schemas` returns argument shapes.
        await _maybe_populate_schemas(sess)
        return json.dumps(_sess_payload(sid))
    _kill({"proc": proc})
    try:
        await asyncio.wait_for(asyncio.shield(pump), timeout=3)
    except Exception:  # noqa: BLE001
        pass
    pump.cancel()
    log_fh.close()
    if proc.returncode is not None:
        raise RuntimeError(
            f"idb_open: backend exited rc={proc.returncode}: see {log_path.name}. "
            + _tail_log(log_path))
    raise RuntimeError(
        f"idb_open: backend not ready after {READY_TIMEOUT_S}s: {last_err}. "
        + _tail_log(log_path))


async def _list() -> str:
    # Snapshot under the lock, then probe each backend WITHOUT holding it:
    # a stuck backend would otherwise wedge every other shim caller for the
    # probe's timeout window. Dead entries get reaped so the returned list
    # reflects reality — a follow-up idb_open will respawn from scratch.
    async with REG_LOCK:
        snapshot: list[tuple[str, dict]] = [(sid, st) for sid, st in SESSIONS.items()]
    if not snapshot:
        return json.dumps({"sessions": [], "count": 0})
    probes = await asyncio.gather(
        *(_probe(st) for _, st in snapshot),
    )
    alive: list[tuple[str, dict, bool]] = []
    dead: list[tuple[str, dict]] = []
    for (sid, st), state in zip(snapshot, probes):
        if state == "dead":
            dead.append((sid, st))
        else:
            alive.append((sid, st, state == "busy"))
    if dead:
        reaped: list[tuple[str, dict]] = []
        async with REG_LOCK:
            for sid, st in dead:
                # Skip anything a racing re-open replaced with a fresh st.
                if SESSIONS.get(sid) is not st:
                    continue
                SESSIONS.pop(sid, None)
                for k in [k for k, v in BY_PATH.items() if v == sid]:
                    BY_PATH.pop(k, None)
                for k in [k for k, v in ALIASES.items() if v == sid]:
                    ALIASES.pop(k, None)
                reaped.append((sid, st))
        for sid, st in reaped:
            _log(f"shim: reaped stale backend sid={sid} in idb_list")
            await _reap_dead(sid, st)
    # Include a liveness marker so `idb_list` callers can distinguish
    # "session tracked" from "session tracked AND probed alive right
    # now". `port` + `backend_pid` help operators correlate with the OS
    # process view.
    sessions = [
        {"session_id": sid, "input_path": st["path"],
         "filename": Path(st["path"]).name,
         "names": _names_of(sid),
         "backend_alive": True,
         "busy": busy,
         "port": st.get("port"),
         "backend_pid": st["proc"].pid if st.get("proc") is not None else None}
        for sid, st, busy in alive
        if SESSIONS.get(sid) is st      # not closed while another was probed
    ]
    reaped_names = [sid for sid, _ in dead if SESSIONS.get(sid) is None]
    return json.dumps({"sessions": sessions, "count": len(sessions),
                       "reaped_dead": reaped_names})


_IDA_GONE = {"saved": False,
             "note": "the IDA process has exited; only what it saved before "
                     "that is on disk"}


async def _shut_backend(st: dict, save: bool,
                        busy_wait_s: float | None = None) -> dict:
    """Have the backend save and close its database. Raises when it could
    not, and then the process must be left running."""
    if _exited(st):
        return dict(_IDA_GONE)
    lock = st["lock"]
    try:
        await asyncio.wait_for(lock.acquire(),
                               timeout=busy_wait_s or CLOSE_BUSY_WAIT_S)
    except asyncio.TimeoutError:
        if not save:
            return {"saved": False}
        raise RuntimeError(
            "idb_close: IDA is still busy with another call, so nothing was "
            "saved and the session stays open. Retry when it finishes, or "
            "pass save=false to discard unsaved changes.") from None
    try:
        r = await asyncio.wait_for(
            st["session"].call_tool("idb_shutdown", {"save": save}),
            timeout=CLOSE_SAVE_TIMEOUT_S if save else CLOSE_BUSY_WAIT_S)
        text = "\n".join(getattr(c, "text", "") for c in r.content)
        if r.isError:
            raise RuntimeError(text or "tool error")
        out = json.loads(text)
        if not out.get("ok"):
            raise RuntimeError(out.get("error") or text)
    except Exception as exc:  # noqa: BLE001 - reported below
        if not save:
            return {"saved": False}
        if _exited(st):
            return dict(_IDA_GONE)
        why = (f"no answer within {CLOSE_SAVE_TIMEOUT_S:.0f}s"
               if isinstance(exc, asyncio.TimeoutError)
               else f"{type(exc).__name__}: {exc}")
        raise RuntimeError(
            f"idb_close: saving failed ({why}). The session stays open so "
            "nothing is lost. Retry, or pass save=false to discard unsaved "
            "changes.") from exc
    finally:
        lock.release()
    return {k: out[k] for k in ("saved", "target", "bytes") if k in out}


async def _close(database: str = "", name: str = "", save: bool = True,
                 force: bool = False, **_kw) -> str:
    """Drop one name. Its last name (or force=True) saves and stops IDA.

    ``database`` is the session id the bridge routes by; ``name`` says whose
    name is leaving when several share the backend. Either works alone.
    """
    key = name or database
    sid = _find_sid(database or name)
    if sid is None:
        raise _unknown_session("idb_close: ", database or name)
    if SESSIONS[sid].get("closing"):
        raise RuntimeError(f"idb_close: {key!r} is already being closed")
    # An open of the same file waits for this, and the other way round: it
    # would otherwise be handed a database that is about to disappear.
    async with LOCKS.setdefault(SESSIONS[sid]["path"].lower(), asyncio.Lock()):
        return await _close_locked(key, database or name, save, force)


async def _close_locked(key: str, database: str, save: bool,
                        force: bool) -> str:
    async with REG_LOCK:
        sid = _find_sid(database)
        if sid is None:
            raise _unknown_session("idb_close: ", database)
        st = SESSIONS[sid]
        others = [n for n in _names_of(sid) if n != key]
        if others and not force:
            if ALIASES.get(key) != sid:
                raise RuntimeError(
                    f"idb_close: {key!r} is not one of this session's names; "
                    f"it is still open as {', '.join(others)}. Close it by "
                    "that name, or pass force=true.")
            ALIASES.pop(key)
            return json.dumps({"success": True, "status": "detached",
                               "session_id": sid, "still_open_as": others})
        st["closing"] = True
    # Registered until the save has worked: a failed close must leave a
    # session that can still be used.
    try:
        result = await _shut_backend(st, save)
    except BaseException:
        st["closing"] = False
        raise
    async with REG_LOCK:
        SESSIONS.pop(sid, None)
        for table in (BY_PATH, ALIASES):
            for k in [k for k, v in table.items() if v == sid]:
                table.pop(k)
    # Use the shared teardown so the pump task is awaited before its log
    # fh is closed -- otherwise a mid-iteration `async for chunk in
    # proc.stdout` writes to a closed fh (its except swallows it, but
    # the last log line is torn and the task can be GC'd as
    # 'Task was destroyed but it is pending!').
    await _reap_dead(sid, st)
    return json.dumps({"success": True, "closed": sid, **result})


async def _save_all(timeout_s: float = 25.0) -> None:
    """Save and close every database: the shim is about to exit.

    One that needs longer is left running. It finishes, notices that the shim
    is gone, saves and exits; killing it could cut a save in half.
    """
    async def _one(sid: str, st: dict) -> None:
        try:
            await asyncio.wait_for(
                _shut_backend(st, True, busy_wait_s=2 * timeout_s), timeout_s)
        except asyncio.TimeoutError:
            st["left_running"] = True
            _log(f"shim: {sid} is still busy; it saves and exits by itself")
        except Exception as exc:  # noqa: BLE001 - save the others regardless
            _log(f"shim: exit save failed for {sid}: {exc}")

    await asyncio.gather(*(_one(sid, st) for sid, st in SESSIONS.items()))


def _cleanup() -> None:
    for st in list(SESSIONS.values()):
        if not st.get("left_running"):
            _kill(st)
