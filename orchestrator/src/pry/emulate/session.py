"""Public session type, session-registry helpers, and target-seeding."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from ..codegen import CodegenUnavailable
from .base import EMU_SESSIONS, SESSION_TTL_S, _Engine, _next_id
from .speakeasy_engine import _SpeakeasyEngine
from .unicorn_engine import _UnicornEngine

# ---------------------------------------------------------------------------
# Public session type
# ---------------------------------------------------------------------------


class EmuSession:
    """One live emulator instance + its bookkeeping (cursor, snapshot
    store). Callers should not construct these directly — use
    :func:`create_session`.
    """

    def __init__(self, session_id: str, *, engine: _Engine) -> None:
        self.id = session_id
        self.engine = engine
        self.cursor: int = 0
        self.created_ts = time.time()
        self.last_ts = self.created_ts
        self.snapshots: dict[str, dict[str, Any]] = {}
        self._snap_seq = 0
        # Serializes every operation on this session's native engine: a
        # `run` in a worker thread racing a `close`/`mem_write`/`regs`
        # on the same unicorn handle is a native crash, not an error.
        self.lock = asyncio.Lock()
        self.closed = False

    @property
    def arch(self) -> str:
        # the engine's: a loaded image decides it, not what create was told
        return self.engine.arch

    def busy(self) -> bool:
        return self.lock.locked()

    def touch(self) -> None:
        self.last_ts = time.time()

    def idle_s(self) -> float:
        return time.time() - self.last_ts

    def summary(self) -> dict[str, Any]:
        return {"session_id": self.id, "arch": self.arch,
                "engine": self.engine.kind, "loaded": self.engine.loaded,
                "entry": hex(self.engine.entry) if self.engine.entry else "0x0",
                "cursor": hex(self.cursor),
                "created_ts": self.created_ts,
                "idle_s": round(self.idle_s(), 1),
                "snapshots": len(self.snapshots)}

    def add_snapshot(self, snap: dict[str, Any], label: str = "") -> str:
        self._snap_seq += 1
        sid = f"s{self._snap_seq:04d}"
        snap = dict(snap)
        snap["label"] = label
        snap["ts"] = time.time()
        self.snapshots[sid] = snap
        return sid


def create_session(*, arch: str = "x64",
                   engine: str = "speakeasy") -> EmuSession:
    """Build a new :class:`EmuSession` and register it.

    ``engine`` picks the backend: ``speakeasy`` (default, full Windows
    veneer) or ``unicorn`` (bare CPU). Missing native bindings surface
    as :class:`CodegenUnavailable`.
    """
    if arch not in ("x64", "x86"):
        raise ValueError(f"arch must be x64|x86, got {arch!r}")
    eng_name = engine.lower()
    if eng_name in ("speakeasy", "se"):
        try:
            eng: _Engine = _SpeakeasyEngine(arch)
        except CodegenUnavailable:
            raise
        except Exception as exc:
            # Speakeasy's native chain is fragile across Python versions;
            # surface a cleaner error and hint at the escape hatch.
            raise CodegenUnavailable("speakeasy-emulator", exc)
    elif eng_name in ("unicorn", "raw", "uc"):
        eng = _UnicornEngine(arch)
    else:
        raise ValueError(f"unknown engine {engine!r} (speakeasy|unicorn)")

    sid = _next_id()
    session = EmuSession(sid, engine=eng)
    EMU_SESSIONS[sid] = session
    return session


def get_session(session_id: str) -> EmuSession:
    s = EMU_SESSIONS.get(session_id)
    if s is None:
        raise KeyError(f"no emulator session with id {session_id!r}")
    s.touch()
    return s


def close_session(session_id: str) -> bool:
    """Close + unregister. Callers on the event loop should hold
    ``session.lock`` (see :func:`close_session_locked`) so a running
    emulation is never freed underneath its worker thread."""
    s = EMU_SESSIONS.pop(session_id, None)
    if s is None:
        return False
    s.closed = True
    try:
        s.engine.close()
    except Exception:  # pragma: no cover
        pass
    return True


async def close_session_locked(session_id: str) -> bool:
    """:func:`close_session` after any in-flight op on the session ends."""
    s = EMU_SESSIONS.get(session_id)
    if s is None:
        return False
    async with s.lock:
        if s.closed:
            return False
        return close_session(session_id)


def list_sessions() -> list[dict[str, Any]]:
    reap_idle()
    return [s.summary() for s in EMU_SESSIONS.values()]


def reap_idle(ttl_s: float = SESSION_TTL_S) -> int:
    """Close any session that has been idle longer than ``ttl_s`` seconds.
    Returns the number of sessions reaped.
    """
    now = time.time()
    reaped = 0
    for sid, s in list(EMU_SESSIONS.items()):
        # A session mid-operation is in use by definition — reaping it
        # would free the engine under a running worker thread.
        if now - s.last_ts > ttl_s and not s.busy():
            close_session(sid)
            reaped += 1
    return reaped


# ---------------------------------------------------------------------------
# Live seeding — pull state from a target and hydrate the emulator.
# ---------------------------------------------------------------------------


#: TEB and the page after it (it is 0x1878 bytes on x64).
_TEB_SIZE = 0x2000


async def _stopped_thread(client: Any) -> tuple[int, int]:
    """(pid, TEB) of the thread the debugger stands in, 0 for unknown."""
    try:
        answer = await client.debug_cmd("r @$teb")
        found = re.search(r"\$teb=([0-9a-f`]+)", answer.get("output", ""))
        return (int((answer.get("state") or {}).get("pid") or 0),
                int(found[1].replace("`", ""), 16) if found else 0)
    except Exception:
        return 0, 0


async def seed_from_target(session: EmuSession, *, client: Any,
                            view: str, pid: int,
                            regions: list[dict[str, Any]],
                            debug_client: Any | None = None) -> dict[str, Any]:
    """Snapshot the live target's regs + selected memory regions and
    load them into the emulator so the caller can single-step from the
    same CPU state the real thread sees. Unicorn sessions only.

    ``regions`` is a list of ``{address, size, label}`` dicts (label is
    cosmetic). ``client`` is the connected agent client that services
    ``mem_read``; ``debug_client`` is the client that services ``regs``
    (usually the same object; if ``None``, ``client`` is used for both).
    """
    engine = session.engine
    if not isinstance(engine, _UnicornEngine):
        raise ValueError(
            "seed_from_target needs a unicorn session: create one with "
            "emulate_manage(action='create', engine='unicorn')")
    debug_client = debug_client or client
    holes: list[dict[str, Any]] = []
    bytes_seeded = 0
    regions_loaded = 0
    for region in regions:
        addr = region["address"]
        size = int(region["size"])
        try:
            addr_i = int(addr, 0) if isinstance(addr, str) else int(addr)
        except Exception as exc:
            raise ValueError(f"seed_from_target: bad region address {addr!r}: {exc}")
        try:
            # partial=True is a driver-side per-4KB walk (kernel view
            # only); user-view seeding must use the plain read.
            got = await client.mem_read(pid, addr_i, size, view,
                                          allow_fault=False,
                                          partial=(view == "kernel"),
                                          want_meta=True)
            if isinstance(got, tuple):
                blob, meta = got
                first_bad = int(meta.get("first_bad_offset", 0))
                read_bytes = int(meta.get("read_bytes", len(blob)))
                if read_bytes < size:
                    holes.append({"address": hex(addr_i),
                                   "requested": size,
                                   "got": read_bytes,
                                   "first_bad_offset": first_bad})
            else:
                blob = got
        except Exception as exc:
            holes.append({"address": hex(addr_i),
                           "requested": size,
                           "got": 0,
                           "error": str(exc)})
            continue
        if not blob:
            # Empty read counted as a hole above; nothing to hydrate.
            continue
        try:
            # pages a prior seed mapped are written over as they are
            engine.map_missing(addr_i, len(blob))
            engine.mem_write(addr_i, blob)
        except Exception as exc:
            holes.append({"address": hex(addr_i),
                           "requested": size,
                           "got": 0,
                           "error": f"not mapped in the emulator: {exc}"})
            continue
        bytes_seeded += len(blob)
        regions_loaded += 1

    # Regs pull — do this last so a partial mem hydration still updates
    # the cursor. The agent's GetRegs RPC has no thread selector — it
    # reports the debugged process's context, so this only hydrates regs
    # when a debug_manage session is attached on the target.
    try:
        if hasattr(debug_client, "debug_regs"):
            raw_regs = await debug_client.debug_regs()
        else:  # pragma: no cover
            raw_regs = await debug_client.regs()
    except Exception as exc:
        raw_regs = {}
        holes.append({"regs_error": str(exc)})
    raw_regs = dict(raw_regs or {})
    # A segment base the agent could not read is 0 in its answer.
    raw_regs.pop("gs_base_low", None)
    for name in ("gs_base", "fs_base"):
        if raw_regs.get(name) in (0, "0x0"):
            del raw_regs[name]
    stopped_pid, teb = (await _stopped_thread(debug_client) if raw_regs
                        else (0, 0))
    if stopped_pid and pid and stopped_pid != pid:
        raw_regs = {}
        holes.append({"regs_error": "the debugger is attached to pid "
                                    f"{stopped_pid}, not {pid}"})
    elif teb and engine.arch == "x64" and "gs_base" not in raw_regs:
        # Nearly all Windows code reads the thread's own block through gs.
        raw_regs["gs_base"] = teb
        try:
            block = await client.mem_read(pid, teb, _TEB_SIZE, view,
                                          allow_fault=False)
            engine.map_missing(teb, len(block))
            engine.mem_write(teb, block)
            bytes_seeded += len(block)
        except Exception as exc:
            holes.append({"address": hex(teb), "requested": _TEB_SIZE,
                           "got": 0, "error": f"thread block: {exc}"})
    agent_warnings = raw_regs.pop("warnings", None)
    regs_written: dict[str, int] = {}
    regs_skipped: list[str] = []
    for name, val in raw_regs.items():
        name = str(name).lower()
        try:
            iv = int(val, 0) if isinstance(val, str) else int(val)
            as_name = name
            # the agent says rax, rip, ...: a 32-bit session takes a value
            # that fits under the 32-bit name
            if engine.arch == "x86" and name.startswith("r") and iv < 1 << 32:
                as_name = "e" + name[1:]
            engine.write_regs({as_name: iv})
        except Exception:
            regs_skipped.append(name)
        else:
            regs_written[as_name] = iv
    ip_name = "rip" if engine.arch == "x64" else "eip"
    if ip_name in regs_written:
        session.cursor = regs_written[ip_name]

    out: dict[str, Any] = {
        "ok": True,
        "session_id": session.id,
        "regions_loaded": regions_loaded,
        "bytes_seeded": bytes_seeded,
        "holes": holes,
        "regs_written": regs_written,
        "cursor": hex(session.cursor) if session.cursor else "0x0"}
    if regs_skipped:
        out["regs_skipped"] = regs_skipped
    if agent_warnings:
        out["warnings"] = agent_warnings
    return out
