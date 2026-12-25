"""What the verbs of ``clr_manage`` share.

A :class:`Look` is one call: it knows the target, the time and the read budget
that are left, and it collects in ``limits`` everything that kept the answer from
being complete. :meth:`Look.answer` turns that into the coverage of the answer,
so no verb can hand over part of the truth as all of it."""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ....agent_client._errors import AgentRpcError
from ....clr.errors import ClrError
from ....clr.sessions import ClrSession
from ..._artifacts import (
    find_artifact_by_sha_async,
    resolve_artifact_path,
    valid_sha_prefix,
)
from ..._coverage import coverage
from .._runtime.driver_gate import sibling_view
from .._runtime.envelope import _list_envelope
from .._runtime.response import _j
from ..context import Context
from ..mem.heap_open import Refused, unreadable

TOOL = "clr_manage"
TIMEOUT_S = 45.0
MAX_TIMEOUT_S = 55.0       # MCP hosts drop a call after about 60 s
_ENDED_S = 3.0             # to ask whether the process is still there

READ_MB = 256              # of target memory, per call
MAX_READ_MB = 2048

# options={...}: what each one means, and the verbs that take it
MAX_READ = {"max_read_mb": f"how much of the process's memory the call may read, in MB "
                           f"(default {READ_MB}, at most {MAX_READ_MB}); no use for a dump"}
MIN_COUNT = {"min_count": "leave out types with fewer objects than this"}
OPTIONS: dict[str, dict[str, str]] = {"heap_stat": {**MAX_READ, **MIN_COUNT}}

# what an answer that is not complete may lack
_LACKS = {
    "runtimes": "another runtime may be there",
    "modules": "modules may be missing",
    "method_at": "the addresses with status 'unknown' may belong to a method",
    "threads": "threads may be missing, and exception=null may only mean that it could "
               "not be read",
    "stack": "frames or whole threads may be missing",
    "heap_stat": "objects are missing, so the counts are too low",
}

# for a refusal that comes without advice
_HINTS = {
    "clr_unsupported": "clr_manage(action='runtimes') says which runtimes are there. A "
                       "NativeAOT program is machine code: use bin_manage and IDA",
    "dac_missing": "the debugging DLL has to be of exactly this build: set "
                   "symbols.allow_download to fetch it from Microsoft",
    "dac_untrusted": "only a debugging DLL that Microsoft signed for this purpose is "
                     "loaded, and no setting changes that. Old .NET Framework builds such "
                     "as 4.8.9032 have none: update .NET Framework on the target",
}


@dataclass(frozen=True)
class Page:
    """How the caller wants the rows."""

    limit: int = 0
    offset: int = 0
    fields: list[str] | None = None
    filter: Any = ""
    summary: bool = False


@dataclass
class Look:
    ctx: Context
    action: str
    deadline: float
    options: dict[str, int]
    pid: int = 0
    view: str = ""
    client: Any = None                # of the view; None for a dump
    dump: Path | None = None
    warnings: list[str] = field(default_factory=list)
    limits: dict[str, str] = field(default_factory=dict)     # coverage limit -> in words
    ended: bool = False               # the process is gone since

    # ------------------------------------------------------------ the target ----

    @classmethod
    async def at(cls, ctx: Context, action: str, *, pid: int, path: str, sha256: str,
                 name: str, timeout_s: float, options: Any) -> Look:
        """What the caller named, or a refusal."""
        given = [label for label, value in (("pid", pid), ("path", path), ("sha256", sha256))
                 if value]
        if len(given) != 1 or pid < 0:
            raise Refused(action, "bad_arg",
                          f"pass one of pid=, path= and sha256=, not {' and '.join(given)}"
                          if len(given) > 1 else
                          "pass pid= for a process, or path= / sha256= for a dump of one",
                          "process_manage(action='list') shows the processes")
        seconds = timeout_s if timeout_s > 0 else TIMEOUT_S
        look = cls(ctx, action, time.monotonic() + min(seconds, MAX_TIMEOUT_S),
                   _options(action, options))
        if seconds > MAX_TIMEOUT_S:
            look.warnings.append(f"timeout_s is {MAX_TIMEOUT_S:g} at most: MCP clients give "
                                 "up on a call after about a minute")
        if pid:
            look.client = ctx.session.require_client(name)
            look.view = ctx.session.resolve_view_name(name)
            look.pid = pid
        else:
            look.dump = await dump_file(ctx, action, path, sha256)
            if "max_read_mb" in look.options:
                look.warnings.append("max_read_mb does nothing here: a dump is read whole")
        return look

    @property
    def is_live(self) -> bool:
        return self.dump is None

    @property
    def user_view(self) -> bool:
        return self.ctx.session.view_kind_of(self.view) == "user"

    @property
    def left(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    @property
    def read_mb(self) -> int:
        return self.options.get("max_read_mb", READ_MB)

    # ----------------------------------------------------------- the runtime ----

    async def open(self) -> ClrSession:
        """The session of the target, which has at least one runtime."""
        try:
            if self.dump is not None:
                return await self.ctx.clr.dump(self.dump, timeout_s=self.left)
            return await self.ctx.clr.live(self.client, view=self.view, pid=self.pid,
                                           timeout_s=self.left, max_bytes=self.read_mb << 20)
        except (ClrError, RuntimeError) as exc:
            raise await self._refusal(exc, None) from exc

    async def ask(self, op: str, args: dict[str, Any], *, runtime: int,
                  threads: bool = False) -> Answer:
        """What the helper says about one runtime of the target. What it could
        not see goes to ``limits``."""
        session = await self.open()
        row = self._pick(session.runtimes, runtime)
        try:
            result = await session.call(op, {"runtime": row["index"], **args},
                                        timeout_s=self.left, threads=threads,
                                        max_bytes=self.read_mb << 20)
        except (ClrError, RuntimeError) as exc:
            raise await self._refusal(exc, session, str(row.get("reason") or "")) from exc
        await self.note(result, session)
        return Answer(row, result["data"], session)

    def _pick(self, rows: list[dict[str, Any]], wanted: int) -> dict[str, Any]:
        """The runtime with this index; the only one for -1."""
        if wanted == -1 and len(rows) == 1:
            return rows[0]
        for row in rows:
            if row.get("index") == wanted:
                return row
        there = "; ".join(f"{row.get('index')}: {row.get('flavor')} "
                          f"{row.get('version') or 'of unknown version'} "
                          f"({row.get('module')}, {row.get('status')})" for row in rows)
        raise Refused(self.action, "bad_arg",
                      f"there are {len(rows)} .NET runtimes, so runtime= has to say which"
                      if wanted == -1 else f"there is no runtime {wanted}",
                      f"pass runtime= with one of these: {there}")

    async def _refusal(self, exc: Exception, session: ClrSession | None,
                       reason: str = "") -> Exception:
        """What to tell the caller about an error of the bridge or the agent.
        ``reason``: why the runtime cannot be inspected, if that is known."""
        if isinstance(exc, AgentRpcError):
            return exc                 # the guard knows the errors of a connection
        kind = exc.kind if isinstance(exc, ClrError) else ""
        # an empty process looks like one without .NET
        if self.is_live and kind in ("", "no_clr", "read_failed", "module_not_found") \
                and await self._has_ended(session):
            return self._gone()
        if isinstance(exc, ClrError):
            why = f": {reason}" if kind in _HINTS and reason and reason not in str(exc) else ""
            return Refused(self.action, kind, f"{exc}{why}", exc.hint or _HINTS.get(kind, ""))
        return unreadable(self.action, self.user_view, f"pid {self.pid}", str(exc))

    def _gone(self) -> Refused:
        return Refused(self.action, "process_gone", f"pid {self.pid} ended during the call",
                       "process_manage(action='list') shows what is running")

    async def _has_ended(self, session: ClrSession | None) -> bool:
        started = session.key[2] if session is not None else 0
        try:
            async with asyncio.timeout(max(self.left, _ENDED_S)):
                rows = await self.client.mem_processes()
        except (RuntimeError, TimeoutError):
            return False               # nobody knows, so nobody says so
        return not any(int(row.get("pid") or 0) == self.pid
                       and (not started or int(row.get("create_time_100ns") or 0) == started)
                       for row in rows)

    # ------------------------------------------------------------ the answer ----

    async def note(self, result: dict[str, Any], session: ClrSession) -> None:
        """Remember why ``result`` is not complete, if it is not."""
        stop, holes = result["stop"], result["holes"]
        if stop:
            slug, why = {
                "read_budget": ("read_budget", f"the call has read all it may "
                                f"({self.read_mb} MB): raise options={{'max_read_mb': ...}}"),
                "channel": ("connection_lost", "the connection to the target failed: check "
                            "target_manage(action='status')"),
            }.get(stop, ("timeout", f"the time was up: raise timeout_s ({MAX_TIMEOUT_S:g} "
                         "at most)"))
            self.limits[slug] = why
        if holes:
            self.limits["unreadable_memory"] = (
                f"{holes} part(s) of the memory could not be read or made no sense, and null "
                "may stand for one of them: "
                + ("a running process changes meanwhile, so call again" if self.is_live else
                   "the dump lacks them, take one with full memory"))
        if (stop or holes) and stop != "channel" and self.is_live \
                and await self._has_ended(session):
            self.ended = True
            self.limits["process_gone"] = f"pid {self.pid} ended during the call"

    def answer(self, rows: list[dict[str, Any]], page: Page, *, learned: bool | None = None,
               session: ClrSession, runtime: dict[str, Any] | None = None,
               scope: str = "enumeration", totals: dict[str, Any] | None = None,
               follow_up: dict[str, Any] | None = None, default_limit: int = 64,
               lacks: str = "") -> str:
        """The envelope. ``learned``: whether the rows say anything about the
        target; by default, whether there are any. ``lacks``: what an answer that
        is not complete may lack, if not the usual."""
        learned = bool(rows) if learned is None else learned
        if self.ended and not learned:
            raise self._gone()
        about: dict[str, Any] = {"consistency": session.source}
        if self.dump is not None:
            about["dump"] = self.dump.name
        if runtime is not None:
            about["runtime"] = {key: runtime.get(key)
                                for key in ("index", "flavor", "version", "arch")}
        warnings = list(self.warnings)
        if self.limits:
            warnings.append(f"not complete ({lacks or _LACKS[self.action]}): "
                            + "; ".join(self.limits.values()))
        env = _list_envelope(
            rows, tool=TOOL, action=self.action, limit=page.limit, offset=page.offset,
            fields=page.fields or (), filter=page.filter, summary=page.summary,
            global_cap=self.ctx.cfg.mcp_max_items(), default_limit=default_limit,
            extras=about, warnings=warnings)
        env["summary"].update(totals or {})
        status = "complete" if not self.limits else "partial" if learned else "unknown"
        if status == "unknown":            # then 0 is no number of anything
            env["summary"].update(dict.fromkeys(totals or {}))
        env["coverage"] = coverage(scope, status, *self.limits)
        if follow_up:
            env["next"] = follow_up
        return _j(env)

    # ---------------------------------------------------------- what to do next ----

    def by_dump(self, runtime: dict[str, Any]) -> dict[str, Any]:
        """The calls that get an exact answer, from a dump. None for a 32-bit
        process: the agent is a 64-bit program, and a dump that one writes of a
        32-bit process cannot be inspected. ``runtime`` is left out of the last
        call, because a dump may number its runtimes in another way."""
        if not self.is_live or self.ended or "connection_lost" in self.limits \
                or runtime.get("arch") != "x64":
            return {}
        file = f"clr_{self.pid}_{int(time.time())}.dmp"
        remote, local = f"C:\\Windows\\Temp\\pry\\{file}", f"dumps/{file}"
        # only the kernel view transfers files
        files = sibling_view(self.ctx, self.view, "kernel") or self.view
        again = {key: value for key, value in self.options.items() if key != "max_read_mb"}
        return {
            "dump": _step("dump_manage", "process_snapshot", pid=self.pid,
                          output_path=remote, name=self.view),
            "download": _step("file_manage", "download", remote_path=remote,
                              local_path=local, name=files),
            self.action: _step(TOOL, self.action, path=local,
                               **({"options": again} if again else {}))}


@dataclass(frozen=True)
class Answer:
    """What the helper said about ``runtime``."""

    runtime: dict[str, Any]
    data: dict[str, Any]
    session: ClrSession

    @property
    def rows(self) -> list[dict[str, Any]]:
        rows = self.data.get("rows")
        return rows if isinstance(rows, list) else []


def _step(tool: str, action: str, **args: Any) -> dict[str, Any]:
    return {"tool": tool, "action": action, "args": {"action": action, **args}}


async def dump_file(ctx: Context, action: str, path: str, sha256: str) -> Path:
    if sha256:
        found = None
        if valid_sha_prefix(sha256):
            found = await find_artifact_by_sha_async(ctx.cfg, sha256, ledger=ctx.ledger)
        if found is None:
            raise Refused(action, "artifact_missing", f"no artifact with sha256 {sha256[:64]!r}",
                          "file_manage(action='list_artifacts') shows what is there")
        return Path(found[0])
    file = resolve_artifact_path(ctx.cfg, path)
    if file is None:
        raise Refused(action, "bad_arg", f"{path!r} is outside the artifacts folder",
                      "file_manage(action='download', remote_path=...) brings a dump from the "
                      "target there, file_manage(action='ingest', local_path=...) one from "
                      "this PC; pass the path they return")
    return file


def _options(action: str, given: Any) -> dict[str, int]:
    """``options`` checked: an object, or its JSON text."""
    if isinstance(given, str):
        try:
            given = json.loads(given or "{}")
        except ValueError:
            given = [given]
    if not isinstance(given or {}, dict):
        raise Refused(action, "bad_arg", "options= is an object",
                      "e.g. options={'max_read_mb': 512}")
    known = OPTIONS.get(action, MAX_READ)
    top = {"max_read_mb": MAX_READ_MB, "min_count": 1 << 31}
    for key, value in (given or {}).items():
        if key not in known:
            raise Refused(action, "bad_arg", f"unknown option {key!r}",
                          f"{action} takes: {', '.join(known)}")
        if type(value) is not int or not 1 <= value < top[key] + 1:
            raise Refused(action, "bad_arg",
                          f"options.{key} is a whole number from 1 to {top[key]}")
    return dict(given or {})
