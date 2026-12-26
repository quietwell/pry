"""What the verbs of ``clr_manage`` share.

A :class:`Look` is one call: it knows the target, the time and the read budget
that are left, and it collects in ``limits`` everything that kept the answer from
being complete. :meth:`Look.answer` turns that into the coverage of the answer,
so no verb can hand over part of the truth as all of it."""
from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ....agent_client._errors import AgentRpcError
from ....clr.errors import ClrError, quoted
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
from ._dac import advice, why_not
from ._gaps import (
    A_MOMENT_S,
    HELPER_MEMORY,
    REASONS,
    a_dump_helps,
    another_call_helps,
    ended_again,
    gaps_of,
    lacks,
    lost_metadata,
)
from ._pages import KEEP_S, Pages, Seen, place_of
from ._text import own_words, version_of

TOOL = "clr_manage"
TIMEOUT_S = 45.0
MAX_TIMEOUT_S = 55.0       # MCP hosts drop a call after about 60 s
_ENDED_S = 3.0             # to ask whether the process is still there
MAX_TOLD = 8               # runtimes in a hint or in warnings; the target may name many
_MANY = 5000               # rows, after which filtering them would hold up other calls
_LOG_TOLD = 300            # characters of the helper's log in an error

READ_MB = 256              # of target memory, per call
MAX_READ_MB = 2048

# options={...}: what each one means, and the verbs that take it
MAX_READ = {"max_read_mb": f"how much of the process's memory the call may read, in MB "
                           f"(default {READ_MB}, at most {MAX_READ_MB}); no use for a dump"}
MIN_COUNT = {"min_count": "leave out types with fewer objects than this"}
OPTIONS: dict[str, dict[str, str]] = {"heap_stat": {**MAX_READ, **MIN_COUNT}}

# status of a runtime that cannot be inspected -> the kind of error of a call about it
KIND_OF = {"unsupported": "clr_unsupported", "unreadable": "read_failed",
           "dac_missing": "dac_missing", "dac_untrusted": "dac_untrusted"}


@dataclass(frozen=True)
class Page:
    """How the caller wants the rows."""

    limit: int = 0
    offset: int = 0
    look: str = ""                    # that the page has to come from, by the cursor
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
    pages: Pages = field(default_factory=Pages)
    asked: dict[str, Any] = field(default_factory=dict)      # the call, to repeat it
    steps: dict[str, Any] = field(default_factory=dict)      # for ``next``, by the verb
    seconds: float = TIMEOUT_S
    runtime: dict[str, Any] | None = None                    # the one it is about
    look_age_s: int | None = None     # of a kept look that this page is from
    session: ClrSession | None = None
    dump_helps: bool = True           # False e.g. for an address: it means nothing in a later dump

    # ------------------------------------------------------------ the target ----

    @classmethod
    async def at(cls, ctx: Context, action: str, *, pid: int, path: str, sha256: str,
                 name: str, timeout_s: float, options: Any, page: Page, pages: Pages) -> Look:
        """What the caller named, or a refusal."""
        given = [label for label, value in (("pid", pid), ("path", path), ("sha256", sha256))
                 if value]
        if len(given) != 1 or pid < 0:
            raise Refused(action, "bad_arg",
                          f"pass one of pid=, path= and sha256=, not {' and '.join(given)}"
                          if len(given) > 1 else
                          "pass pid= for a process, or path= / sha256= for a dump of one",
                          "process_manage(action='list') shows the processes")
        look = cls.at_files(ctx, action, timeout_s=timeout_s, options=options, page=page,
                            pages=pages)
        look.asked.update(pid=pid, path=path, sha256=sha256)
        if pid:
            look.client = ctx.session.require_client(name)
            look.view = ctx.session.resolve_view_name(name)
            look.pid, look.asked["name"] = pid, look.view
        else:
            look.dump = await dump_file(ctx, action, path, sha256)
            if "max_read_mb" in look.options:
                look.warnings.append("max_read_mb does nothing here: a dump is read whole")
        return look

    @classmethod
    def at_files(cls, ctx: Context, action: str, *, timeout_s: float, options: Any, page: Page,
                 pages: Pages) -> Look:
        """A look without a target, at what earlier ones have stored."""
        seconds = timeout_s if timeout_s > 0 else TIMEOUT_S
        look = cls(ctx, action, time.monotonic() + min(seconds, MAX_TIMEOUT_S),
                   _options(action, options), pages=pages, seconds=seconds)
        look.asked = {"options": look.options,
                      "timeout_s": 0 if seconds == TIMEOUT_S else min(seconds, MAX_TIMEOUT_S),
                      "filter": page.filter, "fields": page.fields, "limit": page.limit,
                      "summary": page.summary}
        if seconds > MAX_TIMEOUT_S:
            look.warnings.append(f"timeout_s is {MAX_TIMEOUT_S:g} at most: MCP clients give "
                                 "up on a call after about a minute")
        return look

    @property
    def is_live(self) -> bool:
        return self.client is not None

    @property
    def user_view(self) -> bool:
        return self.ctx.session.view_kind_of(self.view) == "user"

    @property
    def left(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    @property
    def more_time(self) -> float:
        """What timeout_s can be raised to; 0 when it was that much already."""
        return MAX_TIMEOUT_S if self.seconds < MAX_TIMEOUT_S else 0

    @property
    def read_mb(self) -> int:
        return self.options.get("max_read_mb", READ_MB)

    def possible(self, hint: str) -> str:
        """A hint of the bridge, which does not know what this call has had already."""
        if not self.more_time:
            hint = hint.replace("raise timeout_s", "no call can have more time")
        if self.read_mb >= MAX_READ_MB:
            hint = hint.replace("raise options.max_read_mb", "no call may read more")
        return hint

    # ----------------------------------------------------------- the runtime ----

    async def open(self) -> ClrSession:
        """The session of the target, which has at least one runtime."""
        if self.session is not None:
            return self.session
        try:
            if self.dump is not None:
                self.session = await self.ctx.clr.dump(self.dump, timeout_s=self.left)
            else:
                self.session = await self.ctx.clr.live(
                    self.client, view=self.view, pid=self.pid, timeout_s=self.left,
                    max_bytes=self.read_mb << 20)
        except (ClrError, RuntimeError) as exc:
            raise await self.refusal(exc, None) from exc
        return self.session

    async def ask(self, op: str, args: dict[str, Any], *, runtime: int,
                  threads: bool = False, save_to: Path | None = None) -> Answer:
        """What the helper says about one runtime of the target. What it could
        not see goes to ``limits``, and a file that it made into ``save_to``."""
        session = await self.open()
        row = self.runtime = self._pick(session.runtimes, runtime)
        try:
            result = await session.call(op, {"runtime": row["index"], **args},
                                        timeout_s=self.left, threads=threads,
                                        max_bytes=self.read_mb << 20, save_to=save_to)
        except (ClrError, RuntimeError) as exc:
            raise await self.refusal(exc, session, row) from exc
        await self.note(result, session, (row["index"], op, json.dumps(args, sort_keys=True)))
        return Answer(row, result["data"], session)

    def _pick(self, rows: list[dict[str, Any]], wanted: int) -> dict[str, Any]:
        """The runtime with this index; the only one for -1."""
        if wanted == -1 and len(rows) == 1:
            return rows[0]
        for row in rows:
            if row.get("index") == wanted:
                return row
        there = "; ".join(f"{row.get('index')}: {row.get('flavor')} {version_of(row)} "
                          f"({quoted(row.get('module'))}, {row.get('status')})"
                          for row in rows[:MAX_TOLD])
        if len(rows) > MAX_TOLD:
            there += "; and more, see action='runtimes'"
        raise Refused(self.action, "bad_arg",
                      f"there are {len(rows)} .NET runtimes, so runtime= has to say which"
                      if wanted == -1 else f"there is no runtime {wanted}",
                      f"pass runtime= with one of these: {there}")

    async def refusal(self, exc: Exception, session: ClrSession | None = None,
                       runtime: dict[str, Any] | None = None) -> Exception:
        """What to tell the caller about an error of the bridge or the agent,
        in a call about ``runtime``."""
        if isinstance(exc, AgentRpcError):
            return exc                 # the guard knows the errors of a connection
        kind = exc.kind if isinstance(exc, ClrError) else ""
        # an empty process looks like one without .NET
        if self.is_live and kind in ("", "no_clr", "read_failed", "module_not_found") \
                and await self._has_ended(session):
            return self.gone()
        if isinstance(exc, ClrError):
            text = own_words(str(exc).removeprefix(f"{self.action}: "))
            said, wrote, stderr = str(exc).partition("; it wrote: ")
            if wrote:          # the helper's log, which may name things of the target
                text = f"{own_words(said)}{wrote}{quoted(stderr[-_LOG_TOLD:], _LOG_TOLD)}"
            hint = self.possible(own_words(exc.hint))
            if runtime is not None and kind in KIND_OF.values():
                if KIND_OF.get(str(runtime.get("status"))) == kind:
                    text = (f"{quoted(runtime.get('module'))} {version_of(runtime)} cannot be "
                            f"inspected: {why_not(runtime)}")
                    hint = ""
                hint = hint or self.advice(kind, runtime)
            return Refused(self.action, kind, text, hint)
        return unreadable(self.action, self.user_view, f"pid {self.pid}", own_words(exc))

    def advice(self, kind: str, runtime: dict[str, Any]) -> str:
        return advice(kind, runtime, may_download=self.ctx.cfg.symbols.allow_download,
                      is_dump=self.dump is not None, more_time=self.more_time)

    def gone(self) -> Refused:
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

    async def note(self, result: dict[str, Any], session: ClrSession,
                   question: tuple[Any, ...] = ()) -> None:
        """Remember why ``result`` is not complete, if it is not. ``question``: what
        it answers, if the target was looked at for it."""
        stop, gaps = result["stop"], gaps_of(result)
        if stop:
            slug, why = {
                "read_budget": ("read_budget", f"the call has read all it may ({self.read_mb} MB)"
                                + (": raise options={'max_read_mb': ...}"
                                   if self.read_mb < MAX_READ_MB else ", and no call may read more")),
                "channel": ("connection_lost", "the connection to the target failed: check "
                            "target_manage(action='status')"),
                "helper_memory": ("helper_memory", HELPER_MEMORY[self.is_live]),
            }.get(stop, ("timeout", "the time was up" + (
                f": raise timeout_s ({MAX_TIMEOUT_S:g} at most)" if self.more_time else
                ", and no call can have more")))
            self.limits[slug] = why
        for reason, count in gaps.items():
            slug, live, dump = REASONS[reason]
            self.limits[slug] = (live if self.is_live else dump).format(n=count)
        if question and self.is_live and stop in ("", "helper_memory"):
            count, lost = gaps.get("metadata", 0), result.get("lost")
            # as much may be missing as before, and still be something that comes with the next call
            seconds = self.pages.missing_for(
                (session.key, *question), (stop, count, lost) if count and lost else None)
            if seconds >= A_MOMENT_S:
                self.limits["unreadable_metadata"] = lost_metadata(count, seconds)
                if stop:
                    self.limits[stop] = ended_again(seconds)
        if (stop or gaps.keys() - {"cut"}) and stop != "channel" and self.is_live \
                and await self._has_ended(session):
            self.ended = True
            self.limits["process_gone"] = f"pid {self.pid} ended during the call"

    async def seen(self, page: Page, see: Callable[[], Awaitable[Seen]], *,
                   in_files: bool = False, **args: Any) -> Seen:
        """What ``see`` finds; for a later page, what it found for the first one.
        ``args`` are those of the verb that its rows depend on. ``in_files``: it looks
        only at what is stored, so the target may be gone."""
        self.asked.update(args)
        session = None if in_files else await self.open()
        key = self._question(args, session)
        kept = await self._kept(key, page, stands_still=in_files or not self.is_live)
        if kept is not None and kept.has(page.offset):
            self.look_age_s = int(time.monotonic() - kept.at)
            self.limits, self.steps, self.ended = dict(kept.limits), dict(kept.steps), kept.ended
            self.warnings += kept.warnings
            self.runtime = kept.runtime
            return kept
        if page.offset > 0 and self.is_live and not in_files:
            why = ("offset= does not tell which look the page before came from. Pass its "
                   "summary.next_cursor as cursor= instead" if not page.look else
                   f"the look of the page before is not kept any more (that is for {KEEP_S:g} s "
                   "at most)" if kept is None else
                   f"the one before took only {len(kept.rows)} rows")
            self.warnings.append("this page is from a new look, so between earlier pages and "
                                 f"this one, rows may be missing or come twice: {why}")
        before = len(self.warnings)
        found = await see()
        found.key, found.filter, found.ended = key, page.filter, self.ended
        found.source = found.source or (session.source if session else "")
        found.limits, found.steps = dict(self.limits), dict(self.steps)
        found.warnings = self.warnings[before:]
        return found

    def _question(self, args: dict[str, Any], session: ClrSession | None) -> Any:
        """What the rows depend on: the target and the arguments of the verb."""
        wanted = {**args, "min_count": self.options.get("min_count", 0)}
        if session is not None and wanted.get("runtime") == -1 and len(session.runtimes) == 1:
            wanted["runtime"] = session.runtimes[0].get("index")
        return (session.key if session else None, self.action,
                json.dumps(wanted, sort_keys=True, default=str))

    async def _kept(self, key: Any, page: Page, *, stands_still: bool) -> Seen | None:
        """The look that the cursor names. Without one, any look at a target that
        ``stands_still`` is as good."""
        kept = self.pages.get(page.look) if page.look else None
        if kept is not None and (kept.key, kept.filter) != (key, page.filter):
            raise Refused(self.action, "bad_arg", "cursor= belongs to another call",
                          "pass it with all arguments of the call that it came from; only "
                          "limit=, fields=, summary= and verbosity= may be others")
        if kept is None and stands_still and page.offset > 0:
            kept = self.pages.like(key)
        if kept is None or kept.reload is None:
            return kept
        try:
            return replace(kept, rows=await asyncio.to_thread(kept.reload))
        except Refused:                    # its file is gone, too
            return None

    async def answer(self, seen: Seen, page: Page, *, default_limit: int = 64) -> str:
        return _j(await self.envelope(seen, page, default_limit=default_limit))

    async def envelope(self, seen: Seen, page: Page, *, default_limit: int = 64) -> dict[str, Any]:
        """This page of what was seen, and what it may lack."""
        env = await asyncio.to_thread(self._envelope, seen, page, default_limit) \
            if len(seen.rows) > _MANY else self._envelope(seen, page, default_limit)
        if cursor := env["summary"].get("next_cursor"):
            if self.look_age_s is None:
                self.pages.put(seen)
            if seen.id:
                env["summary"]["next_cursor"] = f"{cursor}@{seen.id}"
        return env

    def _envelope(self, seen: Seen, page: Page, default_limit: int) -> dict[str, Any]:
        learned = bool(seen.rows) if seen.learned is None else seen.learned
        if self.ended and not learned:
            raise self.gone()
        about: dict[str, Any] = {"consistency": seen.source}
        if self.dump is not None:
            about["dump"] = self.dump.name
        if self.look_age_s is not None:
            about["look_age_s"] = self.look_age_s
        if seen.runtime is not None:
            about["runtime"] = {key: seen.runtime.get(key)
                                for key in ("index", "flavor", "version", "arch")}
        warnings = list(self.warnings)
        if self.limits:
            warnings.append(f"not complete ({lacks(self.action, self.limits, seen.lacks)}): "
                            + "; ".join(self.limits.values()))
        rows, limit, offset = seen.rows, page.limit, page.offset
        if seen.total is not None:         # the page is cut here, and filter= sees only that
            limit = self.rows_per_page(page, default_limit)
            rows = rows[max(0, offset - seen.first):][:limit]
            if page.filter and seen.total > len(rows):
                warnings.append(f"filter= was applied to the {len(rows)} rows of this page only, "
                                f"not to all {seen.total}")
        env = _list_envelope(
            rows, tool=TOOL, action=self.action, limit=limit,
            offset=offset if seen.total is None else 0,
            fields=page.fields or (), filter=page.filter, summary=page.summary,
            global_cap=self.ctx.cfg.mcp_max_items(), default_limit=default_limit,
            extras=about, warnings=warnings)
        if seen.total is not None:
            end = offset + len(rows)
            env["summary"].update(item_total=seen.total, truncated=end < seen.total)
            env["summary"].pop("next_cursor", None)
            if rows and end < seen.total:
                env["summary"]["next_cursor"] = f"offset:{end}"
        env["data"].update(seen.about)
        env["summary"].update(seen.totals)
        status = "complete" if not self.limits else "partial" if learned else "unknown"
        if status == "unknown":            # then 0 is no number of anything
            env["summary"].update(dict.fromkeys(seen.totals))
        env["coverage"] = coverage(seen.scope, status, *self.limits)
        if steps := self.next_steps():
            env["next"] = steps
        return env

    def rows_per_page(self, page: Page, default_limit: int = 64) -> int:
        cap = self.ctx.cfg.mcp_max_items()
        limit = page.limit if page.limit > 0 else default_limit
        return min(limit, cap) if cap > 0 else limit

    # ---------------------------------------------------------- what to do next ----

    def next_steps(self) -> dict[str, Any]:
        """A call for each reason why the answer is not complete, where one helps."""
        limits = self.limits
        steps: dict[str, Any] = {}
        if "connection_lost" in limits:
            return {"status": _step("target_manage", "status", name=self.view), **self.steps}
        if self.ended:
            return self.steps
        if self.is_live:
            if another_call_helps(limits):
                steps["again"] = self.repeat()
            if "read_budget" in limits and self.read_mb < MAX_READ_MB:
                steps["more_memory"] = self.repeat(options={
                    **self.options, "max_read_mb": min(4 * self.read_mb, MAX_READ_MB)})
        if "timeout" in limits and self.more_time:
            steps["more_time"] = self.repeat(timeout_s=int(MAX_TIMEOUT_S))
        if self.is_live and self.dump_helps and a_dump_helps(limits):
            steps.update(self._by_dump())
        return {**steps, **self.steps}

    def repeat(self, **changes: Any) -> dict[str, Any]:
        """The call that this one is, with ``changes``."""
        args = {**self.asked, **changes}
        return _step(TOOL, self.action,
                     **{key: value for key, value in args.items()
                        if value != _DEFAULTS.get(key) and (value or key == "runtime")})

    def _by_dump(self) -> dict[str, Any]:
        """The calls that get an answer of one moment, from a dump. None for a
        32-bit process: the agent is a 64-bit program, and a dump that one writes of
        a 32-bit process cannot be inspected. ``runtime`` is left out of the last
        call, because a dump may number its runtimes in another way."""
        if self.runtime is None or self.runtime.get("arch") != "x64":
            return {}
        file = f"clr_{self.pid}_{int(time.time())}.dmp"
        remote, local = f"C:\\Windows\\Temp\\pry\\{file}", f"dumps/{file}"
        # only the kernel view transfers files
        files = sibling_view(self.ctx, self.view, "kernel") or self.view
        options = {key: value for key, value in self.options.items() if key != "max_read_mb"}
        return {
            "dump": _step("dump_manage", "process_snapshot", pid=self.pid,
                          output_path=remote, name=self.view),
            "download": _step("file_manage", "download", remote_path=remote,
                              local_path=local, name=files),
            self.action: self.repeat(path=local, options=options, pid=0, name="", runtime=-1,
                                     timeout_s=0)}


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


_DEFAULTS = {"runtime": -1, "max_frames": 64}     # else an empty value need not be passed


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


def page_of(action: str, *, limit: int, offset: int, cursor: str, fields: list[str] | None,
            filter: Any, summary: bool) -> Page:
    look = ""
    if cursor:
        place = place_of(cursor)
        if place is None or offset not in (0, place[0]):
            raise Refused(action, "bad_arg", f"cursor={cursor[:40]!r} is not one of this tool"
                          if place is None else "pass cursor= or offset=, not both",
                          "cursor= is summary.next_cursor of the page before, unchanged")
        offset, look = place
    return Page(limit=limit, offset=offset, look=look, fields=fields,
                filter=row_filter(action, filter), summary=summary)


def row_filter(action: str, given: Any) -> Any:
    """``filter`` as the rows are filtered: a text, or an object, which may come
    as JSON text. Else it would match nothing, or be ignored."""
    if isinstance(given, str) and given.lstrip()[:1] == "{":
        try:
            parsed = json.loads(given)
        except ValueError:
            return given                   # some names begin like that
        return parsed if isinstance(parsed, dict) else given
    if given and not isinstance(given, (str, dict)):
        raise Refused(action, "bad_arg", "filter= is a text, or an object like "
                      "{'in_memory': true}")
    return given or ""
