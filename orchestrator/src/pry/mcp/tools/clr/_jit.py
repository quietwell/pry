"""``jit_snapshot``, ``jit_diff`` and ``export_symbols``: which .NET methods are compiled,
where their machine code is, and that code for IDA and Ghidra.

A snapshot is a file below ``artifacts/clr/jit``, so a later one can be compared with it
although the helper, the server or the process itself has ended since. The helper op
``jit_map`` says whether it has seen every piece of code. Only then does a method that is
not listed count as not compiled; otherwise the diff says 'maybe'."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import csv
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import struct
import time
import unicodedata
import zlib
from collections import Counter
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

from ....clr.errors import quoted
from ....clr.host import REPORT_HINT
from ..._artifacts import flush_index, note_artifact
from ..._envelope import _filter_rows
from ..._envelope.paging import _looks_hex, unknown_filter_warning
from .._runtime.response import _j
from ..context import Context
from ..mem.heap_open import Refused
from ._common import MAX_READ, TOOL, Look, Page, _step
from ._gaps import Lasting, another_call_helps
from ._pages import Seen
from ._text import named, version_of

_KINDS = ("jit", "r2r", "ngen")            # as jit_map numbers them
_NGEN = 2
# DacpTieredVersionData.OptimizationTier. .NET 10 was looked at; older versions count
# differently from 5 on.
_TIERS = {1: "minopt", 2: "optimized", 3: "tier0", 4: "tier1", 5: "r2r", 6: "osr",
          7: "tier0_instrumented", 8: "tier1_instrumented"}
_SAME_TIERS = 4
_MAX_LISTS = 4_000_000          # in a table: one for each method and each piece of code

_WHERE = "pid | path | sha256"
# Limits that are only about names and tiers once all code is listed.
_OF_NAMES = {"unreadable_memory", "unreadable_metadata", "inconsistent_data"}
_INLINED = ("small methods are often inlined into their caller and then have no code of their own, "
            "so such a method may have run all the same: use bin_manage(action='dotnet') or "
            "decompile to see that it exists")

HELP: dict[str, dict] = {
    "jit_snapshot": {
        "one_liner": "every .NET method that has machine code, with address and size, by "
                     "address; kept under an id (summary.snapshot) for jit_diff, the newest 32. "
                     "A method that is not listed may have run all the same: small ones are "
                     "often inlined into their caller and then have no code of their own. "
                     "compilation: jit; r2r (came ready in the file; listed once the program "
                     "has used it); ngen (.NET Framework: such an image holds all its methods, "
                     "used or not, so they are left out and counted in ngen_not_listed; ngen= "
                     "adds them, and a filter= for compilation jit or for another module needs "
                     "none). .NET 10 compiles often used methods again and keeps the old "
                     "code: current=true is the one that calls go to. cold_*: a rarely used "
                     "part that lies elsewhere. Methods made at run time have token 0x06000000",
        "key_args": _WHERE + ", ngen, filter, limit, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='jit_snapshot', pid=4321, filter={'module': 'app.dll'})"},
    "jit_diff": {
        "one_liner": "what was compiled between two jit_snapshots, or since one: snapshot, "
                     "trigger the action, diff. change: new; moved (calls go to other code now, "
                     "from_* says where it was); added (one more version, not used for calls; "
                     "reason 'calls_unknown': or perhaps it is, that could not be read); "
                     "gone; module_loaded; module_unloaded; maybe_new, maybe_added: it has this "
                     "code now, but before= was not complete, so it may have had it before; "
                     "maybe_gone: the same for after=. So take snapshots until one does not warn "
                     "of this, then trigger the action. reason 'first_use': r2r "
                     "code taken from its file. No row for a method does not prove that it did "
                     "not run: it may have had its code before, or be inlined into its caller, "
                     "as small ones often are. A method made at run time has no lasting "
                     "identity: compiled again, it is gone and new. What one of the two does not "
                     "say is no change, and a warning tells it. Both snapshots have to be "
                     "of one process, and before= is the earlier one. With after= neither "
                     "process nor connection is needed",
        "key_args": "before, after | " + _WHERE + ", filter, limit, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='jit_diff', pid=4321, "
                   "before='jit-4321-20261225-081522-3fa9')"},
    "export_symbols": {
        "one_liner": "the compiled .NET code for IDA and Ghidra; filter= chooses the methods "
                     "(columns of jit_snapshot; without it all). Writes below "
                     "artifacts/clr/exports: code_<n>.pe, an image that has the code at its real "
                     "addresses and each method as an exported symbol, but cannot run; and "
                     "symbols.csv with the full names, because symbols keep only letters, "
                     "digits, _ . $ (.old_ is replaced code, .cold the second part). At an "
                     "address of the process an image has the bytes of the process or nothing; "
                     "its symbols are in .edata, where the process has no memory. Over 60,000 "
                     "methods, or code that lies far apart, give several images: "
                     "summary.images says how many, the column image of symbols.csv which one "
                     "has a method. next has the calls that open each (ida, ida_1, ...), and for "
                     "Ghidra a second one that makes functions of the names. Opening one in "
                     "Ghidra through pry is not proven. Exports are never deleted",
        "key_args": _WHERE + ", filter, ngen, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='export_symbols', pid=4321, filter={'module': 'app.dll'})"},
}


# ------------------------------------------------------------------- a snapshot ----

class Method(NamedTuple):
    """As the helper's JitTable writes it."""

    desc: str                  # address of the runtime's record of the method
    module: str | None         # id of the module
    token: int
    type: int                  # index into the types, or -1
    name: str | None
    rest: str | None           # of the signature, behind type and name
    dynamic: int
    current: str | None        # start of the code that calls go to
    signature: str | None      # if it does not start with type and name

    @property
    def is_made(self) -> bool:
        """Made at run time, by the program or by the runtime itself."""
        return bool(self.dynamic) or not self.token & 0xFFFFFF


class Body(NamedTuple):
    method: int
    start: str
    size: int
    cold_start: str | None
    cold_size: int
    kind: int
    tier: int | None


@dataclass
class Snapshot:
    """``about`` is what the file says in its first line."""

    about: dict[str, Any]
    table: dict[str, Any]
    id: str = ""
    by_method: dict[int, list[Body]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.types: list[str] = self.table["types"]
        self.methods = [Method(*row) for row in self.table["methods"]]
        self.bodies = [Body(*row) for row in self.table["bodies"]]
        self.modules: dict[str, dict[str, Any]] = {
            row["id"]: row for row in self.about["modules"] if row.get("id")}
        for body in self.bodies:
            self.by_method.setdefault(body.method, []).append(body)

    @property
    def is_complete(self) -> bool:
        """Whether every module is there, and every piece of code with its method."""
        return bool(self.about["complete"])

    @property
    def module_names(self) -> frozenset[str]:
        """Also "" if one could not be read. A module that the program has built at run time has
        none, and no metadata either."""
        names = {str(row["name"]) for row in self.modules.values() if row.get("name")}
        if any(not row.get("name") and (row.get("metadata") or "metadata" not in row)
               for row in self.modules.values()) \
                or any(method.module not in self.modules for method in self.methods):
            names.add("")
        return frozenset(names)

    def current(self, index: int) -> Body | None:
        """The code that calls go to; None if that is not known."""
        bodies = self.by_method.get(index, [])
        wanted = self.methods[index].current
        if wanted is None:
            # the only one that there is, unless one was missed
            return bodies[0] if len(bodies) == 1 and self.is_complete else None
        return next((body for body in bodies if body.start == wanted), None)

    def identifies(self, index: int) -> bool:
        """Whether module and token could be read. An NGEN image has methods of types that
        were never made: of those the runtime knows neither."""
        method = self.methods[index]
        return method.module is not None and not (
            method.is_made and self.by_method[index][0].kind == _NGEN)

    def words(self, method: Method) -> dict[str, Any]:
        kind = self.types[method.type] if method.type >= 0 else None
        signature = method.signature
        if signature is None and method.name is not None:
            signature = f"{kind}." * bool(kind) + f"{method.name}{method.rest}"
        module = self.modules.get(method.module or "", {})
        return {"type": kind, "method": method.name, "signature": signature,
                "module": module.get("name"), "token": f"0x{method.token:08x}"}

    def tier(self, body: Body) -> str | None:
        if body.tier is None or body.kind == _NGEN:
            return None
        version = str(self.about["runtime"].get("version") or "")
        if body.tier <= _SAME_TIERS or version.startswith("10."):
            return _TIERS.get(body.tier)
        # the number means something else in each version, and that one may not have been readable
        return f"unknown_{body.tier}" if version else None

    def rows(self) -> list[dict[str, Any]]:
        out = []
        for body in sorted(self.bodies, key=lambda body: int(body.start, 16)):
            now = self.current(body.method)
            out.append({
                "native_start": body.start, "native_size": body.size,
                "cold_start": body.cold_start, "cold_size": body.cold_size,
                "compilation": _KINDS[body.kind], "tier": self.tier(body),
                "current": None if now is None else body.start == now.start,
                **self.words(self.methods[body.method])})
        return out


# ------------------------------------------------------------------- their files ----

class _NotOurs(ValueError):
    """The file was not written by this feature."""


class _File(NamedTuple):
    time: float
    path: Path
    size: int
    about: dict[str, Any]


class _Store:
    """The snapshots on disk: a line that says what it is, a line of JSON about the
    snapshot, and the table as the helper packed it."""

    MAGIC = b"pry .NET code map 1\n"
    NAME = re.compile(r"jit-\d{1,10}-\d{8}-\d{6}-[0-9a-f]{4}")
    KEEP = 32
    MAX_BYTES = 256 << 20
    MAX_LINE = 16 << 20
    MAX_TABLE = 256 << 20      # unpacked; the helper packs 10 MB at most, which were 5 times as much

    def __init__(self, ctx: Context) -> None:
        self.folder = Path(ctx.cfg.artifacts_dir()) / "clr" / "jit"

    def save(self, about: dict[str, Any], packed: bytes, keep: Iterable[str] = ()) -> str:
        """The id. ``keep``: others that the answer names, which stay as well."""
        self.folder.mkdir(parents=True, exist_ok=True)
        name = _new_id("jit", about["pid"])
        part = self.folder / f"{name}.part"
        try:
            with part.open("xb") as file:
                file.write(self.MAGIC + json.dumps(about).encode() + b"\n")
                file.write(packed)
            os.replace(part, self.folder / f"{name}.jit")
        finally:
            part.unlink(missing_ok=True)
        self._tidy({name, *keep})
        return name

    def _tidy(self, needed: set[str]) -> None:
        """Removes the oldest files of this store beyond its bounds, and nothing else."""
        size = 0
        # these count first: they stay, however large they are
        files = sorted(self._files(), key=lambda file: file.path.stem not in needed)
        for count, file in enumerate(files, 1):
            size += file.size
            if file.path.stem not in needed and (count > self.KEEP or size > self.MAX_BYTES):
                try:
                    file.path.unlink()
                except OSError:
                    pass           # somebody reads it: the next snapshot tries again

    def _files(self) -> list[_File]:
        """What is there, newest first. The time is the one inside: that of a file has
        steps of two seconds on some disks. A damaged file is the oldest."""
        found = []
        for path in self.folder.glob("jit-*.jit"):
            if not self.NAME.fullmatch(path.stem) or path.is_symlink():
                continue
            try:
                size = path.stat().st_size
                about, _ = self._about(path)
                found.append(_File(float(about["time"]), path, size, about))
            except (_NotOurs, OSError):
                continue
            except (ValueError, KeyError, TypeError):
                found.append(_File(0.0, path, size, {}))
        return sorted(found, key=lambda file: file.time, reverse=True)

    def of_process(self, about: dict[str, Any]) -> list[str]:
        """The ids of the snapshots of the same process, newest first."""
        return [file.path.stem for file in self._files()
                if file.about and not _other_process(file.about, about)]

    def _about(self, path: Path) -> tuple[dict[str, Any], int]:
        with path.open("rb") as file:
            if file.readline(len(self.MAGIC)) != self.MAGIC:
                raise _NotOurs
            return json.loads(file.readline(self.MAX_LINE)), file.tell()

    def load(self, action: str, name: str) -> Snapshot:
        path = self.folder / f"{name}.jit"
        if not self.NAME.fullmatch(name) or not path.is_file():
            there = [file.path.stem for file in self._files()[:8]]
            raise Refused(action, "artifact_missing", f"there is no snapshot {quoted(name)}",
                          f"the newest ones: {', '.join(there)}" if there else
                          "clr_manage(action='jit_snapshot', pid=...) makes one")
        try:
            about, at = self._about(path)
            with path.open("rb") as file:
                file.seek(at)
                return Snapshot(about, _unpack(file.read(), self.MAX_TABLE), name)
        except (OSError, ValueError, KeyError, TypeError, zlib.error) as exc:
            raise Refused(action, "artifact_missing", f"the file of snapshot {name} is damaged: "
                          f"{type(exc).__name__}", "take a new one") from None


def _new_id(kind: str, pid: int) -> str:
    return f"{kind}-{pid}-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def _unpack(packed: bytes, most: int) -> dict[str, Any]:
    unpacker = zlib.decompressobj()
    data = unpacker.decompress(packed, most)
    if not unpacker.eof:
        raise ValueError("cut short, or too large")
    if data.count(b"[") > _MAX_LISTS:           # an empty one is 2 bytes there, and 60 here
        raise ValueError("too many rows")
    return json.loads(data)


def _inflated(look: Look, packed: str, size: int) -> bytes:
    """What the helper has packed, which has to be of this size: 16 MB of an answer can
    become 16 GB."""
    try:
        unpacker = zlib.decompressobj()
        data = unpacker.decompress(base64.b64decode(packed), size + 1)
        if unpacker.eof and len(data) == size:
            return data
    except (ValueError, zlib.error):
        pass
    raise _nonsense(look)


def _nonsense(look: Look) -> Refused:
    return Refused(look.action, "clr_helper_failed", "the .NET helper packed something else than "
                   "it had named", REPORT_HINT)


# ------------------------------------------------------------------ whose code it is ----

def _origin(look: Look, session: Any) -> dict[str, Any]:
    """What tells this process from every other one."""
    if look.dump is None:
        return {"source": "live", "machine": look.ctx.session.machine_of(look.view),
                "view": look.view, "pid": look.pid, "created": session.key[2],
                "moment": time.time()}
    pid, seconds, written = _process_of_dump(look.dump)
    # a dump says it in seconds; FILETIME counts 100 ns since 1601
    created = (seconds + 11_644_473_600) * 10_000_000 if seconds else 0
    return {"source": "dump", "machine": "", "view": "", "pid": pid, "created": created,
            "moment": float(written), "dump": look.dump.name,
            "dump_key": [str(part) for part in session.key[1:]]}


def _process_of_dump(path: Path) -> tuple[int, int, int]:
    """Pid and start time from the MINIDUMP_MISC_INFO of a dump, and when it was written; 0
    for what it does not say."""
    written = 0
    try:
        with path.open("rb") as file:
            count, at, _, written = struct.unpack_from("<IIII", file.read(24), 8)
            file.seek(at)
            table = file.read(min(count, 4096) * 12)
            for kind, size, rva in struct.iter_unpack("<III", table[:len(table) // 12 * 12]):
                if kind == 15 and size >= 16:
                    file.seek(rva)
                    _, flags, pid, seconds = struct.unpack("<IIII", file.read(16))
                    return pid if flags & 1 else 0, seconds if flags & 2 else 0, written
    except (OSError, struct.error):
        pass
    return 0, 0, written


def _differs(a: dict[str, Any], b: dict[str, Any], key: str) -> bool:
    """Whether the two are known to differ. That one of them does not say it is no difference,
    but nor does it make them the same: who takes them for that has to tell."""
    return bool(a.get(key) and b.get(key)) and a[key] != b[key]


def _is_same_dump(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return bool(a.get("dump_key")) and a["dump_key"] == b.get("dump_key")


def _other_process(a: dict[str, Any], b: dict[str, Any]) -> str:
    """Why these are not known to be of the same process; empty if they are. Pid, start time
    and the place of the runtime have to be known for that; for the rest see _not_compared."""
    if _is_same_dump(a, b):
        return _other_runtime(a, b)
    if _differs(a, b, "machine"):
        return f"they are of two machines, {a['machine']} and {b['machine']}"
    if _differs(a, b, "pid"):
        return f"they are of two processes, pid {a['pid']} and {b['pid']}"
    if not a["pid"] or not b["pid"]:
        return "it is not known of which process they are: a dump does not say it"
    if not a["created"] or not b["created"]:
        return "it is not known when the process was started, and Windows uses pids again"
    exact = a["source"] == b["source"] == "live"
    if abs(a["created"] - b["created"]) > (0 if exact else 20_000_000):
        return f"pid {a['pid']} belongs to another process now: it was started at another time"
    return _other_runtime(a, b)


def _other_runtime(a: dict[str, Any], b: dict[str, Any]) -> str:
    one, two = a["runtime"], b["runtime"]
    if any(_differs(one, two, key) for key in ("base", "flavor", "version")):
        return (f"they are of two .NET runtimes, {version_of(one)} at {one.get('base')} and "
                f"{version_of(two)} at {two.get('base')}")
    if not one.get("base") or not two.get("base"):
        return "it is not known where their .NET runtime lies, and a process can have two"
    return ""


def _not_compared(a: dict[str, Any], b: dict[str, Any]) -> list[str]:
    """What one of the two does not say, although they are taken for the same process."""
    if _is_same_dump(a, b):
        return []
    out = []
    if not a["machine"] or not b["machine"]:
        out.append("whether the two are of the same machine is not known, because a dump does not "
                   "name it. They are taken for the same process, for pid and start time are the "
                   "same")
    if not a["runtime"].get("version") or not b["runtime"].get("version"):
        out.append("the version of .NET could not be read in one of the two or both, so it was not "
                   "compared. They are taken for the same runtime, for it lies at the same address")
    return out


# ------------------------------------------------------------------- taking one ----

def _parts(action: str, ngen: Any) -> list[str]:
    if isinstance(ngen, str) and ngen.lstrip()[:1] == "[":        # a list as JSON text
        with contextlib.suppress(ValueError):
            ngen = json.loads(ngen)
    parts = [ngen] if isinstance(ngen, str) and ngen else list(ngen or ()) \
        if isinstance(ngen, (list, tuple, type(None), str)) else [None]
    if len(parts) > 64 or not all(isinstance(part, str) and 0 < len(part) <= 200
                                  for part in parts):
        raise Refused(action, "bad_arg", "ngen= is a list of up to 64 parts of module names",
                      "e.g. ngen=['System.Windows.Forms'], or ngen=['*'] for all images")
    return parts


async def _look_at_code(look: Look, runtime: int, ngen: list[str]) -> tuple[Snapshot, bytes, Any]:
    """The compiled code now, the table as it is stored, and the helper's answer. What is
    missing goes to ``look.limits``."""
    found = await look.ask("jit_map", {"ngen": ngen}, runtime=runtime)
    data = found.data

    def build() -> tuple[Snapshot, bytes]:
        packed = base64.b64decode(data["packed"])
        about = {**_origin(look, found.session), "time": round(time.time(), 3),
                 "runtime": {key: found.runtime.get(key)
                             for key in ("index", "flavor", "version", "arch", "base")},
                 "ngen": sorted(set(ngen)), "complete": bool(data["complete"]),
                 "limits": sorted(look.limits), "modules": data["modules"]}
        return Snapshot(about, _unpack(packed, _Store.MAX_TABLE)), packed

    try:
        taken, packed = await asyncio.to_thread(build)
    except (ValueError, RecursionError, zlib.error):
        raise _nonsense(look) from None
    if data["left_out"]:
        look.limits["row_cap"] = (f"the answer is full: {data['left_out']} pieces of code did not "
                                  "fit" + (". Name fewer images in ngen=" if ngen else ""))
        if ngen:
            look.steps["without_ngen"] = look.repeat(ngen=[])
    shared = sorted(str(row.get("name")) for row in data["modules"]
                    if row.get("image") == "composite")
    if shared:
        look.limits["composite_not_listed"] = (
            f"the machine code of {len(shared)} module(s) lies in an image that they share, "
            f"which cannot be listed: {named(shared)}")
    if not taken.is_complete and not look.limits:
        look.limits["inconsistent_data"] = ("what the runtime says about its code did not add up: "
                                            "call again")
    unread = look.limits.keys() & _OF_NAMES if taken.is_complete else set()
    if unread:
        # the code is all there: what is missing are names and tiers
        why = {limit: look.limits.pop(limit) for limit in unread}
        if not ngen and look.is_live and another_call_helps(why):
            look.steps["again"] = look.repeat()
        nameless = sum(method.name is None for method in taken.methods)
        look.limits["names_missing"] = (
            f"all code is listed, but of {nameless} method(s) the name could not be read, or a "
            "module or tier of some" + (". An NGEN image has methods of types that the program "
                                        "never made: those have no name" if ngen else "")
            + "".join(f"; {text}" for text in why.values() if isinstance(text, Lasting)))
    return taken, packed, found


def _not_listed(taken: Snapshot) -> list[str]:
    """The NGEN images whose methods were left out; "" for a name that could not be read."""
    listed = {taken.methods[body.method].module for body in taken.bodies if body.kind == _NGEN}
    wanted = [part.lower() for part in taken.about["ngen"]]
    return sorted({str(row.get("name") or "") for row in taken.modules.values()
                   if row.get("image") == "ngen" and row["id"] not in listed
                   and not any(part == "*" or part in str(row.get("name") or "").lower()
                               for part in wanted)})


async def jit_snapshot(look: Look, page: Page, *, runtime: int, ngen: Any = None) -> str:
    """One row per piece of code, by address. The snapshot is stored even if it is not
    complete; a diff knows what that means."""
    parts = _parts(look.action, ngen)

    async def see() -> Seen:
        return await _jit_snapshot(look, runtime, parts)

    seen = await look.seen(page, see, runtime=runtime, ngen=parts)
    left = look.limits.get("ngen_not_listed")
    if isinstance(left, _LeftOut) and not left.may_match(page.filter):
        del look.limits["ngen_not_listed"]
    return await _answer(look, seen, page, default_limit=32)


class _LeftOut(str):
    """Why the methods of these NGEN images are not listed."""

    modules: list[str]

    def may_match(self, wanted: Any) -> bool:
        """Whether one of these methods could be a row for this filter=. If none can, the
        answer to it is whole. Only two columns are known of them."""
        if not isinstance(wanted, dict):
            return True
        known = {key: wanted[key] for key in ("module", "compilation") if key in wanted}
        if "" in self.modules:                 # this one can have any name
            known.pop("module", None)
        return bool(_filter_rows([{"module": name, "compilation": _KINDS[_NGEN]}
                                  for name in self.modules], known))


async def _answer(look: Look, seen: Seen, page: Page, *, default_limit: int = 64) -> str:
    """With a word of warning when the filter names a method or module that has no row: that
    reads like "it never ran". Rows whose name could not be read may be what the filter is
    looking for, so the answer is not complete without them."""
    hidden = await asyncio.to_thread(_hidden, seen.rows, seen.modules, page.filter)
    _tell_hidden(look, hidden)
    env = await look.envelope(seen, page, default_limit=default_limit)
    if hidden or env["summary"]["item_total"] or env["coverage"]["status"] == "unknown":
        return _j(env)
    if other := _no_such_module(seen.modules, page.filter):
        env["warnings"] = [*env.get("warnings", ()), other]
    elif _names_code(page.filter):
        env["warnings"] = [*env.get("warnings", ()), (
            "no change matches the filter. The method may have had its code before: jit_snapshot "
            "shows that. Also, " if look.action == "jit_diff" else
            "no compiled method matches the filter, but ") + _INLINED]
    return _j(env)


_NAMES = frozenset({"type", "method", "signature", "module"})


def _unread_names(row: dict[str, Any], modules: Collection[str]) -> frozenset[str]:
    """The columns of this row that say who the method is, and could not be read. Null alone
    does not tell: a stub of the runtime has no type, and a module made at run time no name."""
    out = set()
    if "method" in row:                        # else it is about a module
        if not row["method"]:
            out.add("method")
        if row["type"] is None and (not row["method"] or row["token"] != "0x06000000"):
            out.add("type")
        if row["signature"] is None:
            out.add("signature")
        if row["token"] == "0x00000000":
            out.add("token")
    if row.get("module") is None and "" in modules:
        out.add("module")
    return frozenset(out)


def _hidden(rows: list[dict[str, Any]], modules: Collection[str], wanted: Any) -> int:
    """How many rows this filter= leaves out only because a name in them could not be read."""
    if not wanted or isinstance(wanted, str) and _looks_hex(wanted.lower()):
        return 0
    groups: dict[frozenset[str], list[dict[str, Any]]] = {}
    for row in rows:
        if unread := _unread_names(row, modules):
            groups.setdefault(unread, []).append(row)
    count = 0
    for unread, some in groups.items():
        if isinstance(wanted, dict):
            rest = {key: value for key, value in wanted.items() if key not in unread}
            may_match = _filter_rows(some, rest) if len(rest) < len(wanted) else []
        else:                                  # the signature has type and method in it
            may_match = some if unread & {"signature", "module"} else []
        count += len(may_match) - len(_filter_rows(may_match, wanted))
    return count


def _tell_hidden(look: Look, count: int) -> None:
    if not count:
        return
    text = (f"{count} row(s) are left out because a name in them could not be read, and may be "
            "what filter= is looking for. Without filter= they are listed, with null")
    known = look.limits.get("names_missing")
    look.limits["names_missing"] = f"{known}. {text}" if known else text


def _no_such_module(modules: Collection[str], wanted: Any) -> str:
    """What to say when this filter= names a module, and none is called so."""
    if not isinstance(wanted, dict) or not wanted.get("module") or "" in modules or _filter_rows(
            [{"module": name} for name in modules], {"module": wanted["module"]}):
        return ""
    return (f"no module has {quoted(wanted['module'])} in its file name, which is all that this "
            "filter compares: an assembly can have another name than its file. "
            "clr_manage(action='modules') shows both, name and assembly_name")


def _names_code(wanted: Any) -> bool:
    """Whether this filter= asks for a type or method, and not for a module or an address."""
    if isinstance(wanted, dict):
        return not wanted.keys().isdisjoint(("type", "method", "signature", "token"))
    return bool(wanted) and not _looks_hex(str(wanted).lower())


async def _jit_snapshot(look: Look, runtime: int, parts: list[str]) -> Seen:
    taken, packed, found = await _look_at_code(look, runtime, parts)
    left = _not_listed(taken)
    if left:
        why = look.limits["ngen_not_listed"] = _LeftOut(
            f"the methods of {len(left)} NGEN image(s) are not listed, all of which are compiled: "
            f"{named([name or '(name not readable)' for name in left])}. Pass ngen=['*'] or some "
            "of the names. Or ask for less, and the answer is complete: filter={'compilation': "
            "'jit'} is what the process has compiled itself, filter={'module': ...} one module "
            "without such an image")
        why.modules = left
    store = _Store(look.ctx)
    if taken.bodies:
        def save() -> list[str]:
            earlier = store.of_process(taken.about)
            taken.id = store.save(taken.about, packed, earlier[:1])
            return earlier

        earlier = await asyncio.to_thread(save)
        if earlier:
            look.steps["jit_diff"] = _step(TOOL, "jit_diff", before=earlier[0], after=taken.id)
        elif look.is_live and not look.ended:
            look.steps["jit_diff"] = _step(TOOL, "jit_diff", before=taken.id, pid=look.pid,
                                           name=look.view)
    kinds = Counter(body.kind for body in taken.bodies)
    totals = {"snapshot": taken.id or None, "methods": len(taken.methods),
              **{kind: kinds[number] for number, kind in enumerate(_KINDS)},
              "ngen_not_listed": len(left)}
    return Seen(await asyncio.to_thread(taken.rows), found.runtime, totals=totals,
                lacks="a method that is not listed may be compiled"
                + (", and comes as maybe_new in a jit_diff with this one as before=: take "
                   "another snapshot before you trigger an action" if look.is_live else ""),
                modules=taken.module_names,
                reload=partial(_rows_of, store, look.action, taken.id) if taken.id else None)


# What gets the rows of a kept look again is a function of its own: one within a verb would keep
# the whole snapshots alive, of which a large one takes more than 100 MB.

def _rows_of(store: _Store, action: str, name: str) -> list[dict[str, Any]]:
    return store.load(action, name).rows()


def _changes_of(store: _Store, action: str, before: str, after: str) -> list[dict[str, Any]]:
    return _Diff(store.load(action, before), store.load(action, after)).rows


# --------------------------------------------------------------------- comparing ----

async def jit_diff(look: Look, page: Page, *, runtime: int, before: str = "",
                   after: str = "") -> str:
    """The changes from one snapshot to another, or to now, which is stored as well."""
    if not before:
        raise Refused(look.action, "bad_arg", "pass before=, the id of a jit_snapshot",
                      "and after= with a later one, or pid= to compare with the process now")
    if not after and not look.is_live and look.dump is None:
        raise Refused(look.action, "bad_arg", "pass after=, the id of a later jit_snapshot, or "
                      "pid= / path= to compare with the process or dump as it is now")

    async def see() -> Seen:
        return await _jit_diff(look, runtime, str(before), str(after))

    return await _answer(look, await look.seen(page, see, in_files=bool(after), runtime=runtime,
                                               before=str(before), after=str(after)), page)


async def _jit_diff(look: Look, runtime: int, before: str, after: str) -> Seen:
    store = _Store(look.ctx)
    old = await asyncio.to_thread(store.load, look.action, before)
    if after:
        new = await asyncio.to_thread(store.load, look.action, after)
        pid = new.about["pid"]
        if look.pid and look.pid != pid:
            raise Refused(look.action, "bad_arg", f"the snapshots are of pid {pid}, not of "
                          f"{look.pid}" if pid else f"{new.id} is of a dump that does not say of "
                          f"which process it is, so nobody knows whether that is {look.pid}",
                          "leave out pid=, or leave out after=")
    else:
        new = await _now(look, runtime, old, store)
    why = _other_process(old.about, new.about)
    if why:
        raise Refused(look.action, "bad_arg", f"{old.id} and {new.id or 'now'} cannot be "
                      f"compared: {why}", "take two snapshots of the same process")
    look.warnings += _not_compared(old.about, new.about)
    seconds = _seconds_between(look, old, new)
    if not old.is_complete:
        look.limits["before_incomplete"] = (
            f"{old.id} is not complete. A method with maybe_new has code now, but may have had it "
            "before: it is not proven that the action was the first to run it. No module is "
            "reported as loaded. To be sure, start the program again, take snapshots until one "
            "has no warning about maybe_new, and only then trigger the action: a method that "
            "has code is not compiled for the next click")
    if not new.is_complete:
        look.limits["after_incomplete"] = (
            f"{new.id or 'the look now'} is not complete. A method with maybe_gone may still "
            "have its code, and a new one may be missing here. No module is reported as "
            "unloaded. Call again" + ("" if look.is_live else " with a later snapshot"))

    left = _not_listed(new)
    if left:
        look.warnings.append(f"the code in {len(left)} NGEN image(s) is not compared: it was "
                             "ready before the program started")

    diff = await asyncio.to_thread(_Diff, old, new)
    modules = old.module_names | new.module_names
    # The names decide nothing in the comparison. Whether the filter needs one is for _answer.
    look.limits.pop("names_missing", None)
    again = look.steps.pop("again", None)
    nameless = sum(not _unread_names(row, modules).isdisjoint(_NAMES) for row in diff.rows)
    if nameless:
        look.warnings.append(f"{nameless} of the changes have null for a name (type, method, "
                             "signature or module) that could not be read. The changes themselves "
                             "are certain" + (": call again for the names" if again else ""))
        if again:
            look.steps["again"] = again
    if diff.unsure:
        is_fresh = look.is_live and not after
        look.limits["not_compared"] = f"{'; '.join(diff.doubts())}. " + (
            "Two new snapshots may have it" if diff.old_lacks else
            "Call again" if is_fresh else "A later snapshot may have it")
        if is_fresh and not diff.old_lacks:
            look.steps["again"] = look.repeat()
    if diff.skips_ngen:
        look.warnings.append("the two list different NGEN images, so the code in such "
                             "images is not compared")
    totals = {"before": old.id, "after": new.id or None, "seconds": seconds,
              **{change: diff.counts[change] for change in _CHANGES}, "same": diff.same}

    # that nothing has changed is an answer, too, once something was compared
    return Seen(diff.rows, new.about["runtime"], totals=totals, source=new.about["source"],
                learned=bool(diff.rows or diff.same), modules=modules,
                reload=partial(_changes_of, store, look.action, old.id, new.id) if new.id else None,
                lacks="methods may be missing, and maybe_* rows are not proven"
                if look.limits.keys() - {"not_compared"} else "a change may be missing")


def _seconds_between(look: Look, old: Snapshot, new: Snapshot) -> float | None:
    """How much later ``new`` is. The wrong order is refused, for every row would be wrong."""
    if not old.about["moment"] or not new.about["moment"]:
        if not _is_same_dump(old.about, new.about):
            look.warnings.append("a dump does not say when it was written, so it was not checked "
                                 "that before= is the earlier one. If it is not, new and gone are "
                                 "swapped")
        return None
    seconds = new.about["moment"] - old.about["moment"]
    if old.about["source"] == new.about["source"]:
        if seconds < 0:
            raise Refused(look.action, "bad_arg", f"{old.id} is {-seconds:.3g} s later than "
                          f"{new.id}: in this order new would be called gone, and gone new",
                          f"swap them: before='{new.id}', after='{old.id}'")
    elif seconds < -1:           # the time of a dump has no fractions
        look.warnings.append(
            f"it seems that before= is {-seconds:.0f} s later than after=. If so, new and gone are "
            f"swapped, and before='{new.id}', after='{old.id}' is right. A dump has the time of "
            "the PC where it was written, which may differ from the time here")
    return round(seconds, 1)


async def _now(look: Look, runtime: int, old: Snapshot, store: _Store) -> Snapshot:
    """A new snapshot of the same runtime, with the same images as the old one."""
    if runtime == -1:
        session = await look.open()
        base = old.about["runtime"].get("base")
        same = [row["index"] for row in session.runtimes if base and row.get("base") == base]
        runtime = same[0] if same else -1
    new, packed, _ = await _look_at_code(look, runtime, list(old.about["ngen"]))
    if new.bodies and not _other_process(old.about, new.about):
        new.id = await asyncio.to_thread(store.save, new.about, packed, (old.id,))
    return new


_CHANGES = ("new", "moved", "added", "gone", "maybe_new", "maybe_added", "maybe_gone",
            "module_loaded", "module_unloaded")


class _Diff:
    """``rows``, one for each change; ``same``: how many methods have none. That something could
    not be read is no change, but then the method was not compared either: ``unsure`` says of
    how many that is so, by the reason."""

    def __init__(self, old: Snapshot, new: Snapshot) -> None:
        self.old, self.new = old, new
        self.skips_ngen = old.about["ngen"] != new.about["ngen"]
        self.same = 0
        self.rows: list[dict[str, Any]] = []
        # the same id with other contents is another module at the same place
        self.replaced = {name for name in old.modules.keys() & new.modules.keys()
                         if not _is_same_module(old.modules[name], new.modules[name])}
        self.unsure: Counter[str] = Counter()
        self.old_lacks = False                      # then another look now does not help
        self.unknown_modules = {name: sides for name in old.modules.keys() & new.modules.keys()
                                if name not in self.replaced and any(sides := self._unread(name))}
        self._compare()
        self.rows.sort(key=lambda row: _CHANGES.index(row["change"]))
        self.counts = Counter(row["change"] for row in self.rows)

    def _compare(self) -> None:
        old, new = self._methods(self.old), self._methods(self.new)
        for key, index in new.items():
            was = old.get(key)
            if was is None or self._is_other(was, index):
                self._appeared(index)
                if was is not None:
                    self._vanished(was)
            else:
                self._doubt("identity", *self.unknown_modules.get(
                    str(self.new.methods[index].module), (False, False)))
                self._stayed(was, index)
        for key, index in old.items():
            if key not in new:
                self._vanished(index)
        for change, one, other in (("module_loaded", self.new, self.old),
                                   ("module_unloaded", self.old, self.new)):
            for name, row in one.modules.items():
                if name in other.modules and name not in self.replaced:
                    continue
                if other.is_complete or name in self.replaced:
                    self.rows.append({"change": change, "module": row.get("name"),
                                      "native_start": row.get("base"),
                                      "native_size": row.get("size")})

    def _unread(self, module: str) -> tuple[bool, bool]:
        """In which of the two the identity of this module could not be read, so that nobody can
        tell it from another one that was loaded in its place."""
        def lacks(side: Snapshot, other: Snapshot) -> bool:
            row = side.modules[module]
            if row.get("mvid"):
                return False
            if other.modules[module].get("mvid") or "metadata" not in row:
                return True
            # one that the program has built at run time has no metadata: there is nothing to read
            return bool(row["metadata"] and _OF_NAMES & set(side.about["limits"]))

        return lacks(self.old, self.new), lacks(self.new, self.old)

    def _doubt(self, why: str, in_old: bool, in_new: bool) -> None:
        if in_old or in_new:
            self.unsure[why] += 1
            self.old_lacks |= in_old

    def doubts(self) -> list[str]:
        """What could not be compared, in words."""
        of_module, of_identity, of_calls = (
            self.unsure[why] for why in ("module", "identity", "calls"))
        names = sorted({str(self.old.modules[one].get("name") or self.new.modules[one].get("name")
                            or "(name not readable)") for one in self.unknown_modules})
        out = []
        if of_calls:
            out.append(f"of {of_calls} method(s) with several pieces of code it is not known in one "
                       "of the two which one calls go to, so 'moved' may be missing")
        if of_module:
            out.append(f"of {of_module} method(s) the module could not be read in one of the two. "
                       "They were taken for the same, because the runtime's record of them is at "
                       "the same address")
        if of_identity:
            out.append(f"{of_identity} method(s) were taken for the same, but nobody knows whether "
                       f"their modules were loaded again meanwhile: {named(names)}")
        return out

    def _methods(self, side: Snapshot) -> dict[str, int]:
        """The methods by the address of their record, which they keep as long as they exist.
        A generic method has a record for each set of type arguments."""
        return {method.desc: index for index, method in enumerate(side.methods)
                if not self.skips_ngen
                or any(body.kind != _NGEN for body in side.by_method.get(index, ()))}

    def _is_other(self, was: int, now: int) -> bool:
        """Whether the record belongs to another method by now. Only what is known of both
        counts: that something could not be read is no difference."""
        a, b = self.old.methods[was], self.new.methods[now]
        one, two = self.old.words(a)["signature"], self.new.words(b)["signature"]
        if {a.module, b.module} & self.replaced or None not in (one, two) and one != two:
            return True
        if not self.old.identifies(was) or not self.new.identifies(now):
            self._doubt("module", a.module is None, b.module is None)
            return False
        if a.is_made and b.is_made:             # the next one may get the same record
            return self.old.by_method[was][0].start != self.new.by_method[now][0].start
        return (a.module, a.token) != (b.module, b.token)

    def _row(self, change: str, side: Snapshot, index: int, body: Body | None,
             **more: Any) -> dict[str, Any]:
        return {"change": change, **side.words(side.methods[index]),
                "native_start": body.start if body else None,
                "native_size": body.size if body else None,
                "compilation": _KINDS[body.kind] if body else None,
                "tier": side.tier(body) if body else None, **more}

    def _appeared(self, index: int) -> None:
        self._one_sided("new", self.new, self.old, index, "module_loaded", "")

    def _vanished(self, index: int) -> None:
        self._one_sided("gone", self.old, self.new, index, "module_unloaded", "freed")

    def _one_sided(self, change: str, side: Snapshot, other: Snapshot, index: int,
                   by_module: str, by_itself: str) -> None:
        module = side.methods[index].module
        certain = other.is_complete or module in self.replaced
        came_or_went = module in side.modules and module not in other.modules
        body = side.current(index) or side.by_method[index][0]
        reason = by_module if module in self.replaced or came_or_went else \
            by_itself or ("compiled" if body.kind == 0 else "first_use")
        self.rows.append(self._row(change if certain else f"maybe_{change}", side, index, body,
                                   reason=reason if certain else None))

    def _stayed(self, was: int, now: int) -> None:
        a, b = self.old.current(was), self.new.current(now)
        if a is not None and b is not None and _place(a) != _place(b):
            self.rows.append(self._row(
                "moved", self.new, now, b, from_start=a.start, from_size=a.size,
                from_compilation=_KINDS[a.kind], from_tier=self.old.tier(a)))
            return
        known = {body.start for body in self.old.by_method[was]}
        more = [body for body in self.new.by_method[now] if body.start not in known]
        if a is None and b in more and self.old.is_complete:
            # where they went before is not known, but this code did not exist
            self.rows.append(self._row("moved", self.new, now, b, from_start=None, from_size=None,
                                       from_compilation=None, from_tier=None))
            return
        if len(known) + len(more) > 1:
            self._doubt("calls", a is None, b is None)
        change = "added" if self.old.is_complete else "maybe_added"
        self.rows += [self._row(change, self.new, now, body,
                                **({} if b else {"reason": "calls_unknown"})) for body in more]
        self.same += not more


def _place(body: Body) -> tuple[Any, ...]:
    return body.start, body.size, body.cold_start, body.cold_size


def _is_same_module(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Nothing that is known of both differs."""
    return not any(_differs(a, b, key)
                   for key in ("name", "base", "size", "assembly", "metadata", "mvid"))


# --------------------------------------------------------------- for IDA and Ghidra ----

_PER_READ = 5000                 # pieces of code in one question
_MAX_EXPORT = 128 << 20          # bytes of code
_MANY_BYTES = 2 << 30            # of all exports, from which on the answer mentions them
_CSV = ("address", "size", "part", "symbol", "image", "file_offset", "compilation", "tier",
        "current", "type", "method", "signature", "module", "token")

# Constant: nothing from the target goes into it. pry's backend for Ghidra starts the
# analysis outside a transaction, where it cannot make functions of the exports.
_GHIDRA_FUNCTIONS = """\
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.cmd.function import CreateFunctionCmd
tx = program.startTransaction("functions of the exported methods")
try:
    made = 0
    for entry in list(program.getSymbolTable().getExternalEntryPointIterator()):
        DisassembleCommand(entry, None, True).applyTo(program, monitor)
        made += bool(CreateFunctionCmd(entry).applyTo(program, monitor))
finally:
    program.endTransaction(tx, True)
result = made
"""


class Part(NamedTuple):
    """Bytes that belong together at one address, and their symbol."""

    address: int
    code: bytes
    symbol: str
    row: dict[str, Any]


async def export_symbols(look: Look, page: Page, *, runtime: int, ngen: Any = None) -> str:
    """One row per file that was written. The filter chooses the methods."""
    parts = _parts(look.action, ngen)

    async def see() -> Seen:
        return await _export_symbols(look, page.filter, runtime, parts)

    # another page is no reason for another export
    seen = await look.seen(page, see, runtime=runtime, ngen=parts, filter=page.filter)
    return await look.answer(seen, replace(page, filter=""))


async def _export_symbols(look: Look, wanted: Any, runtime: int, parts: list[str]) -> Seen:
    taken, _, found = await _look_at_code(look, runtime, parts)
    known = dict(look.limits)

    def choose() -> list[dict[str, Any]]:
        rows = taken.rows()
        wrong = unknown_filter_warning(rows, wanted)
        if wrong:
            raise Refused(look.action, "bad_arg", wrong[0])
        descs = {body.start: taken.methods[body.method].desc for body in taken.bodies}
        return [{**row, "desc": descs[row["native_start"]]}
                for row in _filter_rows(rows, wanted)]

    chosen = await asyncio.to_thread(choose)
    _tell_hidden(look, await asyncio.to_thread(
        lambda: _hidden(taken.rows(), taken.module_names, wanted)))
    size = sum(row["native_size"] + row["cold_size"] for row in chosen)
    if size > _MAX_EXPORT:
        raise Refused(look.action, "too_wide", f"{len(chosen)} pieces of code with {size >> 20} "
                      f"MB are too much for one export; the most is {_MAX_EXPORT >> 20} MB",
                      "choose with filter=, e.g. filter={'module': 'app.dll'}")
    if not chosen and not look.limits:
        raise Refused(look.action, "not_found", "no compiled method matches the filter",
                      _no_such_module(taken.module_names, wanted)
                      or "clr_manage(action='jit_snapshot', filter=...) shows what there is"
                      + (f"; {_INLINED}" if _names_code(wanted) else ""))
    code = await _read_code(look, found, chosen)
    for limit in _OF_NAMES - known.keys():     # what could not be read since is told by the count
        look.limits.pop(limit, None)
    missing = len(chosen) - len(code)
    if missing:
        look.limits["code_not_read"] = (
            f"{missing} of {len(chosen)} pieces of code are not in the files: they could not be "
            "read, or were replaced since the list was made")
    left = _not_listed(taken)
    if left:
        look.warnings.append(f"the methods of {len(left)} NGEN image(s) are not included: pass "
                             "ngen=['*'] or parts of their names")
    x64 = found.runtime.get("arch") == "x64"
    name = _new_id("code", look.pid or int(taken.about["pid"]))
    folder = Path(look.ctx.cfg.artifacts_dir()) / "clr" / "exports" / name
    files = []
    if code:
        plans = await _plan(look, found, taken, await asyncio.to_thread(_parts_of, code), x64)
        files = await asyncio.to_thread(_write_export, folder, plans, x64)
        flush_index(look.ctx.ledger)
    images = [row["path"] for row in files if row["format"] == "pe"]
    _offer(look, name, images)
    if images:
        count, taken_up = await asyncio.to_thread(_taken_up, folder.parent)
        if taken_up > _MANY_BYTES:
            look.warnings.append(f"{count} exports take up {taken_up / (1 << 30):.1f} GB below "
                                 "artifacts/clr/exports. They are never deleted by themselves, "
                                 "because work of IDA and Ghidra can lie beside them")
    totals = {"exported": len(code), "matched": len(chosen), "images": len(images),
              "code_bytes": sum(len(hot) + len(cold) for _, hot, cold in code)}
    return Seen(files, found.runtime, totals=totals, lacks="methods are missing in the files"
                if missing else "the methods are whole, but not all that lies around them")


def _offer(look: Look, name: str, images: list[str]) -> None:
    """The calls that open each image, and what to know when there are several."""
    for number, path in enumerate(images[:_MAX_OFFERED]):
        end, session = (f"_{number}", f"{name}-{number}") if number else ("", name)
        look.steps[f"ida{end}"] = _step("ida_manage", "open", path=path, name=session)
        look.steps[f"ghidra{end}"] = _step("ghidra_manage", "open", path=path, name=session)
        look.steps[f"ghidra_functions{end}"] = _step(
            "ghidra_manage", "exec_ghidra_script", name=session,
            args_json=json.dumps({"source": _GHIDRA_FUNCTIONS}))
    if len(images) > 1:
        look.warnings.append(
            f"the code is in {len(images)} images, and each symbol in one of them only: "
            "code_<n>.pe has those between its first and last, and the column image of "
            "symbols.csv names the image of each. Open all that you need: next has the calls for "
            + ("each, ida_1 is for code_1.pe" if len(images) <= _MAX_OFFERED else
               f"the first {_MAX_OFFERED}, and the others open in the same way"))


def _taken_up(folder: Path) -> tuple[int, int]:
    """How many exports there are, and the bytes of all that lies in them."""
    count = size = 0
    with contextlib.suppress(OSError):
        for export in os.scandir(folder):
            if export.is_dir(follow_symlinks=False):
                count += 1
                for file in os.scandir(export):
                    size += file.stat(follow_symlinks=False).st_size
    return count, size


async def _read_code(look: Look, found: Any, rows: list[dict[str, Any]]
                     ) -> list[tuple[dict[str, Any], bytes, bytes]]:
    """Rows with their two parts, as far as they can be read. The helper checks that each
    address still belongs to the method."""
    out: list[tuple[dict[str, Any], bytes, bytes]] = []
    at = 0
    while at < len(rows) and look.left > 1 and "connection_lost" not in look.limits:
        some = rows[at:at + _PER_READ]
        answer = await look.ask("jit_read", {"bodies": [[row["native_start"], row["desc"]]
                                                        for row in some]},
                                runtime=found.runtime["index"])
        sizes = answer.data["sizes"]
        if not sizes:
            break
        size = sum(sum(size) for size in sizes if size is not None)
        if size > _MAX_EXPORT or len(sizes) > len(some):
            raise _nonsense(look)
        data = await asyncio.to_thread(_inflated, look, answer.data["packed"], size)
        start = 0
        for row, size in zip(some, sizes):
            if size is None:
                continue
            middle, end = start + size[0], start + size[0] + size[1]
            if size == [row["native_size"], row["cold_size"]]:
                out.append((row, data[start:middle], data[middle:end]))
            start = end
        at += len(sizes)
    if at < len(rows) and not look.limits:
        look.limits["timeout"] = "the time was up" + (
            ": raise timeout_s, or choose with filter=" if look.more_time else
            ", and no call can have more: choose with filter=")
    return out


def _parts_of(code: list[tuple[dict[str, Any], bytes, bytes]]) -> list[Part]:
    parts = []
    names = _symbols([row for row, _, _ in code])
    for (row, hot, cold), symbol in zip(code, names):
        parts.append(Part(int(row["native_start"], 16), hot, symbol, row))
        if cold:
            parts.append(Part(int(row["cold_start"], 16), cold, f"{symbol}.cold", row))
    return sorted(parts, key=lambda part: part.address)


def _write_export(folder: Path, plans: list[Plan], x64: bool) -> list[dict[str, Any]]:
    """Writes the images and the list; a folder is there with all its files or not at all."""
    work = folder.with_name(folder.name + ".part")
    work.mkdir(parents=True)
    files = []
    try:
        text = io.StringIO(newline="")
        table = csv.writer(text, quoting=csv.QUOTE_ALL)
        table.writerow(_CSV)
        for number, plan in enumerate(plans):
            image = build_image(plan, x64)
            name = f"code_{number}.pe"
            (work / name).write_bytes(image.data)
            files.append({"path": f"clr/exports/{folder.name}/{name}", "format": "pe",
                          "base": hex(image.base), "first": hex(plan.parts[0].address),
                          "last": hex(max(map(_end, plan.parts)) - 1),
                          "symbols": len(plan.parts), "bytes": len(image.data),
                          "sha256": hashlib.sha256(image.data).hexdigest()})
            for part in plan.parts:
                row = part.row
                table.writerow(map(cell, (
                    hex(part.address), len(part.code),
                    "cold" if part.symbol.endswith(".cold") else "hot", part.symbol, name,
                    image.offset(part.address), *(row[key] for key in _CSV[6:]))))
        # a byte order mark, without which Excel takes UTF-8 for something else
        data = text.getvalue().encode("utf-8-sig")
        (work / "symbols.csv").write_bytes(data)
        files.append({"path": f"clr/exports/{folder.name}/symbols.csv", "format": "csv",
                      "base": None, "first": files[0]["first"], "last": files[-1]["last"],
                      "symbols": sum(len(plan.parts) for plan in plans), "bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()})
        os.replace(work, folder)
        for file in files:             # so that sha256= finds them at once
            note_artifact(folder / Path(file["path"]).name, file["sha256"])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return files


# Names come from the target and can be anything.

def _symbols(rows: list[dict[str, Any]]) -> list[str]:
    """A name for each row that no other has, of characters that mean nothing to any tool.
    IDA must not take one for a mangled name of GNU C++, such as _Z3runv or run__Fi: then it
    believes that all the code is from there, and shows wrong arguments for every function."""
    names = []
    for row in rows:
        words = [str(row[key]) for key in ("type", "method") if row[key]]
        text = ".".join(words) if row["method"] else f"token_{row['token'][2:]}"
        name = re.sub(r"[^A-Za-z0-9.$]+", "_", text)[:200]
        # not a number, nor one that IDA makes up itself, such as sub_401000
        if len(words) < 2 or not name[0].isalpha():
            name = f"m_{name.lstrip('_')}"
        names.append(f"{name}.old" if row["current"] is False else name)
    often = Counter(names)
    used = {name for name, count in often.items() if count == 1 and not name.endswith(".old")}
    out = []
    for name, row in zip(names, rows):
        if name not in used:
            name = f"{name.rstrip('_')}_{row['native_start'][2:]}"
            while name in used:
                name += "x"
            used.add(name)
        out.append(name)
    return out


def cell(value: Any) -> str:
    """A CSV cell that is one cell in any program, and never a formula."""
    text = "" if value is None else str(value)
    text = "".join(f"\\u{ord(char):04x}" if unicodedata.category(char) in _UNSEEN
                   else "\\\\" if char == "\\" else char for char in text)
    return f"'{text}" if text[:1] in ("=", "+", "-", "@") else text


_UNSEEN = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


# ------------------------------------------------------------- what is in an image ----

_PAGE = 0x1000
_MAX_SPAN = 0x7000_0000          # Ghidra loses exports that are 2 GB or more from the base
_REACH = 0x7FFF_0000             # so far may an image with its table go
_MAX_SECTIONS = 90               # Windows takes 96
_MAX_NAMES = 60_000              # exports are numbered with 16 bits
_MAX_FILL = 16 << 20             # bytes between the methods, to save sections
_MAX_PAGES = 2048                # in one question
_MAX_RANGES = 1000
_MAX_IMAGES = 64
_MAX_OFFERED = 8                 # images for which ``next`` has calls

Range = tuple[int, int]          # start and end


@dataclass
class Plan:
    """One image. Whoever looks at an address in it must see what the process has there, or
    nothing. So a section consists of pages of the process, not only of the methods that were
    chosen, and what belongs to the file lies where the process has nothing."""

    parts: list[Part]
    sections: list[Range]
    pages: dict[int, bytes | None]
    base: int = 0
    table: int = 0               # the address of the symbols


def _end(part: Part) -> int:
    return part.address + len(part.code)


def _up(address: int, step: int = _PAGE) -> int:
    return -(-address // step) * step


def split_images(parts: Iterable[Part]) -> Iterator[list[Part]]:
    """The parts, sorted by address, in as few images as names and addresses allow. The cut
    is where a page ends together with a method, so no page is in two images; only where that
    never happens they share one, with the same bytes."""
    group: list[Part] = []
    cut = end = 0                # the last place for a cut; the end of the pages
    for part in parts:
        if part.address // _PAGE * _PAGE >= end:
            cut = len(group)
        if group and (len(group) == _MAX_NAMES
                      or _up(_end(part)) - group[0].address // _PAGE * _PAGE > _MAX_SPAN):
            cut = cut or len(group)
            yield group[:cut]
            group, cut = group[cut:], 0
        group.append(part)
        end = max(end, _up(_end(part)))
    if group:
        yield group


def _merged(ranges: Iterable[Range]) -> list[Range]:
    out: list[Range] = []
    for start, end in sorted(ranges):
        if out and start <= out[-1][1]:
            out[-1] = out[-1][0], max(out[-1][1], end)
        else:
            out.append((start, end))
    return out


def _pages_of(parts: Iterable[Part]) -> list[Range]:
    return _merged((part.address // _PAGE * _PAGE, _up(_end(part))) for part in parts)


def _between(used: list[Range], low: int, high: int) -> list[Range]:
    """What the used ranges, sorted, leave from low to high."""
    out = []
    for start, end in used:
        if start >= high:
            break
        if start > low:
            out.append((low, start))
        low = max(low, end)
    return [*out, (low, high)] if low < high else out


class _Memory:
    """Whole pages of the process, None for one that it does not give."""

    def __init__(self, look: Look, found: Any) -> None:
        self.look, self.runtime = look, found.runtime["index"]
        self.pages: dict[int, bytes | None] = {}

    async def read(self, ranges: Iterable[Range]) -> None:
        left = [(at, min(at + _MAX_PAGES * _PAGE, end)) for start, end in ranges
                for at in range(start, end, _MAX_PAGES * _PAGE)]
        # a call may read only so much, and what lies around a page is read with it
        most = max(16, min(_MAX_PAGES, self.look.read_mb * 64))
        while left and self._goes_on():
            some: list[Range] = []
            room = most
            while left and room:
                start, end = left.pop(0)
                middle = min(end, start + room * _PAGE)
                some.append((start, middle))
                room -= (middle - start) // _PAGE
                if middle < end:
                    left.insert(0, (middle, end))
            answer = await self.look.ask(
                "jit_pages", {"pages": [[hex(start), hex(end)] for start, end in some]},
                runtime=self.runtime)
            have = answer.data["have"]
            if not have:
                return
            wanted = [at for start, end in some for at in range(start, end, _PAGE)]
            await asyncio.to_thread(self._keep, wanted, have, answer.data["packed"])
            left[:0] = [(at, at + _PAGE) for at in wanted[len(have):]]
        if left and not self.look.limits:
            self.look.limits["timeout"] = "the time was up" + (
                ": raise timeout_s" if self.look.more_time else ", and no call can have more")

    def _keep(self, wanted: list[int], have: str, packed: str) -> None:
        have, at = have[:len(wanted)], 0
        data = _inflated(self.look, packed, have.count("1") * _PAGE)
        for page, kind in zip(wanted, have):
            self.pages[page] = data[at:at + _PAGE] if kind == "1" else None
            at += _PAGE * (kind == "1")

    def _goes_on(self) -> bool:
        return self.look.left > 1 and "connection_lost" not in self.look.limits

    def is_whole(self, part: Range) -> bool:
        return all(self.pages.get(at) for at in range(*part, _PAGE))

    async def nothing(self, places: list[Range], size: int, step: int = _PAGE,
                      down: bool = False) -> int | None:
        """Where the process has nothing for so many bytes, in the first place that has room."""
        if not self._goes_on():
            return None
        answer = await self.look.ask(
            "jit_pages", {"free": [[hex(low), hex(high)] for low, high in places[:_MAX_RANGES]],
                          "size": size, "step": step, "down": down}, runtime=self.runtime)
        return int(answer.data["free"], 16) if answer.data["free"] else None


async def _plan(look: Look, found: Any, taken: Snapshot, parts: list[Part],
                x64: bool) -> list[Plan]:
    memory = _Memory(look, found)
    plans = []
    for group in await asyncio.to_thread(lambda: list(split_images(parts))):
        sections = await _sections(memory, _pages_of(group))
        # what is left has too many holes between it for one image
        for at in range(0, len(sections), _MAX_SECTIONS):
            some = sections[at:at + _MAX_SECTIONS]
            plans.append(Plan([part for part in group if some[0][0] <= part.address < some[-1][1]],
                              some, memory.pages))
        if len(plans) > _MAX_IMAGES:
            raise Refused(look.action, "too_wide", f"the code lies so far apart that it takes "
                          f"more than {_MAX_IMAGES} images", "choose with filter=, e.g. "
                          "filter={'module': 'app.dll'}")
    await memory.read(_merged(part for plan in plans for part in plan.sections))
    lacks = {at for plan in plans for section in plan.sections
             for at in range(*section, _PAGE) if not memory.pages.get(at)}
    if lacks:
        look.warnings.append(
            f"on {len(lacks)} page(s) of the images only the exported methods are right: the rest "
            "could not be read and is filled with cc, though the process may have code there")
    used = await asyncio.to_thread(_known, taken)
    unsure = []
    for number, plan in enumerate(plans):
        if not await _find_places(memory, plan, used, x64):
            unsure.append(f"code_{number}.pe")
        used = await asyncio.to_thread(_merged, [
            *used, (plan.base, plan.base + _PAGE),
            (plan.table, plan.table + _up(_table_size(plan.parts)))])
    if unsure:
        look.warnings.append(
            f"in {', '.join(unsure[:_MAX_OFFERED])} the header and the section .edata, which has "
            "the symbols, may lie where the process has something else, though none of the "
            "listed .NET code: no place was found that is surely free")
    return plans


async def _sections(memory: _Memory, areas: list[Range]) -> list[Range]:
    """The areas with code. If they are too many, the smaller gaps are taken in, but only
    those in which the process has memory all the way."""
    gaps = sorted(zip((one[1] for one in areas), (two[0] for two in areas[1:])),
                  key=lambda gap: gap[1] - gap[0])
    filled: list[Range] = []
    room = _MAX_FILL
    while gaps and (many := len(areas) - len(filled) - _MAX_SECTIONS) > 0:
        some = []
        for gap in gaps[:many]:
            room -= gap[1] - gap[0]
            if room >= 0:
                some.append(gap)
        if not some:
            break
        del gaps[:len(some)]
        await memory.read(some)
        filled += filter(memory.is_whole, some)
    return _merged([*areas, *filled])


def _known(taken: Snapshot) -> list[Range]:
    """Where the process has code or modules, as far as the list of the methods tells."""
    ranges = [(int(start, 16), size) for body in taken.bodies for start, size in (
        (body.start, body.size), (body.cold_start, body.cold_size)) if start]
    ranges += [(int(row["base"], 16), row["size"]) for row in taken.modules.values()
               if row.get("base") and row.get("size")]
    return _merged((start // _PAGE * _PAGE, _up(start + size)) for start, size in ranges)


async def _find_places(memory: _Memory, plan: Plan, used: list[Range], x64: bool) -> bool:
    """Chooses where the header and the symbols lie; False if something else may be there."""
    size = _up(_table_size(plan.parts))
    first, last = plan.sections[0][0], plan.sections[-1][1]
    used = await asyncio.to_thread(_merged, [*used, *plan.sections])
    below = _between(used, max(0, last + size - _REACH), first)[::-1]      # the nearest one first
    base = await memory.nothing(below, _PAGE, 0x10000, down=True)
    sure = base is not None
    if base is None:
        base = next((at for low, high in below
                     if (at := (high - _PAGE) // 0x10000 * 0x10000) >= low), None)
    if base is None:
        raise _no_place(memory.look)
    around = sorted(_between(used, base + _PAGE, min(base + _REACH, 1 << (47 if x64 else 32))),
                    key=lambda gap: (gap[0] < last, abs(gap[0] - last)))
    table = await memory.nothing(around, size)
    sure &= table is not None
    if table is None:
        table = next((low for low, high in around if high - low >= size), None)
    if table is None:
        raise _no_place(memory.look)
    plan.base, plan.table = base, table
    return sure


def _no_place(look: Look) -> Refused:
    return Refused(look.action, "too_wide", "near the code the process has no room for the "
                   "symbols of so many methods", "choose fewer with filter=, e.g. "
                   "filter={'module': 'app.dll'}")


# ------------------------------------------------------------------- a PE image ----

@dataclass
class Image:
    base: int
    data: bytes
    sections: list[tuple[int, int, int]]          # address, size, offset in the file

    def offset(self, address: int) -> int:
        return next(at + address - start for start, size, at in self.sections
                    if start <= address < start + size)


def build_image(plan: Plan, x64: bool) -> Image:
    """A DLL without entry point or imports. Its sections lie where the code lies in the
    process, and its export table names each part."""
    content = [(low, _filled(low, high, plan)) for low, high in plan.sections]
    exports = (plan.table, _export_table(plan.parts, plan.table - plan.base, plan.base))
    return _layout(plan.base, sorted([*content, exports]), exports, x64)


_LIBRARY = b"code.dll\0"


def _filled(low: int, high: int, plan: Plan) -> bytes:
    data = bytearray().join(plan.pages.get(at) or b"\xcc" * _PAGE
                            for at in range(low, high, _PAGE))
    # the methods were checked when they were read, which was before the pages
    for part in plan.parts:
        if low <= part.address < high:
            data[part.address - low:part.address - low + len(part.code)] = part.code
    return bytes(data)


def _table_size(parts: list[Part]) -> int:
    return 40 + 10 * len(parts) + len(_LIBRARY) + sum(len(part.symbol) + 1 for part in parts)


def _export_table(parts: list[Part], rva: int, base: int) -> bytes:
    """IMAGE_EXPORT_DIRECTORY and its lists. The names have to be sorted."""
    names = [part.symbol.encode("ascii") + b"\0" for part in parts]
    count = len(parts)
    order = sorted(range(count), key=lambda i: names[i])
    functions = rva + 40
    strings = functions + 10 * count
    at, pointers = strings + len(_LIBRARY), []
    for i in order:
        pointers.append(at)
        at += len(names[i])
    head = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, strings, 1, count, count, functions,
                       functions + 4 * count, functions + 8 * count)
    return b"".join((head, struct.pack(f"<{count}I", *(part.address - base for part in parts)),
                     struct.pack(f"<{count}I", *pointers), struct.pack(f"<{count}H", *order),
                     _LIBRARY, *(names[i] for i in order)))


def _layout(base: int, sections: list[tuple[int, bytes]], exports: tuple[int, bytes],
            x64: bool) -> Image:
    """The file: headers, then the sections one after the other."""
    optional = 240 if x64 else 224
    headers = -(-(64 + 24 + optional + 40 * len(sections)) // 512) * 512
    at, table, body, places = headers, [], [], []
    for number, (address, data) in enumerate(sections):
        raw = -(-len(data) // 512) * 512
        is_code = address != exports[0]
        # IDA's loader crashes when two sections have the same name
        name = f".jit{number}".encode() if is_code else b".edata"
        table.append(struct.pack("<8sIIIIIIHHI", name, len(data), address - base, raw, at,
                                 0, 0, 0, 0, 0x60000020 if is_code else 0x40000040))
        body.append(data.ljust(raw, b"\0"))
        places.append((address, len(data), at))
        at += raw
    end = -(-(sections[-1][0] + len(sections[-1][1]) - base) // _PAGE) * _PAGE
    code = sum(len(data) for address, data in sections if address != exports[0])
    where = struct.pack("<II", exports[0] - base, len(exports[1]))
    if x64:
        start = struct.pack("<HBBIIIIIQ", 0x20B, 14, 0, code, 0, 0, 0, _PAGE, base)
        stack = struct.pack("<QQQQ", 1 << 20, _PAGE, 1 << 20, _PAGE)
    else:
        start = struct.pack("<HBBIIIIIII", 0x10B, 14, 0, code, 0, 0, 0, _PAGE, _PAGE, base)
        stack = struct.pack("<IIII", 1 << 20, _PAGE, 1 << 20, _PAGE)
    middle = struct.pack("<IIHHHHHHIIIIHH", _PAGE, 512, 6, 0, 0, 0, 6, 0, 0, end, headers, 0,
                         3, 0)
    head = b"".join((
        b"MZ".ljust(60, b"\0"), struct.pack("<I", 64), b"PE\0\0",
        struct.pack("<HHIIIHH", 0x8664 if x64 else 0x14C, len(sections), 0, 0, 0, optional,
                    0x2022 if x64 else 0x2102),
        start, middle, stack, struct.pack("<II", 0, 16), where.ljust(16 * 8, b"\0"), *table))
    return Image(base, head.ljust(headers, b"\0") + b"".join(body), places)
