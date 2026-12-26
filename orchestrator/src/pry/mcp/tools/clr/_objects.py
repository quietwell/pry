"""``find_objects``, ``object``, ``statics`` and ``read_path``: what is in the objects.

A process goes on while it is read, and its garbage collector moves objects. A
reference from before and memory from after give the values of another object, and
nothing looks wrong. So every answer about a process is checked: the helper keeps
what the answer was read from, and a second call has it read again. What is not the
same any more is read anew, and what never stood still is not told as a value."""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from ....clr.errors import quoted
from .._runtime.addrs import _addr
from .._runtime.driver_gate import sibling_view
from .._runtime.response import _j
from ..mem.heap_open import Refused
from ._common import MAX_READ, Answer, Look, Page, _step
from ._gaps import HOLD_STILL, HOLES, IN_WINDOWS, MOVING, REASONS, UNSUPPORTED
from ._pages import Seen
from ._text import named, own_words

MAX_CHARS = 1 << 16        # of one text, and what the helper itself stops at
MAX_ROWS = 1000            # objects or items per look
MAX_PATH = 4096
MAX_COMPARED = 2_000_000   # objects of one type that the helper remembers
_TRIES = 8                 # for a moment without a garbage collection in it
_CALMER = 3                # tries for a value that the program changes all the time
_STILL = "objects_still"   # the op that reads everything again
_UNSTABLE = "unstable"     # kind of a value that never stood still; no kind of error
_HEAP = -2                 # among the rows that changed: objects moved, maybe none of these

_ODD = {"nan": "NaN", "inf": "Infinity", "-inf": "-Infinity"}

_AFTER_MOVE = ("the garbage collector moves objects, so an address is good only for now: "
               "read_path from a static field finds the object again")
_MIXED = ("the program changed it while it was read, so its parts may be of two moments, and it may "
          "never have had this value")
_HELD = ("the text of a WinForms control that has a window is held by Windows, not by the "
         "program: it is NOT known here, and null does not say that it is empty ({}). "
         "desktop_manage shows the window: capture what is on the screen; window_tree the "
         "title that Windows keeps, which for an edit box can be older than what was typed")


_WHERE = "pid | path | sha256"
_NO_CODE = "No code of the program runs"

HELP: dict[str, dict] = {
    "find_objects": {
        "one_liner": "the objects of one type (type=, the full name as heap_stat shows it), with "
                     "address, size and the first fields. where={'Name': 'anna', 'Corner.X': 3} "
                     "keeps those whose fields have these values; a key may be a path as in "
                     "read_path. A value is written as the answers show it: an enum by name or "
                     "number, a large number or an address as text ('0x1f40'); a text has to "
                     "match in full and with its case. A field that refers to an object is "
                     "compared with its address, so this tells which objects of a type hold it: "
                     "where={'_owner': '0x1f2a3b4c5d0'}. What a field can never hold is bad_arg. "
                     "derived=true takes in derived types. summary.matches counts "
                     "all. Garbage that was not collected yet is found too. In a live process an "
                     "address is good only until the next garbage collection",
        "key_args": _WHERE + ", type, where, derived, limit, offset, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='find_objects', pid=4321, type='MyApp.Order', "
                   "where={'State': 'Open'}, limit=20)"},
    "object": {
        "one_liner": "one object by address: what it is (data.object) and all its fields, those "
                     "of base classes with declared_by; or the items of an array. Pass type= to "
                     "have checked that the address still has that object. kind says what a value "
                     "is, for all verbs about objects; null is a real null. Four kinds mean that "
                     "the value is NOT known: unreadable (note says why); unstable (it was moved "
                     "or replaced during each try, as a busy garbage collector does: call again, "
                     "suspend the process, or use a dump); uninitialized (nothing is there yet, "
                     "mostly because the type was not used); in_window (the text of a WinForms "
                     "control on the screen: Windows holds it, not the program). A whole number "
                     "beyond 2^53 is hex text. A text is cut at max_chars",
        "key_args": _WHERE + ", address, type, max_chars, limit, offset, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='object', pid=4321, address='0x1f2a3b4c5d0', "
                   "type='MyApp.Order')"},
    "statics": {
        "one_liner": "the static fields of a type with their values: the place to start when you "
                     "do not know a path. A nested type is Outer+Inner, a generic one takes its "
                     "arguments: MyApp.Cache<System.Int32>. dll!Type picks one of several "
                     "modules or application domains, base!Type (0x7ff...) one of several "
                     "copies. static_constructor says that the type's own one threw or has not "
                     "ended, and the values are what it has left so far. A [ThreadStatic] field has "
                     "a row for each thread that has a value. Not read: fields whose data lies in "
                     "the module's file "
                     "(the compiler makes them for array initializers), and on .NET Framework "
                     "generic types that exist only in an NGEN image, some numbers per thread, and "
                     "what a thread has in another application domain than the one where it is now: "
                     "one 'unreadable' row per app_domain says how many threads that concerns. "
                     "kind: see object",
        "key_args": _WHERE + ", type, max_chars, filter, limit, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='statics', pid=4321, type='MyApp.Settings')"},
    "read_path": {
        "one_liner": "a value deep in the program: follow fields from a static field, "
                     "value='MyApp.App.MainWindow._items[3].Name', or from an object, "
                     "value='@0x1f2a3b4c5d0._name'. [3] is an item of an array, List<T> or "
                     "Collection<T>; ['key'] or [5] an entry of a Dictionary; [*] all of them; "
                     ".base goes to the base class, for a field that a derived class hides; "
                     "['odd.name'] is a field with such characters. The way is gone anew each "
                     f"time, so a path outlives the garbage collector. {_NO_CODE}: a property is "
                     "read only if the compiler made a field for it. When a step fails, the "
                     "error names it and data.fields what is there. from_char= gets the rest of "
                     "a long text. kind: see object",
        "key_args": _WHERE + ", value, type, max_chars, from_char, limit, offset, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='read_path', pid=4321, "
                   "value='MyApp.App.MainWindow._viewModel.Items[3].Name')"},
}


# ------------------------------------------------------------- the verbs ----

async def find_objects(look: Look, page: Page, *, runtime: int, type: str,
                       where: Any = None, derived: bool = False) -> str:
    """The objects of a type, or those of them with certain field values."""
    name, conditions = _name(look, type, "MyApp.Order"), _where(look, where)

    async def see() -> Seen:
        return await _find_objects(look, page, runtime, name, conditions, bool(derived))

    return await look.answer(await look.seen(
        page, see, runtime=runtime, type=name, where=conditions, derived=bool(derived)), page)


async def _find_objects(look: Look, page: Page, runtime: int, name: str,
                        conditions: dict[str, Any], derived: bool) -> Seen:
    args = {"type": name, "where": conditions, "derived": derived,
            "first": page.offset, "count": _window(look, page)}
    found, changed = await _steady(look, "find_objects", args, runtime, tries=2)
    data = found.data
    if data.get("refusal"):
        return _refuse(look, found, changed - {_HEAP})
    of_type, matches = data.get("of_type") or 0, data.get("matches")
    if of_type > MAX_COMPARED:
        look.limits["row_cap"] = (f"only the first {MAX_COMPARED} of {of_type} objects were "
                                  "looked at")
    rows = _settled(look, found.rows, changed - {_HEAP}, "object(s)") if -1 not in changed else []
    if changed & {_HEAP, -1} and not look.ended:
        look.limits[MOVING] = ("the garbage collector moved objects during the search, so some "
                               f"may be missing or counted twice: {HOLD_STILL}")
    if look.is_live and rows:
        look.warnings.append(_AFTER_MOVE)
    for name_of in data.get("hidden") or ():
        look.warnings.append(
            f"{quoted(name_of.get('name'))} is a field of {quoted(name_of.get('type'))}, and a base "
            "class has another one of that name: an object fits where= if either does. "
            f"{quoted(name_of.get('other'))} means only that of the base class")
    for there in data.get("named") or ():
        if not there.get("type"):
            look.warnings.append(
                f"where= was compared with {there.get('address')} as a text or a number only: no "
                "object is at that address" + (" now. If an address is meant, it is out of date, "
                                               "so find the object again" if look.is_live else ""))
            continue
        look.warnings.append(
            f"where= was compared with the object at {there.get('address')}, which is a "
            f"{quoted(there.get('type'))}" + (" now. It has to be the one that you mean: the "
                                              "garbage collector may have moved another one away"
                                              if look.is_live else ""))
    undecided = data.get("undecided") or 0
    if data.get("in_windows"):
        look.limits[IN_WINDOWS] = (
            f"the text of {data['in_windows']} control(s) is held by Windows and cannot be "
            "compared: leave Text out of where= and look at control.hwnd of the rows")
    elif undecided:
        look.warnings.append(f"{undecided} object(s) could not be compared with where=, so they "
                             "are not among the matches")
        if not look.limits:
            look.limits["inconsistent_data"] = "a field that where= asks for could not be read"
    if matches == 0 and not look.limits:
        similar = data.get("similar") or []
        look.warnings.append(
            f"{of_type} object(s) are of this type, but none fits where=" if of_type else
            f"no object is of the type {quoted(name)}; the name has to be complete, with the "
            "namespace, and derived=true finds those of derived types too"
            + (f". There are objects of: {named(similar, 8)}" if similar else ""))
    _tell_held(look, rows)
    is_whole = data.get("whole") and not undecided and look.limits.keys() <= {*HOLES, UNSUPPORTED}
    return _windowed(
        look, Seen(rows, found.runtime,
                   learned=-1 not in changed and bool(rows or data.get("objects")),
                   totals={"matches": matches, "of_type": data.get("of_type"),
                           "searched": data.get("objects")},
                   lacks="values are missing from the previews, but no object is" if is_whole
                   else "objects may be missing"), page, matches or 0)


async def object_info(look: Look, page: Page, *, runtime: int, address: Any,
                      type: str = "", max_chars: int = 0) -> str:
    """The verb ``object``: every field of one object, or the items of an array."""
    va, wanted, chars = _object_address(look, address), type.strip(), _chars(look, max_chars)
    look.dump_helps = False

    async def see() -> Seen:
        return await _object_info(look, page, runtime, va, wanted, chars)

    return await look.answer(await look.seen(
        page, see, runtime=runtime, address=va, type=wanted, max_chars=max_chars), page)


async def _object_info(look: Look, page: Page, runtime: int, va: str, wanted: str,
                       chars: int) -> Seen:
    args = {"address": va, "first": page.offset, "count": _window(look, page), "type": wanted,
            "max_chars": chars}
    found, changed = await _steady(look, "object", args, runtime)
    about = found.data.get("object")
    if found.data.get("refusal") or not isinstance(about, dict) or -1 in changed:
        return _refuse(look, found, changed)
    rows = _settled(look, found.rows, changed)
    if look.is_live:
        look.warnings.append(f"{_AFTER_MOVE}. The object here now is a {quoted(about.get('type'))}"
                             + ("" if wanted else "; pass type= to have a later call check that "
                                "it still is"))
    _tell_held(look, [about, *rows])
    seen = Seen(rows, found.runtime, about={"object": about}, learned=True,
                lacks=_lacking(look, rows, "fields may be missing or have kind 'unreadable'"))
    if about.get("kind") == "array":
        return _windowed(look, seen, page, found.data.get("total") or 0)
    return seen


async def statics(look: Look, page: Page, *, runtime: int, type: str,
                  max_chars: int = 0) -> str:
    """The static fields of a type with their values."""
    name, chars = _name(look, type, "MyApp.Settings"), _chars(look, max_chars)

    async def see() -> Seen:
        found, changed = await _steady(look, "statics", {"type": name, "max_chars": chars}, runtime)
        if found.data.get("refusal") or -1 in changed:
            return _refuse(look, found, changed)
        rows = _settled(look, found.rows, changed)
        if not rows and not look.limits:
            look.warnings.append(f"{quoted(name)} has no static fields. Constants are none: the "
                                 "compiler puts them where they are used")
        look.warnings += [own_words(note) for note in found.data.get("notes") or ()]
        _tell_held(look, rows)
        return Seen(rows, found.runtime, learned=bool(rows) or not look.limits,
                    lacks=_lacking(look, rows, "fields may be missing or have kind 'unreadable'"))

    return await look.answer(await look.seen(page, see, runtime=runtime, type=name,
                                             max_chars=max_chars), page)


async def read_path(look: Look, page: Page, *, runtime: int, value: str, type: str = "",
                    max_chars: int = 0, from_char: int = 0) -> str:
    """The value at the end of a path; the whole way is gone anew for each look."""
    if not isinstance(value, str) or not 0 < len(value.strip()) <= MAX_PATH:
        raise Refused(look.action, "bad_arg", f"value= is a path of 1 to {MAX_PATH} characters",
                      "e.g. value='MyApp.App.MainWindow._items[3].Name' or value='@0x1a2b30.Name'")
    if from_char < 0:
        raise Refused(look.action, "bad_arg", "from_char is 0 or more")
    path, wanted, chars = value.strip(), type.strip(), _chars(look, max_chars)
    look.dump_helps = not path.startswith("@")

    async def see() -> Seen:
        return await _read_path(look, page, runtime, path, wanted, chars, from_char)

    return await look.answer(await look.seen(
        page, see, runtime=runtime, value=path, type=wanted, max_chars=max_chars,
        from_char=from_char), page)


async def _read_path(look: Look, page: Page, runtime: int, path: str, wanted: str, chars: int,
                     from_char: int) -> Seen:
    # without [*] there is one row, and an array in it shows as many items as were asked for
    is_list = path.endswith("[*]")
    args = {"value": path, "type": wanted, "max_chars": chars, "from_char": from_char,
            "first": page.offset if is_list else 0,
            "count": _window(look, page) if is_list else look.rows_per_page(page)}
    found, changed = await _steady(look, "read_path", args, runtime)
    data = found.data
    if data.get("refusal") or -1 in changed:
        return _refuse(look, found, changed)
    rows = _settled(look, found.rows, changed)
    look.warnings += [own_words(note) for note in data.get("notes") or ()]
    if rows and rows[0].get("kind") == "in_window":
        look.limits[IN_WINDOWS] = "the program does not have the text that was asked for"
    if look.is_live and path.startswith("@"):
        look.warnings.append("an address from an earlier answer may belong to another object by "
                             "now: " + _AFTER_MOVE)
    _tell_held(look, rows)
    seen = Seen(rows, found.runtime, about={"way": data.get("way") or []},
                lacks="the text is not known" if look.limits.keys() == {IN_WINDOWS}
                else _lacking(look, rows[0].get("fields") if len(rows) == 1 else rows,
                              "the value or parts of it could not be read"))
    total = data.get("total")
    if total is None:
        return seen
    seen.learned = True                 # an empty list is an answer, too
    return _windowed(look, seen, page, total)


def _lacking(look: Look, fields: list[dict[str, Any]] | None, otherwise: str) -> str:
    """What is missing. One field of a kind that cannot be read does not take the others
    with it, and nobody should have to look for it. With any other reason fields may be
    missing that are not even listed."""
    def is_lost(row: dict[str, Any]) -> bool:
        return (row.get("kind") == "unreadable" or "=unreadable" in str(row.get("preview") or "")
                or any(is_lost(part) for part in row.get("fields") or ()))

    lost = [quoted(row.get("name")) for row in fields or () if is_lost(row)]
    if look.limits.keys() != {UNSUPPORTED} or not 0 < len(lost) < min(len(fields or ()), 5):
        return otherwise
    return f"only the value of {', '.join(lost)}; the other fields are complete"


# ------------------------------------------------- an answer that holds ----

async def _steady(look: Look, op: str, args: dict[str, Any], runtime: int,
                  tries: int = _TRIES) -> tuple[Answer, set[int]]:
    """The answer to ``op``, and the rows that cannot be relied on; -1 stands for
    all of them. An answer about a process is asked for again until what it was
    read from is the same afterwards, as long as there is time."""
    limits, best = dict(look.limits), None
    is_search = op == "find_objects"            # which is a look at the whole heap each time
    for turn in range(tries):
        started = time.monotonic()
        look.limits = dict(limits)
        found = await look.ask(op, args, runtime=runtime)
        token = found.data.get("token")
        if not look.is_live:
            if found.data.get("calm") is False and look.limits.keys() <= HOLES:
                look.limits["gc_running"] = REASONS["gc"][2] + (
                    ". A value may be that of another object")
            return found, set()
        if look.ended:                 # nobody can look again whether it was right
            return found, {-1}
        if not token:                  # it ended before anything could be kept
            return found, set() if look.limits else {-1}
        changed, mixed = await _changed(look, str(token), runtime)
        # a hole while objects were moving is one in the attempt, not in the process
        holes = look.limits.keys() & HOLES
        if not is_search and not holes:
            changed.discard(_HEAP)
        badness = _badness(changed), len(holes), len(mixed)
        if best is None or badness < best[0]:
            best = badness, found, changed, mixed, dict(look.limits)
        # A program frees memory and ends threads all the time, and the next look does not meet
        # that any more. If it does, or a value never stands still, then it is so.
        if not changed and (is_search or not (holes and turn == 0 or mixed and turn + 1 < _CALMER)):
            break
        took = time.monotonic() - started
        if turn + 1 < tries and ("connection_lost" in look.limits or look.left < 3 * took + 1):
            break
    assert best is not None
    _, found, changed, mixed, look.limits = best
    if _HEAP in changed and not is_search:
        look.limits[MOVING] = ("objects were moved during each try, which may be why something "
                               f"could not be read: {HOLD_STILL}")
    _tell_mixed(look, found, mixed)
    return found, changed if is_search else changed - {_HEAP}


def _badness(changed: set[int]) -> int:
    return 1 << 30 if -1 in changed else len(changed) + (1 << 20 if _HEAP in changed else 0)


def _tell_mixed(look: Look, found: Answer, mixed: set[int]) -> None:
    """Notes it in the rows; -1 is what belongs to all of them, or to ``data.object``."""
    rows = [row for i, row in enumerate(found.rows) if i in mixed or -1 in mixed]
    about = found.data.get("object")
    if -1 in mixed and isinstance(about, dict):
        rows = [about]
    for row in rows:
        row["note"] = f"{row['note']}; {_MIXED}" if row.get("note") else _MIXED
    if rows:
        look.warnings.append(f"{len(rows)} value(s) may be a mix of two moments: their note says "
                             "so. A dump, or a suspended process, has them as they are at one")


async def _changed(look: Look, token: str, runtime: int) -> tuple[set[int], set[int]]:
    """The rows of the answer with this token that are not the same any more, and
    ``_HEAP`` if any object at all may have moved. Then those that may be of two moments."""
    limits = dict(look.limits)         # what is refused now is no gap in the answer
    try:
        for _ in range(4):
            look.limits = {}
            data = (await look.ask(_STILL, {"token": token}, runtime=runtime)).data
            if look.limits.keys() - {*HOLES, UNSUPPORTED} or not data.get("known"):    # not looked at to the end
                return {-1}, set()
            if data.get("calm"):
                return ({int(row) for row in data.get("changed") or ()}
                        | ({_HEAP} if data.get("moved") else set()),
                        {int(row) for row in data.get("mixed") or ()})
            await asyncio.sleep(0.005)      # a garbage collection is moving things right now
        return {-1}, set()
    finally:
        look.limits = limits


def _settled(look: Look, rows: list[dict[str, Any]], changed: set[int],
             what: str = "value(s)") -> list[dict[str, Any]]:
    """The rows, without what did not hold."""
    if not changed:
        return rows
    look.limits[MOVING] = (f"{len(changed)} {what} with kind 'unstable' were replaced or moved "
                           f"during each try: {HOLD_STILL}")
    keep = ("index", "name", "property", "declared_by", "module", "module_base", "app_domain",
            "managed_id", "tid", "path")
    return [row if i not in changed else
            {**{key: row[key] for key in keep if key in row},
             "type": row.get("declared") or row.get("type"), "kind": _UNSTABLE, "value": None}
            for i, row in enumerate(rows)]


# ------------------------------------------------------------ what it is ----

def _window(look: Look, page: Page) -> int:
    """How many rows to fetch of a long list: some more than the page has, so that the next
    pages belong to the same look."""
    return min(MAX_ROWS, max(64, 4 * look.rows_per_page(page)))


def _windowed(look: Look, seen: Seen, page: Page, total: int) -> Seen:
    seen.first, seen.total = page.offset, total
    if seen.rows and look.limits.get("row_cap") == REASONS["cut"][1]:
        del look.limits["row_cap"]          # they are some of the rows, and the next page has more
    return seen


def _tell_held(look: Look, rows: list[dict[str, Any]]) -> None:
    """Names the windows that have the texts which these rows cannot have."""
    controls = [row["control"] for row in rows if isinstance(row.get("control"), dict)]
    held = [str(row["hwnd"]) for row in (*controls, *_parts(rows))
            if row.get("kind") == "in_window" and row.get("hwnd")]
    if not held:
        return
    look.warnings.append(_HELD.format(", ".join(dict.fromkeys(held[:4]))))
    if look.is_live:
        view = sibling_view(look.ctx, look.view, "user") or look.view
        look.steps.update({verb: _step("desktop_manage", verb, hwnd=held[0], name=view)
                           for verb in ("capture", "window_tree")})


def _parts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows and those inside of them."""
    out = []
    for row in rows:
        out.append(row)
        for key in ("fields", "items"):
            out.extend(part for part in row.get(key) or () if isinstance(part, dict))
    return out


def _refuse(look: Look, found: Answer, changed: set[int]) -> Seen:
    """There is no value. If that is certain it is an error; if something was
    missing or on the move, it is only not known."""
    refusal = found.data.get("refusal")
    refusal = refusal if isinstance(refusal, dict) else {}
    error = own_words(refusal.get("error") or "")
    if changed and not look.ended:
        look.limits[MOVING] = f"what it was read from changed during each try: {HOLD_STILL}"
    if look.limits or not error:
        if not look.limits:
            look.limits["inconsistent_data"] = "the helper gave no reason"
        return Seen([], found.runtime, learned=False,
                    lacks=f"{error}. That may be so only because of what is missing" if error
                    else "nothing could be told for sure")
    refused = Refused(look.action, str(refusal.get("kind") or "read_failed"), error,
                      own_words(refusal.get("hint") or ""))
    there = refusal.get("there")
    refused.body = _j({**json.loads(refused.body), "consistency": found.session.source,
                       **{key: value for key, value in (there or {}).items()
                          if value not in (None, [], "")}})
    raise refused


# --------------------------------------------------------- the arguments ----

def _name(look: Look, name: Any, example: str) -> str:
    if not isinstance(name, str) or not 0 < len(name.strip()) <= MAX_PATH:
        raise Refused(look.action, "bad_arg", "type= is the full name of a type",
                      f"e.g. type='{example}'; heap_stat lists the types that have objects")
    return name.strip()


def _where(look: Look, where: Any) -> dict[str, Any]:
    if isinstance(where, str):
        try:
            where = json.loads(where or "{}")
        except ValueError:
            where = [where]
    if where is None:
        return {}
    if not isinstance(where, dict) or not all(
            isinstance(key, str) and key.strip()
            and (value is None or isinstance(value, (str, int, float, bool)))
            for key, value in where.items()):
        raise Refused(look.action, "bad_arg", "where= is an object of field: value, and a value "
                      "is a text, a number, true, false or null",
                      "e.g. where={'Name': 'anna', 'Corner.X': 3}")
    # JSON has no way to write these three, so they are texts, as in the answers
    return {key: _ODD.get(repr(value), value) if isinstance(value, float) else value
            for key, value in where.items()}


def _chars(look: Look, max_chars: Any) -> int:
    if type(max_chars) is not int or not 0 <= max_chars <= MAX_CHARS:
        raise Refused(look.action, "bad_arg", f"max_chars is a whole number up to {MAX_CHARS}")
    return max_chars or 1024


def _object_address(look: Look, address: Any) -> str:
    try:
        va = _addr(address.strip().removeprefix("@") if isinstance(address, str) else address)
    except (ValueError, TypeError) as exc:
        raise Refused(look.action, "bad_arg", str(exc)) from None
    if not 0 < va < 1 << 64:
        raise Refused(look.action, "bad_arg", "address= is the address of an object",
                      "find_objects and read_path give addresses")
    return hex(va)
