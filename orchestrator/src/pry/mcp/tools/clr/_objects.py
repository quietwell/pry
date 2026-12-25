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

from .._runtime.addrs import _addr
from .._runtime.driver_gate import sibling_view
from .._runtime.response import _j
from ..mem.heap_open import Refused
from ._common import MAX_READ, Answer, Look, Page, _step

MAX_CHARS = 1 << 16        # of one text, and what the helper itself stops at
MAX_ROWS = 1000            # objects or items per call
MAX_PATH = 4096
_TRIES = 8                 # for a moment without a garbage collection in it
_STILL = "objects_still"   # the op that reads everything again
_MOVING = "moving_objects"
_HEAP = -2                 # among the rows that changed: objects moved, maybe none of these

_AFTER_MOVE = ("the garbage collector moves objects, so an address is good only for now: "
               "read_path from a static field finds the object again")


# ------------------------------------------------------------- the verbs ----

async def find_objects(look: Look, page: Page, *, runtime: int, type: str,
                       where: Any = None, derived: bool = False) -> str:
    """The objects of a type, or those of them with certain field values."""
    name, first, count = _name(look, type, "MyApp.Order"), *_window(look, page)
    conditions = _where(look, where)
    args = {"type": name, "where": conditions, "derived": bool(derived),
            "first": first, "count": count}
    found, changed = await _steady(look, "find_objects", args, runtime, tries=2)
    data = found.data
    again = {"type": name, **({"where": conditions} if conditions else {}),
             **({"derived": True} if derived else {})}
    if data.get("refusal"):
        return _refuse(look, page, found, changed - {_HEAP}, again)
    rows = found.rows if -1 not in changed else []
    gone = sum(i in changed for i in range(len(found.rows)))
    rows = [row for i, row in enumerate(rows) if i not in changed]
    if _HEAP in changed or -1 in changed:
        look.limits[_MOVING] = ("the garbage collector moved objects during the search, so some "
                                f"may be missing or counted twice: {_HOW_TO_HOLD}")
    elif gone:
        look.limits[_MOVING] = f"{gone} object(s) changed meanwhile and are left out: call again"
    matches = data.get("matches")
    if look.is_live and rows:
        look.warnings.append(_AFTER_MOVE)
    undecided = data.get("undecided") or 0
    if data.get("in_windows"):
        look.limits["text_in_windows"] = (
            f"the text of {data['in_windows']} control(s) is held by Windows and cannot be "
            "compared: leave Text out of where= and look at control.hwnd of the rows")
    if undecided and not data.get("in_windows"):
        look.limits.setdefault("unreadable_memory", f"{undecided} object(s) could not be "
                               "compared with where=")
    if matches == 0 and not look.limits:
        if data.get("of_type"):
            look.warnings.append(f"{data['of_type']} object(s) are of this type, but none fits where=")
        else:
            similar = data.get("similar") or []
            look.warnings.append(
                f"no object is of the type {name!r}; the name has to be complete, with the "
                "namespace, and derived=true finds those of derived types too"
                + (f". There are objects of: {', '.join(similar)}" if similar else ""))
    totals = {"matches": matches, "of_type": data.get("of_type"),
              "searched": data.get("objects")}
    return _answer(look, page, rows, found, args=again, total=matches, first=first,
                   learned=bool(rows or data.get("objects")), totals=totals,
                   lacks="values are missing from the previews, but no object is"
                   if data.get("whole") and look.limits.keys() == {"unreadable_memory"}
                   and not undecided else "objects may be missing")


async def object_info(look: Look, page: Page, *, runtime: int, address: Any,
                      type: str = "", max_chars: int = 0) -> str:
    """The verb ``object``: every field of one object, or the items of an array."""
    first, count = _window(look, page)
    va = _object_address(look, address)
    args = {"address": va, "first": first, "count": count, "type": type.strip(),
            "max_chars": _chars(look, max_chars)}
    again = {"address": va, **({"type": type.strip()} if type.strip() else {})}
    found, changed = await _steady(look, "object", args, runtime)
    about = found.data.get("object")
    if found.data.get("refusal") or not isinstance(about, dict) or -1 in changed:
        return _refuse(look, page, found, changed, again)
    rows = _settled(look, found.rows, changed)
    if look.is_live:
        look.warnings.append(f"{_AFTER_MOVE}. The object here now is a {about.get('type')}"
                             + ("" if type.strip() else "; pass type= to have a later call check "
                                "that it still is"))
    is_array = about.get("kind") == "array"
    return _answer(look, page, rows, found, args=again, extras={"object": about},
                   total=found.data.get("total") if is_array else None, first=first,
                   lacks="fields may be missing or have kind 'unreadable'")


async def statics(look: Look, page: Page, *, runtime: int, type: str,
                  max_chars: int = 0) -> str:
    """The static fields of a type with their values."""
    name = _name(look, type, "MyApp.Settings")
    args = {"type": name, "max_chars": _chars(look, max_chars)}
    found, changed = await _steady(look, "statics", args, runtime)
    if found.data.get("refusal") or -1 in changed:
        return _refuse(look, page, found, changed, {"type": name})
    rows = _settled(look, found.rows, changed)
    if not rows and not look.limits:
        look.warnings.append(f"{name} has no static fields. Constants are none: the compiler "
                             "puts them where they are used")
    return _answer(look, page, rows, found, args={"type": name}, learned=bool(rows) or not look.limits,
                   lacks="fields may be missing or have kind 'unreadable'")


async def read_path(look: Look, page: Page, *, runtime: int, value: str, type: str = "",
                    max_chars: int = 0, from_char: int = 0) -> str:
    """The value at the end of a path; the whole way is gone anew each time."""
    if not isinstance(value, str) or not 0 < len(value.strip()) <= MAX_PATH:
        raise Refused(look.action, "bad_arg", f"value= is a path of 1 to {MAX_PATH} characters",
                      "e.g. value='MyApp.App.MainWindow._items[3].Name' or value='@0x1a2b30.Name'")
    if from_char < 0:
        raise Refused(look.action, "bad_arg", "from_char is 0 or more")
    first, count = _window(look, page)
    path = value.strip()
    args = {"value": path, "type": type.strip(), "first": first, "count": count,
            "max_chars": _chars(look, max_chars), "from_char": from_char}
    again = {"value": path, **({"type": type.strip()} if type.strip() else {})}
    found, changed = await _steady(look, "read_path", args, runtime)
    if found.data.get("refusal") or -1 in changed:
        return _refuse(look, page, found, changed, again)
    rows = _settled(look, found.rows, changed)
    data = found.data
    look.warnings.extend(str(note) for note in data.get("notes") or ())
    if rows and rows[0].get("kind") == "in_window":
        look.limits["text_in_windows"] = "the program does not have the text that was asked for"
    if look.is_live and path.startswith("@"):
        look.warnings.append("an address from an earlier answer may belong to another object by "
                             "now: " + _AFTER_MOVE)
    return _answer(look, page, rows, found, args=again, extras={"way": data.get("way") or []},
                   total=data.get("total"), first=first,
                   lacks="the text is not known" if look.limits.keys() == {"text_in_windows"}
                   else "the value or parts of it could not be read")


VERBS = {"find_objects": find_objects, "object": object_info, "statics": statics,
         "read_path": read_path}


# ------------------------------------------------- an answer that holds ----

async def _steady(look: Look, op: str, args: dict[str, Any], runtime: int,
                  tries: int = _TRIES) -> tuple[Answer, set[int]]:
    """The answer to ``op``, and the rows that cannot be relied on; -1 stands for
    all of them. An answer about a process is asked for again until what it was
    read from is the same afterwards, as long as there is time."""
    limits, best = dict(look.limits), None
    for turn in range(tries):
        started = time.monotonic()
        look.limits = dict(limits)
        found = await look.ask(op, args, runtime=runtime)
        token = found.data.get("token")
        if not look.is_live:
            if found.data.get("calm") is False and not look.limits.keys() - {"unreadable_memory"}:
                look.limits[_MOVING] = (
                    "the dump was taken while the garbage collector was moving objects, so a value "
                    "may be that of another object: take another dump")
            return found, set()
        if look.ended:                # nobody can look again whether it was right
            return found, {-1}
        if not token:                  # it ended before anything could be kept
            return found, set() if look.limits else {-1}
        changed = await _changed(look, str(token), runtime)
        # a hole while objects were moving is one in the attempt, not in the process
        if op != "find_objects" and "unreadable_memory" not in look.limits:
            changed.discard(_HEAP)
        if not changed:
            return found, changed
        if best is None or _badness(changed) < _badness(best[1]):
            best = found, changed, dict(look.limits)
        took = time.monotonic() - started
        if turn + 1 < tries and ("connection_lost" in look.limits or look.left < 3 * took + 1):
            break
    assert best is not None
    look.limits = best[2]
    if _HEAP in best[1] and op != "find_objects" and "unreadable_memory" in look.limits:
        look.limits[_MOVING] = ("objects were moved during each try, which may be why something "
                                f"could not be read: {_HOW_TO_HOLD}")
    return best[0], best[1] if op == "find_objects" else best[1] - {_HEAP}


def _badness(changed: set[int]) -> int:
    return 1 << 30 if -1 in changed else len(changed) + (1 << 20 if _HEAP in changed else 0)


async def _changed(look: Look, token: str, runtime: int) -> set[int]:
    """The rows of the answer with this token that are not the same any more, and
    ``_HEAP`` if any object at all may have moved."""
    limits = dict(look.limits)         # what is refused now is no gap in the answer
    try:
        for _ in range(4):
            look.limits = {}
            data = (await look.ask(_STILL, {"token": token}, runtime=runtime)).data
            if look.limits.keys() - {"unreadable_memory"}:       # not looked at to the end
                return {-1}
            if not data.get("known"):
                return {-1}
            if data.get("calm"):
                return ({int(row) for row in data.get("changed") or ()}
                        | ({_HEAP} if data.get("moved") else set()))
            await asyncio.sleep(0.005)      # a garbage collection is moving things right now
        return {-1}
    finally:
        look.limits = limits


def _settled(look: Look, rows: list[dict[str, Any]], changed: set[int]) -> list[dict[str, Any]]:
    """The rows, without the values that did not hold."""
    if not changed:
        return rows
    look.limits[_MOVING] = (f"{len(changed)} value(s) with kind 'unstable' were replaced or "
                            f"moved during each try: {_HOW_TO_HOLD}")
    keep = ("index", "name", "property", "declared_by", "module", "app_domain", "thread", "path")
    return [row if i not in changed else
            {**{key: row[key] for key in keep if key in row},
             "type": row.get("declared") or row.get("type"), "kind": "unstable", "value": None}
            for i, row in enumerate(rows)]


_HOW_TO_HOLD = ("call again, or stop the process for the moment with process_manage("
                "action='suspend') (if it is stopped already, in the middle of a garbage "
                "collection, let it run and stop it again), or inspect a dump")


# ---------------------------------------------------------- the envelope ----

def _answer(look: Look, page: Page, rows: list[dict[str, Any]], found: Answer, *,
            args: dict[str, Any], lacks: str, total: int | None = None, first: int = 0,
            learned: bool | None = None, totals: dict[str, Any] | None = None,
            extras: dict[str, Any] | None = None) -> str:
    """The envelope of ``look`` with what is special here. ``total``: the helper has
    sent only the rows from ``first`` on, out of so many."""
    if total is not None:
        if page.filter and total > len(rows):
            look.warnings.append(f"filter= was applied to these {len(rows)} rows only, not to "
                                 f"all {total}")
        page = Page(limit=max(1, len(rows)), offset=0, fields=page.fields, filter=page.filter,
                    summary=page.summary)
    controls = [row["control"] for row in (*rows, *((extras or {}).get("object"),))
                if isinstance(row, dict) and isinstance(row.get("control"), dict)]
    held = [str(row["hwnd"]) for row in (*controls, *_parts(rows))
            if row.get("kind") == "in_window" and row.get("hwnd")]
    if held:
        look.warnings.append(
            "the text of a WinForms control that has a window is held by Windows, not by the "
            "program: it is NOT known here, and null does not say that it is empty "
            f"({', '.join(held[:4])}). "
            "desktop_manage shows the window: capture what is on the screen; window_tree the "
            "title that Windows keeps, which for an edit box can be older than what was typed; "
            "window_props its properties, which are not the text")
    follow_up = {}
    if look.limits.keys() - {"text_in_windows"}:
        follow_up = _by_dump(look, found, args)
    if held and look.is_live:
        view = sibling_view(look.ctx, look.view, "user") or look.view
        follow_up.update({verb: _step("desktop_manage", verb, hwnd=held[0], name=view)
                          for verb in ("capture", "window_tree", "window_props")})
    env = json.loads(look.answer(rows, page, learned=learned, session=found.session,
                                 runtime=found.runtime, totals=totals, lacks=lacks,
                                 follow_up=follow_up or None))
    if look.is_live:
        env["data"]["stable"] = _MOVING not in look.limits
    env["data"].update(extras or {})
    if total is not None:
        end = first + len(rows)
        env["summary"].update(item_total=total, truncated=end < total)
        env["summary"].pop("next_cursor", None)
        if end < total:
            env["summary"]["next_cursor"] = f"offset:{end}"
    return _j(env)


def _parts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows and those inside of them."""
    out = []
    for row in rows:
        out.append(row)
        for key in ("fields", "items"):
            out.extend(part for part in row.get(key) or () if isinstance(part, dict))
    return out


def _refuse(look: Look, page: Page, found: Answer, changed: set[int],
            args: dict[str, Any]) -> str:
    """There is no value. If that is certain it is an error; if something was
    missing or on the move, it is only not known."""
    refusal = found.data.get("refusal")
    refusal = refusal if isinstance(refusal, dict) else {}
    error = str(refusal.get("error") or "")
    if changed:
        look.limits[_MOVING] = f"what it was read from changed during each try: {_HOW_TO_HOLD}"
    if look.limits or not error:
        if not look.limits:
            look.limits["unreadable_memory"] = "the helper gave no reason"
        return _answer(look, page, [], found, args=args, learned=False,
                       lacks=f"{error}. That may be so only because of what is missing" if error
                       else "nothing could be told for sure")
    refused = Refused(look.action, str(refusal.get("kind") or "read_failed"), error,
                      str(refusal.get("hint") or ""))
    there = refusal.get("there")
    refused.body = _j({**json.loads(refused.body), "consistency": found.session.source,
                       **{key: value for key, value in (there or {}).items()
                          if value not in (None, [], "")}})
    raise refused


def _by_dump(look: Look, found: Answer, args: dict[str, Any]) -> dict[str, Any]:
    """The calls that get an exact answer. Not for a path that starts at an address,
    which means nothing in a later dump."""
    steps = look.by_dump(found.runtime)
    if not steps or "address" in args or str(args.get("value") or "").startswith("@"):
        return {}
    steps[look.action]["args"].update(args)
    return steps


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
    return where


def _window(look: Look, page: Page) -> tuple[int, int]:
    """Which rows the helper is to send, when it sends only some."""
    limit = page.limit if page.limit > 0 else 64
    cap = look.ctx.cfg.mcp_max_items()
    return max(0, page.offset), min(limit, cap if cap > 0 else MAX_ROWS, MAX_ROWS)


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


# ------------------------------------------- for the registry of the tool ----

_WHERE = "pid | path | sha256"
_KINDS = ("kind says what the value is; null is a real null. Four kinds mean that it is NOT "
          "known: unreadable (note says why), unstable (it moved or changed during each try), "
          "uninitialized (the program has not used the type yet), in_window (Windows holds the "
          "text of the control). A whole number beyond 2^53 is hex text")

HELP: dict[str, dict] = {
    "find_objects": {
        "one_liner": "the objects of one type (type=, the full name as heap_stat shows it), with "
                     "address, size and the first fields. where={'Name': 'anna', 'Corner.X': 3} "
                     "keeps those whose fields have these values; a key may be a path. "
                     "derived=true takes in derived types. Objects that nothing uses any more "
                     "are found too until the garbage collector runs. summary.matches is the "
                     "number of all. Each page is a new search. In a live process the addresses "
                     "are good only until the next garbage collection",
        "key_args": _WHERE + ", type, where, derived, limit, offset, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='find_objects', pid=4321, type='MyApp.Order', "
                   "where={'State': 'Open'}, limit=20)"},
    "object": {
        "one_liner": "one object by address: data.object says what it is, the rows are all of its "
                     "fields with type and value, those of base classes with declared_by, or the "
                     "items of an array (limit, offset); a delegate has the method it calls. "
                     + _KINDS + ". An address from an "
                     "earlier call may belong to another object by now: pass type= to have that "
                     "checked. A text is cut at max_chars (1024; truncated=true, length is that "
                     "of all of it)",
        "key_args": _WHERE + ", address, type, max_chars, limit, offset, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='object', pid=4321, address='0x1f2a3b4c5d0', "
                   "type='MyApp.Order')"},
    "statics": {
        "one_liner": "the static fields of a type with their values. A nested type is Outer+Inner "
                     "or Outer.Inner, a generic one takes its arguments: "
                     "MyApp.Cache<System.Int32>. dll!Type picks one of several modules or "
                     "application domains. A [ThreadStatic] field has a row for each thread that "
                     "uses it (thread is the managed id). " + _KINDS,
        "key_args": _WHERE + ", type, max_chars, filter, limit, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='statics', pid=4321, type='MyApp.Settings')"},
    "read_path": {
        "one_liner": "follow fields from a static field, value='MyApp.App.MainWindow._items[3]"
                     ".Name', or from an object, value='@0x1f2a3b4c5d0._name'. [3] is an item of "
                     "an array, List<T> or Collection<T>, [1,2] of one with more dimensions, "
                     "['key'] or [5] an entry of a Dictionary, [*] lists all of them; .base goes "
                     "to the base class, for a field that a derived class hides; ['odd.name'] is a "
                     "field with characters that a path uses itself. The way is gone anew on each "
                     "call, so this survives the garbage collector. No code of the program runs: "
                     "a property is read only if the compiler made a field for it, and the answer "
                     "says so. When a step fails the error names it and data.fields what is there. "
                     "The rest of a long text: from_char=. kind is that of action 'object'; "
                     "unreadable, unstable, uninitialized and in_window mean NOT known",
        "key_args": _WHERE + ", value, type, max_chars, from_char, limit, offset, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='read_path', pid=4321, "
                   "value='MyApp.App.MainWindow._viewModel.Items[3].Name')"},
}

PARAMS: dict[str, str] = {
    "type": "full name of a .NET type; with object and read_path='@0x...': what the object at "
            "the address has to be",
    "where": "find_objects: {field or path: value}; all of them have to fit",
    "derived": "find_objects: also objects of derived types",
    "value": "read_path: Type.field.field[3]['key'], or @0xADDRESS.field",
    "max_chars": f"characters shown of each text (default 1024, at most {MAX_CHARS})",
    "from_char": "read_path: show the text from this character on",
}
