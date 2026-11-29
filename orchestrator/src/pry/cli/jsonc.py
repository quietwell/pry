"""Comment-preserving edits to JSON / JSONC config files.

MCP client configs are user-owned files: opencode and Kilo keep theirs as
``.jsonc`` with comments, and everyone has their own formatting. Loading
them with ``json`` and dumping them back would drop comments and reflow
the whole file, so this module parses the text into spans and splices
only the one member it changes.

Supported input: JSON plus ``//`` and ``/* */`` comments and trailing
commas (what opencode/Kilo accept). Every edit is checked by re-parsing
the result and comparing it with the expected value; a mismatch raises
instead of writing a file we don't understand.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

BOM = "﻿"


class JsoncError(ValueError):
    """The text is not JSON/JSONC this module can edit safely."""


@dataclass
class Node:
    start: int
    end: int                      # exclusive
    kind: str                     # object | array | scalar
    value: Any = None             # python value for scalars
    members: list["Member"] = field(default_factory=list)
    items: list["Node"] = field(default_factory=list)

    def to_py(self) -> Any:
        if self.kind == "object":
            return {m.key: m.value.to_py() for m in self.members}
        if self.kind == "array":
            return [n.to_py() for n in self.items]
        return self.value


@dataclass
class Member:
    key: str
    key_start: int
    value: Node


_SCALAR_END = re.compile(r"[\s,\]}/]")


class _Parser:
    def __init__(self, text: str) -> None:
        self.t = text
        self.i = 0
        self.has_comments = False

    def fail(self, msg: str) -> JsoncError:
        line = self.t.count("\n", 0, self.i) + 1
        return JsoncError(f"{msg} at line {line}")

    def ws(self) -> None:
        t, n = self.t, len(self.t)
        while self.i < n:
            c = t[self.i]
            if c in " \t\r\n":
                self.i += 1
            elif t.startswith("//", self.i):
                self.has_comments = True
                j = t.find("\n", self.i)
                self.i = n if j < 0 else j + 1
            elif t.startswith("/*", self.i):
                self.has_comments = True
                j = t.find("*/", self.i + 2)
                if j < 0:
                    raise self.fail("unterminated comment")
                self.i = j + 2
            else:
                return

    def string(self) -> tuple[str, int]:
        start = self.i
        self.i += 1
        t, n = self.t, len(self.t)
        while self.i < n:
            c = t[self.i]
            if c == "\\":
                self.i += 2
            elif c == '"':
                self.i += 1
                try:
                    return json.loads(t[start:self.i]), start
                except json.JSONDecodeError as exc:
                    raise self.fail(f"bad string ({exc.msg})") from None
            elif c == "\n":
                raise self.fail("newline in string")
            else:
                self.i += 1
        raise self.fail("unterminated string")

    def value(self) -> Node:
        self.ws()
        if self.i >= len(self.t):
            raise self.fail("unexpected end of input")
        c = self.t[self.i]
        if c == "{":
            return self.obj()
        if c == "[":
            return self.arr()
        if c == '"':
            s, start = self.string()
            return Node(start, self.i, "scalar", s)
        m = _SCALAR_END.search(self.t, self.i)
        end = m.start() if m else len(self.t)
        raw = self.t[self.i:end]
        try:
            val = json.loads(raw)
        except json.JSONDecodeError:
            raise self.fail(f"unexpected token {raw[:20]!r}") from None
        node = Node(self.i, end, "scalar", val)
        self.i = end
        return node

    def obj(self) -> Node:
        node = Node(self.i, -1, "object")
        self.i += 1
        while True:
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == "}":
                self.i += 1
                node.end = self.i
                return node
            if self.i >= len(self.t) or self.t[self.i] != '"':
                raise self.fail("expected a key")
            key, key_start = self.string()
            self.ws()
            if self.i >= len(self.t) or self.t[self.i] != ":":
                raise self.fail("expected ':'")
            self.i += 1
            node.members.append(Member(key, key_start, self.value()))
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ",":
                self.i += 1
            elif self.i < len(self.t) and self.t[self.i] == "}":
                continue
            else:
                raise self.fail("expected ',' or '}'")

    def arr(self) -> Node:
        node = Node(self.i, -1, "array")
        self.i += 1
        while True:
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == "]":
                self.i += 1
                node.end = self.i
                return node
            node.items.append(self.value())
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ",":
                self.i += 1
            elif self.i < len(self.t) and self.t[self.i] == "]":
                continue
            else:
                raise self.fail("expected ',' or ']'")


def parse(text: str) -> Node:
    """Parse JSON/JSONC text (a leading BOM is allowed) into a span tree."""
    p = _Parser(text[1:] if text.startswith(BOM) else text)
    root = p.value()
    p.ws()
    if p.i != len(p.t):
        raise p.fail("trailing content")
    if root.kind != "object":
        raise JsoncError("config root is not an object")
    if text.startswith(BOM):
        _shift(root, 1)
    return root


def loads(text: str) -> Any:
    return parse(text).to_py() if text.strip() else {}


def _shift(node: Node, by: int) -> None:
    node.start += by
    node.end += by
    for m in node.members:
        m.key_start += by
        _shift(m.value, by)
    for n in node.items:
        _shift(n, by)


# --------------------------------------------------------------------- edits


def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _line_indent(text: str, pos: int) -> str:
    line_start = text.rfind("\n", 0, pos) + 1
    m = re.match(r"[ \t]*", text[line_start:])
    return m.group(0) if m else ""


def _indent_unit(text: str) -> str:
    m = re.search(r"\n([ \t]+)\S", text)
    return m.group(1) if m else "  "


def _dump(value: Any, unit: str, base: str, nl: str) -> str:
    out = json.dumps(value, indent=unit, ensure_ascii=False)
    return out.replace("\n", nl + base)


def _find(node: Node, key: str) -> Member | None:
    for m in node.members:
        if m.key == key:
            return m
    return None


def _insert_member(text: str, obj: Node, key: str, value: Any) -> str:
    nl, unit = _newline(text), _indent_unit(text)
    if obj.members:
        member_indent = _line_indent(text, obj.members[0].key_start)
        if member_indent == _line_indent(text, obj.start):
            member_indent += unit      # members on the brace's own line
        last = obj.members[-1].value
        p = _Parser(text)
        p.i = last.end
        p.ws()
        trailing_comma = p.i < len(text) and text[p.i] == ","
        piece = f'"{key}": ' + _dump(value, unit, member_indent, nl)
        if trailing_comma:
            at = p.i + 1
            return text[:at] + nl + member_indent + piece + "," + text[at:]
        at = last.end
        return text[:at] + "," + nl + member_indent + piece + text[at:]
    outer = _line_indent(text, obj.start)
    inner = outer + unit
    piece = f'"{key}": ' + _dump(value, unit, inner, nl)
    return (text[:obj.start + 1] + nl + inner + piece + nl + outer
            + text[obj.end - 1:])


def _remove_member(text: str, obj: Node, key: str) -> str:
    idx = next(i for i, m in enumerate(obj.members) if m.key == key)
    m = obj.members[idx]
    if len(obj.members) == 1:
        return text[:obj.start + 1] + text[obj.end - 1:]
    if idx > 0:
        prev_end = obj.members[idx - 1].value.end
        return text[:prev_end] + text[m.value.end:]
    nxt = obj.members[1].key_start
    return text[:m.key_start] + text[nxt:]


def set_member(text: str, path: tuple[str, ...], key: str, value: Any) -> str:
    """Return ``text`` with ``root[path...][key] = value``.

    Containers along ``path`` are created when missing. An existing
    ``key`` has its value replaced in place; everything else in the file
    (comments, order, formatting) is left as it was."""
    if not text.strip():
        text = "{}\n"
    before = loads(text)
    expected = json.loads(json.dumps(before))
    cur = expected
    for part in path:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            if nxt is not None:
                raise JsoncError(f"'{part}' exists but is not an object")
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[key] = value

    obj = parse(text)
    for i, part in enumerate(path):
        found = _find(obj, part)
        if found is None:
            # build the missing chain path[i:] -> key in one insert
            chain: Any = {key: value}
            for p in reversed(path[i + 1:]):
                chain = {p: chain}
            text = _insert_member(text, obj, part, chain)
            return _checked(text, expected)
        obj = found.value
    existing = _find(obj, key)
    if existing is None:
        text = _insert_member(text, obj, key, value)
    else:
        nl, unit = _newline(text), _indent_unit(text)
        base = _line_indent(text, existing.key_start)
        text = (text[:existing.value.start] + _dump(value, unit, base, nl)
                + text[existing.value.end:])
    return _checked(text, expected)


def remove_member(text: str, path: tuple[str, ...], key: str) -> str:
    """Return ``text`` without ``root[path...][key]`` (unchanged if absent)."""
    if not text.strip():
        return text
    expected = loads(text)
    cur: Any = expected
    for part in path:
        cur = cur.get(part) if isinstance(cur, dict) else None
    if not isinstance(cur, dict) or key not in cur:
        return text
    del cur[key]
    obj = parse(text)
    for part in path:
        found = _find(obj, part)
        assert found is not None
        obj = found.value
    return _checked(_remove_member(text, obj, key), expected)


def get_member(text: str, path: tuple[str, ...], key: str) -> Any:
    cur: Any = loads(text) if text.strip() else {}
    for part in (*path, key):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def has_comments(text: str) -> bool:
    p = _Parser(text[1:] if text.startswith(BOM) else text)
    p.value()
    p.ws()
    return p.has_comments


def _checked(text: str, expected: Any) -> str:
    try:
        got = loads(text)
    except JsoncError as exc:
        raise JsoncError(f"internal edit produced invalid JSON: {exc}") from None
    if got != expected:
        raise JsoncError("internal edit produced an unexpected result; "
                         "file left unchanged")
    return text
