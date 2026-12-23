"""Which params of a ``<domain>_manage`` tool each verb actually reads.

A tool has one flat param list shared by all its verbs, so a param that
exists but is not used by the called verb passes schema validation and is
silently dropped (``file_manage(action='list_dir', remote_path=…)`` listed
the drive root). This module finds those so the response can say so.

The source files are snapshotted when the server is built. On the first
call of a verb that carries a non-default param, the function is parsed and
its body walked with ``action`` fixed to that verb, collecting the params
that path reads.

The walk is built to over-report use, because a false warning is worse than
a missed one: an undecidable condition takes both branches, a param handed
to any callee counts, and only conditions that depend on ``action`` prune
anything. A function it cannot follow (no source, ``locals()``) yields
``None`` — no warning.

Two things deliberately do not count as use:

* the ``args={...}`` dict passed to ``_guard`` / ``_ev_with`` for logging,
  except the keys the response path reads back;
* a local merely *derived* from a param (``base_i`` from ``base``) until
  something reads that local on the verb's path.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import logging
import re
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

_PKG = __name__.rsplit(".", 2)[0]           # pry.mcp.tools
_MCP = _PKG.rsplit(".", 1)[0]               # pry.mcp

# Passthrough tools: unknown verbs and args go to the analysis backend.
EXEMPT_TOOLS = frozenset({"ida_manage", "ghidra_manage"})
# verbosity: ignoring it changes how much is shown, never what is true.
NEVER_WARN = frozenset({"action", "verb", "name", "force", "cursor",
                        "verbosity"})

# Dispatchers a tool forwards its params to. A param handed on unchanged is
# judged inside the callee, not counted at the call.
# tool -> {callee as written at the call site: (module, attribute)}
DELEGATES: dict[str, dict[str, tuple[str, str]]] = {
    "memory_manage": {
        "_MEMORY_MANAGE_FN": (f"{_PKG}.mem", "_MEMORY_MANAGE_FN")},
    "desktop_manage": {
        "_DESKTOP_MANAGE_FN": (f"{_PKG}.screen", "_DESKTOP_MANAGE_FN")},
    "value_manage": {
        "_value_ops.dispatch": (f"{_MCP}.value_ops", "dispatch")},
    "bin_manage": {
        "_dispatch_bin": (f"{_PKG}.bin", "_dispatch_bin"),
        "bin_engine.dispatch": (f"{_PKG}.bin_engine", "dispatch"),
        "_rop_dispatch": (f"{_PKG}.bin_engine", "_rop_dispatch")},
}

# (tool, verb) -> params used in a way the walk cannot see.
EXTRA_USED: dict[tuple[str, str], frozenset[str]] = {}

# Calls whose logging-only args dict sits at this position.
_LOG_DICT_CALLS = {"_guard": 3, "_guard_pure": 3, "_ev_with": 3}
# Keys of that dict the response path reads (_opts_from_args / _emit).
_CONSUMED_KEYS = frozenset(
    {"verbosity", "include_int", "include_decoded", "max_bytes"})
# Calls that only reshape a value: using their result is what counts.
_PURE_CALLS = frozenset({
    "int", "str", "bool", "float", "bytes", "len", "list", "dict", "tuple",
    "set", "frozenset", "min", "max", "abs", "isinstance", "repr", "hex",
    "sorted", "_addr", "_addr_resolve",
})
_STR_METHODS = frozenset(
    {"strip", "lstrip", "rstrip", "lower", "upper", "split"})
_CONSTANT_NAME = re.compile(r"_*[A-Z][A-Z0-9_]*")
# Helpers that hand back the caller's raw arguments: ``.get("x")`` on their
# result reads ``x`` without naming the param (knowledge severity=).
_RAW_READERS = frozenset({"_raw_args"})
_RAW = "*raw"
_UNKNOWN: Any = object()
_USES_SHOWN = 14


# ---------------------------------------------------------------------------
# parsed functions
# ---------------------------------------------------------------------------

_TEXTS: dict[str, str] = {}
_SOURCES: dict[str, dict[tuple[str, int], ast.AST]] = {}


def _source_text(path: str) -> str:
    """Read once, at build time: a file edited under a running server must
    not be matched against the code already loaded."""
    text = _TEXTS.get(path)
    if text is None:
        text = _TEXTS[path] = Path(path).read_text(encoding="utf-8")
    return text


def _function_index(path: str) -> dict[tuple[str, int], ast.AST]:
    """``(name, first line) -> node`` for every function in ``path``. A
    decorated function's code object starts at its first decorator."""
    index = _SOURCES.get(path)
    if index is None:
        index = {}
        tree = ast.parse(_source_text(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for n in (node, *node.decorator_list):
                    index[(node.name, n.lineno)] = node
        _SOURCES[path] = index
    return index


class _Function:
    """One parsed function plus the static facts the walk needs."""

    def __init__(self, fn: Any):
        fn = inspect.unwrap(fn)
        code = fn.__code__
        self.node = _function_index(code.co_filename)[
            (code.co_name, code.co_firstlineno)]
        a = self.node.args
        self.positional = [x.arg for x in (*a.posonlyargs, *a.args)]
        self.params = frozenset(
            self.positional + [x.arg for x in a.kwonlyargs])
        self.module_globals = fn.__globals__
        self.package = str(fn.__globals__.get("__package__") or "")
        self.cells: dict[str, Any] = {}
        for name, cell in zip(code.co_freevars, fn.__closure__ or ()):
            try:
                self.cells[name] = cell.cell_contents
            except ValueError:  # not bound yet
                pass
        self.loads: set[str] = set()
        self.stored: set[str] = set()      # params and anything assigned
        self.log_names: set[str] = set()
        self.imports: dict[str, str] = {}
        self.opaque = False
        for n in ast.walk(self.node):
            if isinstance(n, ast.Name):
                (self.loads if isinstance(n.ctx, ast.Load)
                 else self.stored).add(n.id)
            elif isinstance(n, ast.arg):
                self.stored.add(n.arg)
            elif isinstance(n, ast.ImportFrom):
                self._note_import(n)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
                if n.func.id in ("locals", "vars") and not n.args:
                    self.opaque = True
                at = _LOG_DICT_CALLS.get(n.func.id)
                if (at is not None and len(n.args) > at
                        and isinstance(n.args[at], ast.Name)):
                    self.log_names.add(n.args[at].id)
        self.local = frozenset(self.stored - self.params)

    def _note_import(self, n: ast.ImportFrom) -> None:
        base = self.package.split(".")
        if n.level:
            base = base[:len(base) - (n.level - 1)]
        else:
            base = []
        prefix = ".".join(base + ([n.module] if n.module else []))
        for al in n.names:
            self.imports[al.asname or al.name] = f"{prefix}.{al.name}"

    def constant(self, name: str) -> Any:
        """An UPPER_CASE closure or module constant, frozen; else unknown."""
        if not _CONSTANT_NAME.fullmatch(name):
            return _UNKNOWN
        if name in self.cells:
            return _freeze(self.cells[name])
        if name in self.module_globals:
            return _freeze(self.module_globals[name])
        return _UNKNOWN

    def module(self, name: str) -> types.ModuleType | None:
        obj = self.module_globals.get(name)
        if obj is None and name in self.imports:
            try:                    # one the function itself imports
                obj = importlib.import_module(self.imports[name])
            except ImportError:
                return None
        return obj if isinstance(obj, types.ModuleType) else None


def _freeze(value: Any) -> Any:
    """``value`` as an immutable scalar or tuple (a dict becomes its keys)."""
    scalar = (str, int, float, bool, type(None))
    if isinstance(value, scalar):
        return value
    if isinstance(value, (tuple, list, set, frozenset, dict)):
        items = tuple(value)
        if all(isinstance(x, scalar) for x in items):
            return items
    return _UNKNOWN


# ---------------------------------------------------------------------------
# the walk
# ---------------------------------------------------------------------------

def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


def _is_pure_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Name):
        return node.func.id in _PURE_CALLS
    return (isinstance(node.func, ast.Attribute)
            and node.func.attr in _STR_METHODS)


def _target_names(target: ast.expr,
                  local: frozenset[str]) -> list[str] | None:
    """The names a store target changes when the effect stays inside the
    function (``x``, ``a, b``, ``d[k]`` on a local ``d``); else ``None``."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Subscript):
        base = target.value
        return ([base.id] if isinstance(base, ast.Name) and base.id in local
                else None)
    if isinstance(target, ast.Starred):
        return _target_names(target.value, local)
    if isinstance(target, (ast.Tuple, ast.List)):
        parts = [_target_names(t, local) for t in target.elts]
        if all(p is not None for p in parts):
            return [name for p in parts for name in p]
    return None


def _bound_names(stmts: list, local: frozenset[str]) -> set[str] | None:
    """The names a block assigns when it does nothing else, so the ``if``
    around it only *derives* values from its test; ``None`` otherwise."""
    out: set[str] = set()
    for s in stmts:
        if isinstance(s, ast.If):
            inner = _bound_names(s.body + s.orelse, local)
            if inner is None:
                return None
            out |= inner
        elif isinstance(s, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if any(isinstance(n, ast.Await) for n in ast.walk(s)):
                return None
            targets = s.targets if isinstance(s, ast.Assign) else [s.target]
            for t in targets:
                names = _target_names(t, local)
                if names is None:
                    return None
                out.update(names)
        elif not isinstance(s, ast.Pass):
            return None
    return out


class _Walk:
    """Walk one function with ``action`` fixed. ``env`` holds the possible
    values of ``action`` and of locals computed from it; ``src`` which params
    each local was derived from; ``used`` the answer."""

    def __init__(self, func: _Function, action: Any,
                 delegates: dict[str, _Function],
                 stack: frozenset[str] = frozenset()):
        self.f = func
        self.delegates = delegates
        self.stack = stack
        self.env: dict[str, Any] = {"action": action}
        self.src: dict[str, set[str]] = {}
        self.used: set[str] = set()
        self.nested: dict[str, Any] = {}
        self.walked: set[str] = set()
        self.shadow: list[set[str]] = []

    def run(self) -> set[str]:
        if self.f.opaque:
            raise LookupError("function reads its own locals()")
        self.block(self.f.node.body)
        return self.used

    # -- statements (each returns True when control cannot fall through) ----

    def block(self, stmts: list) -> bool:
        for s in stmts:
            if self.stmt(s):
                return True
        return False

    def branches(self, *blocks: list) -> bool:
        """Walk alternative blocks from the same state and join the ones
        that fall through."""
        before = dict(self.env)
        ends = []
        for b in blocks:
            self.env = dict(before)
            if not self.block(b):
                ends.append(self.env)
        if not ends:
            self.env = before
            return True
        joined: dict[str, Any] = {}
        for key in set().union(*ends):
            values = [e.get(key, _UNKNOWN) for e in ends]
            joined[key] = (_UNKNOWN if any(v is _UNKNOWN for v in values)
                           else tuple(dict.fromkeys(
                               x for v in values for x in v)))
        self.env = joined
        return False

    def stmt(self, s: ast.stmt) -> bool:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.nested[s.name] = s          # walked when referenced
        elif isinstance(s, ast.Assign):
            self.assign(s.targets, s.value)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign([s.target], s.value)
        elif isinstance(s, ast.AugAssign):
            self.bind(s.target, self.refs(s.value))
            if isinstance(s.target, ast.Name) and s.target.id in self.env:
                self.env[s.target.id] = _UNKNOWN
        elif isinstance(s, ast.Return):
            self.read(s.value)
            return True
        elif isinstance(s, ast.Raise):
            self.read(s.exc)
            return True
        elif isinstance(s, (ast.Break, ast.Continue)):
            return True
        elif isinstance(s, ast.Expr):
            self.read(s.value)
        elif isinstance(s, ast.Assert):
            self.read(s.test)
        elif isinstance(s, ast.If):
            return self.if_(s)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            r = self.refs(s.iter)
            self.used |= r
            self.bind(s.target, r)
            self.branches(s.body + s.orelse, [])
        elif isinstance(s, ast.While):
            self.read(s.test)
            self.branches(s.body + s.orelse, [])
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                r = self.refs(item.context_expr)
                self.used |= r
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, r)
            return self.block(s.body)
        elif isinstance(s, ast.Try):
            for h in s.handlers:
                self.read(h.type)
            ended = self.branches(s.body + s.orelse,
                                  *[h.body for h in s.handlers])
            return self.block(s.finalbody) or ended
        elif isinstance(s, ast.Match):
            self.read(s.subject)
            self.branches(*[c.body for c in s.cases], [])
        else:                                # anything unmodelled: all read
            self.read(s)
        return False

    def if_(self, s: ast.If) -> bool:
        decided = self.truth(s.test)
        if decided is True:
            return self.block(s.body)
        if decided is False:
            return self.block(s.orelse)
        bound = _bound_names(s.body + s.orelse, self.f.local)
        if bound is not None:
            r = self.refs(s.test)
            ended = self.branches(s.body, s.orelse)
            for name in bound:
                self.derive(name, r)
            return ended
        self.read(s.test)
        return self.branches(s.body, s.orelse)

    def assign(self, targets: list, value: ast.expr) -> None:
        first = targets[0]
        if (isinstance(first, ast.Name) and first.id in self.f.log_names
                and isinstance(value, ast.Dict)):
            for key, item in zip(value.keys, value.values):
                r = self.refs(item)
                if (isinstance(key, ast.Constant)
                        and key.value in _CONSUMED_KEYS):
                    self.used |= r
                self.derive(first.id, r)
            return
        r = self.refs(value)
        tracked = self.tracked(value)
        for target in targets:
            self.bind(target, r)
            if isinstance(target, ast.Name) and (tracked
                                                 or target.id in self.env):
                self.env[target.id] = self.ev(value)

    def bind(self, target: ast.expr, r: set[str]) -> None:
        if isinstance(target, ast.Name):
            self.derive(target.id, r)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.bind(t, r)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, r)
        elif (isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and target.value.id in self.f.local):
            self.derive(target.value.id, r | self.refs(target.slice))
        else:           # a store that outlives the call's locals: an effect
            self.used |= r | self.refs(target)

    def derive(self, name: str, r: set[str]) -> None:
        self.src.setdefault(name, set()).update(r)
        if name not in self.f.loads:
            self.used |= r

    # -- expressions ---------------------------------------------------------

    def read(self, node: ast.AST | None) -> None:
        self.used |= self.refs(node)

    def refs(self, node: ast.AST | None) -> set[str]:
        """Params ``node`` reads. Params handed to a non-pure call are also
        marked used here, whatever becomes of the result."""
        if node is None:
            return set()
        if isinstance(node, ast.Name):
            return (self.name(node.id)
                    if isinstance(node.ctx, ast.Load) else set())
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Await):
            r = self.refs(node.value)
            if not _is_pure_call(node.value):
                self.used |= r
            return r
        if isinstance(node, ast.IfExp):
            decided = self.truth(node.test)
            if decided is True:
                return self.refs(node.body)
            if decided is False:
                return self.refs(node.orelse)
        if isinstance(node, ast.BoolOp):
            stops_on = isinstance(node.op, ast.Or)
            out: set[str] = set()
            for i, operand in enumerate(node.values):
                decided = self.truth(operand)
                if decided is (not stops_on) and i < len(node.values) - 1:
                    continue
                out |= self.refs(operand)
                if decided is stops_on:
                    break
            return out
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp,
                             ast.DictComp)):
            out = set()
            for gen in node.generators:
                r = self.refs(gen.iter)
                self.bind(gen.target, r)
                out |= r
                for cond in gen.ifs:
                    out |= self.refs(cond)
            for part in ("elt", "key", "value"):
                out |= self.refs(getattr(node, part, None))
            return out
        out = set()
        for child in ast.iter_child_nodes(node):
            out |= self.refs(child)
        return out

    def name(self, ident: str) -> set[str]:
        if ident in self.nested and ident not in self.walked:
            self.walked.add(ident)
            inner = self.nested[ident]
            saved = dict(self.env)
            self.shadow.append({x.arg for x in ast.walk(inner.args)
                                if isinstance(x, ast.arg)})
            self.block(inner.body)
            self.shadow.pop()
            self.env = saved
        if any(ident in names for names in self.shadow):
            return set()
        out = set(self.src.get(ident, ()))
        if ident in self.f.params:
            out.add(ident)
        return out

    def call(self, node: ast.Call) -> set[str]:
        callee = _dotted(node.func)
        args = list(node.args)
        if (callee == "asyncio.to_thread" and args
                and _dotted(args[0]) in self.delegates):
            callee, args = _dotted(args[0]), args[1:]
        if callee in self.delegates:
            return self.delegate(callee, args, node.keywords)
        if callee in _RAW_READERS:
            return {_RAW}
        log_at = _LOG_DICT_CALLS.get(callee)
        out = self.refs(node.func)
        if (_RAW in out and args and isinstance(args[0], ast.Constant)
                and callee.endswith(".get")):
            out.add(str(args[0].value))
        for i, a in enumerate(args):
            if (i == log_at and isinstance(a, ast.Name)
                    and a.id in self.f.log_names):
                continue
            out |= self.refs(a)
        for kw in node.keywords:
            out |= self.refs(kw.value)
        if not _is_pure_call(node):
            self.used |= out
        return out

    def delegate(self, callee: str, args: list,
                 keywords: list) -> set[str]:
        target = self.delegates[callee]
        pairs = [(target.positional[i] if i < len(target.positional)
                  else None, a) for i, a in enumerate(args)]
        pairs += [(kw.arg, kw.value) for kw in keywords]
        out: set[str] = set()
        for pname, expr in pairs:
            r = self.refs(expr)
            if pname is not None and r <= {pname}:
                continue                     # handed on: the callee decides
            self.used |= r
            out |= r
        if callee not in self.stack:
            self.used |= _Walk(target, self.env["action"], self.delegates,
                               self.stack | {callee}).run()
        return out

    # -- the little evaluator that prunes on ``action`` ----------------------

    def tracked(self, node: ast.AST) -> bool:
        return any(isinstance(n, ast.Name) and n.id in self.env
                   for n in ast.walk(node))

    def truth(self, node: ast.expr) -> bool | None:
        """``True`` / ``False`` when ``action`` alone decides the test."""
        if isinstance(node, ast.BoolOp):
            parts = [self.truth(v) for v in node.values]
            decides = isinstance(node.op, ast.Or)
            if any(p is decides for p in parts):
                return decides
            if all(p is (not decides) for p in parts):
                return not decides
            return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = self.truth(node.operand)
            return None if inner is None else not inner
        if not (isinstance(node, ast.Constant) or self.tracked(node)):
            return None
        values = self.ev(node)
        if values is _UNKNOWN:
            return None
        found = {bool(v) for v in values}
        return found.pop() if len(found) == 1 else None

    def ev(self, node: ast.expr) -> Any:
        """The tuple of values ``node`` can take, or unknown."""
        if isinstance(node, ast.Constant):
            return (node.value,)
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return self.env[node.id]
            if node.id in self.f.stored:
                return _UNKNOWN
            value = self.f.constant(node.id)
            return _UNKNOWN if value is _UNKNOWN else (value,)
        if isinstance(node, ast.Attribute):
            if (isinstance(node.value, ast.Name)
                    and _CONSTANT_NAME.fullmatch(node.attr)):
                module = self.f.module(node.value.id)
                if module is not None and hasattr(module, node.attr):
                    value = _freeze(getattr(module, node.attr))
                    return _UNKNOWN if value is _UNKNOWN else (value,)
            return _UNKNOWN
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            items = [self.ev(e) for e in node.elts]
            if all(v is not _UNKNOWN and len(v) == 1 for v in items):
                return (tuple(v[0] for v in items),)
            return _UNKNOWN
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            return self._compare(node)
        if isinstance(node, ast.BoolOp):
            want = isinstance(node.op, ast.Or)
            out: list = []
            for i, operand in enumerate(node.values):
                values = self.ev(operand)
                if values is _UNKNOWN:
                    return _UNKNOWN
                last = i == len(node.values) - 1
                out += [v for v in values if last or bool(v) is want]
                if all(bool(v) is want for v in values):
                    break
            return tuple(out)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = self.truth(node.operand)
            return _UNKNOWN if inner is None else (not inner,)
        if isinstance(node, ast.Call):
            return self._call_value(node)
        return _UNKNOWN

    def _compare(self, node: ast.Compare) -> Any:
        left = self.ev(node.left)
        right = self.ev(node.comparators[0])
        if left is _UNKNOWN or right is _UNKNOWN:
            return _UNKNOWN
        op = node.ops[0]
        tests = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b,
                 ast.In: lambda a, b: a in b,
                 ast.NotIn: lambda a, b: a not in b,
                 ast.Is: lambda a, b: a is b,
                 ast.IsNot: lambda a, b: a is not b}
        test = tests.get(type(op))
        if test is None:
            return _UNKNOWN
        try:
            return tuple(dict.fromkeys(
                test(a, b) for a in left for b in right))
        except TypeError:
            return _UNKNOWN

    def _call_value(self, node: ast.Call) -> Any:
        func = node.func
        if node.keywords:
            return _UNKNOWN
        args = [self.ev(a) for a in node.args]
        if any(v is _UNKNOWN or len(v) != 1 for v in args):
            return _UNKNOWN
        plain = [v[0] for v in args]
        try:
            if isinstance(func, ast.Name) and func.id in ("str", "bool"):
                convert = str if func.id == "str" else bool
                return (convert(*plain),)
            if isinstance(func, ast.Attribute) and func.attr in (
                    _STR_METHODS | {"startswith", "endswith"}):
                base = self.ev(func.value)
                if base is _UNKNOWN:
                    return _UNKNOWN
                return tuple(_freeze(getattr(v, func.attr)(*plain))
                             for v in base)
        except (AttributeError, TypeError, ValueError):
            pass
        return _UNKNOWN


# ---------------------------------------------------------------------------
# public surface
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ignored:
    """Params one call sent that its verb does not read."""
    verb: str
    params: tuple[str, ...]          # as the caller spelled them
    uses: tuple[str, ...]
    options: tuple[str, ...] = ()    # settings the verb takes in options={}
    # param -> the verbs that do read it, where that is worth saying
    readers: dict[str, tuple[str, ...]] = field(default_factory=dict)


def differs(value: Any, default: Any) -> bool:
    """Did the caller ask for something? Empty values and the default (also
    when spelled as text) do not count."""
    if value is None or (isinstance(value, (str, list, dict))
                         and not value):
        return False
    if default is inspect.Parameter.empty:
        return True
    if value == default:
        return False
    if isinstance(value, str) and isinstance(default, (bool, int, float)):
        text = value.strip().lower()
        if text in ("true", "false"):
            return (text == "true") != bool(default)
        try:
            return int(text, 0) != default
        except ValueError:
            return True
    return True


class VerbParams:
    """Per-tool answer to "which params does this verb read?"."""

    def __init__(self, tool: str, fn: Any):
        self.tool = tool
        self.defaults = {
            name: p.default
            for name, p in inspect.signature(fn).parameters.items()}
        self._targets: dict[str, Any] = {"": fn}       # "" = the tool itself
        for callee, (module, attr) in DELEGATES.get(tool, {}).items():
            target = getattr(importlib.import_module(module), attr, None)
            if target is None:
                raise LookupError(f"{tool}: {module}.{attr} is not set")
            self._targets[callee] = target
        for target in self._targets.values():
            _source_text(inspect.unwrap(target).__code__.co_filename)
        self._parsed: dict[str, _Function] = {}
        self._cache: dict[str, frozenset[str] | None] = {}

    def _walk(self, verb: str) -> set[str]:
        if not self._parsed:
            self._parsed = {callee: _Function(target)
                            for callee, target in self._targets.items()}
        delegates = {k: v for k, v in self._parsed.items() if k}
        return _Walk(self._parsed[""], (verb,), delegates).run()

    def used(self, verb: str) -> frozenset[str] | None:
        """Params ``verb`` reads; ``None`` when that cannot be determined."""
        if verb not in self._cache:
            try:
                found = self._walk(verb)
                found |= EXTRA_USED.get((self.tool, verb), frozenset())
                self._cache[verb] = frozenset(found) & frozenset(self.defaults)
            except Exception:  # noqa: BLE001 — fail open: no warning
                log.debug("verb_params: %s.%s not analysable", self.tool,
                          verb, exc_info=True)
                self._cache[verb] = None
        return self._cache[verb]

    def ignored(self, verb: str, sent: dict[str, Any],
                aliases: dict[str, Any] | None = None,
                unread: tuple[str, ...] = ()) -> Ignored | None:
        """``sent`` is the caller's own argument dict, before alias
        rewriting; ``aliases`` the tool's ``alias -> ParamAlias`` map;
        ``unread`` names that are already known to reach nothing."""
        asked: dict[str, str] = {}          # native param -> caller's name
        for key, value in sent.items():
            al = (aliases or {}).get(key)
            native = (al.target if al is not None
                      and (not al.actions or verb in al.actions) else key)
            if (native in self.defaults and native not in NEVER_WARN
                    and differs(value, self.defaults[native])):
                asked[native] = key
        if not asked and not unread:
            return None
        used = self.used(verb)
        if used is None:
            return None
        ignored = tuple(key for native, key in asked.items()
                        if native not in used) + unread
        if not ignored:
            return None
        uses = tuple(p for p in self.defaults
                     if p in used and p not in NEVER_WARN)
        return Ignored(verb=verb, params=ignored, uses=uses)


def build(tool: str, fn: Any) -> VerbParams | None:
    """The analyser for one tool, or ``None`` when it gets no warnings."""
    if tool in EXEMPT_TOOLS or fn is None:
        return None
    try:
        return VerbParams(tool, fn)
    except Exception:  # noqa: BLE001 — fail open: no warning
        log.debug("verb_params: cannot analyse %s", tool, exc_info=True)
        return None


def warning_text(found: Ignored, existing: list[str] = []) -> str:
    """The warning line; params another warning already names are left
    out (some verbs explain their own unused selectors)."""
    params = [p for p in found.params
              if not any(re.search(rf"(?<![\w]){re.escape(p)}=", str(w))
                         for w in existing)]
    if not params:
        return ""
    uses = ", ".join(found.uses[:_USES_SHOWN]) or "no params"
    if len(found.uses) > _USES_SHOWN:
        uses += ", ..."
    if found.options:
        uses += f"; options: {', '.join(found.options)}"
    names = ", ".join(f"{p}=" for p in params)
    pronoun = "it" if len(params) == 1 else "them"
    elsewhere = "".join(
        f"; {p} is read by {', '.join(verbs[:_USES_SHOWN])}"
        + (", ..." if len(verbs) > _USES_SHOWN else "")
        for p, verbs in found.readers.items() if p in params and verbs)
    return (f"{found.verb} ignored {names}: this verb does not use "
            f"{pronoun} (it uses: {uses}){elsewhere}")


__all__ = [
    "DELEGATES",
    "EXEMPT_TOOLS",
    "EXTRA_USED",
    "Ignored",
    "NEVER_WARN",
    "VerbParams",
    "build",
    "warning_text",
]
