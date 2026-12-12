"""Optional YARA integration (extra: `pip install pry[yara]`).

Scans local artifacts or remote files (streamed into a cache dir first) with
inline rule sources or rule files. Kept dependency-free at import time so the
core stack works without yara-python installed.

Two engines serve a scan, and the response always says which:

* **yara-python** when the extra is installed — full YARA, every rule.
* **hex-fallback** otherwise, for the narrow case that is most of what a
  recon session actually writes: rules whose strings are all plain hex
  byte patterns (wildcards included) and whose condition is one of
  ``any of them`` / ``all of them`` / ``N of them`` / a boolean chain of
  the string identifiers. It reuses the one pattern engine in the
  codebase (``pry.sdk.scan``) so ``?``/``??``/``6?``/``?F`` mean exactly
  what they mean in ``memory_manage(action='pattern_scan')``.

Anything the fallback cannot evaluate is refused as
``kind='yara_absent'`` / ``class='unavailable'`` naming both the install
command and what the fallback does support — never silently
under-reported, and never ``class='internal'``: a missing optional
dependency is a setup fact, not an orchestrator bug. A rule that is
simply broken is ``kind='bad_rule'`` / ``class='bad_arg'`` on either
engine; telling someone to install a package when their hex is not hex
would be the same lie in the other direction.
"""

from __future__ import annotations

import asyncio
import os
import re
import uuid
from pathlib import Path
from typing import Any

try:  # optional dependency
    import yara as _yara  # type: ignore
except ImportError:  # pragma: no cover - exercised only without the extra
    _yara = None

#: Engine names that appear in tool responses.
ENGINE_YARA = "yara-python"
ENGINE_FALLBACK = "hex-fallback"

INSTALL_HINT = ("install the extra for full YARA: pip install "
                "'pry[yara]' (or uv sync --extra yara); without it only "
                "hex-byte-pattern rules run — strings as { 55 8B EC ?? } "
                "and a condition of 'any of them' / 'all of them' / "
                "'N of them' / a $id boolean chain")


class YaraUnavailable(RuntimeError):
    """No engine can serve this rule.

    Carries ``kind='yara_absent'`` so the MCP layer emits
    ``class='unavailable'`` (the same shape as ``driver_absent`` /
    ``codegen_extra_missing``) instead of a bare internal error.
    """

    def __init__(self, reason: str = "") -> None:
        msg = "yara-python not installed (pip install pry[yara])"
        if reason:
            msg = f"{msg}; {reason}"
        super().__init__(msg)
        self.kind = "yara_absent"
        self.reason = reason
        self.hint = INSTALL_HINT


class BadRule(Exception):
    """The rule text itself is wrong (it does not compile / its hex is
    not hex). Carries ``kind='bad_rule'`` -> ``class='bad_arg'``: the
    caller must fix the rule, and no install would help."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.kind = "bad_rule"


def yara_available() -> bool:
    return _yara is not None


def compile_source(rule_src: str):
    """Compile inline rule source. ``include`` directives are refused: the
    rule text comes from the MCP caller, and an include would read (and
    echo back through compile errors) arbitrary orchestrator-local files."""
    if _yara is None:
        raise YaraUnavailable()
    return _yara.compile(source=rule_src, includes=False)


def _match_dict(m) -> dict[str, Any]:
    return {
        "rule": m.rule,
        "namespace": m.namespace,
        "tags": list(m.tags),
        "meta": dict(m.meta),
        "strings": [{"offset": s.instances[0].offset if s.instances else -1,
                     "identifier": s.identifier,
                     "instances": len(s.instances),
                     "data": bytes(s.instances[0].matched_data)[:64].hex()
                     if s.instances else ""} for s in m.strings],
    }


# ---------------------------------------------------------------------------
# Pure-Python fallback: hex-byte-pattern rules only.
# ---------------------------------------------------------------------------

_COMMENTS = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)
_RULE_HEAD = re.compile(r"\brule\s+([A-Za-z_]\w*)\s*(?::\s*([^\{]*?))?\s*\{")
_STR_HEX = re.compile(r"\$(\w*)\s*=\s*\{([^}]*)\}")
_META_KV = re.compile(r"([A-Za-z_]\w*)\s*=\s*"
                      r"(\"(?:[^\"\\]|\\.)*\"|true|false|-?\d+)")
#: Hex-string constructs the fallback deliberately does NOT implement:
#: jumps/ranges ``[4-8]``, alternation ``( A | B )``, and NOT ``~``.
_HEX_UNSUPPORTED = re.compile(r"[\[\]()|~]")


class FallbackUnsupported(Exception):
    """This rule is outside the fallback's grammar (reason in ``args``)."""


def _split_body(body: str) -> dict[str, str]:
    """Split a rule body into its ``meta`` / ``strings`` / ``condition``
    sections. Section headers are the only keywords we need to find."""
    marks = [(m.start(), m.group(1))
             for m in re.finditer(r"\b(meta|strings|condition)\s*:", body)]
    out: dict[str, str] = {}
    for i, (pos, name) in enumerate(marks):
        start = body.index(":", pos) + 1
        end = marks[i + 1][0] if i + 1 < len(marks) else len(body)
        out[name] = body[start:end].strip()
    return out


def _rule_blocks(src: str) -> list[tuple[str, list[str], str]]:
    """``[(name, tags, body)]`` with brace counting — a hex string's own
    ``{ }`` must not end the rule."""
    out = []
    for head in _RULE_HEAD.finditer(src):
        depth, i, n = 1, head.end(), len(src)
        while i < n and depth:
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
            i += 1
        if depth:
            raise FallbackUnsupported(
                f"rule {head.group(1)!r} has an unbalanced '{{'")
        out.append((head.group(1),
                    (head.group(2) or "").split(),
                    src[head.end():i - 1]))
    if not out:
        raise FallbackUnsupported("no 'rule <name> { … }' block found")
    return out


def _parse_strings(section: str) -> list[tuple[str, bytes, str]]:
    """``[('$a', pattern, mask)]`` for hex-only string definitions."""
    from .analysis.patterns import PatternError, parse_pattern
    leftover = _STR_HEX.sub(" ", section)
    if leftover.strip():
        bad = " ".join(leftover.split())[:80]
        raise FallbackUnsupported(
            "only hex-byte strings are supported ($a = { 55 8B EC ?? }); "
            f"cannot evaluate: {bad}")
    out = []
    for m in _STR_HEX.finditer(section):
        ident, hex_body = f"${m.group(1)}", m.group(2)
        if _HEX_UNSUPPORTED.search(hex_body):
            raise FallbackUnsupported(
                f"{ident}: jumps/alternation/not ([4-8], (A|B), ~) are "
                "not supported by the fallback")
        try:
            pat, mask = parse_pattern(hex_body)
        except PatternError as exc:
            # Not "unsupported here" — a hex string whose tokens are not
            # hex bytes is invalid YARA, so installing the extra would
            # not help. Keep the two apart.
            raise BadRule(f"{ident}: {exc}") from None
        out.append((ident, pat, mask))
    if not out:
        raise FallbackUnsupported("rule declares no hex strings to match")
    return out


def _parse_meta(section: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for m in _META_KV.finditer(section or ""):
        raw = m.group(2)
        if raw in ("true", "false"):
            meta[m.group(1)] = raw == "true"
        elif raw.startswith('"'):
            meta[m.group(1)] = raw[1:-1]
        else:
            meta[m.group(1)] = int(raw)
    return meta


def _eval_condition(cond: str, idents: list[str],
                    present: dict[str, bool]) -> bool:
    """Evaluate the supported condition grammar.

    ``any|all|N of them``, a bare ``$id``, and ``and``/``or`` chains of
    ``$id`` (optionally ``not $id``). Anything else raises."""
    text = " ".join((cond or "").split())
    low = text.lower()
    n_hit = sum(1 for i in idents if present.get(i))
    m = re.fullmatch(r"(any|all|\d+) of them", low)
    if m:
        which = m.group(1)
        if which == "any":
            return n_hit >= 1
        if which == "all":
            return n_hit == len(idents)
        return n_hit >= int(which)
    # Boolean chain over the DECLARED identifiers. An undeclared $id is
    # a rule error in YARA, so it must be refused here too — evaluating
    # it as "absent" would turn a broken rule into a clean scan.
    toks = re.findall(r"\$\w+|\band\b|\bor\b|\bnot\b|\S+", text)
    if not toks or any(t not in ("and", "or", "not") and t not in idents
                       for t in toks):
        raise FallbackUnsupported(
            f"condition {text!r} is outside the fallback grammar "
            "(any/all/N of them, or an and/or/not chain of the rule's "
            f"own {idents})")
    # Evaluated by hand rather than through eval(): precedence is
    # not > and > or, which is three lines, and a rule source arriving
    # over MCP never reaches a Python evaluator.
    pos = 0

    def _atom() -> bool:
        nonlocal pos
        if pos >= len(toks):
            raise FallbackUnsupported(
                f"condition {text!r} ends after an operator")
        tok = toks[pos]
        pos += 1
        if tok == "not":
            return not _atom()
        if tok in ("and", "or"):
            raise FallbackUnsupported(
                f"condition {text!r} starts a term with {tok!r}")
        return bool(present.get(tok, False))

    def _and() -> bool:
        nonlocal pos
        val = _atom()
        while pos < len(toks) and toks[pos] == "and":
            pos += 1
            val = _atom() and val
        return val

    val = _and()
    while pos < len(toks) and toks[pos] == "or":
        pos += 1
        val = _and() or val
    if pos != len(toks):
        raise FallbackUnsupported(
            f"condition {text!r} has a trailing {toks[pos]!r}")
    return val


def fallback_scan(data: bytes, rule_src: str) -> list[dict[str, Any]]:
    """Scan *data* with the hex-pattern subset of *rule_src*.

    Returns match dicts in the same shape as the yara-python path.
    Raises :class:`FallbackUnsupported` when the rule is valid YARA the
    fallback does not implement, and :class:`BadRule` when the rule text
    itself is wrong. Never approximates: a rule it cannot evaluate
    exactly is refused, because a silent under-report reads as a clean
    scan.
    """
    from .analysis.patterns import MAX_COUNTED, match_iter
    src = _COMMENTS.sub(" ", rule_src or "")
    out: list[dict[str, Any]] = []
    for name, tags, body in _rule_blocks(src):
        sections = _split_body(body)
        if "strings" not in sections:
            raise FallbackUnsupported(
                f"rule {name!r} has no strings: section — the fallback "
                "matches byte patterns only")
        strings = _parse_strings(sections["strings"])
        idents = [s[0] for s in strings]
        rows, present = [], {}
        for ident, pat, mask in strings:
            # First hit + a capped instance count: a short pattern over a
            # 200 MB image must not materialize its whole hit list.
            first, count = -1, 0
            for off in match_iter(data, pat, mask):
                if first < 0:
                    first = off
                count += 1
                if count >= MAX_COUNTED:
                    break
            present[ident] = first >= 0
            if first >= 0:
                rows.append({"offset": first, "identifier": ident,
                             "instances": count,
                             "data": bytes(
                                 data[first:first + len(pat)])[:64].hex()})
        if _eval_condition(sections.get("condition", ""), idents, present):
            out.append({"rule": name, "namespace": "default",
                        "tags": list(tags), "meta": _parse_meta(
                            sections.get("meta", "")),
                        "strings": rows})
    return out


def resolve_engine(rule_src: str) -> tuple[str, str, str]:
    """Which engine will serve *rule_src*: ``(engine, reason, kind)``.

    ``engine`` is ``""`` when nothing can run the rule; *kind* then says
    whose fault that is, so the tool layer never has to guess:

    * ``'bad_rule'`` — the rule does not compile / its hex is not hex.
      No install fixes that, so it must not read as ``unavailable``.
    * ``'yara_absent'`` — valid YARA, but it needs the real engine.

    Validating up front also means a broken rule is rejected BEFORE the
    target file is pulled across the wire.
    """
    if _yara is not None:
        try:
            compile_source(rule_src)
        except YaraUnavailable:            # raced the import; fall through
            pass
        except Exception as exc:           # yara.SyntaxError & friends
            return "", f"rule does not compile: {exc}", "bad_rule"
        else:
            return ENGINE_YARA, "", ""
    try:
        fallback_scan(b"", rule_src)
    except BadRule as exc:
        return "", str(exc), "bad_rule"
    except FallbackUnsupported as exc:
        return "", str(exc), "yara_absent"
    except Exception as exc:  # noqa: BLE001 — a parse shape we don't model
        return "", (f"rule could not be parsed without yara-python: "
                    f"{exc}"), "yara_absent"
    return ENGINE_FALLBACK, "", ""


def yara_scan_blob(data: bytes, rule_src: str) -> list[dict[str, Any]]:
    if _yara is None:
        try:
            return fallback_scan(data, rule_src)
        except BadRule:
            raise
        except FallbackUnsupported as exc:
            raise YaraUnavailable(str(exc)) from None
    rules = compile_source(rule_src)
    return [_match_dict(m) for m in rules.match(data=bytes(data))]


def yara_scan_file(path: str | Path, rule_src: str) -> list[dict[str, Any]]:
    return yara_scan_blob(Path(path).read_bytes(), rule_src)


async def yara_scan_remote_file(client: Any, remote_path: str, rule_src: str,
                                cache_dir: Path) -> tuple[list[dict[str, Any]], str]:
    """Downloads the remote file into artifacts/yara/ and scans it locally.

    Returns (matches, error) — error is "" on success. The target-supplied
    file name is reduced to one safe path component; the download lands
    on a per-call temp name (concurrent scans of the same file never
    share a half-written copy) and replaces the cached copy afterwards.
    Compile + match run in a worker thread.

    :class:`YaraUnavailable` is re-raised, never flattened into the
    error string: it carries the ``yara_absent`` kind the caller turns
    into an ``unavailable`` envelope.
    """
    from .mcp._artifacts import safe_basename
    tmp: Path | None = None
    try:
        cache = Path(cache_dir) / "yara"
        cache.mkdir(parents=True, exist_ok=True)
        local = cache / safe_basename(remote_path, default="remote.bin")
        tmp = local.with_name(f".{local.name}.{uuid.uuid4().hex[:8]}.tmp")
        await client.file_download(remote_path, str(tmp))
        matches = await asyncio.to_thread(yara_scan_file, tmp, rule_src)
        try:
            os.replace(tmp, local)
            tmp = None
        except OSError:
            pass
        return matches, ""
    except YaraUnavailable:
        raise
    except Exception as exc:  # download or scan failure
        return [], f"{type(exc).__name__}: {exc}"
    finally:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass


async def yara_scan_module(client: Any, pid: int, module: str, rule_src: str,
                           max_bytes: int = 256 * 1024 * 1024) -> tuple[list[dict[str, Any]], str]:
    """Pulls a module image from pid through the connected view and scans it."""
    try:
        mods = await client.mem_modules(pid)
        want = module.lower()
        base = size = 0
        for m in mods:
            n = str(m.get("name", "")).lower()
            if n == want or n.endswith("\\" + want):
                base = int(m.get("base", 0), 0) if isinstance(m.get("base"), str) else int(m.get("base", 0))
                size = int(m.get("size", 0), 0) if isinstance(m.get("size"), str) else int(m.get("size", 0))
                break
        if not base:
            return [], f"module {module!r} not found in pid {pid}"
        size = min(size, max_bytes)
        blob = bytearray()
        chunk = 0x100000
        off = 0
        while off < size:
            n = min(chunk, size - off)
            blob.extend(await client.mem_read(pid, base + off, n, "user"))
            off += n
        return await asyncio.to_thread(yara_scan_blob, bytes(blob),
                                       rule_src), ""
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"
