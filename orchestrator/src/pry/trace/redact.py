"""Redaction of sensitive-looking values in trace rows.

Trace data is attacker-controlled text: paths, command lines, detail JSON and
payload previews all come from the target. Everything the trace tools return
goes through this module. Secret-looking values are replaced by default with
``<redacted>`` (``pry._redact.REDACTION_TOKEN``); the credential-shape pass is the
shared ``pry._redact.redact_credentials_in_text``.

What is redacted, by field:

* ``path`` / ``path2`` / rollup keys: credential-shaped substrings, ``Authorization:``
  and similar headers, and ``token=`` / ``password=`` style query values.
* command lines (``cmdline``, ``command_line``, ``argv``...): the value after
  ``-p<secret>``, ``--password x``, ``-Password 'x'`` and friends, plus the
  credential-shape pass.
* ``detail``: any object key that names a secret (password, token, apikey,
  credential, ...), command-line keys, registry ``data`` under a sensitive
  name, and credential-shaped string leaves.
* registry values: the data and previews of a value whose NAME looks like a
  secret (password, token, credential, connection string, a name ending in
  ``key``) are withheld, unless ``values`` is revealed (see
  :func:`value_name_is_secret`). The value name itself stays readable.
* payload preview: the text view is scrubbed; the hex view is withheld.

``reveal=[...]`` un-redacts one category (see :data:`REVEAL_CATEGORIES`). Whether
reveal is allowed at all is enforced by :func:`normalize_reveal`. This module
never logs: callers log categories and event ids, never values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from .._redact import REDACTION_TOKEN, redact_credentials_in_text

__all__ = [
    "REVEAL_CATEGORIES",
    "normalize_reveal",
    "redact_cmdline",
    "redact_detail",
    "redact_path",
    "redact_preview",
    "value_name_is_secret",
]

#: Categories ``reveal=[...]`` accepts ("all" expands to every one).
REVEAL_CATEGORIES: tuple[str, ...] = ("paths", "cmdline", "detail", "values")

_SECRET_FLAGS: frozenset[str] = frozenset({
    "p", "pass", "passwd", "password", "pw", "pwd", "token", "secret", "apikey",
    "api-key", "api_key", "key", "auth", "authorization",
})
_FLAG_NAME_RE = re.compile(r"^-{1,2}([A-Za-z_][A-Za-z_-]*)$")
_INLINE_RE = re.compile(r"^(-{1,2}[A-Za-z_][A-Za-z_-]*[=:])(.+)$")
_SINGLE_P_RE = re.compile(r"^(-p)(.+)$")
_TOKEN_RE = re.compile(r"\S+")
_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization|x-api-key|x-auth-token|cookie)(\s*:\s*)([^\r\n\"']+)")
_QUERY_RE = re.compile(
    r"(?i)([?&;](?:token|secret|password|passwd|pwd|apikey|api_key|api-key|key|sig"
    r"|signature|access_token|session)=)([^&;\s\"']+)")
_KV_RE = re.compile(
    r"(?i)\b((?:password|passwd|pwd|secret|token|api[-_]?key|credential)s?)(\s*[=:]\s*)"
    r"([^\s&;,'\"]+)")
_SENSITIVE_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[-_]?key|credential|authorization|cookie"
    r"|private[-_]?key|session[-_]?key)")
_CMDLINE_KEY_RE = re.compile(r"(?i)^(cmdline|command[-_]?line|cmd|argv|args)$")
_REG_NAME_KEYS: tuple[str, ...] = ("name", "value_name", "key", "path")
#: A registry VALUE name that marks its data as a secret (ConnectionString, ApiKey,
#: Password, ...). Matched on the value name only: a key path such as
#: ``...\KeyboardLayout`` must not hide every value under it.
_REG_VALUE_NAME_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|credential|connection[-_ ]?string|key$)")
_REG_VALUE_NAME_KEYS: tuple[str, ...] = ("name", "value_name")
#: Detail keys that carry registry value data or its preview (shown under ``values``).
_REG_VALUE_KEYS: tuple[str, ...] = ("data", "value_data", "preview_text", "preview_hex",
                                    "preview")
_PREVIEW_CHARS = 512


def normalize_reveal(reveal: Any, *, allow_reveal: bool = True) -> frozenset[str]:
    """Turn a ``reveal=`` value into a set of category names.

    Accepts None, a comma-separated string or an iterable of names. Matching is
    case-insensitive; ``all`` expands to every category. Unknown names raise
    ``ValueError``; a non-empty result raises ``PermissionError`` when
    ``allow_reveal`` is False (``trace.allow_reveal``)."""
    if reveal is None:
        items: list[Any] = []
    elif isinstance(reveal, str):
        items = reveal.split(",")
    elif isinstance(reveal, Iterable):
        items = list(reveal)
    else:
        items = [reveal]
    cats: set[str] = set()
    for raw in items:
        name = str(raw).strip().lower()
        if not name:
            continue
        if name == "all":
            cats.update(REVEAL_CATEGORIES)
        elif name in REVEAL_CATEGORIES:
            cats.add(name)
        else:
            raise ValueError(f"unknown reveal category {name!r}; valid: "
                             f"{', '.join(REVEAL_CATEGORIES)}, or all")
    result = frozenset(cats)
    if result and not allow_reveal:
        raise PermissionError("reveal disabled by trace.allow_reveal")
    return result


def _scrub(text: str) -> tuple[str, int]:
    """Header, query-parameter and credential-shape pass. Returns (text, count)."""
    n = 0
    out, k = _HEADER_RE.subn(lambda m: m.group(1) + m.group(2) + REDACTION_TOKEN, text)
    n += k
    out, k = _QUERY_RE.subn(lambda m: m.group(1) + REDACTION_TOKEN, out)
    n += k
    out, k = _KV_RE.subn(lambda m: m.group(1) + m.group(2) + REDACTION_TOKEN, out)
    n += k
    before = out.count(REDACTION_TOKEN)
    out = redact_credentials_in_text(out)
    n += max(0, out.count(REDACTION_TOKEN) - before)
    return out, n


def _flag_kind(tok: str) -> str:
    """'bare' for a secret flag whose value is the next token, 'inline' for a
    secret flag with its value in the same token, '' otherwise."""
    m = _FLAG_NAME_RE.match(tok)
    if m and m.group(1).lower() in _SECRET_FLAGS:
        return "bare"
    m = _INLINE_RE.match(tok)
    if m and m.group(1).lstrip("-").rstrip("=:").lower() in _SECRET_FLAGS:
        return "inline"
    if _SINGLE_P_RE.match(tok):
        return "inline"
    return ""


def _replace_inline(tok: str) -> str:
    m = _INLINE_RE.match(tok)
    if m:
        return m.group(1) + REDACTION_TOKEN
    return "-p" + REDACTION_TOKEN


def _cmd_redact(text: str) -> tuple[str, int]:
    """Redact the value of secret-looking command-line flags."""
    pieces: list[str] = []
    last = 0
    count = 0
    expect_value = False
    for m in _TOKEN_RE.finditer(text):
        start, end = m.span()
        tok = m.group()
        repl: str | None = None
        if expect_value:
            repl = REDACTION_TOKEN
            expect_value = False
        else:
            kind = _flag_kind(tok)
            if kind == "bare":
                expect_value = True
            elif kind == "inline":
                repl = _replace_inline(tok)
        if repl is not None:
            pieces.append(text[last:start])
            pieces.append(repl)
            last = end
            count += 1
    pieces.append(text[last:])
    return "".join(pieces), count


def redact_path(text: str, reveal: frozenset[str] = frozenset()) -> tuple[str, int]:
    """A path, image or registry key path. Returns (value, redaction count)."""
    if not text or "paths" in reveal:
        return text, 0
    return _scrub(text)


def redact_cmdline(text: str, reveal: frozenset[str] = frozenset()) -> tuple[str, int]:
    """A command line. Returns (value, redaction count)."""
    if not text or "cmdline" in reveal:
        return text, 0
    a, n1 = _cmd_redact(text)
    b, n2 = _scrub(a)
    return b, n1 + n2


def value_name_is_secret(name: str) -> bool:
    """True when a registry value name says its data is a secret."""
    return bool(name) and _REG_VALUE_NAME_RE.search(str(name)) is not None


def _scrub_obj(node: Any, reveal: frozenset[str], value_secret: bool = False) -> tuple[Any, int]:
    if isinstance(node, dict):
        out: dict[Any, Any] = {}
        count = 0
        reg_sensitive = any(isinstance(node.get(k), str) and _SENSITIVE_RE.search(node[k])
                            for k in _REG_NAME_KEYS) or any(
            isinstance(node.get(k), str) and value_name_is_secret(node[k])
            for k in _REG_VALUE_NAME_KEYS)
        # registry value data is shown only under reveal=values
        hide_data = (reg_sensitive or value_secret) and "values" not in reveal
        for key, value in node.items():
            skey = str(key)
            if isinstance(value, (dict, list)):
                out[key], k = _scrub_obj(value, reveal, value_secret)
                count += k
            elif _SENSITIVE_RE.search(skey) and value not in (None, ""):
                out[key] = REDACTION_TOKEN
                count += 1
            elif hide_data and skey in _REG_VALUE_KEYS and value not in (None, ""):
                out[key] = REDACTION_TOKEN
                count += 1
            elif value_secret and skey in _REG_VALUE_KEYS:
                # revealed on purpose (values): the value data is shown as stored
                out[key] = value
            elif _CMDLINE_KEY_RE.match(skey) and isinstance(value, str):
                out[key], k = redact_cmdline(value, reveal)
                count += k
            elif isinstance(value, str):
                out[key], k = _scrub(value)
                count += k
            else:
                out[key] = value
        return out, count
    if isinstance(node, list):
        items: list[Any] = []
        count = 0
        for value in node:
            scrubbed, k = _scrub_obj(value, reveal, value_secret)
            items.append(scrubbed)
            count += k
        return items, count
    return node, 0


def redact_detail(text: str, reveal: frozenset[str] = frozenset(), *,
                   value_name: str = "") -> tuple[Any, int]:
    """A row's ``detail_json``. Returns the redacted object (or text when the
    detail is not JSON) and the redaction count. Revealed detail is returned
    as the raw text, unparsed.

    ``value_name`` is the registry value a registry row names (its path2 for value
    ops). When it looks like a secret, the value data and its previews are replaced
    unless ``reveal`` includes ``values``."""
    if not text:
        return text, 0
    if "detail" in reveal:
        return text, 0
    try:
        obj = json.loads(text)
    except ValueError:
        return _scrub(text)
    return _scrub_obj(obj, reveal, value_name_is_secret(value_name))


def redact_preview(raw: bytes, reveal: frozenset[str] = frozenset(), *,
                   withhold: bool = False) -> tuple[str, str, int]:
    """A payload preview as (text, hex, redaction count).

    The text view is printable ASCII with other bytes shown as dots, scrubbed
    unless ``values`` is revealed. The hex view is returned only when ``values``
    is revealed: a hex dump of a secret is as good as the secret. ``withhold``
    (a registry value whose name is secret) replaces the whole preview."""
    if not raw:
        return "", "", 0
    if withhold and "values" not in reveal:
        return REDACTION_TOKEN, "", 1
    text = "".join(chr(b) if (32 <= b < 127 or b in (9, 10, 13)) else "."
                   for b in raw[:_PREVIEW_CHARS])
    if "values" in reveal:
        return text, raw.hex(), 0
    a, n1 = _cmd_redact(text)
    b, n2 = _scrub(a)
    return b, "", n1 + n2
