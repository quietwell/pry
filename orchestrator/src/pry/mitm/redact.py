"""Redaction for captured HTTP flows.

Everything the mitm tools return goes through this module. Secret values are
replaced by default with ``[redacted len=<N> sha=<8 hex>]``: the length and a
short SHA-256 of the value, so a reader can see that the same credential was
reused without seeing it. A caller may reveal specific categories (see
``REVEAL_CATEGORIES``); whether reveal is allowed at all is enforced by
``normalize_reveal(..., allow_reveal=...)``.

Pure stdlib: no I/O and no module state.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import unquote_plus

__all__ = [
    "REVEAL_CATEGORIES",
    "SENSITIVE_HEADERS",
    "normalize_reveal",
    "placeholder",
    "redact_body",
    "redact_flow",
    "redact_headers",
    "redact_url",
]

SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
)
REVEAL_CATEGORIES: tuple[str, ...] = ("headers", "cookies", "query", "body")

_COOKIE_HEADERS: frozenset[str] = frozenset({"cookie", "set-cookie"})
_HEADER_NAME_RE = re.compile(r"(token|secret|api[-_]?key|password|session)", re.IGNORECASE)
_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[-_]?key|authorization|credential)", re.IGNORECASE
)
# C0/C1 controls other than tab, CR and LF; DEL; U+FFFD (what utf-8 "replace" leaves behind).
_NONPRINTABLE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f�]")
_MALFORMED_NAME = "<malformed>"


def placeholder(value: str | bytes) -> str:
    """Stable stand-in for a secret: length and short sha256 of its UTF-8 bytes."""
    data = _to_bytes(value)
    return f"[redacted len={len(data)} sha={_sha8(data)}]"


def normalize_reveal(
    reveal: str | Iterable[str] | None, *, allow_reveal: bool = True
) -> frozenset[str]:
    """Turn a reveal spec into a set of category names.

    Accepts None, a comma-separated string, or an iterable of names. Matching is
    case-insensitive and ``all`` expands to every category. Unknown names raise
    ValueError. A non-empty result raises PermissionError when ``allow_reveal``
    is False.
    """
    if reveal is None:
        items: list[Any] = []
    elif isinstance(reveal, str):
        items = reveal.split(",")
    elif isinstance(reveal, Iterable):
        items = list(reveal)
    else:
        items = [reveal]

    categories: set[str] = set()
    for raw in items:
        name = str(raw).strip().lower()
        if not name:
            continue
        if name == "all":
            categories.update(REVEAL_CATEGORIES)
        elif name in REVEAL_CATEGORIES:
            categories.add(name)
        else:
            raise ValueError(f"unknown reveal category {name!r}")

    result = frozenset(categories)
    if result and not allow_reveal:
        raise PermissionError("reveal disabled by mitm.allow_reveal")
    return result


def redact_headers(
    headers: Any, reveal: str | Iterable[str] | None = frozenset()
) -> list[list[str]]:
    """Return ``[name, value]`` rows with sensitive values replaced.

    ``headers`` is a list of pairs or a dict. Order, duplicates and the original
    name casing are kept. Cookie and Set-Cookie fall under the ``cookies``
    category; every other sensitive header falls under ``headers``.
    """
    rows, _ = _redact_headers(headers, normalize_reveal(reveal))
    return rows


def redact_url(url: str, reveal: str | Iterable[str] | None = frozenset()) -> str:
    """Replace the values of sensitive query parameters; keys and the rest stay byte-identical."""
    return _redact_url(url, normalize_reveal(reveal))[0]


def redact_body(
    body: bytes | str | None,
    content_type: str = "",
    reveal: str | Iterable[str] | None = frozenset(),
) -> str:
    """Return the body as text with sensitive values replaced.

    JSON and form-urlencoded bodies have their sensitive values replaced;
    unparseable ones are replaced whole. Other content types are returned as
    text. Binary bodies are summarised whatever the reveal setting.
    """
    return _redact_body(body, content_type, normalize_reveal(reveal))[0]


def redact_flow(
    flow: Mapping[str, Any], reveal: str | Iterable[str] | None = frozenset()
) -> dict[str, Any]:
    """Return a redacted copy of a flow record, JSON-serialisable, with ``redactions`` counts.

    The input is never mutated. ``url`` and ``path`` go through the query
    redaction, header lists through the header redaction, and bodies through
    the body redaction, using ``<side>_content_type`` (falling back to the
    Content-Type header). All other fields are copied, with bytes summarised.
    """
    rv = normalize_reveal(reveal)
    counts = {"headers": 0, "cookies": 0, "query": 0, "body": 0}
    if not isinstance(flow, Mapping):
        return {"redactions": counts}

    out: dict[str, Any] = {}
    for key, value in flow.items():
        if key in ("url", "path"):
            out[key], n = _redact_url(value, rv)
            counts["query"] += n
        elif key in ("req_headers", "resp_headers"):
            out[key], header_counts = _redact_headers(value, rv)
            counts["headers"] += header_counts["headers"]
            counts["cookies"] += header_counts["cookies"]
        elif key in ("req_body", "resp_body"):
            side = key.split("_", 1)[0]
            content_type = _text(flow.get(f"{side}_content_type")) or _content_type_of(
                flow.get(f"{side}_headers")
            )
            out[key], n = _redact_body(value, content_type, rv)
            counts["body"] += n
        else:
            out[key] = _plain(value)
    out["redactions"] = counts
    return out


# --- internals -------------------------------------------------------------


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return _text(value).encode("utf-8", "surrogatepass")


def _sha8(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]


def _binary_summary(raw: bytes) -> str:
    return f"[binary {len(raw)} bytes sha={_sha8(raw)}]"


def _is_binary(raw: bytes, text: str) -> bool:
    if b"\x00" in raw:
        return True
    # Integer form of "more than 30% of the characters are non-printable".
    return len(_NONPRINTABLE_RE.findall(text)) * 10 > len(text) * 3


def _header_items(headers: Any) -> list[Any]:
    """Flatten headers (list of pairs, or dict with scalar or list values) into items."""
    if headers is None:
        return []
    if isinstance(headers, Mapping):
        items: list[Any] = []
        for name, value in headers.items():
            if isinstance(value, (list, tuple)):
                items.extend((name, v) for v in value)
            else:
                items.append((name, value))
        return items
    if isinstance(headers, (str, bytes, bytearray)):
        return [headers]
    try:
        return list(headers)
    except TypeError:
        return [headers]


def _content_type_of(headers: Any) -> str:
    for item in _header_items(headers):
        if (
            isinstance(item, (list, tuple))
            and len(item) == 2
            and _text(item[0]).strip().lower() == "content-type"
        ):
            return _text(item[1])
    return ""


def _redact_headers(headers: Any, rv: frozenset[str]) -> tuple[list[list[str]], dict[str, int]]:
    rows: list[list[str]] = []
    counts = {"headers": 0, "cookies": 0}
    for item in _header_items(headers):
        if not (isinstance(item, (list, tuple)) and len(item) == 2):
            # Cannot tell whether an unparseable entry is sensitive, so it is never shown.
            rows.append([_MALFORMED_NAME, placeholder(repr(item))])
            continue
        raw_name, value = item
        name = _text(raw_name)
        key = name.strip().lower()
        category: str | None = None
        if key in _COOKIE_HEADERS:
            category = "cookies"
        elif key in SENSITIVE_HEADERS or _HEADER_NAME_RE.search(key):
            category = "headers"
        if category is not None and category not in rv:
            rows.append([name, placeholder(value)])
            counts[category] += 1
        else:
            rows.append([name, _text(value)])
    return rows, counts


def _redact_url(url: Any, rv: frozenset[str]) -> tuple[str, int]:
    text = _text(url)
    if "query" in rv:
        return text, 0
    head, hash_mark, fragment = text.partition("#")
    base, question, query = head.partition("?")
    if not question:
        return text, 0
    new_query, count = _redact_pairs(query)
    return f"{base}?{new_query}{hash_mark}{fragment}", count


def _redact_pairs(text: str) -> tuple[str, int]:
    """Replace values of sensitive keys in a ``k=v&k=v`` string (query or form body)."""
    count = 0
    parts: list[str] = []
    for part in text.split("&"):
        key, sep, value = part.partition("=")
        if sep and _KEY_RE.search(unquote_plus(key)):
            parts.append(f"{key}={placeholder(unquote_plus(value))}")
            count += 1
        else:
            parts.append(part)
    return "&".join(parts), count


def _scrub_json(node: Any) -> tuple[Any, int]:
    """Replace values under sensitive keys at any depth. Returns (new node, replaced count)."""
    if isinstance(node, dict):
        out: dict[Any, Any] = {}
        count = 0
        for key, value in node.items():
            if _KEY_RE.search(str(key)):
                out[key] = placeholder(json.dumps(value))
                count += 1
            else:
                scrubbed, n = _scrub_json(value)
                out[key] = scrubbed
                count += n
        return out, count
    if isinstance(node, list):
        items: list[Any] = []
        count = 0
        for value in node:
            scrubbed, n = _scrub_json(value)
            items.append(scrubbed)
            count += n
        return items, count
    return node, 0


def _redact_body(body: Any, content_type: Any, rv: frozenset[str]) -> tuple[str, int]:
    if body is None:
        return "", 0
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        text = raw.decode("utf-8", "replace")
    else:
        text = _text(body)
        raw = text.encode("utf-8", "surrogatepass")
    if not raw:
        return "", 0
    if _is_binary(raw, text):
        return _binary_summary(raw), 0
    if "body" in rv:
        return text, 0

    ctype = _text(content_type).lower()
    if "json" in ctype:
        try:
            scrubbed, count = _scrub_json(json.loads(text.lstrip("﻿")))
            return json.dumps(scrubbed, separators=(",", ":")), count
        except Exception:  # fail closed: a JSON body we cannot handle is never shown
            return placeholder(raw), 1
    if "x-www-form-urlencoded" in ctype:
        if _NONPRINTABLE_RE.search(text):  # not a parseable form body: fail closed
            return placeholder(raw), 1
        return _redact_pairs(text)
    return text, 0


def _plain(value: Any) -> Any:
    """Copy an extra flow field into JSON-safe values; bytes are summarised, never echoed."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return _binary_summary(bytes(value))
    if isinstance(value, Mapping):
        return {(k if isinstance(k, str) else str(k)): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return str(value)
