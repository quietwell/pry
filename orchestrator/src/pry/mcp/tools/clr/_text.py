"""Text of the target in a sentence of ours.

Agents follow ``error``, ``hint`` and ``warnings``, and a hostile program chooses
its own names. So its text gets in there through :func:`quoted` only."""
from __future__ import annotations

import re
import unicodedata
from typing import Any

MAX_QUOTED = 80
MAX_WORDS = 500
_QUOTES = frozenset("\"'`\u00b4\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f"
                    "\u2039\u203a\u00ab\u00bb\uff02\uff07")


def quoted(text: Any, limit: int = MAX_QUOTED) -> str:
    """In quotation marks that it cannot close, on one line, and not long."""
    clean = "".join("?" if char in _QUOTES or _is_control(char) else char
                    for char in str(text)[:limit + 1])
    return f'"{clean[:limit]}{"…" if len(clean) > limit else ""}"'


def own_words(text: Any) -> str:
    """A sentence of the helper or the agent, on one line and not endless. What
    it quotes from the target is for its author to quote."""
    clean = " ".join("".join(" " if _is_control(char) else char
                             for char in str(text)[:MAX_WORDS + 1]).split())
    return clean[:MAX_WORDS] + ("…" if len(clean) > MAX_WORDS else "")


def version_of(runtime: dict[str, Any]) -> str:
    """The version of a runtime; it is a number, unless somebody made it up."""
    version = runtime.get("version")
    if not version:
        return "of unknown version"
    return version if re.fullmatch(r"[\d.]{1,40}", str(version)) else quoted(version)


def _is_control(char: str) -> bool:
    # C*: control, format (it can turn the direction of the text), private;
    # Zl and Zp: line and paragraph separator
    return unicodedata.category(char)[0] == "C" or unicodedata.category(char) in ("Zl", "Zp")
