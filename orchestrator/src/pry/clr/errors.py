"""The one exception of :mod:`pry.clr`, and how it may name things of a target."""
from __future__ import annotations

import unicodedata
from typing import Any

_MAX_QUOTED = 80
_QUOTES = frozenset("\"'`\u00b4\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f"
                    "\u2039\u203a\u00ab\u00bb\uff02\uff07")


class ClrError(Exception):
    """A refusal with the ``kind`` and ``hint`` that belong in the answer."""

    def __init__(self, kind: str, error: str, hint: str = "") -> None:
        super().__init__(error)
        self.kind = kind
        self.hint = hint


def quoted(text: Any, most: int = _MAX_QUOTED) -> str:
    """Text of a target for a sentence of ours: in quotation marks that it cannot
    close, on one line, and not long. An agent follows our sentences, and a
    hostile program chooses its own names."""
    clean = "".join("?" if char in _QUOTES or is_control(char) else char
                    for char in str(text)[:most + 1])
    return f'"{clean[:most]}{"…" if len(clean) > most else ""}"'


def is_control(char: str) -> bool:
    # C*: control, format (it can turn the direction of the text), private;
    # Zl and Zp: line and paragraph separator
    kind = unicodedata.category(char)
    return kind[0] == "C" or kind in ("Zl", "Zp")
