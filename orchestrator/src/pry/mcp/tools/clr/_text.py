"""Text of the target in a sentence of ours.

Agents follow ``error``, ``hint`` and ``warnings``, and a hostile program chooses
its own names. So its text gets in there through ``quoted`` of
:mod:`pry.clr.errors` only, and in lists through :func:`named`."""
from __future__ import annotations

import re
from collections.abc import Collection
from typing import Any

from ....clr.errors import is_control, quoted

MAX_WORDS = 500


def own_words(text: Any) -> str:
    """A sentence of the helper or the agent, on one line and not endless. What
    it quotes from the target is for its author to quote."""
    clean = " ".join("".join(" " if is_control(char) else char
                             for char in str(text)[:MAX_WORDS + 1]).split())
    return clean[:MAX_WORDS] + ("…" if len(clean) > MAX_WORDS else "")


def named(names: Collection[Any], most: int = 6) -> str:
    """The first of these names, each quoted."""
    return ", ".join([*(quoted(name) for name in list(names)[:most]),
                      *(["..."] if len(names) > most else [])])


def version_of(runtime: dict[str, Any]) -> str:
    """The version of a runtime; it is a number, unless somebody made it up."""
    version = runtime.get("version")
    if not version:
        return "of unknown version"
    return version if re.fullmatch(r"[\d.]{1,40}", str(version)) else quoted(version)
