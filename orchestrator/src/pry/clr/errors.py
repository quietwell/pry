"""The one exception of :mod:`pry.clr`."""
from __future__ import annotations


class ClrError(Exception):
    """A refusal with the ``kind`` and ``hint`` that belong in the answer."""

    def __init__(self, kind: str, error: str, hint: str = "") -> None:
        super().__init__(error)
        self.kind = kind
        self.hint = hint
