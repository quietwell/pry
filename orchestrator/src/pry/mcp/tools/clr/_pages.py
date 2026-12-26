"""The last looks, so that the pages of one list belong together.

A process runs on between two calls. Were each page a new look, a thread that
ends in between would move all rows after it, and the reader would lose some
without a word. So ``summary.next_cursor`` names the look it is from:
"offset:64@1f2e3d4c". Others may look at the same target meanwhile."""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
import secrets
import time
from collections.abc import Callable, Hashable
from dataclasses import dataclass, field, replace
from typing import Any

KEEP_S = 120.0
MAX_LOOKS = 32
MAX_SIZE = 32 << 20        # of all kept looks, as JSON text
REMEMBER_S = 600.0         # what was missing, after the last look at it
MAX_REMEMBERED = 256

_CURSOR = re.compile(r"(?:offset:)?(\d{1,12})(?:@([0-9a-f]{8}))?")


def place_of(cursor: str) -> tuple[int, str] | None:
    """The offset and the look (or "") in ``cursor``; None if it is not one of ours."""
    found = _CURSOR.fullmatch(cursor.strip())
    return (int(found[1]), found[2] or "") if found else None


@dataclass
class Seen:
    """What one look found, before filter= and paging."""

    rows: list[dict[str, Any]]
    runtime: dict[str, Any] | None = None
    scope: str = "enumeration"
    totals: dict[str, Any] = field(default_factory=dict)
    learned: bool | None = None       # whether it says anything; None: if there are rows
    hidden: int | None = 0            # heap_stat: types below min_count; None: not told
    lacks: str = ""                   # what an incomplete answer may lack, if not the usual
    about: dict[str, Any] = field(default_factory=dict)      # goes into ``data`` beside the rows
    modules: frozenset[str] = frozenset()      # jit_*: the names of all, with a row or not
    # Of a list that is too long to be fetched whole: ``rows`` are those from ``first`` on, of so many.
    total: int | None = None
    first: int = 0
    # Gets the rows again, from a file of ours. With it only that is kept.
    reload: Callable[[], list[dict[str, Any]]] | None = None
    # "live", "dump" or "file"; Look.seen() knows it for a process or dump, and fills in the rest
    source: str = ""
    limits: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    steps: dict[str, Any] = field(default_factory=dict)
    ended: bool = False
    id: str = ""                      # once it is kept
    key: Hashable = None              # the target and the question
    filter: Any = ""                  # what the pages of it are filtered by
    at: float = field(default_factory=time.monotonic)
    size: int = 0

    def has(self, offset: int) -> bool:
        """Whether the page that begins there can come from these rows."""
        return (self.total is None or offset >= self.total
                or self.first <= offset < self.first + len(self.rows))


class Pages:
    """At most MAX_LOOKS looks of at most MAX_SIZE together, each for KEEP_S."""

    def __init__(self) -> None:
        self._kept: dict[str, Seen] = {}           # by id, the oldest first
        self._too_long: dict[Hashable, float] = {}
        # by question: what was missing, since when, and when last; the oldest look first
        self._missing: dict[Hashable, tuple[Hashable, float, float]] = {}

    def get(self, look: str) -> Seen | None:
        self._purge()
        return self._kept.get(look)

    def like(self, key: Hashable) -> Seen | None:
        """The newest look at the same thing."""
        self._purge()
        return next((seen for seen in reversed(self._kept.values()) if seen.key == key), None)

    def put(self, seen: Seen) -> None:
        """Keeps it, if there is room, and gives it an id then."""
        size = len(json.dumps(seen.rows, default=str)) if seen.reload is None else 0
        if size > MAX_SIZE:
            return
        while self._kept and (len(self._kept) >= MAX_LOOKS or size + sum(
                other.size for other in self._kept.values()) > MAX_SIZE):
            del self._kept[next(iter(self._kept))]
        seen.id, seen.size = secrets.token_hex(4), size
        self._kept[seen.id] = seen if seen.reload is None else replace(
            seen, rows=[], learned=bool(seen.rows) if seen.learned is None else seen.learned)
        self._purge_later()

    def note_too_long(self, key: Hashable) -> None:
        """The whole list did not fit into an answer."""
        self._too_long[key] = time.monotonic()
        self._purge_later()

    def was_too_long(self, key: Hashable) -> bool:
        self._purge()
        return key in self._too_long

    def missing_for(self, key: Hashable, what: Hashable | None) -> float:
        """For how many seconds now each look at the same thing has missed the same; 0
        for the first one. ``what`` is missing: None for nothing, and for what nobody
        can compare. That as much is missing as before proves nothing."""
        now = time.monotonic()
        before, since, last = self._missing.pop(key, (None, now, now))
        if what is None:
            return 0.0
        if before != what or now - last > REMEMBER_S:
            since = now
        self._missing[key] = what, since, now
        while len(self._missing) > MAX_REMEMBERED:
            del self._missing[next(iter(self._missing))]
        return now - since

    def _purge_later(self) -> None:
        with contextlib.suppress(RuntimeError):        # no event loop
            asyncio.get_running_loop().call_later(KEEP_S + 1, self._purge)

    def _purge(self) -> None:
        now = time.monotonic()
        for look in [look for look, seen in self._kept.items() if now - seen.at > KEEP_S]:
            del self._kept[look]
        for key in [key for key, at in self._too_long.items() if now - at > KEEP_S]:
            del self._too_long[key]
