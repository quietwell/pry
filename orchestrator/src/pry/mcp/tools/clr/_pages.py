"""The last looks, so that the pages of one list belong together.

A process runs on between two calls. Were each page a new look, a thread that
ends in between would move all rows after it, and the reader would lose some
without a word."""
from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import Hashable
from dataclasses import dataclass, field
from typing import Any

KEEP_S = 120.0
MAX_LOOKS = 8
MAX_SIZE = 32 << 20        # of all kept looks, as JSON text


@dataclass
class Seen:
    """What one look found, before filter= and paging."""

    rows: list[dict[str, Any]]
    runtime: dict[str, Any] | None = None
    scope: str = "enumeration"
    totals: dict[str, Any] = field(default_factory=dict)
    learned: bool | None = None       # whether it says anything; None: if there are rows
    hidden: int | None = 0            # heap_stat: types below min_count; None: not told
    # filled in by Look.seen()
    source: str = ""
    limits: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    steps: dict[str, Any] = field(default_factory=dict)
    ended: bool = False
    key: Hashable = None
    at: float = field(default_factory=time.monotonic)
    size: int = 0


class Pages:
    """At most MAX_LOOKS looks of at most MAX_SIZE together, each for KEEP_S."""

    def __init__(self) -> None:
        self._kept: dict[Hashable, Seen] = {}      # the oldest first

    def get(self, key: Hashable) -> Seen | None:
        self._purge()
        return self._kept.get(key)

    def put(self, seen: Seen) -> None:
        self._kept.pop(seen.key, None)
        seen.size = len(json.dumps(seen.rows, default=str))
        if seen.size > MAX_SIZE:
            return
        while self._kept and (len(self._kept) >= MAX_LOOKS or seen.size + sum(
                other.size for other in self._kept.values()) > MAX_SIZE):
            del self._kept[next(iter(self._kept))]
        self._kept[seen.key] = seen
        with contextlib.suppress(RuntimeError):        # no event loop
            asyncio.get_running_loop().call_later(KEEP_S + 1, self._purge)

    def _purge(self) -> None:
        now = time.monotonic()
        for key in [key for key, seen in self._kept.items() if now - seen.at > KEEP_S]:
            del self._kept[key]
