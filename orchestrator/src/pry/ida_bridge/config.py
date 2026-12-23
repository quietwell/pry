"""Config dataclass and manifest-path helper for ``pry.ida_bridge``."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# manifest bookkeeping — a caller-restart survives if
# ``~/.pry/ida_sessions.json`` remembers which input paths were
# open. On the first session-scoped call after a cold start the
# bridge lazily re-opens the DB rather than raising an unknown-name
# error. Version integer means we can grow the shape without silently
# consuming a stale file.
IDA_MANIFEST_VERSION = 1


def _default_manifest_path() -> Path:
    """Where the IDA session manifest lands.

    Under ``~/.pry/`` so it sits beside the other orchestrator
    persistent state (findings ledger etc.). Overridable via the
    ``PRY_IDA_MANIFEST`` env var; unit tests point that at a
    ``tmp_path`` fixture to avoid touching the user's real
    directory (``_shared.md`` §0.9 test-isolation contract).
    """
    override = os.environ.get("PRY_IDA_MANIFEST")
    if override:
        return Path(override)
    return Path.home() / ".pry" / "ida_sessions.json"


@dataclass
class IdaConfigLite:
    enabled: bool = True
    ida_path: str = ""
    command: list[str] = field(default_factory=lambda: ["uv", "run", "idalib-mcp", "--stdio"])
    prefer_gui: bool = False
    open_timeout_s: int = 180
    # Soft deadline for the synchronous `open_database` wrapper. If the shim
    # doesn't answer idb_open within this many seconds, the wrapper leaves the
    # in-flight tools/call running (asyncio.shield -- cancelling it would tear
    # the shim's SSE stream) and returns the same pending envelope that
    # open_database_async would have produced, so callers with tight gRPC
    # deadlines transparently fall back to polling open_status(name).
    open_soft_deadline_s: float = 8.0
    pdb_cache_dir: str = ""
    symbols_allow_download: bool = True
    symbol_servers: list[str] = field(default_factory=list)
    pdb_name_fallback: bool = True
    scratchpad_dir: str = ""     # the shim's logs; empty = the temp folder

    @classmethod
    def from_config(cls, cfg: Any, root_cfg: Any = None) -> "IdaConfigLite":
        defaults = cls()
        symbols = getattr(root_cfg, "symbols", None)
        return cls(
            enabled=getattr(cfg, "enabled", True),
            ida_path=getattr(cfg, "ida_path", ""),
            command=list(getattr(cfg, "command", defaults.command)),
            prefer_gui=getattr(cfg, "prefer_gui", False),
            open_timeout_s=getattr(cfg, "open_timeout_s", 180),
            open_soft_deadline_s=float(
                getattr(cfg, "open_soft_deadline_s", defaults.open_soft_deadline_s)
            ),
            pdb_cache_dir=str(root_cfg.pdb_cache_dir()) if root_cfg else "",
            symbols_allow_download=getattr(symbols, "allow_download", True),
            symbol_servers=list(getattr(symbols, "servers", []) or []),
            pdb_name_fallback=getattr(cfg, "pdb_name_fallback", True),
            scratchpad_dir=str(root_cfg.scratchpad_dir()) if root_cfg else "",
        )
