"""``pry`` command-line entry point.

One argparse tree; each command group lives in its own module and adds
itself through ``register(subparsers)``. Heavy imports (rich,
questionary, the server) happen inside the command handlers so ``pry
--help`` stays fast and ``pry-server`` never pays for them.

Global flags: ``--config`` (default ``$PRY_CONFIG`` or
``configs/local.yaml`` when it exists), ``--json`` (machine-readable
output), ``--no-color``.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..config import _project_root


@dataclass
class Ctx:
    args: argparse.Namespace
    json: bool
    no_color: bool

    @property
    def config_path(self) -> Path | None:
        if self.args.config:
            return Path(self.args.config)
        env = os.environ.get("PRY_CONFIG")
        if env:
            return Path(env)
        local = _project_root() / "configs" / "local.yaml"
        return local if local.exists() else None

    def load_config(self) -> Any:
        from ..config import load_config
        return load_config(self.config_path, log_warnings=False)

    def console(self, stderr: bool = False) -> Any:
        from rich.console import Console
        return Console(no_color=self.no_color, stderr=stderr,
                       highlight=False, soft_wrap=True)

    def emit(self, data: Any) -> None:
        import json
        print(json.dumps(data, indent=2, default=str))

    def interactive(self) -> bool:
        return (not self.json and sys.stdin.isatty() and sys.stdout.isatty())


Handler = Callable[[Ctx], int]


def _serve(ctx: Ctx) -> int:
    from ..server import main as server_main
    argv = ["pry-server"]
    if ctx.config_path:
        argv += ["--config", str(ctx.config_path)]
    argv += list(ctx.args.server_args)
    sys.argv = argv
    server_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    from . import clients_cmd, lifecycle

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS,
                        help="orchestrator YAML (default: $PRY_CONFIG or "
                             "configs/local.yaml)")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="machine-readable output")
    common.add_argument("--no-color", action="store_true",
                        default=argparse.SUPPRESS, help="plain output")

    ap = argparse.ArgumentParser(
        prog="pry", parents=[common],
        description="pry: set up, run and drive the pry MCP server.")
    sub = ap.add_subparsers(dest="command", metavar="<command>")

    lifecycle.register(sub, common)
    clients_cmd.register(sub, common)

    sp = sub.add_parser("serve", parents=[common],
                        help="run the orchestrator in the foreground "
                             "(same as pry-server)")
    sp.add_argument("server_args", nargs=argparse.REMAINDER,
                    help="passed through to pry-server, e.g. --takeover")
    sp.set_defaults(handler=_serve)
    return ap


def _utf8_streams() -> None:
    """A real Windows console writes UTF-16 regardless of code page, but a
    pipe or redirect gets the ANSI code page (cp1252), which can't encode
    ✓/✗. Switch those streams to UTF-8 so output never crashes."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    ap = build_parser()
    args = ap.parse_args(argv)
    for name, default in (("config", None), ("json", False), ("no_color", False)):
        if not hasattr(args, name):
            setattr(args, name, default)
    ctx = Ctx(args, json=bool(args.json),
              no_color=bool(args.no_color) or bool(os.environ.get("NO_COLOR")))
    handler: Handler | None = getattr(args, "handler", None)
    if handler is None:
        from .lifecycle import overview
        return overview(ctx)
    try:
        return handler(ctx)
    except KeyboardInterrupt:
        return 130


def _entry() -> None:
    sys.exit(main())
