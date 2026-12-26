"""``pry start|stop|restart|status|logs|open`` and the bare ``pry`` overview."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any

from ..config import _project_root
from . import Ctx, proc
from .endpoints import Endpoints, FetchError, get_json

EXIT_NOT_RUNNING = 3       # like `systemctl status`


def _orch_dir() -> Path:
    return _project_root() / "orchestrator"


def endpoints(ctx: Ctx) -> Endpoints:
    return Endpoints.from_config(ctx.load_config())


def log_paths(ctx: Ctx) -> dict[str, Path]:
    orch = _orch_dir()
    paths = {
        "err": orch / "orchestrator-boot.err",
        "boot": orch / "orchestrator-boot.log",
        "start": orch / "orchestrator-start.log",
        "service": orch / "orchestrator-service.log",
    }
    app = ctx.load_config().logging.file
    if app:
        p = Path(app)
        # the server opens it relative to its cwd, which `pry start`, the
        # logon task and the service all set to orchestrator/
        paths["app"] = p if p.is_absolute() else orch / p
    return paths


def register(sub: Any, common: argparse.ArgumentParser) -> None:
    sp = sub.add_parser("start", parents=[common],
                        help="start the orchestrator in the background")
    sp.add_argument("--timeout", type=float, default=60.0,
                    help="seconds to wait for /health (default 60)")
    sp.set_defaults(handler=_start)

    sp = sub.add_parser("stop", parents=[common], help="stop the orchestrator")
    sp.add_argument("--force", action="store_true",
                    help="stop the port's owner even if it doesn't look like pry")
    sp.set_defaults(handler=_stop)

    sp = sub.add_parser("restart", parents=[common],
                        help="stop, then start (after editing tool code)")
    sp.add_argument("--timeout", type=float, default=60.0)
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(handler=_restart)

    sp = sub.add_parser("status", parents=[common],
                        help="is it running, where, and what is connected")
    sp.set_defaults(handler=_status)

    sp = sub.add_parser("logs", parents=[common], help="show orchestrator logs")
    sp.add_argument("which", nargs="?",
                    choices=["app", "err", "boot", "start", "service"],
                    help="app = logging.file (default when set), err = "
                         "stderr of the last start, boot = stdout, start = "
                         "start-script log, service = service wrapper log")
    sp.add_argument("-n", "--lines", type=int, default=50)
    sp.add_argument("-f", "--follow", action="store_true")
    sp.add_argument("--path", action="store_true", help="print the path only")
    sp.set_defaults(handler=_logs)

    sp = sub.add_parser("open", parents=[common],
                        help="open the dashboard, logs, artifacts or config")
    sp.add_argument("what", nargs="?", default="dashboard",
                    choices=["dashboard", "logs", "artifacts", "config", "repo"])
    sp.add_argument("--print", action="store_true", dest="print_only",
                    help="print the URL/path instead of opening it")
    sp.set_defaults(handler=_open)


# --------------------------------------------------------------- start/stop


def _err(ctx: Ctx, msg: str) -> None:
    ctx.console(stderr=True).print(f"[red]✗[/] {msg}")


def _tail_text(path: Path, n: int) -> list[str]:
    if not path.exists():
        return []
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 256 * 1024))
        data = f.read().decode("utf-8", errors="replace")
    lines = data.splitlines()
    return lines[-n:] if n > 0 else []


def _wait_healthy(ep: Endpoints, timeout_s: float,
                  child: subprocess.Popen[bytes] | None) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        if child is not None and child.poll() is not None:
            return False, f"exited with code {child.returncode}"
        try:
            if get_json(ep, "/health", timeout=2).get("ok"):
                return True, ""
        except FetchError as exc:
            last = str(exc)
        time.sleep(0.5)
    return False, f"no healthy /health after {timeout_s:.0f}s ({last})"


def start(ctx: Ctx, timeout_s: float) -> int:
    ep = endpoints(ctx)
    con = ctx.console()
    pid = proc.listener_pid(ep.mcp_port)
    if pid is not None:
        if ctx.json:
            ctx.emit({"action": "already_running", "pid": pid, "url": ep.mcp_url})
        else:
            con.print(f"[dim]·[/] already running (pid {pid}) on {ep.mcp_url}")
        return 0
    svc = proc.service_state()
    child: subprocess.Popen[bytes] | None = None
    if svc.installed:
        ok, msg = proc.service_control("start")
        if not ok:
            _err(ctx, f"service {proc.SERVICE_NAME}: {msg}")
            return 1
        how = f"service {proc.SERVICE_NAME}"
    else:
        argv = [sys.executable, "-m", "pry.server"]
        if ctx.config_path:
            argv += ["--config", str(ctx.config_path.resolve())]
        logs = log_paths(ctx)
        try:
            child = proc.spawn_detached(argv, _orch_dir(), logs["boot"], logs["err"])
        except OSError as exc:
            _err(ctx, f"could not start: {exc}")
            return 1
        how = f"pid {child.pid}"
    if not ctx.json:
        with con.status(f"starting ({how}) …"):
            ok, why = _wait_healthy(ep, timeout_s, child)
    else:
        ok, why = _wait_healthy(ep, timeout_s, child)
    if not ok:
        tail = _tail_text(log_paths(ctx)["err"], 20)
        if ctx.json:
            ctx.emit({"action": "failed", "reason": why, "stderr_tail": tail})
        else:
            _err(ctx, f"orchestrator did not come up: {why}")
            if tail:
                con.print("[dim]--- last lines of orchestrator-boot.err ---[/]")
                for line in tail:
                    con.print(line, markup=False)
            con.print("[dim]more: pry logs err[/]")
        return 1
    pid = proc.listener_pid(ep.mcp_port)
    if ctx.json:
        ctx.emit({"action": "started", "pid": pid, "url": ep.mcp_url,
                  "dashboard": ep.dashboard_url()})
    else:
        con.print(f"[green]✓[/] running (pid {pid})  MCP {ep.mcp_url}"
                  + (f"  dashboard {ep.dashboard_url()}" if ep.dashboard else ""))
    return 0


def stop(ctx: Ctx, force: bool) -> int:
    ep = endpoints(ctx)
    con = ctx.console()
    svc = proc.service_state()
    saving: list[proc.Helper] = []
    if svc.installed and svc.state not in (None, "STOPPED"):
        ok, msg = proc.service_control("stop")
        if not ok:
            _err(ctx, f"service {proc.SERVICE_NAME}: {msg}")
            return 1
    else:
        pid = proc.listener_pid(ep.mcp_port)
        if pid is None:
            if ctx.json:
                ctx.emit({"action": "not_running"})
            else:
                con.print(f"[dim]·[/] not running (nothing on port {ep.mcp_port})")
            return 0
        info = proc.proc_info(pid)
        if info.looks_like_pry is not True and not force:
            what = info.cmdline or info.image or "an unknown process"
            _err(ctx, f"port {ep.mcp_port} is held by pid {pid} ({what}), "
                      "which doesn't look like pry; pass --force to stop it anyway")
            return 1
        ok, msg, saving = proc.stop_tree(pid)
        if not ok:
            _err(ctx, f"could not stop pid {pid}: {msg}")
            return 1
    if not proc.wait_port(ep.mcp_port, free=True, timeout_s=10):
        _err(ctx, f"port {ep.mcp_port} still busy after 10s")
        return 1
    if ctx.json:
        ctx.emit({"action": "stopped",
                  **({"ida_still_saving": [h.pid for h in saving]}
                     if saving else {})})
    else:
        con.print("[green]✓[/] stopped")
        if saving:
            con.print(f"[yellow]·[/] IDA (pid {', '.join(str(h.pid) for h in saving)})"
                      " is still saving its database and exits by itself")
    return 0


def _start(ctx: Ctx) -> int:
    return start(ctx, ctx.args.timeout)


def _stop(ctx: Ctx) -> int:
    return stop(ctx, ctx.args.force)


def _restart(ctx: Ctx) -> int:
    rc = stop(ctx, ctx.args.force)
    return rc if rc else start(ctx, ctx.args.timeout)


# ------------------------------------------------------------------- status


def _fmt_uptime(ms: int | None) -> str:
    if ms is None:
        return "?"
    s = ms // 1000
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return (f"{d}d " if d else "") + (f"{h}h " if h or d else "") + f"{m}m {s}s"


def collect_status(ctx: Ctx) -> dict[str, Any]:
    ep = endpoints(ctx)
    pid = proc.listener_pid(ep.mcp_port)
    svc = proc.service_state()
    out: dict[str, Any] = {
        "running": pid is not None,
        "pid": pid,
        "mcp_url": ep.mcp_url,
        "dashboard_url": ep.dashboard_url(),
        "config": str(ctx.config_path) if ctx.config_path else None,
        "autostart": {
            "service": svc.state if svc.installed else None,
            "logon_task": proc.logon_task_installed(),
        },
        "errors": [],
    }
    if pid is None:
        return out
    for key, path in (("health", "/health"), ("healthz", "/healthz"),
                      ("machines", "/api/machines")):
        try:
            out[key] = get_json(ep, path)
        except FetchError as exc:
            out["errors"].append(str(exc))
    return out


def _status(ctx: Ctx) -> int:
    st = collect_status(ctx)
    if ctx.json:
        ctx.emit(st)
        return 0 if st["running"] else EXIT_NOT_RUNNING
    con = ctx.console()
    auto = st["autostart"]
    auto_txt = ", ".join(filter(None, [
        f"service {auto['service'].lower()}" if auto["service"] else None,
        "logon task" if auto["logon_task"] else None])) or "none"
    if not st["running"]:
        con.print(f"[red]●[/] not running   [dim]MCP {st['mcp_url']}[/]")
        con.print(f"  autostart  {auto_txt}")
        con.print("\n[dim]start it: pry start[/]")
        return EXIT_NOT_RUNNING
    h = st.get("health") or {}
    hz = st.get("healthz") or {}
    con.print(f"[green]●[/] running  pid {st['pid']}  ·  up "
              f"{_fmt_uptime(hz.get('uptime_ms'))}  ·  version "
              f"{h.get('server_version', '?')}  ·  {h.get('tool_count', '?')} tools")
    con.print(f"  MCP        {st['mcp_url']}")
    if st["dashboard_url"]:
        con.print(f"  dashboard  {st['dashboard_url']}")
    con.print(f"  config     {st['config'] or '[dim]built-in defaults[/]'}")
    con.print(f"  autostart  {auto_txt}")
    views = hz.get("driver_health") or []
    if views:
        con.print("  views")
        for v in views:
            color = {"connected": "green", "stale": "yellow"}.get(v.get("state"), "dim")
            con.print(f"    [{color}]●[/] {v.get('view')}  [dim]{v.get('endpoint')}  "
                      f"{v.get('state')}[/]")
    else:
        con.print("  views      [dim]none connected[/]")
    m = st.get("machines") or {}
    machines = m.get("machines") or []
    if machines:
        focus = m.get("focus")
        names = []
        for row in machines:
            name = str(row.get("machine"))
            mark = "[green]●[/]" if row.get("connected") else "[dim]○[/]"
            names.append(f"{mark} {name}" + (" [dim](focus)[/]" if name == focus else ""))
        con.print("  machines   " + "   ".join(names))
    for e in st["errors"]:
        con.print(f"  [yellow]![/] {e}")
    return 0


def overview(ctx: Ctx) -> int:
    """Bare ``pry``: one status line and the commands people reach for."""
    ep = endpoints(ctx)
    pid = proc.listener_pid(ep.mcp_port)
    con = ctx.console()
    if pid is None:
        con.print(f"[red]●[/] orchestrator not running  [dim]({ep.mcp_url})[/]")
    else:
        con.print(f"[green]●[/] orchestrator running  pid {pid}  [dim]{ep.mcp_url}[/]")
    con.print("""
[bold]common commands[/]
  pry start | stop | restart     run the orchestrator in the background
  pry status                     what is running and connected
  pry logs [-f]                  orchestrator log (err, boot, app ...)
  pry open                       dashboard in the browser
  pry clients                    MCP client registration
  pry clients add --detected     register pry in every detected client
  pry serve                      run in the foreground

[dim]pry <command> --help for details · pry --help for everything[/]""")
    return 0


# --------------------------------------------------------------------- logs


def _logs(ctx: Ctx) -> int:
    a = ctx.args
    paths = log_paths(ctx)
    which = a.which or ("app" if "app" in paths and paths["app"].exists() else "err")
    if which not in paths:
        _err(ctx, "logging.file is not set in the config; try: pry logs err")
        return 2
    path = paths[which]
    if a.path:
        print(path)
        return 0
    if not path.exists():
        _err(ctx, f"{path} does not exist yet")
        if which in ("err", "boot"):
            ctx.console(stderr=True).print(
                "  [dim]it is written by `pry start`; an orchestrator started "
                "from a terminal logs to that terminal. Set logging.file in "
                "the config for a log that is always written.[/]")
        return 1
    for line in _tail_text(path, a.lines):
        print(line)
    if not a.follow:
        return 0
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            while True:
                size = os.path.getsize(path)
                if size < pos:           # truncated by a restart
                    pos = 0
                f.seek(pos)
                chunk = f.read()
                if chunk:
                    pos = f.tell()
                    sys.stdout.write(chunk.decode("utf-8", errors="replace"))
                    sys.stdout.flush()
                time.sleep(0.5)
    except KeyboardInterrupt:
        return 0


# --------------------------------------------------------------------- open


def _launch(target: str) -> None:
    if sys.platform == "win32":
        os.startfile(target)  # type: ignore[attr-defined]  # noqa: S606
    elif target.startswith("http"):
        webbrowser.open(target)
    else:
        subprocess.Popen(["xdg-open" if sys.platform != "darwin" else "open", target])


def _open(ctx: Ctx) -> int:
    a = ctx.args
    cfg = ctx.load_config()
    if a.what == "dashboard":
        url = Endpoints.from_config(cfg).dashboard_url(with_token=not a.print_only)
        if not url:
            _err(ctx, "the dashboard is disabled (dashboard.enabled: false)")
            return 1
        target = url
    elif a.what == "logs":
        target = str(_orch_dir())
    elif a.what == "artifacts":
        target = str(cfg.artifacts_dir())
    elif a.what == "config":
        if ctx.config_path is None or not ctx.config_path.exists():
            _err(ctx, "no config file yet: copy configs\\example.yaml to "
                      "configs\\local.yaml (pry setup will do this)")
            return 1
        target = str(ctx.config_path.resolve())
    else:
        target = str(_project_root())
    if a.print_only or ctx.json:
        if ctx.json:
            ctx.emit({"what": a.what, "target": target})
        else:
            print(target)
        return 0
    try:
        _launch(target)
    except OSError:
        if a.what == "config" and sys.platform == "win32":
            subprocess.Popen(["notepad.exe", target])  # no .yaml association
        else:
            raise
    return 0
