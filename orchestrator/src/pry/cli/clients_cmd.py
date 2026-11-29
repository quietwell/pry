"""``pry clients list|add|remove|snippet``."""

from __future__ import annotations

import argparse
import json
from typing import Any

from . import Ctx
from . import mcp_clients as mc

_ICON = {
    "added": "[green]✓[/] added",
    "updated": "[green]✓[/] updated",
    "removed": "[green]✓[/] removed",
    "unchanged": "[dim]·[/] already up to date",
    "absent": "[dim]·[/] not registered",
    "skipped": "[yellow]![/] skipped",
    "failed": "[red]✗[/] failed",
}


def register(sub: Any, common: argparse.ArgumentParser) -> None:
    p = sub.add_parser("clients", parents=[common],
                       help="register pry in MCP clients (user scope)")
    csub = p.add_subparsers(dest="clients_cmd", metavar="<action>")
    p.set_defaults(handler=_list)

    def endpoint_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--url", help="MCP endpoint (default: from config, "
                                      f"else {mc.DEFAULT_URL})")
        sp.add_argument("--token", help="bearer token for mcp.auth_token; "
                                        "written into the client config")
        sp.add_argument("--name", default=mc.DEFAULT_NAME,
                        help="server name in the client (default: pry)")

    sp = csub.add_parser("list", parents=[common],
                         help="show detected clients and registration state")
    sp.add_argument("--url", help="URL to compare entries against")
    sp.add_argument("--name", default=mc.DEFAULT_NAME)
    sp.set_defaults(handler=_list)

    sp = csub.add_parser("add", parents=[common],
                         help="add or update the pry entry")
    sp.add_argument("clients", nargs="*", metavar="client",
                    help=f"any of: {', '.join(mc.BY_ID)} (none: pick interactively)")
    sp.add_argument("--detected", action="store_true",
                    help="every detected client")
    endpoint_opts(sp)
    form = sp.add_mutually_exclusive_group()
    form.add_argument("--stdio-fallback", action="store_const", dest="transport",
                      const="stdio",
                      help="Claude Desktop only: bridge through npx mcp-remote")
    form.add_argument("--http", action="store_const", dest="transport",
                      const="http",
                      help="write the native HTTP entry, replacing a bridge "
                           "(default: keep the form an existing entry uses)")
    sp.add_argument("--dry-run", action="store_true",
                    help="show the diff, write nothing")
    sp.set_defaults(handler=_add)

    sp = csub.add_parser("remove", parents=[common], help="remove the pry entry")
    sp.add_argument("clients", nargs="*", metavar="client")
    sp.add_argument("--all", action="store_true",
                    help="every client that has the entry")
    sp.add_argument("--name", default=mc.DEFAULT_NAME)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(handler=_remove)

    sp = csub.add_parser("snippet", parents=[common],
                         help="print the config snippet for one client")
    sp.add_argument("client", choices=list(mc.BY_ID))
    endpoint_opts(sp)
    sp.set_defaults(handler=_snippet)


# ------------------------------------------------------------------- helpers


def endpoint_url(ctx: Ctx) -> str:
    url = getattr(ctx.args, "url", None)
    if url:
        return str(url)
    if ctx.config_path is None:
        return mc.DEFAULT_URL
    from .endpoints import Endpoints
    return Endpoints.from_config(ctx.load_config()).mcp_url


def _token_warning(ctx: Ctx) -> str | None:
    if getattr(ctx.args, "token", None) or ctx.config_path is None:
        return None
    if ctx.load_config().mcp.auth_token:
        return ("mcp.auth_token is set in the config but no --token was "
                "given: clients will get 401 until the header is added")
    return None


def _emit_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def _pick(ctx: Ctx, message: str, choices: list[tuple[str, str, bool]]) -> list[str]:
    import questionary
    picked = questionary.checkbox(
        message,
        choices=[questionary.Choice(title=t, value=v, checked=c)
                 for v, t, c in choices],
    ).ask()
    return list(picked or [])


def _report(ctx: Ctx, changes: list[mc.Change], dry_run: bool,
            warning: str | None) -> int:
    failed = any(c.action == "failed" for c in changes)
    if ctx.json:
        _emit_json({"dry_run": dry_run, "warning": warning,
                    "changes": [c.as_dict() for c in changes]})
        return 1 if failed else 0
    con = ctx.console()
    if warning:
        con.print(f"[yellow]![/] {warning}")
    hints: list[str] = []
    for c in changes:
        label = mc.BY_ID[c.client].label
        verb = _ICON[c.action]
        if dry_run and c.action in ("added", "updated", "removed"):
            verb = verb.replace("[green]✓[/] ", "[cyan]~[/] would be ")
        con.print(f"  {verb:<34} [bold]{label}[/]  [dim]{c.location}[/]")
        if c.backup:
            con.print(f"      [dim]backup: {c.backup}[/]")
        if c.message:
            con.print(f"      {c.message}")
        if dry_run and c.diff:
            from rich.syntax import Syntax
            con.print(Syntax(c.diff, "diff", theme="ansi_dark",
                             background_color="default"))
        if c.restart_hint and not dry_run:
            hints.append(c.restart_hint)
    if hints:
        con.print("\n[bold]Next:[/] " + "; ".join(dict.fromkeys(hints)) + ".")
    return 1 if failed else 0


# ------------------------------------------------------------------ handlers


def _list(ctx: Ctx) -> int:
    url = endpoint_url(ctx)
    name = getattr(ctx.args, "name", mc.DEFAULT_NAME)
    rows = [mc.status(a, url, name) for a in mc.ADAPTERS]
    if ctx.json:
        _emit_json({"url": url, "clients": [r.as_dict() for r in rows]})
        return 0
    from rich.table import Table
    t = Table(title=f"MCP clients  ·  {url}", title_justify="left",
              box=None, pad_edge=False, header_style="bold")
    t.add_column("client", no_wrap=True)
    t.add_column("detected", no_wrap=True)
    t.add_column("pry entry", no_wrap=True)
    t.add_column("location", overflow="fold")
    for r in rows:
        if r.error:
            reg = f"[red]unreadable[/] [dim]{r.error}[/]"
        elif not r.registered:
            reg = "[dim]—[/]"
        elif r.matches:
            reg = "[green]✓[/]"
        else:
            reg = f"[yellow]stale[/] [dim]{r.url}[/]"
        t.add_row(r.client,
                  "[green]yes[/]" if r.detected else "[dim]no[/]",
                  reg, f"[dim]{r.location}[/]")
    con = ctx.console()
    con.print(t)
    con.print("\n[dim]add: pry clients add \\[client ...] | "
              "pry clients add --detected[/]")
    return 0


def _add(ctx: Ctx) -> int:
    a = ctx.args
    url = endpoint_url(ctx)
    try:
        targets = mc.resolve(a.clients)
    except KeyError as exc:
        ctx.console(stderr=True).print(f"[red]✗[/] {exc.args[0]}")
        return 2
    if a.detected:
        targets += [c for c in mc.ADAPTERS if c.detected() and c not in targets]
    if not targets:
        if not ctx.interactive():
            ctx.console(stderr=True).print(
                "[red]✗[/] name the clients to add, or pass --detected")
            return 2
        rows = [(c.id, f"{c.label}" + ("" if c.detected() else "  (not detected)"),
                 c.detected()) for c in mc.ADAPTERS]
        targets = mc.resolve(_pick(ctx, f"Register pry ({url}) in:", rows))
        if not targets:
            return 0
    if a.transport == "stdio" and any(t.id != "claude-desktop" for t in targets):
        ctx.console(stderr=True).print(
            "[red]✗[/] --stdio-fallback only applies to claude-desktop")
        return 2
    changes = [mc.add(t, url, name=a.name, token=a.token,
                      transport=a.transport, dry_run=a.dry_run)
               for t in targets]
    return _report(ctx, changes, a.dry_run, _token_warning(ctx))


def _remove(ctx: Ctx) -> int:
    a = ctx.args
    try:
        targets = mc.resolve(a.clients)
    except KeyError as exc:
        ctx.console(stderr=True).print(f"[red]✗[/] {exc.args[0]}")
        return 2
    if a.all or not targets:
        registered = [c for c in mc.ADAPTERS
                      if mc.status(c, "", a.name).registered]
        if a.all:
            targets += [c for c in registered if c not in targets]
        elif ctx.interactive():
            if not registered:
                ctx.console().print("nothing to remove: no client has a "
                                    f"'{a.name}' entry")
                return 0
            targets = mc.resolve(_pick(
                ctx, "Remove pry from:",
                [(c.id, c.label, True) for c in registered]))
        else:
            ctx.console(stderr=True).print(
                "[red]✗[/] name the clients to remove, or pass --all")
            return 2
    changes = [mc.remove(t, name=a.name, dry_run=a.dry_run) for t in targets]
    return _report(ctx, changes, a.dry_run, None)


def _snippet(ctx: Ctx) -> int:
    a = ctx.args
    adapter = mc.BY_ID[a.client]
    text = mc.snippet(adapter, endpoint_url(ctx), name=a.name, token=a.token)
    if ctx.json:
        _emit_json({"client": adapter.id,
                    "location": str(adapter.path()) if adapter.path() else None,
                    "snippet": text})
        return 0
    if adapter.path():
        ctx.console(stderr=True).print(f"[dim]# merge into {adapter.path()}[/]")
    print(text)
    return 0
