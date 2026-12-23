"""Register the pry MCP endpoint in MCP clients (user scope).

One ``ClientAdapter`` per client says where its user-scope config lives,
which key holds MCP servers and what a pry entry looks like. File-backed
clients are edited with ``jsonc`` (comments and formatting kept, a
timestamped backup first, atomic replace); Claude Code is driven through
its own ``claude mcp`` CLI because ``~/.claude.json`` is live state the
CLI rewrites constantly.

Project-scope files committed in the repo (``.mcp.json``,
``.kilo/kilo.json``, ``opencode.json`` ...) are never touched here.

The entry shapes mirror ``configs/mcp_clients/*.json``; a unit test keeps
the two in step.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import jsonc

DEFAULT_NAME = "pry"
DEFAULT_URL = "http://127.0.0.1:8765/mcp"


# ----------------------------------------------------------------- locations


def _home() -> Path:
    return Path(os.environ.get("USERPROFILE") or os.environ.get("HOME")
                or Path.home())


def _appdata() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA") or _home() / "AppData" / "Roaming")
    return _xdg_config()


def _xdg_config() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or _home() / ".config")


def _first_existing(*candidates: Path) -> Path:
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


def _which(exe: str) -> str | None:
    """``shutil.which`` plus ``~/.local/bin``, where native installers
    (Claude Code's among them) put binaries that may not be on PATH."""
    found = shutil.which(exe)
    if found:
        return found
    local = _home() / ".local" / "bin"
    for name in (f"{exe}.exe", f"{exe}.cmd", exe):
        if (local / name).is_file():
            return str(local / name)
    return None


# ------------------------------------------------------------------- entries


def _auth(token: str | None) -> dict[str, Any]:
    return {"headers": {"Authorization": f"Bearer {token}"}} if token else {}


def _http_entry(url: str, token: str | None) -> dict[str, Any]:
    return {"type": "http", "url": url, **_auth(token)}


def _remote_entry(url: str, token: str | None) -> dict[str, Any]:
    return {"type": "remote", "url": url, "enabled": True, **_auth(token)}


def _opencode_entry(url: str, token: str | None) -> dict[str, Any]:
    return {"type": "remote", "url": url, **_auth(token)}


def _devin_entry(url: str, token: str | None) -> dict[str, Any]:
    return {"url": url, "transport": "http"}


def _url_entry(url: str, token: str | None) -> dict[str, Any]:
    return {"url": url}


def stdio_fallback_entry(url: str) -> dict[str, Any]:
    """Claude Desktop builds without streamable HTTP: bridge via mcp-remote."""
    return {"command": "npx", "args": ["-y", "mcp-remote", url]}


@dataclass(frozen=True)
class ClientAdapter:
    id: str
    label: str
    # file-backed clients
    config_path: Callable[[], Path] | None = None
    key_path: tuple[str, ...] = ("mcpServers",)
    # where an earlier version of the client had it; an entry there moves
    old_key_path: tuple[str, ...] = ()
    entry: Callable[[str, str | None], dict[str, Any]] | None = None
    new_file_root: dict[str, Any] = field(default_factory=dict)
    # CLI-backed clients
    cli: str | None = None
    # detection: any of these binaries on PATH, or the config dir exists
    binaries: tuple[str, ...] = ()
    supports_token: bool = True
    restart_hint: str | None = None

    def path(self) -> Path | None:
        return self.config_path() if self.config_path else None

    def detected(self) -> bool:
        if any(_which(b) for b in self.binaries):
            return True
        p = self.path()
        return bool(p and p.parent.is_dir())


ADAPTERS: tuple[ClientAdapter, ...] = (
    ClientAdapter(
        id="claude-code", label="Claude Code", cli="claude",
        binaries=("claude",),
        restart_hint="start a new Claude Code session"),
    ClientAdapter(
        id="claude-desktop", label="Claude Desktop",
        config_path=lambda: _appdata() / "Claude" / "claude_desktop_config.json",
        entry=_http_entry,
        restart_hint="restart Claude Desktop"),
    ClientAdapter(
        id="opencode", label="opencode",
        config_path=lambda: _first_existing(
            *(_xdg_config() / "opencode" / n
              for n in ("opencode.json", "opencode.jsonc", "config.json"))),
        # opencode 1 had the servers directly under "mcp"
        key_path=("mcp", "servers"), old_key_path=("mcp",),
        entry=_opencode_entry,
        new_file_root={"$schema": "https://opencode.ai/config.json"},
        binaries=("opencode",),
        restart_hint="restart opencode"),
    ClientAdapter(
        id="kilo", label="Kilo",
        config_path=lambda: _first_existing(
            *(_xdg_config() / "kilo" / n for n in ("kilo.json", "kilo.jsonc"))),
        key_path=("mcp",), entry=_remote_entry,
        new_file_root={"$schema": "https://app.kilo.ai/config.json"},
        binaries=("kilo",),
        restart_hint="restart Kilo"),
    ClientAdapter(
        id="cursor", label="Cursor",
        config_path=lambda: _home() / ".cursor" / "mcp.json",
        entry=_http_entry, binaries=("cursor",),
        restart_hint="reload Cursor's MCP settings"),
    ClientAdapter(
        id="devin", label="Devin",
        config_path=lambda: _appdata() / "devin" / "mcp_config.json",
        entry=_devin_entry, binaries=("devin",), supports_token=False,
        restart_hint="restart Devin"),
    ClientAdapter(
        id="antigravity", label="Antigravity",
        config_path=lambda: _home() / ".gemini" / "config" / "mcp_config.json",
        entry=_url_entry, binaries=("antigravity",), supports_token=False,
        restart_hint="restart Antigravity"),
    ClientAdapter(
        id="pi", label="pi",
        config_path=lambda: _home() / ".pi" / "agent" / "mcp.json",
        entry=_url_entry, binaries=("pi",), supports_token=False,
        restart_hint="restart pi"),
)

BY_ID = {a.id: a for a in ADAPTERS}


def resolve(names: list[str]) -> list[ClientAdapter]:
    out: list[ClientAdapter] = []
    for n in names:
        a = BY_ID.get(n.lower())
        if a is None:
            raise KeyError(f"unknown client '{n}' (known: {', '.join(BY_ID)})")
        if a not in out:
            out.append(a)
    return out


# -------------------------------------------------------------------- status


@dataclass
class Status:
    client: str
    label: str
    detected: bool
    registered: bool
    url: str | None
    matches: bool
    location: str
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _entry_url(entry: Any) -> str | None:
    if not isinstance(entry, dict):
        return None
    for k in ("url", "serverUrl"):
        if isinstance(entry.get(k), str):
            return entry[k]
    args = entry.get("args")
    if isinstance(args, list):
        for a in args:
            if isinstance(a, str) and a.startswith("http"):
                return a
    return None


def status(adapter: ClientAdapter, url: str, name: str = DEFAULT_NAME) -> Status:
    if adapter.cli:
        return _cli_status(adapter, url, name)
    path = adapter.path()
    assert path is not None
    st = Status(adapter.id, adapter.label, adapter.detected(), False, None,
                False, str(path))
    if not path.exists():
        return st
    try:
        entry = _member(adapter, _read(path), name)
    except (OSError, jsonc.JsoncError) as exc:
        st.error = str(exc)
        return st
    if entry is not None:
        st.registered = True
        st.url = _entry_url(entry)
        st.matches = st.url == url
    return st


# --------------------------------------------------------------------- edits


@dataclass
class Change:
    client: str
    action: str              # added | updated | removed | unchanged | absent | skipped | failed
    location: str
    backup: str | None = None
    diff: str = ""
    message: str = ""
    restart_hint: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _member(adapter: ClientAdapter, text: str, name: str) -> Any:
    entry = jsonc.get_member(text, adapter.key_path, name)
    if entry is None and adapter.old_key_path:
        entry = jsonc.get_member(text, adapter.old_key_path, name)
    return entry


def _without_old(adapter: ClientAdapter, text: str, name: str) -> str:
    if not adapter.old_key_path:
        return text
    return jsonc.remove_member(text, adapter.old_key_path, name)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                               dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _backup(path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    dst = path.with_name(f"{path.name}.bak-{stamp}")
    shutil.copy2(path, dst)
    return dst


def _diff(path: Path, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile=str(path), tofile=str(path)))


def add(adapter: ClientAdapter, url: str, *, name: str = DEFAULT_NAME,
        token: str | None = None, transport: str | None = None,
        dry_run: bool = False) -> Change:
    """Add or update the entry.

    ``transport``: ``"stdio"`` writes the ``npx mcp-remote`` bridge (Claude
    Desktop builds without streamable HTTP), ``"http"`` the native entry,
    ``None`` keeps whichever form an existing entry already uses."""
    if adapter.cli:
        return _cli_add(adapter, url, name, token, dry_run)
    path = adapter.path()
    assert path is not None and adapter.entry is not None
    try:
        old = _read(path)
        if not old.strip() and adapter.new_file_root:
            old_for_edit = json.dumps(adapter.new_file_root, indent=2) + "\n"
        else:
            old_for_edit = old
        current = _member(adapter, old_for_edit, name)
        msgs: list[str] = []
        if transport is None:
            is_bridge = isinstance(current, dict) and "command" in current
            transport = "stdio" if is_bridge else "http"
            if is_bridge:
                msgs.append("kept the existing npx mcp-remote bridge "
                            "(--http switches to the native entry)")
        if transport == "stdio":
            entry = stdio_fallback_entry(url)
            if token:
                msgs.append("the stdio bridge carries no bearer token; add "
                            "--header to its args by hand")
        else:
            entry = adapter.entry(url, token if adapter.supports_token else None)
            if token and not adapter.supports_token:
                msgs.append(f"{adapter.label} has no header support here; "
                            "add the bearer token by hand")
        msg = "; ".join(msgs)
        if current == entry:
            return Change(adapter.id, "unchanged", str(path), message=msg)
        new = jsonc.set_member(_without_old(adapter, old_for_edit, name),
                               adapter.key_path, name, entry)
    except (OSError, jsonc.JsoncError) as exc:
        return Change(adapter.id, "failed", str(path),
                      message=f"{exc} - fix or move the file aside, nothing written")
    existed = current is not None
    if new == old:
        return Change(adapter.id, "unchanged", str(path), message=msg)
    action = "updated" if existed else "added"
    diff = _diff(path, old, new)
    if dry_run:
        return Change(adapter.id, action, str(path), diff=diff, message=msg)
    backup = str(_backup(path)) if path.exists() else None
    _write_atomic(path, new)
    return Change(adapter.id, action, str(path), backup=backup, diff=diff,
                  message=msg, restart_hint=adapter.restart_hint)


def remove(adapter: ClientAdapter, *, name: str = DEFAULT_NAME,
           dry_run: bool = False) -> Change:
    if adapter.cli:
        return _cli_remove(adapter, name, dry_run)
    path = adapter.path()
    assert path is not None
    if not path.exists():
        return Change(adapter.id, "absent", str(path))
    try:
        old = _read(path)
        new = jsonc.remove_member(_without_old(adapter, old, name),
                                  adapter.key_path, name)
    except (OSError, jsonc.JsoncError) as exc:
        return Change(adapter.id, "failed", str(path),
                      message=f"{exc} - nothing written")
    if new == old:
        return Change(adapter.id, "absent", str(path))
    diff = _diff(path, old, new)
    if dry_run:
        return Change(adapter.id, "removed", str(path), diff=diff)
    backup = str(_backup(path))
    _write_atomic(path, new)
    return Change(adapter.id, "removed", str(path), backup=backup, diff=diff,
                  restart_hint=adapter.restart_hint)


def snippet(adapter: ClientAdapter, url: str, *, name: str = DEFAULT_NAME,
            token: str | None = None) -> str:
    """Ready-to-paste text for one client."""
    if adapter.cli:
        return " ".join(_cli_add_argv("claude", url, name, token))
    assert adapter.entry is not None
    tree: Any = {name: adapter.entry(url, token if adapter.supports_token else None)}
    for part in reversed(adapter.key_path):
        tree = {part: tree}
    return json.dumps({**adapter.new_file_root, **tree}, indent=2)


# ------------------------------------------------------- Claude Code via CLI

_URL_RE = re.compile(r"https?://\S+")
_SCOPE_RE = re.compile(r"scope:\s*(\w+)", re.IGNORECASE)


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    # Run from the home dir so `claude mcp get` doesn't see this repo's
    # project-scope .mcp.json and report that as "registered".
    return subprocess.run(argv, capture_output=True, text=True, timeout=60,
                          cwd=_home(), encoding="utf-8", errors="replace")


def _cli_add_argv(exe: str, url: str, name: str, token: str | None) -> list[str]:
    argv = [exe, "mcp", "add", "--transport", "http", "--scope", "user",
            name, url]
    if token:
        argv += ["--header", f"Authorization: Bearer {token}"]
    return argv


def _cli_user_entry(exe: str, name: str) -> tuple[bool, str | None]:
    r = _run([exe, "mcp", "get", name])
    out = r.stdout + r.stderr
    if r.returncode != 0:
        return False, None
    scope = _SCOPE_RE.search(out)
    if scope and not scope.group(1).lower().startswith("user"):
        return False, None      # only a local/project entry; not ours
    m = _URL_RE.search(out)
    return True, m.group(0) if m else None


def _cli_status(adapter: ClientAdapter, url: str, name: str) -> Status:
    exe = _which(adapter.cli or "")
    st = Status(adapter.id, adapter.label, bool(exe), False, None, False,
                "claude mcp (user scope)")
    if not exe:
        return st
    try:
        st.registered, st.url = _cli_user_entry(exe, name)
    except (OSError, subprocess.SubprocessError) as exc:
        st.error = str(exc)
    st.matches = st.registered and st.url == url
    return st


def _cli_add(adapter: ClientAdapter, url: str, name: str, token: str | None,
             dry_run: bool) -> Change:
    loc = "claude mcp (user scope)"
    exe = _which(adapter.cli or "")
    if not exe:
        return Change(adapter.id, "skipped", loc,
                      message="claude CLI not on PATH; run: "
                              + " ".join(_cli_add_argv("claude", url, name, token)))
    try:
        registered, cur = _cli_user_entry(exe, name)
        if registered and cur == url and not token:
            return Change(adapter.id, "unchanged", loc)
        action = "updated" if registered else "added"
        if dry_run:
            return Change(adapter.id, action, loc)
        if registered:
            _run([exe, "mcp", "remove", "--scope", "user", name])
        r = _run(_cli_add_argv(exe, url, name, token))
    except (OSError, subprocess.SubprocessError) as exc:
        return Change(adapter.id, "failed", loc, message=str(exc))
    if r.returncode != 0:
        return Change(adapter.id, "failed", loc,
                      message=(r.stderr or r.stdout).strip())
    return Change(adapter.id, action, loc, restart_hint=adapter.restart_hint)


def _cli_remove(adapter: ClientAdapter, name: str, dry_run: bool) -> Change:
    loc = "claude mcp (user scope)"
    exe = _which(adapter.cli or "")
    if not exe:
        return Change(adapter.id, "skipped", loc, message="claude CLI not on PATH")
    try:
        registered, _ = _cli_user_entry(exe, name)
        if not registered:
            return Change(adapter.id, "absent", loc)
        if dry_run:
            return Change(adapter.id, "removed", loc)
        r = _run([exe, "mcp", "remove", "--scope", "user", name])
    except (OSError, subprocess.SubprocessError) as exc:
        return Change(adapter.id, "failed", loc, message=str(exc))
    if r.returncode != 0:
        return Change(adapter.id, "failed", loc,
                      message=(r.stderr or r.stdout).strip())
    return Change(adapter.id, "removed", loc, restart_hint=adapter.restart_hint)
