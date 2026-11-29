# Changelog

All notable changes to pry are documented in this file.

## Released

### 0.0.1 - 2026-11-29

- `pry` CLI: `pry clients list|add|remove|snippet` registers pry with Claude Code, Claude Desktop, opencode, Kilo, Cursor, Devin, Antigravity and pi (comment-preserving edits, backups, `--dry-run`).
- `pry start|stop|restart|status|logs|open` lifecycle shortcuts; bare `pry` prints an overview.
- Claude Desktop extension (`configs/mcp_clients/pry.mcpb`) rewritten as a dependency-free stdio bridge: survives orchestrator restarts/downtime, reconnects and refreshes tools on its own, no console window.
- `scripts/install_claude_desktop.ps1` is now a wrapper around `pry clients`.
- Agent: fix console-username over-read in host info.
- Dashboard redesign; docs for the CLI, the extension and troubleshooting.

### 0.0.0

- Initial release.
