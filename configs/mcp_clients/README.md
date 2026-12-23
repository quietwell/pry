# MCP client registration snippets

Pry exposes one streamable-HTTP MCP endpoint (default
`http://127.0.0.1:8765/mcp`). Every MCP-capable LLM front-end takes the same
URL — only the wrapper JSON differs. Drop the matching snippet into the
client's config, restart it, and the pry tool surface shows up.

Anything sensitive (bearer tokens, target IPs) stays in the orchestrator's
`configs/*.yaml` — the client only sees `127.0.0.1:8765`. Do not add auth or
target info here.

`pry clients add <client>` (see the main README) writes the same entries
into each client's user-scope config for you. Its entry shapes are kept in
step with the files here by `tests/test_cli_clients.py`, so a change to a
template must be made in `orchestrator/src/pry/cli/mcp_clients.py` too.

## Files

| Client               | File                              | Where it goes                                                                 |
|----------------------|-----------------------------------|-------------------------------------------------------------------------------|
| Claude Code (CLI)    | `claude_code.mcp.json`            | Project root as `.mcp.json` (already committed one layer up); or user scope via `claude mcp add` |
| Claude Desktop       | `claude_desktop.config.json`      | `%APPDATA%\Claude\claude_desktop_config.json` (Win) / `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) |
| Claude Desktop (extension) | `pry.mcpb` (source: `pry-extension/`) | Double-click `pry.mcpb`, or Settings → Extensions → Install. A dependency-free stdio bridge: it stays up while the orchestrator is down and reconnects by itself. Use it *instead of* the config-file entry (`pry clients remove claude-desktop`), not both. Rebuild after editing: zip `manifest.json`, `icon.png` and `server/index.js` into `pry.mcpb` (or `npx @anthropic-ai/mcpb pack pry-extension pry.mcpb`). |
| Kilo                 | `kilo.json`                       | Repo root as `.kilo/kilo.json` (already committed)                            |
| Cursor               | `cursor.mcp.json`                 | Repo root as `.cursor/mcp.json`, or global at `~/.cursor/mcp.json`            |
| Devin                | `devin.mcp_config.json`           | Repo root as `.devin/mcp_config.json` (already committed); or `devin mcp add -s project pry http://127.0.0.1:8765/mcp`; user scope at `%APPDATA%\devin\mcp_config.json` (Win) / `~/.config/devin/mcp_config.json` |
| Antigravity          | `antigravity.mcp_config.json`     | Repo root as `.agents/mcp_config.json` & `.agents/skills/` (already committed); user scope at `~/.gemini/config/mcp_config.json` |
| pi.dev               | `pi.mcp.json`                     | Repo root as `.pi/mcp.json` (already committed; pi prompts for project trust on first use); user scope at `~/.pi/agent/mcp.json`; or `pi mcp add -l`. SSE transport is refused — stick to HTTP streamable or stdio. Skill at `.agents/skills/pry/SKILL.md` is auto-discovered. |
| opencode             | `opencode.json`                   | Repo root as `opencode.json` (already committed) — opencode walks cwd → git root and merges with `~/.config/opencode/opencode.json`. Skill at `.agents/skills/pry/SKILL.md` is auto-discovered (opencode natively honors `.agents/skills/`, `.claude/skills/`, `.opencode/skills/`). |

To add a new client:
1. Drop a template file here matching that client's expected schema.
2. Add a row to the table above.
3. If the client auto-discovers a project-scope file (like Kilo or Claude Code),
   commit the top-level file too (`.<client>/config.json` or `.mcp.json`).

## Claude Desktop extension

`pry.mcpb` is a Claude Desktop extension built from [`pry-extension/`](pry-extension/)
(`manifest.json`, `icon.png`, `server/index.js`, version 0.0.1). It is a
dependency-free Node stdio bridge to the orchestrator's streamable-HTTP endpoint,
run by Desktop's built-in Node.

Settings, shown in Desktop's extension settings:

| Setting       | Env var          | Default                    | Notes                                                       |
|---------------|------------------|----------------------------|-------------------------------------------------------------|
| MCP endpoint  | `PRY_MCP_URL`    | `http://127.0.0.1:8765/mcp` | Match `mcp.bind`, `mcp.port` and `mcp.path` in `configs\local.yaml` |
| Bearer token  | `PRY_MCP_TOKEN`  | empty                      | Only when `mcp.auth_token` is set                           |

Behaviour when the orchestrator is down or restarts:

- The connector stays up. `ping` is answered locally, the tool, prompt and
  resource lists come back empty, and other calls return an error that tells
  you to run `pry start`.
- It retries about every 5 seconds. Once the orchestrator answers again, or
  after `pry restart` (which expires the session, so the endpoint returns 404),
  it re-initializes and sends `list_changed`, so Desktop refreshes the tools
  without a restart.

Versioning: bump `"version"` in `pry-extension/manifest.json` and the `VERSION`
constant in `pry-extension/server/index.js` together, so the version shown in
Desktop matches the file. Then rebuild from `configs\mcp_clients\`:

```powershell
npx @anthropic-ai/mcpb pack pry-extension pry.mcpb
```

Troubleshooting:

- Desktop runs its own installed copy, not the file in this repo. On an MSIX
  install that copy lives under
  `%LOCALAPPDATA%\Claude-Data\<pkg>\Claude Extensions\local.mcpb.pry.pry`
  (it can also appear under the `Packages` folder). Editing or rebuilding
  `pry.mcpb` changes nothing until the extension is reinstalled.
- To reinstall: uninstall the extension in Settings → Extensions, install the new
  `pry.mcpb`, restart Desktop, and check the version shown in Settings.
- Log: `%APPDATA%\Claude\logs\mcp-server-Pry.log`, or the MSIX-virtualized
  equivalent of that path.
- Two sets of tools, `mcp__pry__*` and `mcp__Pry__*`, in a Code-tab chat: the
  second one is this extension. The two are different peers to the
  orchestrator, so locks taken through one are foreign to the other. Turn the
  extension off for Code chats, or in Settings → Extensions if pry is only used
  there.
- "Server disconnected", "Version negotiation failed: the connection closed
  during the server/discover probe" and a console window on chat switch are
  symptoms of the old `npx mcp-remote` setup. The bridge fixes all three. If
  you still see them, a leftover `pry` entry from that setup is probably still
  in `claude_desktop_config.json`; `pry clients remove claude-desktop` removes it.
