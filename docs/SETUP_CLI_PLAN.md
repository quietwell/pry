# Plan: one-command `pry setup`

Status: steps 1 (`pry` CLI skeleton + `pry clients`) and 2 (lifecycle shortcuts) are implemented, and the Claude Desktop extension bridge (`configs/mcp_clients/pry.mcpb`) has been rewritten; the rest is a proposal.

## Goal

One command takes a fresh Windows box to a working pry install, the way
`opencode install` and similar MCP installers do:

```powershell
irm https://raw.githubusercontent.com/<owner>/pry/main/install.ps1 | iex   # first time
uv run pry setup                                                          # from a clone
```

It asks only what it can't detect, shows each stage with a spinner and a
✓ / ✗ / skipped line, can be re-run safely (idempotent, resumable), and has
a non-interactive mode for CI and scripted lab rebuilds.

Decisions already made:

- **Scope:** the full pipeline (host checks → build → sign → deploy → driver
  gate → config → client registration → autostart). Every stage can be
  skipped.
- **Entry points:** a `pry` Python CLI with a `setup` subcommand, plus an
  `install.ps1` bootstrap.
- **UI:** `questionary` (arrow-key selects, checkboxes, confirms) and `rich`
  (step headers, spinners, summary table).
- **Clients:** Claude Code, Claude Desktop, opencode, Cursor, Kilo, Devin,
  Antigravity, pi.

## User flow

```
$ pry setup

  pry setup  ·  orchestrator 0.0.0

  ◆ Host checks
    ✓ Windows 11 x64          ✓ uv 0.9.x          ✓ Python 3.12 (uv-managed)
    ✓ VS 2022 C++ tools       ✓ CMake 3.30        ✗ WDK not found
    ✓ vcpkg grpc (D:\vcpkg)

  ? What do you want to set up?            (space to toggle)
    ◉ Orchestrator (deps, config, autostart)
    ◯ Build user-mode agent + tools
    ◯ Build + sign kernel driver           (needs WDK, unavailable)
    ◉ Deploy to a lab VM
    ◉ Register MCP clients

  ? Lab VM name                 lab2
  ? Lab VM address              192.168.56.10
  ? Reach it over               › WinRM   ssh
  ? Trust level                 › lab   restricted   untrusted
  ⚠ 192.168.56.10 is outside authorized_targets; add 192.168.56.0/24? (Y/n)

  ? Register pry in which clients?   (detected ones are pre-ticked)
    ◉ Claude Code     (claude CLI found)
    ◉ Claude Desktop  (%APPDATA%\Claude exists)
    ◉ opencode        (~/.config/opencode exists)
    ◯ Cursor          (not detected)
    ...

  ? Start the orchestrator automatically?  › logon task   service   no

  ◆ Orchestrator deps     ⠋ uv sync --extra dev ...           ✓ 14s
  ◆ Build                 ✓ build.ps1 -Target user           ✓ 3m12s
  ◆ Deploy → lab2         ✓ copied 4 files, services started
  ◆ Config                ✓ wrote configs\local.yaml (backup: local.yaml.bak-2026...)
  ◆ Clients               ✓ claude-code  ✓ claude-desktop  ✓ opencode
  ◆ Autostart             ✓ logon task "Pry Orchestrator"
  ◆ Verify                ✓ /health ok  ✓ MCP lists 34 tools  ✓ lab2.user connected

  Done. Restart Claude Desktop to pick up pry.
  Dashboard: http://127.0.0.1:8766
```

## Command surface

New console script `pry` (keep `pry-server` as is; `pry serve` is an alias
for it). `setup` is one command of many: the rest are shortcuts for the
scripts and URLs you reach for day to day, so nobody has to remember
`orchestrator\.venv\Scripts\python.exe scripts\update_target.py
--component all` again. Running bare `pry` prints status plus the most
common next commands (like `git` with no args, but useful).

Global flags on every command: `--config <path>` (default
`configs\local.yaml`, or `PRY_CONFIG`), `--json` (machine-readable output
for scripts and agents), `-v/--verbose`, `--no-color`.

### Setup and health

| Command | Does | Wraps |
|---|---|---|
| `pry setup` | The wizard. `--yes`, `--answers file.yaml`, `--only stage,...`, `--skip stage,...`, `--resume`, `--dry-run`. | everything below |
| `pry doctor` | Host prerequisites, config validation (`config_warnings`), port clashes, `/health`, MCP `tools/list`, client registrations, agent reachability per machine. Read-only; prints a fix hint per ✗. `--fix` offers to run the matching fix. | — |
| `pry version` | Orchestrator `SERVER_VERSION`, git commit, ABI/proto version, and each connected agent's build. | `/health`, `X-Pry-Server-Version` |
| `pry uninstall` | Remove client entries, logon task/service, optionally `.venv` and `artifacts\setup`. Never touches findings or `local.yaml` without asking. | — |

### Orchestrator lifecycle

| Command | Does | Wraps |
|---|---|---|
| `pry serve [--takeover]` | Run in the foreground (today's `pry-server`). | `pry.server:main` |
| `pry start` | Start in the background if not already listening; wait for the port; non-zero exit on failure. | `start_orchestrator.ps1` logic |
| `pry stop` / `pry restart` | Stop the process holding the MCP port (or the service, if installed); refuses a process whose command line doesn't look like pry unless `--force`. restart = stop + start. Handy after editing tool code. | `_takeover` logic in `server.py` |
| `pry status` | Running? pid, uptime, MCP/dashboard URLs, connected views, peers, warnings. | `/health`, dashboard API |
| `pry logs [-f] [--err] [-n 100]` | Tail `orchestrator-boot.log` / `.err` / `pry.log`. | — |
| `pry open [dashboard\|logs\|artifacts\|config]` | Open the dashboard in the browser (adds `?token=` when `mcp.auth_token` is set), or the folder/file in Explorer/editor. | — |
| `pry autostart [task\|service\|off]` | Install or remove autostart. | `install_orchestrator_service.ps1` |

### Lab machines

| Command | Does | Wraps |
|---|---|---|
| `pry machine list` | Machines from YAML + `artifacts\targets.json`: host, ports, trust, reachable, agent/driver version. | `machines_manage(list)` data |
| `pry machine add <name>` | The wizard's "lab VM" questions alone: `machines:` entry, `authorized_targets`, optional deploy. | config stage |
| `pry machine set <name> key=value...` / `pry machine rm <name>` | Edit/remove an entry (host change after a NIC lease flap, trust level). | — |
| `pry machine ping <name>` | TCP + authenticated gRPC health check on both views. | agent client |
| `pry machine connect <name> [--views both]` | Connect through the running orchestrator so the dashboard and agents see it. | `target_manage(connect)` |
| `pry machine token rotate <name>` | New token, push it to the agent, update `local.yaml`. | `update_target.py` channel |

### Build and deploy

| Command | Does | Wraps |
|---|---|---|
| `pry build [all\|user\|driver\|orchestrator]` | Build with live step output and a summary of failed steps. | `build.ps1` |
| `pry sign` | Test-sign the driver (creates the cert on first run). | `sign_driver.ps1` |
| `pry deploy <machine>` | First-time deploy over WinRM/ssh with the token from config. | `deploy_to_vm.ps1` |
| `pry update <machine> [agent\|umagent\|driver\|driver_mapper\|all]` | Push new builds through the agent channel, with rollback. `--build` builds first. | `update_target.py` |
| `pry gate <machine>` | Driver verification gate. | `verify_roundtrip.ps1` |
| `pry kdnet <machine>` | Enable KDNET on the target. | `enable_kdnet.ps1` |

### Clients

| Command | Does |
|---|---|
| `pry clients list` | Table: client, detected, registered, URL matches, config path. |
| `pry clients add [names...] [--url] [--token] [--stdio-fallback]` | Register without the wizard. Replaces `install_claude_desktop.ps1` (kept as a 3-line shim calling `pry clients add claude-desktop`). |
| `pry clients remove [names...]` | Unregister. |
| `pry clients snippet <name>` | Print the ready-to-paste JSON for a client (from `configs/mcp_clients/`), with the real URL/token filled in. |

### Working with the MCP surface

| Command | Does | Wraps |
|---|---|---|
| `pry tools [name] [--verb v]` | List tools, or one tool's verbs and worked example, from the running server. Same text the model sees. | `target_manage(tool_index)`, `<tool>(action='actions')` |
| `pry call <tool> <action> [k=v...]` | Call any MCP tool from the shell and print the envelope (`--json` for raw). Useful for scripting and for checking a tool without an LLM in the loop. | MCP client over `/mcp` |
| `pry smoke [--machine m]` | End-to-end smoke test of the endpoint (and a machine, if given). | `smoke_mcp.py`, `e2e_scenario.py` |
| `pry parity <machine> --pid N` | Kernel-vs-user view cross-check. | `parity_check.py` |

### Findings and artifacts

| Command | Does | Wraps |
|---|---|---|
| `pry findings [list\|search <q>\|show <id>]` | Browse the knowledge base from the shell. | `FindingsLedger` (read-only, direct SQLite) |
| `pry report [--machine m] [--out file]` | Generate a findings report. | `findings/report.py` |
| `pry artifacts [list\|clean --older-than 30d]` | List spill/dumps/ingested artifacts with size; clean old spill files (asks first, uses the recycle bin). | — |

### Config

| Command | Does |
|---|---|
| `pry config show [key]` | Effective config (YAML + defaults), tokens redacted via `pry._redact`. |
| `pry config validate` | Parse and print `config_warnings`; non-zero exit on any. |
| `pry config edit` | Open `local.yaml` in `$EDITOR`/notepad, then validate. |
| `pry config set key=value` | Set one dotted key (`security.allow_delete=true`), with backup and validation. |

Scope note: lifecycle, machine, build/deploy and clients commands ship with
the setup work (they share the same code). The MCP-surface, findings and
config commands are thin and can follow in a second pass.

Shell completion: `pry completion powershell >> $PROFILE` (argparse +
`shtab`, or hand-written for PowerShell's `Register-ArgumentCompleter`),
completing command names, machine names and tool names.

## Stages

Each stage is a small class with the same shape, so the wizard, `--only`,
`--resume` and `doctor` all drive the same code:

```python
class Stage(Protocol):
    id: str                                  # "deps", "build", "deploy", ...
    title: str
    def detect(self, ctx) -> StageState      # done / needed / unavailable(reason)
    def questions(self, ctx) -> list[Question]
    def run(self, ctx, answers) -> StageResult
```

| # | id | Detect | Run | Reuses |
|---|---|---|---|---|
| 1 | `host` | OS, admin rights, uv, VS C++ (vswhere), CMake, WDK, vcpkg + grpc, IDA / Ghidra / JDK (optional) | nothing; marks dependent stages unavailable with a fix hint | — |
| 2 | `deps` | `.venv` exists and lockfile is in sync (`uv sync --check`) | `uv sync --extra dev --extra codegen` (+ `ghidra` / `yara` extras if chosen) | — |
| 3 | `build` | build outputs exist and are newer than sources (cheap mtime check) | `scripts\build.ps1 -Target user\|all` | build.ps1 |
| 4 | `sign` | `Pry Test Signing` cert present, `.sys` signed | `scripts\sign_driver.ps1` | sign_driver.ps1 |
| 5 | `deploy` | agent answers on `host:port` with our token | `scripts\deploy_to_vm.ps1 -Computer … -Token …` | deploy_to_vm.ps1 |
| 6 | `gate` | — (always offered after a driver deploy) | `scripts\verify_roundtrip.ps1 -Computer …` | verify_roundtrip.ps1 |
| 7 | `config` | `configs\local.yaml` exists and parses with no warnings | write/merge it (see below) | `pry.config.load_config` for validation |
| 8 | `clients` | per client: entry present and URL matches | merge entry (see below) | — |
| 9 | `autostart` | logon task / `PryOrchestrator` service exists | register logon task running `start_orchestrator.ps1`, or `install_orchestrator_service.ps1` (needs elevation) | both scripts |
| 10 | `verify` | — | start the orchestrator if not running, GET `/health`, MCP `tools/list`, `target_manage connect` to the new machine | `scripts\smoke_mcp.py` logic |

PowerShell scripts stay the source of truth for build and deploy. The
wizard runs them with `powershell -NoProfile -ExecutionPolicy Bypass -File
…`, streams their output into a collapsible log pane (rich `Live`), and
writes the full log to `artifacts\setup\<timestamp>.log`. On failure it
prints the last 30 lines and the log path.

Order matters only through data: `deploy` needs the token that `config`
writes, so the token is generated in the answer phase, before any stage
runs, and handed to both.

## Config writing (`configs\local.yaml`)

- **First run:** write a compact file with only what the wizard asked
  (`machines.<name>`, `security.authorized_targets`, `mcp`, `ida`/`ghidra`
  if chosen), with a header comment pointing at `configs\example.yaml` for
  every other knob. Defaults in `PryConfig` cover the rest.
- **Re-run:** load with `yaml.safe_load`, merge only the keys the wizard
  owns, back up to `local.yaml.bak-<ts>` first, and show a diff before
  writing. PyYAML drops comments, so say so in the confirm prompt. If
  keeping comments matters, switch this one module to `ruamel.yaml`
  (round-trip mode); that adds a third dependency.
- **Validation:** after writing, run `load_config()` and fail the stage on
  any `config_warnings`.
- **Token:** `secrets.token_urlsafe(32)`. Note that `deploy_to_vm.ps1`
  currently builds its fallback token with `Get-Random`, which is not
  cryptographically secure; the wizard always passes `-Token`, and the
  script's fallback should move to
  `[Security.Cryptography.RandomNumberGenerator]` as part of this work.
- **Optional MCP auth:** if the user turns on `mcp.auth_token`, store it as
  `${PRY_MCP_TOKEN}` in the YAML, set the user env var, and pass the
  bearer header to every client entry that supports headers. Warn for
  clients that don't.

## Client registration

One module, `pry/setup/clients.py`, with a table of adapters:

```python
@dataclass
class ClientAdapter:
    id: str                       # "claude-desktop"
    label: str
    detect: Callable[[], bool]    # app dir / binary present
    config_path: Callable[[], Path] | None
    via_cli: list[str] | None     # e.g. ["claude", "mcp", "add", ...]
    entry: Callable[[str, str | None], dict]   # (url, token) -> JSON entry
    key_path: tuple[str, ...]     # ("mcpServers",) or ("mcp",)
```

| Client | Mechanism | User-scope location | Entry shape |
|---|---|---|---|
| Claude Code | `claude mcp add --transport http --scope user pry <url>` (remove + add to update) | managed by the CLI | — |
| Claude Desktop | JSON merge | `%APPDATA%\Claude\claude_desktop_config.json` | `mcpServers.pry = {type: http, url}`; `--stdio-fallback` → `npx mcp-remote` |
| opencode | JSON merge | `~/.config/opencode/opencode.json` | `mcp.pry = {type: remote, url, enabled: true}` |
| Cursor | JSON merge | `~/.cursor/mcp.json` | `mcpServers.pry = {type: http, url}` |
| Kilo | JSON merge | `~/.config/kilo/kilo.json` or `kilo.jsonc` | `mcp.pry = {type: remote, url, enabled: true}` |
| Devin | JSON merge | `%APPDATA%\devin\mcp_config.json` | as in `configs/mcp_clients/devin.mcp_config.json` |
| Antigravity | JSON merge | `~/.gemini/config/mcp_config.json` | as in `antigravity.mcp_config.json` |
| pi | JSON merge | `~/.pi/agent/mcp.json` | as in `pi.mcp.json` |

The entry builders live in code; `tests/test_cli_clients.py` asserts
they match the templates in `configs/mcp_clients/`, so the two can't drift.
JSON files are edited by `pry/cli/jsonc.py`, which splices only the `pry`
member into the original text: comments, key order and formatting
survive, and every edit is re-parsed and checked before it is written.
An existing `npx mcp-remote` bridge entry is kept unless `--http` is
passed.

Merge rules (same for every JSON client, ported from
`install_claude_desktop.ps1`):

1. Refuse to touch a file that doesn't parse; tell the user which file.
   JSONC (comments, trailing commas) is parsed and kept as is.
2. Back up to `<file>.bak-<ts>` before writing.
3. Replace only the `pry` key; keep every other key and the key order.
4. Write UTF-8 without BOM, atomically (temp file + `os.replace`).
5. Print a "restart X" hint for clients that need it.

Project-scope files already committed in the repo (`.mcp.json`,
`.kilo/kilo.json`, `opencode.json`, …) are left alone; the wizard only
writes user scope, and says so.

**Claude Desktop extension.** `pry clients` manages the config-file entry
(`mcpServers.pry`). The recommended Desktop route is the extension,
`configs/mcp_clients/pry.mcpb`: a dependency-free stdio bridge that stays up
while the orchestrator is down and reconnects by itself, so it needs no
`npx mcp-remote`. The two are alternatives, not a pair. The wizard (step 5 of the
suggested order of work below) should offer to install the extension (double-click
or Settings → Extensions) and, when the user does, remove a duplicate
`mcpServers.pry` entry with `pry clients remove claude-desktop`.

## Bootstrap (`install.ps1` at repo root)

Short, readable, no clever one-liners. It:

1. Checks Windows x64 and PowerShell 5.1+.
2. Installs uv if missing (the official `astral.sh/uv/install.ps1`), after
   telling the user and asking.
3. Checks for git; if missing, points to `winget install Git.Git` and stops.
4. Clones the repo to `-Dir` (default `$HOME\pry`), or `git pull` if it
   already exists there.
5. Runs `uv run --project orchestrator pry setup @args`.
6. Puts a `pry.cmd` shim on `PATH` (for example `%USERPROFILE%\.local\bin`)
   that runs `orchestrator\.venv\Scripts\pry.exe`, so plain `pry` works in a
   new shell. `uv sync` installs the command but does not put it on `PATH`, so
   without this step `pry` is "not recognized".

Params: `-Dir`, `-Ref` (branch/tag), `-Yes`, `-Answers <file>`. Document a
"download, read, then run" variant next to the `irm | iex` line, since the
target audience is security folks who will (rightly) want to read it first.

## Code layout

```
orchestrator/src/pry/
  cli/
    __init__.py          # `pry` entry: argparse tree, global flags, --json output helper
    lifecycle.py         # start/stop/restart/status/logs/open, bare `pry` (done; autostart later)
    proc.py              # netstat/tasklist/taskkill/sc.exe helpers         (done)
    endpoints.py         # MCP/dashboard URLs + bearer-aware JSON GET       (done)
    machine.py           # machine list/add/set/rm/ping/connect/token
    buildops.py          # build/sign/deploy/update/gate/kdnet (wrap scripts via setup/ps.py)
    clients_cmd.py       # clients list/add/remove/snippet   (done)
    mcp_clients.py       # ClientAdapter table + add/remove/status (done)
    jsonc.py             # comment-preserving JSON/JSONC edits   (done)
    mcp_cmd.py           # tools/call/smoke/parity (small MCP HTTP client)
    findings_cmd.py      # findings/report/artifacts
    config_cmd.py        # config show/validate/edit/set
    doctor.py
  setup/
    __init__.py
    wizard.py            # answer phase → stage loop → summary; --yes/--answers/--resume
    ui.py                # questionary + rich wrappers; plain fallback when not a TTY
    context.py           # SetupContext: repo root, paths, answers, state file
    state.py             # artifacts/setup/state.json — completed stages + answer hash
    detect.py            # host probes (vswhere, cmake, WDK, vcpkg, uv, IDA, JDK)
    ps.py                # run a .ps1 with streamed output + log file
    stages/
      host.py deps.py build.py sign.py deploy.py gate.py
      config.py clients.py autostart.py verify.py   # clients stage calls pry.cli.mcp_clients
install.ps1
```

`pyproject.toml`:

```toml
dependencies = [ ..., "questionary>=2.0", "rich>=13" ]

[project.scripts]
pry-server = "pry.server:main"
pry = "pry.cli:main"
```

Keep `questionary`/`rich` imports inside `pry.setup` and `pry.cli` so
`pry-server` startup doesn't pay for them.

## Non-interactive mode

- `--answers answers.yaml` gives every prompt's value by question id
  (`machine.name`, `machine.host`, `clients: [claude-code, opencode]`, …).
  A missing required answer is an error, never a prompt.
- `--yes` takes detected/default values and fails on any question that has
  no default (machine host).
- No TTY (piped, CI) behaves like `--yes`, and `ui.py` falls back to plain
  line output with no spinners.
- `pry setup --dry-run` prints the stage plan and the files it would write,
  and changes nothing.

## Testing

- Unit: each `ClientAdapter` merge against fixture files (empty, missing,
  other servers present, invalid JSON, JSONC with comments, existing `pry`
  entry with a stale URL). Use `tmp_path` + monkeypatched `APPDATA` /
  `HOME`.
- Unit: config writer — first-run output parses with zero
  `config_warnings`; re-run merge keeps unrelated keys; CIDR auto-add.
- Unit: stage graph — `--only`, `--skip`, `--resume` pick the right stages;
  unavailable host prerequisites skip dependent stages with a reason.
- Wizard: drive it with `--answers` and stub `ps.run` so no PowerShell or
  network runs; snapshot the summary.
- Manual: one real run on a clean Windows VM (bootstrap → full pipeline →
  Claude Code lists pry tools).
- CI: the existing ruff/mypy/pytest jobs cover the new package; no new job.

## Docs

- README "Installation": lead with the one-liner and `pry setup`; move the
  current manual steps under "Manual setup".
- README "Connecting a client": `pry clients add` first, then the raw
  snippets.
- `configs/mcp_clients/README.md`: note that `pry clients` reads these
  templates.

## Suggested order of work

1. `pry` CLI skeleton (argparse tree, `--json`, `--config`) +
   `pry clients list|add|remove|snippet` (smallest useful slice; replaces
   `install_claude_desktop.ps1`).
2. Lifecycle shortcuts: `serve/start/stop/restart/status/logs/open`.
3. `pry doctor` + `pry version` (host detection + health probe).
4. Config stage + `pry machine list|add|set|rm|ping` + `pry config`.
5. Wizard shell with deps / config / clients / autostart / verify stages
   (orchestrator-only setup works end to end). The clients stage offers the
   Desktop extension and removes a duplicate config entry (see Client
   registration).
6. `pry build|sign|deploy|update|gate|kdnet` and the matching wizard
   stages, plus the secure-token fix in `deploy_to_vm.ps1`.
7. `install.ps1` bootstrap (including the `pry` PATH shim) + README rewrite.
8. Second pass: `pry tools|call|smoke|parity`, `pry findings|report|artifacts`,
   `pry machine connect|token rotate`, shell completion, `pry uninstall`.

Each step is its own commit (`setup: …`, `cli: …`, `scripts: …`).

## Open points

- Comment-preserving YAML (ruamel) or the PyYAML backup + diff approach.
- Whether `autostart` defaults to the logon task (no elevation) or the
  service (survives logout, needs admin, has the 1053 bounce noted in
  `install_orchestrator_service.ps1`). Proposed default: logon task.
- Deploying needs WinRM or ssh to the VM already working; the wizard can
  test reachability and explain, but not set that up on the VM.
