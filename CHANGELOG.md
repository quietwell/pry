# Changelog

All notable changes to pry are documented in this file.

## Released

### 0.0.2 - 2026-11-30

- `tls_manage`: observe-only TLS plaintext capture without certificates or a proxy. `pry_tlscap.dll` is injected into a target process and hooks Schannel (`EncryptMessage`/`DecryptMessage`) and OpenSSL (`SSL_read`/`SSL_write`) with MinHook. `install`/`remove`/`list`/`stream`, plus `http` to reassemble HTTP request/response pairs or export HAR. Gated by `security.allow_tls_capture` (off by default); umagent only; 64-bit targets; the NSS pack is a stub.
- `net_manage trace`: ETW network trace (`start`/`pull`/`stop`) over new provider presets: `kernel_network`, `dns_client`, `wininet`, `wininet_capture`, `webio`, `winhttp`. Binary event properties such as HTTP bodies are decoded as base64 (8 KiB cap).
- Plugins: fix `script_manage run` for kernel/user-target plugins by aliasing the resolved views as bare `kernel`/`user` keys; new `driver_candidates` plugin shortlists BYOVD-class drivers by import table.
- `scripts/update_target.py` pushes `pry_tlscap.dll` with every umagent swap (or alone via `--component tlscap`); `deploy_to_vm.ps1` ships it too. The umagent and DLL must be deployed together.

### 0.0.1 - 2026-11-29

- `pry` CLI: `pry clients list|add|remove|snippet` registers pry with Claude Code, Claude Desktop, opencode, Kilo, Cursor, Devin, Antigravity and pi (comment-preserving edits, backups, `--dry-run`).
- `pry start|stop|restart|status|logs|open` lifecycle shortcuts; bare `pry` prints an overview.
- Claude Desktop extension (`configs/mcp_clients/pry.mcpb`) rewritten as a dependency-free stdio bridge: survives orchestrator restarts/downtime, reconnects and refreshes tools on its own, no console window.
- `scripts/install_claude_desktop.ps1` is now a wrapper around `pry clients`.
- Agent: fix console-username over-read in host info.
- Dashboard redesign; docs for the CLI, the extension and troubleshooting.

### 0.0.0

- Initial release.
