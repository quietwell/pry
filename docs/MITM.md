# mitm_manage — HTTPS interception of a lab VM

Fiddler/mitmproxy-style interception with a **temporary system-root CA**, built so
that everything it installs is removed again — even if the agent, the
orchestrator, the network or the VM itself dies. For defensive inspection of lab
machines you own.

Design and rationale: [docs/plans/2026-11-30-mitm-system-root.md](plans/2026-11-30-mitm-system-root.md).

## Enable

```yaml
# configs/local.yaml (gitignored)
security:
  allow_mitm: true        # off by default; start/renew refuse without it
mitm:
  proxy_host: ""          # "" = the local interface that routes to the target
  proxy_port: 8877
  max_ttl_s: 14400
  grace_s: 120
  retention_days: 7
  allow_reveal: true
```

```powershell
cd orchestrator
uv sync --extra mitm      # installs mitmproxy (the proxy engine)
```

The machine must have trust `lab` (`machines_manage(action='set', machine=..., trust='lab')`).
There is **no `force` override** for MITM.

## Use

```text
mitm_manage(action='start', scope_domains=['example.com'], ttl_s=1800)
mitm_manage(action='status')
mitm_manage(action='flows', host='*.example.com')          # secrets redacted
mitm_manage(action='flow', id=12, reveal=['headers'])      # explicit, logged
mitm_manage(action='har')
mitm_manage(action='renew', ttl_s=1800)                    # never past the CA's notAfter
mitm_manage(action='stop')                                 # residue=[] means verified clean
mitm_manage(action='audit')                                # residue report; purge=true sweeps
```

Only the listed domains (and their subdomains) are intercepted; all other TLS is
passed through as opaque TCP. Clients that pin certificates fail and show up in
`flows` with an `error` (`client_tls_handshake_failed: ...`). Clients that don't use
the Windows certificate store (Firefox/NSS, Java) are not intercepted.

## What gets installed on the target

| What | Where | Removed by |
|---|---|---|
| CA cert (public only) | `LocalMachine\Root` | `stop`, janitor, `purge` |
| System proxy + `ProxySettingsPerUser=0` policy | HKLM Internet Settings, WinHTTP | `stop`, janitor (only if still our value, else `proxy_drift`) |
| QUIC block rule (UDP 443), optional | Windows Firewall `PRY-MITM-<id>-quic` | `stop`, janitor, `purge` |
| Journal + script | `C:\ProgramData\pry\mitm\` | `stop`, janitor |
| Janitor task `PRY-MITM-<id>` (SYSTEM, every minute + startup) | Task Scheduler | last, after a verified-clean teardown |

The private key never leaves the orchestrator host (`artifacts/mitm/<session>/ca/`,
restricted ACL, destroyed at stop and swept at startup).

## Why a failed cleanup is harmless

* The CA carries a **critical NameConstraints** limited to your scope domains —
  Windows refuses leaves for anything else, even with a leaked key.
* Its validity ends at `ttl + 5 min`; the target refuses to install a root that lives
  longer than `mitm.max_ttl_s`.
* The janitor needs no pry component alive: it tears down on expiry, on reboot, or
  when the proxy has been unreachable for `grace_s`, and keeps retrying every minute
  until the machine verifies clean.
* If the proxy dies, the orchestrator ends the session immediately (fail-open).
* `audit` / `purge` find and remove anything left, by name, if the journal is gone.

## Live-validation status

The target script and session logic are unit-tested (`tests/mitm/`) against a
throwaway cert store and registry root. On 2026-11-30 the target script and a real
mitmdump were also driven live on the bare-metal lab rig (details in the plan §11):
root install/removal, NameConstraints enforcement, scheduled-task janitor (TTL expiry
and dead-proxy teardown with no pry component alive), firewall/ACL/WinHTTP legs,
proxy-drift reporting, journal-less sweep, and interception from curl, PowerShell and a
Chromium browser. The machine-wide proxy needs the binary
`Connections\DefaultConnectionSettings` blob (the plain `ProxyServer` strings are
ignored); the script writes and restores it.

Also verified through the `mitm_manage` MCP tool: start/traffic/redaction/reveal/stop,
mitmdump killed mid-session (clean in seconds), and the orchestrator killed mid-session
(the target janitor cleans up alone, no CA key left on the host).

Not yet exercised live: a reboot with an active session (the agent refuses to reboot
while a user is logged on) and stopping the agent service mid-session.

Multi-homed targets: the proxy accepts every IPv4 address the target reports, not just
the address the agent is reached on. A client that finishes the TLS handshake and then
rejects the key by pinning leaves no flow record.
