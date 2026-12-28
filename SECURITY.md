# Security Policy

## Scope

Cloak Panel is a local, single-user tool for a personal machine. It exposes one
loopback-only HTTP service (`127.0.0.1:8788`) and drives privileged commands
(firewall, DNS, MAC, mounts, journald) as root — so security issues are taken
seriously.

## Reporting a vulnerability

- Open a private security advisory on GitHub (Repository → Security →
  Advisories → Report a vulnerability) for this repository.
- Do not open a public issue for anything that could bypass the token check,
  the human-approval gate, the protected-prefix list, or the service
  allow-list.
- Include the version (`/api/health`), reproduction steps, and expected vs
  actual behavior. Please do not attach real tokens, private keys, or host
  logs containing personal data.

## Design invariants (what should never break)

1. **API authentication** — every endpoint except `GET /api/health`,
   `GET /api/meta`, and the static UI requires the token from
   `/etc/cloak-panel/token` (constant-time comparison). The token file is
   mode 600, root only, and never logged.
2. **Trace eraser approval gate** — `journal` and `system_logs` require a valid
   plan and a single-use approval token bound to `(run_id, category)`, created
   only by typing the exact phrase `CLEAN-SYSTEM-LOGS`. Evidence
   (`before.json` / `after.json` with SHA-256) is written for every run.
3. **Protected prefixes** — the eraser never touches either panel's state,
   evidence, config, or deployed code.
4. **No shell** — external commands are executed as argv lists
   (`app/exec_safe.py`); user input never reaches a shell string.
5. **Service allow-list** — only `cloak-panel-api.service`, `tor.service`, and
   `dnscrypt-proxy.service`, and only `start` / `stop` / `restart`.
6. **No secret disclosure** — WireGuard private keys and preshared keys are
   never returned by the API.
7. **Conflict guards** — WireGuard and AnonSurf are mutually exclusive (the API
   refuses with `409` and `conflict`; the UI confirms stopping the other layer
   first), AnonSurf refuses to start while the kill-switch or encrypted DNS
   (`dnscrypt-proxy`) is active (`409` with `killswitch` / `dnscrypt`), and
   encrypted DNS is refused while AnonSurf is running. `GET /api/compatibility`
   is read-only and lists the same conflicts (`conflict.*` notices).
8. **Read-only update check** — no automatic downloads or upgrades; the GitHub
   call can be disabled with `CP_PANEL_UPDATE_CHECK=0`.
9. **Audit log** — every state-changing action is appended to a hash-chained
   SQLite audit log (`/var/lib/cloak-panel/panel.db`).
10. **Fail-closed kill-switch** — bringing a WireGuard tunnel down never removes
    the kill-switch, and it can be enabled without an active tunnel (all
    outbound traffic except loopback, DHCP, the allowed interface and lab
    networks is blocked).
11. **Notifications** — `notify-send` runs as the desktop user via `runuser`
    with an argv list (no shell); notification text comes only from panel
    state, never from API request input. `CP_NOTIFY_DESKTOP=0` disables desktop
    alerts; critical/high notices are de-duplicated with a 6-hour cooldown
    (`CP_NOTIFY_COOLDOWN`).

## Out of scope

- An attacker who already has root on the machine.
- The security properties of upstream tools (WireGuard, Tor, dnscrypt-proxy,
  firejail, AnonSurf) themselves.
- Whether an operating system retains data after deletion on unencrypted media.

## Supported versions

Only the latest release on `main` receives fixes.
