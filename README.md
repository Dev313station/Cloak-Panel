# Cloak Panel

A local-first concealment and trace-erasure dashboard for a personal Parrot OS
machine. Bilingual UI — Arabic (RTL, default) and English (LTR) — with an
in-app toggle, loopback-only API, no telemetry.

- **Version:** 1.0.0
- **Author:** Dev313station
- **License:** [MIT](LICENSE)
- **العربية:** [README.ar.md](README.ar.md)

> Use it only on systems and networks you own or have written permission to
> test with. The trace eraser is an evidence-producing tool for authorized
> lab work, not a promise of forensic irreversibility.

## What it controls

| Module | What the panel does | Tools it drives |
|---|---|---|
| WireGuard + kill-switch | Bring `wg-quick` tunnels up/down; fail-closed nftables kill-switch (`inet cloak_killswitch`) | `wg`, `wg-quick`, `nft` |
| Anonymity (AnonSurf/Tor) | Start/stop AnonSurf; shows Tor/proxychains state; refuses to run alongside WireGuard | `anonsurf`, `tor`, `proxychains` |
| Identity (MAC) | Per-connection randomization policy and manual MAC change | `nmcli`, `macchanger` |
| Encrypted DNS | Toggle dnscrypt-proxy with `/etc/resolv.conf` backup and rollback | `dnscrypt-proxy` |
| Browsers + firejail | Detects Firefox / Mullvad / Tor Browser, validates firejail profiles, previews the launch command | `firejail` |
| Exposure check | Nine weighted opsec checks with a 0–100 exposure score, explicit level/verdict, fix hints + optional explicit IP echo (`ipinfo.io`) | — |
| Smart assistant + notifications | Notes/actions from panel state (`/api/advisor`), in-panel bell and desktop `notify-send` alerts for critical/high conditions | `notify-send` |
| Trace eraser | Scan → plan → **human approval** → clean → before/after evidence | `journalctl`, `shred`, `fstrim` |
| No-trace session | tmpfs workspace in RAM, browser launch preview, wipe on stop | `mount`, `systemd-run` |
| Post-session verification | Re-scans residue after a session or a cleaning run | — |
| Services / Updates | Fixed allow-list `systemctl` start/stop/restart and read-only update watch | `systemctl`, `apt` |
| Compatibility | One card per layer (how it works, live state, compatible/conflicts), a compatibility matrix, and active conflicts with confirmed fix buttons (`/api/compatibility`) | — |
| Presets | One-click vetted combinations of compatible layers (trusted tunnel, Tor cloak, emergency hardening, no-trace session) with live status, conflict stopping, full rollback and audit (`/api/presets`) | — |

## Architecture

- **Backend** — Python 3.11+ / FastAPI / uvicorn / SQLite (stdlib). Runs as root
  because it drives firewall, DNS, MAC, mount and journal operations; every
  external command is executed as an argv list with no shell
  (`app/exec_safe.py`).
  - Public: `GET /api/health` → `{ok, app, version, time}` and `GET /api/meta`
    (app name, version, repo links, listen address).
  - Everything else requires `Authorization: Bearer <token>` or `X-CP-Token`.
  - Token lives in `/etc/cloak-panel/token` (mode 600, root only).
- **Frontend** — React 18 + TypeScript + Vite 6 + Tailwind v4 + TanStack Query.
  Pages: Overview, WireGuard, Anonymity, Identity, DNS, Browsers, Exposure,
  Trace, Session, Services, Compatibility, Presets, Advisor, Updates, Guide. Arabic default,
  English toggle (`localStorage.cp_lang`, `localStorage.cp_token`).
- **Storage** — `/var/lib/cloak-panel/panel.db` (audit hash chain, approvals,
  evidence rows), `/var/lib/cloak-panel/evidence/<run_id>/`, session workspaces
  under `/var/lib/cloak-panel/sessions/`, and `updates.json`.
- **Security headers** — CSP, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy` on every response.

## Trace eraser: human approval is mandatory

1. **Scan** (`GET /api/trace/scan`) lists categories and residue size without
   touching anything.
2. **Plan** (`POST /api/trace/plan`) is valid for 30 minutes.
3. **Approve** (`POST /api/trace/approve`) for the restricted categories
   `journal` and `system_logs` requires typing the literal phrase
   `CLEAN-SYSTEM-LOGS`. Approvals are single-use, bound to `(run_id, category)`
   and expire after 15 minutes.
4. **Run** (`POST /api/trace/run`) cleans only the selected categories. Each run
   writes `before.json` and `after.json` (file paths, sizes, SHA-256) into
   `/var/lib/cloak-panel/evidence/<run_id>/` and records their digests in
   `panel.db`.
5. **Verify** (`GET /api/trace/verify`) re-scans for residue.

Protected prefixes that the eraser **never** touches include both panels' state
and evidence (`/var/log/defense-panel`, `/var/lib/defense-panel`,
`/var/log/cloak-panel`, `/var/lib/cloak-panel`, `/opt/cloak-panel`,
`/etc/cloak-panel` and their defense-panel counterparts). Every action appends
to the hash-chained audit log.

## Guarantees and limits

- **Kill-switch** affects only its own `inet cloak_killswitch` table, exempts
  `lo`, the WireGuard interface (the first `/etc/wireguard/*.conf` is used
  when no tunnel is active; optional `iface` in the request body), DHCP, the
  tunnel's own endpoint (`daddr <ip> udp dport <port>`, resolved from the
  WireGuard config), and the lab interfaces/CIDRs (`aitools-lab`, `vboxnet`,
  `virbr`, `docker`, `podman`, `10.90.0.0/24`, `192.168.56.0/24`). It can be
  enabled without an active tunnel (fail-closed: all other outbound traffic is
  blocked), and bringing a tunnel down does **not** remove it — disable it
  manually or via the AnonSurf switch flow.
- **Presets and the shared layer lock:** every preset (apply/stop) and every
  direct layer action (WireGuard, kill-switch, AnonSurf, encrypted DNS, session,
  allow-listed services) takes one process-wide exclusive lock, so a preset can
  never interleave with a manual toggle; the second caller gets `409`. A preset
  stops its conflicting layers first, applies its own in order, verifies the
  result, and on any failure restores the previous state (tunnel, kill-switch
  binding, encrypted DNS, AnonSurf) — the failure response still carries the
  full step and rollback lists. Presets are device-wide, not lab-only.
- **Mutual exclusion:** AnonSurf cannot start while WireGuard is up (and vice
  versa), nor while the kill-switch or encrypted DNS (`dnscrypt-proxy`) is
  active; the backend still refuses (`409` with `conflict`/`killswitch`/
  `dnscrypt`); the UI asks to stop/disable whatever conflicts first, then
  starts AnonSurf. Encrypted DNS cannot be enabled while AnonSurf is active.
  The Compatibility tab (`/api/compatibility`) shows live states, the matrix
  and active conflicts with confirmed one-click fixes.
- **WireGuard:** private keys and preshared keys are never returned by the API.
  If the kill-switch fails after `wg-quick up`, the tunnel is rolled back; if
  the config has an endpoint but it cannot be resolved to an IP, the tunnel is
  brought back down instead of leaving it silently blocked by the kill-switch.
- **Browsers** are never launched by the API — the panel only previews the
  command.
- **DNS** writes a backup (`/var/lib/cloak-panel/resolv.conf.bak`) before
  switching `/etc/resolv.conf` and restores it on failure or disable.
- The panel does not encrypt disks or swap, does not upgrade packages, and an
  unencrypted disk means "erased" data may still be recoverable. It reduces
  traces and produces evidence; it does not guarantee a clean slate.

## Install (needs sudo)

```bash
cd frontend && npm install && npm run build && cd ..   # build the UI once
sudo bash install/install.sh --phase 10                # tools, firejail profiles, proxychains -> Tor
sudo bash install/install.sh --phase 70                # backend + venv + API token
sudo bash install/install.sh --phase 80                # built UI + API on 127.0.0.1:8788 + CLI + KDE icon
sudo bash install/install.sh --phase 85                # daily update watch (alert only)
sudo bash install/install.sh --phase 90                # read-only verification (see note)
# or all phases: sudo bash install/install.sh --all
```

- Phase 85 installs two timers: `cloak-panel-updates.timer` (daily 09:15) and
  `cloak-panel-notify.timer` (every 60s, `python -m app.notify`).
- Phase 90 only reads state. Its sole POSTs are two deliberately invalid
  probes (`/api/trace/run` and `/api/trace/approve` without a plan) that must
  be rejected with `422` and create nothing.
- Token: `sudo cat /etc/cloak-panel/token`, then open `http://127.0.0.1:8788`
  and type it once in the login page (or `cloak-panel open`).
- CLI: `cloak-panel open|status|start|stop|restart|logs|update-check|token`.
- Each phase records what it added in
  `/var/lib/cloak-panel/manifests/<phase>.manifest`.
- Uninstall: `sudo bash install/uninstall.sh` (keeps `/var/lib/cloak-panel`;
  `PURGE_STATE=1` removes audit + evidence too).

## Panel update notification

`GET /api/updates` only **reads** the cached `/var/lib/cloak-panel/updates.json`.
A fresh check (tool packages via apt + latest GitHub release of this repository,
read-only, through `curl`) runs from the daily `cloak-panel-updates.timer`
(09:15) or on demand with `POST /api/updates/refresh` (`cloak-panel
update-check`). Disable the GitHub call with `CP_PANEL_UPDATE_CHECK=0`.
Upgrading is always manual: `git pull`, then phases `70`, `80`, `90`.

## Smart assistant and danger notifications

- `GET /api/advisor` builds notices and safe one-click actions from live panel
  state (WireGuard, AnonSurf, kill-switch, DNS, services, exposure) with
  severities `critical`/`high`/`medium`/`info`.
- `cloak-panel-notify.timer` runs `python -m app.notify` every 60s. Each
  active `critical`/`high` notice is stored in the `notification` table
  (pruned to 500 rows), recorded in the audit chain (`notify.danger`), and
  sent to the desktop with `notify-send` as the desktop user (`runuser`, no
  shell). Notifications are de-duplicated per condition with a 6-hour cooldown
  (`CP_NOTIFY_COOLDOWN=21600`); the cooldown resets once the condition clears.
  Disable desktop alerts with `CP_NOTIFY_DESKTOP=0` in
  `/etc/cloak-panel/api.env` (the in-panel bell still works).
- Endpoints: `GET /api/notifications` (`{unread, items}`),
  `POST /api/notifications/{id}/read`, `POST /api/notifications/read-all`.
  The bell in the header polls every 15s and shows a toast for new alerts.

## Presets

`GET /api/presets` returns the four built-in presets with a live status
(`active`, `partial`, `ready`, `blocked`). `POST /api/presets/{id}/apply`
(optional body `{"name": "<wireguard-config>"}`) and `POST
/api/presets/{id}/stop` mutate layers, are token-protected, audited
(`presets.apply` / `presets.stop`) and hold the shared layer lock. A preview of
what will be stopped/started is shown before confirming. Presets are device-wide
— stop the layers yourself before working in a lab.

## Development

Build the UI once before `make bundle` / `make verify` (`install/bundle.sh`
and phase 80 require `frontend/dist`). The backend test env needs the dev
requirements (`pip install -r requirements-dev.txt`).

```bash
make lint-sh      # bash -n on install/*.sh + py_compile install/patcher.py
make lint-i18n    # frontend i18n gate
make test         # backend pytest (unit + static install checks)
make bundle       # tarball + sha256 in dist/
make verify       # all of the above
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
