#!/usr/bin/env bash
# Phase 85: daily update watch for the panel's own tools (alert only, never upgrades)
# and the 60s danger-notification timer (advisor notices -> panel + desktop notify-send).
# Installs cloak-panel-updates.service/.timer (daily 09:15) and
# cloak-panel-notify.service/.timer (every 60s).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs

if [ ! -x "$OPT_DIR/venv/bin/python" ]; then
  fail "venv missing: run phase 70 first"
fi
if [ ! -f "$OPT_DIR/backend/app/updates.py" ]; then
  fail "updates module missing: run phase 70 first"
fi
if [ ! -f "$OPT_DIR/backend/app/notify.py" ]; then
  fail "notify module missing: run phase 70 first"
fi

install -m 0644 "$REPO_DIR/install/files/cloak-panel-updates.service" /etc/systemd/system/cloak-panel-updates.service
install -m 0644 "$REPO_DIR/install/files/cloak-panel-updates.timer" /etc/systemd/system/cloak-panel-updates.timer
manifest_add updates "/etc/systemd/system/cloak-panel-updates.service"
manifest_add updates "/etc/systemd/system/cloak-panel-updates.timer"

install -m 0644 "$REPO_DIR/install/files/cloak-panel-notify.service" /etc/systemd/system/cloak-panel-notify.service
install -m 0644 "$REPO_DIR/install/files/cloak-panel-notify.timer" /etc/systemd/system/cloak-panel-notify.timer
manifest_add updates "/etc/systemd/system/cloak-panel-notify.service"
manifest_add updates "/etc/systemd/system/cloak-panel-notify.timer"

systemctl daemon-reload
systemctl enable --now cloak-panel-updates.timer
ok "cloak-panel-updates.timer enabled (daily 09:15)"
systemctl enable --now cloak-panel-notify.timer
ok "cloak-panel-notify.timer enabled (every 60s)"

log "running the first update check now"
if timeout 300 systemctl start cloak-panel-updates.service; then
  ok "cloak-panel-updates.service completed"
else
  warn "first update check did not finish cleanly (check: journalctl -u cloak-panel-updates.service)"
fi
if [ -s "$STATE_DIR/updates.json" ]; then
  ok "state written: $STATE_DIR/updates.json"
else
  warn "no $STATE_DIR/updates.json yet — the Updates page will show defaults until a check succeeds"
fi

log "running the first danger-notification pass now"
if timeout 60 systemctl start cloak-panel-notify.service; then
  ok "cloak-panel-notify.service completed"
else
  warn "first notify pass did not finish cleanly (check: journalctl -u cloak-panel-notify.service)"
fi
log "phase 85 done"
