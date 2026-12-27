#!/usr/bin/env bash
# Phase 85: daily update watch for the panel's own tools (alert only, never upgrades).
# Installs cloak-panel-updates.service (oneshot) + cloak-panel-updates.timer (daily 09:15).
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

install -m 0644 "$REPO_DIR/install/files/cloak-panel-updates.service" /etc/systemd/system/cloak-panel-updates.service
install -m 0644 "$REPO_DIR/install/files/cloak-panel-updates.timer" /etc/systemd/system/cloak-panel-updates.timer
manifest_add updates "/etc/systemd/system/cloak-panel-updates.service"
manifest_add updates "/etc/systemd/system/cloak-panel-updates.timer"

systemctl daemon-reload
systemctl enable --now cloak-panel-updates.timer
ok "cloak-panel-updates.timer enabled (daily 09:15)"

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
log "phase 85 done"
