#!/usr/bin/env bash
# Uninstall cloak-panel services, units and files.
#   sudo bash install/uninstall.sh                 # keep /var/lib/cloak-panel (audit + evidence)
#   PURGE_STATE=1 sudo bash install/uninstall.sh   # also delete state, evidence and token
# APT packages are never removed here (they are shared with the desktop/other panels).
set -uo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

log "stopping and disabling panel units"
for u in cloak-panel-notify.timer cloak-panel-notify.service cloak-panel-api cloak-panel-updates.timer cloak-panel-updates.service; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
for u in cloak-panel-api.service cloak-panel-updates.service cloak-panel-updates.timer cloak-panel-notify.service cloak-panel-notify.timer; do
  rm -f "/etc/systemd/system/$u"
done
systemctl daemon-reload || true

log "restoring proxychains config from .cp-orig backups"
for f in /etc/proxychains4.conf /etc/proxychains.conf; do
  if [ -f "${f}.cp-orig" ]; then
    cp -a "${f}.cp-orig" "$f" && rm -f "${f}.cp-orig"
    ok "restored $f"
  fi
done

log "removing CLI, desktop entry and deployed files"
rm -f /usr/local/bin/cloak-panel
if [ -n "${DESK_USER:-}" ] && [ "$DESK_USER" != "root" ]; then
  DESK_HOME="$(getent passwd "$DESK_USER" | cut -d: -f6 2>/dev/null || true)"
  if [ -n "${DESK_HOME:-}" ]; then
    rm -f "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
  fi
fi
rm -rf "$OPT_DIR" "$CONF_DIR" "$LOG_DIR"

log "unmounting any active no-trace session workspaces"
for m in "$STATE_DIR"/sessions/*/work; do
  if [ -d "$m" ] && mountpoint -q "$m" 2>/dev/null; then
    umount "$m" && ok "unmounted $m"
  fi
done

if [ "${PURGE_STATE:-0}" = "1" ]; then
  rm -rf "$STATE_DIR"
  ok "removed $STATE_DIR (panel.db, evidence, plans, sessions)"
else
  warn "kept $STATE_DIR (audit log + evidence) — delete it manually or rerun with PURGE_STATE=1"
fi

log "apt packages left installed (remove manually if unwanted):"
echo "  wireguard-tools dnscrypt-proxy firejail proxychains4 tor anonsurf macchanger bleachbit libimage-exiftool-perl mat2"
log "uninstall done"
