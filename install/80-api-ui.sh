#!/usr/bin/env bash
# Phase 80: built frontend + API service on 127.0.0.1:8788 + CLI + desktop entry
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs

if [ ! -f "$REPO_DIR/frontend/dist/index.html" ]; then
  fail "frontend not built: run (cd $REPO_DIR/frontend && npm install && npm run build) first"
fi
if [ ! -f "$OPT_DIR/backend/app/main.py" ] || [ ! -x "$OPT_DIR/venv/bin/python" ]; then
  fail "backend missing: run phase 70 first"
fi
if [ -z "${DESK_USER:-}" ] || ! getent passwd "$DESK_USER" >/dev/null 2>&1; then
  fail "cannot determine the desktop user (run with sudo as your normal user, or set DESK_USER=...)"
fi

mkdir -p "$OPT_DIR/frontend"
rm -rf "$OPT_DIR/frontend/dist"
cp -a "$REPO_DIR/frontend/dist" "$OPT_DIR/frontend/dist"
chown -R root:root "$OPT_DIR/frontend"
chmod -R go-w "$OPT_DIR/frontend"
ok "frontend copied to $OPT_DIR/frontend/dist (root-owned, not writable by others)"

# Desktop user the panel should look at for browsers / home residue.
( umask 027; printf 'CP_DESK_USER=%s\n' "$DESK_USER" > "$CONF_DIR/api.env" )
chown root:root "$CONF_DIR/api.env"
chmod 0640 "$CONF_DIR/api.env"
manifest_add api "$CONF_DIR/api.env"
ok "env file: $CONF_DIR/api.env (CP_DESK_USER=$DESK_USER)"

install -m 0755 "$REPO_DIR/install/files/cloak-panel" /usr/local/bin/cloak-panel
manifest_add api "/usr/local/bin/cloak-panel"

DESK_HOME="$(getent passwd "$DESK_USER" | cut -d: -f6)"
if [ -n "${DESK_HOME:-}" ] && [ -d "$DESK_HOME" ]; then
  for d in "$DESK_HOME/.local" "$DESK_HOME/.local/share" "$DESK_HOME/.local/share/applications"; do
    if [ ! -d "$d" ]; then
      install -d -m 0755 "$d"
      chown "$DESK_USER:" "$d"
    fi
  done
  install -m 0644 "$REPO_DIR/install/files/cloak-panel.desktop" "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
  chown "$DESK_USER:" "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
  manifest_add api "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
  ok "desktop entry + CLI installed (user $DESK_USER)"
fi

install -m 0644 "$REPO_DIR/install/files/cloak-panel-api.service" /etc/systemd/system/cloak-panel-api.service
manifest_add api "/etc/systemd/system/cloak-panel-api.service"
systemctl daemon-reload
# enable --now keeps an already-running unit on the OLD code; always restart after copying files
systemctl enable cloak-panel-api
systemctl restart cloak-panel-api
for _ in $(seq 1 20); do
  systemctl is-active --quiet cloak-panel-api && curl -fsS -m 2 "$API_URL/api/health" >/dev/null 2>&1 && break
  sleep 1
done
systemctl is-active --quiet cloak-panel-api || { journalctl -u cloak-panel-api -n 30 --no-pager || true; fail "cloak-panel-api not active"; }
curl -fsS -m 5 "$API_URL/api/health" >/dev/null || fail "API health check failed"
ok "cloak-panel-api active at $API_URL"
log "phase 80 done"
