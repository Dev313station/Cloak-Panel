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

mkdir -p "$OPT_DIR/frontend"
rm -rf "$OPT_DIR/frontend/dist"
cp -a "$REPO_DIR/frontend/dist" "$OPT_DIR/frontend/dist"
ok "frontend copied to $OPT_DIR/frontend/dist"

# Desktop user the panel should look at for browsers / home residue.
printf 'CP_DESK_USER=%s\n' "${DESK_USER:-station313}" > "$CONF_DIR/api.env"
chmod 0640 "$CONF_DIR/api.env"
chown root:root "$CONF_DIR/api.env"
manifest_add api "$CONF_DIR/api.env"
ok "env file: $CONF_DIR/api.env (CP_DESK_USER=${DESK_USER:-station313})"

install -m 0755 "$REPO_DIR/install/files/cloak-panel" /usr/local/bin/cloak-panel
manifest_add api "/usr/local/bin/cloak-panel"

if [ -n "${DESK_USER:-}" ] && [ "$DESK_USER" != "root" ]; then
  DESK_HOME="$(getent passwd "$DESK_USER" | cut -d: -f6)"
  if [ -n "${DESK_HOME:-}" ] && [ -d "$DESK_HOME" ]; then
    install -d -m 0755 "$DESK_HOME/.local/share/applications"
    install -m 0644 "$REPO_DIR/install/files/cloak-panel.desktop" "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
    chown "$DESK_USER:" "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
    manifest_add api "$DESK_HOME/.local/share/applications/cloak-panel.desktop"
    ok "desktop entry + CLI installed (user $DESK_USER)"
  fi
fi

install -m 0644 "$REPO_DIR/install/files/cloak-panel-api.service" /etc/systemd/system/cloak-panel-api.service
manifest_add api "/etc/systemd/system/cloak-panel-api.service"
systemctl daemon-reload
# enable --now keeps an already-running unit on the OLD code; always restart after copying files
systemctl enable cloak-panel-api
systemctl restart cloak-panel-api
wait_http "$API_URL/api/health" 20 || true
systemctl is-active --quiet cloak-panel-api || { journalctl -u cloak-panel-api -n 30 --no-pager || true; fail "cloak-panel-api not active"; }
curl -fsS "$API_URL/api/health" >/dev/null || fail "API health check failed"
ok "cloak-panel-api active at $API_URL"
log "phase 80 done"
