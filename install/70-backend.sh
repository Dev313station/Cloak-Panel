#!/usr/bin/env bash
# Phase 70: deploy backend to /opt/cloak-panel, venv, API token
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs
mkdir -p "$OPT_DIR/backend"

log "copying backend to $OPT_DIR/backend"
rm -rf "$OPT_DIR/backend/app"
cp -a "$REPO_DIR/backend/app" "$OPT_DIR/backend/app"
cp -a "$REPO_DIR/backend/requirements.txt" "$OPT_DIR/backend/requirements.txt"
find "$OPT_DIR/backend" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true

if [ ! -x "$OPT_DIR/venv/bin/python" ]; then
  log "creating venv"
  if ! python3 -m venv "$OPT_DIR/venv"; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv || fail "python3-venv install failed"
    python3 -m venv "$OPT_DIR/venv"
  fi
fi
log "installing python requirements (runtime only)"
"$OPT_DIR/venv/bin/pip" install --quiet --disable-pip-version-check --no-cache-dir \
  -r "$OPT_DIR/backend/requirements.txt" || fail "pip install failed"
ok "venv ready: $OPT_DIR/venv"

# `cp -a` keeps the checkout's owner; root executes this code, so it must be
# root-owned and not group/other writable.
chown -R root:root "$OPT_DIR"
chmod -R go-w "$OPT_DIR"
ok "$OPT_DIR owned by root:root and not group/other writable"

if [ ! -s "$CONF_DIR/token" ] || [ -z "$(tr -d '[:space:]' < "$CONF_DIR/token")" ]; then
  log "generating API token"
  TOKEN_TMP="$(mktemp)"
  ( umask 077; python3 "$REPO_DIR/install/patcher.py" token > "$TOKEN_TMP" )
  install -m 0600 -o root -g root "$TOKEN_TMP" "$CONF_DIR/token"
  rm -f "$TOKEN_TMP"
fi
chown root:root "$CONF_DIR/token"
chmod 0600 "$CONF_DIR/token"
manifest_add backend "$CONF_DIR/token"
ok "token file: $CONF_DIR/token (mode 600, read with: sudo cat $CONF_DIR/token)"
log "phase 70 done"
