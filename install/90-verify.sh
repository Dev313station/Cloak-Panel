#!/usr/bin/env bash
# Phase 90: end-to-end verification (read-only checks only — no concealment toggles,
# no trace commands; nothing here modifies the network, logs, or system state).
set -uo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

PASS=0
FAILN=0
pass() { PASS=$((PASS+1)); printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
flunk() { FAILN=$((FAILN+1)); printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; }
check() { if eval "$2" >/dev/null 2>&1; then pass "$1"; else flunk "$1"; fi; }

TOK="$(cat "$CONF_DIR/token" 2>/dev/null || true)"
AUTH_OK="Authorization: Bearer $TOK"
API="$API_URL"

log "== 1. tools installed"
for t in wg dnscrypt-proxy firejail tor anonsurf macchanger nmcli nft bleachbit exiftool mat2; do
  check "tool present: $t" "command -v $t"
done
check "tool present: proxychains (4 or classic)" "command -v proxychains4 || command -v proxychains"

log "== 2. services active"
check "service active: cloak-panel-api" "systemctl is-active --quiet cloak-panel-api"
check "timer active: cloak-panel-updates.timer" "systemctl is-active --quiet cloak-panel-updates.timer"

log "== 3. files, profiles, token"
check "token file present" "test -s $CONF_DIR/token"
check "token file mode 600" "test \"\$(stat -c '%a' $CONF_DIR/token)\" = 600"
check "env file present (desktop user)" "test -s $CONF_DIR/api.env"
check "backend deployed" "test -f $OPT_DIR/backend/app/main.py"
check "venv python present" "test -x $OPT_DIR/venv/bin/python"
check "frontend dist deployed" "test -f $OPT_DIR/frontend/dist/index.html"
check "CLI installed: /usr/local/bin/cloak-panel" "test -x /usr/local/bin/cloak-panel"
for name in firefox mullvad-browser tor-browser; do
  check "firejail profile: ${name}" "test -f $CONF_DIR/profiles/${name}.profile"
  for line in private-tmp seccomp quiet; do
    check "profile ${name} has: ${line}" "grep -q '^${line}\$' $CONF_DIR/profiles/${name}.profile"
  done
done
check "proxychains routes via Tor 9050" "grep -q 'socks5 127.0.0.1 9050' /etc/proxychains4.conf /etc/proxychains.conf"

log "== 4. API (read-only endpoints)"
check "health endpoint" "curl -fsS $API/api/health"
check "health reports app cloak-panel" "curl -fsS $API/api/health | grep -q '\"app\":\"cloak-panel\"'"
check "overview requires token (401)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' $API/api/overview)\" = 401"
check "overview with token (200)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' -H '$AUTH_OK' $API/api/overview)\" = 200"
check "UI index served" "curl -fsS $API/ | grep -q 'id=\"root\"'"
check "security header X-Frame-Options: DENY" "curl -sS -D - -o /dev/null $API/api/health | grep -qi 'x-frame-options: deny'"
check "security header Content-Security-Policy" "curl -sS -D - -o /dev/null $API/api/health | grep -qi 'content-security-policy:'"
check "unknown API path (404)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' $API/api/does-not-exist)\" = 404"
check "services API requires token (401)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' $API/api/services)\" = 401"
check "services API with token (200)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' -H '$AUTH_OK' $API/api/services)\" = 200"
check "services API lists cloak-panel-api.service" "curl -fsS -H '$AUTH_OK' $API/api/services | grep -q 'cloak-panel-api.service'"
check "wireguard API requires token (401)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' $API/api/wireguard)\" = 401"
check "wireguard API with token (200)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' -H '$AUTH_OK' $API/api/wireguard)\" = 200"
check "dns API returns status (200)" "curl -fsS -H '$AUTH_OK' $API/api/dns | grep -q 'dnscrypt_installed'"
check "opsec API returns a score (200)" "curl -fsS -H '$AUTH_OK' $API/api/opsec | grep -q '\"score\"'"
check "browsers API (200)" "curl -fsS -H '$AUTH_OK' $API/api/browsers | grep -q 'firejail_installed'"
check "session API (200)" "curl -fsS -H '$AUTH_OK' $API/api/session | grep -q '\"session\"'"
check "trace scan (200)" "curl -fsS -H '$AUTH_OK' $API/api/trace/scan | grep -q 'CLEAN-SYSTEM-LOGS'"
check "trace run without categories rejected (422)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H '$AUTH_OK' -d '{}' $API/api/trace/run)\" = 422"
check "trace approve with bogus plan rejected (422)" "test \"\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H '$AUTH_OK' -d '{\"run_id\":\"none\",\"category\":\"journal\",\"confirm\":\"x\"}' $API/api/trace/approve)\" = 422"
check "updates API returns tools (200)" "curl -fsS -H '$AUTH_OK' $API/api/updates | grep -q '\"tools\"'"
check "audit API returns chain (200)" "curl -fsS -H '$AUTH_OK' $API/api/audit | grep -q '\"chain\"'"
check "audit chain intact" "curl -fsS -H '$AUTH_OK' $API/api/audit | grep -q '\"ok\":true'"

log "== 5. update watch state"
check "updates.json valid JSON" "python3 -c 'import json,sys; json.load(open(sys.argv[1]))' $STATE_DIR/updates.json"
check "updates.json lists tool packages" "grep -q 'wireguard-tools' $STATE_DIR/updates.json"

log "== 6. CLI"
check "CLI help works" "cloak-panel --help | grep -q 'cloak-panel open'"
check "CLI status works" "cloak-panel status"

echo
echo "== verify result: ${PASS} PASS, ${FAILN} FAIL =="
echo "UI: $API  token: sudo cat $CONF_DIR/token  (type it once in the login page)"
[ "$FAILN" -eq 0 ]
