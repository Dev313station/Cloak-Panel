#!/usr/bin/env bash
# Phase 90: end-to-end verification.
# Read-only checks only: no concealment toggles, no cleaning, no service actions.
# The two POST probes (/api/trace/run and /api/trace/approve with bogus input)
# are expected to be rejected with 422 and create nothing.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

PASS=0
FAILN=0
SKIPN=0
pass() { PASS=$((PASS+1)); printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
flunk() { FAILN=$((FAILN+1)); printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; }
skip() { SKIPN=$((SKIPN+1)); printf '\033[1;33m[SKIP]\033[0m %s\n' "$*"; }

okf()   { local label="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else flunk "$label"; fi; }
warnf() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else skip "$label (optional/not on this host)"; fi; }
has()   { local label="$1" needle="$2"; shift 2; local out; out="$("$@" 2>/dev/null)"; if [[ "$out" == *"$needle"* ]]; then pass "$label"; else flunk "$label"; fi; }

API="$API_URL"
TOK="$(cat "$CONF_DIR/token" 2>/dev/null || true)"

api_pub()      { curl -fsS -m 15 "$API$1"; }
api_get()      { curl -fsS -m 15 -H "Authorization: Bearer $TOK" "$API$1"; }
api_get_long() { curl -fsS -m 45 -H "Authorization: Bearer $TOK" "$API$1"; }
code_noauth()  { curl -s -m 15 -o /dev/null -w '%{http_code}' "$API$1"; }
code_auth()    { curl -s -m 15 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOK" "$API$1"; }
expect() {  # expect <label> <want> <code_fn> <path>
  local label="$1" want="$2" fn="$3" path="$4" got
  got="$("$fn" "$path")"
  if [ "$got" = "$want" ]; then pass "$label"; else flunk "$label (got $got, want $want)"; fi
}
post_reject() {  # post_reject <label> <want> <path> <json>
  local label="$1" want="$2" path="$3" json="$4" got
  got="$(curl -s -m 15 -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -H "Authorization: Bearer $TOK" \
    -d "$json" "$API$path")"
  if [ "$got" = "$want" ]; then pass "$label"; else flunk "$label (got $got, want $want)"; fi
}
hdr() { curl -sS -m 15 -D - -o /dev/null "$API/api/health" 2>/dev/null; }
mode_is() { [ "$(stat -c '%a' "$1")" = "$2" ]; }
profile_ok() { grep -q "^${2}\$" "$CONF_DIR/profiles/${1}.profile"; }
pc_tor() { grep -q 'socks5 127.0.0.1 9050' /etc/proxychains4.conf /etc/proxychains.conf 2>/dev/null; }
opt_owned() {
  [ "$(stat -c '%U' "$OPT_DIR")" = root ] || return 1
  [ "$(stat -c '%U' "$OPT_DIR/backend/app/main.py")" = root ] || return 1
  [ "$(stat -c '%U' "$OPT_DIR/frontend/dist/index.html")" = root ] || return 1
  # Symlinks carry mode 0777 by design (venv python/lib64 links): skip them.
  [ -z "$(find "$OPT_DIR" -perm /022 ! -type l -print -quit 2>/dev/null)" ] || return 1
}

if [ -z "$TOK" ] || ! [[ "$TOK" =~ ^[A-Za-z0-9_-]{20,}$ ]]; then
  flunk "token file readable and well-formed ($CONF_DIR/token)"
fi

log "== 1. tools installed"
for t in wg dnscrypt-proxy firejail tor macchanger nmcli nft bleachbit exiftool mat2; do
  okf "tool present: $t" command -v "$t"
done
okf "tool present: proxychains (4 or classic)" bash -c 'command -v proxychains4 || command -v proxychains'
warnf "tool present: anonsurf (Parrot only)" command -v anonsurf

log "== 2. services active"
okf "service active: cloak-panel-api" systemctl is-active --quiet cloak-panel-api
okf "timer active: cloak-panel-updates.timer" systemctl is-active --quiet cloak-panel-updates.timer
okf "timer active: cloak-panel-notify.timer" systemctl is-active --quiet cloak-panel-notify.timer
warnf "tool present: notify-send (desktop alerts)" command -v notify-send

log "== 3. files, ownership, profiles, token"
okf "token file present" test -s "$CONF_DIR/token"
okf "token file mode 600" mode_is "$CONF_DIR/token" 600
okf "state dir mode 700" mode_is "$STATE_DIR" 700
okf "env file present (desktop user)" test -s "$CONF_DIR/api.env"
okf "backend deployed" test -f "$OPT_DIR/backend/app/main.py"
okf "venv python present" test -x "$OPT_DIR/venv/bin/python"
okf "frontend dist deployed" test -f "$OPT_DIR/frontend/dist/index.html"
okf "/opt/cloak-panel root-owned and not group/other writable" opt_owned
okf "CLI installed: /usr/local/bin/cloak-panel" test -x /usr/local/bin/cloak-panel
for name in firefox mullvad-browser tor-browser; do
  okf "firejail profile: ${name}" test -f "$CONF_DIR/profiles/${name}.profile"
  for line in private-tmp seccomp quiet; do
    okf "profile ${name} has: ${line}" profile_ok "$name" "$line"
  done
done
okf "proxychains routes via Tor 9050" pc_tor

log "== 4. API (read-only endpoints)"
okf "health endpoint" api_pub /api/health
has "health reports app cloak-panel" '"app":"cloak-panel"' api_pub /api/health
expect "overview requires token (401)" 401 code_noauth /api/overview
expect "overview with token (200)" 200 code_auth /api/overview
has "UI index served" 'id="root"' api_pub /
has "security header X-Frame-Options: DENY" "x-frame-options: DENY" hdr
has "security header Content-Security-Policy" "content-security-policy:" hdr
expect "unknown API path (404)" 404 code_noauth /api/does-not-exist
expect "services API requires token (401)" 401 code_noauth /api/services
expect "services API with token (200)" 200 code_auth /api/services
has "services API lists cloak-panel-api.service" "cloak-panel-api.service" api_get /api/services
expect "wireguard API requires token (401)" 401 code_noauth /api/wireguard
expect "wireguard API with token (200)" 200 code_auth /api/wireguard
has "dns API returns status" 'dnscrypt_installed' api_get /api/dns
has "opsec API returns a score" '"score"' api_get /api/opsec
has "browsers API" 'firejail_installed' api_get /api/browsers
has "session API" '"session"' api_get /api/session
has "trace scan returns the confirm phrase" 'CLEAN-SYSTEM-LOGS' api_get_long /api/trace/scan
post_reject "trace run without a plan rejected (422)" 422 /api/trace/run '{}'
post_reject "trace approve without a plan rejected (422)" 422 /api/trace/approve '{"run_id":"none","category":"journal","confirm":"x"}'
has "updates API returns tools" '"tools"' api_get /api/updates
expect "advisor API requires token (401)" 401 code_noauth /api/advisor
expect "advisor API with token (200)" 200 code_auth /api/advisor
has "advisor API returns notices list" '"notices"' api_get /api/advisor
expect "notifications API requires token (401)" 401 code_noauth /api/notifications
expect "notifications API with token (200)" 200 code_auth /api/notifications
has "notifications API returns unread count" '"unread"' api_get /api/notifications
expect "compatibility API requires token (401)" 401 code_noauth /api/compatibility
expect "compatibility API with token (200)" 200 code_auth /api/compatibility
has "compatibility API returns layers" '"layers"' api_get /api/compatibility
expect "presets API requires token (401)" 401 code_noauth /api/presets
expect "presets API with token (200)" 200 code_auth /api/presets
has "presets API returns presets list" '"presets"' api_get /api/presets
has "audit API returns chain" '"chain"' api_get /api/audit
has "audit chain intact" '"ok":true' api_get /api/audit

log "== 5. update watch state"
okf "updates.json valid JSON" python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$STATE_DIR/updates.json"
has "updates.json lists tool packages" "wireguard-tools" cat "$STATE_DIR/updates.json"

log "== 6. CLI"
has "CLI help works" "cloak-panel open" cloak-panel --help
okf "CLI status works" cloak-panel status

echo
echo "== verify result: ${PASS} PASS, ${FAILN} FAIL, ${SKIPN} SKIP =="
echo "UI: $API  token: sudo cat $CONF_DIR/token  (type it once in the login page)"
[ "$FAILN" -eq 0 ]
