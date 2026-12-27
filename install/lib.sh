#!/usr/bin/env bash
# Shared helpers for cloak-panel install phases.
set -euo pipefail

REPO_DIR="${REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
LOG_DIR="/var/log/cloak-panel"
STATE_DIR="/var/lib/cloak-panel"
CONF_DIR="/etc/cloak-panel"
OPT_DIR="/opt/cloak-panel"
BACKUP_DIR="${REPO_DIR}/install/backup"
MANIFEST_DIR="${REPO_DIR}/install/manifests"
API_PORT="${API_PORT:-8788}"
API_URL="http://127.0.0.1:${API_PORT}"
DESK_USER="${SUDO_USER:-$(id -un 1000 2>/dev/null || true)}"
[ "$DESK_USER" = "root" ] && DESK_USER="$(id -un 1000 2>/dev/null || true)"

log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*"; }
ok()   { printf '\033[1;32m  OK \033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  WARN\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m  FAIL\033[0m %s\n' "$*" >&2; exit 1; }

need_root() {
  [ "$(id -u)" -eq 0 ] || fail "run with sudo: sudo bash $0 $*"
}

have() { command -v "$1" >/dev/null 2>&1; }

pkg_installed() {
  dpkg -s "$1" >/dev/null 2>&1
}

apt_install() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

manifest_add() {
  # manifest_add <phase> <line>
  mkdir -p "$MANIFEST_DIR"
  printf '%s\n' "$2" >> "$MANIFEST_DIR/$1.manifest"
}

ensure_dirs() {
  install -d -m 0750 "$LOG_DIR"
  install -d -m 0755 "$STATE_DIR" "$OPT_DIR" "$CONF_DIR"
}

wait_http() {
  # wait_http <url> [seconds]
  local url="$1" secs="${2:-20}" i
  for i in $(seq 1 "$secs"); do
    curl -fsS -m 2 "$url" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}
