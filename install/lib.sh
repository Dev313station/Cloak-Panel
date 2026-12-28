#!/usr/bin/env bash
# Shared helpers for cloak-panel install phases.
# NOTE: no `set -e` here — caller scripts decide. 90-verify.sh and uninstall.sh
# source this file with `set -uo pipefail` only so they can report every check.
set -uo pipefail

REPO_DIR="${REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
LOG_DIR="/var/log/cloak-panel"
STATE_DIR="/var/lib/cloak-panel"
CONF_DIR="/etc/cloak-panel"
OPT_DIR="/opt/cloak-panel"
BACKUP_DIR="${REPO_DIR}/install/backup"
MANIFEST_DIR="${STATE_DIR}/manifests"
API_PORT="8788"
API_URL="http://127.0.0.1:${API_PORT}"

DESK_USER="${SUDO_USER:-}"
if [ -z "$DESK_USER" ] || [ "$DESK_USER" = "root" ]; then
  DESK_USER="$(id -un 1000 2>/dev/null || true)"
fi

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
  # 0700: the audit DB, evidence snapshots and approval rows are root-only.
  install -d -m 0700 "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  install -d -m 0755 "$OPT_DIR" "$CONF_DIR"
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
