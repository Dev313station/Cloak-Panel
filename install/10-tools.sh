#!/usr/bin/env bash
# Phase 10: install concealment/cleanup tool packages, firejail profiles, proxychains -> Tor.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need_root "$@"

ensure_dirs
install -d -m 0755 "$CONF_DIR/profiles"

log "updating apt lists"
apt-get update -qq || warn "apt-get update failed (continuing with cached lists)"

# Packages that the panel drives (kept in sync with updates.py TOOL_PACKAGES).
# anonsurf is Parrot-specific; on other Debian derivatives the install simply
# warns and the anonymity page shows it missing.
PKGS=(
  wireguard-tools
  dnscrypt-proxy
  firejail
  proxychains4
  tor
  anonsurf
  macchanger
  network-manager
  bleachbit
  libimage-exiftool-perl
  mat2
  nftables
)

log "installing tool packages"
MISSING=()
for pkg in "${PKGS[@]}"; do
  if pkg_installed "$pkg"; then
    ok "already installed: $pkg"
    continue
  fi
  if apt_install "$pkg"; then
    ok "installed: $pkg"
    manifest_add tools "apt:$pkg"
  else
    warn "could not install package: $pkg"
    MISSING+=("$pkg")
  fi
done

log "installing firejail browser profiles to $CONF_DIR/profiles"
for name in firefox mullvad-browser tor-browser; do
  src="$REPO_DIR/install/files/profiles/${name}.profile"
  [ -f "$src" ] || fail "missing profile in repo: $src"
  install -m 0644 "$src" "$CONF_DIR/profiles/${name}.profile"
  manifest_add tools "$CONF_DIR/profiles/${name}.profile"
  for line in private-tmp seccomp quiet; do
    grep -q "^${line}\$" "$CONF_DIR/profiles/${name}.profile" || fail "profile ${name} lacks '${line}'"
  done
  ok "profile: ${name}.profile"
done

log "configuring proxychains -> Tor SOCKS5 127.0.0.1:9050"
PC_CONF=""
for cand in /etc/proxychains4.conf /etc/proxychains.conf; do
  if [ -f "$cand" ]; then PC_CONF="$cand"; break; fi
done
if [ -n "$PC_CONF" ]; then
  python3 "$REPO_DIR/install/patcher.py" proxychains "$PC_CONF" || fail "proxychains patch failed"
  grep -q "socks5 127.0.0.1 9050" "$PC_CONF" || fail "proxychains config lacks the Tor proxy line"
  manifest_add tools "${PC_CONF}.cp-orig"
  ok "proxychains: $PC_CONF -> socks5 127.0.0.1 9050 (backup ${PC_CONF}.cp-orig)"
else
  warn "no proxychains config found (install proxychains4) — skipped"
fi

log "tool presence summary"
for t in wg dnscrypt-proxy firejail tor anonsurf macchanger bleachbit exiftool mat2 nft; do
  if have "$t"; then ok "command: $t"; else warn "command missing: $t"; fi
done
if have proxychains4 || have proxychains; then ok "command: proxychains"; else warn "command missing: proxychains4"; fi

if [ "${#MISSING[@]}" -gt 0 ]; then
  warn "packages not installed: ${MISSING[*]}"
  warn "the panel still runs; those features will report as not installed"
fi
log "phase 10 done"
