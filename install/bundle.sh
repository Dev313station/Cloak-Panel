#!/usr/bin/env bash
# Build a distributable cloak-panel tarball + SHA256.
#   bash install/bundle.sh [output-dir]        (default: ./dist)
# Requires a built frontend (cd frontend && npm run build) — phase 80 needs it.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$HERE/.." && pwd)"
OUT_DIR="${1:-$REPO_DIR/dist}"
mkdir -p "$OUT_DIR"

if [ ! -f "$REPO_DIR/frontend/dist/index.html" ]; then
  printf 'FAIL: frontend/dist is not built; run (cd frontend && npm install && npm run build) first\n' >&2
  exit 1
fi

TAG="$(git -C "$REPO_DIR" describe --tags --abbrev=0 2>/dev/null || true)"
SHA="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo nogit)"
if [ -n "$TAG" ]; then
  NAME="cloak-panel-${TAG}-${SHA}"
else
  NAME="cloak-panel-$(date +%Y%m%d)-${SHA}"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
DEST="$STAGE/$NAME"
mkdir -p "$DEST"

# 1) project files (working tree), minus local/ignored artifacts
tar -C "$REPO_DIR" \
  --exclude=./.git \
  --exclude=./.venv \
  --exclude='*/node_modules' \
  --exclude='*/.venv' \
  --exclude='*/__pycache__' \
  --exclude='*/.pytest_cache' \
  --exclude=./dist \
  --exclude=./frontend/dist \
  --exclude=./frontend/tsconfig.tsbuildinfo \
  --exclude=./install/backup \
  --exclude=./install/manifests \
  --exclude='./install/*.log' \
  --exclude='*.cp-orig' \
  --exclude='*.cp-tmp' \
  --exclude='./.PLAN_TMP*' \
  -cf - . | tar -C "$DEST" -xf -

# 2) built frontend (required by phase 80; saves npm on the target machine)
mkdir -p "$DEST/frontend/dist"
cp -a "$REPO_DIR/frontend/dist/." "$DEST/frontend/dist/"

# 3) sanity: installer entry points and shipped files must be present
for f in install/install.sh install/uninstall.sh install/bundle.sh install/lib.sh \
         install/10-tools.sh install/70-backend.sh install/80-api-ui.sh \
         install/85-updates-watch.sh install/90-verify.sh install/patcher.py \
         install/files/cloak-panel install/files/cloak-panel-api.service \
         install/files/cloak-panel-updates.service install/files/cloak-panel-updates.timer \
         install/files/cloak-panel-notify.service install/files/cloak-panel-notify.timer \
         install/files/cloak-panel.desktop \
         install/files/profiles/firefox.profile \
         install/files/profiles/mullvad-browser.profile \
         install/files/profiles/tor-browser.profile \
         backend/app/main.py backend/requirements.txt; do
  [ -e "$DEST/$f" ] || { printf 'FAIL: %s missing from bundle\n' "$f" >&2; exit 1; }
done

tar -C "$STAGE" -czf "$OUT_DIR/$NAME.tar.gz" "$NAME"
( cd "$OUT_DIR" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
ls -lh "$OUT_DIR/$NAME.tar.gz" "$OUT_DIR/$NAME.tar.gz.sha256"
