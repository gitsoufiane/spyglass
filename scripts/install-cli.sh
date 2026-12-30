#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_CLI="$ROOT/dist/Spyglass.app/Contents/MacOS/spyglass"
BIN_DIR="${SPYGLASS_BIN_DIR:-$HOME/.local/bin}"

if [ ! -x "$APP_CLI" ]; then
    "$ROOT/scripts/build-app.sh"
fi

mkdir -p "$BIN_DIR"
ln -sf "$APP_CLI" "$BIN_DIR/spyglass"

"$BIN_DIR/spyglass" paths >/dev/null
"$BIN_DIR/spyglass" skill install

echo "Installed CLI symlink: $BIN_DIR/spyglass -> $APP_CLI"
