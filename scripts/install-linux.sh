#!/usr/bin/env bash
set -euo pipefail

# Non-root user-local installer for YubiKey Gen on Linux.
# Works both from an extracted release .tar.gz archive and from the source repository.
# Installs executable, desktop entry, and hicolor icons under ~/.local without sudo.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -x "$SCRIPT_DIR/yubikey-gen" ] && [ -f "$SCRIPT_DIR/yubikey-gen.desktop" ]; then
  # Running inside an extracted portable release tarball
  BIN_SRC="${1:-$SCRIPT_DIR/yubikey-gen}"
  DESKTOP_SRC="$SCRIPT_DIR/yubikey-gen.desktop"
  ICON_DIR="$SCRIPT_DIR/icons"
else
  # Running from the source repository
  ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  BIN_SRC="${1:-$ROOT_DIR/target/release/yubikey-gen}"
  if [ ! -x "$BIN_SRC" ] && [ -x "$ROOT_DIR/target/debug/yubikey-gen" ]; then
    BIN_SRC="$ROOT_DIR/target/debug/yubikey-gen"
  fi
  DESKTOP_SRC="$ROOT_DIR/packaging/linux/desktop/yubikey-gen.desktop"
  ICON_DIR="$ROOT_DIR/assets/icons/app"
fi

if [ ! -x "$BIN_SRC" ]; then
  echo "Error: yubikey-gen binary not found. Build first with: cargo build --release --package yubikey-gen" >&2
  exit 1
fi

PREFIX="${HOME}/.local"
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/share/applications"
ICON_BASE="$PREFIX/share/icons/hicolor"

mkdir -p "$BIN_DIR" "$APP_DIR"
install -m 755 "$BIN_SRC" "$BIN_DIR/yubikey-gen"

for size in 16 32 64 128 256 512; do
  if [ -f "$ICON_DIR/yubikey-gen-${size}.png" ]; then
    mkdir -p "$ICON_BASE/${size}x${size}/apps"
    install -m 644 "$ICON_DIR/yubikey-gen-${size}.png" \
      "$ICON_BASE/${size}x${size}/apps/yubikey-gen.png"
  fi
done

sed "s|^Exec=yubikey-gen|Exec=$BIN_DIR/yubikey-gen|" \
  "$DESKTOP_SRC" \
  > "$APP_DIR/yubikey-gen.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$ICON_BASE" >/dev/null 2>&1 || true
fi

echo "Installed YubiKey Gen for current user:"
echo "  Executable:    $BIN_DIR/yubikey-gen"
echo "  Desktop entry: $APP_DIR/yubikey-gen.desktop"
echo "  Icons:         $ICON_BASE/*/apps/yubikey-gen.png"
echo "Run '$BIN_DIR/yubikey-gen --health-check' to verify standalone startup."
echo "For zero-disk-write sessions, launch with: '$BIN_DIR/yubikey-gen --ephemeral'"
