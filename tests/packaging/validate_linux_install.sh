#!/usr/bin/env bash
set -euo pipefail

# Non-destructive Linux packaging and installed-binary validation script.
# Validates binary independence from the source repository, ELF runtime dependencies,
# XDG directory creation with 0700 permissions, non-root startup health, and optional .deb contents.

BIN_SRC="${1:?Usage: $0 <path-to-yubikey-gen-binary> [path-to-deb-file]}"
DEB_FILE="${2:-}"

if [ ! -x "$BIN_SRC" ]; then
  echo "FAIL: binary not executable: $BIN_SRC" >&2
  exit 1
fi

echo "1. Inspecting ELF NEEDED dependencies..."
NEEDED="$(readelf -d "$BIN_SRC" | grep NEEDED || true)"
echo "$NEEDED"
if echo "$NEEDED" | grep -Ei "libgtk|libwebkit|libcef|libnode"; then
  echo "FAIL: unexpected browser or GTK runtime linked in native Iced binary." >&2
  exit 1
fi

echo "2. Testing standalone execution outside source repository..."
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT

cp "$BIN_SRC" "$SANDBOX/yubikey-gen"
chmod 755 "$SANDBOX/yubikey-gen"

export XDG_CONFIG_HOME="$SANDBOX/xdg-config"
export XDG_DATA_HOME="$SANDBOX/xdg-data"
export XDG_CACHE_HOME="$SANDBOX/xdg-cache"
export XDG_STATE_HOME="$SANDBOX/xdg-state"

(
  cd "$SANDBOX"
  VER="$(./yubikey-gen --version)"
  echo "   Version: $VER"
  [[ "$VER" == YubiKey\ Gen* ]]

  DIRS="$(./yubikey-gen --print-data-dirs)"
  echo "$DIRS" | sed 's/^/   /'
  echo "$DIRS" | grep -q "identifier=io.github.gmassawe.yubikey-gen"
  echo "$DIRS" | grep -q "config_dir=$XDG_CONFIG_HOME/yubikey-gen"

  HC="$(./yubikey-gen --health-check)"
  echo "   Health check: $HC"
  [[ "$HC" == HEALTH_CHECK_OK* ]]
)

echo "3. Verifying created XDG directories and 0700 permissions..."
for d in "$XDG_CONFIG_HOME/yubikey-gen" "$XDG_DATA_HOME/yubikey-gen" "$XDG_CACHE_HOME/yubikey-gen" "$XDG_STATE_HOME/yubikey-gen"; do
  test -d "$d"
  MODE="$(stat -c '%a' "$d")"
  if [ "$MODE" != "700" ]; then
    echo "FAIL: expected 700 permissions on $d, got $MODE" >&2
    exit 1
  fi
done

if [ -n "$DEB_FILE" ]; then
  echo "4. Inspecting Debian package metadata and contents ($DEB_FILE)..."
  INFO="$(dpkg-deb -I "$DEB_FILE")"
  echo "$INFO" | grep -q "Package: yubikey-gen"
  echo "$INFO" | grep -q "Maintainer: George Massawe"
  if echo "$INFO" | grep -E "^ Depends:.*(libgtk|webkit|webview)"; then
    echo "FAIL: unexpected GTK or WebView dependency in .deb control file." >&2
    exit 1
  fi
  CONTENTS="$(dpkg-deb -c "$DEB_FILE")"
  echo "$CONTENTS" | grep -q "/usr/bin/yubikey-gen"
  echo "$CONTENTS" | grep -q "/usr/share/applications/yubikey-gen.desktop"
  echo "$CONTENTS" | grep -q "/usr/share/icons/hicolor/256x256/apps/yubikey-gen.png"
  echo "   .deb metadata and file ownership layout verified."
fi

echo "All Linux packaging and standalone startup validations passed."
