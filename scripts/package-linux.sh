#!/usr/bin/env bash
set -euo pipefail

# Repeatable Linux packaging script for YubiKey Gen.
# Uses cargo-packager (DEB, AppImage, pacman) and cargo-generate-rpm (RPM) when available,
# with a deterministic dpkg-deb fallback for local Debian/Ubuntu package builds.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/target/dist}"
PROFILE="${PROFILE:-release}"
BIN_PATH="${BIN_PATH:-$ROOT_DIR/target/$PROFILE/yubikey-gen}"
DEB_ONLY=0
SKIP_BUILD=0

for arg in "$@"; do
  case "$arg" in
    --deb-only) DEB_ONLY=1 ;;
    --debug-bin) PROFILE="debug"; BIN_PATH="$ROOT_DIR/target/debug/yubikey-gen" ;;
    --skip-build) SKIP_BUILD=1 ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--deb-only] [--debug-bin] [--skip-build]" >&2
      exit 1
      ;;
  esac
done

VERSION="${VERSION:-$(python3 -c "import tomllib, pathlib; d=tomllib.loads(pathlib.Path('$ROOT_DIR/Cargo.toml').read_text()); print(d['workspace']['package']['version'])")}"
ARCH_DEB="${ARCH_DEB:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
mkdir -p "$OUT_DIR"

if [ "$SKIP_BUILD" -eq 0 ]; then
  if [ "$PROFILE" = "release" ]; then
    (cd "$ROOT_DIR" && cargo build --release --package yubikey-gen)
  else
    (cd "$ROOT_DIR" && cargo build --package yubikey-gen)
  fi
fi

if [ ! -x "$BIN_PATH" ]; then
  echo "Error: executable not found at $BIN_PATH" >&2
  exit 1
fi

echo "Verifying ELF dynamic links on $BIN_PATH..."
if readelf -d "$BIN_PATH" | grep -Ei "libgtk|libwebkit|libcef|libnode"; then
  echo "FAIL: unexpected browser or GTK runtime dependency linked in binary." >&2
  exit 1
fi

if [ "$DEB_ONLY" -eq 0 ] && command -v cargo-packager >/dev/null 2>&1; then
  echo "Running cargo-packager (deb, appimage, pacman)..."
  (cd "$ROOT_DIR" && cargo packager --release --formats deb,appimage,pacman)
  cp -f "$ROOT_DIR"/target/packager/*.deb "$OUT_DIR"/ 2>/dev/null || true
  cp -f "$ROOT_DIR"/target/packager/*.AppImage "$OUT_DIR"/ 2>/dev/null || true
  cp -f "$ROOT_DIR"/target/packager/*.tar.gz "$OUT_DIR"/ 2>/dev/null || true
else
  echo "Building Debian package via dpkg-deb (version $VERSION, arch $ARCH_DEB)..."
  STAGE="$(mktemp -d)"
  trap 'rm -rf "$STAGE"' EXIT
  mkdir -p "$STAGE/DEBIAN" \
           "$STAGE/usr/bin" \
           "$STAGE/usr/share/applications" \
           "$STAGE/usr/share/licenses/yubikey-gen"
  install -m 755 "$BIN_PATH" "$STAGE/usr/bin/yubikey-gen"
  install -m 644 "$ROOT_DIR/packaging/linux/desktop/yubikey-gen.desktop" \
    "$STAGE/usr/share/applications/yubikey-gen.desktop"
  install -m 644 "$ROOT_DIR/LICENSE" "$STAGE/usr/share/licenses/yubikey-gen/LICENSE"
  for size in 16 32 64 128 256 512; do
    mkdir -p "$STAGE/usr/share/icons/hicolor/${size}x${size}/apps"
    install -m 644 "$ROOT_DIR/assets/icons/app/yubikey-gen-${size}.png" \
      "$STAGE/usr/share/icons/hicolor/${size}x${size}/apps/yubikey-gen.png"
  done
  cat > "$STAGE/DEBIAN/control" <<EOF
Package: yubikey-gen
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH_DEB}
Maintainer: George Massawe <https://github.com/gmassawe/yubikey-gen>
Homepage: https://github.com/gmassawe/yubikey-gen
Depends: libc6 (>= 2.39), libgcc-s1, libxkbcommon0
Recommends: xdg-desktop-portal, pcscd, gnupg, openssh-client, yubikey-manager
Description: YubiKey setup and configuration tool
 Cross-platform desktop application for guided YubiKey setup,
 hardware inspection, policy checks, security advisory matching,
 and post-quantum readiness review.
 Independent open-source project not affiliated with Yubico AB.
EOF
  cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
  cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
  chmod 0755 "$STAGE/DEBIAN" "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/postrm"
  chmod 0644 "$STAGE/DEBIAN/control"
  dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DIR/yubikey-gen_${VERSION}_${ARCH_DEB}.deb"
fi

if [ "$DEB_ONLY" -eq 0 ] && command -v cargo-generate-rpm >/dev/null 2>&1; then
  echo "Running cargo-generate-rpm..."
  mkdir -p "$ROOT_DIR/target/release"
  if [ "$BIN_PATH" != "$ROOT_DIR/target/release/yubikey-gen" ]; then
    cp -f "$BIN_PATH" "$ROOT_DIR/target/release/yubikey-gen"
  fi
  (cd "$ROOT_DIR" && cargo generate-rpm -p apps/desktop)
  cp -f "$ROOT_DIR"/target/generate-rpm/*.rpm "$OUT_DIR"/ 2>/dev/null || true
fi

(cd "$OUT_DIR" && sha256sum yubikey-gen* 2>/dev/null | grep -v SHA256SUMS > SHA256SUMS-linux.txt || true)
echo "Linux packaging output in $OUT_DIR:"
ls -lh "$OUT_DIR"
