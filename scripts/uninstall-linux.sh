#!/usr/bin/env bash
set -euo pipefail

# Safe uninstaller for user-local Linux installs of YubiKey Gen.
# For system packages (.deb / .rpm / Arch), use your native package manager:
#   Debian/Ubuntu: sudo apt remove yubikey-gen
#   Fedora/RHEL:   sudo dnf remove yubikey-gen
#   openSUSE:      sudo zypper remove yubikey-gen
#   Arch Linux:    sudo pacman -R yubikey-gen
#
# Preserves user settings, custom profiles, and exported reports by default.
# Pass --purge-data to explicitly confirm removal of YubiKey Gen app-owned XDG directories.
# Never removes pcscd, graphics libraries, ~/.gnupg, ~/.ssh, or modifies physical YubiKeys.

PURGE_DATA=0
for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE_DATA=1 ;;
    -h|--help)
      echo "Usage: $0 [--purge-data]"
      echo "  Default: removes user-local executable, desktop entry, and icons; preserves user data."
      echo "  --purge-data: prompts for explicit confirmation before removing app-owned XDG data directories."
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

PREFIX="${HOME}/.local"
rm -f "$PREFIX/bin/yubikey-gen"
rm -f "$PREFIX/share/applications/yubikey-gen.desktop"
for size in 16 32 64 128 256 512; do
  rm -f "$PREFIX/share/icons/hicolor/${size}x${size}/apps/yubikey-gen.png"
done

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$PREFIX/share/applications" >/dev/null 2>&1 || true
fi

echo "Removed user-local YubiKey Gen application files."
echo "Shared system libraries, pcscd, ~/.gnupg, ~/.ssh, and physical YubiKeys were not touched."

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/yubikey-gen"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/yubikey-gen"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/yubikey-gen"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/yubikey-gen"

if [ "$PURGE_DATA" -eq 0 ]; then
  echo "User settings, custom profiles, and logs were preserved:"
  echo "  $CONFIG_DIR"
  echo "  $DATA_DIR"
  echo "  $CACHE_DIR"
  echo "  $STATE_DIR"
  echo "Re-run with --purge-data if you explicitly want to delete these app-owned directories."
  exit 0
fi

echo ""
echo "The following YubiKey Gen application-owned directories will be permanently deleted:"
echo "  - $CONFIG_DIR"
echo "  - $DATA_DIR"
echo "  - $CACHE_DIR"
echo "  - $STATE_DIR"
echo "(Exported reports saved outside these directories and all GnuPG/SSH/YubiKey data are NOT touched.)"
printf "Type PURGE to confirm removal: "
read -r CONFIRM
if [ "$CONFIRM" != "PURGE" ]; then
  echo "Cancelled. User data preserved."
  exit 0
fi

for dir in "$CONFIG_DIR" "$DATA_DIR" "$CACHE_DIR" "$STATE_DIR"; do
  case "$dir" in
    */yubikey-gen) rm -rf -- "$dir" ;;
    *) echo "Skipping unexpected path: $dir" >&2 ;;
  esac
done

echo "Removed YubiKey Gen application-owned data directories."
