#!/usr/bin/env bash
set -euo pipefail

# Safe optional uninstaller helper for macOS installations of YubiKey Gen.
# Preserves user preferences, profiles, and reports by default.
# Pass --purge-data to explicitly confirm removal of app-owned ~/Library directories.
# Never removes macOS CryptoTokenKit, ~/.gnupg, ~/.ssh, or modifies physical YubiKeys.

APP_BUNDLE="/Applications/YubiKey Gen.app"
APP_ID="io.github.gmassawe.yubikey-gen"
PURGE_DATA=0

for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE_DATA=1 ;;
    -h|--help)
      echo "Usage: $0 [--purge-data]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

if [ -d "$APP_BUNDLE" ]; then
  rm -rf -- "$APP_BUNDLE"
  echo "Removed $APP_BUNDLE"
else
  echo "$APP_BUNDLE not present (already removed or installed elsewhere)."
fi

SUPPORT_DIR="$HOME/Library/Application Support/$APP_ID"
CACHE_DIR="$HOME/Library/Caches/$APP_ID"
LOG_DIR="$HOME/Library/Logs/$APP_ID"

if [ "$PURGE_DATA" -eq 0 ]; then
  echo "User settings, custom profiles, and logs were preserved:"
  echo "  $SUPPORT_DIR"
  echo "  $CACHE_DIR"
  echo "  $LOG_DIR"
  echo "Re-run with --purge-data to remove these app-owned directories."
  exit 0
fi

echo "The following YubiKey Gen application-owned directories will be permanently deleted:"
echo "  - $SUPPORT_DIR"
echo "  - $CACHE_DIR"
echo "  - $LOG_DIR"
printf "Type PURGE to confirm removal: "
read -r CONFIRM
if [ "$CONFIRM" != "PURGE" ]; then
  echo "Cancelled. User data preserved."
  exit 0
fi

for dir in "$SUPPORT_DIR" "$CACHE_DIR" "$LOG_DIR"; do
  case "$dir" in
    *"/$APP_ID") rm -rf -- "$dir" ;;
    *) echo "Skipping unexpected path: $dir" >&2 ;;
  esac
done

echo "Removed YubiKey Gen macOS application-owned data directories."
