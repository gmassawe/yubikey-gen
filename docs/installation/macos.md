# Installing and Uninstalling YubiKey Gen on macOS

YubiKey Gen ships as a native macOS Universal application bundle (`YubiKey Gen.app`, supporting both Apple Silicon `arm64` and Intel `x86_64`) inside a single `.dmg` disk image as well as a portable `.tar.gz` archive. It uses built-in macOS Metal and AppKit frameworks with zero browser/WebView runtime dependencies.

## Runtime Requirements

- **OS**: macOS 12.0 (Monterey) or newer (`aarch64` or `x86_64`).
- **Graphics**: Built-in Metal framework (with automatic pure-Rust CPU fallback via `tiny-skia`).
- **Smart Card & USB**: Uses built-in macOS CryptoTokenKit and IOKit HID access.
- **Optional Hardware Tools** (for Live Hardware operations):
  - `ykman` (`brew install ykman`)
  - `gnupg` (`brew install gnupg`)
  - Built-in macOS `ssh-keygen`

## Installation

### Single Universal Disk Image (`.dmg`)
1. Verify the downloaded `.dmg` against `SHA256SUMS.txt`:
   ```bash
   shasum -a 256 YubiKey-Gen_<version>_macOS_universal.dmg
   ```
2. Double-click `YubiKey-Gen_<version>_macOS_universal.dmg`.
3. Drag **YubiKey Gen.app** onto the **Applications** shortcut inside the disk image.

### Portable Archive (`.tar.gz`)
Extract `yubikey-gen_<version>_Darwin_universal.tar.gz` and launch `YubiKey Gen.app` directly (or move it to `/Applications`).

> Code Signing Notice: Releases built without an Apple Developer ID certificate are unsigned and not notarized. Never disable macOS Gatekeeper globally (`spctl --master-disable`). Verify checksums or build locally from source with `cargo build --release --package yubikey-gen` if unsigned binaries are blocked by organizational policy.

## Stateless / Ephemeral Mode (Zero Disk Writes)
To launch without reading or writing `~/Library` directories:
```bash
"/Applications/YubiKey Gen.app/Contents/MacOS/yubikey-gen" --ephemeral
```

## Application Data Locations

- Config & Profiles: `~/Library/Application Support/io.github.gmassawe.yubikey-gen/config`
- Data & State: `~/Library/Application Support/io.github.gmassawe.yubikey-gen/{data,state}`
- Cache: `~/Library/Caches/io.github.gmassawe.yubikey-gen`
- Logs: `~/Library/Logs/io.github.gmassawe.yubikey-gen`

Run `"/Applications/YubiKey Gen.app/Contents/MacOS/yubikey-gen" --print-data-dirs` to verify exact paths.

## Uninstallation

1. Drag `/Applications/YubiKey Gen.app` to the Trash (or run `./uninstall.sh` / `bash scripts/uninstall-macos.sh`).
2. User settings, custom profiles, and exported reports are preserved by default. Uninstallation never modifies macOS CryptoTokenKit, `~/.gnupg`, `~/.ssh`, or any physical YubiKey.

### Optional Authorized Data Purge
To remove application-owned `~/Library/...` directories with explicit interactive confirmation:
```bash
bash scripts/uninstall-macos.sh --purge-data
```
