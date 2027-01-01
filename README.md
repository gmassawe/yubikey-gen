<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/branding/yubikey-gen-icon-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/branding/yubikey-gen-icon-light.svg">
  <img src="assets/branding/yubikey-gen-icon-dark.svg" width="110" alt="YubiKey Gen logo">
</picture>

<h1>YubiKey Gen</h1>

<p>
  <b>YubiKey Gen is a cross-platform, desktop application for guided easy to use YubiKey setup.</b>
</p>

<p>
  <a href="https://github.com/gmassawe/yubikey-gen/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/gmassawe/yubikey-gen/ci.yml?branch=main&label=CI" alt="CI Status">
  </a>
  <a href="https://github.com/gmassawe/yubikey-gen/releases">
    <img src="https://img.shields.io/github/v/release/gmassawe/yubikey-gen?include_prereleases&label=release" alt="Latest Release">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="License">
  </a>
</p>

<p>
  <a href="https://github.com/gmassawe/yubikey-gen/releases">Download</a>
  &middot;
  <a href="docs/user-guide/getting-started.md">Getting Started</a>
  &middot;
  <a href="docs/installation/linux.md">Linux</a>
  &middot;
  <a href="docs/installation/macos.md">macOS</a>
  &middot;
  <a href="docs/installation/windows.md">Windows</a>
  &middot;
  <a href="CHANGELOG.md">Changelog</a>
</p>

<br>

<p>
  <img src="assets/screenshots/overview.png" width="900" alt="YubiKey Gen overview screen">
</p>

</div>

---

## Features

* **Cross-platform** - native desktop application (`yubikey-gen`, built with [Iced]) for Linux (`x86_64`, `arm64`), macOS (Apple Silicon & Intel Universal), and Windows (`x86_64`, `arm64`)
* **Multi-YubiKey setup** - provision 1 to 5 YubiKeys (Primary + Backups) in a single guided session with serial tracking, key-swap verification, side-by-side capability comparison, and multi-key OpenPGP `keytocard` subkey loading
* **Guided setup with preview** - 6-step provisioning wizard with non-destructive dry-run preview before applying any change to hardware
* **OpenPGP, PIV, FIDO2 & SSH** - configure OpenPGP (KDF, PINs, touch policies, offline key setup commands, optional JPEG Photo ID via `addphoto`), PIV smart card (AES-256 management key upgrade, CSR planner, public X.509 PEM inspector), FIDO2 & OpenSSH `-sk` keys, and OATH/OTP status
* **Protected destructive actions** - application resets (OpenPGP, PIV, FIDO2) require explicit target serial confirmation (`RESET <serial>`) and never auto-retry failed PIN or PUK attempts
* **Local security & post-quantum checks** - firmware advisory matching (including YSA-2024-03 and NIST Dec 2026 transition timelines) with offline ML-DSA-87 (FIPS 204) signature verification, cryptographic policy checks, and NIST/CISA post-quantum readiness status
* **Stateless ephemeral mode** - run with `--ephemeral` (or `YKG_EPHEMERAL=1`) for zero-disk-write air-gapped or Live USB sessions
* **Offline by default** - zero telemetry, never logs or stores PINs, PUKs, management keys, or private keys, and exports sanitized Markdown, JSON, or HTML reports with optional serial redaction
* **Written in Rust** - Edition 2024, `#![forbid(unsafe_code)]`, embedded fonts and icons, no Electron, no WebView2, no WebKitGTK, and no GTK3 dependency

[Iced]: https://github.com/iced-rs/iced

---

## Installation

Download prebuilt packages and verify `SHA256SUMS.txt` from [GitHub Releases](https://github.com/gmassawe/yubikey-gen/releases).

### Linux (Ubuntu / Debian `.deb`)

```bash
sudo apt install ./yubikey-gen_<version>_amd64.deb

# Uninstall (keeps ~/.config/yubikey-gen)
sudo apt remove yubikey-gen
```

### Linux (Portable `.tar.gz`, no `sudo`)

```bash
tar -xzf yubikey-gen_<version>_Linux_x86_64.tar.gz
cd yubikey-gen_<version>_Linux_x86_64

# Run directly (add --ephemeral for zero disk writes):
./yubikey-gen --ephemeral

# Or install for the current user under ~/.local:
./install.sh
./uninstall.sh      # add --purge-data to remove app-owned XDG directories
```

### Linux (`ykman` and `pcscd` on Ubuntu / Debian)

For full PIV, FIDO2, OATH, and reset operations on Ubuntu/Debian, install `ykman` via `pipx` and enable `pcscd`:

```bash
sudo apt update && sudo apt install -y pipx pcscd libpcsclite-dev swig gcc python3-dev && sudo systemctl enable --now pcscd.service && pipx install yubikey-manager && pipx ensurepath
```

On GnuPG 2.4+ (including Ubuntu 24.04), configure `scdaemon` to share the card reader through `pcscd` so `gpg` and `ykman` do not conflict:

```bash
mkdir -p ~/.gnupg && chmod 700 ~/.gnupg && printf 'disable-ccid\npcsc-shared\n' >> ~/.gnupg/scdaemon.conf && gpgconf --kill scdaemon
```

See [docs/installation/linux.md](docs/installation/linux.md) for Fedora/RHEL (`.rpm`), openSUSE, and Arch Linux (`PKGBUILD`).

### macOS (Apple Silicon & Intel Universal)

Open `YubiKey-Gen_<version>_macOS_universal.dmg` and drag **YubiKey Gen.app** to **Applications**, or use the portable archive:

```bash
tar -xzf yubikey-gen_<version>_Darwin_universal.tar.gz
cd yubikey-gen_<version>_Darwin_universal
./uninstall.sh      # add --purge-data to remove ~/Library data
```

See [docs/installation/macos.md](docs/installation/macos.md) for details and Homebrew tools (`brew install ykman gnupg`).

### Windows (`x86_64` & `arm64`, no admin required)

Run the native `x86_64` installer (`.exe` or `.msi`), or extract `yubikey-gen_<version>_Windows_x86_64.zip` (or `arm64`) and run in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1

# Uninstall via Windows Settings -> Apps -> YubiKey Gen, or:
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

See [docs/installation/windows.md](docs/installation/windows.md) for silent MSI/NSIS commands.

---

## Building from Source

Requires Rust `1.92+` (Edition 2024) and a C compiler. On Ubuntu/Debian, install `build-essential`, `libxkbcommon-dev`, and `pkg-config`.

```bash
git clone https://github.com/gmassawe/yubikey-gen.git
cd yubikey-gen

# Run the desktop application
cargo run --release --package yubikey-gen
```

Build a local Debian `.deb` package:

```bash
cargo build --release --package yubikey-gen
bash scripts/package-linux.sh --deb-only --skip-build
```

Run checks and tests (uses mock hardware fixtures; never modifies physical YubiKeys):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
bash scripts/check-boundaries.sh
```

---

## CLI Options

```bash
yubikey-gen --ephemeral        # run in memory without creating or writing local files
yubikey-gen --version          # print application version
yubikey-gen --print-data-dirs  # print resolved OS configuration and data paths
yubikey-gen --health-check     # verify embedded assets and catalogs without opening a window
yubikey-gen --help             # print CLI usage
```

---

## Documentation

* [Getting Started Guide](docs/user-guide/getting-started.md)
* [Linux Installation & Uninstallation](docs/installation/linux.md)
* [macOS Installation & Uninstallation](docs/installation/macos.md)
* [Windows Installation & Uninstallation](docs/installation/windows.md)
* [Changelog](CHANGELOG.md)

---

## Contributing & License

Contributions and bug reports are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

YubiKey Gen is an independent open-source project by George Massawe and is not affiliated with, sponsored by, or endorsed by Yubico AB. Licensed under the [MIT License](LICENSE).
