# Installing and Uninstalling YubiKey Gen on Linux

YubiKey Gen is a native Rust desktop application built with Iced 0.14. It does not require WebKitGTK, GTK3, Electron, Node.js, or administrator privileges to run.

Release builds are published for both **`x86_64`** and **`arm64` (`aarch64`)**.

## Runtime Requirements

- **Display Server**: Wayland or X11 (`libxkbcommon0` + standard session display libraries).
- **Graphics**: Vulkan or OpenGL/EGL GPU acceleration when available, with automatic pure-Rust CPU software rendering fallback (`iced_tiny_skia`). If you experience GPU driver issues, launch with:
  ```bash
  ICED_BACKEND=tiny-skia yubikey-gen
  ```
- **Optional Hardware Tools** (for Live Hardware operations):
  - `pcscd` + `ccid` (smart card daemon for OpenPGP and PIV)
  - `ykman` (YubiKey Manager CLI)
  - `gnupg` (`gpg` 2.2+ and `gpg-connect-agent`)
  - `openssh-client` (`ssh-keygen` 8.2+ for FIDO2 `-sk` keys)
  - `xdg-desktop-portal` (native file save/open dialogs)

### Installing `ykman` and `pcscd` on Ubuntu / Debian
`ykman` is not available as an `apt install ykman` package on Ubuntu. Install it with `pipx` and enable `pcscd`:
```bash
sudo apt update && sudo apt install -y pipx pcscd libpcsclite-dev swig gcc python3-dev && sudo systemctl enable --now pcscd.service && pipx install yubikey-manager && pipx ensurepath
```
After running `pipx ensurepath`, open a new terminal (YubiKey Gen also checks `~/.local/bin` automatically).

### Sharing the Smart Card Reader Between GnuPG 2.4 and `pcscd`
On Linux distributions shipping GnuPG 2.4+ (such as Ubuntu 24.04), `scdaemon`'s internal CCID driver conflicts with `pcscd`, which can cause `gpg: selecting card failed: No such device`. Configure `scdaemon` to use shared `pcscd` access:
```bash
mkdir -p ~/.gnupg && chmod 700 ~/.gnupg
printf 'disable-ccid\npcsc-shared\n' >> ~/.gnupg/scdaemon.conf
gpgconf --kill scdaemon
```
Verify access with `gpg --card-status`.

On Fedora/RHEL or Arch Linux:
- **Fedora / RHEL**: `sudo dnf install -y yubikey-manager pcsc-lite pcsc-lite-ccid && sudo systemctl enable --now pcscd.service`
- **Arch Linux**: `sudo pacman -S yubikey-manager pcsclite ccid && sudo systemctl enable --now pcscd.service`

## Installation

### Ubuntu / Debian (`.deb` - `amd64` and `arm64`)
```bash
sudo apt install ./yubikey-gen_<version>_amd64.deb
# Or on ARM64:
sudo apt install ./yubikey-gen_<version>_arm64.deb
```

### Fedora / RHEL (`.rpm` - `x86_64` and `aarch64`)
```bash
sudo dnf install ./yubikey-gen-<version>-1.x86_64.rpm
```

### openSUSE (`.rpm`)
```bash
sudo zypper install ./yubikey-gen-<version>-1.x86_64.rpm
```

### Arch Linux (`PKGBUILD`)
```bash
cd packaging/linux/arch
makepkg -si
```

### Portable Archive (`.tar.gz` - `x86_64` and `arm64`, No Root Required)
Run directly from the extracted folder with zero installation, or run `./install.sh` for a non-root user-local install into `~/.local`:
```bash
tar -xzf yubikey-gen_<version>_Linux_x86_64.tar.gz
cd yubikey-gen_<version>_Linux_x86_64

# Run directly (portable, zero disk writes with --ephemeral):
./yubikey-gen --ephemeral

# Or install for the current user without sudo:
./install.sh
```

### User-Local Install from Source Build (No Root Required)
```bash
cargo build --release --package yubikey-gen
bash scripts/install-linux.sh
```

## Stateless / Ephemeral Mode (Zero Disk Writes)
For air-gapped or Live USB sessions where no config/data directories should be created on disk:
```bash
yubikey-gen --ephemeral
# Or via environment variable:
YKG_EPHEMERAL=1 yubikey-gen
```

## Verify Installation
```bash
yubikey-gen --version
yubikey-gen --print-data-dirs
yubikey-gen --health-check
yubikey-gen --ephemeral --health-check
```

## Uninstallation

Native package removal preserves your settings (`~/.config/yubikey-gen`), custom profiles, and exported reports, and never removes `pcscd`, `~/.gnupg`, `~/.ssh`, or modifies any physical YubiKey:

- **Ubuntu / Debian**: `sudo apt remove yubikey-gen`
- **Fedora / RHEL**: `sudo dnf remove yubikey-gen`
- **openSUSE**: `sudo zypper remove yubikey-gen`
- **Arch Linux**: `sudo pacman -R yubikey-gen`
- **Portable archive (run in place)**: delete the extracted folder
- **User-local script install**: `./uninstall.sh` (or `bash scripts/uninstall-linux.sh`)

### Optional Authorized Data Purge
To explicitly delete YubiKey Gen application-owned XDG directories (`config`, `data`, `cache`, `state`, `logs`), run:
```bash
bash scripts/uninstall-linux.sh --purge-data
```
You will be shown the exact paths and prompted to type `PURGE` before anything is deleted.
