# Installing and Uninstalling YubiKey Gen on Windows

YubiKey Gen is a native Rust + Iced desktop executable built with the Windows GUI subsystem (`windows_subsystem = "windows"`), so launching it does not open a console window. It does not require WebView2, Node.js, or Electron.

Release builds are published for both **`x86_64`** and **`arm64`**.

## Runtime Requirements

- **OS**: Windows 10 or Windows 11 (`x86_64` or `arm64`).
- **Graphics**: Built-in DirectX 12 (with automatic pure-Rust CPU software rendering fallback via `tiny-skia`).
- **Smart Card & USB**: Uses built-in Windows Smart Card (`SCardSvr`) and USB/HID drivers; no extra hardware drivers are installed.
- **Optional Hardware Tools** (for Live Hardware operations):
  - YubiKey Manager CLI (`ykman.exe`)
  - Gpg4win (`gpg.exe`, `gpg-connect-agent.exe`)
  - Windows OpenSSH Client (`ssh-keygen.exe`)

## Installation

### Portable ZIP (`x86_64` and `arm64`, No Administrator Privileges Required)
Extract `yubikey-gen_<version>_Windows_x86_64.zip` (or `yubikey-gen_<version>_Windows_arm64.zip`):
- Run `yubikey-gen.exe` directly from the extracted folder (or pass `--ephemeral` for zero disk writes).
- Optionally install for your current user into `%LOCALAPPDATA%\Programs\YubiKey Gen` with a Start Menu shortcut:
  ```powershell
  .\install.ps1
  # Optional desktop shortcut:
  .\install.ps1 -DesktopShortcut
  ```

### NSIS Installer (`.exe`, `x86_64`)
Run `yubikey-gen_<version>_x64-setup.exe`. Supports per-user or machine-wide installation, Start Menu shortcut, and optional desktop shortcut.

Silent install:
```powershell
.\yubikey-gen_<version>_x64-setup.exe /S
```

### WiX Installer (`.msi`, `x86_64`)
Run `yubikey-gen_<version>_x64.msi`.

Silent install:
```powershell
msiexec /i yubikey-gen_<version>_x64.msi /qn
```

> Code Signing Notice: Releases built without an Authenticode certificate are unsigned; Windows SmartScreen may display an unknown-publisher warning until code signing is configured. Always verify the SHA-256 checksum in `SHA256SUMS.txt`.

## Stateless / Ephemeral Mode (Zero Disk Writes)
Launch without reading or writing `%APPDATA%` / `%LOCALAPPDATA%`:
```powershell
.\yubikey-gen.exe --ephemeral
```

## Application Data Locations

- Config (`settings.toml`, `profiles\`): `%APPDATA%\yubikey-gen\config`
- Data / Cache / State / Logs: `%LOCALAPPDATA%\yubikey-gen\{data,cache,state,logs}`

Run `yubikey-gen.exe --print-data-dirs` to inspect the exact resolved paths.

## Uninstallation

- **Installed Apps (MSI / NSIS)**: Open **Settings -> Apps -> Installed Apps -> YubiKey Gen -> Uninstall**.
- **Silent MSI Uninstall**: `msiexec /x yubikey-gen_<version>_x64.msi /qn`
- **Silent NSIS Uninstall**: Run `uninstall.exe /S` inside the install folder.
- **Per-User ZIP Script Install**: Run `.\uninstall.ps1` (pass `-PurgeData` to interactively confirm deleting `%APPDATA%\yubikey-gen` and `%LOCALAPPDATA%\yubikey-gen`).
- **Portable ZIP (run in place)**: Delete the extracted folder.

Uninstallation preserves user settings, custom profiles, and exported reports by default, and never removes Windows smart card services, GnuPG keyrings, or modifies any physical YubiKey.
