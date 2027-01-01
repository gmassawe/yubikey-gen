# Getting Started with YubiKey Gen

## 1. Connect and Inspect Your YubiKey

1. Launch **YubiKey Gen** (or run `yubikey-gen --ephemeral` for a zero-disk-write session).
2. Plug in one or more YubiKeys via USB (or place an NFC-capable key on a reader).
3. Confirm the detected **model**, **serial number**, and **firmware version** in the top bar. If multiple YubiKeys are connected, use the top-bar selector to choose the target device.

## 2. Navigation Overview

- **Overview** (`Ctrl+1`): Active device summary, security advisories, policy status, post-quantum readiness, and occupied key slots.
- **Guided Setup** (`Ctrl+2`): 6-step setup wizard with dry-run preview before applying changes.
- **Applications** (`Ctrl+3`): Use the top-bar tabs to manage **OpenPGP**, **PIV**, **FIDO2 & SSH**, **OATH & OTP**, and **All Keys**.
- **Security** (`Ctrl+4`): Review matched **Advisories**, **Policies**, and **Post-Quantum** readiness.
- **Backup & Recovery** (`Ctrl+5`): Compare a Primary and Backup YubiKey side by side, switch GnuPG card stubs, and review recovery steps.
- **Profiles & Reports** (`Ctrl+6`): Manage secret-free configuration profiles, inspect the sanitized activity log, and export Markdown, JSON, or HTML reports.
- **Settings** (`Ctrl+7` or `Ctrl+,`): Choose Light, Dark, or System theme, adjust guidance detail level, inspect local directories, and check host tools (`ykman`, `gpg`, `ssh-keygen`, `pcscd`).
- **Help & About** (`Ctrl+8`): Version information, keyboard shortcuts, and security principles.

## 3. Guided Multi-YubiKey Setup Workflow

1. Open **Guided Setup**, choose how many YubiKeys you are configuring (`1` to `5`, such as Primary + Backup), and confirm your active YubiKey.
2. Select a configuration profile (for example, Personal Security, Developer Workstation, or Backup YubiKey).
3. Choose a hardware-supported algorithm, enter identity details, and optionally attach a validated JPEG Photo ID (recommended `240x288` px, under `16 KB`; embedded in your public OpenPGP key via `addphoto`, not YubiKey hardware).
4. Enter PINs and confirm touch policies.
5. Run **Preview changes** to inspect every planned operation without modifying hardware.
6. Approve the target serial number to apply changes. If configuring multiple YubiKeys, click **Insert & Configure YubiKey 2 of N** on the Step 6 summary screen, unplug the first key, plug in your backup key, click **Refresh**, and repeat with the same settings. Once all keys finish, follow the numbered **What to do next** checklist on Step 6 to load shared OpenPGP subkeys, enroll each key with FIDO2/SSH services, and export a sanitized setup report.

## 4. Loading Shared OpenPGP Subkeys onto Multiple YubiKeys

1. Generate your offline Certify master key and subkeys using **Applications -> OpenPGP -> Offline OpenPGP key setup commands** (back up your offline GnuPG directory and revocation certificate first).
2. In **Applications -> OpenPGP -> Load OpenPGP subkeys onto multiple YubiKeys (keytocard)**, enter your Master GPG Key ID and total YubiKey count (`1` to `5`).
3. Follow the generated commands for each key: on Keys `1..N-1`, type `quit` and answer `N` (do **not** `save`) so local subkeys remain intact for the next YubiKey, swap physical keys, and run `gpg-connect-agent "scd serialno" "learn --force" /bye`. Type `save` only after loading the final YubiKey.

## 5. Backup Limitations

- Private keys generated directly on a YubiKey cannot be extracted or cloned.
- Register your Backup YubiKey separately with each online FIDO2/WebAuthn service and SSH server.
- For shared OpenPGP subkeys, generate your Certify master key offline, store encrypted backups in at least two physical locations, and load subkeys onto each YubiKey from the offline environment.
