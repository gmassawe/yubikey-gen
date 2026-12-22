# Changelog

All notable changes to **YubiKey Gen** are documented in this file. This project follows Semantic Versioning.

## [0.1.0] - 2026-12-22

### Added
- Native Rust and Iced 0.14 cross-platform desktop application (`yubikey-gen`) with Light, Dark, and live OS System theme tracking, bundled SIL-OFL Lato and Fira Code fonts, keyboard shortcuts, clipboard copy support, Show/Hide PIN toggles, and inline validation.
- Hardware capability detection for YubiKey 4, 5 Series (including 5.7.x / 5.8.x), Security Key NFC, YubiKey Bio, and PQC evaluation hardware, with live USB hot-plug detection.
- Two-phase provisioning engine with dry-run preview, sequential multi-YubiKey setup (1 to 5 keys with serial tracking and key-swap verification), and explicit serial confirmation for destructive resets and slot overwrites.
- Application management for OpenPGP (KDF, User PIN change, touch policies, air-gapped key plans, optional JPEG Photo ID validation and `addphoto` steps, and multi-YubiKey `keytocard` subkey transfer planner), PIV (AES-256 management key upgrade, CSR planner, public X.509 PEM inspector), FIDO2 & OpenSSH `-sk` keys, and OATH/OTP inspection.
- Local-first security advisory matching (including YSA-2024-03) with offline Ed25519 signature verification, versioned cryptographic policy evaluation, and post-quantum readiness assessment.
- Primary vs Backup YubiKey comparison, GnuPG card stub switching, secret-free configuration profiles, and sanitized Markdown, JSON, and HTML reporting with optional serial redaction.
- Stateless `--ephemeral` (`YKG_EPHEMERAL=1`) zero-disk-write mode for air-gapped and Live USB sessions.
- Multi-OS release packaging for Linux (`x86_64` and `arm64` `.deb`, `.rpm`, portable `.tar.gz`, Arch `PKGBUILD`), macOS (Universal `arm64` + `x86_64` single `.dmg` and portable `.tar.gz`), and Windows (`x86_64` and `arm64` portable `.zip` with per-user `install.ps1` / `uninstall.ps1`, plus `x86_64` NSIS `.exe` and WiX `.msi` installers).
