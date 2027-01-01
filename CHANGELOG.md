# Changelog

All notable changes to **YubiKey Gen** are documented in this file. This project follows Semantic Versioning.

## [Unreleased]

## [0.2.0] - 2027-01-01

### Security
- Migrated offline advisory catalog signing and verification (`ykg-advisories` and `ykg-advisory-sign`) from Ed25519 to post-quantum **NIST FIPS 204 ML-DSA-87** (Security Category 5 / CNSA 2.0) backed by `aws-lc-rs`.
- Updated the algorithm registry, PQC readiness engine, bundled advisory catalog (`NIST-IR-8547-PQC`), local device matcher (`LOCAL-CFG-SUB384-ECC`), and cryptographic policies to reflect NIST December 2026 Cryptographic Algorithm Transition Timelines (sub-384-bit curves such as Ed25519, X25519, and P-256 deprecated now and disallowed for new uses after December 31, 2027; P-384/RSA acceptable bridge through December 31, 2028).
- Defaulted Guided Setup, PIV, and OpenPGP recommendations to NIST P-384 / RSA-4096 while keeping legacy algorithms (Ed25519, NIST P-256, RSA-2048) selectable with inline deprecation warnings for backward compatibility, and added NIST P-384 FIDO2 SSH (`ecdsa-sk -b 384`) planning alongside legacy `ed25519-sk`/`ecdsa-sk`.
- Updated `zbus` to `5.19.3` (`RUSTSEC-2026-0724`, `RUSTSEC-2026-0740`, `RUSTSEC-2026-0752`), `zvariant` to `5.15.2` (`RUSTSEC-2026-0741`), `owned_ttf_parser` to `0.25.3`, and `ab_glyph` to `0.2.33`.
- Upgraded `rand` to `0.10.5` and switched offline entropy handling to direct OS entropy (`SysRng`).
- Restricted weekly Yubico advisory discovery (`.github/workflows/advisory-sync.yml`) to least-privilege issue-only reporting (`contents: read`, `issues: write`) instead of automated pull request creation.
- Added daily scheduled RustSec (`cargo-audit`) and `cargo-deny` auditing (`.github/workflows/security-audit.yml`) with least-privilege job separation and deduplicated failure issue tracking, plus grouped weekly Dependabot monitoring (`.github/dependabot.yml`).

### Changed
- Updated Cargo dependencies (`thiserror 2.0.27`, `tokio 1.55.1`, `uuid 1.30.1`, `toml 1.2.3+spec-1.1.0`, `rfd 0.18.0`; minimum Rust version is now `1.92+`).
- Updated GitHub Actions workflows to Node 24 compatible releases (`checkout@v7`, `upload-artifact@v7`, `download-artifact@v8`, `action-gh-release@v3`).

### Fixed
- Added `--no-tty` to all headless GnuPG commands (`--card-status`, `--card-edit` KDF setup, and `--change-pin`) so OpenPGP operations succeed when launching YubiKey Gen from a desktop launcher without a controlling `/dev/tty`.
- Wired live FIDO2 PIN setup and change (`ykman fido access change-pin` with stdin-only secret piping), live FIDO2/OpenPGP state discovery (`ykman fido info` and `ykman openpgp info`), remaining PIN retry parsing on `Invalid PIN/PUK` errors, and best-effort `gpg-connect-agent "SCD BYE" /bye` card-handle release between GnuPG and `ykman` steps.
- Added actionable error guidance when GnuPG fails to select an OpenPGP card due to `pcscd` / `scdaemon` CCID contention on GnuPG 2.4+, and documented the `scdaemon.conf` setup in `README.md` and `docs/installation/linux.md`.
- Migrated all native file open/save dialogs (report export, OpenPGP photo picker, PIV PEM loader, and offline advisory catalog loader) to non-blocking `rfd::AsyncFileDialog` tasks so the desktop UI never freezes waiting on `xdg-desktop-portal`.
- Added a native Rust rendered report preview (with Rendered / Raw source toggle for Markdown and HTML, keeping JSON as copyable code) in **Profiles & Reports -> Reports & Log** without embedding a WebView or browser engine.
- Improved Guided Setup clarity and safety: highlighted selected key count, profile card, and cryptographic algorithm; explained single-profile-per-run policy selection; required explicit OpenPGP Admin PIN and FIDO2 PIN validation on Step 4 (with an explicit Preview-only override and no silent `12345678` fallback); removed the ambiguous Step 5 Continue button; added a `Cancel & Start Over` footer action; and gated multi-YubiKey swap prompts until the active key completes all steps.

### Documentation
- Added cleaned and serial-redacted Overview screenshot (`assets/screenshots/overview.png`) to `README.md`.
- Documented protected `main` pull-request checks, Rust `1.92+` prerequisite, and immutable release tag policies in `CONTRIBUTING.md`.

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
