# Contributing to YubiKey Gen

Thank you for your interest in contributing to **YubiKey Gen**.

## Prerequisites

- Rust toolchain (`1.92+`, Edition 2024) with `rustfmt`, `clippy`, and a C compiler
- On Linux: `build-essential`, `libxkbcommon-dev`, and `pkg-config`

## Project Layout

- `apps/desktop/` - Native Iced 0.14 desktop application (`yubikey-gen`)
- `crates/ykg-core/` - Shared types, secret redaction, input validation, OS paths, preferences
- `crates/ykg-crypto/` - OpenPGP/PIV/SSH command planners, PEM inspection, PQC assessment
- `crates/ykg-device/` - Hardware capability model and device provider (`SystemDeviceProvider`, test mocks)
- `crates/ykg-policies/` - Versioned cryptographic policy checks
- `crates/ykg-advisories/` - Local advisory matching and offline ML-DSA-87 (FIPS 204) signature verification
- `crates/ykg-profiles/` - Secret-free TOML configuration profiles
- `crates/ykg-provisioning/` - Two-phase provisioning planner, dry-run engine, destructive reset gate
- `crates/ykg-reporting/` - Sanitized Markdown, JSON, and HTML report exporters
- `crates/ykg-platform/` - Host tool and smart card service diagnostics

## Engineering and Security Rules

1. Use **YubiKey Gen** as the official application name in UI, docs, and metadata.
2. Research and vet every security-critical or cryptographic dependency before adding it (verify active maintenance, security audit history, RustSec advisories, and licensing from authoritative sources). Do not introduce unmaintained or risky cryptographic crates.
3. Never log, serialize, or persist PINs, PUKs, Admin PINs, management keys, OTP seeds, or private keys. Clear UI secret buffers immediately after use.
4. Never pass secrets via command-line arguments and never invoke shell wrappers (`sh -c`, `cmd /c`).
5. Never auto-retry failed PIN or PUK operations.
6. Do not add `unsafe` blocks, `.unwrap()`, `.expect()`, or `panic!()` in production code.
7. Respect the one-way crate dependency graph enforced by `scripts/check-boundaries.sh`.
8. Never execute writes against physical YubiKeys in automated tests; write deterministic tests using `MockDeviceProvider` under `#[cfg(test)]`.
9. Keep prose and UI copy plain, direct, and concise: no emojis, no marketing language, and use ASCII hyphen-minus (`-`) instead of em/en dashes.
10. Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`, `security:`).

## Pull Request and Branch Workflow

- The `main` branch is protected: direct pushes and force pushes are disabled, and a linear commit history is required.
- Branch from an up-to-date `main`, commit your changes on a dedicated feature branch, and open a Pull Request.
- Pull Requests must be up to date with `main` and pass all 5 required GitHub Actions checks before merging:
  - `Format, Clippy, and Boundaries`
  - `Test and Build (ubuntu-latest)`
  - `Test and Build (windows-latest)`
  - `Test and Build (macos-latest)`
  - `Dependency Audit and License Validation`
- Published release tags (`v*`) are immutable and cannot be modified or deleted.

## Verification Before Opening a Pull Request

Run all checks locally before submitting a PR:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
bash scripts/check-boundaries.sh
```

## Reporting Security Issues

Do not open public issues for suspected security vulnerabilities. Follow the private reporting process in [SECURITY.md](SECURITY.md).
