//! Cross-platform OS diagnostics and safe external tool discovery.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticStatus {
    Ready,
    Warning,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub status: DiagnosticStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformDiagnostics {
    pub os_name: String,
    pub arch: String,
    pub checks: Vec<DiagnosticCheck>,
    pub platform_notes: Vec<String>,
}

/// Safely locates an executable on PATH (and `~/.local/bin` on Unix for pipx installs) without executing a shell.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return None;
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if is_executable(&candidate) {
                return Some(candidate);
            }
            #[cfg(windows)]
            {
                let exe = dir.join(format!("{name}.exe"));
                if is_executable(&exe) {
                    return Some(exe);
                }
            }
        }
    }
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME") {
        let local_bin = PathBuf::from(home).join(".local").join("bin").join(name);
        if is_executable(&local_bin) {
            return Some(local_bin);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// Runs a fixed-argument `--version` check against a discovered binary (argv-only, no shell).
pub fn probe_tool_version(binary: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(binary).args(args).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first = stdout.lines().next().map(str::trim).unwrap_or("");
    if !first.is_empty() {
        return Some(first.to_string());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let err_first = stderr.lines().next().map(str::trim).unwrap_or("");
    if !err_first.is_empty() {
        Some(err_first.to_string())
    } else {
        None
    }
}

/// Collects non-destructive local platform and toolchain diagnostics.
pub fn collect_platform_diagnostics() -> PlatformDiagnostics {
    let os_name = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let mut checks = Vec::new();

    // Check GnuPG
    match find_binary("gpg") {
        Some(path) => {
            let ver = probe_tool_version(&path, &["--version"])
                .unwrap_or_else(|| "version unknown".into());
            checks.push(DiagnosticCheck {
                name: "GnuPG (gpg)".into(),
                status: DiagnosticStatus::Ready,
                detail: format!("{ver} ({})", path.display()),
                remediation: None,
            });
        }
        None => checks.push(DiagnosticCheck {
            name: "GnuPG (gpg)".into(),
            status: DiagnosticStatus::Missing,
            detail: "gpg not found in PATH.".into(),
            remediation: Some(
                "Install GnuPG (e.g. apt install gnupg2, brew install gnupg, or Gpg4win) to enable OpenPGP keyring integration.".into(),
            ),
        }),
    }

    // Check ssh-keygen
    match find_binary("ssh-keygen") {
        Some(path) => checks.push(DiagnosticCheck {
            name: "OpenSSH (ssh-keygen)".into(),
            status: DiagnosticStatus::Ready,
            detail: format!("Available at {}", path.display()),
            remediation: None,
        }),
        None => checks.push(DiagnosticCheck {
            name: "OpenSSH (ssh-keygen)".into(),
            status: DiagnosticStatus::Warning,
            detail: "ssh-keygen not found in PATH.".into(),
            remediation: Some(
                "Install OpenSSH 8.2+ to generate hardware-backed ed25519-sk / ecdsa-sk SSH keys."
                    .into(),
            ),
        }),
    }

    // Check optional ykman
    match find_binary("ykman") {
        Some(path) => {
            let ver = probe_tool_version(&path, &["--version"])
                .unwrap_or_else(|| "installed".into());
            checks.push(DiagnosticCheck {
                name: "YubiKey Manager CLI (ykman - optional)".into(),
                status: DiagnosticStatus::Ready,
                detail: format!("{ver} ({})", path.display()),
                remediation: None,
            });
        }
        None => checks.push(DiagnosticCheck {
            name: "YubiKey Manager CLI (ykman - optional)".into(),
            status: DiagnosticStatus::Warning,
            detail: "Not installed (required for full PIV/FIDO2/OATH management and application resets).".into(),
            remediation: Some(if cfg!(target_os = "linux") {
                "Ubuntu/Debian: sudo apt update && sudo apt install -y pipx pcscd libpcsclite-dev swig gcc python3-dev && sudo systemctl enable --now pcscd.service && pipx install yubikey-manager && pipx ensurepath".into()
            } else if cfg!(target_os = "macos") {
                "macOS: brew install ykman".into()
            } else {
                "Install YubiKey Manager CLI (ykman) and add it to PATH.".into()
            }),
        }),
    }

    // Platform-specific smart card service check
    #[cfg(target_os = "linux")]
    {
        let pcsc_socket = Path::new("/run/pcscd/pcscd.comm");
        if pcsc_socket.exists() {
            checks.push(DiagnosticCheck {
                name: "PC/SC Smart Card Daemon (pcscd)".into(),
                status: DiagnosticStatus::Ready,
                detail: "pcscd socket active at /run/pcscd/pcscd.comm.".into(),
                remediation: None,
            });
        } else {
            checks.push(DiagnosticCheck {
                name: "PC/SC Smart Card Daemon (pcscd)".into(),
                status: DiagnosticStatus::Warning,
                detail: "pcscd socket not detected at /run/pcscd/pcscd.comm.".into(),
                remediation: Some(
                    "Enable pcscd (sudo systemctl enable --now pcscd.socket) and ensure udev / Polkit rules permit smart card access.".into(),
                ),
            });
        }

        let udev_paths = [
            Path::new("/etc/udev/rules.d/70-u2f.rules"),
            Path::new("/usr/lib/udev/rules.d/70-u2f.rules"),
            Path::new("/lib/udev/rules.d/70-u2f.rules"),
        ];
        if udev_paths.iter().any(|p| p.exists()) {
            checks.push(DiagnosticCheck {
                name: "Linux FIDO2 udev Rules".into(),
                status: DiagnosticStatus::Ready,
                detail: "FIDO/U2F udev rules detected.".into(),
                remediation: None,
            });
        } else {
            checks.push(DiagnosticCheck {
                name: "Linux FIDO2 udev Rules".into(),
                status: DiagnosticStatus::Warning,
                detail: "Standard 70-u2f.rules not found in standard udev directories.".into(),
                remediation: Some(
                    "Install libfido2 / u2f-udev rules and reload udev (sudo udevadm control --reload-rules) for non-root FIDO2 access.".into(),
                ),
            });
        }
    }

    #[cfg(target_os = "macos")]
    {
        checks.push(DiagnosticCheck {
            name: "macOS CryptoTokenKit / PC/SC".into(),
            status: DiagnosticStatus::Ready,
            detail: "Built-in macOS PC/SC framework available.".into(),
            remediation: None,
        });
    }

    #[cfg(target_os = "windows")]
    {
        checks.push(DiagnosticCheck {
            name: "Windows Smart Card Service (SCardSvr)".into(),
            status: DiagnosticStatus::Ready,
            detail: "Windows WinSCard subsystem available; verify Administrator elevation for FIDO2 CTAP2 administration if prompted.".into(),
            remediation: None,
        });
    }

    let platform_notes = match os_name.as_str() {
        "linux" => vec![
            "Linux: Add 'disable-ccid' to ~/.gnupg/scdaemon.conf to avoid contention between GnuPG and pcscd.".into(),
            "Linux: Ensure your user belongs to the appropriate smartcard/polkit group if pcscd denies access.".into(),
        ],
        "macos" => vec![
            "macOS: Install pinentry-mac and configure gpg-agent.conf for GUI PIN prompts.".into(),
            "macOS: Grant USB/Input Monitoring permission if prompted by macOS privacy controls.".into(),
        ],
        "windows" => vec![
            "Windows: Set 'reader-port' in %APPDATA%/gnupg/scdaemon.conf if Windows Hello virtual smart cards conflict with your YubiKey.".into(),
            "Windows: FIDO2 administrative operations on Windows 10/11 may require Windows WebAuthn API or elevated privileges.".into(),
        ],
        _ => vec!["Verify OS smart card and USB HID permissions for your platform.".into()],
    };

    PlatformDiagnostics {
        os_name,
        arch,
        checks,
        platform_notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_binary_rejects_path_traversal() {
        assert!(find_binary("../sh").is_none());
        assert!(find_binary("/bin/sh").is_none());
    }

    #[test]
    fn collects_diagnostics_without_panicking() {
        let diag = collect_platform_diagnostics();
        assert!(!diag.os_name.is_empty());
        assert!(!diag.checks.is_empty());
    }
}
