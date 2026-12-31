//! Safe argv-only live hardware adapters (`ykman`, `gpg`, `gpg-connect-agent`)
//! with stdin-only secret piping and pure output parsers.

use semver::Version;
use std::io::Write;
use std::process::{Command, Stdio};
use time::OffsetDateTime;
use ykg_core::{
    CryptoAlgorithm, DeviceSource, KeyOrigin, KeyPurpose, OpenPgpState, PinRetryState, Result,
    SecretText, SlotKeyMetadata, TouchPolicy, TransportInterface, YkgError, YubiKeyApp,
    YubiKeyDevice, YubiKeyModel,
};
use ykg_platform::find_binary;

/// Fixed argv arrays for headless GnuPG invocations (no controlling `/dev/tty` when
/// launched from a GUI desktop shortcut on Linux, macOS, or Windows).
const GPG_CARD_STATUS_ARGS: &[&str] = &["--no-tty", "--batch", "--card-status", "--with-colons"];
const GPG_ENABLE_KDF_ARGS: &[&str] = &[
    "--no-tty",
    "--command-fd",
    "0",
    "--pinentry-mode",
    "loopback",
    "--card-edit",
];
const GPG_CHANGE_PIN_ARGS: &[&str] = &[
    "--no-tty",
    "--command-fd",
    "0",
    "--pinentry-mode",
    "loopback",
    "--change-pin",
];

/// Validates that a serial string contains only safe ASCII digits/hex characters before passing to CLI argv.
pub fn validate_serial_arg(serial: &str) -> Result<&str> {
    let trimmed = serial.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(YkgError::Validation(format!(
            "Refusing invalid device serial identifier: '{serial}'."
        )));
    }
    Ok(trimmed)
}

/// Executes an external command with fixed argv array and optional zeroized stdin payload.
/// Secrets are strictly written over the private stdin pipe and never appear in CLI argv.
fn run_argv_with_stdin(
    binary_name: &str,
    args: &[&str],
    stdin_payload: Option<&SecretText>,
) -> Result<String> {
    let bin = find_binary(binary_name).ok_or_else(|| YkgError::ExternalToolUnavailable {
        tool: binary_name.to_string(),
        hint: format!("Install '{binary_name}' to execute live hardware operations on this host."),
    })?;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    let mut child = cmd.spawn().map_err(|e| YkgError::ExternalToolFailed {
        tool: binary_name.to_string(),
        detail: format!("Failed to spawn process: {e}"),
    })?;

    if let Some(secret) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(secret.expose_secret().as_bytes())
            .map_err(|e| YkgError::ExternalToolFailed {
                tool: binary_name.to_string(),
                detail: format!("Failed writing to process stdin: {e}"),
            })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| YkgError::ExternalToolFailed {
            tool: binary_name.to_string(),
            detail: format!("Failed awaiting process completion: {e}"),
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("wrong pin")
            || lower.contains("bad pin")
            || lower.contains("incorrect pin")
            || lower.contains("verification failed")
        {
            return Err(YkgError::AuthenticationFailed {
                remaining_retries: None,
                detail: format!("{binary_name} rejected the supplied PIN or credential."),
            });
        }
        if lower.contains("blocked") || lower.contains("retries exhausted") {
            return Err(YkgError::PinRetriesExhausted(format!(
                "{binary_name} reported PIN/PUK is blocked."
            )));
        }
        if binary_name == "gpg"
            && (lower.contains("loopback") || lower.contains("pinentry"))
            && lower.contains("not allowed")
        {
            return Err(YkgError::ExternalToolFailed {
                tool: binary_name.to_string(),
                detail: "GnuPG rejected loopback PIN entry. Ensure 'allow-loopback-pinentry' is enabled in ~/.gnupg/gpg-agent.conf and reload gpg-agent.".into(),
            });
        }
        return Err(YkgError::ExternalToolFailed {
            tool: binary_name.to_string(),
            detail: if stderr.trim().is_empty() {
                format!("Exited with status {}", output.status)
            } else {
                stderr.lines().take(3).collect::<Vec<_>>().join(" | ")
            },
        });
    }

    Ok(stdout)
}

/// Runs `gpg-connect-agent "scd serialno" "learn --force" /bye` to switch GnuPG stubs
/// between Primary and Backup OpenPGP YubiKeys (modeled after YubiKey-Guide/scripts/switchKeys.sh).
pub fn switch_gpg_card_stub() -> Result<String> {
    let out = run_argv_with_stdin(
        "gpg-connect-agent",
        &["scd serialno", "learn --force", "/bye"],
        None,
    )?;
    Ok(if out.trim().is_empty() {
        "GnuPG card stub updated for currently inserted YubiKey.".into()
    } else {
        out.trim().to_string()
    })
}

/// Parses `ykman --device <serial> info` output into a structured `YubiKeyDevice`.
pub fn parse_ykman_info(serial: &str, raw: &str) -> YubiKeyDevice {
    let mut model = YubiKeyModel::Unknown;
    let mut firmware = Version::new(5, 0, 0);
    let mut form_factor = "USB Security Key".to_string();
    let mut nfc_supported = false;
    let mut is_fips = false;
    let mut supported_apps = Vec::new();
    let mut enabled_apps = Vec::new();
    let mut enabled_interfaces = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Device type:") {
            let dt = rest.trim();
            let lower = dt.to_ascii_lowercase();
            is_fips = lower.contains("fips");
            nfc_supported = lower.contains("nfc");
            model = classify_model_name(dt);
        } else if let Some(rest) = trimmed.strip_prefix("Firmware version:") {
            if let Ok(v) = Version::parse(rest.trim()) {
                firmware = v;
            }
        } else if let Some(rest) = trimmed.strip_prefix("Form factor:") {
            form_factor = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Enabled USB interfaces:") {
            let lower = rest.to_ascii_lowercase();
            if lower.contains("ccid") {
                enabled_interfaces.push(TransportInterface::UsbCcid);
            }
            if lower.contains("fido") {
                enabled_interfaces.push(TransportInterface::UsbFido);
            }
            if lower.contains("otp") {
                enabled_interfaces.push(TransportInterface::UsbOtp);
            }
        } else if trimmed.starts_with("NFC transport is enabled") {
            nfc_supported = true;
            enabled_interfaces.push(TransportInterface::NfcCcid);
            enabled_interfaces.push(TransportInterface::NfcFido);
        } else {
            let app_opt = if trimmed.starts_with("OpenPGP") {
                Some(YubiKeyApp::OpenPgp)
            } else if trimmed.starts_with("PIV") {
                Some(YubiKeyApp::Piv)
            } else if trimmed.starts_with("FIDO2") {
                Some(YubiKeyApp::Fido2)
            } else if trimmed.starts_with("FIDO U2F") {
                Some(YubiKeyApp::FidoU2f)
            } else if trimmed.starts_with("OATH") {
                Some(YubiKeyApp::Oath)
            } else if trimmed.starts_with("Yubico OTP") {
                Some(YubiKeyApp::YubicoOtp)
            } else {
                None
            };
            if let Some(app) = app_opt {
                let lower = trimmed.to_ascii_lowercase();
                if !lower.contains("not available") {
                    supported_apps.push(app);
                }
                if lower.contains("enabled") {
                    enabled_apps.push(app);
                }
            }
        }
    }

    if supported_apps.is_empty() {
        supported_apps.push(YubiKeyApp::Fido2);
    }

    YubiKeyDevice {
        serial: serial.to_string(),
        model,
        firmware,
        form_factor,
        source: DeviceSource::PhysicalHardware,
        is_fips,
        is_pqc_evaluation_hardware: model == YubiKeyModel::YubiKeyPqcBeta,
        nfc_supported,
        enabled_interfaces,
        supported_apps,
        enabled_apps,
        openpgp: None,
        piv: None,
        fido2: None,
        oath: None,
        otp: None,
        inspected_at: OffsetDateTime::now_utc(),
    }
}

fn classify_model_name(name: &str) -> YubiKeyModel {
    let l = name.to_ascii_lowercase();
    if l.contains("pqc") {
        YubiKeyModel::YubiKeyPqcBeta
    } else if l.contains("bio") {
        YubiKeyModel::YubiKeyBio
    } else if l.contains("security key") {
        YubiKeyModel::SecurityKeyNfc
    } else if l.contains("5") && l.contains("fips") {
        YubiKeyModel::YubiKey5Fips
    } else if l.contains("5c") && l.contains("nano") {
        YubiKeyModel::YubiKey5CNano
    } else if l.contains("5c") && l.contains("nfc") {
        YubiKeyModel::YubiKey5CNfc
    } else if l.contains("5ci") {
        YubiKeyModel::YubiKey5Ci
    } else if l.contains("5") && l.contains("nano") {
        YubiKeyModel::YubiKey5Nano
    } else if l.contains("5") && l.contains("nfc") {
        YubiKeyModel::YubiKey5Nfc
    } else if l.contains("yubikey 4") {
        YubiKeyModel::YubiKey4
    } else {
        YubiKeyModel::Unknown
    }
}

/// Parses `gpg --card-status --with-colons` into a `YubiKeyDevice` with OpenPGP slot metadata.
pub fn parse_gpg_card_status_colons(raw: &str) -> Option<YubiKeyDevice> {
    let mut serial = None;
    let mut version_str = None;
    let mut cardholder = None;
    let mut login_data = None;
    let mut pub_url = None;
    let mut reader = String::new();
    let mut reader_vid = String::new();
    let mut reader_pid = String::new();
    let mut sig_counter = 0u32;
    let mut user_retries = 3u8;
    let mut reset_retries = Some(3u8);
    let mut admin_retries = Some(3u8);
    let mut kdf_enabled = false;
    let mut fpr_sig: Option<String> = None;
    let mut fpr_enc: Option<String> = None;
    let mut fpr_aut: Option<String> = None;

    for line in raw.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        match cols.first().copied() {
            Some("Reader") | Some("reader") => {
                if let Some(r) = cols.get(1) {
                    reader = (*r).to_string();
                    if r.eq_ignore_ascii_case("1050") {
                        reader_vid = (*r).to_ascii_lowercase();
                        if let Some(p) = cols.get(2) {
                            reader_pid = (*p).to_ascii_lowercase();
                        }
                    }
                }
            }
            Some("serial") => {
                if let Some(s) = cols.get(1)
                    && !s.is_empty()
                {
                    serial = Some((*s).to_string());
                }
            }
            Some("version") => {
                if let Some(v) = cols.get(1)
                    && !v.is_empty()
                {
                    version_str = Some((*v).to_string());
                }
            }
            Some("name") => {
                let last = cols.get(1).copied().unwrap_or("").trim();
                let first = cols.get(2).copied().unwrap_or("").trim();
                let combined = format!("{first} {last}").trim().to_string();
                if !combined.is_empty() {
                    cardholder = Some(combined);
                }
            }
            Some("login") => {
                if let Some(l) = cols.get(1)
                    && !l.is_empty()
                {
                    login_data = Some((*l).to_string());
                }
            }
            Some("url") => {
                if let Some(u) = cols.get(1)
                    && !u.is_empty()
                {
                    pub_url = Some((*u).to_string());
                }
            }
            Some("sigcount") => {
                if let Some(c) = cols.get(1) {
                    sig_counter = c.parse().unwrap_or(0);
                }
            }
            Some("pincount") => {
                if let Some(u) = cols.get(1).and_then(|v| v.parse::<u8>().ok()) {
                    user_retries = u;
                }
                reset_retries = cols.get(2).and_then(|v| v.parse::<u8>().ok());
                admin_retries = cols.get(3).and_then(|v| v.parse::<u8>().ok());
            }
            Some("kdf") => {
                kdf_enabled = cols.get(1).copied().unwrap_or("off") != "off";
            }
            Some("fpr") => {
                fpr_sig = cols
                    .get(1)
                    .filter(|s| !s.is_empty())
                    .map(|s| (*s).to_string());
                fpr_enc = cols
                    .get(2)
                    .filter(|s| !s.is_empty())
                    .map(|s| (*s).to_string());
                fpr_aut = cols
                    .get(3)
                    .filter(|s| !s.is_empty())
                    .map(|s| (*s).to_string());
            }
            _ => {}
        }
    }

    let serial = serial?;
    let make_slot =
        |slot_id: &str, label: &str, purpose: KeyPurpose, fpr: Option<String>| SlotKeyMetadata {
            app: YubiKeyApp::OpenPgp,
            slot_id: slot_id.to_string(),
            label: label.to_string(),
            purpose,
            occupied: fpr.is_some(),
            algorithm: fpr.as_ref().map(|_| CryptoAlgorithm::Unknown),
            key_bits: None,
            fingerprint: fpr,
            subject: None,
            created_at: None,
            expires_at: None,
            origin: KeyOrigin::Unknown,
            hardware_backed: true,
            exportable: false,
            touch_policy: TouchPolicy::Off,
            pin_policy: None,
        };

    let slots = vec![
        make_slot("SIG", "Signature Key", KeyPurpose::Signing, fpr_sig),
        make_slot("ENC", "Encryption Key", KeyPurpose::Encryption, fpr_enc),
        make_slot(
            "AUT",
            "Authentication Key",
            KeyPurpose::Authentication,
            fpr_aut,
        ),
    ];

    let is_yubico_vid = reader_vid == "1050";
    let model = if reader.to_ascii_lowercase().contains("yubikey") {
        classify_model_name(&reader)
    } else if is_yubico_vid {
        match reader_pid.as_str() {
            "0120" => YubiKeyModel::SecurityKeyNfc,
            "0402" | "0404" | "0405" | "0406" | "0407" => YubiKeyModel::YubiKey5Nfc,
            _ => YubiKeyModel::Unknown,
        }
    } else {
        YubiKeyModel::Unknown
    };

    let form_factor = if is_yubico_vid {
        if reader_pid.is_empty() {
            "YubiKey USB (CCID)".into()
        } else {
            format!("YubiKey USB (PID:{reader_pid})")
        }
    } else if reader.is_empty() {
        "Detected via OpenPGP CCID".into()
    } else {
        reader
    };

    let mut enabled_interfaces = vec![TransportInterface::UsbCcid];
    let mut supported_apps = vec![YubiKeyApp::OpenPgp];
    let mut enabled_apps = vec![YubiKeyApp::OpenPgp];
    if is_yubico_vid && matches!(reader_pid.as_str(), "0406" | "0407") {
        enabled_interfaces.push(TransportInterface::UsbFido);
        supported_apps.push(YubiKeyApp::Piv);
        supported_apps.push(YubiKeyApp::Fido2);
        supported_apps.push(YubiKeyApp::Oath);
        enabled_apps.push(YubiKeyApp::Piv);
        enabled_apps.push(YubiKeyApp::Fido2);
        enabled_apps.push(YubiKeyApp::Oath);
    }
    if is_yubico_vid && matches!(reader_pid.as_str(), "0405" | "0407") {
        enabled_interfaces.push(TransportInterface::UsbOtp);
        supported_apps.push(YubiKeyApp::YubicoOtp);
        enabled_apps.push(YubiKeyApp::YubicoOtp);
    }

    Some(YubiKeyDevice {
        serial,
        model,
        firmware: Version::new(5, 0, 0),
        form_factor,
        source: DeviceSource::PhysicalHardware,
        is_fips: false,
        is_pqc_evaluation_hardware: false,
        nfc_supported: false,
        enabled_interfaces,
        supported_apps,
        enabled_apps,
        openpgp: Some(OpenPgpState {
            spec_version: version_str.unwrap_or_else(|| "3.4".into()),
            cardholder_name: cardholder,
            login_data,
            public_key_url: pub_url,
            kdf_enabled,
            force_signature_pin: false,
            signature_counter: sig_counter,
            pin_retries: PinRetryState {
                user_retries,
                reset_code_retries: reset_retries,
                admin_or_puk_retries: admin_retries,
                default_pin_suspected: false,
                default_admin_or_mgmt_suspected: false,
            },
            slots,
        }),
        piv: None,
        fido2: None,
        oath: None,
        otp: None,
        inspected_at: OffsetDateTime::now_utc(),
    })
}

/// Discovers live connected YubiKeys via `ykman` (if present) and/or `gpg --card-status --with-colons`.
pub fn discover_live_devices() -> Vec<YubiKeyDevice> {
    let mut found: Vec<YubiKeyDevice> = Vec::new();

    // 1. Prefer `ykman list --serials` if available for full multi-device + firmware visibility
    if let Ok(serials_out) = run_argv_with_stdin("ykman", &["list", "--serials"], None) {
        for line in serials_out.lines() {
            let serial = line.trim();
            if serial.is_empty() || validate_serial_arg(serial).is_err() {
                continue;
            }
            if let Ok(info_out) = run_argv_with_stdin("ykman", &["--device", serial, "info"], None)
            {
                found.push(parse_ykman_info(serial, &info_out));
            }
        }
    }

    // 2. Probe OpenPGP via `gpg --no-tty --batch --card-status --with-colons`
    // (enriches or serves as fallback when ykman is absent).
    if let Ok(gpg_out) = run_argv_with_stdin("gpg", GPG_CARD_STATUS_ARGS, None)
        && let Some(mut gpg_dev) = parse_gpg_card_status_colons(&gpg_out)
    {
        if let Some(existing) = found.iter_mut().find(|d| d.serial == gpg_dev.serial) {
            existing.openpgp = gpg_dev.openpgp;
        } else {
            enrich_from_linux_usb_sysfs(&mut gpg_dev);
            found.push(gpg_dev);
        }
    }

    found
}

/// Parses Yubico USB `bcdDevice` 4-digit hex firmware string (e.g. `0574` -> `5.7.4`).
pub fn parse_yubico_bcd_device(hex: &str) -> Option<Version> {
    let s = hex.trim();
    if s.len() != 4 || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let major: u64 = s.get(0..2)?.parse().ok()?;
    let minor: u64 = s.get(2..3)?.parse().ok()?;
    let patch: u64 = s.get(3..4)?.parse().ok()?;
    Some(Version::new(major, minor, patch))
}

/// On Linux, enriches a GnuPG-detected YubiKey with authentic USB descriptor product and firmware
/// (`bcdDevice`) from world-readable `/sys/bus/usb/devices` when `ykman` is not installed.
fn enrich_from_linux_usb_sysfs(dev: &mut YubiKeyDevice) {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
            return;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            let Ok(vid) = std::fs::read_to_string(dir.join("idVendor")) else {
                continue;
            };
            if !vid.trim().eq_ignore_ascii_case("1050") {
                continue;
            }
            if let Ok(bcd) = std::fs::read_to_string(dir.join("bcdDevice"))
                && let Some(ver) = parse_yubico_bcd_device(&bcd)
            {
                dev.firmware = ver;
            }
            if let Ok(product) = std::fs::read_to_string(dir.join("product")) {
                let trimmed = product.trim();
                if !trimmed.is_empty() {
                    dev.form_factor = trimmed.to_string();
                    let classified = classify_model_name(trimmed);
                    if classified != YubiKeyModel::Unknown {
                        dev.model = classified;
                    } else if trimmed.to_ascii_lowercase().contains("yubikey")
                        && dev.firmware.major >= 5
                    {
                        dev.model = YubiKeyModel::YubiKey5Nfc;
                    }
                }
            }
            break;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dev;
    }
}

/// Executes a live OpenPGP touch policy update using `ykman` with Admin PIN piped over stdin.
pub fn live_set_openpgp_touch(
    serial: &str,
    slot_id: &str,
    policy: TouchPolicy,
    admin_pin: &SecretText,
) -> Result<String> {
    let s = validate_serial_arg(serial)?;
    let slot_arg = match slot_id.to_ascii_uppercase().as_str() {
        "SIG" => "sig",
        "ENC" | "DEC" => "dec",
        "AUT" => "aut",
        other => {
            return Err(YkgError::Validation(format!(
                "Unsupported OpenPGP touch slot '{other}'."
            )));
        }
    };
    let pol_arg = match policy {
        TouchPolicy::Off => "off",
        TouchPolicy::On => "on",
        TouchPolicy::Fixed => "fixed",
        TouchPolicy::Cached => "cached",
        TouchPolicy::CachedFixed => "cached-fixed",
        TouchPolicy::NotSupported => {
            return Err(YkgError::Validation(
                "Touch policy is not supported.".into(),
            ));
        }
    };
    let stdin_data = SecretText::new(format!("{}\n", admin_pin.expose_secret()));
    run_argv_with_stdin(
        "ykman",
        &[
            "--device",
            s,
            "openpgp",
            "keys",
            "set-touch",
            "--force",
            slot_arg,
            pol_arg,
        ],
        Some(&stdin_data),
    )?;
    Ok(format!(
        "Live OpenPGP {slot_arg} touch policy set to {pol_arg} on #{s}."
    ))
}

/// Executes live OpenPGP KDF enablement via headless GnuPG (`--no-tty --command-fd 0 --pinentry-mode loopback --card-edit`).
pub fn live_enable_openpgp_kdf(admin_pin: &SecretText) -> Result<String> {
    let script = SecretText::new(format!(
        "admin\nkdf-setup\n{}\nquit\n",
        admin_pin.expose_secret()
    ));
    run_argv_with_stdin("gpg", GPG_ENABLE_KDF_ARGS, Some(&script))?;
    Ok("Live OpenPGP KDF setup completed via GnuPG.".into())
}

/// Executes live OpenPGP User PIN change via headless GnuPG (`--no-tty --command-fd 0 --pinentry-mode loopback --change-pin`).
pub fn live_change_openpgp_user_pin(
    current_pin: &SecretText,
    new_pin: &SecretText,
) -> Result<String> {
    let script = SecretText::new(format!(
        "1\n{}\n{}\n{}\nq\n",
        current_pin.expose_secret(),
        new_pin.expose_secret(),
        new_pin.expose_secret()
    ));
    run_argv_with_stdin("gpg", GPG_CHANGE_PIN_ARGS, Some(&script))?;
    Ok("Live OpenPGP User PIN changed via GnuPG (PIN values never logged).".into())
}

/// Executes live application reset via `ykman` (after serial verification).
pub fn live_reset_application(serial: &str, app: YubiKeyApp) -> Result<String> {
    let s = validate_serial_arg(serial)?;
    let sub = match app {
        YubiKeyApp::OpenPgp => "openpgp",
        YubiKeyApp::Piv => "piv",
        YubiKeyApp::Fido2 => "fido",
        YubiKeyApp::Oath => "oath",
        other => {
            return Err(YkgError::UnsupportedCapability {
                device: format!("#{s}"),
                detail: format!("Live reset for {other} is not wired via ykman."),
            });
        }
    };
    run_argv_with_stdin("ykman", &["--device", s, sub, "reset", "--force"], None)?;
    Ok(format!("Live {app} reset completed on #{s}."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ykman_info_fixture() {
        let sample = "\
Device type: YubiKey 5C NFC
Serial number: 14829011
Firmware version: 5.7.4
Form factor: Keychain (USB-C)
Enabled USB interfaces: OTP, FIDO, CCID
NFC transport is enabled

Applications\tUSB\t\tNFC
Yubico OTP\tEnabled\t\tEnabled
FIDO U2F\tEnabled\t\tEnabled
FIDO2\t\tEnabled\t\tEnabled
OATH\t\tEnabled\t\tEnabled
PIV\t\tEnabled\t\tEnabled
OpenPGP\t\tEnabled\t\tEnabled
";
        let dev = parse_ykman_info("14829011", sample);
        assert_eq!(dev.model, YubiKeyModel::YubiKey5CNfc);
        assert_eq!(dev.firmware, Version::new(5, 7, 4));
        assert!(dev.nfc_supported);
        assert!(dev.enabled_apps.contains(&YubiKeyApp::OpenPgp));
        assert!(dev.enabled_apps.contains(&YubiKeyApp::Piv));
        assert!(dev.enabled_apps.contains(&YubiKeyApp::Fido2));
    }

    #[test]
    fn parses_gpg_card_status_colons_fixture() {
        let sample = "\
Reader:Yubico YubiKey FIDO+CCID 00 00
version:3.4
serial:14829011
name:Doe:Jane
login:yk.jane01
sigcount:17
pincount:3:0:3
kdf:on
fpr:AAAABBBBCCCCDDDD111122223333444455556666::9999888877776666555544443333222211110000
";
        let parsed = parse_gpg_card_status_colons(sample);
        assert!(parsed.is_some());
        if let Some(dev) = parsed {
            assert_eq!(dev.serial, "14829011");
            assert!(dev.openpgp.is_some());
            if let Some(pgp) = dev.openpgp {
                assert!(pgp.kdf_enabled);
                assert_eq!(pgp.signature_counter, 17);
                assert_eq!(pgp.cardholder_name.as_deref(), Some("Jane Doe"));
                assert!(pgp.slots[0].occupied);
                assert!(!pgp.slots[1].occupied);
                assert!(pgp.slots[2].occupied);
            }
        }
    }

    #[test]
    fn rejects_unsafe_serial_arguments() {
        assert!(validate_serial_arg("14829011").is_ok());
        assert!(validate_serial_arg("1482; rm -rf /").is_err());
        assert!(validate_serial_arg("").is_err());
    }

    #[test]
    fn gpg_invocations_always_disable_tty_for_gui_launches() {
        for args in [
            GPG_CARD_STATUS_ARGS,
            GPG_ENABLE_KDF_ARGS,
            GPG_CHANGE_PIN_ARGS,
        ] {
            assert!(
                args.contains(&"--no-tty"),
                "gpg invocation missing --no-tty: {args:?}"
            );
        }
        assert!(GPG_ENABLE_KDF_ARGS.contains(&"--command-fd"));
        assert!(GPG_ENABLE_KDF_ARGS.contains(&"loopback"));
        assert!(GPG_CHANGE_PIN_ARGS.contains(&"--command-fd"));
        assert!(GPG_CHANGE_PIN_ARGS.contains(&"loopback"));
    }

    #[test]
    fn parses_yubico_bcd_device_and_gpg_vid_pid_reader() {
        assert_eq!(parse_yubico_bcd_device("0574"), Some(Version::new(5, 7, 4)));
        assert_eq!(parse_yubico_bcd_device("0543"), Some(Version::new(5, 4, 3)));
        assert_eq!(parse_yubico_bcd_device("abcd"), None);

        let sample = "reader:1050:0407:X:0\nserial:12567664\nversion:3.4\n";
        let dev = parse_gpg_card_status_colons(sample);
        assert!(dev.is_some());
        if let Some(d) = dev {
            assert_eq!(d.model, YubiKeyModel::YubiKey5Nfc);
            assert!(d.form_factor.contains("0407"));
            assert!(d.enabled_apps.contains(&YubiKeyApp::Fido2));
        }
    }
}
