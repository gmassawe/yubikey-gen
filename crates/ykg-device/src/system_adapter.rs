//! Safe argv-only live hardware adapters (`ykman`, `gpg`, `gpg-connect-agent`)
//! with stdin-only secret piping and pure output parsers.

use semver::Version;
use std::io::Write;
use std::process::{Command, Stdio};
use time::OffsetDateTime;
use ykg_core::{
    CryptoAlgorithm, DeviceSource, Fido2State, KeyOrigin, KeyPurpose, OpenPgpState, PinRetryState,
    Result, SecretText, SlotKeyMetadata, TouchPolicy, TransportInterface, YkgError, YubiKeyApp,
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

/// Extracts remaining PIN/PUK retry count from stderr messages like
/// `ERROR: Invalid PIN/PUK, 2 remaining` or `2 attempt(s) remaining`.
fn parse_remaining_retries(stderr: &str) -> Option<u8> {
    let lower = stderr.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == "remaining" && idx > 0 {
            for back in 1..=3.min(idx) {
                if let Ok(n) = tokens[idx - back].parse::<u8>() {
                    return Some(n);
                }
            }
        }
    }
    None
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
            || lower.contains("invalid pin")
            || lower.contains("incorrect pin")
            || lower.contains("verification failed")
        {
            let remaining_retries = parse_remaining_retries(&stderr);
            return Err(YkgError::AuthenticationFailed {
                remaining_retries,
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
        if binary_name == "gpg"
            && (lower.contains("selecting card failed")
                || lower.contains("openpgp card not available")
                || lower.contains("no such device"))
        {
            return Err(YkgError::ExternalToolFailed {
                tool: binary_name.to_string(),
                detail: "GnuPG could not access the OpenPGP smart card (often caused by pcscd / scdaemon CCID contention on GnuPG 2.4). On Linux, add 'disable-ccid' and 'pcsc-shared' to ~/.gnupg/scdaemon.conf and run 'gpgconf --kill scdaemon'.".into(),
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

/// Best-effort release of any cached GnuPG scdaemon card handle before switching
/// between `gpg` and `ykman` or swapping between YubiKeys.
fn release_gpg_scdaemon_card() {
    let _ = run_argv_with_stdin("gpg-connect-agent", &["SCD BYE", "/bye"], None);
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

/// Parses `ykman --device <serial> fido info` output into `Fido2State`.
pub fn parse_ykman_fido_info(raw: &str, firmware: &Version) -> Fido2State {
    let mut pin_set = false;
    let mut min_pin_length = 4u8;
    let mut force_pin_change = false;
    let mut pin_retries: Option<u8> = None;
    let mut max_resident_credentials = 25u16;
    let mut enterprise_attestation_supported = false;
    let mut uv_biometric_enrolled: Option<bool> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("must be changed") {
            force_pin_change = true;
        }
        if let Some(rest) = trimmed.strip_prefix("PIN:") {
            let val = rest.trim();
            let val_lower = val.to_ascii_lowercase();
            if val_lower.contains("not set")
                || val_lower.contains("disabled")
                || val_lower.contains("not supported")
            {
                pin_set = false;
                pin_retries = None;
            } else if val_lower.contains("blocked") {
                pin_set = true;
                pin_retries = Some(0);
            } else if val_lower == "set" {
                pin_set = true;
                pin_retries = None;
            } else {
                pin_set = true;
                pin_retries = val
                    .split_whitespace()
                    .next()
                    .and_then(|tok| tok.parse::<u8>().ok());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Minimum PIN length:") {
            if let Ok(len) = rest.trim().parse::<u8>() {
                min_pin_length = len;
            }
        } else if let Some(rest) = trimmed.strip_prefix("Credential storage remaining:") {
            if let Ok(rem) = rest.trim().parse::<u16>() {
                max_resident_credentials = rem;
            }
        } else if let Some(rest) = trimmed.strip_prefix("Enterprise Attestation:") {
            let val_lower = rest.trim().to_ascii_lowercase();
            enterprise_attestation_supported =
                val_lower.contains("enabled") || val_lower.contains("supported");
        } else if let Some(rest) = trimmed.strip_prefix("Fingerprints:") {
            let val_lower = rest.trim().to_ascii_lowercase();
            if val_lower.contains("not registered") {
                uv_biometric_enrolled = Some(false);
            } else if val_lower.contains("registered") {
                uv_biometric_enrolled = Some(true);
            }
        }
    }

    let ctap_version = if *firmware >= Version::new(5, 3, 0) {
        "CTAP 2.1".to_string()
    } else {
        "CTAP 2.0".to_string()
    };

    Fido2State {
        ctap_version,
        pin_set,
        min_pin_length,
        force_pin_change,
        pin_retries,
        max_resident_credentials,
        resident_credentials: Vec::new(),
        enterprise_attestation_supported,
        uv_biometric_enrolled,
    }
}

fn parse_touch_policy_label(val: &str) -> TouchPolicy {
    match val.trim().to_ascii_lowercase().as_str() {
        "on" => TouchPolicy::On,
        "fixed" => TouchPolicy::Fixed,
        "cached" => TouchPolicy::Cached,
        "cached-fixed" | "cached_fixed" => TouchPolicy::CachedFixed,
        "off" => TouchPolicy::Off,
        _ => TouchPolicy::Off,
    }
}

/// Parses `ykman --device <serial> openpgp info` output into `OpenPgpState`.
pub fn parse_ykman_openpgp_info(raw: &str) -> OpenPgpState {
    let mut spec_version = "3.4".to_string();
    let mut user_retries = 3u8;
    let mut reset_retries: Option<u8> = Some(0);
    let mut admin_retries: Option<u8> = Some(3);
    let mut force_signature_pin = false;
    let mut kdf_enabled = false;

    let mut sig_fpr: Option<String> = None;
    let mut enc_fpr: Option<String> = None;
    let mut aut_fpr: Option<String> = None;
    let mut sig_touch = TouchPolicy::Off;
    let mut enc_touch = TouchPolicy::Off;
    let mut aut_touch = TouchPolicy::Off;

    let mut current_slot: Option<&str> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("OpenPGP version:") {
            let v = rest.trim();
            if !v.is_empty() {
                spec_version = v.to_string();
            }
            current_slot = None;
        } else if let Some(rest) = trimmed.strip_prefix("PIN tries remaining:") {
            if let Ok(n) = rest.trim().parse::<u8>() {
                user_retries = n;
            }
            current_slot = None;
        } else if let Some(rest) = trimmed.strip_prefix("Reset code tries remaining:") {
            reset_retries = rest.trim().parse::<u8>().ok();
            current_slot = None;
        } else if let Some(rest) = trimmed.strip_prefix("Admin PIN tries remaining:") {
            admin_retries = rest.trim().parse::<u8>().ok();
            current_slot = None;
        } else if let Some(rest) = trimmed.strip_prefix("Require PIN for signature:") {
            force_signature_pin = rest.trim().eq_ignore_ascii_case("true");
            current_slot = None;
        } else if let Some(rest) = trimmed.strip_prefix("KDF enabled:") {
            kdf_enabled = rest.trim().eq_ignore_ascii_case("true");
            current_slot = None;
        } else if trimmed.starts_with("Signature key:") {
            current_slot = Some("SIG");
        } else if trimmed.starts_with("Decryption key:") {
            current_slot = Some("ENC");
        } else if trimmed.starts_with("Authentication key:") {
            current_slot = Some("AUT");
        } else if trimmed.starts_with("Attestation key:") {
            current_slot = None;
        } else if let Some(rest) = trimmed.strip_prefix("Fingerprint:") {
            let fpr = rest.split_whitespace().collect::<String>();
            if !fpr.is_empty() && !fpr.eq_ignore_ascii_case("notset") {
                match current_slot {
                    Some("SIG") => sig_fpr = Some(fpr),
                    Some("ENC") => enc_fpr = Some(fpr),
                    Some("AUT") => aut_fpr = Some(fpr),
                    _ => {}
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Touch policy:") {
            let pol = parse_touch_policy_label(rest);
            match current_slot {
                Some("SIG") => sig_touch = pol,
                Some("ENC") => enc_touch = pol,
                Some("AUT") => aut_touch = pol,
                _ => {}
            }
        }
    }

    let make_slot = |slot_id: &str,
                     label: &str,
                     purpose: KeyPurpose,
                     fpr: Option<String>,
                     touch_policy: TouchPolicy| SlotKeyMetadata {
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
        touch_policy,
        pin_policy: None,
    };

    OpenPgpState {
        spec_version,
        cardholder_name: None,
        login_data: None,
        public_key_url: None,
        kdf_enabled,
        force_signature_pin,
        signature_counter: 0,
        pin_retries: PinRetryState {
            user_retries,
            reset_code_retries: reset_retries,
            admin_or_puk_retries: admin_retries,
            default_pin_suspected: false,
            default_admin_or_mgmt_suspected: false,
        },
        slots: vec![
            make_slot(
                "SIG",
                "Signature Key",
                KeyPurpose::Signing,
                sig_fpr,
                sig_touch,
            ),
            make_slot(
                "ENC",
                "Encryption Key",
                KeyPurpose::Encryption,
                enc_fpr,
                enc_touch,
            ),
            make_slot(
                "AUT",
                "Authentication Key",
                KeyPurpose::Authentication,
                aut_fpr,
                aut_touch,
            ),
        ],
    }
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
                let mut dev = parse_ykman_info(serial, &info_out);
                if dev.enabled_apps.contains(&YubiKeyApp::Fido2)
                    && let Ok(fido_out) =
                        run_argv_with_stdin("ykman", &["--device", serial, "fido", "info"], None)
                {
                    dev.fido2 = Some(parse_ykman_fido_info(&fido_out, &dev.firmware));
                }
                if dev.enabled_apps.contains(&YubiKeyApp::OpenPgp)
                    && let Ok(pgp_out) =
                        run_argv_with_stdin("ykman", &["--device", serial, "openpgp", "info"], None)
                {
                    dev.openpgp = Some(parse_ykman_openpgp_info(&pgp_out));
                }
                found.push(dev);
            }
        }
    }

    // 2. Probe OpenPGP via `gpg --no-tty --batch --card-status --with-colons`
    // (enriches cardholder/sigcount or serves as fallback when ykman is absent).
    if let Ok(gpg_out) = run_argv_with_stdin("gpg", GPG_CARD_STATUS_ARGS, None)
        && let Some(mut gpg_dev) = parse_gpg_card_status_colons(&gpg_out)
    {
        if let Some(existing) = found.iter_mut().find(|d| d.serial == gpg_dev.serial) {
            match (&mut existing.openpgp, gpg_dev.openpgp) {
                (Some(yk_pgp), Some(gpg_pgp)) => {
                    yk_pgp.cardholder_name = gpg_pgp.cardholder_name;
                    yk_pgp.login_data = gpg_pgp.login_data;
                    yk_pgp.public_key_url = gpg_pgp.public_key_url;
                    yk_pgp.signature_counter = gpg_pgp.signature_counter;
                    if gpg_pgp.kdf_enabled {
                        yk_pgp.kdf_enabled = true;
                    }
                    for gpg_slot in gpg_pgp.slots {
                        if let Some(target) = yk_pgp
                            .slots
                            .iter_mut()
                            .find(|s| s.slot_id == gpg_slot.slot_id)
                            && target.fingerprint.is_none()
                            && gpg_slot.fingerprint.is_some()
                        {
                            target.occupied = gpg_slot.occupied;
                            target.fingerprint = gpg_slot.fingerprint;
                            target.algorithm = gpg_slot.algorithm;
                        }
                    }
                }
                (None, Some(gpg_pgp)) => {
                    existing.openpgp = Some(gpg_pgp);
                }
                _ => {}
            }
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
    release_gpg_scdaemon_card();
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
    release_gpg_scdaemon_card();
    let script = SecretText::new(format!(
        "admin\nkdf-setup\n{}\nquit\n",
        admin_pin.expose_secret()
    ));
    let res = run_argv_with_stdin("gpg", GPG_ENABLE_KDF_ARGS, Some(&script));
    release_gpg_scdaemon_card();
    res?;
    Ok("Live OpenPGP KDF setup completed via GnuPG.".into())
}

/// Executes live OpenPGP User PIN change via headless GnuPG (`--no-tty --command-fd 0 --pinentry-mode loopback --change-pin`).
pub fn live_change_openpgp_user_pin(
    current_pin: &SecretText,
    new_pin: &SecretText,
) -> Result<String> {
    release_gpg_scdaemon_card();
    let script = SecretText::new(format!(
        "1\n{}\n{}\n{}\nq\n",
        current_pin.expose_secret(),
        new_pin.expose_secret(),
        new_pin.expose_secret()
    ));
    let res = run_argv_with_stdin("gpg", GPG_CHANGE_PIN_ARGS, Some(&script));
    release_gpg_scdaemon_card();
    res?;
    Ok("Live OpenPGP User PIN changed via GnuPG (PIN values never logged).".into())
}

/// Sets an initial FIDO2 PIN via `ykman --device <serial> fido access change-pin` with stdin piping.
/// Non-TTY `ykman` reads exactly one line for the new PIN and never logs or places it in argv.
pub fn live_set_fido2_pin(serial: &str, new_pin: &SecretText) -> Result<String> {
    let s = validate_serial_arg(serial)?;
    if new_pin.expose_secret().chars().count() < 4 {
        return Err(YkgError::Validation(
            "FIDO2 PIN must be at least 4 characters long.".into(),
        ));
    }
    let stdin_data = SecretText::new(format!("{}\n", new_pin.expose_secret()));
    run_argv_with_stdin(
        "ykman",
        &["--device", s, "fido", "access", "change-pin"],
        Some(&stdin_data),
    )?;
    Ok(format!(
        "Live FIDO2 PIN set on #{s} (PIN value never logged)."
    ))
}

/// Changes an existing FIDO2 PIN via `ykman --device <serial> fido access change-pin` with stdin piping.
pub fn live_change_fido2_pin(
    serial: &str,
    current_pin: &SecretText,
    new_pin: &SecretText,
) -> Result<String> {
    let s = validate_serial_arg(serial)?;
    if new_pin.expose_secret().chars().count() < 4 {
        return Err(YkgError::Validation(
            "New FIDO2 PIN must be at least 4 characters long.".into(),
        ));
    }
    let stdin_data = SecretText::new(format!(
        "{}\n{}\n",
        current_pin.expose_secret(),
        new_pin.expose_secret()
    ));
    run_argv_with_stdin(
        "ykman",
        &["--device", s, "fido", "access", "change-pin"],
        Some(&stdin_data),
    )?;
    Ok(format!(
        "Live FIDO2 PIN changed on #{s} (PIN values never logged)."
    ))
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
    release_gpg_scdaemon_card();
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

    #[test]
    fn parses_ykman_fido_info_pin_unset_and_set() {
        let fw = Version::new(5, 4, 3);
        let unset_raw = "\
PIN: Not set
Minimum PIN length: 4
Always Require UV: Off
Credential storage remaining: 25
Enterprise Attestation: Disabled
";
        let unset = parse_ykman_fido_info(unset_raw, &fw);
        assert!(!unset.pin_set);
        assert_eq!(unset.pin_retries, None);
        assert_eq!(unset.min_pin_length, 4);
        assert_eq!(unset.max_resident_credentials, 25);
        assert_eq!(unset.ctap_version, "CTAP 2.1");
        assert!(!unset.force_pin_change);

        let set_raw = "\
PIN: 8 attempt(s) remaining
NOTE: The FIDO PIN is disabled and must be changed before it can be used!
Minimum PIN length: 6
Fingerprints: Registered, 5 attempt(s) remaining
Credential storage remaining: 100
Enterprise Attestation: Enabled
";
        let set = parse_ykman_fido_info(set_raw, &fw);
        assert!(set.pin_set);
        assert_eq!(set.pin_retries, Some(8));
        assert!(set.force_pin_change);
        assert_eq!(set.min_pin_length, 6);
        assert_eq!(set.max_resident_credentials, 100);
        assert!(set.enterprise_attestation_supported);
        assert_eq!(set.uv_biometric_enrolled, Some(true));
    }

    #[test]
    fn parses_ykman_openpgp_info_kdf_and_touch_policies() {
        let raw = "\
OpenPGP version:            3.4
Application version:        5.4.3
PIN tries remaining:        3
Reset code tries remaining: 0
Admin PIN tries remaining:  3
Require PIN for signature:  True
KDF enabled:                True

Signature key:
  Fingerprint:  AAAA BBBB CCCC DDDD
  Touch policy: On

Decryption key:
  Fingerprint:  1111 2222 3333 4444
  Touch policy: Cached

Authentication key:
  Fingerprint:  9999 8888 7777 6666
  Touch policy: Fixed
";
        let pgp = parse_ykman_openpgp_info(raw);
        assert_eq!(pgp.spec_version, "3.4");
        assert!(pgp.kdf_enabled);
        assert!(pgp.force_signature_pin);
        assert_eq!(pgp.pin_retries.user_retries, 3);
        assert_eq!(pgp.pin_retries.admin_or_puk_retries, Some(3));
        assert_eq!(pgp.slots[0].touch_policy, TouchPolicy::On);
        assert_eq!(pgp.slots[1].touch_policy, TouchPolicy::Cached);
        assert_eq!(pgp.slots[2].touch_policy, TouchPolicy::Fixed);
        assert_eq!(
            pgp.slots[0].fingerprint.as_deref(),
            Some("AAAABBBBCCCCDDDD")
        );
    }

    #[test]
    fn parses_remaining_retries_from_ykman_error() {
        assert_eq!(
            parse_remaining_retries("ERROR: Invalid PIN/PUK, 2 remaining."),
            Some(2)
        );
        assert_eq!(
            parse_remaining_retries("Wrong PIN. 7 attempt(s) remaining."),
            Some(7)
        );
        assert_eq!(parse_remaining_retries("Generic failure"), None);
    }
}
