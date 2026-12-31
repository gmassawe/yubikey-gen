//! Secret-free reusable configuration profiles and backup/recovery playbooks.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use ykg_core::{CryptoAlgorithm, DeviceRole, Result, TouchPolicy, YkgError, YubiKeyApp};

/// Secret-free configuration profile describing an intended YubiKey provisioning workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationProfile {
    pub id: String,
    pub schema_version: String,
    pub name: String,
    pub description: String,
    pub intended_use_case: String,
    pub role: DeviceRole,
    pub required_apps: Vec<YubiKeyApp>,
    pub recommended_algorithms: Vec<CryptoAlgorithm>,
    pub hardware_requirements: String,
    pub default_touch_policy: TouchPolicy,
    pub enable_openpgp_kdf: bool,
    pub require_fido2_pin: bool,
    pub upgrade_piv_mgmt_key_aes256: bool,
    pub steps_summary: Vec<String>,
    pub compatibility_notes: Vec<String>,
    pub applicable_advisories: Vec<String>,
}

/// Built-in profiles covering Section 10.4 use cases.
pub fn builtin_profiles() -> Vec<ConfigurationProfile> {
    vec![
        ConfigurationProfile {
            id: "personal-security".into(),
            schema_version: "1.0".into(),
            name: "General Personal Security".into(),
            description: "Simple phishing-resistant protection for everyday accounts using FIDO2 passkeys and OATH backup codes.".into(),
            intended_use_case: "Everyday personal account security (email, banking, password manager).".into(),
            role: DeviceRole::Primary,
            required_apps: vec![YubiKeyApp::Fido2],
            recommended_algorithms: vec![CryptoAlgorithm::NistP256, CryptoAlgorithm::Ed25519],
            hardware_requirements: "Any FIDO2-capable YubiKey (5 Series, Security Key NFC, or YubiKey Bio).".into(),
            default_touch_policy: TouchPolicy::On,
            enable_openpgp_kdf: false,
            require_fido2_pin: true,
            upgrade_piv_mgmt_key_aes256: false,
            steps_summary: vec![
                "Configure a 6+ character FIDO2 PIN.".into(),
                "Verify CTAP2 discoverable credential capacity.".into(),
                "Register YubiKey with online accounts via browser WebAuthn.".into(),
                "Document enrolled services and pair a Backup YubiKey.".into(),
            ],
            compatibility_notes: vec![
                "Online service enrollment requires browser WebAuthn interaction with each provider.".into(),
            ],
            applicable_advisories: vec!["LOCAL-CFG-BACKUP-GAP".into()],
        },
        ConfigurationProfile {
            id: "passwordless-auth".into(),
            schema_version: "1.0".into(),
            name: "Passwordless Authentication (FIDO2)".into(),
            description: "Dedicated FIDO2 / Passkey provisioning for passwordless sign-in across web and desktop identity providers.".into(),
            intended_use_case: "Device-bound passkeys for Microsoft Entra ID, Google, GitHub, and consumer accounts.".into(),
            role: DeviceRole::Primary,
            required_apps: vec![YubiKeyApp::Fido2],
            recommended_algorithms: vec![CryptoAlgorithm::NistP256, CryptoAlgorithm::Ed25519],
            hardware_requirements: "YubiKey 5 Series (fw 5.7+ recommended for 100 passkeys), Security Key NFC, or YubiKey Bio.".into(),
            default_touch_policy: TouchPolicy::On,
            enable_openpgp_kdf: false,
            require_fido2_pin: true,
            upgrade_piv_mgmt_key_aes256: false,
            steps_summary: vec![
                "Inspect FIDO2 CTAP version and resident key slots.".into(),
                "Set strong FIDO2 PIN (minimum 6 characters).".into(),
                "Follow service-by-service WebAuthn enrollment checklist.".into(),
            ],
            compatibility_notes: vec![
                "Firmware < 5.7.0 is limited to 25 discoverable credentials; firmware 5.7+ supports up to 100.".into(),
            ],
            applicable_advisories: vec!["YSA-2024-03".into()],
        },
        ConfigurationProfile {
            id: "developer-workstation".into(),
            schema_version: "1.0".into(),
            name: "Developer Workstation (OpenPGP + SSH + FIDO2)".into(),
            description: "Complete developer setup combining Git commit signing, hardware SSH keys, OpenPGP encryption, and FIDO2.".into(),
            intended_use_case: "Software engineers signing Git commits, authenticating over SSH, and protecting developer accounts.".into(),
            role: DeviceRole::Primary,
            required_apps: vec![YubiKeyApp::OpenPgp, YubiKeyApp::Fido2],
            recommended_algorithms: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::Ed25519,
            ],
            hardware_requirements: "YubiKey 5 Series (NIST P-384 / RSA-4096 recommended; 5.7+ recommended for PIV RSA-4096 and 100 passkeys).".into(),
            default_touch_policy: TouchPolicy::On,
            enable_openpgp_kdf: true,
            require_fido2_pin: true,
            upgrade_piv_mgmt_key_aes256: false,
            steps_summary: vec![
                "Plan offline Certify key + 2-year Sign/Encrypt/Auth subkeys (NIST P-384 or RSA-4096 recommended; Ed25519 remains selectable with a 2027 deprecation warning).".into(),
                "Enable OpenPGP KDF (before changing PINs) and set non-default User & Admin PINs.".into(),
                "Enable touch policy on SIG, ENC, and AUT slots.".into(),
                "Configure FIDO2 PIN and generate hardware SSH key (P-384 on ES384-capable keys, or legacy ed25519-sk/ecdsa-sk on YubiKey 5).".into(),
                "Configure Git signing and export public keys for GitHub/GitLab.".into(),
            ],
            compatibility_notes: vec![
                "OpenPGP KDF may reduce compatibility with some legacy mobile OpenPGP clients.".into(),
                "NIST Dec 2026 timelines deprecate Ed25519/P-256 now (disallowed for new uses after Dec 31, 2027); standard YubiKey 5 FIDO2 still uses ed25519-sk/P-256 until P-384/ML-DSA hardware ships.".into(),
            ],
            applicable_advisories: vec!["YSA-2024-03".into(), "NIST-IR-8547-PQC".into()],
        },
        ConfigurationProfile {
            id: "ssh-authentication".into(),
            schema_version: "1.0".into(),
            name: "Hardware SSH Authentication".into(),
            description: "FIDO2 resident SSH keys (ecdsa-sk / ed25519-sk) with user verification and touch enforcement.".into(),
            intended_use_case: "Passwordless, hardware-backed SSH access to Linux/Unix servers and Git remotes.".into(),
            role: DeviceRole::Primary,
            required_apps: vec![YubiKeyApp::Fido2],
            recommended_algorithms: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Ed25519,
                CryptoAlgorithm::NistP256,
            ],
            hardware_requirements: "Any FIDO2 YubiKey + OpenSSH 8.2+ (OpenSSH Dec 2026+ and ES384-capable hardware for P-384 ecdsa-sk).".into(),
            default_touch_policy: TouchPolicy::On,
            enable_openpgp_kdf: false,
            require_fido2_pin: true,
            upgrade_piv_mgmt_key_aes256: false,
            steps_summary: vec![
                "Ensure FIDO2 PIN is configured.".into(),
                "Generate resident FIDO2 SSH key with -O verify-required (P-384 on ES384 hardware, or legacy ed25519-sk/P-256 on YubiKey 5).".into(),
                "Add exported .pub key to remote ~/.ssh/authorized_keys and repeat for Backup YubiKey.".into(),
            ],
            compatibility_notes: vec![
                "OpenSSH Dec 2026 defaults to NIST P-384 and adds P-384 FIDO2 (sk-ecdsa-sha2-nistp384@openssh.com); standard YubiKey 5 FIDO2 still uses legacy ed25519-sk or P-256 ecdsa-sk (deprecated under NIST Dec 2026 timelines).".into(),
            ],
            applicable_advisories: vec![],
        },
        ConfigurationProfile {
            id: "openpgp-email-encryption".into(),
            schema_version: "1.0".into(),
            name: "OpenPGP Encryption & Email Signing".into(),
            description: "Air-gap-aware OpenPGP setup modeled after YubiKey-Guide for encrypted email and file protection.".into(),
            intended_use_case: "End-to-end encrypted email (Thunderbird/Mutt) and file encryption with offline master key backup.".into(),
            role: DeviceRole::Primary,
            required_apps: vec![YubiKeyApp::OpenPgp],
            recommended_algorithms: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::Ed25519,
            ],
            hardware_requirements: "YubiKey 5 Series (OpenPGP 3.4). Security Key and Bio models do not support OpenPGP.".into(),
            default_touch_policy: TouchPolicy::Cached,
            enable_openpgp_kdf: true,
            require_fido2_pin: false,
            upgrade_piv_mgmt_key_aes256: false,
            steps_summary: vec![
                "Create offline Certify-only master key and revocation certificate.".into(),
                "Back up master key onto two encrypted offline storage drives.".into(),
                "Change default OpenPGP PINs and set Cached touch policy for email ergonomics.".into(),
                "Transfer S/E/A subkeys to YubiKey and export public key.".into(),
            ],
            compatibility_notes: vec![
                "Thunderbird requires omitting 'armor' in gpg.conf when using external GnuPG.".into(),
                "Mailvelope requires omitting 'throw-keyids' in gpg.conf.".into(),
            ],
            applicable_advisories: vec!["NIST-IR-8547-PQC".into()],
        },
        ConfigurationProfile {
            id: "enterprise-piv-smartcard".into(),
            schema_version: "1.0".into(),
            name: "Smart Card & Enterprise PIV Authentication".into(),
            description: "PIV smart card provisioning with AES-256 management key, NIST P-384 / RSA-4096 keys, and X.509 CSR workflows.".into(),
            intended_use_case: "Enterprise Windows/macOS/Linux smart card login, internal PKI, and mTLS authentication.".into(),
            role: DeviceRole::Primary,
            required_apps: vec![YubiKeyApp::Piv],
            recommended_algorithms: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::Ed25519,
            ],
            hardware_requirements: "YubiKey 5 Series (NIST P-384 supported across YubiKey 4/5; fw >= 5.7.0 for RSA-3072/4096; fw >= 5.7.4 for legacy Ed25519/X25519).".into(),
            default_touch_policy: TouchPolicy::On,
            enable_openpgp_kdf: false,
            require_fido2_pin: false,
            upgrade_piv_mgmt_key_aes256: true,
            steps_summary: vec![
                "Rotate PIV Management Key from factory 3DES default to AES-256.".into(),
                "Change default PIV PIN (123456) and PUK (12345678).".into(),
                "Generate non-exportable hardware key in slot 9a (Auth) and/or 9c (Sign).".into(),
                "Generate CSR, obtain CA-signed certificate, and import certificate to slot.".into(),
            ],
            compatibility_notes: vec![
                "Keys generated directly in PIV slots cannot be exported; issue separate certificates for backup YubiKeys.".into(),
            ],
            applicable_advisories: vec!["YSA-2024-03".into(), "YKG-ADV-LEGACY-3DES".into()],
        },
        ConfigurationProfile {
            id: "backup-yubikey".into(),
            schema_version: "1.0".into(),
            name: "Backup YubiKey Provisioning".into(),
            description: "Structured secondary hardware key provisioning with consistent policies and honest non-cloning guidance.".into(),
            intended_use_case: "Eliminating single-point-of-failure account lockout with a physically separate backup key.".into(),
            role: DeviceRole::Backup,
            required_apps: vec![YubiKeyApp::Fido2, YubiKeyApp::OpenPgp],
            recommended_algorithms: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::Ed25519,
            ],
            hardware_requirements: "Second physical YubiKey matching or exceeding primary capabilities.".into(),
            default_touch_policy: TouchPolicy::On,
            enable_openpgp_kdf: true,
            require_fido2_pin: true,
            upgrade_piv_mgmt_key_aes256: true,
            steps_summary: vec![
                "Confirm the Backup YubiKey serial number differs from the Primary YubiKey.".into(),
                "Apply consistent PIN, touch, and management key policies.".into(),
                "For OpenPGP shared subkeys: import from offline backup (not extracted from Primary).".into(),
                "For FIDO2 / SSH / PIV: enroll the Backup key independently with each relying party.".into(),
            ],
            compatibility_notes: vec![
                "Hardware-generated keys on your Primary YubiKey cannot be copied or cloned onto a Backup YubiKey.".into(),
                "Run gpg-connect-agent 'scd serialno' 'learn --force' /bye when switching between OpenPGP YubiKeys.".into(),
            ],
            applicable_advisories: vec![],
        },
    ]
}

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "pin",
    "puk",
    "admin_pin",
    "passphrase",
    "password",
    "private_key",
    "management_key",
    "mgmt_key",
    "otp_seed",
    "secret_key",
];

/// Imports a custom profile from TOML or JSON, explicitly rejecting any payload containing
/// plaintext secret field names or private key blocks.
pub fn import_custom_profile(raw: &str) -> Result<ConfigurationProfile> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key") {
        return Err(YkgError::Security(
            "Configuration profiles must never contain private key material.".into(),
        ));
    }

    // Parse into generic value first to reject forbidden credential keys
    if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(raw) {
        reject_secret_keys_json(&json_val)?;
        let profile: ConfigurationProfile = serde_json::from_value(json_val)
            .map_err(|e| YkgError::Configuration(format!("Invalid profile JSON: {e}")))?;
        return Ok(profile);
    }

    let toml_val: toml::Value = toml::from_str(raw)
        .map_err(|e| YkgError::Configuration(format!("Invalid profile TOML/JSON: {e}")))?;
    reject_secret_keys_toml(&toml_val)?;
    let profile: ConfigurationProfile = toml_val
        .try_into()
        .map_err(|e| YkgError::Configuration(format!("Invalid profile structure: {e}")))?;
    Ok(profile)
}

pub fn export_profile_toml(profile: &ConfigurationProfile) -> Result<String> {
    toml::to_string_pretty(profile)
        .map_err(|e| YkgError::Configuration(format!("Failed to serialize profile: {e}")))
}

/// Persists a validated, secret-free custom profile as `<dir>/<id>.toml`.
pub fn save_custom_profile_to_dir(dir: &Path, profile: &ConfigurationProfile) -> Result<PathBuf> {
    let clean_id = profile.id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 64
        || !clean_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(YkgError::Validation(
            "Custom profile ID must be 1-64 ASCII letters, digits, '-' or '_'.".into(),
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| {
        YkgError::Io(format!(
            "Failed creating custom profiles directory {}: {e}",
            dir.display()
        ))
    })?;
    let raw = export_profile_toml(profile)?;
    // Re-validate through import_custom_profile to guarantee zero secret fields before disk write.
    let _ = import_custom_profile(&raw)?;
    let path = dir.join(format!("{clean_id}.toml"));
    std::fs::write(&path, raw).map_err(|e| {
        YkgError::Io(format!(
            "Failed saving custom profile to {}: {e}",
            path.display()
        ))
    })?;
    Ok(path)
}

/// Loads all valid, secret-free `*.toml` custom profiles from `dir`.
pub fn load_custom_profiles_from_dir(dir: &Path) -> Vec<ConfigurationProfile> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut loaded = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(profile) = import_custom_profile(&raw)
        {
            loaded.push(profile);
        }
    }
    loaded.sort_by(|a, b| a.id.cmp(&b.id));
    loaded
}

fn reject_secret_keys_json(val: &serde_json::Value) -> Result<()> {
    if let Some(map) = val.as_object() {
        for (k, v) in map {
            let kl = k.to_ascii_lowercase();
            if FORBIDDEN_SECRET_KEYS.contains(&kl.as_str()) {
                return Err(YkgError::Security(format!(
                    "Profile rejected: forbidden secret field '{k}' is not permitted in configuration profiles."
                )));
            }
            reject_secret_keys_json(v)?;
        }
    } else if let Some(arr) = val.as_array() {
        for item in arr {
            reject_secret_keys_json(item)?;
        }
    }
    Ok(())
}

fn reject_secret_keys_toml(val: &toml::Value) -> Result<()> {
    if let Some(table) = val.as_table() {
        for (k, v) in table {
            let kl = k.to_ascii_lowercase();
            if FORBIDDEN_SECRET_KEYS.contains(&kl.as_str()) {
                return Err(YkgError::Security(format!(
                    "Profile rejected: forbidden secret field '{k}' is not permitted in configuration profiles."
                )));
            }
            reject_secret_keys_toml(v)?;
        }
    } else if let Some(arr) = val.as_array() {
        for item in arr {
            reject_secret_keys_toml(item)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_builtin_profile_toml() {
        let profile = &builtin_profiles()[2];
        let toml_str = export_profile_toml(profile);
        assert!(toml_str.is_ok());
        if let Ok(raw) = toml_str {
            let imported = import_custom_profile(&raw);
            assert_eq!(imported.ok().as_ref(), Some(profile));
        }
    }

    #[test]
    fn rejects_profiles_containing_plaintext_secrets() {
        let bad_json = r#"{"id":"x","pin":"123456"}"#;
        assert!(import_custom_profile(bad_json).is_err());

        let bad_toml = "id = 'x'\nadmin_pin = '12345678'\n";
        assert!(import_custom_profile(bad_toml).is_err());
    }

    #[test]
    fn persists_and_reloads_secret_free_custom_profile() {
        let dir = std::env::temp_dir().join(format!("ykg-profiles-test-{}", std::process::id()));
        let mut p = builtin_profiles()[0].clone();
        p.id = "custom-audit-profile".into();
        let saved = save_custom_profile_to_dir(&dir, &p);
        assert!(saved.is_ok());
        let reloaded = load_custom_profiles_from_dir(&dir);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].id, "custom-audit-profile");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
