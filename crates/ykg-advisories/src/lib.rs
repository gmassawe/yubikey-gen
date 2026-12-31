//! Security Advisory Center: verified offline catalog, firmware matching,
//! local hardware hygiene checks, and FIPS 204 ML-DSA-87 verified manifest updates.

pub mod updater;
pub use updater::{
    load_verified_local_catalog, load_verified_local_catalog_b64_key, validate_advisory_feed_url,
};

use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
use base64::Engine;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::fmt;
use time::{Duration, OffsetDateTime};
use ykg_core::{CryptoAlgorithm, Result, YkgError, YubiKeyDevice, YubiKeyModel};

/// Raw public key byte length for NIST FIPS 204 ML-DSA-87 (Security Category 5).
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// Detached signature byte length for NIST FIPS 204 ML-DSA-87 (Security Category 5).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AdvisorySeverity {
    Info,
    Low,
    Moderate,
    High,
    Critical,
}

impl fmt::Display for AdvisorySeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => f.write_str("Info"),
            Self::Low => f.write_str("Low"),
            Self::Moderate => f.write_str("Moderate"),
            Self::High => f.write_str("High"),
            Self::Critical => f.write_str("Critical"),
        }
    }
}

/// Authoritative security advisory entry following Section 17 schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAdvisory {
    pub identifier: String,
    pub title: String,
    pub severity: AdvisorySeverity,
    pub description: String,
    pub affected_devices: Vec<String>,
    pub affected_firmware: String,
    pub firmware_req: Option<String>,
    pub impact: String,
    pub recommendation: String,
    pub source: String,
    pub published: String,
    pub last_verified: String,
    pub is_local_config_finding: bool,
}

/// Versioned offline advisory catalog bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryCatalog {
    pub catalog_version: String,
    #[serde(with = "time::serde::rfc3339")]
    pub last_updated: OffsetDateTime,
    pub advisories: Vec<SecurityAdvisory>,
}

impl AdvisoryCatalog {
    /// Returns true if the catalog is older than `max_age_days`.
    pub fn is_stale(&self, max_age_days: i64) -> bool {
        OffsetDateTime::now_utc() - self.last_updated > Duration::days(max_age_days)
    }
}

const BUNDLED_CATALOG_JSON: &str = include_str!("../../../config/advisories/catalog.json");

/// Curated offline baseline catalog loaded from `config/advisories/catalog.json`
/// (single source of truth shared by the app binary and the repository advisory feed).
pub fn bundled_advisory_catalog() -> AdvisoryCatalog {
    serde_json::from_str(BUNDLED_CATALOG_JSON).unwrap_or_else(|_| AdvisoryCatalog {
        catalog_version: "0.0.0-fallback".into(),
        last_updated: OffsetDateTime::now_utc(),
        advisories: Vec::new(),
    })
}

/// Matches bundled vendor/standards advisories plus live on-device configuration findings
/// against a connected YubiKey (100% local, zero telemetry).
pub fn match_advisories_for_device(
    device: &YubiKeyDevice,
    catalog: &AdvisoryCatalog,
    total_connected_yubikeys: usize,
) -> Vec<SecurityAdvisory> {
    let mut matched = Vec::new();
    let now = OffsetDateTime::now_utc();

    for adv in &catalog.advisories {
        if adv.identifier == "YSA-2024-03" {
            let affected = match device.model {
                YubiKeyModel::YubiKeyBio => device.firmware < Version::new(5, 7, 2),
                YubiKeyModel::YubiKeyPqcBeta => false,
                _ => device.firmware < Version::new(5, 7, 0),
            };
            if affected {
                matched.push(adv.clone());
            }
            continue;
        }
        if adv.identifier == "NIST-IR-8547-PQC" {
            if !device.is_pqc_evaluation_hardware {
                matched.push(adv.clone());
            }
            continue;
        }
        if adv.identifier == "YKG-ADV-LEGACY-3DES" {
            if let Some(piv) = &device.piv
                && (piv.management_key_default
                    || piv.management_key_algorithm == CryptoAlgorithm::TripleDes)
            {
                matched.push(adv.clone());
            }
            continue;
        }
        if let Some(req_str) = &adv.firmware_req
            && let Ok(req) = VersionReq::parse(req_str)
            && req.matches(&device.firmware)
        {
            matched.push(adv.clone());
        }
    }

    // Local configuration hygiene advisories (strictly local, never fabricated CVEs)
    if let Some(pgp) = &device.openpgp {
        if pgp.pin_retries.default_pin_suspected || pgp.pin_retries.default_admin_or_mgmt_suspected
        {
            matched.push(SecurityAdvisory {
                identifier: "LOCAL-CFG-DEFAULT-PIN".into(),
                title: "Default OpenPGP PIN or Admin PIN Suspected".into(),
                severity: AdvisorySeverity::High,
                description: "The connected device appears to still use factory-default OpenPGP PIN credentials.".into(),
                affected_devices: vec![device.display_label()],
                affected_firmware: device.firmware.to_string(),
                firmware_req: None,
                impact: "Default PINs (123456 / 12345678) allow unauthorized signing, decryption, or card reconfiguration.".into(),
                recommendation: "Change both the OpenPGP User PIN and Admin PIN immediately.".into(),
                source: "Local device inspection".into(),
                published: ykg_core::format_utc_date(now),
                last_verified: ykg_core::format_utc_date(now),
                is_local_config_finding: true,
            });
        }
        if pgp.pin_retries.user_retries <= 1 {
            matched.push(SecurityAdvisory {
                identifier: "LOCAL-CFG-LOW-RETRIES".into(),
                title: "OpenPGP User PIN Retry Counter Critically Low".into(),
                severity: AdvisorySeverity::High,
                description: format!(
                    "Only {} OpenPGP User PIN attempt(s) remain before the PIN locks.",
                    pgp.pin_retries.user_retries
                ),
                affected_devices: vec![device.display_label()],
                affected_firmware: device.firmware.to_string(),
                firmware_req: None,
                impact: "One incorrect PIN entry will block routine OpenPGP operations until unblocked by Admin PIN or Reset Code.".into(),
                recommendation: "Double-check your User PIN before trying again; do not use automated tools that retry PINs.".into(),
                source: "Local device inspection".into(),
                published: ykg_core::format_utc_date(now),
                last_verified: ykg_core::format_utc_date(now),
                is_local_config_finding: true,
            });
        }
    }

    for slot in device.all_slots().into_iter().filter(|s| s.occupied) {
        if let Some(exp) = slot.expires_at
            && exp - now <= Duration::days(30)
        {
            matched.push(SecurityAdvisory {
                identifier: format!("LOCAL-CFG-EXPIRY-{}-{}", slot.app, slot.slot_id),
                title: format!("{} Slot {} Credential Expiring Soon", slot.app, slot.slot_id),
                severity: if exp <= now {
                    AdvisorySeverity::High
                } else {
                    AdvisorySeverity::Moderate
                },
                description: format!(
                    "Credential in {} slot {} expires on {}.",
                    slot.app,
                    slot.slot_id,
                    ykg_core::format_utc_date(exp)
                ),
                affected_devices: vec![device.display_label()],
                affected_firmware: device.firmware.to_string(),
                firmware_req: None,
                impact: "Expired credentials fail authentication, signing, or new encryption operations.".into(),
                recommendation: "Renew or rotate this key/certificate using your offline Certify key or CA.".into(),
                source: "Local device inspection".into(),
                published: ykg_core::format_utc_date(now),
                last_verified: ykg_core::format_utc_date(now),
                is_local_config_finding: true,
            });
        }
    }

    let sub384_slots: Vec<String> = device
        .all_slots()
        .into_iter()
        .filter(|s| s.occupied)
        .filter(|s| {
            matches!(
                s.algorithm,
                Some(
                    CryptoAlgorithm::Ed25519
                        | CryptoAlgorithm::X25519
                        | CryptoAlgorithm::NistP256
                        | CryptoAlgorithm::BrainpoolP256r1
                )
            )
        })
        .map(|s| {
            format!(
                "{} {} ({})",
                s.app,
                s.slot_id,
                s.algorithm.unwrap_or(CryptoAlgorithm::Unknown)
            )
        })
        .collect();

    if !sub384_slots.is_empty() {
        matched.push(SecurityAdvisory {
            identifier: "LOCAL-CFG-SUB384-ECC".into(),
            title: "Sub-384-Bit ECC Keys Deprecated (Disallowed After Dec 31, 2027)".into(),
            severity: AdvisorySeverity::Moderate,
            description: format!(
                "Active sub-384-bit elliptic-curve keys detected on this device: {}. Under NIST December 2026 Cryptographic Algorithm Transition Timelines, curves smaller than 384 bits (Ed25519, X25519, NIST P-256) are deprecated immediately and disallowed for new keys and signatures after December 31, 2027 (legacy verification only).",
                sub384_slots.join(", ")
            ),
            affected_devices: vec![device.display_label()],
            affected_firmware: device.firmware.to_string(),
            firmware_req: None,
            impact: "Keys using Ed25519, X25519, or P-256 will not meet NIST requirements for new signatures or key establishment after December 31, 2027.".into(),
            recommendation: "Rotate OpenPGP and PIV keys to NIST P-384 or RSA-4096 as a bridge before December 31, 2027, keep legacy curves only where required for compatibility (such as current YubiKey 5 FIDO2), and plan migration to ML-DSA/ML-KEM hardware.".into(),
            source: "Local device inspection (NIST Dec 2026 Timelines)".into(),
            published: "2026-12-18".into(),
            last_verified: ykg_core::format_utc_date(now),
            is_local_config_finding: true,
        });
    }

    if total_connected_yubikeys <= 1 {
        matched.push(SecurityAdvisory {
            identifier: "LOCAL-CFG-BACKUP-GAP".into(),
            title: "No Secondary Backup YubiKey Currently Paired".into(),
            severity: AdvisorySeverity::Low,
            description: "Only one YubiKey is currently detected. Losing or damaging a sole hardware key can cause account lockout.".into(),
            affected_devices: vec![device.display_label()],
            affected_firmware: device.firmware.to_string(),
            firmware_req: None,
            impact: "Single point of failure for hardware-backed logins and decryption.".into(),
            recommendation: "Provision at least one backup YubiKey and store recovery codes and offline Certify backups safely.".into(),
            source: "Local device inspection".into(),
            published: ykg_core::format_utc_date(now),
            last_verified: ykg_core::format_utc_date(now),
            is_local_config_finding: true,
        });
    }

    matched.sort_by_key(|a| std::cmp::Reverse(a.severity));
    matched
}

/// Verifies a detached NIST FIPS 204 ML-DSA-87 signature over a downloaded advisory catalog
/// JSON payload using AWS-LC before accepting any external update.
pub fn verify_signed_advisory_update(
    payload_json: &[u8],
    signature_b64: &str,
    trusted_public_key_bytes: &[u8],
) -> Result<AdvisoryCatalog> {
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| YkgError::Security(format!("Malformed advisory signature base64: {e}")))?;

    if trusted_public_key_bytes.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(YkgError::Security(format!(
            "Invalid ML-DSA-87 public key length (expected {ML_DSA_87_PUBLIC_KEY_LEN} bytes, got {} bytes).",
            trusted_public_key_bytes.len()
        )));
    }
    if sig_bytes.len() != ML_DSA_87_SIGNATURE_LEN {
        return Err(YkgError::Security(format!(
            "Invalid ML-DSA-87 signature length (expected {ML_DSA_87_SIGNATURE_LEN} bytes, got {} bytes).",
            sig_bytes.len()
        )));
    }

    let verifying_key = UnparsedPublicKey::new(&ML_DSA_87, trusted_public_key_bytes);
    verifying_key
        .verify(payload_json, &sig_bytes)
        .map_err(|_| {
            YkgError::Security(
                "Advisory catalog ML-DSA-87 cryptographic signature verification failed.".into(),
            )
        })?;

    let catalog: AdvisoryCatalog = serde_json::from_slice(payload_json)
        .map_err(|e| YkgError::Configuration(format!("Invalid advisory catalog JSON: {e}")))?;
    Ok(catalog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
    use ykg_core::{
        DeviceSource, KeyOrigin, KeyPurpose, OpenPgpState, PinRetryState, SlotKeyMetadata,
        TouchPolicy, YubiKeyApp,
    };

    #[test]
    fn bundled_catalog_json_parses_and_has_valid_schema() {
        let parsed: std::result::Result<AdvisoryCatalog, _> =
            serde_json::from_str(BUNDLED_CATALOG_JSON);
        assert!(parsed.is_ok());
        if let Ok(catalog) = parsed {
            assert!(!catalog.catalog_version.is_empty());
            assert!(catalog.advisories.len() >= 3);
            let mut ids = std::collections::HashSet::new();
            for adv in &catalog.advisories {
                assert!(ids.insert(adv.identifier.as_str()));
                assert!(adv.source.starts_with("https://"));
                if let Some(req) = &adv.firmware_req {
                    assert!(VersionReq::parse(req).is_ok());
                }
            }
        }
    }

    #[test]
    fn matches_ysa_2024_03_only_on_vulnerable_firmware() {
        let catalog = bundled_advisory_catalog();
        let make_dev = |fw: Version| YubiKeyDevice {
            serial: "11111111".into(),
            model: YubiKeyModel::YubiKey5Nano,
            firmware: fw,
            form_factor: "USB-A".into(),
            source: DeviceSource::MockFixture,
            is_fips: false,
            is_pqc_evaluation_hardware: false,
            nfc_supported: false,
            enabled_interfaces: vec![],
            supported_apps: vec![YubiKeyApp::Fido2],
            enabled_apps: vec![YubiKeyApp::Fido2],
            openpgp: None,
            piv: None,
            fido2: None,
            oath: None,
            otp: None,
            inspected_at: OffsetDateTime::now_utc(),
        };

        let vuln = match_advisories_for_device(&make_dev(Version::new(5, 4, 3)), &catalog, 2);
        let safe = match_advisories_for_device(&make_dev(Version::new(5, 7, 4)), &catalog, 2);
        assert!(vuln.iter().any(|a| a.identifier == "YSA-2024-03"));
        assert!(!safe.iter().any(|a| a.identifier == "YSA-2024-03"));
    }

    #[test]
    fn flags_sub384_ecc_slots_for_2027_disallowance() {
        let catalog = bundled_advisory_catalog();
        let dev = YubiKeyDevice {
            serial: "22222222".into(),
            model: YubiKeyModel::YubiKey5CNfc,
            firmware: Version::new(5, 7, 4),
            form_factor: "USB-C".into(),
            source: DeviceSource::MockFixture,
            is_fips: false,
            is_pqc_evaluation_hardware: false,
            nfc_supported: true,
            enabled_interfaces: vec![],
            supported_apps: vec![YubiKeyApp::OpenPgp],
            enabled_apps: vec![YubiKeyApp::OpenPgp],
            openpgp: Some(OpenPgpState {
                spec_version: "3.4".into(),
                cardholder_name: None,
                login_data: None,
                public_key_url: None,
                kdf_enabled: true,
                force_signature_pin: false,
                signature_counter: 0,
                pin_retries: PinRetryState {
                    user_retries: 3,
                    reset_code_retries: Some(3),
                    admin_or_puk_retries: Some(3),
                    default_pin_suspected: false,
                    default_admin_or_mgmt_suspected: false,
                },
                slots: vec![SlotKeyMetadata {
                    app: YubiKeyApp::OpenPgp,
                    slot_id: "SIG".into(),
                    label: "Signing Subkey".into(),
                    purpose: KeyPurpose::Signing,
                    occupied: true,
                    algorithm: Some(CryptoAlgorithm::Ed25519),
                    key_bits: Some(256),
                    fingerprint: Some("ABCD".into()),
                    subject: None,
                    created_at: None,
                    expires_at: None,
                    origin: KeyOrigin::ImportedFromExternal,
                    hardware_backed: true,
                    exportable: false,
                    touch_policy: TouchPolicy::On,
                    pin_policy: None,
                }],
            }),
            piv: None,
            fido2: None,
            oath: None,
            otp: None,
            inspected_at: OffsetDateTime::now_utc(),
        };

        let matched = match_advisories_for_device(&dev, &catalog, 2);
        assert!(
            matched
                .iter()
                .any(|a| a.identifier == "LOCAL-CFG-SUB384-ECC")
        );
    }

    #[test]
    fn verifies_signed_catalog_and_rejects_tampering() {
        let key_pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING);
        assert!(key_pair.is_ok());
        if let Ok(kp) = key_pair {
            let pub_bytes = kp.public_key().as_ref();
            assert_eq!(pub_bytes.len(), ML_DSA_87_PUBLIC_KEY_LEN);

            let catalog = bundled_advisory_catalog();
            let payload = serde_json::to_vec(&catalog);
            assert!(payload.is_ok());
            if let Ok(bytes) = payload {
                let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
                let sig_len = kp.sign(&bytes, &mut sig);
                assert!(sig_len.is_ok());
                if let Ok(len) = sig_len {
                    sig.truncate(len);
                    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig);
                    assert!(verify_signed_advisory_update(&bytes, &sig_b64, pub_bytes).is_ok());
                    let mut tampered = bytes.clone();
                    tampered.push(b' ');
                    assert!(verify_signed_advisory_update(&tampered, &sig_b64, pub_bytes).is_err());
                }
            }
        }
    }
}
