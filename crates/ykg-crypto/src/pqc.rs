use crate::registry::{StandardsStatus, algorithm_metadata};
use serde::{Deserialize, Serialize};
use std::fmt;
use time::OffsetDateTime;
use ykg_core::{CryptoAlgorithm, KeyPurpose, YubiKeyDevice};

/// Explicit classification per Section 16.2 - never conflates classical with quantum-resistant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqcClassification {
    ClassicalSymmetric,
    QuantumVulnerableAsymmetric,
    StandardizedPostQuantum,
    HybridPostQuantum,
    ExperimentalPostQuantum,
    UnknownOrUnverified,
}

impl fmt::Display for PqcClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClassicalSymmetric => f.write_str("Classical Symmetric (Quantum-Resilient)"),
            Self::QuantumVulnerableAsymmetric => f.write_str("Quantum-Vulnerable Classical"),
            Self::StandardizedPostQuantum => f.write_str("Standardized Post-Quantum"),
            Self::HybridPostQuantum => f.write_str("Hybrid Cryptography"),
            Self::ExperimentalPostQuantum => f.write_str("Experimental / Beta PQC"),
            Self::UnknownOrUnverified => f.write_str("Unknown / Unverified"),
        }
    }
}

/// Qualitative exposure tier separating long-term confidentiality from interactive auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantumExposure {
    LowImmediate,
    MediumTransitionPlanning,
    HighHarvestNowDecryptLater,
    MitigatedByPqc,
    Unknown,
}

impl fmt::Display for QuantumExposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LowImmediate => f.write_str("Low Immediate (Interactive Auth/Signing)"),
            Self::MediumTransitionPlanning => {
                f.write_str("Medium (Long-Lived Trust / Transition Planning)")
            }
            Self::HighHarvestNowDecryptLater => {
                f.write_str("Elevated (Long-Term Confidentiality / HNDL)")
            }
            Self::MitigatedByPqc => f.write_str("Post-Quantum Protected"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Per-slot or per-application PQC readiness finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcFinding {
    pub scope: String,
    pub algorithm: CryptoAlgorithm,
    pub purpose: KeyPurpose,
    pub classification: PqcClassification,
    pub exposure: QuantumExposure,
    pub hardware_backed: bool,
    pub standard_reference: String,
    pub guidance: String,
}

/// Full PQC readiness assessment snapshot for a connected device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePqcAssessment {
    pub device_serial: String,
    pub device_model: String,
    pub firmware_version: String,
    #[serde(with = "time::serde::rfc3339")]
    pub assessed_at: OffsetDateTime,
    pub native_pqc_hardware_verified: bool,
    pub is_evaluation_beta_hardware: bool,
    pub headline: String,
    pub summary: String,
    pub hardware_limitations: Vec<String>,
    pub findings: Vec<PqcFinding>,
    pub migration_actions: Vec<String>,
    pub referenced_standards: Vec<String>,
}

/// Evaluates a connected YubiKey's configured algorithms and hardware limits against
/// verified NIST FIPS 203/204/205, NIST IR 8547, CISA 2026, and Yubico hardware data.
pub fn assess_device_pqc(device: &YubiKeyDevice) -> DevicePqcAssessment {
    let mut findings = Vec::new();

    for slot in device.all_slots().into_iter().filter(|s| s.occupied) {
        let alg = slot.algorithm.unwrap_or(CryptoAlgorithm::Unknown);
        let meta = algorithm_metadata(alg);
        let classification = classify_algorithm(alg, device.is_pqc_evaluation_hardware);
        let exposure = classify_exposure(alg, slot.purpose, classification);
        let guidance = build_slot_guidance(alg, slot.purpose, device.is_pqc_evaluation_hardware);

        findings.push(PqcFinding {
            scope: format!("{} / {} ({})", slot.app, slot.slot_id, slot.label),
            algorithm: alg,
            purpose: slot.purpose,
            classification,
            exposure,
            hardware_backed: slot.hardware_backed,
            standard_reference: meta.standard_reference.to_string(),
            guidance,
        });
    }

    if let Some(piv) = &device.piv {
        let mgmt_alg = piv.management_key_algorithm;
        let meta = algorithm_metadata(mgmt_alg);
        let classification = if matches!(
            mgmt_alg,
            CryptoAlgorithm::Aes128 | CryptoAlgorithm::Aes192 | CryptoAlgorithm::Aes256
        ) {
            PqcClassification::ClassicalSymmetric
        } else {
            PqcClassification::QuantumVulnerableAsymmetric
        };
        let exposure = if mgmt_alg == CryptoAlgorithm::Aes256 {
            QuantumExposure::LowImmediate
        } else {
            QuantumExposure::MediumTransitionPlanning
        };
        let guidance = if mgmt_alg == CryptoAlgorithm::TripleDes {
            "Upgrade legacy 3DES PIV management key to AES-256 for modern symmetric security."
                .to_string()
        } else {
            "AES symmetric management keys remain NIST-approved in the post-quantum era (AES-256 preferred).".to_string()
        };
        findings.push(PqcFinding {
            scope: "PIV / Management Key".to_string(),
            algorithm: mgmt_alg,
            purpose: KeyPurpose::ManagementKey,
            classification,
            exposure,
            hardware_backed: true,
            standard_reference: meta.standard_reference.to_string(),
            guidance,
        });
    }

    let native_pqc_hardware_verified = device.is_pqc_evaluation_hardware;
    let (headline, summary, hardware_limitations, migration_actions) =
        if native_pqc_hardware_verified {
            (
            "Post-Quantum Readiness: Evaluation Beta Hardware Detected".to_string(),
            "This device reports next-generation PQC evaluation hardware supporting NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA). Treat as evaluation/prototyping hardware until production certification and relying-party interoperability are verified.".to_string(),
            vec![
                "Evaluation beta hardware is intended for integration testing and migration readiness rather than general production reliance.".to_string(),
                "Verify relying-party, CA, and OpenSSH/OpenPGP verifier interoperability before deploying PQC-only credentials.".to_string(),
            ],
            vec![
                "Test hybrid and ML-DSA/ML-KEM workflows in staging environments.".to_string(),
                "Maintain classical fallback credentials on production keys until verifiers support PQC.".to_string(),
                "Track NIST IR 8547 and CISA PQC Product Categories updates.".to_string(),
            ],
        )
        } else {
            (
            "Post-Quantum Readiness: Hardware support not verified (Classical Only)".to_string(),
            "The selected device uses classical asymmetric cryptography (RSA/ECC/Ed25519). Under NIST December 2026 timelines, sub-384-bit curves (Ed25519, X25519, P-256) are deprecated now and disallowed for new keys/signatures after December 31, 2027; P-384 and RSA remain acceptable bridge algorithms through December 31, 2028.".to_string(),
            vec![
                "Standard YubiKey 4/5, Bio, and Security Key firmware is locked at manufacture and cannot be firmware-upgraded to run native ML-KEM or ML-DSA.".to_string(),
                "Transitioning to hardware-backed PQC requires next-generation PQC hardware (Yubico opened its PQC YubiKey public beta in November 2026).".to_string(),
                "Software-generated PQC keys must never be presented as hardware-backed by this device.".to_string(),
            ],
            vec![
                "Prioritize inventorying long-lived encrypted data exposed to Harvest-Now-Decrypt-Later (HNDL) threats.".to_string(),
                "Use NIST P-384 or RSA-4096 (plus AES-256 PIV management keys) for new classical keys ahead of the December 31, 2027 cutoff for sub-384-bit curves (Ed25519, X25519, P-256).".to_string(),
                "Plan hardware refresh cycles ahead of NIST December 2026 milestones (P-384/RSA deprecated after Dec 31, 2028; planned disallow after Dec 31, 2032; CNSA 2.0 ML-DSA-87/ML-KEM-1024 starting Jan 1, 2027).".to_string(),
                "Export a sanitized cryptographic inventory report to track key expiration and migration readiness.".to_string(),
            ],
        )
        };

    DevicePqcAssessment {
        device_serial: device.serial.clone(),
        device_model: device.model.to_string(),
        firmware_version: device.firmware.to_string(),
        assessed_at: OffsetDateTime::now_utc(),
        native_pqc_hardware_verified,
        is_evaluation_beta_hardware: device.is_pqc_evaluation_hardware,
        headline,
        summary,
        hardware_limitations,
        findings,
        migration_actions,
        referenced_standards: vec![
            "NIST Cryptographic Algorithm Transition Timelines (Dec 2026 - supersedes SP 800-131A / IR 8547)".to_string(),
            "NIST FIPS 203 - ML-KEM (Published Aug 2024)".to_string(),
            "NIST FIPS 204 - ML-DSA (Published Aug 2024)".to_string(),
            "NIST FIPS 205 - SLH-DSA (Published Aug 2024)".to_string(),
            "NSA CNSA 2.0 & Joint Interagency PQC Advisory (NIST/CISA/NSA/ODNI/ONCD, Dec 2026)".to_string(),
            "Yubico Next-Gen PQC YubiKey Public Beta (Nov 2026)".to_string(),
            "OpenSSH P-384 Default & Hybrid PQC Guidance (Dec 2026)".to_string(),
        ],
    }
}

fn classify_algorithm(alg: CryptoAlgorithm, is_beta_hw: bool) -> PqcClassification {
    let meta = algorithm_metadata(alg);
    match alg {
        CryptoAlgorithm::Unknown => PqcClassification::UnknownOrUnverified,
        CryptoAlgorithm::Aes128 | CryptoAlgorithm::Aes192 | CryptoAlgorithm::Aes256 => {
            PqcClassification::ClassicalSymmetric
        }
        CryptoAlgorithm::HybridX25519MlKem768 | CryptoAlgorithm::HybridEd25519MlDsa65 => {
            PqcClassification::HybridPostQuantum
        }
        CryptoAlgorithm::MlKem768
        | CryptoAlgorithm::MlKem1024
        | CryptoAlgorithm::MlDsa65
        | CryptoAlgorithm::MlDsa87
        | CryptoAlgorithm::SlhDsaSha2_128s => {
            if is_beta_hw || meta.standards_status == StandardsStatus::ExperimentalOrBeta {
                PqcClassification::ExperimentalPostQuantum
            } else {
                PqcClassification::StandardizedPostQuantum
            }
        }
        _ => PqcClassification::QuantumVulnerableAsymmetric,
    }
}

fn classify_exposure(
    alg: CryptoAlgorithm,
    purpose: KeyPurpose,
    classification: PqcClassification,
) -> QuantumExposure {
    match classification {
        PqcClassification::StandardizedPostQuantum
        | PqcClassification::HybridPostQuantum
        | PqcClassification::ExperimentalPostQuantum => QuantumExposure::MitigatedByPqc,
        PqcClassification::ClassicalSymmetric => QuantumExposure::LowImmediate,
        PqcClassification::UnknownOrUnverified => QuantumExposure::Unknown,
        PqcClassification::QuantumVulnerableAsymmetric => match purpose {
            KeyPurpose::Encryption | KeyPurpose::KeyManagement => {
                QuantumExposure::HighHarvestNowDecryptLater
            }
            KeyPurpose::Certify => QuantumExposure::MediumTransitionPlanning,
            KeyPurpose::Signing
            | KeyPurpose::Authentication
            | KeyPurpose::CardAuthentication
            | KeyPurpose::ManagementKey => {
                if matches!(
                    alg,
                    CryptoAlgorithm::Rsa1024
                        | CryptoAlgorithm::TripleDes
                        | CryptoAlgorithm::Ed25519
                        | CryptoAlgorithm::X25519
                        | CryptoAlgorithm::NistP256
                        | CryptoAlgorithm::BrainpoolP256r1
                ) {
                    QuantumExposure::MediumTransitionPlanning
                } else {
                    QuantumExposure::LowImmediate
                }
            }
        },
    }
}

fn build_slot_guidance(alg: CryptoAlgorithm, purpose: KeyPurpose, is_beta_hw: bool) -> String {
    match alg {
        CryptoAlgorithm::Rsa1024 => {
            "RSA-1024 is classically weak and disallowed. Replace immediately with NIST P-384 or RSA-4096.".to_string()
        }
        CryptoAlgorithm::Ed25519
        | CryptoAlgorithm::X25519
        | CryptoAlgorithm::NistP256
        | CryptoAlgorithm::BrainpoolP256r1 => {
            "Deprecated under NIST December 2026 timelines: curves smaller than 384 bits are disallowed for new keys and signatures after December 31, 2027 (legacy verification only). Rotate to NIST P-384 or RSA-4096 as a bridge and plan migration to ML-DSA/ML-KEM hardware.".to_string()
        }
        CryptoAlgorithm::Rsa2048 => {
            "RSA-2048 is acceptable as a short-term bridge through December 31, 2028 (deprecated after 2028, planned disallow after 2032). Consider NIST P-384 or RSA-4096 where supported, and plan migration to PQC hardware.".to_string()
        }
        CryptoAlgorithm::MlKem768
        | CryptoAlgorithm::MlKem1024
        | CryptoAlgorithm::MlDsa65
        | CryptoAlgorithm::MlDsa87 => {
            if is_beta_hw {
                "Hardware-backed PQC on evaluation beta hardware. Validate verifier compatibility before relying on it in production.".to_string()
            } else {
                "NIST-standardized post-quantum algorithm.".to_string()
            }
        }
        _ => match purpose {
            KeyPurpose::Encryption | KeyPurpose::KeyManagement => {
                "Classical asymmetric encryption is vulnerable to Harvest-Now-Decrypt-Later and faces NIST deprecation after December 31, 2028 (planned disallow after 2032). Track migration to ML-KEM or hybrid KEM.".to_string()
            }
            _ => {
                "Acceptable classical bridge through December 31, 2028 (deprecated after 2028, planned disallow after 2032). Plan migration to ML-DSA-capable hardware.".to_string()
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use semver::Version;
    use ykg_core::{
        DeviceSource, KeyOrigin, OpenPgpState, PinRetryState, SlotKeyMetadata, TouchPolicy,
        YubiKeyApp, YubiKeyModel,
    };

    fn sample_device(is_pqc_beta: bool, alg: CryptoAlgorithm) -> YubiKeyDevice {
        YubiKeyDevice {
            serial: "14829011".into(),
            model: if is_pqc_beta {
                YubiKeyModel::YubiKeyPqcBeta
            } else {
                YubiKeyModel::YubiKey5CNfc
            },
            firmware: Version::new(5, 7, 4),
            form_factor: "USB-C Keychain".into(),
            source: DeviceSource::MockFixture,
            is_fips: false,
            is_pqc_evaluation_hardware: is_pqc_beta,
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
                    slot_id: "ENC".into(),
                    label: "Encryption Subkey".into(),
                    purpose: KeyPurpose::Encryption,
                    occupied: true,
                    algorithm: Some(alg),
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
        }
    }

    #[test]
    fn classical_encryption_is_never_marked_pqc_and_flags_hndl() {
        let dev = sample_device(false, CryptoAlgorithm::X25519);
        let assessment = assess_device_pqc(&dev);
        assert!(!assessment.native_pqc_hardware_verified);
        assert_eq!(assessment.findings.len(), 1);
        assert_eq!(
            assessment.findings[0].classification,
            PqcClassification::QuantumVulnerableAsymmetric
        );
        assert_eq!(
            assessment.findings[0].exposure,
            QuantumExposure::HighHarvestNowDecryptLater
        );
    }

    #[test]
    fn pqc_beta_hardware_is_explicitly_labeled_evaluation() {
        let dev = sample_device(true, CryptoAlgorithm::MlKem768);
        let assessment = assess_device_pqc(&dev);
        assert!(assessment.native_pqc_hardware_verified);
        assert!(assessment.is_evaluation_beta_hardware);
        assert_eq!(
            assessment.findings[0].classification,
            PqcClassification::ExperimentalPostQuantum
        );
    }
}
