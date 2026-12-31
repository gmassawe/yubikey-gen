//! Extensible, versioned cryptographic policy engine.

use serde::{Deserialize, Serialize};
use std::fmt;
use time::{Duration, OffsetDateTime};
use ykg_core::{CryptoAlgorithm, Result, TouchPolicy, YkgError, YubiKeyDevice};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyCategory {
    GeneralSecurity,
    DeveloperSecurity,
    EnterpriseSecurity,
    PostQuantumAware,
    Custom,
}

impl fmt::Display for PolicyCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GeneralSecurity => f.write_str("General Security"),
            Self::DeveloperSecurity => f.write_str("Developer Security"),
            Self::EnterpriseSecurity => f.write_str("Enterprise Security"),
            Self::PostQuantumAware => f.write_str("Post-Quantum Migration Awareness"),
            Self::Custom => f.write_str("Custom Organization Policy"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleSeverity {
    Mandatory,
    Recommended,
    CompatibilityLimitation,
    Experimental,
}

impl fmt::Display for RuleSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mandatory => f.write_str("Mandatory"),
            Self::Recommended => f.write_str("Recommended"),
            Self::CompatibilityLimitation => f.write_str("Compatibility Limitation"),
            Self::Experimental => f.write_str("Experimental"),
        }
    }
}

/// Versioned cryptographic policy bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptographicPolicy {
    pub id: String,
    pub version: String,
    pub name: String,
    pub category: PolicyCategory,
    pub description: String,
    pub compliance_disclaimer: String,
    pub disallowed_algorithms: Vec<CryptoAlgorithm>,
    pub preferred_asymmetric: Vec<CryptoAlgorithm>,
    pub require_non_default_pins: bool,
    pub require_aes_piv_mgmt_key: bool,
    pub require_touch_on_signing: bool,
    pub require_touch_on_encryption: bool,
    pub require_fido2_pin: bool,
    pub cert_expiry_warning_days: i64,
    pub flag_quantum_vulnerable_encryption: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFinding {
    pub rule_id: String,
    pub severity: RuleSeverity,
    pub passed: bool,
    pub subject: String,
    pub explanation: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationReport {
    pub policy_id: String,
    pub policy_version: String,
    pub policy_name: String,
    pub device_serial: String,
    #[serde(with = "time::serde::rfc3339")]
    pub evaluated_at: OffsetDateTime,
    pub compliance_disclaimer: String,
    pub mandatory_failures: usize,
    pub recommendation_warnings: usize,
    pub passed_checks: usize,
    pub findings: Vec<PolicyFinding>,
}

/// Built-in versioned cryptographic policies.
pub fn builtin_policies() -> Vec<CryptographicPolicy> {
    let disclaimer = "Policy alignment is an engineering aid and does not constitute formal NIST, FIPS 140, ISO 27001, or regulatory certification.".to_string();

    vec![
        CryptographicPolicy {
            id: "general-security".into(),
            version: "1.0.0".into(),
            name: "General Security Baseline".into(),
            category: PolicyCategory::GeneralSecurity,
            description: "Balanced defaults for everyday personal and workstation hardware security.".into(),
            compliance_disclaimer: disclaimer.clone(),
            disallowed_algorithms: vec![CryptoAlgorithm::Rsa1024, CryptoAlgorithm::TripleDes],
            preferred_asymmetric: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::Ed25519,
                CryptoAlgorithm::X25519,
                CryptoAlgorithm::NistP256,
            ],
            require_non_default_pins: true,
            require_aes_piv_mgmt_key: true,
            require_touch_on_signing: true,
            require_touch_on_encryption: false,
            require_fido2_pin: true,
            cert_expiry_warning_days: 30,
            flag_quantum_vulnerable_encryption: false,
        },
        CryptographicPolicy {
            id: "developer-security".into(),
            version: "1.0.0".into(),
            name: "Developer Workstation Policy".into(),
            category: PolicyCategory::DeveloperSecurity,
            description: "Hardened rules for Git commit signing, SSH authentication, and OpenPGP subkeys.".into(),
            compliance_disclaimer: disclaimer.clone(),
            disallowed_algorithms: vec![
                CryptoAlgorithm::Rsa1024,
                CryptoAlgorithm::Rsa2048,
                CryptoAlgorithm::TripleDes,
            ],
            preferred_asymmetric: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::Ed25519,
                CryptoAlgorithm::X25519,
            ],
            require_non_default_pins: true,
            require_aes_piv_mgmt_key: true,
            require_touch_on_signing: true,
            require_touch_on_encryption: true,
            require_fido2_pin: true,
            cert_expiry_warning_days: 45,
            flag_quantum_vulnerable_encryption: true,
        },
        CryptographicPolicy {
            id: "enterprise-security".into(),
            version: "1.1.0".into(),
            name: "Enterprise & High-Assurance Policy".into(),
            category: PolicyCategory::EnterpriseSecurity,
            description: "Strict posture for PIV smart cards, NIST P-384 / RSA-4096 bridge keys (flagging sub-384-bit ECC ahead of Dec 31, 2027), AES-256 management keys, and mandatory touch.".into(),
            compliance_disclaimer: disclaimer.clone(),
            disallowed_algorithms: vec![
                CryptoAlgorithm::Rsa1024,
                CryptoAlgorithm::Rsa2048,
                CryptoAlgorithm::TripleDes,
                CryptoAlgorithm::Ed25519,
                CryptoAlgorithm::X25519,
                CryptoAlgorithm::NistP256,
                CryptoAlgorithm::BrainpoolP256r1,
            ],
            preferred_asymmetric: vec![
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
                CryptoAlgorithm::MlDsa87,
            ],
            require_non_default_pins: true,
            require_aes_piv_mgmt_key: true,
            require_touch_on_signing: true,
            require_touch_on_encryption: true,
            require_fido2_pin: true,
            cert_expiry_warning_days: 60,
            flag_quantum_vulnerable_encryption: true,
        },
        CryptographicPolicy {
            id: "pqc-migration-awareness".into(),
            version: "1.1.0".into(),
            name: "Post-Quantum Migration Awareness".into(),
            category: PolicyCategory::PostQuantumAware,
            description: "Enforces NIST December 2026 transition awareness: flags sub-384-bit ECC ahead of Dec 31, 2027, Harvest-Now-Decrypt-Later encryption exposure, and PQC hardware readiness.".into(),
            compliance_disclaimer: disclaimer,
            disallowed_algorithms: vec![
                CryptoAlgorithm::Rsa1024,
                CryptoAlgorithm::Rsa2048,
                CryptoAlgorithm::TripleDes,
                CryptoAlgorithm::Ed25519,
                CryptoAlgorithm::X25519,
                CryptoAlgorithm::NistP256,
                CryptoAlgorithm::BrainpoolP256r1,
            ],
            preferred_asymmetric: vec![
                CryptoAlgorithm::MlKem1024,
                CryptoAlgorithm::MlDsa87,
                CryptoAlgorithm::MlKem768,
                CryptoAlgorithm::MlDsa65,
                CryptoAlgorithm::HybridX25519MlKem768,
                CryptoAlgorithm::HybridEd25519MlDsa65,
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::Rsa4096,
            ],
            require_non_default_pins: true,
            require_aes_piv_mgmt_key: true,
            require_touch_on_signing: true,
            require_touch_on_encryption: true,
            require_fido2_pin: true,
            cert_expiry_warning_days: 90,
            flag_quantum_vulnerable_encryption: true,
        },
    ]
}

/// Parses a custom TOML policy file cleanly without panicking.
pub fn parse_custom_policy_toml(raw: &str) -> Result<CryptographicPolicy> {
    toml::from_str(raw)
        .map_err(|e| YkgError::Configuration(format!("Invalid custom policy TOML: {e}")))
}

/// Evaluates a connected YubiKey against a versioned cryptographic policy.
pub fn evaluate_device_policy(
    device: &YubiKeyDevice,
    policy: &CryptographicPolicy,
) -> PolicyEvaluationReport {
    let now = OffsetDateTime::now_utc();
    let mut findings = Vec::new();

    // 1. Check occupied slots for disallowed algorithms, touch policy, and expiry
    for slot in device.all_slots().into_iter().filter(|s| s.occupied) {
        let scope = format!("{} slot {}", slot.app, slot.slot_id);
        if let Some(alg) = slot.algorithm {
            let disallowed = policy.disallowed_algorithms.contains(&alg);
            findings.push(PolicyFinding {
                rule_id: "ALG-001".into(),
                severity: if alg == CryptoAlgorithm::Rsa1024 {
                    RuleSeverity::Mandatory
                } else {
                    RuleSeverity::Recommended
                },
                passed: !disallowed,
                subject: format!("{scope} ({alg})"),
                explanation: if disallowed {
                    format!("{alg} is discouraged or disallowed by policy '{}'.", policy.name)
                } else {
                    format!("{alg} meets the classical algorithm baseline for '{}'.", policy.name)
                },
                remediation: if disallowed {
                    "Rotate this slot to NIST P-384 or RSA-4096 as a 2027-compliant classical bridge (or ML-DSA/ML-KEM on PQC hardware) when supported.".into()
                } else {
                    "No immediate algorithm change required.".into()
                },
            });

            if policy.flag_quantum_vulnerable_encryption
                && matches!(
                    slot.purpose,
                    ykg_core::KeyPurpose::Encryption | ykg_core::KeyPurpose::KeyManagement
                )
                && !ykg_crypto::algorithm_metadata(alg).quantum_resistant
            {
                findings.push(PolicyFinding {
                    rule_id: "PQC-001".into(),
                    severity: RuleSeverity::CompatibilityLimitation,
                    passed: false,
                    subject: format!("{scope} (Quantum Exposure)"),
                    explanation: format!(
                        "{alg} protects confidentiality with classical asymmetric cryptography, exposed to Harvest-Now-Decrypt-Later if data requires multi-decade secrecy."
                    ),
                    remediation: "Inventory long-lived encrypted data and plan future migration to ML-KEM / hybrid PQC hardware when available.".into(),
                });
            }
        }

        // Touch checks
        let touch_enabled = !matches!(
            slot.touch_policy,
            TouchPolicy::Off | TouchPolicy::NotSupported
        );
        if policy.require_touch_on_signing
            && matches!(
                slot.purpose,
                ykg_core::KeyPurpose::Signing | ykg_core::KeyPurpose::Authentication
            )
        {
            findings.push(PolicyFinding {
                rule_id: "TOUCH-001".into(),
                severity: RuleSeverity::Recommended,
                passed: touch_enabled,
                subject: format!("{scope} Touch Policy"),
                explanation: if touch_enabled {
                    format!("Touch policy is enabled ({}).", slot.touch_policy)
                } else {
                    "Touch policy is disabled; silent background cryptographic use is possible while PIN is cached.".into()
                },
                remediation: "Set touch policy to 'On' or 'Cached' to require physical user presence.".into(),
            });
        }
        if policy.require_touch_on_encryption
            && matches!(slot.purpose, ykg_core::KeyPurpose::Encryption)
        {
            findings.push(PolicyFinding {
                rule_id: "TOUCH-002".into(),
                severity: RuleSeverity::Recommended,
                passed: touch_enabled,
                subject: format!("{scope} Decryption Touch"),
                explanation: if touch_enabled {
                    format!(
                        "Decryption touch policy is enabled ({}).",
                        slot.touch_policy
                    )
                } else {
                    "Decryption touch policy is Off.".into()
                },
                remediation: "Enable 'On' or 'Cached' touch policy on the OpenPGP Encryption slot."
                    .into(),
            });
        }

        // Certificate / subkey expiration
        if let Some(exp) = slot.expires_at {
            let expired = exp <= now;
            let expiring_soon = exp - now <= Duration::days(policy.cert_expiry_warning_days);
            if expired || expiring_soon {
                findings.push(PolicyFinding {
                    rule_id: "EXP-001".into(),
                    severity: if expired {
                        RuleSeverity::Mandatory
                    } else {
                        RuleSeverity::Recommended
                    },
                    passed: false,
                    subject: format!("{scope} Expiration"),
                    explanation: if expired {
                        format!("Credential expired on {}.", ykg_core::format_utc_date(exp))
                    } else {
                        format!(
                            "Credential expires on {} (within {} days).",
                            ykg_core::format_utc_date(exp),
                            policy.cert_expiry_warning_days
                        )
                    },
                    remediation: "Renew or rotate this subkey/certificate before expiration to avoid service disruption.".into(),
                });
            }
        }
    }

    // 2. Check OpenPGP default PINs & low retries
    if let Some(pgp) = &device.openpgp {
        if policy.require_non_default_pins {
            let ok = !pgp.pin_retries.default_pin_suspected
                && !pgp.pin_retries.default_admin_or_mgmt_suspected;
            findings.push(PolicyFinding {
                rule_id: "PIN-PGP-001".into(),
                severity: RuleSeverity::Mandatory,
                passed: ok,
                subject: "OpenPGP PINs".into(),
                explanation: if ok {
                    "No default OpenPGP User or Admin PIN detected.".into()
                } else {
                    "Default OpenPGP User PIN (123456) or Admin PIN (12345678) is suspected.".into()
                },
                remediation: "Change both OpenPGP User PIN and Admin PIN immediately before provisioning keys.".into(),
            });
        }
        if pgp.pin_retries.user_retries <= 1 {
            findings.push(PolicyFinding {
                rule_id: "PIN-RETRY-001".into(),
                severity: RuleSeverity::Mandatory,
                passed: false,
                subject: "OpenPGP User PIN Retries".into(),
                explanation: format!(
                    "Only {} User PIN attempt(s) remaining before lockout.",
                    pgp.pin_retries.user_retries
                ),
                remediation: "Verify PIN carefully or prepare Admin PIN / Reset Code before attempting authentication.".into(),
            });
        }
    }

    // 3. Check PIV management key
    if let Some(piv) = &device.piv
        && policy.require_aes_piv_mgmt_key
    {
        let is_aes = matches!(
            piv.management_key_algorithm,
            CryptoAlgorithm::Aes128 | CryptoAlgorithm::Aes192 | CryptoAlgorithm::Aes256
        );
        let ok = is_aes && !piv.management_key_default;
        findings.push(PolicyFinding {
            rule_id: "PIV-MGMT-001".into(),
            severity: RuleSeverity::Mandatory,
            passed: ok,
            subject: "PIV Management Key".into(),
            explanation: if ok {
                format!(
                    "PIV Management Key uses non-default {}.",
                    piv.management_key_algorithm
                )
            } else {
                format!(
                    "PIV Management Key uses {} (default={}).",
                    piv.management_key_algorithm, piv.management_key_default
                )
            },
            remediation:
                "Rotate the PIV Management Key away from factory default and upgrade to AES-256."
                    .into(),
        });
    }

    // 4. Check FIDO2 PIN
    if let Some(fido) = &device.fido2
        && policy.require_fido2_pin
    {
        findings.push(PolicyFinding {
            rule_id: "FIDO-PIN-001".into(),
            severity: RuleSeverity::Recommended,
            passed: fido.pin_set,
            subject: "FIDO2 PIN Protection".into(),
            explanation: if fido.pin_set {
                format!("FIDO2 PIN is set (minimum length {}).", fido.min_pin_length)
            } else {
                "No FIDO2 PIN is configured; resident passkeys and user verification are unprotected.".into()
            },
            remediation: "Set a 6+ character FIDO2 PIN for phishing-resistant passwordless authentication.".into(),
        });
    }

    let mandatory_failures = findings
        .iter()
        .filter(|f| !f.passed && f.severity == RuleSeverity::Mandatory)
        .count();
    let recommendation_warnings = findings
        .iter()
        .filter(|f| !f.passed && f.severity != RuleSeverity::Mandatory)
        .count();
    let passed_checks = findings.iter().filter(|f| f.passed).count();

    PolicyEvaluationReport {
        policy_id: policy.id.clone(),
        policy_version: policy.version.clone(),
        policy_name: policy.name.clone(),
        device_serial: device.serial.clone(),
        evaluated_at: now,
        compliance_disclaimer: policy.compliance_disclaimer.clone(),
        mandatory_failures,
        recommendation_warnings,
        passed_checks,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_custom_toml_policy() {
        let base = &builtin_policies()[0];
        let encoded = toml::to_string(base);
        assert!(encoded.is_ok());
        if let Ok(raw) = encoded {
            let decoded = parse_custom_policy_toml(&raw);
            assert!(decoded.is_ok());
        }
    }
}
