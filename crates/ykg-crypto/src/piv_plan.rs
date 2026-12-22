use base64::Engine;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use ykg_core::{CryptoAlgorithm, Result, YkgError, validation::validate_safe_label};

/// Validated PIV Certificate Signing Request (CSR) and certificate import plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivCsrPlan {
    pub slot_id: String,
    pub subject_dn: String,
    pub algorithm: String,
    pub csr_filename: String,
    pub pubkey_filename: String,
    pub steps: Vec<PivPlanStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivPlanStep {
    pub title: String,
    pub argv: Vec<String>,
    pub note: String,
}

/// Builds a validated PIV on-device key generation, CSR creation, and certificate import plan.
pub fn build_piv_csr_plan(
    slot_id: &str,
    common_name: &str,
    organization: &str,
    algorithm: CryptoAlgorithm,
) -> Result<PivCsrPlan> {
    let slot = slot_id.trim().to_ascii_lowercase();
    if !matches!(slot.as_str(), "9a" | "9c" | "9d" | "9e") {
        return Err(YkgError::Validation(format!(
            "Unsupported PIV slot '{slot_id}'. Expected 9a, 9c, 9d, or 9e."
        )));
    }
    validate_safe_label(common_name, "Common Name (CN)", 96)?;
    if !organization.trim().is_empty() {
        validate_safe_label(organization, "Organization (O)", 96)?;
    }

    let alg_token = match algorithm {
        CryptoAlgorithm::NistP256 => "ECCP256",
        CryptoAlgorithm::NistP384 => "ECCP384",
        CryptoAlgorithm::Rsa2048 => "RSA2048",
        CryptoAlgorithm::Rsa3072 => "RSA3072",
        CryptoAlgorithm::Rsa4096 => "RSA4096",
        CryptoAlgorithm::Ed25519 => "ED25519",
        other => {
            return Err(YkgError::Validation(format!(
                "{other} is not supported for standard PIV CSR generation."
            )));
        }
    };

    let subject_dn = if organization.trim().is_empty() {
        format!("CN={}", common_name.trim())
    } else {
        format!("CN={},O={}", common_name.trim(), organization.trim())
    };
    let pubkey_filename = format!("piv-{slot}-public.pem");
    let csr_filename = format!("piv-{slot}.csr");

    let steps = vec![
        PivPlanStep {
            title: format!("1. Generate non-exportable {alg_token} key in PIV slot {slot}"),
            argv: vec![
                "ykman".into(),
                "piv".into(),
                "keys".into(),
                "generate".into(),
                "--algorithm".into(),
                alg_token.into(),
                "--pin-policy".into(),
                "ONCE".into(),
                "--touch-policy".into(),
                "ALWAYS".into(),
                slot.clone(),
                pubkey_filename.clone(),
            ],
            note: "Generates the private key directly inside the YubiKey secure element and exports only the public key.".into(),
        },
        PivPlanStep {
            title: format!("2. Create Certificate Signing Request ({csr_filename})"),
            argv: vec![
                "ykman".into(),
                "piv".into(),
                "certificates".into(),
                "request".into(),
                "--subject".into(),
                subject_dn.clone(),
                slot.clone(),
                pubkey_filename.clone(),
                csr_filename.clone(),
            ],
            note: "Submit this CSR to your internal CA or enterprise PKI to obtain a signed X.509 certificate.".into(),
        },
        PivPlanStep {
            title: format!("3. Import CA-signed certificate into PIV slot {slot}"),
            argv: vec![
                "ykman".into(),
                "piv".into(),
                "certificates".into(),
                "import".into(),
                slot.clone(),
                format!("piv-{slot}-signed.pem"),
            ],
            note: "Imports the signed public certificate into the slot without exposing any private key.".into(),
        },
    ];

    Ok(PivCsrPlan {
        slot_id: slot,
        subject_dn,
        algorithm: alg_token.into(),
        csr_filename,
        pubkey_filename,
        steps,
    })
}

/// Sanitized inspection result for a pasted or loaded X.509 PEM certificate or CSR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PemInspectionResult {
    pub pem_type: String,
    pub der_bytes_len: usize,
    pub sha256_fingerprint: String,
}

/// Inspects a public X.509 CERTIFICATE or CERTIFICATE REQUEST PEM block and rejects private keys.
pub fn inspect_public_pem(pem_text: &str) -> Result<PemInspectionResult> {
    let trimmed = pem_text.trim();
    if trimmed.contains("PRIVATE KEY") {
        return Err(YkgError::Security(
            "Refused PEM input: private key blocks must never be pasted into the public certificate inspector.".into(),
        ));
    }
    let header_line = trimmed
        .lines()
        .find(|l| l.starts_with("-----BEGIN "))
        .ok_or_else(|| {
            YkgError::Validation(
                "Missing PEM header (expected -----BEGIN CERTIFICATE----- or -----BEGIN CERTIFICATE REQUEST-----).".into(),
            )
        })?;
    let pem_type = header_line
        .trim_start_matches("-----BEGIN ")
        .trim_end_matches("-----")
        .trim()
        .to_string();
    if !matches!(
        pem_type.as_str(),
        "CERTIFICATE" | "CERTIFICATE REQUEST" | "PUBLIC KEY"
    ) {
        return Err(YkgError::Validation(format!(
            "Unsupported PEM block type '{pem_type}'. Provide a public CERTIFICATE, CERTIFICATE REQUEST, or PUBLIC KEY."
        )));
    }

    let b64_body: String = trimmed
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .map(str::trim)
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(&b64_body)
        .map_err(|e| YkgError::Validation(format!("Invalid PEM base64 encoding: {e}")))?;

    let hash = digest(&SHA256, &der);
    let fp = hash
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Ok(PemInspectionResult {
        pem_type,
        der_bytes_len: der.len(),
        sha256_fingerprint: fp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_piv_csr_plan() {
        let plan = build_piv_csr_plan(
            "9a",
            "alice.workstation",
            "Example Org",
            CryptoAlgorithm::NistP384,
        );
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.algorithm, "ECCP384");
            assert_eq!(p.subject_dn, "CN=alice.workstation,O=Example Org");
            assert_eq!(p.steps.len(), 3);
        }
    }

    #[test]
    fn rejects_private_key_in_public_pem_inspector_and_fingerprints_cert() {
        assert!(
            inspect_public_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
                .is_err()
        );
        let sample = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----";
        let res = inspect_public_pem(sample);
        assert!(res.is_ok());
        if let Ok(info) = res {
            assert_eq!(info.pem_type, "CERTIFICATE");
            assert_eq!(info.der_bytes_len, 4);
            assert!(info.sha256_fingerprint.contains(':'));
        }
    }
}
