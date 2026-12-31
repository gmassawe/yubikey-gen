//! Opt-in, offline-first signed advisory catalog updater.
//! Enforces HTTPS-only remote feeds, zero outbound device telemetry, and FIPS 204 ML-DSA-87 verification.

use crate::{AdvisoryCatalog, ML_DSA_87_PUBLIC_KEY_LEN, verify_signed_advisory_update};
use base64::Engine;
use std::path::Path;
use ykg_core::{Result, YkgError};

/// Validates that an advisory feed URL uses HTTPS and contains no embedded device telemetry query params.
pub fn validate_advisory_feed_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err(YkgError::Security(
            "Advisory feed URL must use HTTPS (https://). Plain HTTP is rejected.".into(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(YkgError::Security(
            "Advisory feed URL must point to a static catalog path without query parameters."
                .into(),
        ));
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_whitespace) {
        return Err(YkgError::Validation(
            "Advisory feed URL is malformed or contains whitespace.".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Loads and cryptographically verifies a local signed advisory catalog file pair
/// (`catalog.json` + detached base64 ML-DSA-87 signature file) for air-gapped / offline updates.
pub fn load_verified_local_catalog(
    catalog_path: &Path,
    signature_path: &Path,
    trusted_public_key_bytes: &[u8],
) -> Result<AdvisoryCatalog> {
    let payload = std::fs::read(catalog_path).map_err(|e| {
        YkgError::Io(format!(
            "Failed reading advisory catalog {}: {e}",
            catalog_path.display()
        ))
    })?;
    let sig_b64 = std::fs::read_to_string(signature_path).map_err(|e| {
        YkgError::Io(format!(
            "Failed reading advisory signature {}: {e}",
            signature_path.display()
        ))
    })?;
    verify_signed_advisory_update(&payload, &sig_b64, trusted_public_key_bytes)
}

/// Convenience wrapper accepting a base64-encoded 2592-byte FIPS 204 ML-DSA-87 public key.
pub fn load_verified_local_catalog_b64_key(
    catalog_path: &Path,
    signature_path: &Path,
    trusted_public_key_b64: &str,
) -> Result<AdvisoryCatalog> {
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(trusted_public_key_b64.trim())
        .map_err(|e| YkgError::Security(format!("Invalid ML-DSA-87 public key base64: {e}")))?;
    if key_bytes.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(YkgError::Security(format!(
            "Trusted ML-DSA-87 public key must be {ML_DSA_87_PUBLIC_KEY_LEN} bytes (got {} bytes).",
            key_bytes.len()
        )));
    }
    load_verified_local_catalog(catalog_path, signature_path, &key_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_https_static_advisory_urls() {
        assert!(
            validate_advisory_feed_url(
                "https://raw.githubusercontent.com/gmassawe/yubikey-gen/main/config/advisories/catalog.json"
            )
            .is_ok()
        );
        assert!(validate_advisory_feed_url("http://example.com/catalog.json").is_err());
        assert!(validate_advisory_feed_url("https://example.com/catalog.json?serial=123").is_err());
    }
}
