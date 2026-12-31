use serde::{Deserialize, Serialize};
use std::fmt;
use ykg_core::CryptoAlgorithm;

/// Maturity status of an algorithm in authoritative standards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StandardsStatus {
    PublishedStandard,
    DraftStandard,
    ExperimentalOrBeta,
    Deprecated,
    LegacyWeak,
    Unknown,
}

impl fmt::Display for StandardsStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublishedStandard => f.write_str("Published Standard"),
            Self::DraftStandard => f.write_str("Draft Standard"),
            Self::ExperimentalOrBeta => f.write_str("Experimental / Beta"),
            Self::Deprecated => f.write_str("Deprecated"),
            Self::LegacyWeak => f.write_str("Legacy / Weak"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Cryptographic agility classification for a single algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmMetadata {
    pub algorithm: CryptoAlgorithm,
    pub family: &'static str,
    pub classical_security_bits: u16,
    pub quantum_resistant: bool,
    pub is_hybrid: bool,
    pub standards_status: StandardsStatus,
    pub standard_reference: &'static str,
    pub nist_ir_8547_note: &'static str,
    pub interoperability_notes: &'static str,
}

/// Returns authoritative metadata for any tracked algorithm.
pub fn algorithm_metadata(algorithm: CryptoAlgorithm) -> AlgorithmMetadata {
    match algorithm {
        CryptoAlgorithm::Rsa1024 => AlgorithmMetadata {
            algorithm,
            family: "RSA",
            classical_security_bits: 80,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::LegacyWeak,
            standard_reference: "NIST SP 800-131A (Disallowed)",
            nist_ir_8547_note: "Disallowed for classical and post-quantum use.",
            interoperability_notes: "Legacy only; migrate away immediately.",
        },
        CryptoAlgorithm::Rsa2048 => AlgorithmMetadata {
            algorithm,
            family: "RSA",
            classical_security_bits: 112,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "PKCS#1 / FIPS 186-5",
            nist_ir_8547_note: "112-bit classical: acceptable bridge through Dec 31, 2028; deprecated after Dec 31, 2028; planned disallow after Dec 31, 2032.",
            interoperability_notes: "Broad legacy compatibility; prefer NIST P-384 or RSA-4096 where supported, and plan migration to ML-DSA/ML-KEM.",
        },
        CryptoAlgorithm::Rsa3072 => AlgorithmMetadata {
            algorithm,
            family: "RSA",
            classical_security_bits: 128,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "PKCS#1 / FIPS 186-5",
            nist_ir_8547_note: "128-bit classical bridge: acceptable through Dec 31, 2028; deprecated after Dec 31, 2028; planned disallow after Dec 31, 2032.",
            interoperability_notes: "Supported in PIV on YubiKey firmware >= 5.7.0 and OpenPGP on YubiKey 4/5.",
        },
        CryptoAlgorithm::Rsa4096 => AlgorithmMetadata {
            algorithm,
            family: "RSA",
            classical_security_bits: 140,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "PKCS#1 / FIPS 186-5",
            nist_ir_8547_note: "Strong classical bridge: acceptable through Dec 31, 2028; deprecated after Dec 31, 2028; planned disallow after Dec 31, 2032 (all RSA sizes share the same quantum timeline).",
            interoperability_notes: "Widely supported in OpenPGP; supported in PIV on YubiKey firmware >= 5.7.0.",
        },
        CryptoAlgorithm::NistP256 => AlgorithmMetadata {
            algorithm,
            family: "ECC (NIST)",
            classical_security_bits: 128,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::Deprecated,
            standard_reference: "FIPS 186-5 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "Sub-384-bit ECC deprecated immediately (Dec 2026); disallowed for new keys/signatures after Dec 31, 2027 (legacy verification only).",
            interoperability_notes: "Still required by current YubiKey 5 FIDO2/WebAuthn hardware; migrate PIV and OpenPGP to NIST P-384 or RSA-4096 now.",
        },
        CryptoAlgorithm::NistP384 => AlgorithmMetadata {
            algorithm,
            family: "ECC (NIST)",
            classical_security_bits: 192,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "FIPS 186-5 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "Recommended classical bridge: acceptable through Dec 31, 2028; deprecated after Dec 31, 2028; planned disallow after Dec 31, 2032.",
            interoperability_notes: "Supported in PIV across YubiKey 4/5 and OpenPGP on YubiKey 5; default OpenSSH key curve since Dec 2026.",
        },
        CryptoAlgorithm::NistP521 => AlgorithmMetadata {
            algorithm,
            family: "ECC (NIST)",
            classical_security_bits: 256,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "FIPS 186-5 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "256-bit classical bridge: acceptable through Dec 31, 2028; deprecated after Dec 31, 2028; planned disallow after Dec 31, 2032.",
            interoperability_notes: "Supported in OpenPGP 3.4 on YubiKey 5; not standard for PIV.",
        },
        CryptoAlgorithm::BrainpoolP256r1 => AlgorithmMetadata {
            algorithm,
            family: "ECC (Brainpool)",
            classical_security_bits: 128,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::Deprecated,
            standard_reference: "RFC 5639 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "Sub-384-bit ECC deprecated immediately (Dec 2026); disallowed for new keys/signatures after Dec 31, 2027.",
            interoperability_notes: "Supported in OpenPGP on YubiKey 5; migrate to NIST P-384, RSA-4096, or PQC when available.",
        },
        CryptoAlgorithm::BrainpoolP384r1 => AlgorithmMetadata {
            algorithm,
            family: "ECC (Brainpool)",
            classical_security_bits: 192,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "RFC 5639 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "Classical 384-bit curve: acceptable bridge through Dec 31, 2028; deprecated after Dec 31, 2028.",
            interoperability_notes: "Supported in OpenPGP on YubiKey 5; lower ecosystem support than NIST P-384.",
        },
        CryptoAlgorithm::Ed25519 => AlgorithmMetadata {
            algorithm,
            family: "EdDSA",
            classical_security_bits: 128,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::Deprecated,
            standard_reference: "RFC 8032 / FIPS 186-5 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "Sub-384-bit ECC deprecated immediately (Dec 2026); disallowed for new keys/signatures after Dec 31, 2027 (legacy verification only).",
            interoperability_notes: "Legacy compatibility option for OpenPGP (>= 5.2.3), SSH ed25519-sk, and PIV (>= 5.7.4); prefer NIST P-384 or RSA-4096 for new keys.",
        },
        CryptoAlgorithm::X25519 => AlgorithmMetadata {
            algorithm,
            family: "ECDH",
            classical_security_bits: 128,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::Deprecated,
            standard_reference: "RFC 7748 / RFC 9580 / NIST Dec 2026 Timelines",
            nist_ir_8547_note: "Sub-384-bit ECC deprecated immediately (Dec 2026); disallowed for new key establishment after Dec 31, 2027 and exposed to harvest-now-decrypt-later.",
            interoperability_notes: "Legacy compatibility option for OpenPGP encryption (>= 5.2.3) and PIV (>= 5.7.4); prefer NIST P-384 or RSA-4096 as bridge and plan ML-KEM migration.",
        },
        CryptoAlgorithm::MlKem768 => AlgorithmMetadata {
            algorithm,
            family: "ML-KEM (Lattice)",
            classical_security_bits: 192,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "NIST FIPS 203 (2024)",
            nist_ir_8547_note: "NIST-standardized post-quantum key encapsulation mechanism.",
            interoperability_notes: "Requires PQC-capable secure element (e.g. Yubico PQC beta); not supported on standard YubiKey 5.",
        },
        CryptoAlgorithm::MlKem1024 => AlgorithmMetadata {
            algorithm,
            family: "ML-KEM (Lattice)",
            classical_security_bits: 256,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "NIST FIPS 203 (2024)",
            nist_ir_8547_note: "NIST-standardized Category 5 post-quantum KEM.",
            interoperability_notes: "Requires PQC-capable hardware; verify client and protocol support.",
        },
        CryptoAlgorithm::MlDsa65 => AlgorithmMetadata {
            algorithm,
            family: "ML-DSA (Lattice)",
            classical_security_bits: 192,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "NIST FIPS 204 (2024)",
            nist_ir_8547_note: "NIST-standardized post-quantum digital signature algorithm.",
            interoperability_notes: "Available on Yubico PQC-ready evaluation beta for PIV/passkeys; not on standard YubiKey 5.",
        },
        CryptoAlgorithm::MlDsa87 => AlgorithmMetadata {
            algorithm,
            family: "ML-DSA (Lattice)",
            classical_security_bits: 256,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "NIST FIPS 204 (2024)",
            nist_ir_8547_note: "NIST-standardized Category 5 post-quantum signature algorithm.",
            interoperability_notes: "Requires PQC-capable hardware and verifier support.",
        },
        CryptoAlgorithm::SlhDsaSha2_128s => AlgorithmMetadata {
            algorithm,
            family: "SLH-DSA (Hash-Based)",
            classical_security_bits: 128,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "NIST FIPS 205 (2024)",
            nist_ir_8547_note: "Conservative stateless hash-based PQC signature standard.",
            interoperability_notes: "Large signatures; primarily used in software/OpenPGP PQC extensions rather than smart cards.",
        },
        CryptoAlgorithm::HybridX25519MlKem768 => AlgorithmMetadata {
            algorithm,
            family: "Hybrid KEM",
            classical_security_bits: 128,
            quantum_resistant: true,
            is_hybrid: true,
            standards_status: StandardsStatus::DraftStandard,
            standard_reference: "IETF draft-ietf-openpgp-pqc / FIPS 203",
            nist_ir_8547_note: "Combines X25519 and ML-KEM-768 for transition-era defense-in-depth.",
            interoperability_notes: "Emerging OpenPGP/TLS hybrid; verify peer client support and hardware backing.",
        },
        CryptoAlgorithm::HybridEd25519MlDsa65 => AlgorithmMetadata {
            algorithm,
            family: "Hybrid Signature",
            classical_security_bits: 128,
            quantum_resistant: true,
            is_hybrid: true,
            standards_status: StandardsStatus::DraftStandard,
            standard_reference: "IETF draft-ietf-openpgp-pqc / FIPS 204",
            nist_ir_8547_note: "Combines Ed25519 and ML-DSA-65 for transition-era authentication.",
            interoperability_notes: "Emerging OpenPGP/FIDO hybrid; verify peer verifier support.",
        },
        CryptoAlgorithm::TripleDes => AlgorithmMetadata {
            algorithm,
            family: "Symmetric (Legacy)",
            classical_security_bits: 112,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::Deprecated,
            standard_reference: "NIST SP 800-131A (Deprecated)",
            nist_ir_8547_note: "Deprecated legacy symmetric cipher; upgrade PIV management key to AES-256.",
            interoperability_notes: "Legacy default PIV management key on older YubiKeys.",
        },
        CryptoAlgorithm::Aes128 => AlgorithmMetadata {
            algorithm,
            family: "Symmetric (AES)",
            classical_security_bits: 128,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "FIPS 197",
            nist_ir_8547_note: "Approved in NIST IR 8547; AES-256 preferred for long-term post-quantum margin.",
            interoperability_notes: "Supported for PIV management keys on YubiKey >= 5.4.2.",
        },
        CryptoAlgorithm::Aes192 => AlgorithmMetadata {
            algorithm,
            family: "Symmetric (AES)",
            classical_security_bits: 192,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "FIPS 197",
            nist_ir_8547_note: "Approved in NIST IR 8547 with strong symmetric quantum margin.",
            interoperability_notes: "Supported for PIV management keys on YubiKey >= 5.4.2.",
        },
        CryptoAlgorithm::Aes256 => AlgorithmMetadata {
            algorithm,
            family: "Symmetric (AES)",
            classical_security_bits: 256,
            quantum_resistant: true,
            is_hybrid: false,
            standards_status: StandardsStatus::PublishedStandard,
            standard_reference: "FIPS 197",
            nist_ir_8547_note: "Approved in NIST IR 8547; provides 128-bit post-quantum security margin against Grover's algorithm.",
            interoperability_notes: "Recommended for PIV management keys on YubiKey >= 5.4.2.",
        },
        CryptoAlgorithm::Unknown => AlgorithmMetadata {
            algorithm,
            family: "Unknown",
            classical_security_bits: 0,
            quantum_resistant: false,
            is_hybrid: false,
            standards_status: StandardsStatus::Unknown,
            standard_reference: "Unverified",
            nist_ir_8547_note: "Unable to assess until verified on hardware.",
            interoperability_notes: "Inspect connected device or certificate metadata.",
        },
    }
}

/// Returns a concise, user-facing inline deprecation warning when an algorithm
/// is deprecated or legacy under NIST December 2026 Cryptographic Algorithm Transition Timelines.
/// Users can still intentionally generate legacy keys for backward compatibility.
pub fn deprecation_warning(algorithm: CryptoAlgorithm) -> Option<&'static str> {
    match algorithm {
        CryptoAlgorithm::Ed25519 | CryptoAlgorithm::X25519 => Some(
            "Deprecated under NIST December 2026 guidelines: curves smaller than 384 bits (including Ed25519/X25519) are disallowed for new keys and signatures after December 31, 2027 (legacy verification only). Prefer NIST P-384 or RSA-4096 for new keys, or keep Ed25519 only when required for legacy compatibility.",
        ),
        CryptoAlgorithm::NistP256 | CryptoAlgorithm::BrainpoolP256r1 => Some(
            "Deprecated under NIST December 2026 guidelines: curves smaller than 384 bits (including NIST P-256) are disallowed for new keys and signatures after December 31, 2027. Prefer NIST P-384 or RSA-4096 where supported, or keep P-256 only for legacy compatibility (such as current YubiKey 5 FIDO2).",
        ),
        CryptoAlgorithm::Rsa2048 => Some(
            "Legacy 112-bit key size: acceptable as a short-term bridge through December 31, 2028 (deprecated after 2028). Prefer NIST P-384 or RSA-4096 when supported by your YubiKey and target systems.",
        ),
        CryptoAlgorithm::Rsa1024 => Some(
            "Disallowed legacy algorithm (80-bit security). Do not use for new keys; select NIST P-384 or RSA-4096 instead.",
        ),
        CryptoAlgorithm::TripleDes => Some(
            "Deprecated legacy symmetric cipher. Upgrade PIV management keys to AES-256 on YubiKey firmware >= 5.4.2.",
        ),
        _ => None,
    }
}

/// Complete registry list for display in policy and PQC reference screens.
pub fn all_registered_algorithms() -> Vec<AlgorithmMetadata> {
    use CryptoAlgorithm::*;
    [
        Rsa1024,
        Rsa2048,
        Rsa3072,
        Rsa4096,
        NistP256,
        NistP384,
        NistP521,
        Ed25519,
        X25519,
        MlKem768,
        MlKem1024,
        MlDsa65,
        MlDsa87,
        SlhDsaSha2_128s,
        HybridX25519MlKem768,
        HybridEd25519MlDsa65,
        TripleDes,
        Aes128,
        Aes192,
        Aes256,
    ]
    .into_iter()
    .map(algorithm_metadata)
    .collect()
}
