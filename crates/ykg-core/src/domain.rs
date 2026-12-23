use time::{OffsetDateTime, UtcOffset};

/// Formats an `OffsetDateTime` in UTC as `YYYY-MM-DD`.
pub fn format_utc_date(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day()
    )
}

/// Formats an `OffsetDateTime` in UTC as `HH:MM:SS`.
pub fn format_utc_time(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    format!("{:02}:{:02}:{:02}", utc.hour(), utc.minute(), utc.second())
}

/// Formats an `OffsetDateTime` in UTC as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_utc_datetime(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}
use semver::Version;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Application operating mode providing progressive disclosure without relaxing safety gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum OperatingMode {
    #[default]
    Beginner,
    Advanced,
    Expert,
}

impl fmt::Display for OperatingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Beginner => f.write_str("Beginner"),
            Self::Advanced => f.write_str("Advanced"),
            Self::Expert => f.write_str("Expert"),
        }
    }
}

/// Supported visual theme selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ThemePreference {
    Dark,
    Light,
    #[default]
    System,
}

impl fmt::Display for ThemePreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dark => f.write_str("Dark"),
            Self::Light => f.write_str("Light"),
            Self::System => f.write_str("System"),
        }
    }
}

/// Supported YubiKey on-device applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum YubiKeyApp {
    OpenPgp,
    Piv,
    Fido2,
    FidoU2f,
    Oath,
    YubicoOtp,
    ChallengeResponse,
}

impl fmt::Display for YubiKeyApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenPgp => f.write_str("OpenPGP"),
            Self::Piv => f.write_str("PIV"),
            Self::Fido2 => f.write_str("FIDO2"),
            Self::FidoU2f => f.write_str("FIDO U2F"),
            Self::Oath => f.write_str("OATH"),
            Self::YubicoOtp => f.write_str("Yubico OTP"),
            Self::ChallengeResponse => f.write_str("Challenge-Response"),
        }
    }
}

/// Hardware transport interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportInterface {
    UsbCcid,
    UsbFido,
    UsbOtp,
    NfcCcid,
    NfcFido,
    NfcOtp,
}

impl fmt::Display for TransportInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UsbCcid => f.write_str("USB CCID"),
            Self::UsbFido => f.write_str("USB FIDO"),
            Self::UsbOtp => f.write_str("USB OTP"),
            Self::NfcCcid => f.write_str("NFC CCID"),
            Self::NfcFido => f.write_str("NFC FIDO"),
            Self::NfcOtp => f.write_str("NFC OTP"),
        }
    }
}

/// Known YubiKey hardware families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum YubiKeyModel {
    YubiKey4,
    YubiKey5Nfc,
    YubiKey5CNfc,
    YubiKey5Nano,
    YubiKey5CNano,
    YubiKey5Ci,
    YubiKey5Fips,
    YubiKeyBio,
    SecurityKeyNfc,
    YubiKeyPqcBeta,
    Unknown,
}

impl fmt::Display for YubiKeyModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::YubiKey4 => f.write_str("YubiKey 4"),
            Self::YubiKey5Nfc => f.write_str("YubiKey 5 NFC"),
            Self::YubiKey5CNfc => f.write_str("YubiKey 5C NFC"),
            Self::YubiKey5Nano => f.write_str("YubiKey 5 Nano"),
            Self::YubiKey5CNano => f.write_str("YubiKey 5C Nano"),
            Self::YubiKey5Ci => f.write_str("YubiKey 5Ci"),
            Self::YubiKey5Fips => f.write_str("YubiKey 5 FIPS"),
            Self::YubiKeyBio => f.write_str("YubiKey Bio"),
            Self::SecurityKeyNfc => f.write_str("Security Key NFC"),
            Self::YubiKeyPqcBeta => f.write_str("YubiKey PQC-Ready (Evaluation Beta)"),
            Self::Unknown => f.write_str("Unknown YubiKey"),
        }
    }
}

/// Cryptographic algorithms tracked by the capability, policy, and PQC engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CryptoAlgorithm {
    Rsa1024,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    NistP256,
    NistP384,
    NistP521,
    BrainpoolP256r1,
    BrainpoolP384r1,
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
    Unknown,
}

impl fmt::Display for CryptoAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa1024 => f.write_str("RSA-1024"),
            Self::Rsa2048 => f.write_str("RSA-2048"),
            Self::Rsa3072 => f.write_str("RSA-3072"),
            Self::Rsa4096 => f.write_str("RSA-4096"),
            Self::NistP256 => f.write_str("ECC NIST P-256"),
            Self::NistP384 => f.write_str("ECC NIST P-384"),
            Self::NistP521 => f.write_str("ECC NIST P-521"),
            Self::BrainpoolP256r1 => f.write_str("Brainpool P-256r1"),
            Self::BrainpoolP384r1 => f.write_str("Brainpool P-384r1"),
            Self::Ed25519 => f.write_str("Ed25519"),
            Self::X25519 => f.write_str("X25519 / Curve25519"),
            Self::MlKem768 => f.write_str("ML-KEM-768 (FIPS 203)"),
            Self::MlKem1024 => f.write_str("ML-KEM-1024 (FIPS 203)"),
            Self::MlDsa65 => f.write_str("ML-DSA-65 (FIPS 204)"),
            Self::MlDsa87 => f.write_str("ML-DSA-87 (FIPS 204)"),
            Self::SlhDsaSha2_128s => f.write_str("SLH-DSA-SHA2-128s (FIPS 205)"),
            Self::HybridX25519MlKem768 => f.write_str("Hybrid X25519 + ML-KEM-768"),
            Self::HybridEd25519MlDsa65 => f.write_str("Hybrid Ed25519 + ML-DSA-65"),
            Self::TripleDes => f.write_str("3DES (Legacy)"),
            Self::Aes128 => f.write_str("AES-128"),
            Self::Aes192 => f.write_str("AES-192"),
            Self::Aes256 => f.write_str("AES-256"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Touch policy applicable to OpenPGP and PIV slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TouchPolicy {
    Off,
    On,
    Fixed,
    Cached,
    CachedFixed,
    NotSupported,
}

impl fmt::Display for TouchPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("Off"),
            Self::On => f.write_str("On (Touch required)"),
            Self::Fixed => f.write_str("Fixed (Locked on)"),
            Self::Cached => f.write_str("Cached (15s)"),
            Self::CachedFixed => f.write_str("Cached-Fixed (Locked 15s)"),
            Self::NotSupported => f.write_str("Not Supported"),
        }
    }
}

/// PIN policy applicable to PIV slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PinPolicy {
    Never,
    Once,
    Always,
    MatchOnce,
    MatchAlways,
}

impl fmt::Display for PinPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Never => f.write_str("Never"),
            Self::Once => f.write_str("Once per session"),
            Self::Always => f.write_str("Always"),
            Self::MatchOnce => f.write_str("Biometric Match Once"),
            Self::MatchAlways => f.write_str("Biometric Match Always"),
        }
    }
}

/// Origin of a cryptographic key stored on hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyOrigin {
    GeneratedOnDevice,
    ImportedFromExternal,
    Unknown,
}

impl fmt::Display for KeyOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GeneratedOnDevice => f.write_str("Generated on device (non-exportable)"),
            Self::ImportedFromExternal => f.write_str("Imported externally (backup-capable)"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Cryptographic key purpose / slot role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyPurpose {
    Certify,
    Signing,
    Encryption,
    Authentication,
    CardAuthentication,
    KeyManagement,
    ManagementKey,
}

impl fmt::Display for KeyPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certify => f.write_str("Certify"),
            Self::Signing => f.write_str("Signing"),
            Self::Encryption => f.write_str("Encryption"),
            Self::Authentication => f.write_str("Authentication"),
            Self::CardAuthentication => f.write_str("Card Authentication"),
            Self::KeyManagement => f.write_str("Key Management"),
            Self::ManagementKey => f.write_str("PIV Management Key"),
        }
    }
}

/// Metadata describing a key or certificate occupying an application slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotKeyMetadata {
    pub app: YubiKeyApp,
    pub slot_id: String,
    pub label: String,
    pub purpose: KeyPurpose,
    pub occupied: bool,
    pub algorithm: Option<CryptoAlgorithm>,
    pub key_bits: Option<u32>,
    pub fingerprint: Option<String>,
    pub subject: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    pub origin: KeyOrigin,
    pub hardware_backed: bool,
    pub exportable: bool,
    pub touch_policy: TouchPolicy,
    pub pin_policy: Option<PinPolicy>,
}

/// PIN retry counter state for an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinRetryState {
    pub user_retries: u8,
    pub reset_code_retries: Option<u8>,
    pub admin_or_puk_retries: Option<u8>,
    pub default_pin_suspected: bool,
    pub default_admin_or_mgmt_suspected: bool,
}

/// OpenPGP application state on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPgpState {
    pub spec_version: String,
    pub cardholder_name: Option<String>,
    pub login_data: Option<String>,
    pub public_key_url: Option<String>,
    pub kdf_enabled: bool,
    pub force_signature_pin: bool,
    pub signature_counter: u32,
    pub pin_retries: PinRetryState,
    pub slots: Vec<SlotKeyMetadata>,
}

/// PIV application state on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PivState {
    pub management_key_algorithm: CryptoAlgorithm,
    pub management_key_default: bool,
    pub pin_retries: PinRetryState,
    pub slots: Vec<SlotKeyMetadata>,
}

/// Metadata for a FIDO2 discoverable (resident) credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FidoCredentialSummary {
    pub rp_id: String,
    pub user_name: String,
    pub credential_id_preview: String,
    pub algorithm: CryptoAlgorithm,
}

/// FIDO2 application state on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fido2State {
    pub ctap_version: String,
    pub pin_set: bool,
    pub min_pin_length: u8,
    pub force_pin_change: bool,
    pub pin_retries: Option<u8>,
    pub max_resident_credentials: u16,
    pub resident_credentials: Vec<FidoCredentialSummary>,
    pub enterprise_attestation_supported: bool,
    pub uv_biometric_enrolled: Option<bool>,
}

/// OATH credential entry metadata (never contains TOTP/HOTP secret seed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OathCredentialSummary {
    pub issuer: String,
    pub account: String,
    pub oath_type: String,
    pub touch_required: bool,
}

/// OATH application state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OathState {
    pub password_protected: bool,
    pub credentials: Vec<OathCredentialSummary>,
}

/// OTP slot configuration summary (never contains secret AES/HMAC keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpSlotSummary {
    pub slot_number: u8,
    pub configured: bool,
    pub mode: String,
}

/// OTP application state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpState {
    pub slots: Vec<OtpSlotSummary>,
}

/// Source of device data, clearly distinguishing live hardware from mock fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceSource {
    PhysicalHardware,
    MockFixture,
}

impl fmt::Display for DeviceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PhysicalHardware => f.write_str("Physical Hardware"),
            Self::MockFixture => f.write_str("Simulated Fixture"),
        }
    }
}

/// Complete inspected snapshot of a connected YubiKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YubiKeyDevice {
    pub serial: String,
    pub model: YubiKeyModel,
    pub firmware: Version,
    pub form_factor: String,
    pub source: DeviceSource,
    pub is_fips: bool,
    pub is_pqc_evaluation_hardware: bool,
    pub nfc_supported: bool,
    pub enabled_interfaces: Vec<TransportInterface>,
    pub supported_apps: Vec<YubiKeyApp>,
    pub enabled_apps: Vec<YubiKeyApp>,
    pub openpgp: Option<OpenPgpState>,
    pub piv: Option<PivState>,
    pub fido2: Option<Fido2State>,
    pub oath: Option<OathState>,
    pub otp: Option<OtpState>,
    #[serde(with = "time::serde::rfc3339")]
    pub inspected_at: OffsetDateTime,
}

impl YubiKeyDevice {
    pub fn display_label(&self) -> String {
        format!("{} (#{} - fw {})", self.model, self.serial, self.firmware)
    }

    pub fn all_slots(&self) -> Vec<&SlotKeyMetadata> {
        let mut out = Vec::new();
        if let Some(pgp) = &self.openpgp {
            out.extend(pgp.slots.iter());
        }
        if let Some(piv) = &self.piv {
            out.extend(piv.slots.iter());
        }
        out
    }
}

/// User identity inputs for OpenPGP / certificate workflows (secret-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UserIdentity {
    pub full_name: String,
    pub primary_email: String,
    pub comment: String,
    pub additional_emails: Vec<String>,
    pub expiry: String,
    pub prefer_air_gapped: bool,
    #[serde(default)]
    pub photo_id_path: Option<String>,
}

/// Role of a device in multi-YubiKey provisioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DeviceRole {
    #[default]
    Primary,
    Backup,
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Primary => f.write_str("Primary"),
            Self::Backup => f.write_str("Backup"),
        }
    }
}
