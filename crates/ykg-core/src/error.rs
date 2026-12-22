use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Broad category for user-facing and diagnostic error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCategory {
    DeviceNotFound,
    DeviceDisconnected,
    UnsupportedCapability,
    AuthenticationFailed,
    PinRetriesExhausted,
    ValidationError,
    PolicyViolation,
    ExternalToolUnavailable,
    ExternalToolFailed,
    UserCancelled,
    ConfigurationError,
    SecurityError,
    IoError,
}

/// Structured error type separating actionable user guidance from internal diagnostics.
#[derive(Debug, Error)]
pub enum YkgError {
    #[error("No YubiKey detected: {0}")]
    DeviceNotFound(String),

    #[error("Target YubiKey {serial} was disconnected during operation: {context}")]
    DeviceDisconnected { serial: String, context: String },

    #[error("Unsupported hardware capability on {device}: {detail}")]
    UnsupportedCapability { device: String, detail: String },

    #[error("Authentication failed (remaining retries: {remaining_retries:?}): {detail}")]
    AuthenticationFailed {
        remaining_retries: Option<u8>,
        detail: String,
    },

    #[error("PIN or PUK retry counter is exhausted; application reset is required: {0}")]
    PinRetriesExhausted(String),

    #[error("Invalid input: {0}")]
    Validation(String),

    #[error("Cryptographic policy violation: {0}")]
    PolicyViolation(String),

    #[error("Required external tool '{tool}' is not available: {hint}")]
    ExternalToolUnavailable { tool: String, hint: String },

    #[error("External tool '{tool}' exited with error: {detail}")]
    ExternalToolFailed { tool: String, detail: String },

    #[error("Operation cancelled by user: {0}")]
    UserCancelled(String),

    #[error("Configuration error: {0}")]
    Configuration(String),

    #[error("Security verification failed: {0}")]
    Security(String),

    #[error("I/O error: {0}")]
    Io(String),
}

impl YkgError {
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::DeviceNotFound(_) => ErrorCategory::DeviceNotFound,
            Self::DeviceDisconnected { .. } => ErrorCategory::DeviceDisconnected,
            Self::UnsupportedCapability { .. } => ErrorCategory::UnsupportedCapability,
            Self::AuthenticationFailed { .. } => ErrorCategory::AuthenticationFailed,
            Self::PinRetriesExhausted(_) => ErrorCategory::PinRetriesExhausted,
            Self::Validation(_) => ErrorCategory::ValidationError,
            Self::PolicyViolation(_) => ErrorCategory::PolicyViolation,
            Self::ExternalToolUnavailable { .. } => ErrorCategory::ExternalToolUnavailable,
            Self::ExternalToolFailed { .. } => ErrorCategory::ExternalToolFailed,
            Self::UserCancelled(_) => ErrorCategory::UserCancelled,
            Self::Configuration(_) => ErrorCategory::ConfigurationError,
            Self::Security(_) => ErrorCategory::SecurityError,
            Self::Io(_) => ErrorCategory::IoError,
        }
    }

    /// Plain-language actionable guidance for display in the desktop UI.
    pub fn user_guidance(&self) -> String {
        match self {
            Self::DeviceNotFound(_) => {
                "Connect a YubiKey via USB (or NFC reader) and click Refresh. On Linux, confirm the pcscd service is running and udev rules are installed.".to_string()
            }
            Self::DeviceDisconnected { serial, .. } => {
                format!(
                    "YubiKey {serial} was removed before the operation finished. Do not retry blindly; reconnect the device and run Inspect to verify its current state."
                )
            }
            Self::UnsupportedCapability { detail, .. } => {
                format!(
                    "This YubiKey model or firmware does not support the requested operation ({detail}). Select a supported algorithm or compatible device."
                )
            }
            Self::AuthenticationFailed {
                remaining_retries, ..
            } => {
                let retries_note = match remaining_retries {
                    Some(1) => " CRITICAL: Only 1 retry remains before lockout.",
                    Some(n) => &format!(" Remaining retries: {n}."),
                    None => "",
                };
                format!(
                    "PIN or credential verification failed. YubiKey Gen will not automatically retry.{retries_note} Verify your credential before trying again."
                )
            }
            Self::PinRetriesExhausted(_) => {
                "The retry counter has reached zero. Use the PUK or Reset Code if available, or perform an explicitly confirmed application reset (which erases stored keys).".to_string()
            }
            Self::Validation(msg) => format!("Check the entered value: {msg}"),
            Self::PolicyViolation(msg) => {
                format!("The requested setting violates the active cryptographic policy: {msg}")
            }
            Self::ExternalToolUnavailable { tool, hint } => {
                format!("Install or configure '{tool}' to use this workflow. {hint}")
            }
            Self::ExternalToolFailed { tool, .. } => {
                format!("'{tool}' reported an error. Inspect the sanitized Activity Log for details.")
            }
            Self::UserCancelled(_) => "No changes were applied to the hardware.".to_string(),
            Self::Configuration(msg) => format!("Review your profile or settings file: {msg}"),
            Self::Security(msg) => format!("Security check halted the operation: {msg}"),
            Self::Io(msg) => format!("Filesystem operation failed: {msg}"),
        }
    }
}

pub type Result<T> = std::result::Result<T, YkgError>;
