//! Core domain models, structured errors, secret zeroization, and redaction utilities
//! shared across all YubiKey Gen crates.

pub mod domain;
pub mod error;
pub mod paths;
pub mod redaction;
pub mod secret;
pub mod settings_store;
pub mod validation;

pub use domain::*;
pub use error::{ErrorCategory, Result, YkgError};
pub use paths::{
    APP_DIR_SLUG, APP_IDENTIFIER, AppPaths, ensure_private_dir, is_verified_app_owned_path,
};
pub use redaction::{redact_sensitive_text, sanitize_serial};
pub use secret::{SecretBytes, SecretText};
pub use settings_store::{
    AppPreferences, default_config_dir, default_settings_path, load_preferences_from_path,
    save_preferences_to_path,
};
pub use validation::{validate_email, validate_expiry_spec, validate_pin_policy_length};
