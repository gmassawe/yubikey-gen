use crate::error::{Result, YkgError};
use regex::Regex;
use std::sync::OnceLock;

/// Validates an email address format for OpenPGP / certificate identity fields.
pub fn validate_email(email: &str) -> Result<()> {
    static EMAIL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let trimmed = email.trim();
    if trimmed.is_empty() {
        return Err(YkgError::Validation(
            "Email address cannot be empty.".into(),
        ));
    }
    if trimmed.len() > 254 {
        return Err(YkgError::Validation(
            "Email address exceeds maximum length of 254 characters.".into(),
        ));
    }
    let re = EMAIL_RE
        .get_or_init(|| Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$").ok());
    match re {
        Some(r) if r.is_match(trimmed) => Ok(()),
        _ => Err(YkgError::Validation(format!(
            "'{trimmed}' is not a valid email address."
        ))),
    }
}

/// Validates a GPG / key expiration string (`0`, `never`, `<N>d`, `<N>w`, `<N>m`, `<N>y`, or `YYYY-MM-DD`).
pub fn validate_expiry_spec(spec: &str) -> Result<()> {
    static EXPIRY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let trimmed = spec.trim();
    if trimmed == "0" || trimmed.eq_ignore_ascii_case("never") {
        return Ok(());
    }
    let re = EXPIRY_RE
        .get_or_init(|| Regex::new(r"^([1-9][0-9]{0,2}[dwmy]|[0-9]{4}-[0-9]{2}-[0-9]{2})$").ok());
    match re {
        Some(r) if r.is_match(trimmed) => Ok(()),
        _ => Err(YkgError::Validation(format!(
            "Invalid expiry '{trimmed}'. Use '0', 'never', '1y', '2y', '90d', or 'YYYY-MM-DD'."
        ))),
    }
}

/// Validates PIN lengths against hardware specification bounds (without ever logging the PIN value).
pub fn validate_pin_policy_length(
    label: &str,
    length: usize,
    min: usize,
    max: usize,
) -> Result<()> {
    if length < min {
        return Err(YkgError::Validation(format!(
            "{label} must be at least {min} characters long."
        )));
    }
    if length > max {
        return Err(YkgError::Validation(format!(
            "{label} must be at most {max} characters long."
        )));
    }
    Ok(())
}

/// Rejects control characters or shell-breaking newlines in user-supplied labels and names.
pub fn validate_safe_label(label: &str, field: &str, max_len: usize) -> Result<()> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err(YkgError::Validation(format!("{field} cannot be empty.")));
    }
    if trimmed.len() > max_len {
        return Err(YkgError::Validation(format!(
            "{field} exceeds maximum length of {max_len} characters."
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(YkgError::Validation(format!(
            "{field} contains forbidden control characters."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_emails_and_rejects_malformed() {
        assert!(validate_email("alice@example.com").is_ok());
        assert!(validate_email("alice+dev@sub.example.org").is_ok());
        assert!(validate_email("not-an-email").is_err());
        assert!(validate_email("").is_err());
    }

    #[test]
    fn validates_expiry_specs() {
        assert!(validate_expiry_spec("0").is_ok());
        assert!(validate_expiry_spec("never").is_ok());
        assert!(validate_expiry_spec("2y").is_ok());
        assert!(validate_expiry_spec("2028-08-01").is_ok());
        assert!(validate_expiry_spec("forever; rm -rf /").is_err());
    }

    #[test]
    fn rejects_control_characters_in_labels() {
        assert!(validate_safe_label("Alice Smith", "Full Name", 128).is_ok());
        assert!(validate_safe_label("Alice\nName-Email: evil@x.com", "Full Name", 128).is_err());
    }
}
