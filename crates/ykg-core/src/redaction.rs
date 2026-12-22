use regex::Regex;
use std::sync::OnceLock;

/// Optionally redacts a YubiKey serial number while preserving the last 4 digits for correlation.
pub fn sanitize_serial(serial: &str, redact: bool) -> String {
    if !redact {
        return serial.to_string();
    }
    let len = serial.len();
    if len <= 4 {
        return "****".to_string();
    }
    let suffix = &serial[len - 4..];
    format!("****{suffix}")
}

/// Defense-in-depth redaction pass over log or diagnostic text to scrub common secret patterns.
pub fn redact_sensitive_text(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        let raw = [
            r"(?i)(pin|puk|admin[_-]?pin|passphrase|password|mgmt[_-]?key|management[_-]?key|secret|seed|otp[_-]?key)\s*[:=]\s*[^\s,;]+",
            r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            r"\b[0-9A-Fa-f]{48}\b",
        ];
        raw.iter().filter_map(|p| Regex::new(p).ok()).collect()
    });

    let mut sanitized = input.to_string();
    for (idx, re) in patterns.iter().enumerate() {
        if idx == 0 {
            sanitized = re.replace_all(&sanitized, "$1=[REDACTED]").into_owned();
        } else {
            sanitized = re
                .replace_all(&sanitized, "[REDACTED-SENSITIVE-MATERIAL]")
                .into_owned();
        }
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pins_management_keys_and_private_blocks() {
        let raw = "pin=123456 admin_pin: 87654321 mgmt_key=010203040506070801020304050607080102030405060708";
        let clean = redact_sensitive_text(raw);
        assert!(!clean.contains("123456"));
        assert!(!clean.contains("87654321"));
        assert!(!clean.contains("01020304"));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_pgp_private_key_block() {
        let raw = "header\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc123\n-----END PGP PRIVATE KEY BLOCK-----\nfooter";
        let clean = redact_sensitive_text(raw);
        assert!(!clean.contains("abc123"));
        assert!(clean.contains("[REDACTED-SENSITIVE-MATERIAL]"));
    }

    #[test]
    fn sanitize_serial_preserves_last_four_when_redacted() {
        assert_eq!(sanitize_serial("14829011", true), "****9011");
        assert_eq!(sanitize_serial("14829011", false), "14829011");
        assert_eq!(sanitize_serial("123", true), "****");
    }
}
