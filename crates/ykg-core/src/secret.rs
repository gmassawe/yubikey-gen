use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Zero-on-drop wrapper for sensitive textual credentials (PINs, PUKs, passphrases, management keys).
///
/// Intentionally does NOT implement `Serialize` so credentials cannot accidentally leak
/// into JSON/TOML configuration profiles, reports, or diagnostic exports.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText {
    inner: Zeroizing<String>,
}

impl SecretText {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(value.into()),
        }
    }

    pub fn expose_secret(&self) -> &str {
        self.inner.as_str()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([REDACTED])")
    }
}

impl fmt::Display for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

/// Zero-on-drop wrapper for sensitive binary material (raw keys, seeds, APDU payloads).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes {
    inner: Zeroizing<Vec<u8>>,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
    }

    pub fn expose_secret(&self) -> &[u8] {
        self.inner.as_slice()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.inner.len())
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_text_never_leaks_in_debug_or_display() {
        let pin = SecretText::new("84729103");
        assert_eq!(format!("{pin:?}"), "SecretText([REDACTED])");
        assert_eq!(format!("{pin}"), "[REDACTED]");
        assert!(!format!("{pin:?}").contains("84729103"));
        assert_eq!(pin.expose_secret(), "84729103");
    }

    #[test]
    fn secret_bytes_never_leaks_in_debug_or_display() {
        let key = SecretBytes::new(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(format!("{key:?}"), "SecretBytes([REDACTED; 4 bytes])");
        assert_eq!(format!("{key}"), "[REDACTED]");
    }
}
