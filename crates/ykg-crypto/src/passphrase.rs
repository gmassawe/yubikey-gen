use rand::RngExt;
use ykg_core::{Result, SecretText, YkgError};

/// Unambiguous uppercase alphanumeric alphabet modeled after YubiKey-Guide
/// (excludes I, O, U, S, 0, 1, 2, 5 to reduce handwritten transcription mistakes).
const TRANSCRIPTION_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRTVWXYZ346789";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseSpec {
    pub total_chars: usize,
    pub group_size: usize,
    pub delimiter: char,
}

impl Default for PassphraseSpec {
    fn default() -> Self {
        Self {
            total_chars: 24,
            group_size: 4,
            delimiter: '-',
        }
    }
}

/// Generates a CSPRNG passphrase wrapped in `SecretText` (zeroized on drop).
pub fn generate_transcription_passphrase(spec: PassphraseSpec) -> Result<SecretText> {
    if spec.total_chars < 16 || spec.total_chars > 96 {
        return Err(YkgError::Validation(
            "Passphrase length must be between 16 and 96 characters.".into(),
        ));
    }
    if spec.group_size == 0 || spec.group_size > spec.total_chars {
        return Err(YkgError::Validation(
            "Passphrase group size must be between 1 and total_chars.".into(),
        ));
    }

    let mut rng = rand::rng();
    let mut raw = String::with_capacity(spec.total_chars + (spec.total_chars / spec.group_size));
    for i in 0..spec.total_chars {
        if i > 0 && i % spec.group_size == 0 {
            raw.push(spec.delimiter);
        }
        let idx = rng.random_range(0..TRANSCRIPTION_ALPHABET.len());
        raw.push(char::from(TRANSCRIPTION_ALPHABET[idx]));
    }
    Ok(SecretText::new(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_grouped_unambiguous_passphrase() {
        let pass = generate_transcription_passphrase(PassphraseSpec::default());
        assert!(pass.is_ok());
        if let Ok(secret) = pass {
            let text = secret.expose_secret();
            // 24 chars + 5 hyphens = 29
            assert_eq!(text.len(), 29);
            assert_eq!(text.split('-').count(), 6);
            assert!(!text.contains('O'));
            assert!(!text.contains('I'));
            assert!(!text.contains('0'));
        }
    }
}
