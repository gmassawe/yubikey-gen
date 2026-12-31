use serde::{Deserialize, Serialize};
use std::path::Path;
use ykg_core::{
    CryptoAlgorithm, Result, UserIdentity, YkgError, validate_email, validate_expiry_spec,
    validation::validate_safe_label,
};

/// Recommended maximum byte size for an OpenPGP JPEG Photo ID (GnuPG guideline).
pub const RECOMMENDED_PHOTO_MAX_BYTES: u64 = 16_384;
/// Hard safety limit to prevent loading huge non-ID images.
const HARD_PHOTO_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Validated metadata for an optional OpenPGP JPEG Photo ID (RFC 9580 User Attribute).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPgpPhotoMetadata {
    pub file_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub exceeds_recommended_size: bool,
    pub advisory: String,
}

/// Validates a local JPEG file before referencing it in an OpenPGP `addphoto` plan.
/// OpenPGP Photo IDs attach to the public key (signed by the offline Certify key),
/// not to YubiKey smart card hardware storage.
pub fn validate_openpgp_photo_file(path: &Path) -> Result<OpenPgpPhotoMetadata> {
    let path_str = path
        .to_str()
        .ok_or_else(|| YkgError::Validation("Photo file path must be valid UTF-8.".into()))?;
    if path_str.chars().any(char::is_control) {
        return Err(YkgError::Validation(
            "Photo file path must not contain control characters or line breaks.".into(),
        ));
    }

    let meta = std::fs::metadata(path).map_err(|err| {
        YkgError::Validation(format!("Unable to read photo file '{path_str}': {err}"))
    })?;
    if !meta.is_file() {
        return Err(YkgError::Validation(
            "Selected OpenPGP photo path must be a regular file.".into(),
        ));
    }
    let size_bytes = meta.len();
    if size_bytes < 4 {
        return Err(YkgError::Validation(
            "Selected file is empty or too small to be a valid JPEG image.".into(),
        ));
    }
    if size_bytes > HARD_PHOTO_MAX_BYTES {
        return Err(YkgError::Validation(
            "Photo file exceeds 2 MiB. Resize to a small JPEG (recommended 240x288 px, under 16 KB) before attaching to an OpenPGP key.".into(),
        ));
    }

    use std::io::Read;
    let mut header = [0u8; 3];
    let mut file = std::fs::File::open(path).map_err(|err| {
        YkgError::Validation(format!("Unable to open photo file '{path_str}': {err}"))
    })?;
    file.read_exact(&mut header)
        .map_err(|err| YkgError::Validation(format!("Unable to inspect photo header: {err}")))?;

    if header != [0xFF, 0xD8, 0xFF] {
        return Err(YkgError::Validation(
            "OpenPGP Photo ID requires a JPEG (.jpg or .jpeg) image. Convert PNG/WebP images to JPEG first.".into(),
        ));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("photo.jpg")
        .to_string();
    let exceeds_recommended_size = size_bytes > RECOMMENDED_PHOTO_MAX_BYTES;
    let advisory = if exceeds_recommended_size {
        format!(
            "Valid JPEG ({:.1} KB), but larger than the 16 KB GnuPG guideline. Resize to ~240x288 px and strip EXIF metadata before running 'addphoto'. Photos embedded in an OpenPGP public key are publicly visible once exported.",
            size_bytes as f64 / 1024.0
        )
    } else {
        format!(
            "Valid JPEG ({:.1} KB, within the 16 KB GnuPG guideline). Strip EXIF metadata before running 'addphoto'. Remember that OpenPGP Photo IDs are stored in your public key, not on YubiKey hardware.",
            size_bytes as f64 / 1024.0
        )
    };

    Ok(OpenPgpPhotoMetadata {
        file_name,
        path: path_str.to_string(),
        size_bytes,
        exceeds_recommended_size,
        advisory,
    })
}

/// Step-by-step OpenPGP subkey transfer plan for provisioning 1..=5 YubiKeys from
/// one offline master key (`keytocard` without saving until the final YubiKey).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiKeyTransferPlan {
    pub master_key_id: String,
    pub total_yubikeys: u8,
    pub pre_flight_checklist: Vec<String>,
    pub cards: Vec<MultiKeyTransferCardStep>,
    pub post_transfer_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiKeyTransferCardStep {
    pub card_index: u8,
    pub role_label: String,
    pub is_final_key: bool,
    pub critical_note: String,
    pub commands_script: String,
}

/// Builds a validated multi-YubiKey OpenPGP subkey transfer (`keytocard`) plan for `1..=5` keys.
pub fn build_multi_yubikey_subkey_plan(
    master_key_id: &str,
    key_count: u8,
) -> Result<MultiKeyTransferPlan> {
    if !(1..=5).contains(&key_count) {
        return Err(YkgError::Validation(
            "Total YubiKey count must be between 1 and 5.".into(),
        ));
    }

    let cleaned: String = master_key_id
        .trim()
        .strip_prefix("0x")
        .or_else(|| master_key_id.trim().strip_prefix("0X"))
        .unwrap_or(master_key_id.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();

    if !(8..=40).contains(&cleaned.len()) || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(YkgError::Validation(
            "Enter a valid hexadecimal GPG Key ID or fingerprint (8 to 40 hex characters).".into(),
        ));
    }
    let normalized_id = cleaned.to_ascii_uppercase();

    let pre_flight_checklist = vec![
        "Back up your offline GnuPG home directory, secret master key, and revocation certificate to encrypted offline media BEFORE transferring subkeys.".into(),
        "Set your YubiKey OpenPGP User PIN, Admin PIN, and touch policies on each YubiKey before loading subkeys.".into(),
        if key_count > 1 {
            format!(
                "Have all {key_count} YubiKeys labeled (for example, Primary and Backup #2..#{key_count}) and ready to swap one at a time."
            )
        } else {
            "Insert your target YubiKey and verify 'gpg --card-status' shows the expected serial number.".into()
        },
    ];

    let mut cards = Vec::with_capacity(usize::from(key_count));
    for idx in 1..=key_count {
        let is_final = idx == key_count;
        let role_label = if key_count == 1 {
            "Target YubiKey (1 of 1)".into()
        } else if idx == 1 {
            format!("Primary YubiKey (1 of {key_count})")
        } else {
            format!("Backup YubiKey ({idx} of {key_count})")
        };

        let (critical_note, ending_lines) = if is_final {
            (
                if key_count > 1 {
                    format!(
                        "Final YubiKey (#{idx} of {key_count}): type 'save' to finalize card stubs on this machine."
                    )
                } else {
                    "Type 'save' to replace local secret subkeys with YubiKey smart card stubs."
                        .into()
                },
                "# Final YubiKey - save changes and verify card status:\n\
                 gpg> save\n\
                 gpg --card-status"
                    .to_string(),
            )
        } else {
            let next_idx = idx + 1;
            (
                format!(
                    "DO NOT type 'save' yet! Type 'quit' and answer 'N' so local secret subkeys remain intact for YubiKey #{next_idx}."
                ),
                format!(
                    "# IMPORTANT: DO NOT save yet - quit without saving so subkeys stay available for Key #{next_idx}:\n\
                     gpg> quit\n\
                     # When prompted 'Save changes? (y/N)', enter: N\n\n\
                     # Unplug YubiKey #{idx}, plug in YubiKey #{next_idx}, then clear the cached card stub:\n\
                     gpg-connect-agent \"scd serialno\" \"learn --force\" /bye\n\
                     gpg --card-status"
                ),
            )
        };

        let commands_script = format!(
            "# --- {role_label} ---\n\
             gpg --expert --edit-key {normalized_id}\n\n\
             # Inside the 'gpg>' prompt, inspect subkeys and verify exact [S], [E], [A] numbers:\n\
             gpg> list\n\n\
             # 1) Signing subkey [S] -> Card Slot 1 (Signature key):\n\
             gpg> key 1\n\
             gpg> keytocard\n\
             # Select slot: 1\n\
             gpg> key 1\n\n\
             # 2) Encryption subkey [E] -> Card Slot 2 (Encryption key):\n\
             gpg> key 2\n\
             gpg> keytocard\n\
             # Select slot: 2\n\
             gpg> key 2\n\n\
             # 3) Authentication subkey [A] -> Card Slot 3 (Authentication key):\n\
             gpg> key 3\n\
             gpg> keytocard\n\
             # Select slot: 3\n\
             gpg> key 3\n\n\
             {ending_lines}"
        );

        cards.push(MultiKeyTransferCardStep {
            card_index: idx,
            role_label,
            is_final_key: is_final,
            critical_note,
            commands_script,
        });
    }

    let post_transfer_notes = vec![
        "When swapping between your Primary and Backup YubiKey on an online workstation, run: gpg-connect-agent \"scd serialno\" \"learn --force\" /bye".into(),
        "Hardware-generated FIDO2 passkeys and OpenSSH '-sk' keys are unique per YubiKey: register every backup YubiKey separately with each online service and SSH host.".into(),
        "Store your encrypted offline master key backup and revocation certificate in separate secure physical locations.".into(),
    ];

    Ok(MultiKeyTransferPlan {
        master_key_id: normalized_id,
        total_yubikeys: key_count,
        pre_flight_checklist,
        cards,
        post_transfer_notes,
    })
}

/// Validated, shell-safe OpenPGP air-gapped generation plan replacing the broken
/// batch template from the original Go CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPgpProvisioningCommands {
    pub identity_uid: String,
    pub certify_algorithm: String,
    pub sign_algorithm: String,
    pub encrypt_algorithm: String,
    pub auth_algorithm: String,
    pub subkey_expiry: String,
    pub gpg_conf_hardened: String,
    pub steps: Vec<OpenPgpCommandStep>,
    pub revocation_filename: String,
    pub public_key_filename: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPgpCommandStep {
    pub title: String,
    pub rationale: String,
    pub argv_preview: Vec<String>,
    pub requires_offline_certify_env: bool,
}

/// Maps a YubiKey Gen `CryptoAlgorithm` to a valid GnuPG `--quick-generate-key` / `--quick-add-key` specifier.
fn gpg_algo_token(alg: CryptoAlgorithm, for_encryption: bool) -> Result<&'static str> {
    match alg {
        CryptoAlgorithm::Rsa2048 => Ok("rsa2048"),
        CryptoAlgorithm::Rsa3072 => Ok("rsa3072"),
        CryptoAlgorithm::Rsa4096 => Ok("rsa4096"),
        CryptoAlgorithm::Ed25519 => {
            if for_encryption {
                Ok("cv25519")
            } else {
                Ok("ed25519")
            }
        }
        CryptoAlgorithm::X25519 => Ok("cv25519"),
        CryptoAlgorithm::NistP256 => Ok("nistp256"),
        CryptoAlgorithm::NistP384 => Ok("nistp384"),
        CryptoAlgorithm::NistP521 => Ok("nistp521"),
        other => Err(YkgError::Validation(format!(
            "{other} is not supported for standard GnuPG OpenPGP smart card key generation."
        ))),
    }
}

/// Builds a verified, multi-step OpenPGP provisioning plan modeled on `YubiKey-Guide` best practices.
pub fn build_openpgp_commands(
    identity: &UserIdentity,
    certify_alg: CryptoAlgorithm,
    subkey_alg: CryptoAlgorithm,
) -> Result<OpenPgpProvisioningCommands> {
    validate_safe_label(&identity.full_name, "Full Name", 120)?;
    validate_email(&identity.primary_email)?;
    if !identity.comment.trim().is_empty() {
        validate_safe_label(&identity.comment, "Comment", 80)?;
    }
    for extra in &identity.additional_emails {
        validate_email(extra)?;
    }
    let expiry = if identity.expiry.trim().is_empty() {
        "2y".to_string()
    } else {
        validate_expiry_spec(&identity.expiry)?;
        identity.expiry.trim().to_string()
    };

    let cert_tok = gpg_algo_token(certify_alg, false)?;
    let sign_tok = gpg_algo_token(subkey_alg, false)?;
    let enc_tok = gpg_algo_token(subkey_alg, true)?;
    let auth_tok = gpg_algo_token(subkey_alg, false)?;

    let uid = if identity.comment.trim().is_empty() {
        format!(
            "{} <{}>",
            identity.full_name.trim(),
            identity.primary_email.trim()
        )
    } else {
        format!(
            "{} ({}) <{}>",
            identity.full_name.trim(),
            identity.comment.trim(),
            identity.primary_email.trim()
        )
    };

    let mut steps = vec![
        OpenPgpCommandStep {
            title: "Generate Offline Certify-Only Master Key".into(),
            rationale: "Keeps the root Certify key offline with no expiration so subkeys can be rotated or revoked later.".into(),
            argv_preview: vec![
                "gpg".into(),
                "--batch".into(),
                "--passphrase-fd".into(),
                "0".into(),
                "--quick-generate-key".into(),
                uid.clone(),
                cert_tok.into(),
                "cert".into(),
                "never".into(),
            ],
            requires_offline_certify_env: true,
        },
        OpenPgpCommandStep {
            title: "Add Signing Subkey [S]".into(),
            rationale: "Used for Git commit signing, email signatures, and file verification on the YubiKey.".into(),
            argv_preview: vec![
                "gpg".into(),
                "--batch".into(),
                "--pinentry-mode".into(),
                "loopback".into(),
                "--passphrase-fd".into(),
                "0".into(),
                "--quick-add-key".into(),
                "<MASTER_FINGERPRINT>".into(),
                sign_tok.into(),
                "sign".into(),
                expiry.clone(),
            ],
            requires_offline_certify_env: true,
        },
        OpenPgpCommandStep {
            title: "Add Encryption Subkey [E]".into(),
            rationale: "Used for decrypting emails and files using the YubiKey.".into(),
            argv_preview: vec![
                "gpg".into(),
                "--batch".into(),
                "--pinentry-mode".into(),
                "loopback".into(),
                "--passphrase-fd".into(),
                "0".into(),
                "--quick-add-key".into(),
                "<MASTER_FINGERPRINT>".into(),
                enc_tok.into(),
                "encrypt".into(),
                expiry.clone(),
            ],
            requires_offline_certify_env: true,
        },
        OpenPgpCommandStep {
            title: "Add Authentication Subkey [A]".into(),
            rationale: "Used for SSH authentication through gpg-agent.".into(),
            argv_preview: vec![
                "gpg".into(),
                "--batch".into(),
                "--pinentry-mode".into(),
                "loopback".into(),
                "--passphrase-fd".into(),
                "0".into(),
                "--quick-add-key".into(),
                "<MASTER_FINGERPRINT>".into(),
                auth_tok.into(),
                "auth".into(),
                expiry.clone(),
            ],
            requires_offline_certify_env: true,
        },
    ];

    for extra_email in &identity.additional_emails {
        let extra_uid = format!("{} <{}>", identity.full_name.trim(), extra_email.trim());
        steps.push(OpenPgpCommandStep {
            title: format!("Add Additional User ID ({})", extra_email.trim()),
            rationale: "Associates an additional email address with the same primary identity."
                .into(),
            argv_preview: vec![
                "gpg".into(),
                "--batch".into(),
                "--pinentry-mode".into(),
                "loopback".into(),
                "--passphrase-fd".into(),
                "0".into(),
                "--quick-add-uid".into(),
                "<MASTER_FINGERPRINT>".into(),
                extra_uid,
            ],
            requires_offline_certify_env: true,
        });
    }

    let safe_email_slug: String = identity
        .primary_email
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let revocation_filename = format!("revoke-{safe_email_slug}.asc");
    let public_key_filename = format!("public-{safe_email_slug}.asc");

    steps.push(OpenPgpCommandStep {
        title: "Generate Revocation Certificate".into(),
        rationale:
            "Allows permanently invalidating the identity if the master key is lost or compromised."
                .into(),
        argv_preview: vec![
            "gpg".into(),
            "--output".into(),
            revocation_filename.clone(),
            "--gen-revoke".into(),
            "<MASTER_FINGERPRINT>".into(),
        ],
        requires_offline_certify_env: true,
    });

    if let Some(photo_raw) = identity
        .photo_id_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if photo_raw.chars().any(char::is_control) {
            return Err(YkgError::Validation(
                "Photo ID path must not contain control characters.".into(),
            ));
        }
        steps.push(OpenPgpCommandStep {
            title: "Attach Optional OpenPGP Photo ID (addphoto)".into(),
            rationale: format!(
                "Embeds JPEG '{photo_raw}' into your public OpenPGP key (not YubiKey hardware). Strip EXIF metadata and keep size <= 16 KB (~240x288 px). Inside 'gpg>', run 'addphoto', enter the JPEG path, confirm, and run 'save'."
            ),
            argv_preview: vec![
                "gpg".into(),
                "--edit-key".into(),
                "<MASTER_FINGERPRINT>".into(),
                "addphoto".into(),
            ],
            requires_offline_certify_env: true,
        });
    }

    steps.push(OpenPgpCommandStep {
        title: "Export Public Key".into(),
        rationale: "Public key metadata is required on online workstations so GnuPG recognizes the YubiKey subkeys.".into(),
        argv_preview: vec![
            "gpg".into(),
            "--armor".into(),
            "--output".into(),
            public_key_filename.clone(),
            "--export".into(),
            "<MASTER_FINGERPRINT>".into(),
        ],
        requires_offline_certify_env: true,
    });

    let gpg_conf_hardened = [
        "personal-cipher-preferences AES256 AES192 AES",
        "personal-digest-preferences SHA512 SHA384 SHA256",
        "personal-compress-preferences ZLIB BZIP2 ZIP Uncompressed",
        "default-preference-list SHA512 SHA384 SHA256 AES256 AES192 AES ZLIB BZIP2 ZIP Uncompressed",
        "cert-digest-algo SHA512",
        "s2k-digest-algo SHA512",
        "s2k-cipher-algo AES256",
        "charset utf-8",
        "no-comments",
        "no-emit-version",
        "no-greeting",
        "keyid-format 0xlong",
        "with-fingerprint",
        "require-cross-certification",
        "require-secmem",
        "no-symkey-cache",
        "use-agent",
    ]
    .join("\n");

    Ok(OpenPgpProvisioningCommands {
        identity_uid: uid,
        certify_algorithm: cert_tok.into(),
        sign_algorithm: sign_tok.into(),
        encrypt_algorithm: enc_tok.into(),
        auth_algorithm: auth_tok.into(),
        subkey_expiry: expiry,
        gpg_conf_hardened,
        steps,
        revocation_filename,
        public_key_filename,
    })
}

/// Validated FIDO2 hardware-backed SSH key plan (`ed25519-sk` / `ecdsa-sk`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyPlan {
    pub key_type: String,
    pub application_label: String,
    pub resident: bool,
    pub require_fido_pin_uv: bool,
    pub output_path: String,
    pub argv: Vec<String>,
    pub accurate_option_notes: Vec<String>,
}

/// Builds an accurate OpenSSH 8.2+ FIDO2 key generation plan (fixing the original Go tool's
/// inaccurate description of `-O verify-required`).
pub fn build_ssh_fido_plan(
    key_name: &str,
    algorithm: CryptoAlgorithm,
    resident: bool,
    require_fido_pin_uv: bool,
) -> Result<SshKeyPlan> {
    validate_safe_label(key_name, "SSH Key Name", 64)?;
    let slug: String = key_name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if slug.is_empty() {
        return Err(YkgError::Validation(
            "SSH key name must contain alphanumeric characters.".into(),
        ));
    }

    let (key_type, extra_alg_note) = match algorithm {
        CryptoAlgorithm::NistP384 => (
            "ecdsa-sk",
            Some(
                "NIST P-384 FIDO2 SSH (sk-ecdsa-sha2-nistp384@openssh.com) requires OpenSSH Dec 2026+ and a FIDO2 key supporting ES384 (standard YubiKey 5 FIDO2 supports P-256/Ed25519 only; verify hardware support or use PIV/OpenPGP P-384).",
            ),
        ),
        CryptoAlgorithm::Ed25519 => (
            "ed25519-sk",
            Some(
                "Legacy compatibility warning: NIST December 2026 timelines deprecate Ed25519 now and disallow it for new keys after December 31, 2027. Standard YubiKey 5 FIDO2 still uses ed25519-sk or P-256 ecdsa-sk until P-384/ML-DSA hardware is adopted.",
            ),
        ),
        CryptoAlgorithm::NistP256 => (
            "ecdsa-sk",
            Some(
                "Legacy compatibility warning: NIST December 2026 timelines deprecate NIST P-256 now and disallow it for new keys after December 31, 2027. Retained here for current YubiKey 5 FIDO2 and older OpenSSH compatibility.",
            ),
        ),
        other => {
            return Err(YkgError::Validation(format!(
                "OpenSSH FIDO2 keys support NIST P-384 (ecdsa-sk on ES384 hardware), Ed25519 (ed25519-sk), or NIST P-256 (ecdsa-sk), not {other}."
            )));
        }
    };

    let app_label = format!("ssh:{slug}");
    let output_path = format!("~/.ssh/id_{}_{slug}", key_type.replace('-', "_"));

    let mut argv = vec!["ssh-keygen".into(), "-t".into(), key_type.into()];
    if algorithm == CryptoAlgorithm::NistP384 {
        argv.push("-b".into());
        argv.push("384".into());
    }
    if resident {
        argv.push("-O".into());
        argv.push("resident".into());
    }
    argv.push("-O".into());
    argv.push(format!("application={app_label}"));
    if require_fido_pin_uv {
        argv.push("-O".into());
        argv.push("verify-required".into());
    }
    argv.push("-f".into());
    argv.push(output_path.clone());

    let mut accurate_option_notes = vec![
        "Physical touch is required by default on every authentication (unless -O no-touch-required is explicitly set).".into(),
        "-O verify-required enforces FIDO2 User Verification (PIN or biometric) in addition to touch on every use.".into(),
        "-O resident stores the discoverable credential on the YubiKey so you can recover the key handle on another computer with 'ssh-keygen -K'.".into(),
        "Each backup YubiKey generates its own distinct key pair; add every backup .pub key to remote authorized_keys or GitHub/GitLab.".into(),
    ];
    if let Some(note) = extra_alg_note {
        accurate_option_notes.insert(0, note.into());
    }

    Ok(SshKeyPlan {
        key_type: key_type.into(),
        application_label: app_label,
        resident,
        require_fido_pin_uv,
        output_path,
        argv,
        accurate_option_notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_openpgp_ed25519_plan() {
        let id = UserIdentity {
            full_name: "Jane Doe".into(),
            primary_email: "jane@example.com".into(),
            comment: "Work".into(),
            additional_emails: vec!["jane.dev@example.org".into()],
            expiry: "2y".into(),
            prefer_air_gapped: true,
            photo_id_path: Some("/tmp/jane-id.jpg".into()),
        };
        let plan = build_openpgp_commands(&id, CryptoAlgorithm::Ed25519, CryptoAlgorithm::Ed25519);
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.certify_algorithm, "ed25519");
            assert_eq!(p.encrypt_algorithm, "cv25519");
            assert_eq!(p.steps.len(), 8);
            assert!(p.steps.iter().any(|s| s.title.contains("Photo ID")));
            assert_eq!(p.identity_uid, "Jane Doe (Work) <jane@example.com>");
        }
    }

    #[test]
    fn builds_multi_yubikey_subkey_transfer_plan_for_three_keys() {
        let plan = build_multi_yubikey_subkey_plan("0xA1B2 C3D4 E5F6 0718", 3);
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.master_key_id, "A1B2C3D4E5F60718");
            assert_eq!(p.cards.len(), 3);
            assert!(!p.cards[0].is_final_key);
            assert!(p.cards[0].commands_script.contains("gpg> quit"));
            assert!(!p.cards[1].is_final_key);
            assert!(p.cards[1].commands_script.contains("learn --force"));
            assert!(p.cards[2].is_final_key);
            assert!(p.cards[2].commands_script.contains("gpg> save"));
        }

        assert!(build_multi_yubikey_subkey_plan("not-hex!!", 2).is_err());
        assert!(build_multi_yubikey_subkey_plan("A1B2C3D4E5F60718", 0).is_err());
        assert!(build_multi_yubikey_subkey_plan("A1B2C3D4E5F60718", 6).is_err());
    }

    #[test]
    fn validates_jpeg_photo_and_rejects_non_jpeg() {
        let dir = std::env::temp_dir().join("ykg_photo_test");
        let _ = std::fs::create_dir_all(&dir);

        let jpg_path = dir.join("avatar.jpg");
        let _ = std::fs::write(&jpg_path, [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]);
        let ok = validate_openpgp_photo_file(&jpg_path);
        assert!(ok.is_ok());
        if let Ok(meta) = ok {
            assert!(!meta.exceeds_recommended_size);
            assert_eq!(meta.file_name, "avatar.jpg");
        }

        let png_path = dir.join("not_a_jpeg.png");
        let _ = std::fs::write(&png_path, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A]);
        assert!(validate_openpgp_photo_file(&png_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_accurate_ssh_fido_plan() {
        let plan = build_ssh_fido_plan("work-laptop", CryptoAlgorithm::Ed25519, true, true);
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.key_type, "ed25519-sk");
            assert!(p.argv.contains(&"verify-required".to_string()));
            assert!(p.argv.contains(&"resident".to_string()));
        }
    }
}
