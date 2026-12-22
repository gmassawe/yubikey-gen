use semver::Version;
use serde::{Deserialize, Serialize};
use ykg_core::{CryptoAlgorithm, TouchPolicy, YubiKeyApp, YubiKeyDevice, YubiKeyModel};

/// Detailed capabilities for one on-device application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCapability {
    pub app: YubiKeyApp,
    pub supported: bool,
    pub enabled: bool,
    pub supported_algorithms: Vec<CryptoAlgorithm>,
    pub supported_touch_policies: Vec<TouchPolicy>,
    pub notes: Vec<String>,
}

/// Complete resolved hardware capabilities for a YubiKey model + firmware pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCapabilities {
    pub serial: String,
    pub model: YubiKeyModel,
    pub firmware: Version,
    pub apps: Vec<AppCapability>,
    pub openpgp_kdf_supported: bool,
    pub piv_aes_mgmt_key_supported: bool,
    pub fido2_ctap_version: Option<String>,
    pub fido2_max_resident_credentials: u16,
    pub native_pqc_supported: bool,
    pub pqc_is_evaluation_beta: bool,
    pub limitations: Vec<String>,
}

impl DeviceCapabilities {
    pub fn app(&self, target: YubiKeyApp) -> Option<&AppCapability> {
        self.apps.iter().find(|a| a.app == target)
    }

    pub fn supports_app(&self, target: YubiKeyApp) -> bool {
        self.app(target).is_some_and(|a| a.supported)
    }

    pub fn supports_algorithm(&self, app: YubiKeyApp, alg: CryptoAlgorithm) -> bool {
        self.app(app)
            .is_some_and(|a| a.supported && a.supported_algorithms.contains(&alg))
    }
}

/// Centralized hardware capability engine derived from authoritative Yubico firmware specs.
pub fn resolve_capabilities(device: &YubiKeyDevice) -> DeviceCapabilities {
    let fw = &device.firmware;
    let is_fido_only = matches!(
        device.model,
        YubiKeyModel::SecurityKeyNfc | YubiKeyModel::YubiKeyBio
    );
    let is_5_series = matches!(
        device.model,
        YubiKeyModel::YubiKey5Nfc
            | YubiKeyModel::YubiKey5CNfc
            | YubiKeyModel::YubiKey5Nano
            | YubiKeyModel::YubiKey5CNano
            | YubiKeyModel::YubiKey5Ci
            | YubiKeyModel::YubiKey5Fips
    );
    let is_pqc_beta =
        device.is_pqc_evaluation_hardware || device.model == YubiKeyModel::YubiKeyPqcBeta;

    let mut limitations = Vec::new();
    if is_fido_only {
        limitations.push(format!(
            "{} is a FIDO-only authenticator; OpenPGP, PIV, OATH, and Yubico OTP are not present on this hardware.",
            device.model
        ));
    }
    if is_5_series && *fw < Version::new(5, 2, 3) {
        limitations.push(
            "Firmware below 5.2.3 does not support Ed25519/X25519 in OpenPGP; use RSA-2048/4096 or NIST ECC.".into(),
        );
    }
    if is_5_series && *fw < Version::new(5, 7, 0) {
        limitations.push(
            "Firmware below 5.7.0 does not support PIV RSA-3072/4096 or CTAP 2.1 expanded 100-passkey storage, and is subject to YSA-2024-03.".into(),
        );
    }
    if is_5_series && *fw < Version::new(5, 7, 4) {
        limitations
            .push("PIV Ed25519 and X25519 keys require YubiKey 5 firmware 5.7.4 or newer.".into());
    }
    if !is_pqc_beta {
        limitations.push(
            "Firmware is locked at manufacture; this device executes classical cryptography only and cannot be firmware-upgraded to native ML-KEM or ML-DSA.".into(),
        );
    } else {
        limitations.push(
            "Evaluation beta PQC hardware: verify relying-party and verifier compatibility before production deployment.".into(),
        );
    }

    // OpenPGP capability
    let openpgp_supported = !is_fido_only && device.supported_apps.contains(&YubiKeyApp::OpenPgp);
    let mut openpgp_algs = Vec::new();
    if openpgp_supported {
        openpgp_algs.extend([
            CryptoAlgorithm::Rsa2048,
            CryptoAlgorithm::Rsa3072,
            CryptoAlgorithm::Rsa4096,
        ]);
        if *fw >= Version::new(5, 2, 3) || is_pqc_beta {
            openpgp_algs.extend([
                CryptoAlgorithm::Ed25519,
                CryptoAlgorithm::X25519,
                CryptoAlgorithm::NistP256,
                CryptoAlgorithm::NistP384,
                CryptoAlgorithm::NistP521,
                CryptoAlgorithm::BrainpoolP256r1,
                CryptoAlgorithm::BrainpoolP384r1,
            ]);
        }
    }
    let openpgp_touch = if openpgp_supported {
        if *fw >= Version::new(5, 2, 3) || is_pqc_beta {
            vec![
                TouchPolicy::Off,
                TouchPolicy::On,
                TouchPolicy::Fixed,
                TouchPolicy::Cached,
                TouchPolicy::CachedFixed,
            ]
        } else {
            vec![TouchPolicy::Off, TouchPolicy::On, TouchPolicy::Fixed]
        }
    } else {
        vec![TouchPolicy::NotSupported]
    };

    // PIV capability
    let piv_supported = !is_fido_only && device.supported_apps.contains(&YubiKeyApp::Piv);
    let mut piv_algs = Vec::new();
    if piv_supported {
        piv_algs.extend([
            CryptoAlgorithm::Rsa2048,
            CryptoAlgorithm::NistP256,
            CryptoAlgorithm::NistP384,
        ]);
        if *fw >= Version::new(5, 7, 0) || is_pqc_beta {
            piv_algs.extend([CryptoAlgorithm::Rsa3072, CryptoAlgorithm::Rsa4096]);
        }
        if *fw >= Version::new(5, 7, 4) || is_pqc_beta {
            piv_algs.extend([CryptoAlgorithm::Ed25519, CryptoAlgorithm::X25519]);
        }
        if is_pqc_beta {
            piv_algs.extend([
                CryptoAlgorithm::MlDsa65,
                CryptoAlgorithm::MlDsa87,
                CryptoAlgorithm::MlKem768,
                CryptoAlgorithm::MlKem1024,
            ]);
        }
    }

    // FIDO2 capability
    let fido2_supported = device.supported_apps.contains(&YubiKeyApp::Fido2);
    let mut fido2_algs = Vec::new();
    if fido2_supported {
        fido2_algs.push(CryptoAlgorithm::NistP256);
        if *fw >= Version::new(5, 2, 3) || is_fido_only || is_pqc_beta {
            fido2_algs.push(CryptoAlgorithm::Ed25519);
        }
        if is_pqc_beta {
            fido2_algs.push(CryptoAlgorithm::MlDsa65);
        }
    }

    let (ctap_ver, max_passkeys) = if !fido2_supported {
        (None, 0)
    } else if is_pqc_beta {
        (Some("CTAP 2.3 (PQC Beta)".into()), 100)
    } else if *fw >= Version::new(5, 8, 0) {
        (Some("CTAP 2.3".into()), 100)
    } else if *fw >= Version::new(5, 7, 0) {
        (Some("CTAP 2.1".into()), 100)
    } else {
        (Some("CTAP 2.0".into()), 25)
    };

    let oath_supported = !is_fido_only && device.supported_apps.contains(&YubiKeyApp::Oath);
    let otp_supported = !is_fido_only && device.supported_apps.contains(&YubiKeyApp::YubicoOtp);
    let cr_supported = !is_fido_only
        && device
            .supported_apps
            .contains(&YubiKeyApp::ChallengeResponse);
    let u2f_supported = device.supported_apps.contains(&YubiKeyApp::FidoU2f);

    let apps = vec![
        AppCapability {
            app: YubiKeyApp::OpenPgp,
            supported: openpgp_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::OpenPgp),
            supported_algorithms: openpgp_algs,
            supported_touch_policies: openpgp_touch,
            notes: if openpgp_supported {
                vec!["Supports Signature, Encryption, and Authentication smart card slots.".into()]
            } else {
                vec!["Not available on this YubiKey model.".into()]
            },
        },
        AppCapability {
            app: YubiKeyApp::Piv,
            supported: piv_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::Piv),
            supported_algorithms: piv_algs,
            supported_touch_policies: if piv_supported {
                vec![TouchPolicy::Off, TouchPolicy::On, TouchPolicy::Cached]
            } else {
                vec![TouchPolicy::NotSupported]
            },
            notes: if piv_supported {
                vec![
                    "Supports X.509 slots 9a (Auth), 9c (Sign), 9d (Key Mgmt), 9e (Card Auth)."
                        .into(),
                ]
            } else {
                vec!["Not available on this YubiKey model.".into()]
            },
        },
        AppCapability {
            app: YubiKeyApp::Fido2,
            supported: fido2_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::Fido2),
            supported_algorithms: fido2_algs,
            supported_touch_policies: vec![TouchPolicy::On],
            notes: if fido2_supported {
                vec![format!(
                    "WebAuthn / Passkeys and OpenSSH -sk keys (up to {max_passkeys} resident credentials)."
                )]
            } else {
                vec!["Not available on this YubiKey model.".into()]
            },
        },
        AppCapability {
            app: YubiKeyApp::FidoU2f,
            supported: u2f_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::FidoU2f),
            supported_algorithms: if u2f_supported {
                vec![CryptoAlgorithm::NistP256]
            } else {
                vec![]
            },
            supported_touch_policies: vec![TouchPolicy::On],
            notes: vec!["Legacy U2F second-factor authentication.".into()],
        },
        AppCapability {
            app: YubiKeyApp::Oath,
            supported: oath_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::Oath),
            supported_algorithms: vec![],
            supported_touch_policies: vec![TouchPolicy::Off, TouchPolicy::On],
            notes: vec!["Hardware-stored OATH-TOTP and OATH-HOTP credentials.".into()],
        },
        AppCapability {
            app: YubiKeyApp::YubicoOtp,
            supported: otp_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::YubicoOtp),
            supported_algorithms: if otp_supported {
                vec![CryptoAlgorithm::Aes128]
            } else {
                vec![]
            },
            supported_touch_policies: vec![TouchPolicy::On],
            notes: vec!["Slots 1 (short touch) and 2 (long touch) keyboard-emulated OTP.".into()],
        },
        AppCapability {
            app: YubiKeyApp::ChallengeResponse,
            supported: cr_supported,
            enabled: device.enabled_apps.contains(&YubiKeyApp::ChallengeResponse),
            supported_algorithms: vec![],
            supported_touch_policies: vec![TouchPolicy::Off, TouchPolicy::On],
            notes: vec!["HMAC-SHA1 challenge-response (e.g. KeePassXC, LUKS).".into()],
        },
    ];

    DeviceCapabilities {
        serial: device.serial.clone(),
        model: device.model,
        firmware: fw.clone(),
        apps,
        openpgp_kdf_supported: openpgp_supported && (*fw >= Version::new(5, 2, 3) || is_pqc_beta),
        piv_aes_mgmt_key_supported: piv_supported && (*fw >= Version::new(5, 4, 2) || is_pqc_beta),
        fido2_ctap_version: ctap_ver,
        fido2_max_resident_credentials: max_passkeys,
        native_pqc_supported: is_pqc_beta,
        pqc_is_evaluation_beta: is_pqc_beta,
        limitations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::default_mock_fleet;

    #[test]
    fn firmware_5_7_4_supports_piv_ed25519_while_5_4_3_does_not() {
        let fleet = default_mock_fleet();
        let yk574 = fleet.iter().find(|d| d.serial == "14829011");
        let yk543 = fleet.iter().find(|d| d.serial == "09412203");
        assert!(yk574.is_some() && yk543.is_some());
        if let (Some(d574), Some(d543)) = (yk574, yk543) {
            let cap574 = resolve_capabilities(d574);
            let cap543 = resolve_capabilities(d543);
            assert!(cap574.supports_algorithm(YubiKeyApp::Piv, CryptoAlgorithm::Ed25519));
            assert!(cap574.supports_algorithm(YubiKeyApp::Piv, CryptoAlgorithm::Rsa4096));
            assert!(!cap543.supports_algorithm(YubiKeyApp::Piv, CryptoAlgorithm::Ed25519));
            assert!(!cap543.supports_algorithm(YubiKeyApp::Piv, CryptoAlgorithm::Rsa4096));
            assert!(!cap574.native_pqc_supported);
        }
    }

    #[test]
    fn security_key_disables_openpgp_and_piv() {
        let fleet = default_mock_fleet();
        let sk = fleet
            .iter()
            .find(|d| d.model == YubiKeyModel::SecurityKeyNfc);
        assert!(sk.is_some());
        if let Some(d) = sk {
            let cap = resolve_capabilities(d);
            assert!(!cap.supports_app(YubiKeyApp::OpenPgp));
            assert!(!cap.supports_app(YubiKeyApp::Piv));
            assert!(cap.supports_app(YubiKeyApp::Fido2));
        }
    }
}
