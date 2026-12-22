//! Multi-YubiKey capability and configuration comparison for Primary vs Backup workflows.

use crate::capabilities::resolve_capabilities;
use serde::{Deserialize, Serialize};
use ykg_core::{YubiKeyApp, YubiKeyDevice};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonRow {
    pub dimension: String,
    pub primary_value: String,
    pub backup_value: String,
    pub compatible: bool,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceComparison {
    pub primary_label: String,
    pub backup_label: String,
    pub rows: Vec<ComparisonRow>,
    pub parity_warnings: Vec<String>,
}

/// Compares two YubiKeys side by side for Primary vs Backup provisioning compatibility.
pub fn compare_devices(primary: &YubiKeyDevice, backup: &YubiKeyDevice) -> DeviceComparison {
    let cap_a = resolve_capabilities(primary);
    let cap_b = resolve_capabilities(backup);
    let mut rows = Vec::new();
    let mut parity_warnings = Vec::new();

    if primary.serial == backup.serial {
        parity_warnings.push(
            "Both selections point to the same physical serial number. Connect a second YubiKey for true backup redundancy.".into(),
        );
    }

    rows.push(ComparisonRow {
        dimension: "Model & Firmware".into(),
        primary_value: format!("{} (fw {})", primary.model, primary.firmware),
        backup_value: format!("{} (fw {})", backup.model, backup.firmware),
        compatible: primary.firmware.major == backup.firmware.major,
        note: "Different firmware versions may support different algorithms (e.g. PIV RSA-4096 / Ed25519 require >= 5.7.x).".into(),
    });

    for app in [
        YubiKeyApp::OpenPgp,
        YubiKeyApp::Piv,
        YubiKeyApp::Fido2,
        YubiKeyApp::Oath,
    ] {
        let a_sup = cap_a.supports_app(app);
        let b_sup = cap_b.supports_app(app);
        let compat = !a_sup || b_sup;
        if a_sup && !b_sup {
            parity_warnings.push(format!(
                "Primary supports {app} but Backup ({}) does not.",
                backup.model
            ));
        }
        rows.push(ComparisonRow {
            dimension: format!("{app} Support"),
            primary_value: if a_sup {
                "Supported".into()
            } else {
                "Not Supported".into()
            },
            backup_value: if b_sup {
                "Supported".into()
            } else {
                "Not Supported".into()
            },
            compatible: compat,
            note: if compat {
                "Compatible".into()
            } else {
                format!("Backup device cannot mirror {app} workflows.")
            },
        });
    }

    let a_fido = cap_a.fido2_max_resident_credentials;
    let b_fido = cap_b.fido2_max_resident_credentials;
    if b_fido < a_fido {
        parity_warnings.push(format!(
            "Backup FIDO2 passkey capacity ({b_fido}) is smaller than Primary ({a_fido})."
        ));
    }
    rows.push(ComparisonRow {
        dimension: "FIDO2 Resident Capacity".into(),
        primary_value: format!("{a_fido} passkeys"),
        backup_value: format!("{b_fido} passkeys"),
        compatible: b_fido >= a_fido,
        note: "FIDO2 passkeys cannot be cloned; enroll both keys separately with each service."
            .into(),
    });

    rows.push(ComparisonRow {
        dimension: "PIV AES-256 Mgmt Key".into(),
        primary_value: yes_no(cap_a.piv_aes_mgmt_key_supported).into(),
        backup_value: yes_no(cap_b.piv_aes_mgmt_key_supported).into(),
        compatible: !cap_a.piv_aes_mgmt_key_supported || cap_b.piv_aes_mgmt_key_supported,
        note: "Requires firmware >= 5.4.2.".into(),
    });

    rows.push(ComparisonRow {
        dimension: "Native PQC Hardware".into(),
        primary_value: if cap_a.native_pqc_supported {
            "Evaluation Beta".into()
        } else {
            "Classical Only".into()
        },
        backup_value: if cap_b.native_pqc_supported {
            "Evaluation Beta".into()
        } else {
            "Classical Only".into()
        },
        compatible: cap_a.native_pqc_supported == cap_b.native_pqc_supported,
        note: "Standard YubiKey 5 firmware cannot be upgraded to native PQC.".into(),
    });

    DeviceComparison {
        primary_label: primary.display_label(),
        backup_label: backup.display_label(),
        rows,
        parity_warnings,
    }
}

fn yes_no(v: bool) -> &'static str {
    if v { "Supported" } else { "Not Supported" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::default_mock_fleet;

    #[test]
    fn flags_capability_mismatch_between_yk5_and_security_key() {
        let fleet = default_mock_fleet();
        let cmp = compare_devices(&fleet[0], &fleet[2]); // YK5C NFC vs Security Key NFC
        assert!(!cmp.parity_warnings.is_empty());
        assert!(cmp.parity_warnings.iter().any(|w| w.contains("OpenPGP")));
    }
}
