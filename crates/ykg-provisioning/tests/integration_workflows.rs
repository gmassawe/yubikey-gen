//! Cross-crate integration tests covering Section 29 scenarios using deterministic mock fixtures.
//! Never touches physical hardware.

use ykg_advisories::{bundled_advisory_catalog, match_advisories_for_device};
use ykg_core::{CryptoAlgorithm, SecretText, YkgError, YubiKeyApp, YubiKeyModel};
use ykg_crypto::{PqcClassification, assess_device_pqc};
use ykg_device::{DeviceProvider, MockDeviceProvider, resolve_capabilities};
use ykg_policies::{builtin_policies, evaluate_device_policy};
use ykg_profiles::{builtin_profiles, import_custom_profile};
use ykg_provisioning::{
    ExecutionApproval, OperationRisk, build_plan_from_profile, build_reset_plan,
    execute_approved_plan, execute_dry_run,
};
use ykg_reporting::{build_sanitized_report, export_html, export_json, export_markdown};

#[test]
fn handles_no_connected_devices_gracefully() {
    let provider = MockDeviceProvider::new(vec![]);
    let devices = provider.discover_devices();
    assert!(matches!(devices, Ok(list) if list.is_empty()));
    let missing = provider.inspect_device("99999999");
    assert!(matches!(missing, Err(YkgError::DeviceNotFound(_))));
}

#[test]
fn manages_multiple_devices_and_enforces_serial_lock() {
    let provider = MockDeviceProvider::default();
    let devices = provider.discover_devices().unwrap_or_default();
    assert!(devices.len() >= 4);

    let primary = provider.inspect_device("14829011");
    assert!(primary.is_ok());
    if let Ok(dev) = primary {
        let profile = &builtin_profiles()[2]; // Developer Workstation
        let policy = &builtin_policies()[1];
        let plan = build_plan_from_profile(&dev, profile, policy, CryptoAlgorithm::Ed25519, false);

        // Attempt to execute with wrong serial must be blocked by Security error
        let wrong_serial = ExecutionApproval {
            plan_id: plan.plan_id,
            confirmed_serial: "09412203".into(),
            acknowledged_irreversible: true,
            typed_confirmation_phrase: None,
            admin_pin: Some(SecretText::new("12345678")),
            current_pin: None,
            new_pin: None,
            current_mgmt_key: None,
            new_mgmt_key: None,
        };
        assert!(matches!(
            execute_approved_plan(&provider, &plan, &wrong_serial),
            Err(YkgError::Security(_))
        ));
    }
}

#[test]
fn blocks_unsupported_model_and_unsupported_firmware_algorithm() {
    let provider = MockDeviceProvider::default();

    // Security Key NFC does not support OpenPGP
    if let Ok(sk) = provider.inspect_device("22104890") {
        assert_eq!(sk.model, YubiKeyModel::SecurityKeyNfc);
        let pgp_profile = &builtin_profiles()[4]; // OpenPGP Email Encryption
        let policy = &builtin_policies()[0];
        let plan =
            build_plan_from_profile(&sk, pgp_profile, policy, CryptoAlgorithm::Ed25519, false);
        assert!(!plan.validation_blockers.is_empty());
        assert!(!plan.is_valid_to_execute());
    }

    // YubiKey 5 Nano fw 5.4.3 does not support PIV Ed25519
    if let Ok(legacy) = provider.inspect_device("09412203") {
        let piv_profile = &builtin_profiles()[5]; // Enterprise PIV
        let policy = &builtin_policies()[2];
        let plan =
            build_plan_from_profile(&legacy, piv_profile, policy, CryptoAlgorithm::Ed25519, true);
        assert!(!plan.validation_blockers.is_empty());
    }
}

#[test]
fn detects_occupied_slot_overwrite_as_destructive_irreversible() {
    let provider = MockDeviceProvider::default();
    if let Ok(dev) = provider.inspect_device("14829011") {
        // Slot 9a is occupied on 14829011
        let piv_profile = &builtin_profiles()[5];
        let policy = &builtin_policies()[2];
        let plan =
            build_plan_from_profile(&dev, piv_profile, policy, CryptoAlgorithm::NistP384, true);
        assert!(plan.requires_destructive_confirmation);
        assert!(
            plan.steps
                .iter()
                .any(|s| s.risk == OperationRisk::DestructiveIrreversible)
        );
    }
}

#[test]
fn matches_advisories_policy_pqc_and_sanitizes_exports() {
    let provider = MockDeviceProvider::default();
    let catalog = bundled_advisory_catalog();

    if let Ok(legacy) = provider.inspect_device("09412203") {
        let caps = resolve_capabilities(&legacy);
        assert!(!caps.native_pqc_supported);

        let advs = match_advisories_for_device(&legacy, &catalog, 1);
        assert!(advs.iter().any(|a| a.identifier == "YSA-2024-03"));
        assert!(advs.iter().any(|a| a.identifier == "LOCAL-CFG-DEFAULT-PIN"));
        assert!(advs.iter().any(|a| a.identifier == "LOCAL-CFG-LOW-RETRIES"));
        assert!(advs.iter().any(|a| a.identifier == "LOCAL-CFG-BACKUP-GAP"));

        let policy_rep = evaluate_device_policy(&legacy, &builtin_policies()[2]);
        assert!(policy_rep.mandatory_failures > 0);

        let pqc = assess_device_pqc(&legacy);
        assert!(!pqc.native_pqc_hardware_verified);
        assert!(
            pqc.findings
                .iter()
                .any(|f| f.classification == PqcClassification::QuantumVulnerableAsymmetric)
        );

        let report = build_sanitized_report(
            &legacy,
            advs,
            Some(policy_rep),
            pqc,
            vec!["admin_pin=S3CR3T_994182".into()],
            true,
        );
        let md = export_markdown(&report);
        let json = export_json(&report).unwrap_or_default();
        let html = export_html(&report);
        for out in [&md, &json, &html] {
            assert!(!out.contains("09412203"));
            assert!(!out.contains("S3CR3T_994182"));
            assert!(out.contains("****2203"));
        }
    }
}

#[test]
fn rejects_malformed_and_secret_containing_profiles() {
    assert!(import_custom_profile("not valid toml or json {{{{").is_err());
    assert!(import_custom_profile("{\"id\":\"bad\",\"passphrase\":\"hunter2\"}").is_err());
}

#[test]
fn dry_run_and_rejected_reset_leave_hardware_untouched() {
    let provider = MockDeviceProvider::default();
    if let Ok(dev) = provider.inspect_device("14829011") {
        let reset_plan = build_reset_plan(&dev, YubiKeyApp::Piv, &builtin_policies()[0]);
        let dry = execute_dry_run(&reset_plan);
        assert!(dry.is_dry_run);
        assert!(!dry.completed_all);

        // Missing acknowledgement -> rejected
        let rejected = ExecutionApproval {
            plan_id: reset_plan.plan_id,
            confirmed_serial: "14829011".into(),
            acknowledged_irreversible: false,
            typed_confirmation_phrase: Some("RESET 14829011".into()),
            admin_pin: None,
            current_pin: None,
            new_pin: None,
            current_mgmt_key: None,
            new_mgmt_key: None,
        };
        assert!(matches!(
            execute_approved_plan(&provider, &reset_plan, &rejected),
            Err(YkgError::UserCancelled(_))
        ));

        // Slot 9a must still be occupied
        if let Ok(after) = provider.inspect_device("14829011") {
            let still_occupied = after
                .piv
                .and_then(|p| p.slots.into_iter().find(|s| s.slot_id == "9a"))
                .is_some_and(|s| s.occupied);
            assert!(still_occupied);
        }
    }
}
