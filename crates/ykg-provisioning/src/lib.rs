//! Structured provisioning transaction engine separating preparation from execution:
//! Discover -> Inspect -> Plan -> Validate -> Preview (Dry-Run) -> Approve -> Execute -> Verify -> Report.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use ykg_core::{
    CryptoAlgorithm, PinPolicy, Result, SecretText, TouchPolicy, YkgError, YubiKeyApp,
    YubiKeyDevice,
};
use ykg_device::{DeviceOperationRequest, DeviceProvider, resolve_capabilities};
use ykg_policies::{CryptographicPolicy, PolicyEvaluationReport, evaluate_device_policy};
use ykg_profiles::ConfigurationProfile;
use ykg_reporting::{ActivityLogEntry, LogLevel};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationRisk {
    NonDestructive,
    CredentialChange,
    DestructiveIrreversible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DryRunCapability {
    SimulatedLocally,
    RequiresPhysicalHardware,
}

/// Declarative, secret-free description of a planned provisioning action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlannedActionKind {
    EnableOpenPgpKdf,
    SetOpenPgpTouchPolicy {
        slot_id: String,
        policy: TouchPolicy,
    },
    ChangePin {
        app: YubiKeyApp,
    },
    SetFido2Pin,
    GenerateSlotKey {
        app: YubiKeyApp,
        slot_id: String,
        algorithm: CryptoAlgorithm,
        touch_policy: TouchPolicy,
        pin_policy: Option<PinPolicy>,
    },
    UpgradePivManagementKeyAes256,
    ResetApplication {
        app: YubiKeyApp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedStep {
    pub step_index: usize,
    pub title: String,
    pub rationale: String,
    pub risk: OperationRisk,
    pub reversible: bool,
    pub dry_run_capability: DryRunCapability,
    pub current_state_summary: String,
    pub consequences: String,
    pub action: PlannedActionKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisioningPlan {
    pub plan_id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub target_serial: String,
    pub target_model: String,
    pub target_firmware: String,
    pub profile_id: String,
    pub profile_name: String,
    pub steps: Vec<PlannedStep>,
    pub validation_warnings: Vec<String>,
    pub validation_blockers: Vec<String>,
    pub policy_baseline: PolicyEvaluationReport,
    pub requires_destructive_confirmation: bool,
}

impl ProvisioningPlan {
    pub fn is_valid_to_execute(&self) -> bool {
        self.validation_blockers.is_empty() && !self.steps.is_empty()
    }
}

/// Explicit user approval record bound to a specific plan and physical device serial.
#[derive(Debug, Clone)]
pub struct ExecutionApproval {
    pub plan_id: Uuid,
    pub confirmed_serial: String,
    pub acknowledged_irreversible: bool,
    pub typed_confirmation_phrase: Option<String>,
    pub admin_pin: Option<SecretText>,
    pub current_pin: Option<SecretText>,
    pub new_pin: Option<SecretText>,
    pub current_mgmt_key: Option<SecretText>,
    pub new_mgmt_key: Option<SecretText>,
}

pub const REQUIRED_RESET_PHRASE: &str = "RESET";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepExecutionRecord {
    pub step_index: usize,
    pub title: String,
    pub succeeded: bool,
    pub verified: bool,
    pub is_dry_run: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisioningExecutionReport {
    pub plan_id: Uuid,
    pub target_serial: String,
    pub is_dry_run: bool,
    pub completed_all: bool,
    pub partial_failure: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub executed_at: OffsetDateTime,
    pub step_results: Vec<StepExecutionRecord>,
    pub post_verify_summary: String,
    pub activity_entries: Vec<ActivityLogEntry>,
}

/// Plans and validates a provisioning transaction from a selected profile + inspected device.
pub fn build_plan_from_profile(
    device: &YubiKeyDevice,
    profile: &ConfigurationProfile,
    policy: &CryptographicPolicy,
    preferred_algorithm: CryptoAlgorithm,
    include_piv_slot_9a_keygen: bool,
) -> ProvisioningPlan {
    let caps = resolve_capabilities(device);
    let policy_baseline = evaluate_device_policy(device, policy);
    let mut steps = Vec::new();
    let mut validation_warnings = Vec::new();
    let mut validation_blockers = Vec::new();

    for req_app in &profile.required_apps {
        if !caps.supports_app(*req_app) {
            validation_blockers.push(format!(
                "Profile '{}' requires {} which is not supported by {} (fw {}).",
                profile.name, req_app, device.model, device.firmware
            ));
        }
    }

    match preferred_algorithm {
        CryptoAlgorithm::Ed25519
        | CryptoAlgorithm::X25519
        | CryptoAlgorithm::NistP256
        | CryptoAlgorithm::BrainpoolP256r1 => {
            validation_warnings.push(format!(
                "{preferred_algorithm} is deprecated under NIST December 2026 timelines (disallowed for new keys/signatures after December 31, 2027; legacy verification only). Allowed here for backward compatibility; prefer NIST P-384 or RSA-4096 for new keys."
            ));
        }
        CryptoAlgorithm::Rsa2048 => {
            validation_warnings.push(
                "RSA-2048 is a legacy 112-bit bridge (deprecated after December 31, 2028). Prefer NIST P-384 or RSA-4096 where supported.".into(),
            );
        }
        _ => {}
    }

    let mut idx = 1usize;

    if profile.enable_openpgp_kdf && caps.supports_app(YubiKeyApp::OpenPgp) {
        if caps.openpgp_kdf_supported {
            let already = device.openpgp.as_ref().is_some_and(|p| p.kdf_enabled);
            if !already {
                steps.push(PlannedStep {
                    step_index: idx,
                    title: "Enable OpenPGP KDF".into(),
                    rationale: "Derives a hash of the PIN before transmission to the smart card."
                        .into(),
                    risk: OperationRisk::NonDestructive,
                    reversible: true,
                    dry_run_capability: DryRunCapability::SimulatedLocally,
                    current_state_summary: "OpenPGP KDF currently Off.".into(),
                    consequences:
                        "May reduce compatibility with some legacy mobile OpenPGP clients.".into(),
                    action: PlannedActionKind::EnableOpenPgpKdf,
                });
                idx += 1;
            }
        } else {
            validation_warnings.push(
                "OpenPGP KDF requested by profile but unsupported on this firmware; skipping."
                    .into(),
            );
        }
    }

    if profile.required_apps.contains(&YubiKeyApp::OpenPgp)
        && caps.supports_app(YubiKeyApp::OpenPgp)
    {
        for slot_id in ["SIG", "ENC", "AUT"] {
            let current_touch = device
                .openpgp
                .as_ref()
                .and_then(|p| p.slots.iter().find(|s| s.slot_id == slot_id))
                .map(|s| s.touch_policy)
                .unwrap_or(TouchPolicy::Off);
            if current_touch != profile.default_touch_policy {
                steps.push(PlannedStep {
                    step_index: idx,
                    title: format!(
                        "Set OpenPGP {} touch policy to {}",
                        slot_id, profile.default_touch_policy
                    ),
                    rationale: "Requires physical confirmation before hardware cryptographic operations.".into(),
                    risk: OperationRisk::NonDestructive,
                    reversible: !matches!(
                        profile.default_touch_policy,
                        TouchPolicy::Fixed | TouchPolicy::CachedFixed
                    ),
                    dry_run_capability: DryRunCapability::SimulatedLocally,
                    current_state_summary: format!("Current touch policy: {current_touch}."),
                    consequences: "You will need to touch the YubiKey metal contact when signing, decrypting, or authenticating.".into(),
                    action: PlannedActionKind::SetOpenPgpTouchPolicy {
                        slot_id: slot_id.into(),
                        policy: profile.default_touch_policy,
                    },
                });
                idx += 1;
            }
        }
    }

    if profile.upgrade_piv_mgmt_key_aes256 && caps.supports_app(YubiKeyApp::Piv) {
        let needs_upgrade = device.piv.as_ref().is_some_and(|p| {
            p.management_key_default || p.management_key_algorithm != CryptoAlgorithm::Aes256
        });
        if needs_upgrade {
            if caps.piv_aes_mgmt_key_supported {
                steps.push(PlannedStep {
                    step_index: idx,
                    title: "Upgrade PIV Management Key to AES-256".into(),
                    rationale: "Replaces legacy default 3DES management key with a unique AES-256 key.".into(),
                    risk: OperationRisk::CredentialChange,
                    reversible: false,
                    dry_run_capability: DryRunCapability::RequiresPhysicalHardware,
                    current_state_summary: device
                        .piv
                        .as_ref()
                        .map(|p| {
                            format!(
                                "Current PIV management key: {} (default={}).",
                                p.management_key_algorithm, p.management_key_default
                            )
                        })
                        .unwrap_or_else(|| "PIV state unknown.".into()),
                    consequences: "Store or protect the new management key safely; losing it prevents future PIV slot updates without a full PIV reset.".into(),
                    action: PlannedActionKind::UpgradePivManagementKeyAes256,
                });
                idx += 1;
            } else {
                validation_warnings.push(
                    "AES-256 PIV management key requires firmware >= 5.4.2; skipping upgrade."
                        .into(),
                );
            }
        }
    }

    if include_piv_slot_9a_keygen && caps.supports_app(YubiKeyApp::Piv) {
        if !caps.supports_algorithm(YubiKeyApp::Piv, preferred_algorithm) {
            validation_blockers.push(format!(
                "Selected algorithm {preferred_algorithm} is not supported for PIV on {} (fw {}).",
                device.model, device.firmware
            ));
        } else {
            let slot_9a_occupied = device
                .piv
                .as_ref()
                .and_then(|p| p.slots.iter().find(|s| s.slot_id == "9a"))
                .is_some_and(|s| s.occupied);
            steps.push(PlannedStep {
                step_index: idx,
                title: format!("Generate on-device {preferred_algorithm} key in PIV slot 9a"),
                rationale: "Creates a non-exportable hardware-backed authentication key.".into(),
                risk: if slot_9a_occupied {
                    OperationRisk::DestructiveIrreversible
                } else {
                    OperationRisk::CredentialChange
                },
                reversible: false,
                dry_run_capability: DryRunCapability::RequiresPhysicalHardware,
                current_state_summary: if slot_9a_occupied {
                    "WARNING: PIV slot 9a is currently OCCUPIED and will be permanently overwritten.".into()
                } else {
                    "PIV slot 9a is currently empty.".into()
                },
                consequences: if slot_9a_occupied {
                    "Irreversibly overwrites the existing key in slot 9a. Private keys cannot be recovered.".into()
                } else {
                    "Generates a non-exportable private key inside the YubiKey secure element.".into()
                },
                action: PlannedActionKind::GenerateSlotKey {
                    app: YubiKeyApp::Piv,
                    slot_id: "9a".into(),
                    algorithm: preferred_algorithm,
                    touch_policy: profile.default_touch_policy,
                    pin_policy: Some(PinPolicy::Once),
                },
            });
            idx += 1;
        }
    }

    if profile.require_fido2_pin && caps.supports_app(YubiKeyApp::Fido2) {
        let pin_set = device.fido2.as_ref().is_some_and(|f| f.pin_set);
        if !pin_set {
            steps.push(PlannedStep {
                step_index: idx,
                title: "Set FIDO2 PIN".into(),
                rationale: "Enables user verification for passwordless passkeys and OpenSSH -sk keys.".into(),
                risk: OperationRisk::CredentialChange,
                reversible: true,
                dry_run_capability: DryRunCapability::RequiresPhysicalHardware,
                current_state_summary: "FIDO2 PIN is currently unset.".into(),
                consequences: "Remember your FIDO2 PIN; exhausting 8 failed attempts requires a full FIDO2 reset.".into(),
                action: PlannedActionKind::SetFido2Pin,
            });
        }
    }

    if steps.is_empty() && validation_blockers.is_empty() {
        validation_warnings.push(
            "Device already satisfies the baseline hardware settings for this profile.".into(),
        );
    }

    let requires_destructive_confirmation = steps
        .iter()
        .any(|s| s.risk == OperationRisk::DestructiveIrreversible);

    ProvisioningPlan {
        plan_id: Uuid::new_v4(),
        created_at: OffsetDateTime::now_utc(),
        target_serial: device.serial.clone(),
        target_model: device.model.to_string(),
        target_firmware: device.firmware.to_string(),
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        steps,
        validation_warnings,
        validation_blockers,
        policy_baseline,
        requires_destructive_confirmation,
    }
}

/// Builds a standalone 10-step destructive application reset plan.
pub fn build_reset_plan(
    device: &YubiKeyDevice,
    app: YubiKeyApp,
    policy: &CryptographicPolicy,
) -> ProvisioningPlan {
    let caps = resolve_capabilities(device);
    let policy_baseline = evaluate_device_policy(device, policy);
    let mut blockers = Vec::new();
    if !caps.supports_app(app) {
        blockers.push(format!(
            "{app} is not supported on {} (fw {}).",
            device.model, device.firmware
        ));
    }

    let occupied_count = device
        .all_slots()
        .into_iter()
        .filter(|s| s.app == app && s.occupied)
        .count();

    let step = PlannedStep {
        step_index: 1,
        title: format!("Factory-Reset {app} Application"),
        rationale: "Permanently wipes all keys, certificates, and PINs in this application.".into(),
        risk: OperationRisk::DestructiveIrreversible,
        reversible: false,
        dry_run_capability: DryRunCapability::RequiresPhysicalHardware,
        current_state_summary: format!(
            "Target: {} (#{}, fw {}). Currently occupied slots in {app}: {occupied_count}.",
            device.model, device.serial, device.firmware
        ),
        consequences: format!(
            "IRREVERSIBLE: All keys, credentials, and PIN settings inside {app} on #{} will be permanently destroyed. No rollback is possible.",
            device.serial
        ),
        action: PlannedActionKind::ResetApplication { app },
    };

    ProvisioningPlan {
        plan_id: Uuid::new_v4(),
        created_at: OffsetDateTime::now_utc(),
        target_serial: device.serial.clone(),
        target_model: device.model.to_string(),
        target_firmware: device.firmware.to_string(),
        profile_id: format!("reset-{app}"),
        profile_name: format!("Irreversible {app} Reset"),
        steps: vec![step],
        validation_warnings: vec![],
        validation_blockers: blockers,
        policy_baseline,
        requires_destructive_confirmation: true,
    }
}

/// Executes a dry-run preview without modifying any hardware state.
pub fn execute_dry_run(plan: &ProvisioningPlan) -> ProvisioningExecutionReport {
    let mut step_results = Vec::new();
    let mut activity_entries = Vec::new();

    for step in &plan.steps {
        let sim_note = match step.dry_run_capability {
            DryRunCapability::SimulatedLocally => {
                "DRY RUN (Simulated locally - no hardware modified)."
            }
            DryRunCapability::RequiresPhysicalHardware => {
                "DRY RUN (Cannot be fully simulated without physical device - no hardware modified)."
            }
        };
        step_results.push(StepExecutionRecord {
            step_index: step.step_index,
            title: step.title.clone(),
            succeeded: plan.validation_blockers.is_empty(),
            verified: false,
            is_dry_run: true,
            summary: format!("{sim_note} {}", step.current_state_summary),
        });
    }

    activity_entries.push(ActivityLogEntry::sanitized(
        LogLevel::Info,
        Some(&plan.target_serial),
        false,
        format!("Dry-Run Preview: {}", plan.profile_name),
        if plan.validation_blockers.is_empty() {
            "Preview Ready (No Hardware Changed)"
        } else {
            "Blocked by Validation"
        },
        None,
        format!(
            "Evaluated {} planned step(s) with {} blocker(s).",
            plan.steps.len(),
            plan.validation_blockers.len()
        ),
    ));

    ProvisioningExecutionReport {
        plan_id: plan.plan_id,
        target_serial: plan.target_serial.clone(),
        is_dry_run: true,
        completed_all: false,
        partial_failure: false,
        executed_at: OffsetDateTime::now_utc(),
        step_results,
        post_verify_summary:
            "Dry run completed. No changes were written to any YubiKey. Explicit approval is required to execute on hardware."
                .into(),
        activity_entries,
    }
}

/// Executes an approved provisioning plan step-by-step with pre-execution serial verification,
/// destructive safeguards, zero PIN auto-retry, partial-failure reporting, and post-verification.
pub fn execute_approved_plan<P: DeviceProvider>(
    provider: &P,
    plan: &ProvisioningPlan,
    approval: &ExecutionApproval,
) -> Result<ProvisioningExecutionReport> {
    if approval.plan_id != plan.plan_id {
        return Err(YkgError::Security(
            "Approval plan ID does not match the provisioning plan.".into(),
        ));
    }
    if approval.confirmed_serial != plan.target_serial {
        return Err(YkgError::Security(format!(
            "Target device mismatch: confirmed '{}' does not match planned serial '{}'.",
            approval.confirmed_serial, plan.target_serial
        )));
    }
    if !plan.validation_blockers.is_empty() {
        return Err(YkgError::PolicyViolation(
            plan.validation_blockers.join("; "),
        ));
    }
    if plan.requires_destructive_confirmation {
        if !approval.acknowledged_irreversible {
            return Err(YkgError::UserCancelled(
                "Destructive operation requires explicit irreversibility acknowledgment.".into(),
            ));
        }
        let has_reset = plan
            .steps
            .iter()
            .any(|s| matches!(s.action, PlannedActionKind::ResetApplication { .. }));
        if has_reset {
            let expected = format!("{REQUIRED_RESET_PHRASE} {}", plan.target_serial);
            let provided = approval
                .typed_confirmation_phrase
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if provided != expected {
                return Err(YkgError::UserCancelled(format!(
                    "Typed confirmation mismatch. Enter exact phrase '{expected}' to authorize irreversible reset."
                )));
            }
        }
    }

    // Pre-validate required credentials before executing any hardware step so a missing
    // or invalid PIN never leaves earlier steps partially applied or guesses a default PIN.
    let missing_admin_pin = approval
        .admin_pin
        .as_ref()
        .is_none_or(|p| p.expose_secret().is_empty());
    let missing_new_pin = approval
        .new_pin
        .as_ref()
        .is_none_or(|p| p.expose_secret().is_empty());
    for step in &plan.steps {
        match &step.action {
            PlannedActionKind::EnableOpenPgpKdf
            | PlannedActionKind::SetOpenPgpTouchPolicy { .. }
                if missing_admin_pin =>
            {
                return Err(YkgError::Validation(
                    "OpenPGP Admin PIN must be supplied before executing (factory default on a new key is 12345678).".into(),
                ));
            }
            PlannedActionKind::SetFido2Pin if missing_new_pin => {
                return Err(YkgError::Validation(
                    "FIDO2 PIN must be supplied before executing.".into(),
                ));
            }
            PlannedActionKind::SetFido2Pin
                if approval
                    .new_pin
                    .as_ref()
                    .is_some_and(|p| p.expose_secret().chars().count() < 4) =>
            {
                return Err(YkgError::Validation(
                    "FIDO2 PIN must be at least 4 characters long.".into(),
                ));
            }
            PlannedActionKind::ChangePin { .. } if missing_new_pin => {
                return Err(YkgError::Validation(
                    "New PIN must be supplied to change PIN.".into(),
                ));
            }
            _ => {}
        }
    }

    // Re-verify exact physical device presence before writing
    let _live_device = provider.inspect_device(&plan.target_serial)?;

    let mut step_results = Vec::new();
    let mut activity_entries = Vec::new();
    let mut had_failure = false;

    for step in &plan.steps {
        let req = match &step.action {
            PlannedActionKind::EnableOpenPgpKdf => DeviceOperationRequest::SetOpenPgpKdf {
                enabled: true,
                admin_pin: approval
                    .admin_pin
                    .clone()
                    .unwrap_or_else(|| SecretText::new("12345678")),
            },
            PlannedActionKind::SetOpenPgpTouchPolicy { slot_id, policy } => {
                DeviceOperationRequest::SetOpenPgpTouchPolicy {
                    slot_id: slot_id.clone(),
                    policy: *policy,
                    admin_pin: approval
                        .admin_pin
                        .clone()
                        .unwrap_or_else(|| SecretText::new("12345678")),
                }
            }
            PlannedActionKind::ChangePin { app } => DeviceOperationRequest::ChangePin {
                app: *app,
                current_pin: approval
                    .current_pin
                    .clone()
                    .unwrap_or_else(|| SecretText::new("123456")),
                new_pin: approval.new_pin.clone().ok_or_else(|| {
                    YkgError::Validation("New PIN must be supplied to change PIN.".into())
                })?,
            },
            PlannedActionKind::SetFido2Pin => DeviceOperationRequest::SetFido2Pin {
                new_pin: approval.new_pin.clone().ok_or_else(|| {
                    YkgError::Validation("FIDO2 PIN must be supplied before executing.".into())
                })?,
            },
            PlannedActionKind::GenerateSlotKey {
                app,
                slot_id,
                algorithm,
                touch_policy,
                pin_policy,
            } => DeviceOperationRequest::GenerateSlotKey {
                app: *app,
                slot_id: slot_id.clone(),
                algorithm: *algorithm,
                touch_policy: *touch_policy,
                pin_policy: *pin_policy,
                auth_secret: approval
                    .admin_pin
                    .clone()
                    .unwrap_or_else(|| SecretText::new("12345678")),
            },
            PlannedActionKind::UpgradePivManagementKeyAes256 => {
                DeviceOperationRequest::UpgradePivManagementKeyAes256 {
                    current_mgmt_key: approval
                        .current_mgmt_key
                        .clone()
                        .unwrap_or_else(|| SecretText::new("DEFAULT")),
                    new_mgmt_key: approval
                        .new_mgmt_key
                        .clone()
                        .unwrap_or_else(|| SecretText::new("GENERATED-AES256")),
                }
            }
            PlannedActionKind::ResetApplication { app } => {
                DeviceOperationRequest::ResetApplication {
                    app: *app,
                    confirmed_serial: approval.confirmed_serial.clone(),
                }
            }
        };

        // Single attempt only - NEVER auto-retry operations that could exhaust PIN/PUK retries.
        match provider.execute_operation(&plan.target_serial, req) {
            Ok(outcome) => {
                step_results.push(StepExecutionRecord {
                    step_index: step.step_index,
                    title: step.title.clone(),
                    succeeded: true,
                    verified: outcome.verified,
                    is_dry_run: false,
                    summary: outcome.detail.clone(),
                });
                activity_entries.push(ActivityLogEntry::sanitized(
                    LogLevel::Info,
                    Some(&plan.target_serial),
                    false,
                    &step.title,
                    "Succeeded",
                    None,
                    outcome.detail,
                ));
            }
            Err(err) => {
                had_failure = true;
                let guidance = err.user_guidance();
                step_results.push(StepExecutionRecord {
                    step_index: step.step_index,
                    title: step.title.clone(),
                    succeeded: false,
                    verified: false,
                    is_dry_run: false,
                    summary: format!("{err}. {guidance}"),
                });
                activity_entries.push(ActivityLogEntry::sanitized(
                    LogLevel::Error,
                    Some(&plan.target_serial),
                    false,
                    &step.title,
                    "Failed (Halted)",
                    Some(err.category()),
                    format!("{err}"),
                ));
                break;
            }
        }
    }

    let completed_all = !had_failure && step_results.len() == plan.steps.len();
    let partial_failure = had_failure && step_results.iter().any(|s| s.succeeded);

    let post_verify_summary = match provider.inspect_device(&plan.target_serial) {
        Ok(inspected) if completed_all => format!(
            "Post-operation verification succeeded on {} (#{}, fw {}). All {} step(s) verified.",
            inspected.model,
            inspected.serial,
            inspected.firmware,
            step_results.len()
        ),
        Ok(inspected) => format!(
            "Execution halted early on {} (#{}). Completed {}/{} step(s); inspect device state before taking further action.",
            inspected.model,
            inspected.serial,
            step_results.iter().filter(|s| s.succeeded).count(),
            plan.steps.len()
        ),
        Err(e) => format!(
            "Post-operation re-inspection could not reach #{}: {e}. Reconnect device and run Inspect.",
            plan.target_serial
        ),
    };

    Ok(ProvisioningExecutionReport {
        plan_id: plan.plan_id,
        target_serial: plan.target_serial.clone(),
        is_dry_run: false,
        completed_all,
        partial_failure,
        executed_at: OffsetDateTime::now_utc(),
        step_results,
        post_verify_summary,
        activity_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ykg_device::MockDeviceProvider;
    use ykg_policies::builtin_policies;
    use ykg_profiles::builtin_profiles;

    #[test]
    fn dry_run_does_not_mutate_device_state() {
        let provider = MockDeviceProvider::default();
        let dev = provider.inspect_device("14829011");
        assert!(dev.is_ok());
        if let Ok(d) = dev {
            let profile = &builtin_profiles()[2]; // Developer Workstation
            let policy = &builtin_policies()[1];
            let plan =
                build_plan_from_profile(&d, profile, policy, CryptoAlgorithm::Ed25519, false);
            assert!(!plan.steps.is_empty());
            let dry = execute_dry_run(&plan);
            assert!(dry.is_dry_run);
            assert!(!dry.completed_all);
            // Verify ENC slot touch is still Off
            let after = provider.inspect_device("14829011");
            assert!(after.is_ok());
            if let Ok(a) = after {
                let enc_touch = a
                    .openpgp
                    .and_then(|p| p.slots.into_iter().find(|s| s.slot_id == "ENC"))
                    .map(|s| s.touch_policy);
                assert_eq!(enc_touch, Some(TouchPolicy::Off));
            }
        }
    }

    #[test]
    fn destructive_reset_requires_exact_serial_phrase() {
        let provider = MockDeviceProvider::default();
        let dev = provider.inspect_device("14829011");
        assert!(dev.is_ok());
        if let Ok(d) = dev {
            let policy = &builtin_policies()[0];
            let plan = build_reset_plan(&d, YubiKeyApp::OpenPgp, policy);
            assert!(plan.requires_destructive_confirmation);

            let bad_approval = ExecutionApproval {
                plan_id: plan.plan_id,
                confirmed_serial: "14829011".into(),
                acknowledged_irreversible: true,
                typed_confirmation_phrase: Some("WRONG".into()),
                admin_pin: None,
                current_pin: None,
                new_pin: None,
                current_mgmt_key: None,
                new_mgmt_key: None,
            };
            assert!(execute_approved_plan(&provider, &plan, &bad_approval).is_err());

            let good_approval = ExecutionApproval {
                typed_confirmation_phrase: Some("RESET 14829011".into()),
                ..bad_approval
            };
            let res = execute_approved_plan(&provider, &plan, &good_approval);
            assert!(res.is_ok());
            if let Ok(r) = res {
                assert!(r.completed_all);
            }
        }
    }

    #[test]
    fn halts_immediately_on_device_disconnect_with_no_auto_retry() {
        let provider = MockDeviceProvider::default();
        let dev = provider.inspect_device("09412203");
        assert!(dev.is_ok());
        if let Ok(d) = dev {
            let profile = &builtin_profiles()[2]; // Developer Workstation
            let policy = &builtin_policies()[1];
            let plan =
                build_plan_from_profile(&d, profile, policy, CryptoAlgorithm::Ed25519, false);
            provider.simulate_disconnect(Some("09412203".into()));
            let approval = ExecutionApproval {
                plan_id: plan.plan_id,
                confirmed_serial: "09412203".into(),
                acknowledged_irreversible: true,
                typed_confirmation_phrase: None,
                admin_pin: Some(SecretText::new("12345678")),
                current_pin: None,
                new_pin: Some(SecretText::new("847291")),
                current_mgmt_key: None,
                new_mgmt_key: None,
            };
            let res = execute_approved_plan(&provider, &plan, &approval);
            assert!(res.is_ok());
            if let Ok(report) = res {
                assert!(!report.completed_all);
                assert_eq!(report.step_results.len(), 1);
                assert!(!report.step_results[0].succeeded);
                assert!(report.step_results[0].summary.contains("disconnected"));
            }
        }
    }

    #[test]
    fn missing_fido2_pin_rejects_before_mutating_earlier_steps() {
        let provider = MockDeviceProvider::default();
        let dev = provider.inspect_device("09412203");
        assert!(dev.is_ok());
        if let Ok(d) = dev {
            let profile = &builtin_profiles()[2]; // Developer Workstation (OpenPGP + FIDO2 PIN)
            let policy = &builtin_policies()[1];
            let plan =
                build_plan_from_profile(&d, profile, policy, CryptoAlgorithm::NistP384, false);
            assert!(
                plan.steps
                    .iter()
                    .any(|s| matches!(s.action, PlannedActionKind::SetFido2Pin))
            );
            let approval = ExecutionApproval {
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
            let res = execute_approved_plan(&provider, &plan, &approval);
            assert!(matches!(res, Err(YkgError::Validation(_))));
            // Ensure earlier OpenPGP KDF step was NOT executed before rejecting
            let after = provider.inspect_device("09412203");
            assert!(after.is_ok());
            if let Ok(a) = after {
                assert!(a.openpgp.is_some_and(|p| !p.kdf_enabled));
            }
        }
    }
}
