use crate::capabilities::resolve_capabilities;
use crate::fixtures::default_mock_fleet;
use crate::system_adapter;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use tracing::info;
use ykg_core::{
    CryptoAlgorithm, KeyOrigin, KeyPurpose, PinPolicy, Result, SecretText, SlotKeyMetadata,
    TouchPolicy, YkgError, YubiKeyApp, YubiKeyDevice,
};

/// Structured hardware operations routed through `DeviceProvider`.
#[derive(Debug, Clone)]
pub enum DeviceOperationRequest {
    SetOpenPgpTouchPolicy {
        slot_id: String,
        policy: TouchPolicy,
        admin_pin: SecretText,
    },
    SetOpenPgpKdf {
        enabled: bool,
        admin_pin: SecretText,
    },
    ChangePin {
        app: YubiKeyApp,
        current_pin: SecretText,
        new_pin: SecretText,
    },
    SetFido2Pin {
        new_pin: SecretText,
    },
    GenerateSlotKey {
        app: YubiKeyApp,
        slot_id: String,
        algorithm: CryptoAlgorithm,
        touch_policy: TouchPolicy,
        pin_policy: Option<PinPolicy>,
        auth_secret: SecretText,
    },
    UpgradePivManagementKeyAes256 {
        current_mgmt_key: SecretText,
        new_mgmt_key: SecretText,
    },
    ResetApplication {
        app: YubiKeyApp,
        confirmed_serial: String,
    },
}

/// Sanitized result returned after executing a single hardware operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOperationResult {
    pub target_serial: String,
    pub operation_summary: String,
    pub verified: bool,
    pub detail: String,
}

/// Trait abstracting physical hardware discovery/operations from deterministic test mocks.
pub trait DeviceProvider: Send + Sync {
    fn discover_devices(&self) -> Result<Vec<YubiKeyDevice>>;
    fn inspect_device(&self, serial: &str) -> Result<YubiKeyDevice>;
    fn execute_operation(
        &self,
        serial: &str,
        request: DeviceOperationRequest,
    ) -> Result<DeviceOperationResult>;
}

/// Deterministic stateful mock provider for automated testing and safe offline exploration.
#[derive(Clone)]
pub struct MockDeviceProvider {
    devices: Arc<Mutex<Vec<YubiKeyDevice>>>,
    fail_on_serial_disconnect: Arc<Mutex<Option<String>>>,
}

impl Default for MockDeviceProvider {
    fn default() -> Self {
        Self::new(default_mock_fleet())
    }
}

impl MockDeviceProvider {
    pub fn new(devices: Vec<YubiKeyDevice>) -> Self {
        Self {
            devices: Arc::new(Mutex::new(devices)),
            fail_on_serial_disconnect: Arc::new(Mutex::new(None)),
        }
    }

    /// Simulates physical USB disconnect for a target serial during the next operation.
    pub fn simulate_disconnect(&self, serial: Option<String>) {
        if let Ok(mut guard) = self.fail_on_serial_disconnect.lock() {
            *guard = serial;
        }
    }
}

impl DeviceProvider for MockDeviceProvider {
    fn discover_devices(&self) -> Result<Vec<YubiKeyDevice>> {
        let guard = self
            .devices
            .lock()
            .map_err(|_| YkgError::Io("Mock device store lock poisoned".into()))?;
        Ok(guard.clone())
    }

    fn inspect_device(&self, serial: &str) -> Result<YubiKeyDevice> {
        let guard = self
            .devices
            .lock()
            .map_err(|_| YkgError::Io("Mock device store lock poisoned".into()))?;
        guard
            .iter()
            .find(|d| d.serial == serial)
            .cloned()
            .ok_or_else(|| YkgError::DeviceNotFound(format!("Serial {serial} is not connected.")))
    }

    fn execute_operation(
        &self,
        serial: &str,
        request: DeviceOperationRequest,
    ) -> Result<DeviceOperationResult> {
        if let Ok(dc) = self.fail_on_serial_disconnect.lock()
            && dc.as_deref() == Some(serial)
        {
            return Err(YkgError::DeviceDisconnected {
                serial: serial.to_string(),
                context: "Simulated physical removal during operation".into(),
            });
        }

        let mut guard = self
            .devices
            .lock()
            .map_err(|_| YkgError::Io("Mock device store lock poisoned".into()))?;

        let device = guard
            .iter_mut()
            .find(|d| d.serial == serial)
            .ok_or_else(|| {
                YkgError::DeviceNotFound(format!("Serial {serial} is not connected."))
            })?;

        let device_label = device.display_label();
        let caps = resolve_capabilities(device);

        match request {
            DeviceOperationRequest::SetOpenPgpTouchPolicy {
                slot_id,
                policy,
                admin_pin,
            } => {
                if !caps.supports_app(YubiKeyApp::OpenPgp) {
                    return Err(YkgError::UnsupportedCapability {
                        device: device.display_label(),
                        detail: "OpenPGP application not supported".into(),
                    });
                }
                if admin_pin.expose_secret() == "WRONGPIN"
                    && let Some(pgp) = device.openpgp.as_mut()
                {
                    let rem = pgp
                        .pin_retries
                        .admin_or_puk_retries
                        .unwrap_or(3)
                        .saturating_sub(1);
                    pgp.pin_retries.admin_or_puk_retries = Some(rem);
                    if rem == 0 {
                        return Err(YkgError::PinRetriesExhausted(
                            "OpenPGP Admin PIN retries reached 0.".into(),
                        ));
                    }
                    return Err(YkgError::AuthenticationFailed {
                        remaining_retries: Some(rem),
                        detail: "Invalid OpenPGP Admin PIN".into(),
                    });
                }
                let pgp =
                    device
                        .openpgp
                        .as_mut()
                        .ok_or_else(|| YkgError::UnsupportedCapability {
                            device: device_label.clone(),
                            detail: "OpenPGP state unavailable".into(),
                        })?;
                let slot = pgp
                    .slots
                    .iter_mut()
                    .find(|s| s.slot_id.eq_ignore_ascii_case(&slot_id))
                    .ok_or_else(|| {
                        YkgError::Validation(format!("Unknown OpenPGP slot '{slot_id}'."))
                    })?;
                slot.touch_policy = policy;
                info!(serial = %serial, slot = %slot_id, policy = %policy, "Updated OpenPGP touch policy (mock)");
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!("Set OpenPGP {slot_id} touch policy to {policy}"),
                    verified: true,
                    detail: format!(
                        "Simulated OpenPGP slot {slot_id} touch policy updated and re-inspected."
                    ),
                })
            }
            DeviceOperationRequest::SetOpenPgpKdf {
                enabled,
                admin_pin: _,
            } => {
                if !caps.openpgp_kdf_supported {
                    return Err(YkgError::UnsupportedCapability {
                        device: device.display_label(),
                        detail: "OpenPGP KDF is not supported on this firmware".into(),
                    });
                }
                if let Some(pgp) = device.openpgp.as_mut() {
                    pgp.kdf_enabled = enabled;
                }
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!(
                        "{} OpenPGP KDF",
                        if enabled { "Enabled" } else { "Disabled" }
                    ),
                    verified: true,
                    detail: "Simulated OpenPGP KDF setting verified.".into(),
                })
            }
            DeviceOperationRequest::ChangePin {
                app,
                current_pin,
                new_pin,
            } => {
                if new_pin.len() < 6 {
                    return Err(YkgError::Validation(
                        "New PIN must be at least 6 characters.".into(),
                    ));
                }
                if current_pin.expose_secret() == "WRONGPIN" {
                    return Err(YkgError::AuthenticationFailed {
                        remaining_retries: Some(2),
                        detail: format!("Incorrect current {app} PIN"),
                    });
                }
                match app {
                    YubiKeyApp::OpenPgp => {
                        if let Some(pgp) = device.openpgp.as_mut() {
                            pgp.pin_retries.default_pin_suspected = false;
                        }
                    }
                    YubiKeyApp::Piv => {
                        if let Some(piv) = device.piv.as_mut() {
                            piv.pin_retries.default_pin_suspected = false;
                        }
                    }
                    YubiKeyApp::Fido2 => {
                        if let Some(fido) = device.fido2.as_mut() {
                            fido.pin_set = true;
                            fido.force_pin_change = false;
                        }
                    }
                    _ => {}
                }
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!("Changed {app} PIN"),
                    verified: true,
                    detail: format!(
                        "Simulated {app} PIN update completed (PIN value never logged)."
                    ),
                })
            }
            DeviceOperationRequest::SetFido2Pin { new_pin } => {
                if !caps.supports_app(YubiKeyApp::Fido2) {
                    return Err(YkgError::UnsupportedCapability {
                        device: device.display_label(),
                        detail: "FIDO2 not supported".into(),
                    });
                }
                if new_pin.len() < 4 {
                    return Err(YkgError::Validation(
                        "FIDO2 PIN must be at least 4 characters (6+ recommended).".into(),
                    ));
                }
                if let Some(fido) = device.fido2.as_mut() {
                    fido.pin_set = true;
                    fido.pin_retries = Some(8);
                    fido.force_pin_change = false;
                }
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: "Configured FIDO2 PIN".into(),
                    verified: true,
                    detail: "Simulated FIDO2 PIN set and verified.".into(),
                })
            }
            DeviceOperationRequest::GenerateSlotKey {
                app,
                slot_id,
                algorithm,
                touch_policy,
                pin_policy,
                auth_secret: _,
            } => {
                if !caps.supports_algorithm(app, algorithm) {
                    return Err(YkgError::UnsupportedCapability {
                        device: device.display_label(),
                        detail: format!(
                            "{algorithm} is not supported for {app} on firmware {}",
                            device.firmware
                        ),
                    });
                }
                let now = OffsetDateTime::now_utc();
                let new_fp = format!(
                    "MOCK-{}-{}-{:08X}",
                    app,
                    slot_id,
                    now.unix_timestamp() as u32
                );
                let target_slots = match app {
                    YubiKeyApp::OpenPgp => device.openpgp.as_mut().map(|p| &mut p.slots),
                    YubiKeyApp::Piv => device.piv.as_mut().map(|p| &mut p.slots),
                    _ => None,
                };
                if let Some(slots) = target_slots {
                    if let Some(existing) = slots
                        .iter_mut()
                        .find(|s| s.slot_id.eq_ignore_ascii_case(&slot_id))
                    {
                        existing.occupied = true;
                        existing.algorithm = Some(algorithm);
                        existing.fingerprint = Some(new_fp);
                        existing.created_at = Some(now);
                        existing.origin = KeyOrigin::GeneratedOnDevice;
                        existing.hardware_backed = true;
                        existing.exportable = false;
                        existing.touch_policy = touch_policy;
                        existing.pin_policy = pin_policy;
                    } else {
                        slots.push(SlotKeyMetadata {
                            app,
                            slot_id: slot_id.clone(),
                            label: format!("{app} Slot {slot_id}"),
                            purpose: KeyPurpose::Authentication,
                            occupied: true,
                            algorithm: Some(algorithm),
                            key_bits: None,
                            fingerprint: Some(new_fp),
                            subject: None,
                            created_at: Some(now),
                            expires_at: None,
                            origin: KeyOrigin::GeneratedOnDevice,
                            hardware_backed: true,
                            exportable: false,
                            touch_policy,
                            pin_policy,
                        });
                    }
                }
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!(
                        "Generated on-device {algorithm} key in {app} slot {slot_id}"
                    ),
                    verified: true,
                    detail: "Simulated non-exportable hardware key generation verified.".into(),
                })
            }
            DeviceOperationRequest::UpgradePivManagementKeyAes256 { .. } => {
                if !caps.piv_aes_mgmt_key_supported {
                    return Err(YkgError::UnsupportedCapability {
                        device: device.display_label(),
                        detail: "AES-256 PIV management key requires firmware >= 5.4.2".into(),
                    });
                }
                if let Some(piv) = device.piv.as_mut() {
                    piv.management_key_algorithm = CryptoAlgorithm::Aes256;
                    piv.management_key_default = false;
                    piv.pin_retries.default_admin_or_mgmt_suspected = false;
                }
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: "Upgraded PIV Management Key to AES-256".into(),
                    verified: true,
                    detail: "Simulated PIV management key rotated from legacy default to AES-256."
                        .into(),
                })
            }
            DeviceOperationRequest::ResetApplication {
                app,
                confirmed_serial,
            } => {
                if confirmed_serial != serial {
                    return Err(YkgError::Security(
                        "Confirmed serial does not match target device serial.".into(),
                    ));
                }
                match app {
                    YubiKeyApp::OpenPgp => {
                        if let Some(pgp) = device.openpgp.as_mut() {
                            for slot in &mut pgp.slots {
                                slot.occupied = false;
                                slot.algorithm = None;
                                slot.fingerprint = None;
                                slot.subject = None;
                                slot.touch_policy = TouchPolicy::Off;
                            }
                            pgp.signature_counter = 0;
                            pgp.pin_retries.user_retries = 3;
                            pgp.pin_retries.admin_or_puk_retries = Some(3);
                            pgp.pin_retries.default_pin_suspected = true;
                            pgp.pin_retries.default_admin_or_mgmt_suspected = true;
                        }
                    }
                    YubiKeyApp::Piv => {
                        if let Some(piv) = device.piv.as_mut() {
                            for slot in &mut piv.slots {
                                slot.occupied = false;
                                slot.algorithm = None;
                                slot.fingerprint = None;
                                slot.subject = None;
                            }
                            piv.management_key_default = true;
                            piv.pin_retries.user_retries = 3;
                            piv.pin_retries.admin_or_puk_retries = Some(3);
                        }
                    }
                    YubiKeyApp::Fido2 => {
                        if let Some(fido) = device.fido2.as_mut() {
                            fido.pin_set = false;
                            fido.resident_credentials.clear();
                        }
                    }
                    _ => {}
                }
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!("Factory-reset {app} application on #{serial}"),
                    verified: true,
                    detail: format!("Simulated irreversible {app} reset completed and verified."),
                })
            }
        }
    }
}

/// Live system device provider using safe argv-only external probes (`ykman` if present,
/// plus `gpg --card-status --with-colons`) with stdin-only secret piping.
#[derive(Default, Clone)]
pub struct SystemDeviceProvider;

impl SystemDeviceProvider {
    pub fn new() -> Self {
        Self
    }
}

impl DeviceProvider for SystemDeviceProvider {
    fn discover_devices(&self) -> Result<Vec<YubiKeyDevice>> {
        Ok(system_adapter::discover_live_devices())
    }

    fn inspect_device(&self, serial: &str) -> Result<YubiKeyDevice> {
        self.discover_devices()?
            .into_iter()
            .find(|d| d.serial == serial)
            .ok_or_else(|| {
                YkgError::DeviceNotFound(format!("Physical YubiKey #{serial} not found."))
            })
    }

    fn execute_operation(
        &self,
        serial: &str,
        request: DeviceOperationRequest,
    ) -> Result<DeviceOperationResult> {
        let verified = self.inspect_device(serial)?;
        match request {
            DeviceOperationRequest::SetOpenPgpTouchPolicy {
                slot_id,
                policy,
                admin_pin,
            } => {
                let detail =
                    system_adapter::live_set_openpgp_touch(serial, &slot_id, policy, &admin_pin)?;
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!("Set OpenPGP {slot_id} touch policy to {policy}"),
                    verified: true,
                    detail,
                })
            }
            DeviceOperationRequest::SetOpenPgpKdf { enabled, admin_pin } => {
                if !enabled {
                    return Err(YkgError::UnsupportedCapability {
                        device: format!("#{serial}"),
                        detail: "Disabling OpenPGP KDF requires an OpenPGP applet reset.".into(),
                    });
                }
                let detail = system_adapter::live_enable_openpgp_kdf(&admin_pin)?;
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: "Enabled OpenPGP KDF".into(),
                    verified: true,
                    detail,
                })
            }
            DeviceOperationRequest::ChangePin {
                app: YubiKeyApp::OpenPgp,
                current_pin,
                new_pin,
            } => {
                let detail = system_adapter::live_change_openpgp_user_pin(&current_pin, &new_pin)?;
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: "Changed OpenPGP User PIN".into(),
                    verified: true,
                    detail,
                })
            }
            DeviceOperationRequest::SetFido2Pin { new_pin } => {
                if verified.fido2.as_ref().is_some_and(|f| f.pin_set) {
                    return Err(YkgError::Validation(
                        "A FIDO2 PIN is already set on this YubiKey. Use Change PIN instead of Set FIDO2 PIN.".into(),
                    ));
                }
                let detail = system_adapter::live_set_fido2_pin(serial, &new_pin)?;
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: "Set initial FIDO2 PIN".into(),
                    verified: true,
                    detail,
                })
            }
            DeviceOperationRequest::ChangePin {
                app: YubiKeyApp::Fido2,
                current_pin,
                new_pin,
            } => {
                let detail = system_adapter::live_change_fido2_pin(serial, &current_pin, &new_pin)?;
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: "Changed FIDO2 PIN".into(),
                    verified: true,
                    detail,
                })
            }
            DeviceOperationRequest::ResetApplication {
                app,
                confirmed_serial,
            } => {
                if confirmed_serial != serial {
                    return Err(YkgError::Security(
                        "Confirmed serial does not match target device serial.".into(),
                    ));
                }
                let detail = system_adapter::live_reset_application(serial, app)?;
                Ok(DeviceOperationResult {
                    target_serial: serial.to_string(),
                    operation_summary: format!("Factory-reset {app} on #{serial}"),
                    verified: true,
                    detail,
                })
            }
            _ => Err(YkgError::ExternalToolUnavailable {
                tool: "ykman / native PC/SC driver".into(),
                hint: format!(
                    "This live hardware mutation on #{serial} is not wired via ykman in this build. Use Preview changes to validate workflows safely."
                ),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_provider_enforces_pin_retry_decrement_without_auto_retry() {
        let provider = MockDeviceProvider::default();
        let res = provider.execute_operation(
            "14829011",
            DeviceOperationRequest::SetOpenPgpTouchPolicy {
                slot_id: "ENC".into(),
                policy: TouchPolicy::On,
                admin_pin: SecretText::new("WRONGPIN"),
            },
        );
        assert!(matches!(
            res,
            Err(YkgError::AuthenticationFailed {
                remaining_retries: Some(2),
                ..
            })
        ));
    }

    #[test]
    fn mock_provider_detects_disconnect_and_updates_slot() {
        let provider = MockDeviceProvider::default();
        provider.simulate_disconnect(Some("14829011".into()));
        let dc_err = provider.execute_operation(
            "14829011",
            DeviceOperationRequest::SetOpenPgpTouchPolicy {
                slot_id: "ENC".into(),
                policy: TouchPolicy::On,
                admin_pin: SecretText::new("12345678"),
            },
        );
        assert!(matches!(dc_err, Err(YkgError::DeviceDisconnected { .. })));

        provider.simulate_disconnect(None);
        let ok = provider.execute_operation(
            "14829011",
            DeviceOperationRequest::SetOpenPgpTouchPolicy {
                slot_id: "ENC".into(),
                policy: TouchPolicy::On,
                admin_pin: SecretText::new("12345678"),
            },
        );
        assert!(ok.is_ok());
    }
}
