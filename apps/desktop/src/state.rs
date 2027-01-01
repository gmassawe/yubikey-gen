use crate::ui::theme::{ThemeTokens, build_iced_theme, resolve_tokens};
use iced::keyboard::{self, Key, key};
use iced::theme::Mode as SystemThemeMode;
use iced::widget::{operation, text_editor};
use iced::{Subscription, Task};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;
use ykg_advisories::{
    AdvisoryCatalog, SecurityAdvisory, bundled_advisory_catalog,
    load_verified_local_catalog_b64_key, match_advisories_for_device, validate_advisory_feed_url,
};
use ykg_core::{
    AppPreferences, CryptoAlgorithm, OperatingMode, SecretText, ThemePreference, TouchPolicy,
    UserIdentity, YubiKeyApp, YubiKeyDevice,
};
use ykg_crypto::{
    DevicePqcAssessment, MultiKeyTransferPlan, OpenPgpPhotoMetadata, OpenPgpProvisioningCommands,
    PassphraseSpec, PemInspectionResult, PivCsrPlan, SshKeyPlan, assess_device_pqc,
    build_multi_yubikey_subkey_plan, build_openpgp_commands, build_piv_csr_plan,
    build_ssh_fido_plan, generate_transcription_passphrase, inspect_public_pem,
    validate_openpgp_photo_file,
};
#[cfg(test)]
use ykg_device::MockDeviceProvider;
use ykg_device::{
    DeviceCapabilities, DeviceOperationRequest, DeviceProvider, SystemDeviceProvider,
    resolve_capabilities, switch_gpg_card_stub,
};
use ykg_platform::{PlatformDiagnostics, collect_platform_diagnostics};
use ykg_policies::{
    CryptographicPolicy, PolicyEvaluationReport, builtin_policies, evaluate_device_policy,
};
use ykg_profiles::{
    ConfigurationProfile, builtin_profiles, export_profile_toml, import_custom_profile,
    load_custom_profiles_from_dir,
};
use ykg_provisioning::{
    ExecutionApproval, PlannedActionKind, ProvisioningExecutionReport, ProvisioningPlan,
    build_plan_from_profile, build_reset_plan, execute_approved_plan, execute_dry_run,
};
use ykg_reporting::{
    ActivityLogEntry, LogLevel, SanitizedDeviceReport, build_sanitized_report,
    export_blank_passphrase_sheet_text, export_html, export_json, export_markdown,
};

/// Task-oriented sidebar destinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    Overview,
    GuidedSetup,
    Applications,
    Security,
    BackupRecovery,
    ProfilesReports,
    Settings,
    HelpAbout,
}

/// Topbar tabs when viewing `Applications`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTab {
    OpenPgp,
    Piv,
    Fido,
    OathOtp,
    AllKeys,
}

/// Topbar tabs when viewing `Security`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityTab {
    Advisories,
    Policies,
    PqcReadiness,
}

/// Topbar tabs when viewing `ProfilesReports`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfilesReportsTab {
    Profiles,
    ReportsLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendMode {
    #[cfg(test)]
    MockFixtures,
    LiveHardware,
}

impl fmt::Display for BackendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(test)]
            Self::MockFixtures => f.write_str("Mock Fixtures (Test)"),
            Self::LiveHardware => f.write_str("Live Hardware"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Markdown,
    Json,
    Html,
}

/// Pick-list item representing a connected physical YubiKey in the topbar device selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceChoice {
    pub serial: String,
    pub label: String,
}

impl fmt::Display for DeviceChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    // Navigation & contextual topbar tabs
    Navigate(NavPage),
    SelectAppTab(AppTab),
    SelectSecurityTab(SecurityTab),
    SelectProfilesReportsTab(ProfilesReportsTab),
    SetMode(OperatingMode),
    SetTheme(ThemePreference),
    SystemThemeChanged(SystemThemeMode),

    // Keyboard & clipboard ergonomics
    HandleEscape,
    FocusNext,
    FocusPrevious,
    CopyToClipboard {
        label: String,
        content: String,
    },
    ToggleTechnicalDetails,

    // Device discovery & selection
    RefreshDevices,
    HotplugTick,
    LiveScanCompleted {
        is_hotplug: bool,
        announce: bool,
        devices: Vec<YubiKeyDevice>,
    },
    DiagnosticsLoaded(PlatformDiagnostics),
    SelectDevice(String),
    SelectDeviceChoice(DeviceChoice),
    SelectBackupCompareDevice(String),

    // Guided Provisioning Wizard (supports single or sequential multi-YubiKey setup)
    WizardSetKeyCount(u8),
    WizardStartMultiKeySetup(u8),
    WizardAdvanceToNextYubiKey,
    WizardCancelAndRestart,
    WizardGoToStep(u8),
    WizardSelectProfile(String),
    WizardSetAlgorithm(CryptoAlgorithm),
    WizardTogglePivKeygen(bool),
    WizardStepNext,
    WizardStepNextPreviewOnly,
    WizardStepBack,
    WizardSetIdentityName(String),
    WizardSetIdentityEmail(String),
    WizardSetIdentityComment(String),
    WizardSetIdentityExpiry(String),
    WizardToggleAirGap(bool),
    ChooseOpenPgpPhoto,
    OpenPgpPhotoPicked(Option<PathBuf>),
    ClearOpenPgpPhoto,
    WizardSetAdminPin(String),
    WizardSetNewFidoPin(String),
    ToggleWizardPinsVisible,
    WizardToggleAcknowledge(bool),
    WizardRunDryRun,
    WizardExecuteApproved,

    // OpenPGP interactive controls & multi-YubiKey subkey transfer
    GenerateOpenPgpPlan,
    SetSubkeyLoaderKeyId(String),
    SetSubkeyLoaderCount(u8),
    GenerateSubkeyLoaderPlan,
    OpenPgpQuickTouchOn(String),
    SetOpenPgpKdfAdminPin(String),
    ExecuteEnableOpenPgpKdf,
    SetOpenPgpCurrentPin(String),
    SetOpenPgpNewPin(String),
    SetOpenPgpConfirmPin(String),
    ToggleOpenPgpPinsVisible,
    ExecuteChangeOpenPgpPin,

    // PIV interactive controls
    SetPivCurrentMgmtKey(String),
    SetPivNewMgmtKey(String),
    TogglePivKeysVisible,
    ExecuteUpgradePivMgmtKey,
    SetPivCsrSlot(String),
    SetPivCsrAlgorithm(CryptoAlgorithm),
    SetPivCsrCommonName(String),
    SetPivCsrOrg(String),
    GeneratePivCsrPlan,
    PivPemEditorAction(text_editor::Action),
    LoadPivPemFromFile,
    PivPemFilePicked(Option<PathBuf>),
    InspectPivPem,

    // FIDO2 & SSH interactive controls
    SetFidoNewPin(String),
    SetFidoConfirmPin(String),
    ToggleFidoPinsVisible,
    ExecuteSetFido2Pin,
    SetSshKeyName(String),
    SetSshAlgorithm(CryptoAlgorithm),
    ToggleSshResident(bool),
    ToggleSshVerifyRequired(bool),
    GenerateSshPlan,

    // Destructive Reset Gate
    PrepareResetPlan(YubiKeyApp),
    SetResetTypedPhrase(String),
    ToggleResetAcknowledge(bool),
    ExecuteResetPlan,
    CancelResetPlan,

    // Policies, Profiles, Backup & Reporting
    SelectPolicy(String),
    CustomProfileEditorAction(text_editor::Action),
    ImportCustomProfile,
    ExportSelectedProfile(String),
    GenerateBackupPassphrase,
    ClearBackupPassphrase,
    ExportBlankPassphraseSheet,
    RunGpgCardStubSwitch,
    ToggleRedactSerial(bool),
    PreviewReport(ReportFormat),
    ToggleReportRawView(bool),
    SaveReportToFile(ReportFormat),
    ReportSaveCompleted(Option<Result<String, String>>),

    // Settings & Advisory Verification
    ToggleHotplugWatch(bool),
    SetAdvisoryFeedUrlInput(String),
    SaveAdvisoryFeedUrl,
    SetAdvisoryPubKeyB64(String),
    VerifyAndLoadOfflineCatalog,
    OfflineCatalogFilesPicked(Option<(PathBuf, PathBuf)>),
    RefreshDiagnostics,
    DismissNotice,
}

pub struct YubiKeyGenApp {
    pub page: NavPage,
    pub app_tab: AppTab,
    pub security_tab: SecurityTab,
    pub profiles_reports_tab: ProfilesReportsTab,

    pub mode: OperatingMode,
    pub theme: ThemePreference,
    pub system_is_dark: bool,
    pub ephemeral_mode: bool,
    pub backend_mode: BackendMode,
    pub hotplug_watch_enabled: bool,
    pub live_scan_in_flight: bool,
    pub manual_scan_in_flight: bool,
    pub show_technical_details: bool,

    #[cfg(test)]
    pub mock_provider: MockDeviceProvider,
    pub system_provider: SystemDeviceProvider,
    pub devices: Vec<YubiKeyDevice>,
    pub selected_serial: Option<String>,
    pub backup_compare_serial: Option<String>,
    pub capabilities: Option<DeviceCapabilities>,

    pub advisory_catalog: AdvisoryCatalog,
    pub advisory_feed_url: String,
    pub advisory_feed_url_input: String,
    pub advisory_url_error: Option<String>,
    pub advisory_pubkey_b64: String,
    pub matched_advisories: Vec<SecurityAdvisory>,
    pub policies: Vec<CryptographicPolicy>,
    pub selected_policy_id: String,
    pub policy_report: Option<PolicyEvaluationReport>,
    pub pqc_assessment: Option<DevicePqcAssessment>,

    pub profiles: Vec<ConfigurationProfile>,
    pub custom_profile_editor: text_editor::Content,
    pub custom_profile_error: Option<String>,

    // Guided Setup state (single or sequential multi-YubiKey session)
    pub wizard_step: u8,
    pub wizard_target_key_count: u8,
    pub wizard_current_key_index: u8,
    pub wizard_provisioned_serials: Vec<String>,
    pub wizard_awaiting_key_swap: bool,
    pub wizard_profile_id: String,
    pub wizard_algorithm: CryptoAlgorithm,
    pub wizard_include_piv_9a: bool,
    pub identity: UserIdentity,
    pub openpgp_photo_meta: Option<OpenPgpPhotoMetadata>,
    pub openpgp_photo_error: Option<String>,
    pub wizard_admin_pin: String,
    pub wizard_new_pin: String,
    pub show_wizard_pins: bool,
    pub wizard_acknowledged: bool,
    pub current_plan: Option<ProvisioningPlan>,
    pub last_execution: Option<ProvisioningExecutionReport>,

    // OpenPGP interactive state (PIN strings cleared immediately after submission)
    pub openpgp_commands: Option<OpenPgpProvisioningCommands>,
    pub subkey_loader_key_id: String,
    pub subkey_loader_count: u8,
    pub subkey_loader_plan: Option<MultiKeyTransferPlan>,
    pub subkey_loader_error: Option<String>,
    pub openpgp_kdf_admin_pin: String,
    pub openpgp_kdf_error: Option<String>,
    pub openpgp_cur_pin: String,
    pub openpgp_new_pin: String,
    pub openpgp_confirm_pin: String,
    pub show_openpgp_pins: bool,
    pub openpgp_pin_error: Option<String>,

    // PIV interactive state
    pub piv_cur_mgmt_key: String,
    pub piv_new_mgmt_key: String,
    pub show_piv_keys: bool,
    pub piv_mgmt_error: Option<String>,
    pub piv_csr_slot: String,
    pub piv_csr_algorithm: CryptoAlgorithm,
    pub piv_csr_cn: String,
    pub piv_csr_org: String,
    pub piv_csr_plan: Option<PivCsrPlan>,
    pub piv_pem_editor: text_editor::Content,
    pub piv_pem_error: Option<String>,
    pub piv_pem_inspection: Option<PemInspectionResult>,

    // FIDO2 & SSH interactive state
    pub fido_new_pin: String,
    pub fido_confirm_pin: String,
    pub show_fido_pins: bool,
    pub fido_pin_error: Option<String>,
    pub ssh_key_name: String,
    pub ssh_algorithm: CryptoAlgorithm,
    pub ssh_resident: bool,
    pub ssh_verify_required: bool,
    pub ssh_plan: Option<SshKeyPlan>,

    // Destructive Reset Gate
    pub pending_reset_plan: Option<ProvisioningPlan>,
    pub reset_typed_phrase: String,
    pub reset_acknowledged: bool,

    // Backup & Reporting
    pub ephemeral_passphrase: Option<SecretText>,
    pub redact_serial_in_reports: bool,
    pub report_data: Option<SanitizedDeviceReport>,
    pub report_preview: String,
    pub report_preview_format: ReportFormat,
    pub report_show_raw: bool,

    pub settings_path_display: String,
    pub data_dir_display: String,
    pub log_dir_display: String,
    pub activity_log: Vec<ActivityLogEntry>,
    pub diagnostics: PlatformDiagnostics,
    pub status_notice: Option<(bool, String)>,
}

impl YubiKeyGenApp {
    pub fn boot(ephemeral_mode: bool) -> (Self, Task<Message>) {
        Self::boot_internal(false, ephemeral_mode)
    }

    #[cfg(test)]
    pub fn boot_for_test(ephemeral_mode: bool) -> (Self, Task<Message>) {
        Self::boot_internal(true, ephemeral_mode)
    }

    fn boot_internal(_start_in_demo: bool, ephemeral_mode: bool) -> (Self, Task<Message>) {
        let prefs = if ephemeral_mode {
            AppPreferences::default()
        } else {
            load_initial_preferences()
        };
        let (settings_path_display, data_dir_display, log_dir_display) = if ephemeral_mode {
            (
                "Disabled (--ephemeral mode)".into(),
                "Disabled (--ephemeral mode)".into(),
                "Disabled (--ephemeral mode)".into(),
            )
        } else {
            let resolved_paths = ykg_core::AppPaths::resolve().ok();
            (
                resolved_paths
                    .as_ref()
                    .map(|p| p.settings_file().display().to_string())
                    .unwrap_or_else(|| "OS config directory unavailable".into()),
                resolved_paths
                    .as_ref()
                    .map(|p| p.data_dir.display().to_string())
                    .unwrap_or_else(|| "OS data directory unavailable".into()),
                resolved_paths
                    .as_ref()
                    .map(|p| p.log_dir.display().to_string())
                    .unwrap_or_else(|| "OS log directory unavailable".into()),
            )
        };

        #[cfg(test)]
        let initial_backend = if _start_in_demo {
            BackendMode::MockFixtures
        } else {
            BackendMode::LiveHardware
        };
        #[cfg(not(test))]
        let initial_backend = BackendMode::LiveHardware;

        #[cfg(test)]
        let mock_provider = MockDeviceProvider::default();
        let system_provider = SystemDeviceProvider::new();
        let policies = builtin_policies();
        let selected_policy_id = if policies.iter().any(|p| p.id == prefs.selected_policy_id) {
            prefs.selected_policy_id.clone()
        } else {
            policies
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_else(|| "general-security".into())
        };

        let mut profiles = builtin_profiles();
        if !ephemeral_mode && let Some(dir) = custom_profiles_dir() {
            for custom in load_custom_profiles_from_dir(&dir) {
                if !profiles.iter().any(|p| p.id == custom.id) {
                    profiles.push(custom);
                }
            }
        }
        let wizard_profile_id = profiles
            .get(2)
            .or_else(|| profiles.first())
            .map(|p| p.id.clone())
            .unwrap_or_else(|| "personal-security".into());

        let mut app = Self {
            page: NavPage::Overview,
            app_tab: AppTab::OpenPgp,
            security_tab: SecurityTab::Advisories,
            profiles_reports_tab: ProfilesReportsTab::Profiles,
            mode: prefs.operating_mode,
            theme: prefs.theme,
            system_is_dark: true,
            ephemeral_mode,
            backend_mode: initial_backend,
            hotplug_watch_enabled: prefs.hotplug_watch_enabled,
            live_scan_in_flight: false,
            manual_scan_in_flight: false,
            show_technical_details: false,
            #[cfg(test)]
            mock_provider,
            system_provider,
            devices: Vec::new(),
            selected_serial: None,
            backup_compare_serial: None,
            capabilities: None,
            advisory_catalog: bundled_advisory_catalog(),
            advisory_feed_url: prefs.advisory_feed_url.clone(),
            advisory_feed_url_input: prefs.advisory_feed_url,
            advisory_url_error: None,
            advisory_pubkey_b64: String::new(),
            matched_advisories: Vec::new(),
            policies,
            selected_policy_id,
            policy_report: None,
            pqc_assessment: None,
            profiles,
            custom_profile_editor: text_editor::Content::new(),
            custom_profile_error: None,
            wizard_step: 1,
            wizard_target_key_count: 1,
            wizard_current_key_index: 1,
            wizard_provisioned_serials: Vec::new(),
            wizard_awaiting_key_swap: false,
            wizard_profile_id,
            wizard_algorithm: CryptoAlgorithm::NistP384,
            wizard_include_piv_9a: false,
            identity: UserIdentity {
                full_name: "Alex Developer".into(),
                primary_email: "alex@example.com".into(),
                comment: "YubiKey 5".into(),
                additional_emails: Vec::new(),
                expiry: "2y".into(),
                prefer_air_gapped: true,
                photo_id_path: None,
            },
            openpgp_photo_meta: None,
            openpgp_photo_error: None,
            wizard_admin_pin: String::new(),
            wizard_new_pin: String::new(),
            show_wizard_pins: false,
            wizard_acknowledged: false,
            current_plan: None,
            last_execution: None,
            openpgp_commands: None,
            subkey_loader_key_id: String::new(),
            subkey_loader_count: 2,
            subkey_loader_plan: None,
            subkey_loader_error: None,
            openpgp_kdf_admin_pin: String::new(),
            openpgp_kdf_error: None,
            openpgp_cur_pin: String::new(),
            openpgp_new_pin: String::new(),
            openpgp_confirm_pin: String::new(),
            show_openpgp_pins: false,
            openpgp_pin_error: None,
            piv_cur_mgmt_key: String::new(),
            piv_new_mgmt_key: String::new(),
            show_piv_keys: false,
            piv_mgmt_error: None,
            piv_csr_slot: "9a".into(),
            piv_csr_algorithm: CryptoAlgorithm::NistP384,
            piv_csr_cn: "workstation.example.internal".into(),
            piv_csr_org: "Example Organization".into(),
            piv_csr_plan: None,
            piv_pem_editor: text_editor::Content::new(),
            piv_pem_error: None,
            piv_pem_inspection: None,
            fido_new_pin: String::new(),
            fido_confirm_pin: String::new(),
            show_fido_pins: false,
            fido_pin_error: None,
            ssh_key_name: "workstation".into(),
            ssh_algorithm: CryptoAlgorithm::Ed25519,
            ssh_resident: true,
            ssh_verify_required: true,
            ssh_plan: None,
            pending_reset_plan: None,
            reset_typed_phrase: String::new(),
            reset_acknowledged: false,
            ephemeral_passphrase: None,
            redact_serial_in_reports: prefs.redact_serial_in_reports,
            report_data: None,
            report_preview: String::new(),
            report_preview_format: ReportFormat::Markdown,
            report_show_raw: false,
            settings_path_display,
            data_dir_display,
            log_dir_display,
            activity_log: Vec::new(),
            diagnostics: PlatformDiagnostics {
                os_name: std::env::consts::OS.into(),
                arch: std::env::consts::ARCH.into(),
                checks: Vec::new(),
                platform_notes: Vec::new(),
            },
            status_notice: None,
        };

        let mut startup_tasks = vec![
            spawn_diagnostics_task(),
            iced::system::theme().map(Message::SystemThemeChanged),
        ];
        #[cfg(test)]
        if _start_in_demo {
            app.refresh_mock_devices();
        } else {
            startup_tasks.push(app.spawn_live_scan(false, false));
        }
        #[cfg(not(test))]
        {
            startup_tasks.push(app.spawn_live_scan(false, false));
        }
        app.recompute_report_preview(ReportFormat::Markdown);
        (app, Task::batch(startup_tasks))
    }

    /// Active subscriptions: live OS theme changes, keyboard shortcuts, and optional USB hot-plug.
    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            iced::system::theme_changes().map(Message::SystemThemeChanged),
            keyboard::listen().filter_map(map_keyboard_shortcut),
        ];
        if self.backend_mode == BackendMode::LiveHardware && self.hotplug_watch_enabled {
            subs.push(iced::time::every(Duration::from_secs(8)).map(|_| Message::HotplugTick));
        }
        Subscription::batch(subs)
    }

    pub fn tokens(&self) -> ThemeTokens {
        resolve_tokens(self.theme, self.system_is_dark)
    }

    pub fn title(&self) -> String {
        match self.selected_device() {
            Some(dev) => format!("YubiKey Gen - {} (#{})", dev.model, dev.serial),
            None => "YubiKey Gen".to_string(),
        }
    }

    pub fn theme(&self) -> iced::Theme {
        build_iced_theme(self.theme, self.system_is_dark)
    }

    pub fn selected_device(&self) -> Option<&YubiKeyDevice> {
        let serial = self.selected_serial.as_deref()?;
        self.devices.iter().find(|d| d.serial == serial)
    }

    pub fn device_choices(&self) -> Vec<DeviceChoice> {
        self.devices
            .iter()
            .map(|d| DeviceChoice {
                serial: d.serial.clone(),
                label: format!("{} (#{}, v{})", d.model, d.serial, d.firmware),
            })
            .collect()
    }

    pub fn selected_device_choice(&self) -> Option<DeviceChoice> {
        let dev = self.selected_device()?;
        Some(DeviceChoice {
            serial: dev.serial.clone(),
            label: format!("{} (#{}, v{})", dev.model, dev.serial, dev.firmware),
        })
    }

    pub fn backup_compare_device(&self) -> Option<&YubiKeyDevice> {
        let serial = self.backup_compare_serial.as_deref()?;
        self.devices.iter().find(|d| d.serial == serial)
    }

    pub fn active_policy(&self) -> &CryptographicPolicy {
        self.policies
            .iter()
            .find(|p| p.id == self.selected_policy_id)
            .unwrap_or(&self.policies[0])
    }

    pub fn active_wizard_profile(&self) -> &ConfigurationProfile {
        self.profiles
            .iter()
            .find(|p| p.id == self.wizard_profile_id)
            .unwrap_or(&self.profiles[0])
    }

    fn current_preferences(&self) -> AppPreferences {
        AppPreferences {
            operating_mode: self.mode,
            theme: self.theme,
            redact_serial_in_reports: self.redact_serial_in_reports,
            selected_policy_id: self.selected_policy_id.clone(),
            advisory_feed_url: self.advisory_feed_url.clone(),
            hotplug_watch_enabled: self.hotplug_watch_enabled,
        }
    }

    fn persist_preferences(&self) {
        #[cfg(not(test))]
        if !self.ephemeral_mode
            && let Some(path) = ykg_core::default_settings_path()
        {
            let _ = ykg_core::save_preferences_to_path(&path, &self.current_preferences());
        }
    }

    fn sync_backup_compare_default(&mut self) {
        let valid = self
            .backup_compare_serial
            .as_ref()
            .is_some_and(|s| self.devices.iter().any(|d| &d.serial == s));
        if !valid {
            self.backup_compare_serial = self
                .devices
                .iter()
                .find(|d| Some(d.serial.as_str()) != self.selected_serial.as_deref())
                .or_else(|| self.devices.first())
                .map(|d| d.serial.clone());
        }
    }

    #[cfg(test)]
    fn refresh_mock_devices(&mut self) {
        match self.mock_provider.discover_devices() {
            Ok(list) => {
                self.devices = list;
                let keep_existing = self
                    .selected_serial
                    .as_ref()
                    .is_some_and(|s| self.devices.iter().any(|d| &d.serial == s));
                if !keep_existing {
                    self.selected_serial = self.devices.first().map(|d| d.serial.clone());
                }
                self.sync_backup_compare_default();
                self.recompute_device_assessments();
                self.activity_log.insert(
                    0,
                    ActivityLogEntry::sanitized(
                        LogLevel::Info,
                        self.selected_serial.as_deref(),
                        self.redact_serial_in_reports,
                        "Device Discovery",
                        "Completed",
                        None,
                        format!("Loaded {} mock YubiKey fixture(s).", self.devices.len()),
                    ),
                );
            }
            Err(err) => {
                self.status_notice = Some((true, format!("{err} {}", err.user_guidance())));
            }
        }
    }

    fn spawn_live_scan(&mut self, is_hotplug: bool, announce: bool) -> Task<Message> {
        if self.live_scan_in_flight {
            return Task::none();
        }
        self.live_scan_in_flight = true;
        if !is_hotplug {
            self.manual_scan_in_flight = true;
        }
        let provider = self.system_provider.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || provider.discover_devices().unwrap_or_default())
                    .await
                    .unwrap_or_default()
            },
            move |devices| Message::LiveScanCompleted {
                is_hotplug,
                announce,
                devices,
            },
        )
    }

    fn apply_live_scan_results(
        &mut self,
        is_hotplug: bool,
        announce: bool,
        discovered: Vec<YubiKeyDevice>,
    ) {
        self.live_scan_in_flight = false;
        self.manual_scan_in_flight = false;
        if self.backend_mode != BackendMode::LiveHardware {
            return;
        }
        if is_hotplug {
            let mut old_serials: Vec<&str> =
                self.devices.iter().map(|d| d.serial.as_str()).collect();
            let mut new_serials: Vec<&str> = discovered.iter().map(|d| d.serial.as_str()).collect();
            old_serials.sort_unstable();
            new_serials.sort_unstable();
            if old_serials == new_serials {
                return;
            }
        }

        let was_awaiting_swap = self.wizard_awaiting_key_swap;
        self.devices = discovered;
        let keep_existing = self
            .selected_serial
            .as_ref()
            .is_some_and(|s| self.devices.iter().any(|d| &d.serial == s));
        if was_awaiting_swap {
            if let Some(next_dev) = self
                .devices
                .iter()
                .find(|d| !self.wizard_provisioned_serials.contains(&d.serial))
            {
                self.selected_serial = Some(next_dev.serial.clone());
                self.pending_reset_plan = None;
            } else if !keep_existing {
                self.selected_serial = self.devices.first().map(|d| d.serial.clone());
                self.pending_reset_plan = None;
            }
        } else if !keep_existing {
            self.selected_serial = self.devices.first().map(|d| d.serial.clone());
            self.pending_reset_plan = None;
        }

        let mut swapped_to_new_key: Option<(String, String)> = None;
        if let Some(active_dev) = self.selected_device().cloned()
            && !self.wizard_provisioned_serials.contains(&active_dev.serial)
        {
            if self.wizard_awaiting_key_swap {
                self.wizard_awaiting_key_swap = false;
                swapped_to_new_key =
                    Some((active_dev.model.to_string(), active_dev.serial.clone()));
            }
            if !self.wizard_provisioned_serials.is_empty() && self.wizard_target_key_count > 1 {
                let expected_idx = ((self.wizard_provisioned_serials.len() as u8) + 1)
                    .min(self.wizard_target_key_count);
                if self.wizard_current_key_index < expected_idx {
                    self.wizard_current_key_index = expected_idx;
                }
            }
        }

        self.sync_backup_compare_default();
        self.recompute_device_assessments();
        self.rebuild_wizard_plan();
        self.recompute_report_preview(self.report_preview_format);
        self.activity_log.insert(
            0,
            ActivityLogEntry::sanitized(
                LogLevel::Info,
                self.selected_serial.as_deref(),
                self.redact_serial_in_reports,
                if is_hotplug {
                    "USB Hot-Plug Event"
                } else {
                    "Device Discovery"
                },
                "Completed",
                None,
                format!("Detected {} connected YubiKey(s).", self.devices.len()),
            ),
        );
        if let Some((model, serial)) = swapped_to_new_key {
            self.status_notice = Some((
                false,
                format!(
                    "YubiKey {} of {} detected: {} (#{}). Ready to continue setup.",
                    self.wizard_current_key_index, self.wizard_target_key_count, model, serial
                ),
            ));
        } else if announce {
            self.status_notice = if self.devices.is_empty() {
                Some((
                    false,
                    "No YubiKey detected. Connect a device via USB or NFC and try again.".into(),
                ))
            } else {
                Some((
                    false,
                    format!("Connected: {} YubiKey(s) detected.", self.devices.len()),
                ))
            };
        }
    }

    fn refresh_current_mode_task(&mut self, announce: bool) -> Task<Message> {
        match self.backend_mode {
            #[cfg(test)]
            BackendMode::MockFixtures => {
                self.refresh_mock_devices();
                self.recompute_report_preview(self.report_preview_format);
                Task::none()
            }
            BackendMode::LiveHardware => self.spawn_live_scan(false, announce),
        }
    }

    fn execute_single_op(&mut self, request: DeviceOperationRequest) {
        let Some(dev) = self.selected_device().cloned() else {
            self.status_notice = Some((
                true,
                "No YubiKey selected. Connect a device before running this action.".into(),
            ));
            return;
        };
        let res = match self.backend_mode {
            #[cfg(test)]
            BackendMode::MockFixtures => self.mock_provider.execute_operation(&dev.serial, request),
            BackendMode::LiveHardware => {
                self.system_provider.execute_operation(&dev.serial, request)
            }
        };
        match res {
            Ok(outcome) => {
                self.activity_log.insert(
                    0,
                    ActivityLogEntry::sanitized(
                        LogLevel::Info,
                        Some(&dev.serial),
                        self.redact_serial_in_reports,
                        outcome.operation_summary,
                        "Completed",
                        None,
                        outcome.detail.clone(),
                    ),
                );
                self.status_notice = Some((false, outcome.detail));
                #[cfg(test)]
                if self.backend_mode == BackendMode::MockFixtures {
                    self.refresh_mock_devices();
                }
            }
            Err(err) => {
                self.status_notice = Some((true, format!("{err} {}", err.user_guidance())));
            }
        }
    }

    fn recompute_device_assessments(&mut self) {
        let count = self.devices.len();
        let policy = self.active_policy().clone();
        if let Some(dev) = self.selected_device().cloned() {
            self.capabilities = Some(resolve_capabilities(&dev));
            self.matched_advisories =
                match_advisories_for_device(&dev, &self.advisory_catalog, count);
            self.policy_report = Some(evaluate_device_policy(&dev, &policy));
            self.pqc_assessment = Some(assess_device_pqc(&dev));
        } else {
            self.capabilities = None;
            self.matched_advisories.clear();
            self.policy_report = None;
            self.pqc_assessment = None;
        }
    }

    fn rebuild_wizard_plan(&mut self) {
        if let Some(dev) = self.selected_device().cloned() {
            let profile = self.active_wizard_profile().clone();
            let policy = self.active_policy().clone();
            self.current_plan = Some(build_plan_from_profile(
                &dev,
                &profile,
                &policy,
                self.wizard_algorithm,
                self.wizard_include_piv_9a,
            ));
        } else {
            self.current_plan = None;
        }
    }

    fn recompute_report_preview(&mut self, fmt: ReportFormat) {
        self.report_preview_format = fmt;
        let Some(dev) = self.selected_device().cloned() else {
            self.report_data = None;
            self.report_preview =
                "Connect a YubiKey to preview and export a sanitized configuration report.".into();
            return;
        };
        let pqc = self
            .pqc_assessment
            .clone()
            .unwrap_or_else(|| assess_device_pqc(&dev));
        let notes = self
            .last_execution
            .as_ref()
            .map(|e| vec![e.post_verify_summary.clone()])
            .unwrap_or_default();
        let report = build_sanitized_report(
            &dev,
            self.matched_advisories.clone(),
            self.policy_report.clone(),
            pqc,
            notes,
            self.redact_serial_in_reports,
        );
        self.report_preview = match fmt {
            ReportFormat::Markdown => export_markdown(&report),
            ReportFormat::Json => export_json(&report).unwrap_or_else(|e| format!("Error: {e}")),
            ReportFormat::Html => export_html(&report),
        };
        self.report_data = Some(report);
    }

    /// Returns whether the active wizard plan requires an OpenPGP Admin PIN.
    pub fn wizard_requires_openpgp_admin_pin(&self) -> bool {
        self.current_plan.as_ref().is_some_and(|p| {
            p.steps.iter().any(|s| {
                matches!(
                    s.action,
                    PlannedActionKind::EnableOpenPgpKdf
                        | PlannedActionKind::SetOpenPgpTouchPolicy { .. }
                )
            })
        })
    }

    /// Returns whether the active wizard plan requires setting an initial FIDO2 PIN.
    pub fn wizard_requires_fido2_pin(&self) -> bool {
        self.current_plan.as_ref().is_some_and(|p| {
            p.steps
                .iter()
                .any(|s| matches!(s.action, PlannedActionKind::SetFido2Pin))
        })
    }

    /// Minimum FIDO2 PIN length reported by the selected device (CTAP2 default is 4).
    pub fn wizard_min_fido2_pin_len(&self) -> usize {
        self.selected_device()
            .and_then(|d| d.fido2.as_ref())
            .map(|f| usize::from(f.min_pin_length.max(4)))
            .unwrap_or(4)
    }

    /// Returns an inline validation message for the OpenPGP Admin PIN on Step 4, if missing or too short.
    pub fn wizard_admin_pin_error(&self) -> Option<String> {
        if !self.wizard_requires_openpgp_admin_pin() {
            return None;
        }
        let len = self.wizard_admin_pin.chars().count();
        if len == 0 {
            Some(
                "Enter your OpenPGP Admin PIN (default on a brand-new YubiKey is 12345678).".into(),
            )
        } else if len < 8 {
            Some(format!(
                "OpenPGP Admin PIN must be at least 8 characters (currently {len})."
            ))
        } else {
            None
        }
    }

    /// Returns an inline validation message for the new FIDO2 PIN on Step 4, if missing or too short.
    pub fn wizard_fido2_pin_error(&self) -> Option<String> {
        if !self.wizard_requires_fido2_pin() {
            return None;
        }
        let min_len = self.wizard_min_fido2_pin_len();
        let len = self.wizard_new_pin.chars().count();
        if len == 0 {
            Some(format!(
                "Enter a new FIDO2 PIN (at least {min_len} characters; 6+ recommended)."
            ))
        } else if len < min_len {
            Some(format!(
                "FIDO2 PIN must be at least {min_len} characters (currently {len})."
            ))
        } else {
            None
        }
    }

    /// Returns true if all credentials required to execute the current plan are present and valid.
    pub fn wizard_credentials_valid(&self) -> bool {
        self.wizard_admin_pin_error().is_none() && self.wizard_fido2_pin_error().is_none()
    }

    /// Returns true if Step 1 is currently blocked waiting for a connected or swapped YubiKey.
    pub fn wizard_step1_blocked(&self) -> bool {
        let Some(dev) = self.selected_device() else {
            return true;
        };
        self.wizard_provisioned_serials.contains(&dev.serial)
    }

    /// Summarizes existing on-device configuration (keys, PINs, KDF, touch policies) so users
    /// setting up a previously used YubiKey can choose to keep settings or reset before continuing.
    pub fn detect_existing_device_config(dev: &YubiKeyDevice) -> Vec<String> {
        let mut items = Vec::new();
        if let Some(pgp) = &dev.openpgp {
            if pgp.kdf_enabled {
                items.push("OpenPGP KDF is already enabled".into());
            }
            let occupied = pgp.slots.iter().filter(|s| s.occupied).count();
            if occupied > 0 {
                items.push(format!("OpenPGP has {occupied} occupied key slot(s)"));
            }
            if pgp
                .slots
                .iter()
                .any(|s| !matches!(s.touch_policy, TouchPolicy::Off | TouchPolicy::NotSupported))
            {
                items.push("OpenPGP touch policies are already configured".into());
            }
            if pgp.pin_retries.admin_or_puk_retries.is_some_and(|r| r < 3) {
                items.push(
                    "OpenPGP Admin PIN has reduced retries (custom Admin PIN may be set)".into(),
                );
            }
        }
        if let Some(fido) = &dev.fido2 {
            if fido.pin_set {
                items.push("FIDO2 PIN is already set".into());
            }
            if !fido.resident_credentials.is_empty() {
                items.push(format!(
                    "FIDO2 has {} discoverable credential(s)",
                    fido.resident_credentials.len()
                ));
            }
        }
        if let Some(piv) = &dev.piv {
            let occupied = piv.slots.iter().filter(|s| s.occupied).count();
            if occupied > 0 {
                items.push(format!("PIV has {occupied} occupied slot(s)"));
            }
            if !piv.management_key_default {
                items.push("PIV uses a custom management key".into());
            }
        }
        items
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Navigate(page) => {
                self.page = page;
                if page == NavPage::GuidedSetup {
                    self.rebuild_wizard_plan();
                } else if page == NavPage::ProfilesReports
                    && self.profiles_reports_tab == ProfilesReportsTab::ReportsLog
                {
                    self.recompute_report_preview(self.report_preview_format);
                }
            }
            Message::SelectAppTab(tab) => {
                self.page = NavPage::Applications;
                self.app_tab = tab;
            }
            Message::SelectSecurityTab(tab) => {
                self.page = NavPage::Security;
                self.security_tab = tab;
            }
            Message::SelectProfilesReportsTab(tab) => {
                self.page = NavPage::ProfilesReports;
                self.profiles_reports_tab = tab;
                if tab == ProfilesReportsTab::ReportsLog {
                    self.recompute_report_preview(self.report_preview_format);
                }
            }
            Message::SetMode(mode) => {
                self.mode = mode;
                self.persist_preferences();
                self.status_notice = Some((false, format!("Experience level set to {mode}.")));
            }
            Message::SetTheme(theme) => {
                self.theme = theme;
                self.persist_preferences();
            }
            Message::SystemThemeChanged(mode) => {
                self.system_is_dark = mode != SystemThemeMode::Light;
            }
            Message::HandleEscape => {
                if self.pending_reset_plan.is_some() {
                    self.pending_reset_plan = None;
                    self.reset_typed_phrase.clear();
                    self.reset_acknowledged = false;
                    self.status_notice =
                        Some((false, "Reset cancelled. No changes were made.".into()));
                } else {
                    self.status_notice = None;
                }
            }
            Message::FocusNext => return operation::focus_next(),
            Message::FocusPrevious => return operation::focus_previous(),
            Message::CopyToClipboard { label, content } => {
                self.status_notice = Some((false, format!("{label} copied to clipboard.")));
                return iced::clipboard::write(content);
            }
            Message::ToggleTechnicalDetails => {
                self.show_technical_details = !self.show_technical_details;
            }
            Message::RefreshDevices => {
                return self.refresh_current_mode_task(true);
            }
            Message::HotplugTick => {
                if self.backend_mode == BackendMode::LiveHardware {
                    return self.spawn_live_scan(true, false);
                }
            }
            Message::LiveScanCompleted {
                is_hotplug,
                announce,
                devices,
            } => {
                self.apply_live_scan_results(is_hotplug, announce, devices);
            }
            Message::DiagnosticsLoaded(diag) => {
                self.diagnostics = diag;
            }
            Message::SelectDevice(serial) => {
                self.select_serial(serial);
            }
            Message::SelectDeviceChoice(choice) => {
                self.select_serial(choice.serial);
            }
            Message::SelectBackupCompareDevice(serial) => {
                self.backup_compare_serial = Some(serial);
            }
            Message::WizardSetKeyCount(count) => {
                let clamped = count.clamp(1, 5);
                self.wizard_target_key_count = clamped;
                if self.wizard_provisioned_serials.is_empty() {
                    self.wizard_current_key_index = 1;
                    self.wizard_awaiting_key_swap = false;
                } else {
                    let next_idx = ((self.wizard_provisioned_serials.len() as u8) + 1).min(clamped);
                    if self.wizard_current_key_index < next_idx {
                        self.wizard_current_key_index = next_idx;
                    } else if self.wizard_current_key_index > clamped {
                        self.wizard_current_key_index = clamped;
                    }
                    if let Some(dev) = self.selected_device()
                        && !self.wizard_provisioned_serials.contains(&dev.serial)
                    {
                        self.wizard_awaiting_key_swap = false;
                    }
                }
                self.subkey_loader_count = clamped;
            }
            Message::WizardStartMultiKeySetup(count) => {
                let clamped = count.clamp(2, 5);
                self.wizard_target_key_count = clamped;
                self.wizard_current_key_index = 1;
                self.wizard_provisioned_serials.clear();
                self.wizard_awaiting_key_swap = false;
                self.wizard_step = 1;
                self.wizard_acknowledged = false;
                self.last_execution = None;
                self.subkey_loader_count = clamped;
                self.page = NavPage::GuidedSetup;
                self.rebuild_wizard_plan();
            }
            Message::WizardAdvanceToNextYubiKey => {
                if self.wizard_current_key_index < self.wizard_target_key_count {
                    self.wizard_current_key_index += 1;
                }
                self.wizard_step = 1;
                self.wizard_acknowledged = false;
                self.last_execution = None;
                self.wizard_awaiting_key_swap = true;

                // If another physical YubiKey is already connected and not yet provisioned, select it automatically.
                if let Some(next_dev) = self
                    .devices
                    .iter()
                    .find(|d| !self.wizard_provisioned_serials.contains(&d.serial))
                    .cloned()
                {
                    self.select_serial(next_dev.serial.clone());
                    self.wizard_awaiting_key_swap = false;
                    self.status_notice = Some((
                        false,
                        format!(
                            "Selected {} (#{}) for Key {} of {}. Confirm device details and continue.",
                            next_dev.model,
                            next_dev.serial,
                            self.wizard_current_key_index,
                            self.wizard_target_key_count
                        ),
                    ));
                    return Task::none();
                }

                self.status_notice = Some((
                    false,
                    format!(
                        "Unplug your previous YubiKey, insert YubiKey {} of {}, and click Refresh.",
                        self.wizard_current_key_index, self.wizard_target_key_count
                    ),
                ));
                return self.refresh_current_mode_task(false);
            }
            Message::WizardCancelAndRestart => {
                self.wizard_admin_pin.clear();
                self.wizard_new_pin.clear();
                self.show_wizard_pins = false;
                self.wizard_current_key_index = 1;
                self.wizard_provisioned_serials.clear();
                self.wizard_awaiting_key_swap = false;
                self.wizard_step = 1;
                self.wizard_acknowledged = false;
                self.last_execution = None;
                self.rebuild_wizard_plan();
                self.status_notice = Some((
                    false,
                    "Guided Setup canceled and reset to Step 1. No further changes were applied."
                        .into(),
                ));
            }
            Message::WizardGoToStep(target) => {
                self.wizard_step = target.clamp(1, 6);
                self.rebuild_wizard_plan();
            }
            Message::WizardSelectProfile(id) => {
                self.wizard_profile_id = id;
                self.rebuild_wizard_plan();
            }
            Message::WizardSetAlgorithm(alg) => {
                self.wizard_algorithm = alg;
                self.rebuild_wizard_plan();
            }
            Message::WizardTogglePivKeygen(v) => {
                self.wizard_include_piv_9a = v;
                self.rebuild_wizard_plan();
            }
            Message::WizardStepNext => {
                if self.wizard_step == 1 && self.wizard_step1_blocked() {
                    self.status_notice = Some((
                        true,
                        if self.selected_device().is_none() {
                            "Connect a YubiKey and click Refresh before continuing.".into()
                        } else {
                            format!(
                                "Unplug the already-configured YubiKey, insert YubiKey {} of {}, and click Refresh before continuing.",
                                self.wizard_current_key_index, self.wizard_target_key_count
                            )
                        },
                    ));
                    return Task::none();
                }
                if self.wizard_step == 4 {
                    self.rebuild_wizard_plan();
                    if let Some(err) = self
                        .wizard_fido2_pin_error()
                        .or_else(|| self.wizard_admin_pin_error())
                    {
                        self.status_notice = Some((
                            true,
                            format!(
                                "{err} Fix the PIN above, or choose 'Continue (Preview only)' to inspect the plan without writing to hardware."
                            ),
                        ));
                        return Task::none();
                    }
                }
                if self.wizard_step < 5 {
                    self.wizard_step += 1;
                    self.rebuild_wizard_plan();
                }
            }
            Message::WizardStepNextPreviewOnly => {
                if self.wizard_step == 4 {
                    self.wizard_step = 5;
                    self.rebuild_wizard_plan();
                    self.status_notice = Some((
                        false,
                        "Proceeding to Step 5 for Preview only. Applying changes requires valid credentials.".into(),
                    ));
                }
            }
            Message::WizardStepBack => {
                if self.wizard_step > 1 {
                    self.wizard_step -= 1;
                }
            }
            Message::WizardSetIdentityName(v) => self.identity.full_name = v,
            Message::WizardSetIdentityEmail(v) => self.identity.primary_email = v,
            Message::WizardSetIdentityComment(v) => self.identity.comment = v,
            Message::WizardSetIdentityExpiry(v) => self.identity.expiry = v,
            Message::WizardToggleAirGap(v) => self.identity.prefer_air_gapped = v,
            Message::ChooseOpenPgpPhoto => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Select OpenPGP Photo ID (JPEG)")
                            .add_filter("JPEG Image", &["jpg", "jpeg"])
                            .pick_file()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::OpenPgpPhotoPicked,
                );
            }
            Message::OpenPgpPhotoPicked(Some(path)) => match validate_openpgp_photo_file(&path) {
                Ok(meta) => {
                    self.identity.photo_id_path = Some(meta.path.clone());
                    self.openpgp_photo_error = None;
                    let notice = format!(
                        "Attached '{}' ({:.1} KB) to OpenPGP plan. Remember to strip EXIF metadata before running 'addphoto'.",
                        meta.file_name,
                        meta.size_bytes as f64 / 1024.0
                    );
                    self.openpgp_photo_meta = Some(meta);
                    self.status_notice = Some((false, notice));
                }
                Err(err) => {
                    self.openpgp_photo_error = Some(format!("{err}"));
                }
            },
            Message::OpenPgpPhotoPicked(None) => {}
            Message::ClearOpenPgpPhoto => {
                self.identity.photo_id_path = None;
                self.openpgp_photo_meta = None;
                self.openpgp_photo_error = None;
            }
            Message::WizardSetAdminPin(v) => self.wizard_admin_pin = v,
            Message::WizardSetNewFidoPin(v) => self.wizard_new_pin = v,
            Message::ToggleWizardPinsVisible => {
                self.show_wizard_pins = !self.show_wizard_pins;
            }
            Message::WizardToggleAcknowledge(v) => self.wizard_acknowledged = v,
            Message::WizardRunDryRun => {
                self.rebuild_wizard_plan();
                if let Some(plan) = &self.current_plan {
                    let report = execute_dry_run(plan);
                    for entry in &report.activity_entries {
                        self.activity_log.insert(0, entry.clone());
                    }
                    self.last_execution = Some(report);
                    self.wizard_step = 6;
                    self.status_notice = Some((
                        false,
                        "Preview complete. No changes were written to your YubiKey.".into(),
                    ));
                }
            }
            Message::WizardExecuteApproved => {
                self.rebuild_wizard_plan();
                let Some(plan) = self.current_plan.clone() else {
                    self.status_notice = Some((true, "No setup plan is available.".into()));
                    return Task::none();
                };
                if !self.wizard_acknowledged {
                    self.status_notice = Some((
                        true,
                        "Confirm the target YubiKey checkbox before applying changes.".into(),
                    ));
                    return Task::none();
                }
                if let Some(err) = self
                    .wizard_admin_pin_error()
                    .or_else(|| self.wizard_fido2_pin_error())
                {
                    self.last_execution = None;
                    self.wizard_step = 4;
                    self.status_notice = Some((
                        true,
                        format!("{err} (PIN fields are cleared after each run for security.)"),
                    ));
                    return Task::none();
                }

                self.last_execution = None;
                let approval = ExecutionApproval {
                    plan_id: plan.plan_id,
                    confirmed_serial: plan.target_serial.clone(),
                    acknowledged_irreversible: self.wizard_acknowledged,
                    typed_confirmation_phrase: None,
                    admin_pin: (!self.wizard_admin_pin.is_empty())
                        .then(|| SecretText::new(self.wizard_admin_pin.clone())),
                    current_pin: None,
                    new_pin: (!self.wizard_new_pin.is_empty())
                        .then(|| SecretText::new(self.wizard_new_pin.clone())),
                    current_mgmt_key: None,
                    new_mgmt_key: None,
                };
                self.wizard_admin_pin.clear();
                self.wizard_new_pin.clear();
                self.show_wizard_pins = false;

                let exec_res = match self.backend_mode {
                    #[cfg(test)]
                    BackendMode::MockFixtures => {
                        execute_approved_plan(&self.mock_provider, &plan, &approval)
                    }
                    BackendMode::LiveHardware => {
                        execute_approved_plan(&self.system_provider, &plan, &approval)
                    }
                };
                match exec_res {
                    Ok(report) => {
                        for entry in &report.activity_entries {
                            self.activity_log.insert(0, entry.clone());
                        }
                        if report.completed_all
                            && !self
                                .wizard_provisioned_serials
                                .contains(&plan.target_serial)
                        {
                            self.wizard_provisioned_serials
                                .push(plan.target_serial.clone());
                        }
                        self.wizard_awaiting_key_swap = false;
                        self.status_notice =
                            Some((!report.completed_all, report.post_verify_summary.clone()));
                        self.last_execution = Some(report);
                        self.wizard_step = 6;
                        return self.refresh_current_mode_task(false);
                    }
                    Err(err) => {
                        self.status_notice = Some((true, format!("{err} {}", err.user_guidance())));
                    }
                }
            }
            Message::GenerateOpenPgpPlan => {
                match build_openpgp_commands(
                    &self.identity,
                    self.wizard_algorithm,
                    self.wizard_algorithm,
                ) {
                    Ok(plan) => {
                        self.openpgp_commands = Some(plan);
                        self.status_notice = Some((
                            false,
                            "Offline OpenPGP key setup commands are ready.".into(),
                        ));
                    }
                    Err(err) => {
                        self.status_notice = Some((true, err.user_guidance()));
                    }
                }
            }
            Message::SetSubkeyLoaderKeyId(v) => {
                self.subkey_loader_key_id = v;
                self.subkey_loader_error = None;
            }
            Message::SetSubkeyLoaderCount(count) => {
                self.subkey_loader_count = count.clamp(1, 5);
                if self.subkey_loader_plan.is_some()
                    && !self.subkey_loader_key_id.trim().is_empty()
                    && let Ok(plan) = build_multi_yubikey_subkey_plan(
                        &self.subkey_loader_key_id,
                        self.subkey_loader_count,
                    )
                {
                    self.subkey_loader_plan = Some(plan);
                }
            }
            Message::GenerateSubkeyLoaderPlan => {
                match build_multi_yubikey_subkey_plan(
                    &self.subkey_loader_key_id,
                    self.subkey_loader_count,
                ) {
                    Ok(plan) => {
                        let count = plan.total_yubikeys;
                        self.subkey_loader_plan = Some(plan);
                        self.subkey_loader_error = None;
                        self.status_notice = Some((
                            false,
                            format!(
                                "Generated multi-YubiKey OpenPGP subkey transfer plan for {count} YubiKey(s)."
                            ),
                        ));
                    }
                    Err(err) => {
                        self.subkey_loader_plan = None;
                        self.subkey_loader_error = Some(format!("{err}"));
                    }
                }
            }
            Message::OpenPgpQuickTouchOn(slot_id) => {
                let admin_pin = if self.openpgp_kdf_admin_pin.is_empty() {
                    SecretText::new("12345678")
                } else {
                    SecretText::new(self.openpgp_kdf_admin_pin.clone())
                };
                self.openpgp_kdf_admin_pin.clear();
                self.show_openpgp_pins = false;
                self.execute_single_op(DeviceOperationRequest::SetOpenPgpTouchPolicy {
                    slot_id,
                    policy: TouchPolicy::On,
                    admin_pin,
                });
            }
            Message::SetOpenPgpKdfAdminPin(v) => {
                self.openpgp_kdf_admin_pin = v;
                self.openpgp_kdf_error = None;
            }
            Message::ExecuteEnableOpenPgpKdf => {
                if self.openpgp_kdf_admin_pin.len() < 8 {
                    self.openpgp_kdf_error =
                        Some("Enter your OpenPGP Admin PIN (at least 8 characters).".into());
                    return Task::none();
                }
                let admin_pin = SecretText::new(self.openpgp_kdf_admin_pin.clone());
                self.openpgp_kdf_admin_pin.clear();
                self.show_openpgp_pins = false;
                self.openpgp_kdf_error = None;
                self.execute_single_op(DeviceOperationRequest::SetOpenPgpKdf {
                    enabled: true,
                    admin_pin,
                });
            }
            Message::SetOpenPgpCurrentPin(v) => {
                self.openpgp_cur_pin = v;
                self.openpgp_pin_error = None;
            }
            Message::SetOpenPgpNewPin(v) => {
                self.openpgp_new_pin = v;
                self.openpgp_pin_error = None;
            }
            Message::SetOpenPgpConfirmPin(v) => {
                self.openpgp_confirm_pin = v;
                self.openpgp_pin_error = None;
            }
            Message::ToggleOpenPgpPinsVisible => {
                self.show_openpgp_pins = !self.show_openpgp_pins;
            }
            Message::ExecuteChangeOpenPgpPin => {
                let cur = self.openpgp_cur_pin.clone();
                let new_p = self.openpgp_new_pin.clone();
                let conf = self.openpgp_confirm_pin.clone();
                self.openpgp_cur_pin.clear();
                self.openpgp_new_pin.clear();
                self.openpgp_confirm_pin.clear();
                self.show_openpgp_pins = false;

                if new_p.len() < 6 {
                    self.openpgp_pin_error =
                        Some("Enter a new OpenPGP User PIN with at least 6 characters.".into());
                    return Task::none();
                }
                if new_p != conf {
                    self.openpgp_pin_error = Some(
                        "New PIN and confirmation do not match. No hardware attempt was made."
                            .into(),
                    );
                    return Task::none();
                }
                self.openpgp_pin_error = None;
                self.execute_single_op(DeviceOperationRequest::ChangePin {
                    app: YubiKeyApp::OpenPgp,
                    current_pin: SecretText::new(cur),
                    new_pin: SecretText::new(new_p),
                });
            }
            Message::SetPivCurrentMgmtKey(v) => {
                self.piv_cur_mgmt_key = v;
                self.piv_mgmt_error = None;
            }
            Message::SetPivNewMgmtKey(v) => {
                self.piv_new_mgmt_key = v;
                self.piv_mgmt_error = None;
            }
            Message::TogglePivKeysVisible => {
                self.show_piv_keys = !self.show_piv_keys;
            }
            Message::ExecuteUpgradePivMgmtKey => {
                let cur = self.piv_cur_mgmt_key.clone();
                let new_k = self.piv_new_mgmt_key.clone();
                self.piv_cur_mgmt_key.clear();
                self.piv_new_mgmt_key.clear();
                self.show_piv_keys = false;

                if new_k.trim().len() < 16 {
                    self.piv_mgmt_error = Some(
                        "Enter a replacement AES-256 management key (64 hex characters recommended)."
                            .into(),
                    );
                    return Task::none();
                }
                self.piv_mgmt_error = None;
                self.execute_single_op(DeviceOperationRequest::UpgradePivManagementKeyAes256 {
                    current_mgmt_key: SecretText::new(cur),
                    new_mgmt_key: SecretText::new(new_k),
                });
            }
            Message::SetPivCsrSlot(s) => self.piv_csr_slot = s,
            Message::SetPivCsrAlgorithm(alg) => self.piv_csr_algorithm = alg,
            Message::SetPivCsrCommonName(v) => self.piv_csr_cn = v,
            Message::SetPivCsrOrg(v) => self.piv_csr_org = v,
            Message::GeneratePivCsrPlan => {
                match build_piv_csr_plan(
                    &self.piv_csr_slot,
                    &self.piv_csr_cn,
                    &self.piv_csr_org,
                    self.piv_csr_algorithm,
                ) {
                    Ok(plan) => {
                        self.piv_csr_plan = Some(plan);
                        self.status_notice = Some((
                            false,
                            "PIV key generation and signing request commands are ready.".into(),
                        ));
                    }
                    Err(err) => {
                        self.status_notice = Some((true, format!("{err}")));
                    }
                }
            }
            Message::PivPemEditorAction(action) => {
                self.piv_pem_editor.perform(action);
                self.piv_pem_error = None;
            }
            Message::LoadPivPemFromFile => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Open Public X.509 Certificate or CSR (PEM)")
                            .add_filter("PEM Files", &["pem", "crt", "cer", "csr"])
                            .pick_file()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::PivPemFilePicked,
                );
            }
            Message::PivPemFilePicked(Some(path)) => match std::fs::read_to_string(&path) {
                Ok(content) => match inspect_public_pem(&content) {
                    Ok(res) => {
                        self.piv_pem_editor = text_editor::Content::with_text(&content);
                        self.piv_pem_inspection = Some(res);
                        self.piv_pem_error = None;
                        self.status_notice = Some((
                            false,
                            format!("Inspected public certificate from {}.", path.display()),
                        ));
                    }
                    Err(err) => {
                        self.piv_pem_inspection = None;
                        self.piv_pem_editor = text_editor::Content::new();
                        self.piv_pem_error = Some(format!("{err}"));
                    }
                },
                Err(e) => {
                    self.piv_pem_error = Some(format!("Unable to read file: {e}"));
                }
            },
            Message::PivPemFilePicked(None) => {}
            Message::InspectPivPem => {
                let raw = self.piv_pem_editor.text();
                match inspect_public_pem(&raw) {
                    Ok(res) => {
                        self.piv_pem_inspection = Some(res);
                        self.piv_pem_error = None;
                        self.status_notice = Some((
                            false,
                            "Public PEM parsed and SHA-256 fingerprint calculated.".into(),
                        ));
                    }
                    Err(err) => {
                        self.piv_pem_inspection = None;
                        if raw.contains("PRIVATE KEY") {
                            self.piv_pem_editor = text_editor::Content::new();
                        }
                        self.piv_pem_error = Some(format!("{err}"));
                    }
                }
            }
            Message::SetFidoNewPin(v) => {
                self.fido_new_pin = v;
                self.fido_pin_error = None;
            }
            Message::SetFidoConfirmPin(v) => {
                self.fido_confirm_pin = v;
                self.fido_pin_error = None;
            }
            Message::ToggleFidoPinsVisible => {
                self.show_fido_pins = !self.show_fido_pins;
            }
            Message::ExecuteSetFido2Pin => {
                let new_p = self.fido_new_pin.clone();
                let conf = self.fido_confirm_pin.clone();
                self.fido_new_pin.clear();
                self.fido_confirm_pin.clear();
                self.show_fido_pins = false;

                if new_p.len() < 6 {
                    self.fido_pin_error =
                        Some("Enter a FIDO2 PIN with at least 6 characters.".into());
                    return Task::none();
                }
                if new_p != conf {
                    self.fido_pin_error = Some(
                        "FIDO2 PIN and confirmation do not match. No hardware attempt was made."
                            .into(),
                    );
                    return Task::none();
                }
                self.fido_pin_error = None;
                self.execute_single_op(DeviceOperationRequest::SetFido2Pin {
                    new_pin: SecretText::new(new_p),
                });
            }
            Message::SetSshKeyName(v) => self.ssh_key_name = v,
            Message::SetSshAlgorithm(alg) => self.ssh_algorithm = alg,
            Message::ToggleSshResident(v) => self.ssh_resident = v,
            Message::ToggleSshVerifyRequired(v) => self.ssh_verify_required = v,
            Message::GenerateSshPlan => {
                match build_ssh_fido_plan(
                    &self.ssh_key_name,
                    self.ssh_algorithm,
                    self.ssh_resident,
                    self.ssh_verify_required,
                ) {
                    Ok(plan) => {
                        self.ssh_plan = Some(plan);
                        self.status_notice =
                            Some((false, "Hardware SSH key command is ready.".into()));
                    }
                    Err(err) => {
                        self.status_notice = Some((true, err.user_guidance()));
                    }
                }
            }
            Message::PrepareResetPlan(app) => {
                if let Some(dev) = self.selected_device().cloned() {
                    let policy = self.active_policy().clone();
                    self.pending_reset_plan = Some(build_reset_plan(&dev, app, &policy));
                    self.reset_typed_phrase.clear();
                    self.reset_acknowledged = false;
                }
            }
            Message::SetResetTypedPhrase(v) => self.reset_typed_phrase = v,
            Message::ToggleResetAcknowledge(v) => self.reset_acknowledged = v,
            Message::CancelResetPlan => {
                self.pending_reset_plan = None;
                self.reset_typed_phrase.clear();
                self.reset_acknowledged = false;
                self.status_notice = Some((false, "Reset cancelled. No changes were made.".into()));
            }
            Message::ExecuteResetPlan => {
                let Some(plan) = self.pending_reset_plan.clone() else {
                    return Task::none();
                };
                let approval = ExecutionApproval {
                    plan_id: plan.plan_id,
                    confirmed_serial: plan.target_serial.clone(),
                    acknowledged_irreversible: self.reset_acknowledged,
                    typed_confirmation_phrase: Some(self.reset_typed_phrase.clone()),
                    admin_pin: None,
                    current_pin: None,
                    new_pin: None,
                    current_mgmt_key: None,
                    new_mgmt_key: None,
                };
                let res = match self.backend_mode {
                    #[cfg(test)]
                    BackendMode::MockFixtures => {
                        execute_approved_plan(&self.mock_provider, &plan, &approval)
                    }
                    BackendMode::LiveHardware => {
                        execute_approved_plan(&self.system_provider, &plan, &approval)
                    }
                };
                match res {
                    Ok(report) => {
                        for entry in &report.activity_entries {
                            self.activity_log.insert(0, entry.clone());
                        }
                        self.pending_reset_plan = None;
                        self.reset_typed_phrase.clear();
                        self.reset_acknowledged = false;
                        self.status_notice = Some((false, report.post_verify_summary));
                        return self.refresh_current_mode_task(false);
                    }
                    Err(err) => {
                        self.status_notice = Some((true, format!("{err}")));
                    }
                }
            }
            Message::SelectPolicy(id) => {
                self.selected_policy_id = id;
                self.persist_preferences();
                self.recompute_device_assessments();
                self.recompute_report_preview(self.report_preview_format);
            }
            Message::CustomProfileEditorAction(action) => {
                self.custom_profile_editor.perform(action);
                self.custom_profile_error = None;
            }
            Message::ImportCustomProfile => {
                let raw = self.custom_profile_editor.text();
                match import_custom_profile(&raw) {
                    Ok(profile) => {
                        let name = profile.name.clone();
                        #[cfg(not(test))]
                        if !self.ephemeral_mode
                            && let Some(dir) = custom_profiles_dir()
                        {
                            let _ = ykg_profiles::save_custom_profile_to_dir(&dir, &profile);
                        }
                        if let Some(existing) =
                            self.profiles.iter_mut().find(|p| p.id == profile.id)
                        {
                            *existing = profile;
                        } else {
                            self.profiles.push(profile);
                        }
                        self.custom_profile_editor = text_editor::Content::new();
                        self.custom_profile_error = None;
                        let notice = if self.ephemeral_mode {
                            format!("Loaded custom profile '{name}' in memory (--ephemeral mode).")
                        } else {
                            format!("Saved custom profile '{name}'.")
                        };
                        self.status_notice = Some((false, notice));
                    }
                    Err(err) => {
                        self.custom_profile_error = Some(format!("{err}"));
                    }
                }
            }
            Message::ExportSelectedProfile(id) => {
                if let Some(p) = self.profiles.iter().find(|p| p.id == id) {
                    match export_profile_toml(p) {
                        Ok(toml_text) => {
                            self.custom_profile_editor =
                                text_editor::Content::with_text(&toml_text);
                            self.custom_profile_error = None;
                            self.status_notice = Some((
                                false,
                                format!("Loaded '{}' template into the editor below.", p.name),
                            ));
                        }
                        Err(err) => self.custom_profile_error = Some(format!("{err}")),
                    }
                }
            }
            Message::GenerateBackupPassphrase => {
                match generate_transcription_passphrase(PassphraseSpec::default()) {
                    Ok(secret) => {
                        self.ephemeral_passphrase = Some(secret);
                        self.status_notice = Some((
                            false,
                            "Generated temporary passphrase in memory. Write it down and clear it when done.".into(),
                        ));
                    }
                    Err(err) => self.status_notice = Some((true, format!("{err}"))),
                }
            }
            Message::ClearBackupPassphrase => {
                self.ephemeral_passphrase = None;
                self.status_notice =
                    Some((false, "Temporary passphrase cleared from memory.".into()));
            }
            Message::ExportBlankPassphraseSheet => {
                let sheet = export_blank_passphrase_sheet_text();
                self.report_data = None;
                self.report_show_raw = true;
                self.report_preview = sheet;
                self.page = NavPage::ProfilesReports;
                self.profiles_reports_tab = ProfilesReportsTab::ReportsLog;
                self.status_notice = Some((
                    false,
                    "Blank printable passphrase sheet loaded in Reports & Log.".into(),
                ));
            }
            Message::RunGpgCardStubSwitch => match switch_gpg_card_stub() {
                Ok(msg) => {
                    self.activity_log.insert(
                        0,
                        ActivityLogEntry::sanitized(
                            LogLevel::Info,
                            self.selected_serial.as_deref(),
                            self.redact_serial_in_reports,
                            "GnuPG Card Stub Switch",
                            "Completed",
                            None,
                            msg.clone(),
                        ),
                    );
                    self.status_notice = Some((false, msg));
                }
                Err(err) => {
                    self.status_notice = Some((true, format!("{err} {}", err.user_guidance())));
                }
            },
            Message::ToggleRedactSerial(v) => {
                self.redact_serial_in_reports = v;
                self.persist_preferences();
                self.recompute_report_preview(self.report_preview_format);
            }
            Message::PreviewReport(fmt) => {
                self.report_show_raw = false;
                self.recompute_report_preview(fmt);
            }
            Message::ToggleReportRawView(raw) => {
                self.report_show_raw = raw;
            }
            Message::SaveReportToFile(fmt) => {
                self.recompute_report_preview(fmt);
                let (ext, default_name) = match fmt {
                    ReportFormat::Markdown => ("md", "yubikey-gen-report.md"),
                    ReportFormat::Json => ("json", "yubikey-gen-report.json"),
                    ReportFormat::Html => ("html", "yubikey-gen-report.html"),
                };
                let payload = self.report_preview.clone();
                return Task::perform(
                    async move {
                        let handle = rfd::AsyncFileDialog::new()
                            .set_title("Save Sanitized Report")
                            .set_file_name(default_name)
                            .add_filter("Report", &[ext])
                            .save_file()
                            .await?;
                        let path_display = handle.path().display().to_string();
                        Some(
                            handle
                                .write(payload.as_bytes())
                                .await
                                .map(|()| path_display)
                                .map_err(|e| format!("Unable to save report: {e}")),
                        )
                    },
                    Message::ReportSaveCompleted,
                );
            }
            Message::ReportSaveCompleted(Some(Ok(path))) => {
                self.status_notice = Some((false, format!("Saved report to {path}.")));
            }
            Message::ReportSaveCompleted(Some(Err(err))) => {
                self.status_notice = Some((true, err));
            }
            Message::ReportSaveCompleted(None) => {}
            Message::ToggleHotplugWatch(v) => {
                self.hotplug_watch_enabled = v;
                self.persist_preferences();
            }
            Message::SetAdvisoryFeedUrlInput(v) => {
                self.advisory_feed_url_input = v;
                self.advisory_url_error = None;
            }
            Message::SaveAdvisoryFeedUrl => {
                match validate_advisory_feed_url(&self.advisory_feed_url_input) {
                    Ok(valid_url) => {
                        self.advisory_feed_url = valid_url.clone();
                        self.advisory_feed_url_input = valid_url;
                        self.advisory_url_error = None;
                        self.persist_preferences();
                        self.status_notice = Some((
                            false,
                            "Saved HTTPS advisory source URL. YubiKey Gen never fetches remote feeds automatically.".into(),
                        ));
                    }
                    Err(err) => {
                        self.advisory_url_error = Some(format!("{err}"));
                    }
                }
            }
            Message::SetAdvisoryPubKeyB64(v) => self.advisory_pubkey_b64 = v,
            Message::VerifyAndLoadOfflineCatalog => {
                if self.advisory_pubkey_b64.trim().is_empty() {
                    self.status_notice = Some((
                        true,
                        "Enter the trusted ML-DSA-87 (FIPS 204) public key (base64) before selecting files.".into(),
                    ));
                    return Task::none();
                }
                return Task::perform(
                    async {
                        let catalog_path = rfd::AsyncFileDialog::new()
                            .set_title("Select Signed Advisory Catalog JSON")
                            .add_filter("JSON Catalog", &["json"])
                            .pick_file()
                            .await?
                            .path()
                            .to_path_buf();
                        let sig_path = rfd::AsyncFileDialog::new()
                            .set_title("Select Detached Base64 ML-DSA-87 Signature")
                            .add_filter("Signature", &["sig", "txt", "b64"])
                            .pick_file()
                            .await?
                            .path()
                            .to_path_buf();
                        Some((catalog_path, sig_path))
                    },
                    Message::OfflineCatalogFilesPicked,
                );
            }
            Message::OfflineCatalogFilesPicked(Some((catalog_path, sig_path))) => {
                match load_verified_local_catalog_b64_key(
                    &catalog_path,
                    &sig_path,
                    &self.advisory_pubkey_b64,
                ) {
                    Ok(catalog) => {
                        let ver = catalog.catalog_version.clone();
                        let count = catalog.advisories.len();
                        self.advisory_catalog = catalog;
                        self.recompute_device_assessments();
                        self.status_notice = Some((
                            false,
                            format!(
                                "Signature verified. Loaded advisory catalog v{ver} ({count} entries)."
                            ),
                        ));
                    }
                    Err(err) => {
                        self.status_notice = Some((true, format!("{err}")));
                    }
                }
            }
            Message::OfflineCatalogFilesPicked(None) => {}
            Message::RefreshDiagnostics => {
                self.status_notice = Some((
                    false,
                    "Checking host tools and smart card services...".into(),
                ));
                return spawn_diagnostics_task();
            }
            Message::DismissNotice => {
                self.status_notice = None;
            }
        }
        Task::none()
    }

    fn select_serial(&mut self, serial: String) {
        if !self.wizard_provisioned_serials.contains(&serial) {
            self.wizard_awaiting_key_swap = false;
        }
        self.selected_serial = Some(serial);
        self.pending_reset_plan = None;
        self.reset_typed_phrase.clear();
        self.reset_acknowledged = false;
        self.sync_backup_compare_default();
        self.recompute_device_assessments();
        self.rebuild_wizard_plan();
        self.recompute_report_preview(self.report_preview_format);
    }
}

fn map_keyboard_shortcut(event: keyboard::Event) -> Option<Message> {
    let keyboard::Event::KeyPressed { key, modifiers, .. } = event else {
        return None;
    };
    if key == Key::Named(key::Named::Escape) {
        return Some(Message::HandleEscape);
    }
    if key == Key::Named(key::Named::Tab) {
        return Some(if modifiers.shift() {
            Message::FocusPrevious
        } else {
            Message::FocusNext
        });
    }
    if modifiers.command() {
        return match key.as_ref() {
            Key::Character("r") | Key::Character("R") => Some(Message::RefreshDevices),
            Key::Character(",") => Some(Message::Navigate(NavPage::Settings)),
            Key::Character("1") => Some(Message::Navigate(NavPage::Overview)),
            Key::Character("2") => Some(Message::Navigate(NavPage::GuidedSetup)),
            Key::Character("3") => Some(Message::Navigate(NavPage::Applications)),
            Key::Character("4") => Some(Message::Navigate(NavPage::Security)),
            Key::Character("5") => Some(Message::Navigate(NavPage::BackupRecovery)),
            Key::Character("6") => Some(Message::Navigate(NavPage::ProfilesReports)),
            Key::Character("7") => Some(Message::Navigate(NavPage::Settings)),
            Key::Character("8") => Some(Message::Navigate(NavPage::HelpAbout)),
            _ => None,
        };
    }
    None
}

fn spawn_diagnostics_task() -> Task<Message> {
    Task::perform(
        async {
            tokio::task::spawn_blocking(collect_platform_diagnostics)
                .await
                .unwrap_or_else(|_| PlatformDiagnostics {
                    os_name: std::env::consts::OS.into(),
                    arch: std::env::consts::ARCH.into(),
                    checks: Vec::new(),
                    platform_notes: Vec::new(),
                })
        },
        Message::DiagnosticsLoaded,
    )
}

fn load_initial_preferences() -> AppPreferences {
    #[cfg(test)]
    {
        AppPreferences::default()
    }
    #[cfg(not(test))]
    {
        ykg_core::default_settings_path()
            .and_then(|p| ykg_core::load_preferences_from_path(&p).ok())
            .unwrap_or_default()
    }
}

fn custom_profiles_dir() -> Option<PathBuf> {
    #[cfg(test)]
    {
        None
    }
    #[cfg(not(test))]
    {
        ykg_core::default_config_dir().map(|d| d.join("profiles"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_boots_with_mock_devices_and_runs_dry_run_safely() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        assert!(!app.devices.is_empty());
        assert!(app.selected_device().is_some());
        assert!(app.backup_compare_device().is_some());
        assert!(app.pqc_assessment.is_some());
        let _ = app.update(Message::Navigate(NavPage::GuidedSetup));
        let _ = app.update(Message::WizardRunDryRun);
        assert!(app.last_execution.as_ref().is_some_and(|e| e.is_dry_run));
    }

    #[test]
    fn ephemeral_mode_disables_disk_paths_and_runs_in_memory() {
        let (app, _) = YubiKeyGenApp::boot_for_test(true);
        assert!(app.ephemeral_mode);
        assert!(app.settings_path_display.contains("ephemeral"));
        assert!(app.data_dir_display.contains("ephemeral"));
        assert!(app.log_dir_display.contains("ephemeral"));
    }

    #[test]
    fn destructive_reset_gate_blocks_wrong_phrase_and_clears_on_escape() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        let _ = app.update(Message::PrepareResetPlan(YubiKeyApp::OpenPgp));
        assert!(app.pending_reset_plan.is_some());
        let _ = app.update(Message::ToggleResetAcknowledge(true));
        let _ = app.update(Message::SetResetTypedPhrase("WRONG".into()));
        let _ = app.update(Message::ExecuteResetPlan);
        assert!(app.pending_reset_plan.is_some());
        let _ = app.update(Message::HandleEscape);
        assert!(app.pending_reset_plan.is_none());
    }

    #[test]
    fn openpgp_pin_buffers_clear_and_inline_errors_track_piv_pem_rejection() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        let _ = app.update(Message::SetOpenPgpCurrentPin("123456".into()));
        let _ = app.update(Message::SetOpenPgpNewPin("654321".into()));
        let _ = app.update(Message::SetOpenPgpConfirmPin("654321".into()));
        let _ = app.update(Message::ExecuteChangeOpenPgpPin);
        assert!(app.openpgp_cur_pin.is_empty());
        assert!(app.openpgp_new_pin.is_empty());
        assert!(app.openpgp_confirm_pin.is_empty());
        assert!(app.openpgp_pin_error.is_none());

        app.piv_pem_editor = text_editor::Content::with_text(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        );
        let _ = app.update(Message::InspectPivPem);
        assert!(app.piv_pem_inspection.is_none());
        assert!(app.piv_pem_error.is_some());
        assert!(app.piv_pem_editor.text().trim().is_empty());

        app.piv_pem_editor = text_editor::Content::with_text(
            "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----",
        );
        let _ = app.update(Message::InspectPivPem);
        assert!(app.piv_pem_inspection.is_some());
        assert!(app.piv_pem_error.is_none());
    }

    #[test]
    fn system_theme_tracking_and_advisory_url_validation_work() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        let _ = app.update(Message::SetTheme(ThemePreference::System));
        let _ = app.update(Message::SystemThemeChanged(SystemThemeMode::Light));
        assert!(!app.tokens().is_dark);
        let _ = app.update(Message::SystemThemeChanged(SystemThemeMode::Dark));
        assert!(app.tokens().is_dark);

        let orig = app.advisory_feed_url.clone();
        let _ = app.update(Message::SetAdvisoryFeedUrlInput(
            "http://insecure.example/catalog.json".into(),
        ));
        let _ = app.update(Message::SaveAdvisoryFeedUrl);
        assert_eq!(app.advisory_feed_url, orig);
        assert!(app.advisory_url_error.is_some());
        let prefs = app.current_preferences();
        assert_eq!(prefs.advisory_feed_url, orig);
    }

    #[test]
    fn keyboard_shortcuts_and_retry_formatters_work() {
        use crate::ui::components::{format_openpgp_retries, format_piv_retries};

        let make_key = |key: Key, modifiers: keyboard::Modifiers| keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        };

        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Named(key::Named::Escape),
                keyboard::Modifiers::empty()
            )),
            Some(Message::HandleEscape)
        ));
        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Named(key::Named::Tab),
                keyboard::Modifiers::empty()
            )),
            Some(Message::FocusNext)
        ));
        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Named(key::Named::Tab),
                keyboard::Modifiers::SHIFT
            )),
            Some(Message::FocusPrevious)
        ));
        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Character("r".into()),
                keyboard::Modifiers::COMMAND
            )),
            Some(Message::RefreshDevices)
        ));
        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Character(",".into()),
                keyboard::Modifiers::COMMAND
            )),
            Some(Message::Navigate(NavPage::Settings))
        ));
        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Character("4".into()),
                keyboard::Modifiers::COMMAND
            )),
            Some(Message::Navigate(NavPage::Security))
        ));
        assert!(matches!(
            map_keyboard_shortcut(make_key(
                Key::Character("8".into()),
                keyboard::Modifiers::COMMAND
            )),
            Some(Message::Navigate(NavPage::HelpAbout))
        ));

        let pgp = format_openpgp_retries(3, None, Some(3));
        assert!(!pgp.contains("Some("));
        assert!(!pgp.contains("None"));
        assert!(pgp.contains("Unavailable"));

        let piv = format_piv_retries(3, Some(3));
        assert!(!piv.contains("Some("));
        assert!(piv.contains("PIN retries: 3"));
    }

    #[test]
    fn multi_yubikey_wizard_session_and_subkey_loader_work() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        let first_serial = app
            .selected_device()
            .map(|d| d.serial.clone())
            .unwrap_or_default();

        let _ = app.update(Message::WizardStartMultiKeySetup(3));
        assert_eq!(app.wizard_target_key_count, 3);
        assert_eq!(app.wizard_current_key_index, 1);
        assert_eq!(app.page, NavPage::GuidedSetup);

        // Mark first key provisioned and advance to key 2; mock fixtures have multiple keys,
        // so advancing should automatically pick an unprovisioned second device.
        app.wizard_provisioned_serials.push(first_serial.clone());
        let _ = app.update(Message::WizardAdvanceToNextYubiKey);
        assert_eq!(app.wizard_current_key_index, 2);
        assert_eq!(app.wizard_step, 1);
        assert_ne!(
            app.selected_device().map(|d| d.serial.as_str()),
            Some(first_serial.as_str())
        );

        // Multi-key OpenPGP subkey loader validation and generation
        let _ = app.update(Message::SetSubkeyLoaderKeyId("invalid".into()));
        let _ = app.update(Message::GenerateSubkeyLoaderPlan);
        assert!(app.subkey_loader_plan.is_none());
        assert!(app.subkey_loader_error.is_some());

        let _ = app.update(Message::SetSubkeyLoaderKeyId("A1B2C3D4E5F60718".into()));
        let _ = app.update(Message::SetSubkeyLoaderCount(3));
        let _ = app.update(Message::GenerateSubkeyLoaderPlan);
        assert!(app.subkey_loader_error.is_none());
        assert_eq!(
            app.subkey_loader_plan.as_ref().map(|p| p.cards.len()),
            Some(3)
        );
    }

    #[test]
    fn wizard_gates_invalid_credentials_and_supports_cancel_restart() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        // Select fixture 09412203 (OpenPGP + unset FIDO2 PIN) with Developer Workstation profile
        app.select_serial("09412203".into());
        let _ = app.update(Message::WizardSelectProfile("developer-workstation".into()));
        let _ = app.update(Message::WizardGoToStep(4));
        assert_eq!(app.wizard_step, 4);

        // Missing PINs block normal Continue on Step 4
        let _ = app.update(Message::WizardStepNext);
        assert_eq!(app.wizard_step, 4);

        // Explicit Preview-only override allows advancing to Step 5
        let _ = app.update(Message::WizardStepNextPreviewOnly);
        assert_eq!(app.wizard_step, 5);

        // Go back to Step 4, supply valid PINs, then Continue succeeds
        let _ = app.update(Message::WizardGoToStep(4));
        let _ = app.update(Message::WizardSetAdminPin("12345678".into()));
        let _ = app.update(Message::WizardSetNewFidoPin("654321".into()));
        let _ = app.update(Message::WizardStepNext);
        assert_eq!(app.wizard_step, 5);

        // Cancel & Start Over clears PINs and resets back to Step 1
        let _ = app.update(Message::WizardCancelAndRestart);
        assert_eq!(app.wizard_step, 1);
        assert!(app.wizard_admin_pin.is_empty());
        assert!(app.wizard_new_pin.is_empty());
        assert!(app.wizard_provisioned_serials.is_empty());
    }

    #[test]
    fn live_scan_clears_key_swap_gate_and_detects_existing_config() {
        let (mut app, _) = YubiKeyGenApp::boot_for_test(false);
        let key1 = app.devices[0].clone();
        let key2 = app.devices[1].clone();

        app.backend_mode = BackendMode::LiveHardware;
        app.wizard_target_key_count = 2;
        app.wizard_current_key_index = 1;
        app.wizard_provisioned_serials.push(key1.serial.clone());
        app.wizard_awaiting_key_swap = true;
        app.devices = vec![key1.clone()];
        app.selected_serial = Some(key1.serial.clone());
        assert!(app.wizard_step1_blocked());

        // Simulate unplugging key1, plugging in key2, and clicking Refresh
        app.apply_live_scan_results(false, true, vec![key2.clone()]);
        assert!(!app.wizard_awaiting_key_swap);
        assert!(!app.wizard_step1_blocked());
        assert_eq!(app.wizard_current_key_index, 2);
        assert_eq!(app.selected_serial.as_deref(), Some(key2.serial.as_str()));

        // Fixture 14829011 has existing OpenPGP/FIDO2 config; detector should report it
        let existing = YubiKeyGenApp::detect_existing_device_config(&key1);
        assert!(!existing.is_empty());
    }
}
