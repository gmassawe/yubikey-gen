//! Local non-secret user preferences persistence (`settings.toml` in OS config dir).
//! Never stores PINs, PUKs, passphrases, management keys, or private keys.

use crate::domain::{OperatingMode, ThemePreference};
use crate::error::{Result, YkgError};
use crate::paths::{AppPaths, ensure_private_dir};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Non-secret local application preferences persisted in OS user config directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPreferences {
    pub operating_mode: OperatingMode,
    pub theme: ThemePreference,
    pub redact_serial_in_reports: bool,
    pub selected_policy_id: String,
    pub advisory_feed_url: String,
    pub hotplug_watch_enabled: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            operating_mode: OperatingMode::Beginner,
            theme: ThemePreference::Dark,
            redact_serial_in_reports: true,
            selected_policy_id: "general-security".into(),
            advisory_feed_url: "https://raw.githubusercontent.com/gmassawe/yubikey-gen/main/config/advisories/catalog.json".into(),
            hotplug_watch_enabled: false,
        }
    }
}

/// Resolves the OS-appropriate per-user configuration directory for YubiKey Gen.
pub fn default_config_dir() -> Option<PathBuf> {
    AppPaths::resolve().ok().map(|p| p.config_dir)
}

pub fn default_settings_path() -> Option<PathBuf> {
    AppPaths::resolve().ok().map(|p| p.settings_file())
}

pub fn load_preferences_from_path(path: &Path) -> Result<AppPreferences> {
    if !path.exists() {
        return Ok(AppPreferences::default());
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| YkgError::Io(format!("Could not read settings {}: {e}", path.display())))?;
    toml::from_str(&raw).map_err(|e| {
        YkgError::Configuration(format!("Invalid settings file {}: {e}", path.display()))
    })
}

pub fn save_preferences_to_path(path: &Path, prefs: &AppPreferences) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let encoded = toml::to_string_pretty(prefs)
        .map_err(|e| YkgError::Configuration(format!("Failed serializing preferences: {e}")))?;
    std::fs::write(path, encoded)
        .map_err(|e| YkgError::Io(format!("Could not write settings {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_non_secret_preferences_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("ykg-prefs-test-{}", std::process::id()));
        let file = dir.join("settings.toml");
        let prefs = AppPreferences {
            operating_mode: OperatingMode::Expert,
            theme: ThemePreference::Light,
            redact_serial_in_reports: false,
            selected_policy_id: "developer-security".into(),
            advisory_feed_url: "https://example.org/advisories.json".into(),
            hotplug_watch_enabled: true,
        };
        assert!(save_preferences_to_path(&file, &prefs).is_ok());
        let loaded = load_preferences_from_path(&file);
        assert_eq!(loaded.ok(), Some(prefs));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
