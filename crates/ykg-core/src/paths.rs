//! Centralized, platform-aware application directory resolution for YubiKey Gen.
//!
//! Conventions:
//! - Linux: XDG Base Directory Specification (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
//!   `XDG_CACHE_HOME`, `XDG_STATE_HOME`, falling back to `$HOME/.config`, etc.)
//! - Windows: Known AppData folders (`APPDATA` for roaming config, `LOCALAPPDATA` for data/cache/state/logs)
//! - macOS: Apple Standard Library directories under `~/Library/...` keyed by bundle identifier
//!
//! Security guarantees:
//! - Never hardcodes developer usernames, home paths, or relative workspace paths.
//! - Rejects empty, relative, or root paths when validating app-owned directories.
//! - Applies owner-only (`0o700`) permissions on newly created Unix directories.

use crate::error::{Result, YkgError};
use std::path::{Path, PathBuf};

/// Official stable application identifier used across bundles, macOS Library folders, and docs.
pub const APP_IDENTIFIER: &str = "io.github.gmassawe.yubikey-gen";
/// Lowercase executable and XDG/AppData folder slug.
pub const APP_DIR_SLUG: &str = "yubikey-gen";

/// Centralized platform-aware directory layout for YubiKey Gen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub resource_dir: Option<PathBuf>,
}

impl AppPaths {
    /// Resolves standard operating-system directories for the current user.
    pub fn resolve() -> Result<Self> {
        let resource_dir = resolve_install_resource_dir();

        #[cfg(target_os = "windows")]
        {
            let roaming = non_empty_env_path("APPDATA")
                .or_else(|| non_empty_env_path("USERPROFILE").map(|h| h.join("AppData\\Roaming")))
                .ok_or_else(|| {
                    YkgError::Configuration(
                        "Unable to resolve Windows APPDATA directory from environment.".into(),
                    )
                })?;
            let local = non_empty_env_path("LOCALAPPDATA")
                .or_else(|| non_empty_env_path("USERPROFILE").map(|h| h.join("AppData\\Local")))
                .unwrap_or_else(|| roaming.clone());

            let roaming_root = roaming.join(APP_DIR_SLUG);
            let local_root = local.join(APP_DIR_SLUG);

            Ok(Self {
                config_dir: roaming_root.join("config"),
                data_dir: local_root.join("data"),
                cache_dir: local_root.join("cache"),
                state_dir: local_root.join("state"),
                log_dir: local_root.join("logs"),
                resource_dir,
            })
        }

        #[cfg(target_os = "macos")]
        {
            let home = non_empty_env_path("HOME").ok_or_else(|| {
                YkgError::Configuration("Unable to resolve macOS HOME directory.".into())
            })?;
            let app_support = home
                .join("Library/Application Support")
                .join(APP_IDENTIFIER);
            Ok(Self {
                config_dir: app_support.join("config"),
                data_dir: app_support.join("data"),
                cache_dir: home.join("Library/Caches").join(APP_IDENTIFIER),
                state_dir: app_support.join("state"),
                log_dir: home.join("Library/Logs").join(APP_IDENTIFIER),
                resource_dir,
            })
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let home = non_empty_env_path("HOME").ok_or_else(|| {
                YkgError::Configuration("Unable to resolve Linux HOME directory.".into())
            })?;
            let config_base =
                non_empty_abs_env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
            let data_base = non_empty_abs_env_path("XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local/share"));
            let cache_base =
                non_empty_abs_env_path("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
            let state_base = non_empty_abs_env_path("XDG_STATE_HOME")
                .unwrap_or_else(|| home.join(".local/state"));

            let state_dir = state_base.join(APP_DIR_SLUG);
            Ok(Self {
                config_dir: config_base.join(APP_DIR_SLUG),
                data_dir: data_base.join(APP_DIR_SLUG),
                cache_dir: cache_base.join(APP_DIR_SLUG),
                log_dir: state_dir.join("logs"),
                state_dir,
                resource_dir,
            })
        }
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config_dir.join("settings.toml")
    }

    pub fn custom_profiles_dir(&self) -> PathBuf {
        self.config_dir.join("profiles")
    }

    pub fn verified_advisories_dir(&self) -> PathBuf {
        self.data_dir.join("advisories")
    }

    /// Ensures the application's writable user directories exist with restrictive permissions.
    pub fn ensure_user_dirs(&self) -> Result<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.cache_dir,
            &self.state_dir,
            &self.log_dir,
        ] {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }

    /// Returns all application-owned user directories eligible for an explicitly authorized purge.
    /// Never includes system directories, GnuPG (`~/.gnupg`), SSH (`~/.ssh`), or user home roots.
    pub fn purgeable_app_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for candidate in [
            &self.config_dir,
            &self.data_dir,
            &self.cache_dir,
            &self.state_dir,
            &self.log_dir,
        ] {
            if is_verified_app_owned_path(candidate) && !dirs.contains(candidate) {
                dirs.push(candidate.clone());
            }
        }
        dirs
    }
}

/// Ensures `dir` exists and sets mode `0o700` on Unix systems so config/logs stay user-private.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| YkgError::Io(format!("Could not create directory {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        let _ = std::fs::set_permissions(dir, perms);
    }
    Ok(())
}

/// Guards destructive cleanup helpers so only paths explicitly owned by YubiKey Gen can be targeted.
pub fn is_verified_app_owned_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let has_app_component = path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s.eq_ignore_ascii_case(APP_DIR_SLUG) || s.eq_ignore_ascii_case(APP_IDENTIFIER)
    });
    has_app_component && path.components().count() >= 3
}

fn non_empty_env_path(var: &str) -> Option<PathBuf> {
    let val = std::env::var_os(var)?;
    if val.is_empty() {
        return None;
    }
    Some(PathBuf::from(val))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn non_empty_abs_env_path(var: &str) -> Option<PathBuf> {
    let path = non_empty_env_path(var)?;
    path.is_absolute().then_some(path)
}

/// Resolves an installed static resource directory relative to the running executable.
/// Static fonts, icons, policies, profiles, and baseline advisories are embedded at compile time,
/// so this directory is optional and never falls back to relative development paths (`./assets`).
fn resolve_install_resource_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;

    #[cfg(target_os = "macos")]
    {
        // Inside `YubiKey Gen.app/Contents/MacOS/yubikey-gen` -> `../Resources`
        let bundle_res = exe_dir.join("../Resources");
        if bundle_res.is_dir() {
            return bundle_res.canonicalize().ok().or(Some(bundle_res));
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        // Standard FHS install: `/usr/bin/yubikey-gen` -> `/usr/share/yubikey-gen`
        if let Some(prefix) = exe_dir.parent() {
            let share = prefix.join("share").join(APP_DIR_SLUG);
            if share.is_dir() {
                return Some(share);
            }
        }
    }

    let sibling = exe_dir.join("resources");
    if sibling.is_dir() {
        return Some(sibling);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_platform_app_paths_with_app_owned_components() {
        let paths = AppPaths::resolve();
        assert!(paths.is_ok());
        if let Ok(p) = paths {
            assert!(is_verified_app_owned_path(&p.config_dir));
            assert!(is_verified_app_owned_path(&p.data_dir));
            assert!(is_verified_app_owned_path(&p.cache_dir));
            assert!(is_verified_app_owned_path(&p.state_dir));
            assert!(is_verified_app_owned_path(&p.log_dir));
            assert!(p.settings_file().ends_with("settings.toml"));
        }
    }

    #[test]
    fn rejects_non_app_owned_and_relative_paths_from_purge_guard() {
        assert!(!is_verified_app_owned_path(Path::new("/")));
        assert!(!is_verified_app_owned_path(Path::new("/home/user/.gnupg")));
        assert!(!is_verified_app_owned_path(Path::new("./yubikey-gen")));
        #[cfg(windows)]
        let valid_owned = Path::new(r"C:\Users\user\AppData\Roaming\yubikey-gen");
        #[cfg(not(windows))]
        let valid_owned = Path::new("/home/user/.config/yubikey-gen");
        assert!(is_verified_app_owned_path(valid_owned));
    }
}
