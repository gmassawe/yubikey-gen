#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icons;
mod state;
mod ui;

use iced::{Size, window};
use state::YubiKeyGenApp;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;
use ykg_advisories::bundled_advisory_catalog;
use ykg_core::AppPaths;
use ykg_policies::builtin_policies;
use ykg_profiles::builtin_profiles;

// Bundled SIL-OFL Lato (4 genuine upright weights) + Fira Code monospace fonts.
const FONT_LATO_REGULAR: &[u8] = include_bytes!("../../../assets/fonts/Lato-Regular.ttf");
const FONT_LATO_MEDIUM: &[u8] = include_bytes!("../../../assets/fonts/Lato-Medium.ttf");
const FONT_LATO_SEMIBOLD: &[u8] = include_bytes!("../../../assets/fonts/Lato-Semibold.ttf");
const FONT_LATO_BOLD: &[u8] = include_bytes!("../../../assets/fonts/Lato-Bold.ttf");
const FONT_FIRACODE_REGULAR: &[u8] = include_bytes!("../../../assets/fonts/FiraCode-Regular.ttf");
const FONT_FIRACODE_MEDIUM: &[u8] = include_bytes!("../../../assets/fonts/FiraCode-Medium.ttf");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("YubiKey Gen {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "YubiKey Gen {}\n\
             Cross-platform desktop application for YubiKey provisioning and PQC readiness.\n\n\
             USAGE:\n\
               yubikey-gen [OPTIONS]\n\n\
             OPTIONS:\n\
               --ephemeral        Run statelessly in memory without reading or writing config/data directories (or set YKG_EPHEMERAL=1)\n\
               --print-data-dirs  Print resolved OS-specific application directories and exit\n\
               --health-check     Verify embedded assets, policies, and directories without GUI or hardware access\n\
               -V, --version      Print application version\n\
               -h, --help         Print this help message",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }

    let ephemeral = args.iter().any(|a| a == "--ephemeral")
        || std::env::var("YKG_EPHEMERAL").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    if args.iter().any(|a| a == "--print-data-dirs") {
        return match AppPaths::resolve() {
            Ok(paths) => {
                println!("identifier={}", ykg_core::APP_IDENTIFIER);
                println!("config_dir={}", paths.config_dir.display());
                println!("data_dir={}", paths.data_dir.display());
                println!("cache_dir={}", paths.cache_dir.display());
                println!("state_dir={}", paths.state_dir.display());
                println!("log_dir={}", paths.log_dir.display());
                if let Some(res) = paths.resource_dir {
                    println!("resource_dir={}", res.display());
                } else {
                    println!("resource_dir=embedded");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Failed to resolve application directories: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if args.iter().any(|a| a == "--health-check") {
        return run_non_destructive_health_check(ephemeral);
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let app_icon = window::icon::from_rgba(icons::WINDOW_ICON_RGBA_64.to_vec(), 64, 64).ok();
    #[cfg(target_os = "linux")]
    let platform_specific = window::settings::PlatformSpecific {
        application_id: String::from("yubikey-gen"),
        ..Default::default()
    };
    #[cfg(not(target_os = "linux"))]
    let platform_specific = window::settings::PlatformSpecific::default();

    let result = iced::application(
        move || YubiKeyGenApp::boot(ephemeral),
        YubiKeyGenApp::update,
        YubiKeyGenApp::view,
    )
    .subscription(YubiKeyGenApp::subscription)
    .title(YubiKeyGenApp::title)
    .theme(YubiKeyGenApp::theme)
    .font(FONT_LATO_REGULAR)
    .font(FONT_LATO_MEDIUM)
    .font(FONT_LATO_SEMIBOLD)
    .font(FONT_LATO_BOLD)
    .font(FONT_FIRACODE_REGULAR)
    .font(FONT_FIRACODE_MEDIUM)
    .default_font(ui::theme::FONT_UI)
    .window(window::Settings {
        size: Size::new(1280.0, 820.0),
        min_size: Some(Size::new(920.0, 620.0)),
        icon: app_icon,
        platform_specific,
        ..window::Settings::default()
    })
    .centered()
    .run();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("YubiKey Gen failed to initialize its graphical window: {err}");
            eprintln!(
                "Troubleshooting:\n\
                 - On Linux headless/VM or older GPU drivers, try software rendering: ICED_BACKEND=tiny-skia yubikey-gen\n\
                 - Verify a Wayland or X11 display session is active (WAYLAND_DISPLAY or DISPLAY)."
            );
            ExitCode::FAILURE
        }
    }
}

/// Validates embedded resources, domain catalogs, and (when not ephemeral) OS directory creation
/// without touching any display server or physical YubiKey hardware.
fn run_non_destructive_health_check(ephemeral: bool) -> ExitCode {
    let fonts_ok = !FONT_LATO_REGULAR.is_empty()
        && !FONT_LATO_MEDIUM.is_empty()
        && !FONT_LATO_SEMIBOLD.is_empty()
        && !FONT_LATO_BOLD.is_empty()
        && !FONT_FIRACODE_REGULAR.is_empty()
        && !FONT_FIRACODE_MEDIUM.is_empty();
    let icon_ok = icons::WINDOW_ICON_RGBA_64.len() == 64 * 64 * 4;
    let policies_count = builtin_policies().len();
    let profiles_count = builtin_profiles().len();
    let advisories_count = bundled_advisory_catalog().advisories.len();

    if !fonts_ok || !icon_ok || policies_count == 0 || profiles_count == 0 || advisories_count == 0
    {
        eprintln!("HEALTH_CHECK_FAILED: embedded resources or domain catalogs incomplete.");
        return ExitCode::FAILURE;
    }

    if ephemeral {
        println!(
            "HEALTH_CHECK_OK version={} policies={} profiles={} advisories={} ephemeral=true",
            env!("CARGO_PKG_VERSION"),
            policies_count,
            profiles_count,
            advisories_count,
        );
        return ExitCode::SUCCESS;
    }

    let paths = match AppPaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("HEALTH_CHECK_FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = paths.ensure_user_dirs() {
        eprintln!("HEALTH_CHECK_FAILED: {err}");
        return ExitCode::FAILURE;
    }

    println!(
        "HEALTH_CHECK_OK version={} policies={} profiles={} advisories={} config_dir={}",
        env!("CARGO_PKG_VERSION"),
        policies_count,
        profiles_count,
        advisories_count,
        paths.config_dir.display()
    );
    ExitCode::SUCCESS
}
