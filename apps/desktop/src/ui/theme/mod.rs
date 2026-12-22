//! Centralized Vault Slate theme module supporting Dark, Light, and live OS System preference.

pub mod colors;
pub mod styles;
pub mod tokens;

pub use colors::{DARK_TOKENS, LIGHT_TOKENS, SemanticTone, ThemeTokens};
pub use styles::*;
pub use tokens::*;

use iced::Theme;
use iced::theme::Palette;
use ykg_core::ThemePreference;

/// Resolves semantic tokens using user preference + live detected OS dark/light mode.
pub fn resolve_tokens(pref: ThemePreference, system_is_dark: bool) -> ThemeTokens {
    let dark = match pref {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::System => system_is_dark,
    };
    if dark { DARK_TOKENS } else { LIGHT_TOKENS }
}

pub fn build_iced_theme(pref: ThemePreference, system_is_dark: bool) -> Theme {
    let t = resolve_tokens(pref, system_is_dark);
    let name = if t.is_dark {
        "YubiKey Gen - Vault Slate Dark"
    } else {
        "YubiKey Gen - Vault Slate Light"
    };
    Theme::custom(
        name.to_string(),
        Palette {
            background: t.background,
            text: t.text_primary,
            primary: t.accent,
            success: t.success,
            warning: t.warning,
            danger: t.error,
        },
    )
}
