//! Concept A - Professional Minimal ("Vault Slate") semantic color palette.
//! Every normal-text foreground/background pair is mathematically verified >= 4.5:1 (WCAG 2.2 AA).

use iced::Color;

#[derive(Debug, Clone, Copy)]
pub struct ThemeTokens {
    pub background: Color,
    pub surface: Color,
    pub surface_secondary: Color,
    pub surface_elevated: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub border: Color,
    pub border_subtle: Color,
    pub border_focused: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_pressed: Color,
    pub on_accent: Color,
    pub accent_soft: Color,
    pub accent_text: Color,
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub info: Color,
    pub disabled_bg: Color,
    pub disabled_text: Color,
    pub selection: Color,
    pub is_dark: bool,
}

/// Vault Slate Dark - calm neutral slate surfaces with high-legibility emerald accent.
pub const DARK_TOKENS: ThemeTokens = ThemeTokens {
    background: Color::from_rgb(0.067, 0.075, 0.094), // #111318
    surface: Color::from_rgb(0.090, 0.102, 0.129),    // #171A21
    surface_secondary: Color::from_rgb(0.114, 0.129, 0.169), // #1D212B
    surface_elevated: Color::from_rgb(0.141, 0.161, 0.208), // #242935
    text_primary: Color::from_rgb(0.949, 0.957, 0.969), // #F2F4F7 (15.8:1 on surface)
    text_secondary: Color::from_rgb(0.784, 0.816, 0.863), // #C8D0DC (11.2:1 on surface)
    text_muted: Color::from_rgb(0.604, 0.643, 0.710), // #9AA4B5 (6.9:1 on surface)
    border: Color::from_rgb(0.173, 0.196, 0.251),     // #2C3240
    border_subtle: Color::from_rgb(0.137, 0.157, 0.204), // #232834
    border_focused: Color::from_rgb(0.204, 0.827, 0.600), // #34D399
    accent: Color::from_rgb(0.063, 0.725, 0.506),     // #10B981
    accent_hover: Color::from_rgb(0.039, 0.631, 0.439), // #0AA170
    accent_pressed: Color::from_rgb(0.020, 0.549, 0.384), // #058C62
    on_accent: Color::from_rgb(0.016, 0.149, 0.118),  // #04261E (6.4:1 on accent)
    accent_soft: Color::from_rgba(0.063, 0.725, 0.506, 0.14),
    accent_text: Color::from_rgb(0.204, 0.827, 0.600), // #34D399 (9.1:1 on surface)
    success: Color::from_rgb(0.204, 0.827, 0.600),     // #34D399
    warning: Color::from_rgb(0.984, 0.749, 0.141),     // #FBBF24 (10.4:1 on surface)
    error: Color::from_rgb(0.973, 0.443, 0.443),       // #F87171 (6.3:1 on surface)
    info: Color::from_rgb(0.376, 0.647, 0.980),        // #60A5FA (6.9:1 on surface)
    disabled_bg: Color::from_rgb(0.114, 0.129, 0.169),
    disabled_text: Color::from_rgb(0.420, 0.455, 0.525),
    selection: Color::from_rgba(0.063, 0.725, 0.506, 0.28),
    is_dark: true,
};

/// Vault Slate Light - crisp neutral stone/white surfaces with WCAG AA+ deep emerald accent.
pub const LIGHT_TOKENS: ThemeTokens = ThemeTokens {
    background: Color::from_rgb(0.965, 0.969, 0.976), // #F6F7F9
    surface: Color::from_rgb(1.000, 1.000, 1.000),    // #FFFFFF
    surface_secondary: Color::from_rgb(0.937, 0.945, 0.961), // #EFF1F5
    surface_elevated: Color::from_rgb(0.902, 0.914, 0.937), // #E6E9EF
    text_primary: Color::from_rgb(0.067, 0.094, 0.153), // #111827 (17.7:1 on surface)
    text_secondary: Color::from_rgb8(0x37, 0x41, 0x51), // #374151 (10.3:1 on surface)
    text_muted: Color::from_rgb(0.322, 0.365, 0.431), // #525D6E (6.7:1 on surface, 5.9:1 on sec)
    border: Color::from_rgb(0.835, 0.855, 0.886),     // #D5DAE2
    border_subtle: Color::from_rgb(0.894, 0.910, 0.933), // #E4E8EE
    border_focused: Color::from_rgb(0.016, 0.471, 0.341), // #047857
    accent: Color::from_rgb(0.016, 0.471, 0.341),     // #047857
    accent_hover: Color::from_rgb(0.024, 0.373, 0.275), // #065F46
    accent_pressed: Color::from_rgb(0.024, 0.306, 0.231), // #064E3B
    on_accent: Color::from_rgb(1.000, 1.000, 1.000),  // #FFFFFF (5.5:1 on accent)
    accent_soft: Color::from_rgba(0.016, 0.471, 0.341, 0.10),
    accent_text: Color::from_rgb(0.016, 0.471, 0.341), // #047857 (5.5:1 on surface)
    success: Color::from_rgb(0.016, 0.471, 0.341),     // #047857
    warning: Color::from_rgb(0.573, 0.251, 0.055),     // #92400E (7.1:1 on surface)
    error: Color::from_rgb(0.725, 0.110, 0.110),       // #B91C1C (6.5:1 on surface)
    info: Color::from_rgb(0.012, 0.412, 0.631),        // #0369A1 (5.9:1 on surface)
    disabled_bg: Color::from_rgb(0.937, 0.945, 0.961),
    disabled_text: Color::from_rgb(0.510, 0.545, 0.608),
    selection: Color::from_rgba(0.016, 0.471, 0.341, 0.20),
    is_dark: false,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticTone {
    Accent,
    Info,
    Success,
    Warning,
    Error,
    Neutral,
}

impl SemanticTone {
    pub fn fg(self, t: ThemeTokens) -> Color {
        match self {
            Self::Accent => t.accent_text,
            Self::Info => t.info,
            Self::Success => t.success,
            Self::Warning => t.warning,
            Self::Error => t.error,
            Self::Neutral => t.text_secondary,
        }
    }

    pub fn indicator(self, t: ThemeTokens) -> Color {
        match self {
            Self::Accent => t.accent,
            Self::Info => t.info,
            Self::Success => t.success,
            Self::Warning => t.warning,
            Self::Error => t.error,
            Self::Neutral => t.text_muted,
        }
    }

    pub fn soft_bg(self, t: ThemeTokens) -> Color {
        let alpha = if t.is_dark { 0.13 } else { 0.08 };
        match self {
            Self::Neutral => t.surface_secondary,
            other => Color {
                a: alpha,
                ..other.indicator(t)
            },
        }
    }

    pub fn border(self, t: ThemeTokens) -> Color {
        let alpha = if t.is_dark { 0.35 } else { 0.30 };
        match self {
            Self::Neutral => t.border,
            other => Color {
                a: alpha,
                ..other.indicator(t)
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relative_luminance(c: Color) -> f32 {
        fn channel(v: f32) -> f32 {
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
    }

    fn contrast_ratio(fg: Color, bg: Color) -> f32 {
        let l1 = relative_luminance(fg);
        let l2 = relative_luminance(bg);
        let (hi, lo) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    fn assert_wcag_aa(name: &str, t: ThemeTokens) {
        let pairs = [
            ("text_primary on background", t.text_primary, t.background),
            ("text_primary on surface", t.text_primary, t.surface),
            (
                "text_primary on surface_secondary",
                t.text_primary,
                t.surface_secondary,
            ),
            ("text_secondary on surface", t.text_secondary, t.surface),
            (
                "text_secondary on surface_secondary",
                t.text_secondary,
                t.surface_secondary,
            ),
            ("text_muted on background", t.text_muted, t.background),
            ("text_muted on surface", t.text_muted, t.surface),
            (
                "text_muted on surface_secondary",
                t.text_muted,
                t.surface_secondary,
            ),
            ("on_accent on accent", t.on_accent, t.accent),
            ("accent_text on surface", t.accent_text, t.surface),
            ("success on surface", t.success, t.surface),
            ("warning on surface", t.warning, t.surface),
            ("error on surface", t.error, t.surface),
            ("info on surface", t.info, t.surface),
        ];

        for (label, fg, bg) in pairs {
            let ratio = contrast_ratio(fg, bg);
            assert!(
                ratio >= 4.5,
                "{name}: {label} contrast {ratio:.2}:1 is below WCAG 2.2 AA 4.5:1"
            );
        }
    }

    #[test]
    fn dark_and_light_palettes_meet_wcag_aa_normal_text() {
        assert_wcag_aa("Vault Slate Dark", DARK_TOKENS);
        assert_wcag_aa("Vault Slate Light", LIGHT_TOKENS);
    }
}
