//! Centralized typography, spacing, and component dimension tokens for YubiKey Gen.

use iced::Font;
use iced::font::{Family, Stretch, Style, Weight};

// Typography families (bundled SIL-OFL upright fonts)
pub const FONT_UI: Font = Font {
    family: Family::Name("Lato"),
    weight: Weight::Normal,
    stretch: Stretch::Normal,
    style: Style::Normal,
};

pub const FONT_UI_MEDIUM: Font = Font {
    family: Family::Name("Lato"),
    weight: Weight::Medium,
    stretch: Stretch::Normal,
    style: Style::Normal,
};

pub const FONT_UI_SEMIBOLD: Font = Font {
    family: Family::Name("Lato"),
    weight: Weight::Semibold,
    stretch: Stretch::Normal,
    style: Style::Normal,
};

pub const FONT_UI_BOLD: Font = Font {
    family: Family::Name("Lato"),
    weight: Weight::Bold,
    stretch: Stretch::Normal,
    style: Style::Normal,
};

pub const FONT_MONO: Font = Font {
    family: Family::Name("Fira Code"),
    weight: Weight::Normal,
    stretch: Stretch::Normal,
    style: Style::Normal,
};

pub const FONT_MONO_MEDIUM: Font = Font {
    family: Family::Name("Fira Code"),
    weight: Weight::Medium,
    stretch: Stretch::Normal,
    style: Style::Normal,
};

// Typography scale (logical pixels; strictly >= 12px floor, 14px standard body)
pub const TEXT_TITLE: f32 = 22.0;
pub const TEXT_SECTION: f32 = 17.0;
pub const TEXT_SUBSECTION: f32 = 15.0;
pub const TEXT_BODY: f32 = 14.0;
pub const TEXT_SUPPORTING: f32 = 13.0;
pub const TEXT_CAPTION: f32 = 12.0;

// Spacing rhythm (4px / 8px desktop scale)
pub const SPACE_XXS: u32 = 4;
pub const SPACE_XS: u32 = 8;
pub const SPACE_SM: u32 = 12;
pub const SPACE_MD: u32 = 16;
pub const SPACE_LG: u32 = 24;

// Component dimensions & radii (crisp native desktop feel: 4-8px)
pub const RADIUS_SM: f32 = 4.0;
pub const RADIUS_MD: f32 = 6.0;
pub const RADIUS_LG: f32 = 8.0;
pub const BORDER_WIDTH: f32 = 1.0;
pub const BORDER_FOCUS_WIDTH: f32 = 2.0;

pub const SIDEBAR_WIDTH: f32 = 228.0;
pub const MAX_FORM_WIDTH: f32 = 720.0;
pub const MAX_PROSE_WIDTH: f32 = 780.0;

pub const ICON_SM: f32 = 16.0;
pub const ICON_NAV: f32 = 18.0;
pub const ICON_BRAND: f32 = 26.0;
