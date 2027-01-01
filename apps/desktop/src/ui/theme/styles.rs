//! Centralized Iced 0.14 widget style builders powered by Vault Slate design tokens.
//! All styles are shadow-free to preserve crisp native edges and prevent Iced 0.14 scroll clipping bugs.

use crate::ui::theme::colors::{SemanticTone, ThemeTokens};
use crate::ui::theme::tokens::{BORDER_FOCUS_WIDTH, BORDER_WIDTH, RADIUS_LG, RADIUS_MD, RADIUS_SM};
use iced::widget::{
    button, checkbox, container, pick_list, progress_bar, rule, scrollable, text_editor,
    text_input, toggler,
};
use iced::{Background, Border, Color, Shadow, Theme};

pub fn canvas_style(t: ThemeTokens) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(t.background)),
        border: Border::default(),
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn surface_panel_style(t: ThemeTokens) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(t.surface)),
        border: Border {
            color: t.border,
            width: BORDER_WIDTH,
            radius: RADIUS_LG.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn inset_panel_style(t: ThemeTokens) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(t.surface_secondary)),
        border: Border {
            color: t.border_subtle,
            width: BORDER_WIDTH,
            radius: RADIUS_MD.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn code_panel_style(t: ThemeTokens) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(t.background)),
        border: Border {
            color: t.border,
            width: BORDER_WIDTH,
            radius: RADIUS_MD.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn chrome_surface_style(t: ThemeTokens) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(t.surface)),
        border: Border {
            color: t.border_subtle,
            width: BORDER_WIDTH,
            radius: 0.0.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn tooltip_style(t: ThemeTokens) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(t.surface_elevated)),
        border: Border {
            color: t.border,
            width: BORDER_WIDTH,
            radius: RADIUS_SM.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn tag_style(t: ThemeTokens, tone: SemanticTone) -> impl Fn(&Theme) -> container::Style {
    let bg = tone.soft_bg(t);
    let fg = tone.fg(t);
    let border = tone.border(t);
    move |_theme| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: BORDER_WIDTH,
            radius: RADIUS_SM.into(),
        },
        text_color: Some(fg),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn banner_style(t: ThemeTokens, tone: SemanticTone) -> impl Fn(&Theme) -> container::Style {
    let bg = tone.soft_bg(t);
    let border = tone.border(t);
    move |_theme| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: BORDER_WIDTH,
            radius: RADIUS_MD.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn dot_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(color)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        text_color: None,
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn primary_button_style(t: ThemeTokens) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, fg) = match status {
            button::Status::Active => (t.accent, t.on_accent),
            button::Status::Hovered => (t.accent_hover, t.on_accent),
            button::Status::Pressed => (t.accent_pressed, t.on_accent),
            button::Status::Disabled => (t.disabled_bg, t.disabled_text),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: RADIUS_MD.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn secondary_button_style(t: ThemeTokens) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, fg, border_c) = match status {
            button::Status::Active => (t.surface, t.text_primary, t.border),
            button::Status::Hovered => (t.surface_secondary, t.text_primary, t.text_muted),
            button::Status::Pressed => (t.surface_elevated, t.text_primary, t.text_muted),
            button::Status::Disabled => (t.disabled_bg, t.disabled_text, t.border_subtle),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: border_c,
                width: BORDER_WIDTH,
                radius: RADIUS_MD.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn text_button_style(t: ThemeTokens) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, fg) = match status {
            button::Status::Active => (Color::TRANSPARENT, t.accent_text),
            button::Status::Hovered => (t.surface_secondary, t.accent_text),
            button::Status::Pressed => (t.surface_elevated, t.accent_text),
            button::Status::Disabled => (Color::TRANSPARENT, t.disabled_text),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: RADIUS_SM.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn destructive_button_style(
    t: ThemeTokens,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, fg, border_c) = match status {
            button::Status::Active => (SemanticTone::Error.soft_bg(t), t.error, t.error),
            button::Status::Hovered => (
                Color::from_rgb(0.725, 0.110, 0.110),
                Color::WHITE,
                Color::from_rgb(0.725, 0.110, 0.110),
            ),
            button::Status::Pressed => (
                Color::from_rgb(0.600, 0.090, 0.090),
                Color::WHITE,
                Color::from_rgb(0.600, 0.090, 0.090),
            ),
            button::Status::Disabled => (t.disabled_bg, t.disabled_text, t.border_subtle),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: border_c,
                width: BORDER_WIDTH,
                radius: RADIUS_MD.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn nav_item_style(
    t: ThemeTokens,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            t.accent_soft
        } else if matches!(status, button::Status::Hovered) {
            t.surface_secondary
        } else if matches!(status, button::Status::Pressed) {
            t.surface_elevated
        } else {
            Color::TRANSPARENT
        };
        let fg = if active {
            t.accent_text
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            t.text_primary
        } else {
            t.text_secondary
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: if active {
                    SemanticTone::Accent.border(t)
                } else {
                    Color::TRANSPARENT
                },
                width: if active { BORDER_WIDTH } else { 0.0 },
                radius: RADIUS_MD.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn tab_button_style(
    t: ThemeTokens,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            t.surface_secondary
        } else if matches!(status, button::Status::Hovered) {
            t.background
        } else {
            Color::TRANSPARENT
        };
        let fg = if active || matches!(status, button::Status::Hovered) {
            t.text_primary
        } else {
            t.text_muted
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: if active { t.border } else { Color::TRANSPARENT },
                width: if active { BORDER_WIDTH } else { 0.0 },
                radius: RADIUS_MD.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

/// High-contrast selectable choice chip (used for key count and cryptographic algorithm selectors).
pub fn choice_chip_style(
    t: ThemeTokens,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let (bg, fg, border_color, border_width) = if active {
            (t.accent_soft, t.accent_text, t.accent, BORDER_FOCUS_WIDTH)
        } else if matches!(status, button::Status::Hovered) {
            (
                t.surface_elevated,
                t.text_primary,
                t.text_muted,
                BORDER_WIDTH,
            )
        } else if matches!(status, button::Status::Pressed) {
            (t.surface_elevated, t.text_primary, t.accent, BORDER_WIDTH)
        } else {
            (
                t.surface_secondary,
                t.text_secondary,
                t.border,
                BORDER_WIDTH,
            )
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: border_color,
                width: border_width,
                radius: RADIUS_MD.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

/// Container style highlighting an active selectable row/card (for example, setup profiles).
pub fn selected_card_style(t: ThemeTokens, selected: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(if selected {
            t.accent_soft
        } else {
            t.surface_secondary
        })),
        border: Border {
            color: if selected { t.accent } else { t.border_subtle },
            width: if selected {
                BORDER_FOCUS_WIDTH
            } else {
                BORDER_WIDTH
            },
            radius: RADIUS_MD.into(),
        },
        text_color: Some(t.text_primary),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn icon_toggle_style(
    t: ThemeTokens,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            t.surface_secondary
        } else if matches!(status, button::Status::Hovered) {
            t.background
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { t.text_primary } else { t.text_muted },
            border: Border {
                color: if active { t.border } else { Color::TRANSPARENT },
                width: if active { BORDER_WIDTH } else { 0.0 },
                radius: RADIUS_SM.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn input_style(
    t: ThemeTokens,
    has_error: bool,
) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_theme, status| {
        let (border_color, width) = if has_error {
            (t.error, BORDER_FOCUS_WIDTH)
        } else {
            match status {
                text_input::Status::Focused { .. } => (t.border_focused, BORDER_FOCUS_WIDTH),
                text_input::Status::Hovered => (t.text_muted, BORDER_WIDTH),
                _ => (t.border, BORDER_WIDTH),
            }
        };
        text_input::Style {
            background: Background::Color(t.background),
            border: Border {
                color: border_color,
                width,
                radius: RADIUS_MD.into(),
            },
            icon: t.text_muted,
            placeholder: t.text_muted,
            value: t.text_primary,
            selection: t.selection,
        }
    }
}

pub fn editor_style(
    t: ThemeTokens,
    has_error: bool,
) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |_theme, status| {
        let (border_color, width) = if has_error {
            (t.error, BORDER_FOCUS_WIDTH)
        } else {
            match status {
                text_editor::Status::Focused { .. } => (t.border_focused, BORDER_FOCUS_WIDTH),
                text_editor::Status::Hovered => (t.text_muted, BORDER_WIDTH),
                _ => (t.border, BORDER_WIDTH),
            }
        };
        text_editor::Style {
            background: Background::Color(t.background),
            border: Border {
                color: border_color,
                width,
                radius: RADIUS_MD.into(),
            },
            placeholder: t.text_muted,
            value: t.text_primary,
            selection: t.selection,
        }
    }
}

pub fn pick_list_style(t: ThemeTokens) -> impl Fn(&Theme, pick_list::Status) -> pick_list::Style {
    move |_theme, status| {
        let border_color = match status {
            pick_list::Status::Opened { .. } => t.border_focused,
            pick_list::Status::Hovered => t.text_muted,
            pick_list::Status::Active => t.border,
        };
        pick_list::Style {
            text_color: t.text_primary,
            placeholder_color: t.text_muted,
            handle_color: t.text_secondary,
            background: Background::Color(t.background),
            border: Border {
                color: border_color,
                width: BORDER_WIDTH,
                radius: RADIUS_MD.into(),
            },
        }
    }
}

pub fn checkbox_style(t: ThemeTokens) -> impl Fn(&Theme, checkbox::Status) -> checkbox::Style {
    move |_theme, status| {
        let checked = matches!(
            status,
            checkbox::Status::Active { is_checked: true }
                | checkbox::Status::Hovered { is_checked: true }
                | checkbox::Status::Disabled { is_checked: true }
        );
        checkbox::Style {
            background: Background::Color(if checked { t.accent } else { t.background }),
            icon_color: t.on_accent,
            border: Border {
                color: if checked { t.accent } else { t.border },
                width: BORDER_WIDTH,
                radius: RADIUS_SM.into(),
            },
            text_color: Some(t.text_primary),
        }
    }
}

pub fn toggler_style(t: ThemeTokens) -> impl Fn(&Theme, toggler::Status) -> toggler::Style {
    move |_theme, status| {
        let toggled = matches!(
            status,
            toggler::Status::Active { is_toggled: true }
                | toggler::Status::Hovered { is_toggled: true }
                | toggler::Status::Disabled { is_toggled: true }
        );
        toggler::Style {
            background: Background::Color(if toggled {
                t.accent
            } else {
                t.surface_elevated
            }),
            background_border_width: BORDER_WIDTH,
            background_border_color: if toggled { t.accent } else { t.border },
            foreground: Background::Color(if toggled {
                t.on_accent
            } else {
                t.text_secondary
            }),
            foreground_border_width: 0.0,
            foreground_border_color: Color::TRANSPARENT,
            text_color: Some(t.text_primary),
            border_radius: Some(999.0.into()),
            padding_ratio: 0.14,
        }
    }
}

pub fn divider_style(t: ThemeTokens) -> impl Fn(&Theme) -> rule::Style {
    move |_theme| rule::Style {
        color: t.border_subtle,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

pub fn progress_style(t: ThemeTokens) -> impl Fn(&Theme) -> progress_bar::Style {
    move |_theme| progress_bar::Style {
        background: Background::Color(t.surface_secondary),
        bar: Background::Color(t.accent),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: RADIUS_SM.into(),
        },
    }
}

pub fn scrollable_style(
    t: ThemeTokens,
    use_surface_bg: bool,
) -> impl Fn(&Theme, scrollable::Status) -> scrollable::Style {
    let bg = if use_surface_bg {
        t.surface
    } else {
        t.background
    };
    move |_theme, status| {
        let scroller_color = match status {
            scrollable::Status::Hovered {
                is_vertical_scrollbar_hovered: true,
                ..
            }
            | scrollable::Status::Dragged {
                is_vertical_scrollbar_dragged: true,
                ..
            } => t.text_muted,
            _ => t.border,
        };
        let rail = scrollable::Rail {
            background: Some(Background::Color(Color::TRANSPARENT)),
            border: Border::default(),
            scroller: scrollable::Scroller {
                background: Background::Color(scroller_color),
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 0.0,
                    radius: RADIUS_SM.into(),
                },
            },
        };
        scrollable::Style {
            container: container::Style {
                background: Some(Background::Color(bg)),
                border: Border::default(),
                text_color: Some(t.text_primary),
                shadow: Shadow::default(),
                snap: true,
            },
            vertical_rail: rail,
            horizontal_rail: rail,
            gap: Some(Background::Color(bg)),
            auto_scroll: scrollable::AutoScroll {
                background: Background::Color(t.surface),
                border: Border {
                    color: t.border,
                    width: BORDER_WIDTH,
                    radius: RADIUS_MD.into(),
                },
                shadow: Shadow::default(),
                icon: t.text_primary,
            },
        }
    }
}
