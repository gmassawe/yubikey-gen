//! Help & About screen - application identity, repository link, independent disclosure,
//! keyboard shortcut reference, and core security guidance.

use crate::icons::app_brand_icon;
use crate::state::{Message, YubiKeyGenApp};
use crate::ui::GITHUB_REPO_URL;
use crate::ui::components::{divider, mono_badge, page_header, section_heading};
use crate::ui::theme::{
    FONT_UI_BOLD, FONT_UI_MEDIUM, MAX_PROSE_WIDTH, SPACE_LG, SPACE_MD, SPACE_SM, SPACE_XS,
    TEXT_BODY, TEXT_CAPTION, TEXT_SECTION, TEXT_SUPPORTING, secondary_button_style,
    surface_panel_style,
};
use iced::widget::{Column, Space, button, column, container, row, text};
use iced::{Alignment, Element, Length};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let about_panel = container(
        column![
            row![
                app_brand_icon(t.is_dark, 56.0),
                column![
                    row![
                        text("YubiKey Gen")
                            .font(FONT_UI_BOLD)
                            .size(TEXT_SECTION)
                            .color(t.text_primary),
                        mono_badge(t, format!("v{}", env!("CARGO_PKG_VERSION"))),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text("Cross-Platform Desktop Application - MIT License - George Massawe")
                        .size(TEXT_SUPPORTING)
                        .color(t.text_muted),
                ]
                .spacing(4),
                Space::new().width(Length::Fill),
                button(
                    text("Copy repository URL")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_CAPTION)
                )
                .padding([6, 11])
                .style(secondary_button_style(t))
                .on_press(Message::CopyToClipboard {
                    label: "Repository URL".into(),
                    content: GITHUB_REPO_URL.into(),
                }),
            ]
            .spacing(SPACE_MD)
            .align_y(Alignment::Center),
            divider(t),
            container(
                text("Independent project disclosure: YubiKey Gen is an independent open-source application and is not affiliated with, sponsored by, or endorsed by Yubico AB.")
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary),
            )
            .max_width(MAX_PROSE_WIDTH),
        ]
        .spacing(SPACE_SM),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    let shortcuts = [
        ("Ctrl+R", "Refresh connected YubiKeys"),
        ("Ctrl+,", "Open Settings"),
        ("Ctrl+1 .. Ctrl+8", "Switch between sidebar sections"),
        ("Tab / Shift+Tab", "Move keyboard focus across inputs"),
        ("Esc", "Dismiss status banner or cancel a pending reset"),
    ];
    let mut shortcuts_col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "Keyboard shortcuts",
        Some("On macOS, use Command in place of Ctrl."),
    ));
    for (idx, (keys, desc)) in shortcuts.iter().enumerate() {
        if idx > 0 {
            shortcuts_col = shortcuts_col.push(divider(t));
        }
        shortcuts_col = shortcuts_col.push(
            row![
                text(*desc)
                    .size(TEXT_BODY)
                    .color(t.text_primary)
                    .width(Length::Fill),
                mono_badge(t, *keys),
            ]
            .spacing(SPACE_MD)
            .align_y(Alignment::Center),
        );
    }
    let shortcuts_panel = container(shortcuts_col)
        .padding(20)
        .width(Length::Fill)
        .style(surface_panel_style(t));

    let guidance_items = [
        (
            "Hardware-backed keys cannot be extracted",
            "Private keys generated directly on a YubiKey stay inside the hardware security element. Keep a second backup YubiKey or offline master key for recovery.",
        ),
        (
            "Offline-first with zero telemetry",
            "YubiKey Gen never transmits device serial numbers, PINs, or key metadata over the network. Advisory catalog updates are verified locally with post-quantum ML-DSA-87 (FIPS 204) signatures.",
        ),
        (
            "Protected destructive operations",
            "Application resets and overwrites require a preview step, explicit target serial verification, and confirmation before any hardware write occurs. Failed PIN attempts are never auto-retried.",
        ),
    ];
    let mut guidance_col =
        Column::new()
            .spacing(SPACE_SM)
            .push(section_heading(t, "Security and usage notes", None));
    for (idx, (title, body)) in guidance_items.iter().enumerate() {
        if idx > 0 {
            guidance_col = guidance_col.push(divider(t));
        }
        guidance_col = guidance_col.push(
            container(
                column![
                    text(*title)
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_BODY)
                        .color(t.text_primary),
                    text(*body).size(TEXT_SUPPORTING).color(t.text_secondary),
                ]
                .spacing(4),
            )
            .max_width(MAX_PROSE_WIDTH),
        );
    }
    let guidance_panel = container(guidance_col)
        .padding(20)
        .width(Length::Fill)
        .style(surface_panel_style(t));

    column![
        page_header(
            t,
            "Help & About",
            "Application information, keyboard shortcuts, and hardware security principles.",
            None,
        ),
        about_panel,
        shortcuts_panel,
        guidance_panel,
    ]
    .spacing(SPACE_LG)
    .into()
}
