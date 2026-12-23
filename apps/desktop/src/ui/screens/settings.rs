//! Settings screen - grouped GNOME/macOS-style preference rows, local data paths,
//! and host diagnostics.

use crate::state::{Message, YubiKeyGenApp};
use crate::ui::components::{
    copyable_value_row, divider, form_field, page_header, section_heading, settings_row, status_tag,
};
use crate::ui::theme::{
    FONT_UI_MEDIUM, SPACE_LG, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone, TEXT_BODY, TEXT_CAPTION,
    TEXT_SUPPORTING, input_style, secondary_button_style, surface_panel_style, tab_button_style,
    toggler_style,
};
use iced::widget::{Column, Space, button, column, container, row, text, text_input, toggler};
use iced::{Alignment, Element, Length};
use ykg_core::{OperatingMode, ThemePreference};
use ykg_platform::DiagnosticStatus;

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let theme_picker = row![
        theme_btn(app, "Light", ThemePreference::Light),
        theme_btn(app, "Dark", ThemePreference::Dark),
        theme_btn(app, "System", ThemePreference::System),
    ]
    .spacing(4);

    let mode_picker = row![
        mode_btn(app, "Beginner", OperatingMode::Beginner),
        mode_btn(app, "Advanced", OperatingMode::Advanced),
        mode_btn(app, "Expert", OperatingMode::Expert),
    ]
    .spacing(4);

    let general_panel = container(
        column![
            section_heading(t, "Appearance and preferences", None),
            settings_row(
                t,
                "Theme",
                "Choose Light, Dark, or follow your operating system preference automatically.",
                theme_picker.into(),
            ),
            divider(t),
            settings_row(
                t,
                "Guidance detail level",
                "Controls default detail verbosity in setup guidance and reports.",
                mode_picker.into(),
            ),
            divider(t),
            settings_row(
                t,
                "Watch for USB YubiKey changes",
                "Optional background poll every 8 seconds. Leave off to scan at startup and with Refresh (Ctrl+R) only, avoiding smart-card reader contention.",
                toggler(app.hotplug_watch_enabled)
                    .style(toggler_style(t))
                    .on_toggle(Message::ToggleHotplugWatch)
                    .into(),
            ),
            divider(t),
            form_field(
                t,
                "Advisory catalog source URL (HTTPS only)",
                Some("Saved locally for reference. YubiKey Gen never fetches remote URLs automatically."),
                app.advisory_url_error.as_deref(),
                row![
                    text_input("https://...", &app.advisory_feed_url_input)
                        .size(TEXT_BODY)
                        .padding([9, 12])
                        .style(input_style(t, app.advisory_url_error.is_some()))
                        .on_input(Message::SetAdvisoryFeedUrlInput)
                        .width(Length::Fill),
                    button(text("Save URL").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                        .padding([9, 15])
                        .style(secondary_button_style(t))
                        .on_press(Message::SaveAdvisoryFeedUrl),
                ]
                .spacing(SPACE_XS)
                .align_y(Alignment::Center)
                .into(),
            ),
            divider(t),
            section_heading(
                t,
                "Local application directories",
                Some("Only non-secret preferences and profiles are stored locally. PINs and private keys are never persisted."),
            ),
            copyable_value_row(t, "Settings file", &app.settings_path_display, "Settings path"),
            copyable_value_row(t, "Data directory", &app.data_dir_display, "Data directory"),
            copyable_value_row(t, "Logs directory", &app.log_dir_display, "Logs directory"),
        ]
        .spacing(SPACE_MD),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    // Host diagnostics
    let mut diag_col = Column::new().spacing(SPACE_SM).push(
        row![
            section_heading(
                t,
                format!(
                    "Host diagnostics ({} / {})",
                    app.diagnostics.os_name, app.diagnostics.arch
                ),
                None,
            ),
            Space::new().width(Length::Fill),
            button(
                text("Re-run checks")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
            )
            .padding([7, 13])
            .style(secondary_button_style(t))
            .on_press(Message::RefreshDiagnostics),
        ]
        .align_y(Alignment::Center),
    );
    if app.diagnostics.checks.is_empty() {
        diag_col = diag_col.push(
            text("Checking host tools and smart card services...")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    } else {
        for (i, chk) in app.diagnostics.checks.iter().enumerate() {
            if i > 0 {
                diag_col = diag_col.push(divider(t));
            }
            let (tag, tone) = match chk.status {
                DiagnosticStatus::Ready => ("Ready", SemanticTone::Success),
                DiagnosticStatus::Warning => ("Warning", SemanticTone::Warning),
                DiagnosticStatus::Missing => ("Missing", SemanticTone::Error),
            };
            let mut item = column![
                row![
                    status_tag(t, tag, tone),
                    text(&chk.name)
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_BODY)
                        .color(t.text_primary),
                ]
                .spacing(SPACE_XS)
                .align_y(Alignment::Center),
                text(&chk.detail)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary),
            ]
            .spacing(4);
            if let Some(rem) = &chk.remediation {
                item = item.push(
                    text(format!("Next step: {rem}"))
                        .size(TEXT_CAPTION)
                        .color(t.text_muted),
                );
            }
            diag_col = diag_col.push(item);
        }
    }
    for note in &app.diagnostics.platform_notes {
        diag_col = diag_col.push(
            text(format!("- {note}"))
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
    }
    let diag_panel = container(diag_col)
        .padding(20)
        .width(Length::Fill)
        .style(surface_panel_style(t));

    column![
        page_header(
            t,
            "Settings",
            "Configure appearance, hardware detection, local directories, and host diagnostics.",
            None,
        ),
        general_panel,
        diag_panel,
    ]
    .spacing(SPACE_LG)
    .into()
}

fn theme_btn<'a>(
    app: &YubiKeyGenApp,
    label: &'a str,
    pref: ThemePreference,
) -> Element<'a, Message> {
    let t = app.tokens();
    let active = app.theme == pref;
    button(text(label).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
        .padding([6, 12])
        .style(tab_button_style(t, active))
        .on_press(Message::SetTheme(pref))
        .into()
}

fn mode_btn<'a>(app: &YubiKeyGenApp, label: &'a str, mode: OperatingMode) -> Element<'a, Message> {
    let t = app.tokens();
    let active = app.mode == mode;
    button(text(label).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
        .padding([6, 12])
        .style(tab_button_style(t, active))
        .on_press(Message::SetMode(mode))
        .into()
}
