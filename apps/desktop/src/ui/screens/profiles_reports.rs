//! Profiles & Reports screen - topbar tabbed reusable secret-free Profiles and
//! sanitized Report Preview / Export + local Activity Log.

use crate::state::{Message, NavPage, ProfilesReportsTab, ReportFormat, YubiKeyGenApp};
use crate::ui::components::{divider, mono_badge, page_header, section_heading, status_tag};
use crate::ui::theme::{
    FONT_MONO, FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, MAX_FORM_WIDTH, SPACE_LG, SPACE_MD, SPACE_SM,
    SPACE_XS, SemanticTone, TEXT_BODY, TEXT_CAPTION, TEXT_SUPPORTING, checkbox_style,
    code_panel_style, editor_style, primary_button_style, secondary_button_style,
    surface_panel_style, tab_button_style,
};
use iced::widget::{Column, Space, button, checkbox, column, container, row, text, text_editor};
use iced::{Alignment, Element, Length};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    match app.profiles_reports_tab {
        ProfilesReportsTab::Profiles => view_profiles(app),
        ProfilesReportsTab::ReportsLog => view_reports_log(app),
    }
}

fn view_profiles(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let mut list_col =
        Column::new()
            .spacing(SPACE_SM)
            .push(section_heading(t, "Available profiles", None));
    for (i, p) in app.profiles.iter().enumerate() {
        if i > 0 {
            list_col = list_col.push(divider(t));
        }
        list_col = list_col.push(
            row![
                column![
                    row![
                        text(&p.name)
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_BODY)
                            .color(t.text_primary),
                        status_tag(t, p.role.to_string(), SemanticTone::Neutral),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text(&p.description)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_secondary),
                    text(format!("Hardware: {}", p.hardware_requirements))
                        .size(TEXT_CAPTION)
                        .color(t.text_muted),
                ]
                .spacing(4)
                .width(Length::Fill),
                button(
                    text("Inspect TOML")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                )
                .padding([7, 13])
                .style(secondary_button_style(t))
                .on_press(Message::ExportSelectedProfile(p.id.clone())),
                button(
                    text("Use in setup")
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_SUPPORTING)
                )
                .padding([7, 13])
                .style(primary_button_style(t))
                .on_press(Message::WizardSelectProfile(p.id.clone())),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
        );
    }

    let mut import_col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            "Import custom profile (TOML or JSON)",
            Some("Profiles containing PINs, management keys, or private keys are automatically rejected."),
        ))
        .push(
            column![
                text("Profile definition")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                text_editor(&app.custom_profile_editor)
                    .placeholder("Paste a secret-free TOML or JSON profile, or select Inspect TOML above...")
                    .font(FONT_MONO)
                    .size(TEXT_CAPTION)
                    .height(Length::Fixed(180.0))
                    .style(editor_style(t, app.custom_profile_error.is_some()))
                    .on_action(Message::CustomProfileEditorAction),
            ]
            .spacing(6)
            .max_width(MAX_FORM_WIDTH),
        );

    if let Some(err) = &app.custom_profile_error {
        import_col = import_col.push(
            text(err)
                .font(FONT_UI_MEDIUM)
                .size(TEXT_CAPTION)
                .color(t.error),
        );
    }

    import_col = import_col.push(
        row![
            button(
                text("Validate and save profile")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::ImportCustomProfile),
            button(
                text("Open Guided Setup")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::Navigate(NavPage::GuidedSetup)),
        ]
        .spacing(SPACE_SM),
    );

    column![
        page_header(
            t,
            "Configuration Profiles",
            "Reusable, secret-free provisioning blueprints saved locally in your config directory.",
            None,
        ),
        container(list_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        container(import_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_LG)
    .into()
}

fn view_reports_log(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let report_panel = container(
        column![
            row![
                checkbox(app.redact_serial_in_reports)
                    .label("Redact YubiKey serial number in exported reports")
                    .text_size(TEXT_BODY)
                    .style(checkbox_style(t))
                    .on_toggle(Message::ToggleRedactSerial),
                Space::new().width(Length::Fill),
                row![
                    button(text("Markdown").font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                        .padding([6, 12])
                        .style(tab_button_style(
                            t,
                            app.report_preview_format == ReportFormat::Markdown
                        ))
                        .on_press(Message::PreviewReport(ReportFormat::Markdown)),
                    button(text("JSON").font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                        .padding([6, 12])
                        .style(tab_button_style(
                            t,
                            app.report_preview_format == ReportFormat::Json
                        ))
                        .on_press(Message::PreviewReport(ReportFormat::Json)),
                    button(text("HTML").font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                        .padding([6, 12])
                        .style(tab_button_style(
                            t,
                            app.report_preview_format == ReportFormat::Html
                        ))
                        .on_press(Message::PreviewReport(ReportFormat::Html)),
                ]
                .spacing(4),
            ]
            .spacing(SPACE_SM)
            .align_y(Alignment::Center),
            row![
                button(text("Save Markdown").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                    .padding([8, 15])
                    .style(primary_button_style(t))
                    .on_press(Message::SaveReportToFile(ReportFormat::Markdown)),
                button(text("Save JSON").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                    .padding([8, 15])
                    .style(secondary_button_style(t))
                    .on_press(Message::SaveReportToFile(ReportFormat::Json)),
                button(
                    text("Save HTML (Print to PDF)")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_BODY)
                )
                .padding([8, 15])
                .style(secondary_button_style(t))
                .on_press(Message::SaveReportToFile(ReportFormat::Html)),
                button(text("Copy preview").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                    .padding([8, 15])
                    .style(secondary_button_style(t))
                    .on_press(Message::CopyToClipboard {
                        label: "Sanitized report".into(),
                        content: app.report_preview.clone(),
                    }),
            ]
            .spacing(SPACE_XS),
            container(
                text(&app.report_preview)
                    .font(FONT_MONO)
                    .size(TEXT_CAPTION)
                    .color(t.text_secondary)
            )
            .padding(14)
            .width(Length::Fill)
            .style(code_panel_style(t)),
        ]
        .spacing(SPACE_MD),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    let mut log_col = Column::new().spacing(SPACE_XS).push(section_heading(
        t,
        "Local activity log",
        Some("All PINs, management keys, and private keys are excluded from logs."),
    ));
    if app.activity_log.is_empty() {
        log_col = log_col.push(
            text("No activity recorded yet in this session.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    } else {
        for (i, entry) in app.activity_log.iter().take(25).enumerate() {
            if i > 0 {
                log_col = log_col.push(divider(t));
            }
            let level_tone = match entry.level {
                ykg_reporting::LogLevel::Error => SemanticTone::Error,
                ykg_reporting::LogLevel::Warn => SemanticTone::Warning,
                _ => SemanticTone::Info,
            };
            log_col = log_col.push(
                row![
                    mono_badge(t, entry.timestamp.format("%H:%M:%S").to_string()),
                    status_tag(t, format!("{:?}", entry.level), level_tone),
                    text(format!(
                        "{} - {} ({}) - {}",
                        entry.operation,
                        entry.status,
                        entry.device_serial.as_deref().unwrap_or("None"),
                        entry.detail
                    ))
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary)
                    .width(Length::Fill),
                ]
                .spacing(SPACE_XS)
                .align_y(Alignment::Center),
            );
        }
    }

    column![
        page_header(
            t,
            "Reports and Activity Log",
            "Preview and save sanitized configuration reports in Markdown, JSON, or HTML.",
            None,
        ),
        report_panel,
        container(log_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_LG)
    .into()
}
