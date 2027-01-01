//! Profiles & Reports screen - topbar tabbed reusable secret-free Profiles and
//! sanitized Report Preview / Export + local Activity Log.

use crate::state::{Message, NavPage, ProfilesReportsTab, ReportFormat, YubiKeyGenApp};
use crate::ui::components::{divider, mono_badge, page_header, section_heading, status_tag};
use crate::ui::theme::{
    FONT_MONO, FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, MAX_FORM_WIDTH, SPACE_MD, SPACE_SM, SPACE_XS,
    SemanticTone, TEXT_BODY, TEXT_CAPTION, TEXT_SECTION, TEXT_SUBSECTION, TEXT_SUPPORTING,
    ThemeTokens, checkbox_style, choice_chip_style, code_panel_style, editor_style,
    inset_panel_style, primary_button_style, secondary_button_style, surface_panel_style,
    tab_button_style,
};
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, row, text, text_editor,
};
use iced::{Alignment, Element, Length};
use ykg_advisories::AdvisorySeverity;
use ykg_core::format_utc_datetime;
use ykg_reporting::SanitizedDeviceReport;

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
            .padding(16)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        container(import_col)
            .padding(16)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_MD)
    .into()
}

fn view_reports_log(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let supports_rendered = matches!(
        app.report_preview_format,
        ReportFormat::Markdown | ReportFormat::Html
    ) && app.report_data.is_some();

    let mut format_controls = Row::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(
            button(
                text("Markdown")
                    .font(if app.report_preview_format == ReportFormat::Markdown {
                        FONT_UI_SEMIBOLD
                    } else {
                        FONT_UI_MEDIUM
                    })
                    .size(TEXT_SUPPORTING),
            )
            .padding([6, 12])
            .style(choice_chip_style(
                t,
                app.report_preview_format == ReportFormat::Markdown,
            ))
            .on_press(Message::PreviewReport(ReportFormat::Markdown)),
        )
        .push(
            button(
                text("JSON")
                    .font(if app.report_preview_format == ReportFormat::Json {
                        FONT_UI_SEMIBOLD
                    } else {
                        FONT_UI_MEDIUM
                    })
                    .size(TEXT_SUPPORTING),
            )
            .padding([6, 12])
            .style(choice_chip_style(
                t,
                app.report_preview_format == ReportFormat::Json,
            ))
            .on_press(Message::PreviewReport(ReportFormat::Json)),
        )
        .push(
            button(
                text("HTML")
                    .font(if app.report_preview_format == ReportFormat::Html {
                        FONT_UI_SEMIBOLD
                    } else {
                        FONT_UI_MEDIUM
                    })
                    .size(TEXT_SUPPORTING),
            )
            .padding([6, 12])
            .style(choice_chip_style(
                t,
                app.report_preview_format == ReportFormat::Html,
            ))
            .on_press(Message::PreviewReport(ReportFormat::Html)),
        );

    if supports_rendered {
        format_controls = format_controls
            .push(Space::new().width(8))
            .push(
                button(text("Rendered").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                    .padding([6, 10])
                    .style(tab_button_style(t, !app.report_show_raw))
                    .on_press(Message::ToggleReportRawView(false)),
            )
            .push(
                button(text("Raw source").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                    .padding([6, 10])
                    .style(tab_button_style(t, app.report_show_raw))
                    .on_press(Message::ToggleReportRawView(true)),
            );
    }

    let preview_body: Element<'_, Message> = if supports_rendered
        && !app.report_show_raw
        && let Some(report) = &app.report_data
    {
        view_rendered_report(t, report, app.report_preview_format)
    } else {
        container(
            text(&app.report_preview)
                .font(FONT_MONO)
                .size(TEXT_CAPTION)
                .color(t.text_secondary),
        )
        .padding(14)
        .width(Length::Fill)
        .style(code_panel_style(t))
        .into()
    };

    let report_panel = container(
        column![
            row![
                checkbox(app.redact_serial_in_reports)
                    .label("Redact YubiKey serial number in exported reports")
                    .text_size(TEXT_BODY)
                    .style(checkbox_style(t))
                    .on_toggle(Message::ToggleRedactSerial),
                Space::new().width(Length::Fill),
                format_controls,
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
                button(text("Copy source").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                    .padding([8, 15])
                    .style(secondary_button_style(t))
                    .on_press(Message::CopyToClipboard {
                        label: "Sanitized report".into(),
                        content: app.report_preview.clone(),
                    }),
            ]
            .spacing(SPACE_XS),
            preview_body,
        ]
        .spacing(SPACE_SM),
    )
    .padding(16)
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
                    mono_badge(t, ykg_core::format_utc_time(entry.timestamp)),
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
            "Preview rendered reports or raw export output in Markdown, JSON, or HTML.",
            None,
        ),
        report_panel,
        container(log_col)
            .padding(16)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_MD)
    .into()
}

/// Pure-Rust native rendered document preview for Markdown and HTML reports
/// (zero WebView, zero HTML/JS execution, zero external dependencies).
fn view_rendered_report<'a>(
    t: ThemeTokens,
    report: &'a SanitizedDeviceReport,
    fmt: ReportFormat,
) -> Element<'a, Message> {
    let format_badge = match fmt {
        ReportFormat::Html => "Rendered HTML document preview",
        _ => "Rendered Markdown document preview",
    };

    let mut doc = Column::new()
        .spacing(SPACE_SM)
        .push(
            row![
                column![
                    text("YubiKey Gen - Sanitized Device and Security Report")
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_SECTION)
                        .color(t.text_primary),
                    text(format!(
                        "Generated: {}  |  {} v{}",
                        format_utc_datetime(report.generated_at),
                        report.application_name,
                        report.application_version
                    ))
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                status_tag(t, format_badge, SemanticTone::Accent),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
        )
        .push(
            row![
                status_tag(t, &report.device_model, SemanticTone::Neutral),
                mono_badge(
                    t,
                    format!(
                        "Serial: {}{}",
                        report.device_serial,
                        if report.serial_redacted {
                            " (redacted)"
                        } else {
                            ""
                        }
                    )
                ),
                mono_badge(t, format!("Firmware {}", report.firmware_version)),
                mono_badge(t, &report.device_source),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
        )
        .push(divider(t));

    // Enabled applications
    let mut apps_row = Row::new().spacing(6).align_y(Alignment::Center).push(
        text("Enabled applications:")
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
    );
    if report.enabled_apps.is_empty() {
        apps_row = apps_row.push(text("None reported").size(TEXT_CAPTION).color(t.text_muted));
    } else {
        for app in &report.enabled_apps {
            apps_row = apps_row.push(mono_badge(t, app.to_string()));
        }
    }
    doc = doc.push(apps_row).push(divider(t));

    // Key and certificate slots table
    let mut slots_col = Column::new().spacing(6).push(
        text("Key and Certificate Slots")
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_SUBSECTION)
            .color(t.text_primary),
    );
    if report.slots.is_empty() {
        slots_col = slots_col.push(
            text("No OpenPGP or PIV slots reported for this device.")
                .size(TEXT_SUPPORTING)
                .color(t.text_muted),
        );
    } else {
        slots_col = slots_col.push(
            row![
                text("Application")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted)
                    .width(Length::FillPortion(2)),
                text("Slot")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted)
                    .width(Length::FillPortion(1)),
                text("Occupied")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted)
                    .width(Length::FillPortion(1)),
                text("Algorithm")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted)
                    .width(Length::FillPortion(2)),
                text("Touch Policy")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted)
                    .width(Length::FillPortion(2)),
                text("Hardware")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted)
                    .width(Length::FillPortion(1)),
            ]
            .spacing(SPACE_XS),
        );
        for slot in &report.slots {
            let alg_str = slot
                .algorithm
                .map(|a| a.to_string())
                .unwrap_or_else(|| "Empty".into());
            slots_col = slots_col.push(divider(t)).push(
                row![
                    text(slot.app.to_string())
                        .size(TEXT_CAPTION)
                        .color(t.text_primary)
                        .width(Length::FillPortion(2)),
                    text(&slot.slot_id)
                        .font(FONT_MONO)
                        .size(TEXT_CAPTION)
                        .color(t.accent_text)
                        .width(Length::FillPortion(1)),
                    text(if slot.occupied { "Yes" } else { "No" })
                        .size(TEXT_CAPTION)
                        .color(if slot.occupied {
                            t.success
                        } else {
                            t.text_muted
                        })
                        .width(Length::FillPortion(1)),
                    text(alg_str)
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary)
                        .width(Length::FillPortion(2)),
                    text(slot.touch_policy.to_string())
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary)
                        .width(Length::FillPortion(2)),
                    text(if slot.hardware_backed { "Yes" } else { "No" })
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary)
                        .width(Length::FillPortion(1)),
                ]
                .spacing(SPACE_XS)
                .align_y(Alignment::Center),
            );
        }
    }
    doc = doc.push(slots_col).push(divider(t));

    // Security advisories
    let mut adv_col = Column::new().spacing(6).push(
        text(format!("Security Advisories ({})", report.advisories.len()))
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_SUBSECTION)
            .color(t.text_primary),
    );
    if report.advisories.is_empty() {
        adv_col = adv_col.push(
            text("No matched security advisories for this device.")
                .size(TEXT_SUPPORTING)
                .color(t.success),
        );
    } else {
        for adv in &report.advisories {
            let tone = match adv.severity {
                AdvisorySeverity::Critical | AdvisorySeverity::High => SemanticTone::Error,
                AdvisorySeverity::Moderate => SemanticTone::Warning,
                AdvisorySeverity::Low | AdvisorySeverity::Info => SemanticTone::Info,
            };
            adv_col = adv_col.push(
                column![
                    row![
                        status_tag(t, adv.severity.to_string(), tone),
                        mono_badge(t, &adv.identifier),
                        text(&adv.title)
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_SUPPORTING)
                            .color(t.text_primary)
                            .width(Length::Fill),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text(&adv.description)
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary),
                    text(format!("Recommendation: {}", adv.recommendation))
                        .size(TEXT_CAPTION)
                        .color(t.text_muted),
                ]
                .spacing(3),
            );
        }
    }
    doc = doc.push(adv_col).push(divider(t));

    // Side-by-side Policy Evaluation + Post-Quantum Readiness cards
    let policy_card: Element<'a, Message> = if let Some(pol) = &report.policy_evaluation {
        container(
            column![
                text(format!("Policy: {}", pol.policy_name))
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                row![
                    status_tag(
                        t,
                        format!("{} passed", pol.passed_checks),
                        SemanticTone::Success
                    ),
                    status_tag(
                        t,
                        format!("{} warnings", pol.recommendation_warnings),
                        SemanticTone::Warning
                    ),
                    status_tag(
                        t,
                        format!("{} mandatory fails", pol.mandatory_failures),
                        if pol.mandatory_failures > 0 {
                            SemanticTone::Error
                        } else {
                            SemanticTone::Neutral
                        }
                    ),
                ]
                .spacing(6),
            ]
            .spacing(6),
        )
        .padding(12)
        .width(Length::FillPortion(1))
        .style(surface_panel_style(t))
        .into()
    } else {
        container(
            column![
                text("Cryptographic Policy")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                text("Not evaluated.")
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
            ]
            .spacing(4),
        )
        .padding(12)
        .width(Length::FillPortion(1))
        .style(surface_panel_style(t))
        .into()
    };

    let pqc = &report.pqc_assessment;
    let pqc_card = container(
        column![
            row![
                text("Post-Quantum Readiness")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary)
                    .width(Length::Fill),
                status_tag(
                    t,
                    if pqc.native_pqc_hardware_verified {
                        "Evaluation beta"
                    } else {
                        "Classical hardware"
                    },
                    if pqc.native_pqc_hardware_verified {
                        SemanticTone::Accent
                    } else {
                        SemanticTone::Info
                    }
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            text(&pqc.headline)
                .size(TEXT_CAPTION)
                .color(t.text_secondary),
            text(&pqc.summary).size(TEXT_CAPTION).color(t.text_muted),
        ]
        .spacing(4),
    )
    .padding(12)
    .width(Length::FillPortion(1))
    .style(surface_panel_style(t));

    doc = doc.push(
        row![policy_card, pqc_card]
            .spacing(SPACE_SM)
            .align_y(Alignment::Start),
    );

    if !report.provisioning_notes.is_empty() {
        let mut notes_col = Column::new().spacing(4).push(
            text("Provisioning Notes")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
        );
        for note in &report.provisioning_notes {
            notes_col = notes_col.push(
                text(format!("- {note}"))
                    .size(TEXT_CAPTION)
                    .color(t.text_secondary),
            );
        }
        doc = doc.push(divider(t)).push(notes_col);
    }

    let mut footer_col = Column::new().spacing(4).push(
        text("Backup Limitations & Privacy")
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
    );
    for lim in &report.backup_limitations {
        footer_col = footer_col.push(
            text(format!("- {lim}"))
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
    }
    doc = doc.push(divider(t)).push(footer_col);

    container(doc)
        .padding(16)
        .width(Length::Fill)
        .style(inset_panel_style(t))
        .into()
}
