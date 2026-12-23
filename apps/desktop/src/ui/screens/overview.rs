//! Overview screen - calm device summary, plain-language readiness checks,
//! occupied key slots, and expandable technical metadata (zero card-in-card clutter).

use crate::state::{AppTab, Message, NavPage, SecurityTab, YubiKeyGenApp};
use crate::ui::components::{
    copyable_value_row, divider, empty_state, metric_value, mono_badge, page_header,
    section_heading, slot_list_row, status_tag,
};
use crate::ui::theme::{
    FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, SPACE_LG, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone,
    TEXT_BODY, TEXT_CAPTION, TEXT_SUPPORTING, primary_button_style, secondary_button_style,
    surface_panel_style, text_button_style,
};
use iced::widget::{Column, Space, button, column, container, row, text};
use iced::{Alignment, Element, Length};
use ykg_advisories::AdvisorySeverity;
use ykg_device::resolve_capabilities;

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let Some(dev) = app.selected_device() else {
        let actions = row![
            button(
                text("Refresh devices")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::RefreshDevices),
            button(
                text("Check host diagnostics")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::Navigate(NavPage::Settings)),
        ]
        .spacing(SPACE_SM);

        return column![
            page_header(
                t,
                "Overview",
                "Connect a YubiKey to inspect hardware capabilities, keys, and security status.",
                None,
            ),
            empty_state(
                t,
                "No YubiKey detected",
                "Plug a YubiKey into a USB port or hold it against an NFC reader, then select Refresh devices. If a connected key does not appear, open Host Diagnostics in Settings to check pcscd, ykman, and GnuPG.",
                actions.into(),
            ),
        ]
        .spacing(SPACE_LG)
        .into();
    };

    let header = page_header(
        t,
        format!("{}", dev.model),
        format!(
            "Serial #{}  |  Firmware {}  |  {}  |  {}",
            dev.serial,
            dev.firmware,
            dev.form_factor,
            if dev.nfc_supported {
                "USB and NFC"
            } else {
                "USB only"
            }
        ),
        Some(
            button(
                text("Start guided setup")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY),
            )
            .padding([9, 18])
            .style(primary_button_style(t))
            .on_press(Message::Navigate(NavPage::GuidedSetup))
            .into(),
        ),
    );

    // Flat summary strip (one unified surface panel split by crisp columns - no nested cards)
    let mod_plus = app
        .matched_advisories
        .iter()
        .filter(|a| a.severity >= AdvisorySeverity::Moderate)
        .count();
    let adv_tone = if mod_plus > 0 {
        SemanticTone::Warning
    } else {
        SemanticTone::Success
    };

    let (pqc_label, pqc_sub, pqc_tone) = match &app.pqc_assessment {
        Some(p) if p.native_pqc_hardware_verified => (
            "Evaluation beta",
            "ML-DSA / ML-KEM prototype hardware",
            SemanticTone::Accent,
        ),
        Some(_) => (
            "Classical hardware",
            "No native post-quantum hardware support",
            SemanticTone::Info,
        ),
        None => ("Not assessed", "Inspect device", SemanticTone::Neutral),
    };

    let (pol_label, pol_sub, pol_tone) = match &app.policy_report {
        Some(r) if r.mandatory_failures > 0 => (
            format!("{} mandatory fail", r.mandatory_failures),
            format!(
                "{} passed, {} warnings",
                r.passed_checks, r.recommendation_warnings
            ),
            SemanticTone::Error,
        ),
        Some(r) => (
            format!("{} passed", r.passed_checks),
            format!("{} warnings, 0 mandatory fails", r.recommendation_warnings),
            SemanticTone::Success,
        ),
        None => (
            "Not evaluated".into(),
            "Select a policy".into(),
            SemanticTone::Neutral,
        ),
    };

    let summary_strip = container(
        row![
            summary_cell(
                t,
                "Security advisories",
                format!("{} matched", app.matched_advisories.len()),
                format!("{mod_plus} moderate or higher"),
                adv_tone,
                "Review advisories",
                Message::SelectSecurityTab(SecurityTab::Advisories),
            ),
            summary_cell(
                t,
                "Post-quantum readiness",
                pqc_label,
                pqc_sub,
                pqc_tone,
                "View readiness",
                Message::SelectSecurityTab(SecurityTab::PqcReadiness),
            ),
            summary_cell(
                t,
                "Cryptographic policy",
                pol_label,
                pol_sub,
                pol_tone,
                "Inspect policy",
                Message::SelectSecurityTab(SecurityTab::Policies),
            ),
        ]
        .spacing(SPACE_LG),
    )
    .padding(16)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    // Left column: Hardware key slots (flat hairline list inside one panel)
    let mut slots_col = Column::new().spacing(SPACE_XS).push(
        row![
            section_heading(t, "Keys and certificates", None),
            Space::new().width(Length::Fill),
            button(
                text("Manage applications")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
            )
            .padding([5, 10])
            .style(text_button_style(t))
            .on_press(Message::SelectAppTab(AppTab::AllKeys)),
        ]
        .align_y(Alignment::Center),
    );
    let slots = dev.all_slots();
    if slots.is_empty() {
        slots_col = slots_col.push(
            text("This model does not include OpenPGP or PIV smart card slots.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    } else {
        for (i, slot) in slots.into_iter().take(5).enumerate() {
            if i > 0 {
                slots_col = slots_col.push(divider(t));
            }
            slots_col = slots_col.push(slot_list_row(t, slot, None));
        }
    }
    let slots_panel = container(slots_col)
        .padding(16)
        .width(Length::Fill)
        .style(surface_panel_style(t));

    // Left column bottom: Hardware & applications summary (balances vertical weight with right column)
    let caps = resolve_capabilities(dev);
    let ifaces_str = dev
        .enabled_interfaces
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    let mut app_badges = iced::widget::Row::new()
        .spacing(6)
        .align_y(Alignment::Center);
    if dev.enabled_apps.is_empty() {
        app_badges = app_badges.push(
            text("None detected")
                .size(TEXT_SUPPORTING)
                .color(t.text_muted),
        );
    } else {
        for app_item in &dev.enabled_apps {
            app_badges = app_badges.push(mono_badge(t, app_item.to_string()));
        }
    }

    let mut hardware_col = Column::new()
        .spacing(SPACE_XS)
        .push(
            row![
                section_heading(t, "Hardware and applications", None),
                Space::new().width(Length::Fill),
                button(
                    text(if app.show_technical_details {
                        "Less details"
                    } else {
                        "More details"
                    })
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                )
                .padding([4, 10])
                .style(text_button_style(t))
                .on_press(Message::ToggleTechnicalDetails),
            ]
            .align_y(Alignment::Center),
        )
        .push(copyable_value_row(
            t,
            "Serial number",
            &dev.serial,
            "Serial number",
        ))
        .push(divider(t))
        .push(
            row![
                text("Enabled applications")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                Space::new().width(Length::Fill),
                app_badges,
            ]
            .spacing(SPACE_SM)
            .align_y(Alignment::Center),
        )
        .push(divider(t))
        .push(
            row![
                text("Interfaces")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                Space::new().width(Length::Fill),
                text(if ifaces_str.is_empty() {
                    "USB".to_string()
                } else {
                    ifaces_str
                })
                .size(TEXT_SUPPORTING)
                .color(t.text_secondary),
            ]
            .spacing(SPACE_SM)
            .align_y(Alignment::Center),
        );

    if let Some(pgp) = &dev.openpgp {
        let retry_summary = format!(
            "User {} / Admin {}",
            pgp.pin_retries.user_retries,
            pgp.pin_retries
                .admin_or_puk_retries
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into())
        );
        let retry_tone = if pgp.pin_retries.user_retries <= 1 {
            SemanticTone::Error
        } else if pgp.pin_retries.user_retries == 2 {
            SemanticTone::Warning
        } else {
            SemanticTone::Success
        };
        hardware_col = hardware_col.push(divider(t)).push(
            row![
                text("OpenPGP PIN retries")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                Space::new().width(Length::Fill),
                status_tag(t, retry_summary, retry_tone),
            ]
            .spacing(SPACE_SM)
            .align_y(Alignment::Center),
        );
    }

    if app.show_technical_details {
        hardware_col = hardware_col
            .push(divider(t))
            .push(copyable_value_row(
                t,
                "Firmware version",
                dev.firmware.to_string(),
                "Firmware version",
            ))
            .push(
                text(format!(
                    "OpenPGP KDF: {}  |  PIV AES-256 mgmt key: {}  |  FIDO2 passkey slots: {}",
                    yes_no(caps.openpgp_kdf_supported),
                    yes_no(caps.piv_aes_mgmt_key_supported),
                    caps.fido2_max_resident_credentials
                ))
                .size(TEXT_CAPTION)
                .color(t.text_muted),
            );
    }

    if app.devices.len() > 1 {
        hardware_col = hardware_col.push(divider(t)).push(
            text("Connected YubiKeys")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
        for d in &app.devices {
            let is_active = app.selected_serial.as_deref() == Some(d.serial.as_str());
            hardware_col = hardware_col.push(
                row![
                    text(format!("{} (#{}, v{})", d.model, d.serial, d.firmware))
                        .size(TEXT_SUPPORTING)
                        .color(t.text_primary)
                        .width(Length::Fill),
                    button(
                        text(if is_active { "Selected" } else { "Select" })
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_CAPTION)
                    )
                    .padding([4, 10])
                    .style(secondary_button_style(t))
                    .on_press(Message::SelectDevice(d.serial.clone())),
                ]
                .spacing(SPACE_SM)
                .align_y(Alignment::Center),
            );
        }
    }

    let hardware_panel = container(hardware_col)
        .padding(16)
        .width(Length::Fill)
        .style(surface_panel_style(t));

    let left_col = column![slots_panel, hardware_panel]
        .spacing(SPACE_MD)
        .width(Length::FillPortion(6));

    // Right column: Recommended next steps (flat hairline list inside one panel)
    let mut actions_col =
        Column::new()
            .spacing(SPACE_XS)
            .push(section_heading(t, "Recommended next steps", None));
    if app.matched_advisories.is_empty() {
        actions_col = actions_col.push(
            text("No advisories matched for this device. Keep a backup YubiKey and offline recovery plan up to date.")
                .size(TEXT_BODY)
                .color(t.success),
        );
    } else {
        for (i, adv) in app.matched_advisories.iter().take(4).enumerate() {
            if i > 0 {
                actions_col = actions_col.push(divider(t));
            }
            actions_col = actions_col.push(
                column![
                    row![
                        status_tag(
                            t,
                            format!("{} - {}", adv.severity, adv.identifier),
                            crate::ui::components::severity_tone(adv.severity)
                        ),
                        text(&adv.title)
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_BODY)
                            .color(t.text_primary)
                            .width(Length::Fill),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text(&adv.recommendation)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_secondary),
                ]
                .spacing(4),
            );
        }
    }
    actions_col = actions_col.push(divider(t)).push(
        row![
            button(
                text("Backup and compare keys")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
            )
            .padding([7, 13])
            .style(secondary_button_style(t))
            .on_press(Message::Navigate(NavPage::BackupRecovery)),
            button(
                text("Export report")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
            )
            .padding([7, 13])
            .style(secondary_button_style(t))
            .on_press(Message::SelectProfilesReportsTab(
                crate::state::ProfilesReportsTab::ReportsLog
            )),
        ]
        .spacing(SPACE_XS),
    );
    let actions_panel = container(actions_col)
        .padding(16)
        .width(Length::FillPortion(5))
        .style(surface_panel_style(t));

    column![
        header,
        summary_strip,
        row![left_col, actions_panel].spacing(SPACE_MD),
    ]
    .spacing(SPACE_MD)
    .into()
}

fn summary_cell<'a>(
    t: crate::ui::theme::ThemeTokens,
    label: &str,
    value: impl Into<String>,
    subtext: impl Into<String>,
    tone: SemanticTone,
    link_label: &str,
    action: Message,
) -> Element<'a, Message> {
    column![
        text(label.to_string())
            .font(FONT_UI_MEDIUM)
            .size(TEXT_CAPTION)
            .color(t.text_muted),
        metric_value(t, value, tone),
        text(subtext.into())
            .size(TEXT_CAPTION)
            .color(t.text_secondary),
        Space::new().height(4),
        button(
            text(link_label.to_string())
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
        )
        .padding([4, 0])
        .style(text_button_style(t))
        .on_press(action),
    ]
    .spacing(4)
    .width(Length::Fill)
    .into()
}

fn yes_no(v: bool) -> &'static str {
    if v { "Yes" } else { "No" }
}
