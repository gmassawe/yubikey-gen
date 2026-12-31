//! Security screen - topbar tabbed Advisories, Cryptographic Policies, and Post-Quantum Readiness.

use crate::state::{Message, SecurityTab, YubiKeyGenApp};
use crate::ui::components::{
    divider, empty_state, form_field, mono_badge, page_header, section_heading, severity_tone,
    status_banner, status_tag,
};
use crate::ui::theme::{
    FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, SPACE_LG, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone,
    TEXT_BODY, TEXT_CAPTION, TEXT_SUPPORTING, input_style, primary_button_style,
    surface_panel_style, tab_button_style,
};
use iced::widget::{Column, Row, Space, button, column, container, row, text, text_input};
use iced::{Alignment, Element, Length};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    match app.security_tab {
        SecurityTab::Advisories => view_advisories(app),
        SecurityTab::Policies => view_policies(app),
        SecurityTab::PqcReadiness => view_pqc(app),
    }
}

fn view_advisories(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let stale = app.advisory_catalog.is_stale(30);

    let mut col = Column::new().spacing(SPACE_LG).push(page_header(
        t,
        "Security Advisories",
        "Local firmware matching and hardware hygiene findings. Device serial numbers are never sent externally.",
        None,
    ));

    let catalog_panel = container(
        column![
            row![
                mono_badge(t, format!("Catalog v{}", app.advisory_catalog.catalog_version)),
                mono_badge(
                    t,
                    format!(
                        "Verified {}",
                        ykg_core::format_utc_date(app.advisory_catalog.last_updated)
                    )
                ),
                status_tag(
                    t,
                    if stale {
                        "Catalog older than 30 days"
                    } else {
                        "Offline catalog ready"
                    },
                    if stale {
                        SemanticTone::Warning
                    } else {
                        SemanticTone::Success
                    }
                ),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
            divider(t),
            section_heading(
                t,
                "Load signed offline advisory update",
                Some("Verify a downloaded catalog JSON and detached ML-DSA-87 (FIPS 204) signature against the published public key."),
            ),
            form_field(
                t,
                "Trusted ML-DSA-87 public key (base64)",
                Some("Published in config/advisories/advisory-signing-key.pub (2592 bytes raw). Unsigned or tampered files are rejected."),
                None,
                text_input("Paste ML-DSA-87 base64 public key", &app.advisory_pubkey_b64)
                    .size(TEXT_BODY)
                    .padding([9, 12])
                    .style(input_style(t, false))
                    .on_input(Message::SetAdvisoryPubKeyB64)
                    .into(),
            ),
            button(
                text("Select catalog and signature...")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::VerifyAndLoadOfflineCatalog),
        ]
        .spacing(SPACE_MD),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    col = col.push(catalog_panel);

    if app.matched_advisories.is_empty() {
        col = col.push(status_banner(
            t,
            SemanticTone::Success,
            "Clear",
            "No security advisories matched for the selected device.",
            None,
        ));
    } else {
        let mut list =
            Column::new()
                .spacing(SPACE_MD)
                .push(section_heading(t, "Matched advisories", None));
        for (i, adv) in app.matched_advisories.iter().enumerate() {
            if i > 0 {
                list = list.push(divider(t));
            }
            list = list.push(
                column![
                    row![
                        status_tag(
                            t,
                            format!("{} - {}", adv.severity, adv.identifier),
                            severity_tone(adv.severity)
                        ),
                        text(&adv.title)
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_BODY)
                            .color(t.text_primary)
                            .width(Length::Fill),
                    ]
                    .spacing(SPACE_SM)
                    .align_y(Alignment::Center),
                    text(&adv.description)
                        .size(TEXT_BODY)
                        .color(t.text_secondary),
                    text(format!("Impact: {}", adv.impact))
                        .size(TEXT_SUPPORTING)
                        .color(t.text_muted),
                    text(format!("Recommended action: {}", adv.recommendation))
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_primary),
                    row![
                        mono_badge(t, format!("Firmware: {}", adv.affected_firmware)),
                        mono_badge(t, format!("Published: {}", adv.published)),
                        text(format!("Source: {}", adv.source))
                            .size(TEXT_CAPTION)
                            .color(t.text_muted),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                ]
                .spacing(6),
            );
        }
        col = col.push(
            container(list)
                .padding(20)
                .width(Length::Fill)
                .style(surface_panel_style(t)),
        );
    }

    col.into()
}

fn view_policies(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut col = Column::new().spacing(SPACE_LG).push(page_header(
        t,
        "Cryptographic Policies",
        "Evaluate the connected YubiKey against versioned baseline rules separating mandatory requirements from recommendations.",
        None,
    ));

    let mut selector = Row::new().spacing(SPACE_XS);
    for p in &app.policies {
        let active = p.id == app.selected_policy_id;
        selector = selector.push(
            button(text(&p.name).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                .padding([7, 13])
                .style(tab_button_style(t, active))
                .on_press(Message::SelectPolicy(p.id.clone())),
        );
    }
    col = col.push(selector);

    let Some(rep) = &app.policy_report else {
        return col
            .push(empty_state(
                t,
                "No device selected",
                "Connect a YubiKey to evaluate cryptographic policies.",
                Space::new().height(0).into(),
            ))
            .into();
    };

    let mut panel = Column::new()
        .spacing(SPACE_MD)
        .push(
            row![
                text(&rep.policy_name)
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
                    .color(t.text_primary),
                mono_badge(t, format!("v{}", rep.policy_version)),
                Space::new().width(Length::Fill),
                status_tag(
                    t,
                    format!("{} passed", rep.passed_checks),
                    SemanticTone::Success
                ),
                status_tag(
                    t,
                    format!("{} warnings", rep.recommendation_warnings),
                    SemanticTone::Warning
                ),
                status_tag(
                    t,
                    format!("{} mandatory fail", rep.mandatory_failures),
                    if rep.mandatory_failures > 0 {
                        SemanticTone::Error
                    } else {
                        SemanticTone::Neutral
                    }
                ),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
        )
        .push(
            text(&rep.compliance_disclaimer)
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );

    for finding in &rep.findings {
        let (tag, tone) = if finding.passed {
            ("Pass", SemanticTone::Success)
        } else {
            match finding.severity {
                ykg_policies::RuleSeverity::Mandatory => ("Mandatory fail", SemanticTone::Error),
                ykg_policies::RuleSeverity::Recommended => ("Recommended", SemanticTone::Warning),
                _ => ("Info", SemanticTone::Info),
            }
        };
        panel = panel.push(divider(t)).push(
            column![
                row![
                    status_tag(t, tag, tone),
                    mono_badge(t, finding.rule_id.clone()),
                    text(&finding.subject)
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_BODY)
                        .color(t.text_primary)
                        .width(Length::Fill),
                ]
                .spacing(SPACE_XS)
                .align_y(Alignment::Center),
                text(&finding.explanation)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary),
                text(format!("Guidance: {}", finding.remediation))
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
            ]
            .spacing(4),
        );
    }

    col.push(
        container(panel)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    )
    .into()
}

fn view_pqc(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let header = page_header(
        t,
        "Post-Quantum Readiness",
        "Evidence-based quantum exposure assessment aligned with NIST FIPS 203/204/205, NIST IR 8547, CISA 2026 guidance, and Yubico hardware capabilities.",
        None,
    );

    let Some(pqc) = &app.pqc_assessment else {
        return column![
            header,
            empty_state(
                t,
                "No device selected",
                "Connect a YubiKey to inspect its post-quantum readiness and migration guidance.",
                Space::new().height(0).into(),
            ),
        ]
        .spacing(SPACE_LG)
        .into();
    };

    let tone = if pqc.native_pqc_hardware_verified {
        SemanticTone::Accent
    } else {
        SemanticTone::Info
    };

    let summary = container(
        column![
            row![
                status_tag(
                    t,
                    if pqc.native_pqc_hardware_verified {
                        "PQC evaluation hardware"
                    } else {
                        "Classical hardware only"
                    },
                    tone
                ),
                mono_badge(t, format!("#{}", pqc.device_serial)),
                mono_badge(t, format!("Firmware {}", pqc.firmware_version)),
            ]
            .spacing(SPACE_XS),
            text(&pqc.headline)
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_BODY)
                .color(t.text_primary),
            text(&pqc.summary).size(TEXT_BODY).color(t.text_secondary),
        ]
        .spacing(SPACE_XS),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    let mut lim_col =
        Column::new()
            .spacing(SPACE_XS)
            .push(section_heading(t, "Hardware limitations", None));
    for l in &pqc.hardware_limitations {
        lim_col = lim_col.push(
            text(format!("- {l}"))
                .size(TEXT_BODY)
                .color(t.text_secondary),
        );
    }

    let mut act_col = Column::new().spacing(SPACE_XS).push(section_heading(
        t,
        "Recommended migration steps",
        None,
    ));
    for act in &pqc.migration_actions {
        act_col = act_col.push(
            text(format!("- {act}"))
                .size(TEXT_BODY)
                .color(t.text_secondary),
        );
    }
    act_col = act_col.push(divider(t)).push(
        text("Referenced standards")
            .font(FONT_UI_MEDIUM)
            .size(TEXT_CAPTION)
            .color(t.text_muted),
    );
    for s in &pqc.referenced_standards {
        act_col = act_col.push(
            text(format!("- {s}"))
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
    }

    let mut slots_col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "Per-slot cryptographic assessment",
        None,
    ));
    if pqc.findings.is_empty() {
        slots_col = slots_col.push(
            text("No occupied key slots inspected on this device.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    } else {
        for (i, f) in pqc.findings.iter().enumerate() {
            if i > 0 {
                slots_col = slots_col.push(divider(t));
            }
            let exp_tone = match f.exposure {
                ykg_crypto::QuantumExposure::HighHarvestNowDecryptLater => SemanticTone::Warning,
                ykg_crypto::QuantumExposure::MitigatedByPqc => SemanticTone::Success,
                _ => SemanticTone::Info,
            };
            slots_col = slots_col.push(
                column![
                    row![
                        text(&f.scope)
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_BODY)
                            .color(t.text_primary)
                            .width(Length::Fill),
                        mono_badge(t, f.algorithm.to_string()),
                        status_tag(t, f.classification.to_string(), SemanticTone::Info),
                        status_tag(t, f.exposure.to_string(), exp_tone),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text(&f.guidance)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_secondary),
                ]
                .spacing(4),
            );
        }
    }

    column![
        header,
        summary,
        row![
            container(lim_col)
                .padding(20)
                .width(Length::FillPortion(5))
                .style(surface_panel_style(t)),
            container(act_col)
                .padding(20)
                .width(Length::FillPortion(6))
                .style(surface_panel_style(t)),
        ]
        .spacing(SPACE_MD),
        container(slots_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_LG)
    .into()
}
