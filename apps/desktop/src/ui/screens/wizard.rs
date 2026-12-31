//! Guided Setup screen - 6-step sequential workflow with persistent field labels,
//! show/hide PIN toggles, clear preview vs execution boundary, and calm completion summary.

use crate::state::{AppTab, Message, NavPage, ProfilesReportsTab, YubiKeyGenApp};
use crate::ui::components::{
    divider, form_field, mono_badge, page_header, password_field, section_heading, status_banner,
    status_tag, wizard_stepper,
};
use crate::ui::theme::{
    FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, MAX_FORM_WIDTH, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone,
    TEXT_BODY, TEXT_CAPTION, TEXT_SUPPORTING, checkbox_style, input_style, primary_button_style,
    secondary_button_style, surface_panel_style, tab_button_style,
};
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, row, text, text_input,
};
use iced::{Alignment, Element, Length};
use ykg_core::CryptoAlgorithm;
use ykg_provisioning::{DryRunCapability, OperationRisk, PlannedActionKind};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let step = app.wizard_step;

    let header = page_header(
        t,
        "Guided Setup",
        "Plan and validate your configuration before any change is written to hardware.",
        None,
    );

    let stepper = container(wizard_stepper(t, step, 6))
        .padding(18)
        .width(Length::Fill)
        .style(surface_panel_style(t));

    let body: Element<'_, Message> = match step {
        1 => view_step_device(app),
        2 => view_step_profile(app),
        3 => view_step_crypto_identity(app),
        4 => view_step_credentials(app),
        5 => view_step_review(app),
        _ => view_step_complete(app),
    };

    let mut back_btn = button(text("Back").font(FONT_UI_MEDIUM).size(TEXT_BODY))
        .padding([9, 18])
        .style(secondary_button_style(t));
    if step > 1 {
        back_btn = back_btn.on_press(Message::WizardStepBack);
    }

    let next_btn = button(
        text(if step < 6 {
            "Continue"
        } else {
            "Return to overview"
        })
        .font(FONT_UI_SEMIBOLD)
        .size(TEXT_BODY),
    )
    .padding([9, 18])
    .style(primary_button_style(t))
    .on_press(if step < 6 {
        Message::WizardStepNext
    } else {
        Message::Navigate(NavPage::Overview)
    });

    let footer = row![back_btn, Space::new().width(Length::Fill), next_btn];

    column![
        header,
        stepper,
        container(body)
            .padding(24)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        footer,
    ]
    .spacing(SPACE_MD)
    .into()
}

fn view_step_device(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut col = Column::new().spacing(SPACE_MD).push(section_heading(
        t,
        "Confirm target YubiKey and key count",
        Some("Choose how many YubiKeys you are configuring (for example, Primary + Backup) and verify the active device."),
    ));

    let mut count_row = Row::new().spacing(SPACE_XS).align_y(Alignment::Center);
    for count in 1u8..=5u8 {
        let label = match count {
            1 => "1 key".to_string(),
            2 => "2 keys (Primary + Backup)".to_string(),
            n => format!("{n} keys"),
        };
        let active = app.wizard_target_key_count == count;
        count_row = count_row.push(
            button(text(label).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                .padding([7, 12])
                .style(tab_button_style(t, active))
                .on_press(Message::WizardSetKeyCount(count)),
        );
    }

    col = col.push(
        column![
            text("How many YubiKeys are you setting up?")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
            count_row,
        ]
        .spacing(6),
    );

    if app.wizard_target_key_count > 1 {
        let completed_list = if app.wizard_provisioned_serials.is_empty() {
            "None yet".to_string()
        } else {
            app.wizard_provisioned_serials
                .iter()
                .map(|s| format!("#{s}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        col = col.push(
            row![
                status_tag(
                    t,
                    format!(
                        "Key {} of {}",
                        app.wizard_current_key_index, app.wizard_target_key_count
                    ),
                    SemanticTone::Accent
                ),
                text(format!("Completed in this session: {completed_list}"))
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary)
                    .width(Length::Fill),
                button(
                    text("Reset session")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_CAPTION)
                )
                .padding([5, 10])
                .style(secondary_button_style(t))
                .on_press(Message::WizardResetMultiKeySession),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
        );
    }

    if let Some(dev) = app.selected_device() {
        let already_done = app.wizard_provisioned_serials.contains(&dev.serial);
        if app.wizard_awaiting_key_swap || already_done {
            col = col.push(status_banner(
                t,
                SemanticTone::Warning,
                "Swap YubiKey",
                &format!(
                    "YubiKey #{} was already provisioned in this session. Unplug it, insert YubiKey {} of {}, and click Refresh in the top bar (or pick another connected key).",
                    dev.serial, app.wizard_current_key_index, app.wizard_target_key_count
                ),
                None,
            ));
        }

        col = col.push(divider(t)).push(
            row![
                status_tag(t, dev.model.to_string(), SemanticTone::Accent),
                mono_badge(t, format!("Serial #{}", dev.serial)),
                mono_badge(t, format!("Firmware {}", dev.firmware)),
            ]
            .spacing(SPACE_XS),
        );
        if let Some(caps) = &app.capabilities
            && !caps.limitations.is_empty()
        {
            col = col.push(divider(t)).push(
                text("Hardware notes")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
            );
            for lim in &caps.limitations {
                col = col.push(
                    text(format!("- {lim}"))
                        .size(TEXT_BODY)
                        .color(t.text_secondary),
                );
            }
        }
    } else {
        col = col.push(status_banner(
            t,
            SemanticTone::Warning,
            "No device",
            "Connect a YubiKey via USB or NFC and select Refresh in the top bar before continuing.",
            None,
        ));
    }
    col.into()
}

fn view_step_profile(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "Choose a setup profile",
        Some("Profiles define recommended settings and never contain PINs or private keys."),
    ));

    for (idx, profile) in app.profiles.iter().enumerate() {
        if idx > 0 {
            col = col.push(divider(t));
        }
        let selected = profile.id == app.wizard_profile_id;
        let select_btn: Element<'_, Message> = if selected {
            button(text("Selected").font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                .padding([7, 14])
                .style(primary_button_style(t))
                .on_press(Message::WizardSelectProfile(profile.id.clone()))
                .into()
        } else {
            button(text("Select").font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                .padding([7, 14])
                .style(secondary_button_style(t))
                .on_press(Message::WizardSelectProfile(profile.id.clone()))
                .into()
        };
        col = col.push(
            row![
                column![
                    row![
                        text(&profile.name)
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_BODY)
                            .color(t.text_primary),
                        status_tag(t, profile.role.to_string(), SemanticTone::Neutral),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text(&profile.description)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_secondary),
                    text(format!("Requirements: {}", profile.hardware_requirements))
                        .size(TEXT_CAPTION)
                        .color(t.text_muted),
                ]
                .spacing(4)
                .width(Length::Fill),
                select_btn,
            ]
            .spacing(SPACE_MD)
            .align_y(Alignment::Center),
        );
    }
    col.into()
}

fn view_step_crypto_identity(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let algs = [
        CryptoAlgorithm::NistP384,
        CryptoAlgorithm::Rsa4096,
        CryptoAlgorithm::Ed25519,
        CryptoAlgorithm::NistP256,
        CryptoAlgorithm::Rsa2048,
    ];
    let mut alg_row = row![].spacing(SPACE_XS);
    for alg in algs {
        let active = app.wizard_algorithm == alg;
        alg_row = alg_row.push(
            button(
                text(alg.to_string())
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING),
            )
            .padding([7, 12])
            .style(tab_button_style(t, active))
            .on_press(Message::WizardSetAlgorithm(alg)),
        );
    }

    let mut alg_section = Column::new()
        .spacing(6)
        .push(
            text("Cryptographic algorithm (NIST P-384 or RSA-4096 recommended; legacy algorithms remain available with a warning)")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
        )
        .push(alg_row);

    if let Some(warning) = ykg_crypto::deprecation_warning(app.wizard_algorithm) {
        alg_section = alg_section.push(status_banner(
            t,
            SemanticTone::Warning,
            "Legacy / deprecated algorithm selected",
            warning,
            None,
        ));
    }

    column![
        section_heading(
            t,
            "Key algorithm and identity",
            Some("Unsupported algorithms for your device firmware are blocked during validation; legacy algorithms remain selectable with a deprecation warning."),
        ),
        alg_section,
        form_field(
            t,
            "Full name (OpenPGP)",
            Some("Appears on your public OpenPGP identity."),
            None,
            text_input("Alex Developer", &app.identity.full_name)
                .size(TEXT_BODY)
                .padding([9, 12])
                .style(input_style(t, false))
                .on_input(Message::WizardSetIdentityName)
                .into(),
        ),
        form_field(
            t,
            "Primary email address",
            None,
            None,
            text_input("alex@example.com", &app.identity.primary_email)
                .size(TEXT_BODY)
                .padding([9, 12])
                .style(input_style(t, false))
                .on_input(Message::WizardSetIdentityEmail)
                .into(),
        ),
        container(
            row![
                form_field(
                    t,
                    "Comment (optional)",
                    None,
                    None,
                    text_input("YubiKey 5", &app.identity.comment)
                        .size(TEXT_BODY)
                        .padding([9, 12])
                        .style(input_style(t, false))
                        .on_input(Message::WizardSetIdentityComment)
                        .into(),
                ),
                form_field(
                    t,
                    "Subkey expiration",
                    Some("For example: 2y or 2028-08-01"),
                    None,
                    text_input("2y", &app.identity.expiry)
                        .size(TEXT_BODY)
                        .padding([9, 12])
                        .style(input_style(t, false))
                        .on_input(Message::WizardSetIdentityExpiry)
                        .into(),
                ),
            ]
            .spacing(SPACE_MD),
        )
        .max_width(MAX_FORM_WIDTH),
        checkbox(app.identity.prefer_air_gapped)
            .label("Generate OpenPGP master key offline before transferring subkeys (recommended)")
            .text_size(TEXT_BODY)
            .style(checkbox_style(t))
            .on_toggle(Message::WizardToggleAirGap),
        checkbox(app.wizard_include_piv_9a)
            .label("Generate a non-exportable hardware key in PIV slot 9a")
            .text_size(TEXT_BODY)
            .style(checkbox_style(t))
            .on_toggle(Message::WizardTogglePivKeygen),
        divider(t),
        view_photo_id_picker(app),
    ]
    .spacing(SPACE_MD)
    .into()
}

fn view_photo_id_picker(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut controls = row![
        button(
            text("Choose JPEG photo...")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
        )
        .padding([7, 13])
        .style(secondary_button_style(t))
        .on_press(Message::ChooseOpenPgpPhoto),
    ]
    .spacing(SPACE_XS)
    .align_y(Alignment::Center);

    if let Some(meta) = &app.openpgp_photo_meta {
        controls = controls
            .push(mono_badge(
                t,
                format!(
                    "{} ({:.1} KB)",
                    meta.file_name,
                    meta.size_bytes as f64 / 1024.0
                ),
            ))
            .push(status_tag(
                t,
                if meta.exceeds_recommended_size {
                    "Over 16 KB guideline"
                } else {
                    "JPEG ready"
                },
                if meta.exceeds_recommended_size {
                    SemanticTone::Warning
                } else {
                    SemanticTone::Success
                },
            ))
            .push(
                button(text("Remove").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                    .padding([5, 10])
                    .style(secondary_button_style(t))
                    .on_press(Message::ClearOpenPgpPhoto),
            );
    }

    let mut block = column![
        text("OpenPGP Photo ID (optional)")
            .font(FONT_UI_MEDIUM)
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
        text("Attaches a small JPEG (recommended 240x288 px, under 16 KB) to your public OpenPGP key via 'gpg --edit-key addphoto'. Photos are stored in your public key, not on YubiKey hardware.")
            .size(TEXT_CAPTION)
            .color(t.text_muted),
        controls,
    ]
    .spacing(6);

    if let Some(meta) = &app.openpgp_photo_meta {
        block = block.push(text(&meta.advisory).size(TEXT_CAPTION).color(
            if meta.exceeds_recommended_size {
                t.warning
            } else {
                t.text_secondary
            },
        ));
    }
    if let Some(err) = &app.openpgp_photo_error {
        block = block.push(text(err).size(TEXT_CAPTION).color(t.error));
    }
    block.into()
}

fn view_step_credentials(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let needs_fido_pin = app.current_plan.as_ref().is_some_and(|p| {
        p.steps
            .iter()
            .any(|s| matches!(s.action, PlannedActionKind::SetFido2Pin))
    });
    let heading = if needs_fido_pin {
        "Credentials"
    } else {
        "Credentials (optional)"
    };
    let fido_label = if needs_fido_pin {
        "New FIDO2 PIN (required for this plan)"
    } else {
        "New FIDO2 PIN (optional)"
    };
    let fido_helper = if needs_fido_pin {
        "Required because no FIDO2 PIN is currently set on this YubiKey (at least 4 characters; 6+ recommended)."
    } else {
        "Optional - a FIDO2 PIN is already set or not required by the selected profile."
    };

    column![
        section_heading(
            t,
            heading,
            Some("Credentials stay in zeroizing memory for a single attempt, are cleared immediately after use, and are never saved or logged."),
        ),
        password_field(
            t,
            "OpenPGP Admin PIN",
            Some("Leave blank to use the factory default Admin PIN (12345678), or enter your custom OpenPGP Admin PIN."),
            None,
            "Enter OpenPGP Admin PIN",
            &app.wizard_admin_pin,
            app.show_wizard_pins,
            Message::WizardSetAdminPin,
            Message::ToggleWizardPinsVisible,
        ),
        password_field(
            t,
            fido_label,
            Some(fido_helper),
            None,
            "Enter new FIDO2 PIN",
            &app.wizard_new_pin,
            app.show_wizard_pins,
            Message::WizardSetNewFidoPin,
            Message::ToggleWizardPinsVisible,
        ),
    ]
    .spacing(SPACE_MD)
    .into()
}

fn view_step_review(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut col = Column::new().spacing(SPACE_MD).push(section_heading(
        t,
        "Review planned changes",
        Some("Run Preview changes first to verify every step without modifying your YubiKey."),
    ));

    if let Some(plan) = &app.current_plan {
        col = col.push(
            row![
                mono_badge(t, format!("Target #{}", plan.target_serial)),
                mono_badge(t, format!("Firmware {}", plan.target_firmware)),
                status_tag(t, plan.profile_name.clone(), SemanticTone::Accent),
            ]
            .spacing(SPACE_XS),
        );

        for blocker in &plan.validation_blockers {
            col = col.push(status_banner(
                t,
                SemanticTone::Error,
                "Blocked",
                blocker,
                None,
            ));
        }
        for warn in &plan.validation_warnings {
            col = col.push(status_banner(t, SemanticTone::Warning, "Note", warn, None));
        }

        let missing_fido_pin = plan
            .steps
            .iter()
            .any(|s| matches!(s.action, PlannedActionKind::SetFido2Pin))
            && app.wizard_new_pin.is_empty();
        if missing_fido_pin {
            col = col.push(status_banner(
                t,
                SemanticTone::Warning,
                "PIN required",
                "This plan sets an initial FIDO2 PIN. Click Back to Step 4 (Credentials) to enter a new FIDO2 PIN before applying changes.",
                None,
            ));
        }

        for (i, pstep) in plan.steps.iter().enumerate() {
            if i > 0 {
                col = col.push(divider(t));
            }
            let (risk_label, risk_tone) = match pstep.risk {
                OperationRisk::NonDestructive => ("Non-destructive", SemanticTone::Success),
                OperationRisk::CredentialChange => ("Credential update", SemanticTone::Warning),
                OperationRisk::DestructiveIrreversible => ("Irreversible", SemanticTone::Error),
            };
            let dry_label = match pstep.dry_run_capability {
                DryRunCapability::SimulatedLocally => "Simulated in preview",
                DryRunCapability::RequiresPhysicalHardware => "Requires physical key",
            };
            col = col.push(
                column![
                    row![
                        text(format!("{}. {}", pstep.step_index, pstep.title))
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_BODY)
                            .color(t.text_primary)
                            .width(Length::Fill),
                        status_tag(t, risk_label, risk_tone),
                        mono_badge(t, dry_label),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                    text(&pstep.rationale)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_secondary),
                    text(format!("Current state: {}", pstep.current_state_summary))
                        .size(TEXT_CAPTION)
                        .color(t.text_muted),
                    text(format!("Impact: {}", pstep.consequences))
                        .size(TEXT_CAPTION)
                        .color(t.warning),
                ]
                .spacing(4),
            );
        }

        col = col
            .push(divider(t))
            .push(
                checkbox(app.wizard_acknowledged)
                    .label(format!(
                        "I confirm target YubiKey #{} and authorize applying these changes.",
                        plan.target_serial
                    ))
                    .text_size(TEXT_BODY)
                    .style(checkbox_style(t))
                    .on_toggle(Message::WizardToggleAcknowledge),
            )
            .push(
                row![
                    button(text("Preview changes").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                        .padding([9, 16])
                        .style(secondary_button_style(t))
                        .on_press(Message::WizardRunDryRun),
                    button(text("Apply changes").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                        .padding([9, 18])
                        .style(primary_button_style(t))
                        .on_press(Message::WizardExecuteApproved),
                ]
                .spacing(SPACE_SM),
            );
    } else {
        col = col.push(
            text("Connect a YubiKey to generate a setup plan.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    }

    col.into()
}

fn view_step_complete(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(t, "Setup summary", None));

    if let Some(exec) = &app.last_execution {
        let (tone, tag) = if exec.is_dry_run {
            (SemanticTone::Info, "Preview only")
        } else if exec.completed_all {
            (SemanticTone::Success, "Completed")
        } else {
            (SemanticTone::Warning, "Attention needed")
        };
        col = col.push(status_banner(t, tone, tag, &exec.post_verify_summary, None));
        for (i, rec) in exec.step_results.iter().enumerate() {
            if i > 0 {
                col = col.push(divider(t));
            }
            let (badge, btone) = if rec.is_dry_run {
                ("Preview", SemanticTone::Info)
            } else if rec.succeeded {
                ("Verified", SemanticTone::Success)
            } else {
                ("Failed", SemanticTone::Error)
            };
            col = col.push(
                row![
                    status_tag(t, badge, btone),
                    column![
                        text(format!("Step {}: {}", rec.step_index, rec.title))
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_BODY)
                            .color(t.text_primary),
                        text(&rec.summary)
                            .size(TEXT_SUPPORTING)
                            .color(t.text_secondary),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                ]
                .spacing(SPACE_SM)
                .align_y(Alignment::Center),
            );
        }
    } else {
        col = col.push(
            text("Go back to Review and run Preview changes or Apply changes.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    }

    let mut actions = Row::new().spacing(SPACE_SM);
    if app.wizard_target_key_count > 1 && app.wizard_current_key_index < app.wizard_target_key_count
    {
        actions = actions.push(
            button(
                text(format!(
                    "Swap to YubiKey {} of {}",
                    app.wizard_current_key_index + 1,
                    app.wizard_target_key_count
                ))
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::WizardAdvanceToNextYubiKey),
        );
    }
    if app.wizard_target_key_count > 1 {
        actions = actions.push(
            button(
                text("Open multi-key OpenPGP subkey loader")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::SelectAppTab(AppTab::OpenPgp)),
        );
    }
    actions = actions
        .push(
            button(text("Open reports").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                .padding([9, 16])
                .style(secondary_button_style(t))
                .on_press(Message::SelectProfilesReportsTab(
                    ProfilesReportsTab::ReportsLog,
                )),
        )
        .push(
            button(
                text("Backup and recovery")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::Navigate(NavPage::BackupRecovery)),
        );

    col.push(actions).into()
}
