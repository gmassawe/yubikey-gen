//! Guided Setup screen - 6-step sequential workflow with persistent field labels,
//! show/hide PIN toggles, clear preview vs execution boundary, and calm completion summary.

use crate::state::{AppTab, Message, NavPage, ProfilesReportsTab, YubiKeyGenApp};
use crate::ui::components::{
    divider, form_field, mono_badge, page_header, password_field, section_heading, status_banner,
    status_tag, wizard_stepper,
};
use crate::ui::theme::{
    FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, MAX_FORM_WIDTH, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone,
    TEXT_BODY, TEXT_CAPTION, TEXT_SUPPORTING, checkbox_style, choice_chip_style, input_style,
    primary_button_style, secondary_button_style, selected_card_style, surface_panel_style,
};
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, row, text, text_input,
};
use iced::{Alignment, Element, Length};
use ykg_core::CryptoAlgorithm;
use ykg_provisioning::{DryRunCapability, OperationRisk};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let step = app.wizard_step;

    let header = page_header(
        t,
        "Guided Setup",
        "Plan and validate your configuration before any change is written to hardware.",
        None,
    );

    let mut stepper_col = Column::new()
        .spacing(SPACE_XS)
        .push(wizard_stepper(t, step, 6));

    if app.wizard_target_key_count > 1 {
        let role_label = if app.wizard_current_key_index == 1 {
            "Primary".to_string()
        } else {
            format!("Backup {}", app.wizard_current_key_index - 1)
        };
        let done_summary = if app.wizard_provisioned_serials.is_empty() {
            "Completed: None yet".to_string()
        } else {
            format!(
                "Completed: {}",
                app.wizard_provisioned_serials
                    .iter()
                    .map(|s| format!("#{s}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        stepper_col = stepper_col.push(divider(t)).push(
            row![
                status_tag(
                    t,
                    format!(
                        "Key {} of {} ({role_label})",
                        app.wizard_current_key_index, app.wizard_target_key_count
                    ),
                    SemanticTone::Accent
                ),
                text(done_summary)
                    .size(TEXT_CAPTION)
                    .color(t.text_secondary)
                    .width(Length::Fill),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
        );
    }

    let stepper = container(stepper_col)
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

    let show_cancel = step > 1
        || !app.wizard_provisioned_serials.is_empty()
        || app.wizard_current_key_index > 1
        || app.wizard_awaiting_key_swap;

    let mut left_controls = Row::new().spacing(SPACE_XS).push(back_btn);
    if show_cancel {
        left_controls = left_controls.push(
            button(
                text("Cancel & Start Over")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::WizardCancelAndRestart),
        );
    }

    let mut right_controls = Row::new().spacing(SPACE_XS).align_y(Alignment::Center);
    match step {
        1 => {
            let mut next_btn = button(text("Continue").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                .padding([9, 18])
                .style(primary_button_style(t));
            if !app.wizard_step1_blocked() {
                next_btn = next_btn.on_press(Message::WizardStepNext);
            }
            right_controls = right_controls.push(next_btn);
        }
        4 => {
            if app.wizard_credentials_valid() {
                right_controls = right_controls.push(
                    button(text("Continue").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                        .padding([9, 18])
                        .style(primary_button_style(t))
                        .on_press(Message::WizardStepNext),
                );
            } else {
                right_controls = right_controls
                    .push(
                        button(
                            text("Continue (Preview only)")
                                .font(FONT_UI_MEDIUM)
                                .size(TEXT_BODY),
                        )
                        .padding([9, 16])
                        .style(secondary_button_style(t))
                        .on_press(Message::WizardStepNextPreviewOnly),
                    )
                    .push(
                        button(text("Continue").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                            .padding([9, 18])
                            .style(primary_button_style(t)),
                    );
            }
        }
        5 => {
            // Step 5 advances exclusively via Preview changes or Apply changes inside the review panel.
            right_controls = right_controls.push(
                text("Choose Preview changes or Apply changes above")
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
            );
        }
        6 => {
            right_controls = right_controls.push(
                button(
                    text("Return to overview")
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_BODY),
                )
                .padding([9, 18])
                .style(primary_button_style(t))
                .on_press(Message::Navigate(NavPage::Overview)),
            );
        }
        _ => {
            right_controls = right_controls.push(
                button(text("Continue").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                    .padding([9, 18])
                    .style(primary_button_style(t))
                    .on_press(Message::WizardStepNext),
            );
        }
    }

    let footer = row![
        left_controls,
        Space::new().width(Length::Fill),
        right_controls
    ]
    .align_y(Alignment::Center);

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
            button(
                text(label)
                    .font(if active {
                        FONT_UI_SEMIBOLD
                    } else {
                        FONT_UI_MEDIUM
                    })
                    .size(TEXT_SUPPORTING),
            )
            .padding([8, 14])
            .style(choice_chip_style(t, active))
            .on_press(Message::WizardSetKeyCount(count)),
        );
    }

    let selected_count_label = match app.wizard_target_key_count {
        1 => "1 key".to_string(),
        2 => "2 keys (Primary + Backup)".to_string(),
        n => format!("{n} keys"),
    };

    col = col.push(
        column![
            row![
                text("How many YubiKeys are you setting up?")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                status_tag(
                    t,
                    format!("Selected: {selected_count_label}"),
                    SemanticTone::Accent
                ),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
            count_row,
        ]
        .spacing(8),
    );

    if app.wizard_target_key_count > 1 {
        let total = app.wizard_target_key_count;
        let current = app.wizard_current_key_index;
        col = col.push(status_banner(
            t,
            SemanticTone::Info,
            "Multi-key order",
            &format!(
                "Configure one YubiKey at a time. Keep YubiKey {current} of {total} connected through Steps 1-6; after it completes successfully, Step 6 will tell you when to unplug it and insert the next YubiKey."
            ),
            None,
        ));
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
    let mut col = Column::new()
        .spacing(SPACE_SM)
        .push(section_heading(
            t,
            "Choose a setup profile",
            Some("Profiles define recommended settings and never contain PINs or private keys."),
        ))
        .push(status_banner(
            t,
            SemanticTone::Info,
            "One profile per run",
            "Your YubiKey can run OpenPGP, PIV, FIDO2, and OATH together. Guided Setup applies one profile at a time so policy defaults (such as Touch: On vs Cached) do not conflict. To add another application later, re-run Guided Setup with another profile or use the Applications tab.",
            None,
        ));

    for profile in &app.profiles {
        let selected = profile.id == app.wizard_profile_id;
        let select_btn: Element<'_, Message> = if selected {
            button(
                text("Selected")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_SUPPORTING),
            )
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
        let card = container(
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
        )
        .padding([12, 14])
        .width(Length::Fill)
        .style(selected_card_style(t, selected));
        col = col.push(card);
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
                    .font(if active {
                        FONT_UI_SEMIBOLD
                    } else {
                        FONT_UI_MEDIUM
                    })
                    .size(TEXT_SUPPORTING),
            )
            .padding([8, 14])
            .style(choice_chip_style(t, active))
            .on_press(Message::WizardSetAlgorithm(alg)),
        );
    }

    let mut alg_section = Column::new()
        .spacing(8)
        .push(
            row![
                text("Cryptographic algorithm (NIST P-384 or RSA-4096 recommended)")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                status_tag(
                    t,
                    format!("Selected: {}", app.wizard_algorithm),
                    SemanticTone::Accent
                ),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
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
    let needs_admin_pin = app.wizard_requires_openpgp_admin_pin();
    let needs_fido_pin = app.wizard_requires_fido2_pin();
    let admin_err = app.wizard_admin_pin_error();
    let fido_err = app.wizard_fido2_pin_error();

    let heading = if needs_admin_pin || needs_fido_pin {
        "Credentials"
    } else {
        "Credentials (optional)"
    };
    let admin_label = if needs_admin_pin {
        "OpenPGP Admin PIN (required for this plan)"
    } else {
        "OpenPGP Admin PIN (optional)"
    };
    let admin_helper = if needs_admin_pin {
        "Enter your current OpenPGP Admin PIN (factory default on a brand-new YubiKey is 12345678). Required so YubiKey Gen never guesses a default PIN and burns retries."
    } else {
        "Not needed for the currently planned steps."
    };
    let fido_label = if needs_fido_pin {
        "New FIDO2 PIN (required for this plan)"
    } else {
        "New FIDO2 PIN (optional)"
    };
    let min_fido = app.wizard_min_fido2_pin_len();
    let fido_helper = if needs_fido_pin {
        format!(
            "Required because no FIDO2 PIN is currently set on this YubiKey (minimum {min_fido} characters; 6+ recommended)."
        )
    } else {
        "Optional - a FIDO2 PIN is already set or not required by the selected profile.".into()
    };

    let mut col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            heading,
            Some("Credentials stay in zeroizing memory for a single attempt, are cleared immediately after use, and are never saved or logged."),
        ))
        .push(password_field(
            t,
            admin_label,
            Some(admin_helper),
            admin_err.as_deref(),
            "Enter OpenPGP Admin PIN",
            &app.wizard_admin_pin,
            app.show_wizard_pins,
            Message::WizardSetAdminPin,
            Message::ToggleWizardPinsVisible,
        ))
        .push(password_field(
            t,
            fido_label,
            Some(&fido_helper),
            fido_err.as_deref(),
            "Enter new FIDO2 PIN",
            &app.wizard_new_pin,
            app.show_wizard_pins,
            Message::WizardSetNewFidoPin,
            Message::ToggleWizardPinsVisible,
        ));

    if !app.wizard_credentials_valid() {
        col = col.push(status_banner(
            t,
            SemanticTone::Warning,
            "Required before applying",
            "Complete the required PIN field(s) above to continue to Apply changes, or use 'Continue (Preview only)' in the footer to inspect the dry-run plan without modifying hardware.",
            None,
        ));
    }

    col.into()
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

        let creds_valid = app.wizard_credentials_valid();
        if !creds_valid {
            let reason = app
                .wizard_fido2_pin_error()
                .or_else(|| app.wizard_admin_pin_error())
                .unwrap_or_else(|| "Required credentials are missing.".into());
            col = col.push(
                column![
                    status_banner(
                        t,
                        SemanticTone::Warning,
                        "Preview only - credentials needed to apply",
                        &format!(
                            "{reason} You can run Preview changes now, or return to Step 4 (Credentials) before applying changes to hardware."
                        ),
                        None,
                    ),
                    button(
                        text("Edit credentials (Step 4)")
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_SUPPORTING)
                    )
                    .padding([7, 14])
                    .style(secondary_button_style(t))
                    .on_press(Message::WizardGoToStep(4)),
                ]
                .spacing(SPACE_XS),
            );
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

        let can_apply =
            app.wizard_acknowledged && creds_valid && plan.validation_blockers.is_empty();
        let mut apply_btn = button(text("Apply changes").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
            .padding([9, 18])
            .style(primary_button_style(t));
        if can_apply {
            apply_btn = apply_btn.on_press(Message::WizardExecuteApproved);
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
                    apply_btn,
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
    if let Some(exec) = &app.last_execution {
        if exec.is_dry_run {
            if app.wizard_target_key_count > 1 {
                col = col.push(status_banner(
                    t,
                    SemanticTone::Info,
                    "Preview only",
                    &format!(
                        "No changes were written to YubiKey {} of {} (#{}). Click Back to apply changes to this YubiKey before inserting the next one.",
                        app.wizard_current_key_index,
                        app.wizard_target_key_count,
                        exec.target_serial
                    ),
                    None,
                ));
            }
        } else if exec.completed_all {
            if app.wizard_target_key_count > 1
                && app.wizard_current_key_index < app.wizard_target_key_count
            {
                let next_idx = app.wizard_current_key_index + 1;
                col = col.push(status_banner(
                    t,
                    SemanticTone::Success,
                    &format!(
                        "YubiKey {} of {} complete - ready for next key",
                        app.wizard_current_key_index, app.wizard_target_key_count
                    ),
                    &format!(
                        "YubiKey #{} is finished. You can now safely unplug #{}, insert YubiKey {} of {}, and click 'Insert & Configure YubiKey {} of {}' below.",
                        exec.target_serial,
                        exec.target_serial,
                        next_idx,
                        app.wizard_target_key_count,
                        next_idx,
                        app.wizard_target_key_count
                    ),
                    None,
                ));
                actions = actions.push(
                    button(
                        text(format!(
                            "Insert & Configure YubiKey {next_idx} of {}",
                            app.wizard_target_key_count
                        ))
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_BODY),
                    )
                    .padding([9, 16])
                    .style(primary_button_style(t))
                    .on_press(Message::WizardAdvanceToNextYubiKey),
                );
            } else if app.wizard_target_key_count > 1 {
                let all_serials = app
                    .wizard_provisioned_serials
                    .iter()
                    .map(|s| format!("#{s}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                col = col.push(status_banner(
                    t,
                    SemanticTone::Success,
                    &format!("All {} YubiKeys completed", app.wizard_target_key_count),
                    &format!(
                        "Completed setup for all {} keys in this session ({all_serials}). You can now load OpenPGP subkeys across keys or export a sanitized report.",
                        app.wizard_target_key_count
                    ),
                    None,
                ));
            }
        } else {
            // Execution halted early: let user retry cleanly without advancing to the next YubiKey.
            actions = actions.push(
                button(
                    text("Retry this key (Step 4)")
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_BODY),
                )
                .padding([9, 16])
                .style(primary_button_style(t))
                .on_press(Message::WizardGoToStep(4)),
            );
        }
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
