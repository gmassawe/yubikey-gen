//! Guided Setup screen - proportional 2-column desktop wizard designed to fit
//! cleanly within a standard desktop viewport without unnecessary vertical scrolling.

use crate::state::{AppTab, Message, NavPage, ProfilesReportsTab, YubiKeyGenApp};
use crate::ui::components::{
    divider, form_field, mono_badge, page_header, password_field, section_heading, status_banner,
    status_tag, wizard_stepper,
};
use crate::ui::theme::{
    FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone, TEXT_BODY,
    TEXT_CAPTION, TEXT_SUPPORTING, checkbox_style, choice_chip_style, input_style,
    inset_panel_style, primary_button_style, secondary_button_style, selected_card_style,
    surface_panel_style,
};
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, row, text, text_input,
};
use iced::{Alignment, Element, Length};
use ykg_core::{CryptoAlgorithm, YubiKeyApp};
use ykg_provisioning::{DryRunCapability, OperationRisk};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let step = app.wizard_step;

    let multi_key_pill: Option<Element<'_, Message>> = if app.wizard_target_key_count > 1 {
        let role_label = if app.wizard_current_key_index == 1 {
            "Primary".to_string()
        } else {
            format!("Backup {}", app.wizard_current_key_index - 1)
        };
        let done_text = if app.wizard_provisioned_serials.is_empty() {
            "Done: none".to_string()
        } else {
            format!(
                "Done: {}",
                app.wizard_provisioned_serials
                    .iter()
                    .map(|s| format!("#{s}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        Some(
            row![
                status_tag(
                    t,
                    format!(
                        "Key {} of {} ({role_label})",
                        app.wizard_current_key_index, app.wizard_target_key_count
                    ),
                    SemanticTone::Accent
                ),
                mono_badge(t, done_text),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center)
            .into(),
        )
    } else {
        None
    };

    let header = page_header(
        t,
        "Guided Setup",
        "Plan and validate your configuration before any change is written to hardware.",
        multi_key_pill,
    );

    let stepper = container(wizard_stepper(t, step, 6))
        .padding([12, 16])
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
        .padding([8, 16])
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
            .padding([8, 15])
            .style(secondary_button_style(t))
            .on_press(Message::WizardCancelAndRestart),
        );
    }

    let mut right_controls = Row::new().spacing(SPACE_XS).align_y(Alignment::Center);
    match step {
        1 => {
            let label = if app.wizard_target_key_count > 1
                && !app.wizard_provisioned_serials.is_empty()
                && !app.wizard_step1_blocked()
            {
                format!(
                    "Continue with YubiKey {} of {}",
                    app.wizard_current_key_index, app.wizard_target_key_count
                )
            } else {
                "Continue".to_string()
            };
            let mut next_btn = button(text(label).font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                .padding([8, 18])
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
                        .padding([8, 18])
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
                        .padding([8, 15])
                        .style(secondary_button_style(t))
                        .on_press(Message::WizardStepNextPreviewOnly),
                    )
                    .push(
                        button(text("Continue").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                            .padding([8, 18])
                            .style(primary_button_style(t)),
                    );
            }
        }
        5 => {
            right_controls = right_controls.push(
                text("Use Preview changes or Apply changes in the panel above")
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
                .padding([8, 18])
                .style(primary_button_style(t))
                .on_press(Message::Navigate(NavPage::Overview)),
            );
        }
        _ => {
            right_controls = right_controls.push(
                button(text("Continue").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                    .padding([8, 18])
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
            .padding([16, 20])
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        footer,
    ]
    .spacing(SPACE_SM)
    .into()
}

fn view_step_device(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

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
            .padding([7, 12])
            .style(choice_chip_style(t, active))
            .on_press(Message::WizardSetKeyCount(count)),
        );
    }

    let selected_count_label = match app.wizard_target_key_count {
        1 => "1 key".to_string(),
        2 => "2 keys (Primary + Backup)".to_string(),
        n => format!("{n} keys"),
    };

    let mut left_col = Column::new()
        .spacing(SPACE_SM)
        .push(section_heading(
            t,
            "1. Select number of YubiKeys",
            Some("Configure a single key or walk through Primary + Backup keys in sequence."),
        ))
        .push(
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
        )
        .push(count_row);

    if app.wizard_target_key_count > 1 {
        let total = app.wizard_target_key_count;
        let current = app.wizard_current_key_index;
        left_col = left_col.push(status_banner(
            t,
            SemanticTone::Info,
            "Step-by-step multi-key flow",
            &format!(
                "Keep only YubiKey {current} of {total} connected through Steps 1-6. After it succeeds, Step 6 will prompt you to unplug it and insert the next key."
            ),
            None,
        ));
    } else {
        left_col = left_col.push(
            text("Tip: Using 2 keys (Primary + Backup) prevents account lockout if your primary YubiKey is lost or damaged.")
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
    }

    let mut right_col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "2. Verify target hardware",
        Some("Confirm the serial number and firmware before planning changes."),
    ));

    if let Some(dev) = app.selected_device() {
        let already_done = app.wizard_provisioned_serials.contains(&dev.serial);
        if already_done {
            right_col = right_col.push(status_banner(
                t,
                SemanticTone::Warning,
                "Insert next YubiKey",
                &format!(
                    "YubiKey #{} was already completed in this session. Unplug it, insert YubiKey {} of {}, and click Refresh in the top bar.",
                    dev.serial, app.wizard_current_key_index, app.wizard_target_key_count
                ),
                None,
            ));
        } else if app.wizard_target_key_count > 1 && !app.wizard_provisioned_serials.is_empty() {
            right_col = right_col.push(status_banner(
                t,
                SemanticTone::Success,
                &format!(
                    "YubiKey {} of {} detected",
                    app.wizard_current_key_index, app.wizard_target_key_count
                ),
                &format!(
                    "YubiKey #{} is connected and ready. Click 'Continue with YubiKey {} of {}' below to proceed.",
                    dev.serial, app.wizard_current_key_index, app.wizard_target_key_count
                ),
                None,
            ));
        }

        right_col = right_col.push(
            row![
                status_tag(t, dev.model.to_string(), SemanticTone::Accent),
                mono_badge(t, format!("Serial #{}", dev.serial)),
                mono_badge(t, format!("Firmware {}", dev.firmware)),
            ]
            .spacing(SPACE_XS),
        );

        let existing_cfg = YubiKeyGenApp::detect_existing_device_config(dev);
        if !already_done && !existing_cfg.is_empty() {
            let mut reset_row = Row::new().spacing(6).align_y(Alignment::Center);
            if dev.supported_apps.contains(&YubiKeyApp::OpenPgp) {
                reset_row = reset_row.push(
                    button(
                        text("Reset OpenPGP")
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_CAPTION),
                    )
                    .padding([5, 10])
                    .style(secondary_button_style(t))
                    .on_press(Message::PrepareResetPlan(YubiKeyApp::OpenPgp)),
                );
            }
            if dev.supported_apps.contains(&YubiKeyApp::Fido2) {
                reset_row = reset_row.push(
                    button(text("Reset FIDO2").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                        .padding([5, 10])
                        .style(secondary_button_style(t))
                        .on_press(Message::PrepareResetPlan(YubiKeyApp::Fido2)),
                );
            }
            if dev.supported_apps.contains(&YubiKeyApp::Piv) {
                reset_row = reset_row.push(
                    button(text("Reset PIV").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                        .padding([5, 10])
                        .style(secondary_button_style(t))
                        .on_press(Message::PrepareResetPlan(YubiKeyApp::Piv)),
                );
            }
            right_col = right_col
                .push(status_banner(
                    t,
                    SemanticTone::Warning,
                    "Previously used YubiKey",
                    &format!(
                        "{}. You can continue with this key's current PINs, or reset an application below to start clean with factory defaults (OpenPGP Admin PIN: 12345678).",
                        existing_cfg.join("; ")
                    ),
                    None,
                ))
                .push(reset_row);
        }

        if let Some(caps) = &app.capabilities
            && !caps.limitations.is_empty()
        {
            right_col = right_col.push(divider(t)).push(
                text("Hardware notes")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_CAPTION)
                    .color(t.text_primary),
            );
            for lim in &caps.limitations {
                right_col = right_col.push(
                    text(format!("- {lim}"))
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary),
                );
            }
        }
    } else {
        right_col = right_col.push(status_banner(
            t,
            SemanticTone::Warning,
            "No device",
            "Connect a YubiKey via USB or NFC and click Refresh in the top bar before continuing.",
            None,
        ));
    }

    let right_card = container(right_col)
        .padding(14)
        .width(Length::FillPortion(5))
        .style(inset_panel_style(t));

    row![left_col.width(Length::FillPortion(6)), right_card,]
        .spacing(SPACE_MD)
        .align_y(Alignment::Start)
        .into()
}

fn view_step_profile(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "Choose a setup profile",
        Some("Your YubiKey can run OpenPGP, PIV, FIDO2, and OATH together. Guided Setup applies one policy preset per run so defaults (such as Touch: On vs Cached) do not conflict; re-run or use Applications to add another app."),
    ));

    // Arrange profiles in a balanced 2-column grid so all presets stay visible without vertical scrolling.
    for pair in app.profiles.chunks(2) {
        let mut grid_row = Row::new().spacing(SPACE_SM).width(Length::Fill);
        for profile in pair {
            let selected = profile.id == app.wizard_profile_id;
            let select_btn: Element<'_, Message> = if selected {
                button(text("Selected").font(FONT_UI_SEMIBOLD).size(TEXT_CAPTION))
                    .padding([5, 11])
                    .style(primary_button_style(t))
                    .on_press(Message::WizardSelectProfile(profile.id.clone()))
                    .into()
            } else {
                button(text("Select").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                    .padding([5, 11])
                    .style(secondary_button_style(t))
                    .on_press(Message::WizardSelectProfile(profile.id.clone()))
                    .into()
            };

            let card = container(
                column![
                    row![
                        text(&profile.name)
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_SUPPORTING)
                            .color(t.text_primary)
                            .width(Length::Fill),
                        status_tag(t, profile.role.to_string(), SemanticTone::Neutral),
                        select_btn,
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                    text(&profile.description)
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary),
                    text(format!("Requires: {}", profile.hardware_requirements))
                        .size(TEXT_CAPTION)
                        .color(t.text_muted),
                ]
                .spacing(4),
            )
            .padding([10, 12])
            .width(Length::FillPortion(1))
            .style(selected_card_style(t, selected));

            grid_row = grid_row.push(card);
        }
        if pair.len() == 1 {
            grid_row = grid_row.push(Space::new().width(Length::FillPortion(1)));
        }
        col = col.push(grid_row);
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
    let mut alg_row = Row::new().spacing(SPACE_XS).align_y(Alignment::Center);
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
            .padding([7, 12])
            .style(choice_chip_style(t, active))
            .on_press(Message::WizardSetAlgorithm(alg)),
        );
    }

    let mut alg_section = Column::new()
        .spacing(6)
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
            "Legacy / deprecated algorithm",
            warning,
            None,
        ));
    }

    let left_identity = column![
        form_field(
            t,
            "Full name (OpenPGP)",
            Some("Appears on your public OpenPGP identity."),
            None,
            text_input("Alex Developer", &app.identity.full_name)
                .size(TEXT_BODY)
                .padding([8, 11])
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
                .padding([8, 11])
                .style(input_style(t, false))
                .on_input(Message::WizardSetIdentityEmail)
                .into(),
        ),
        row![
            form_field(
                t,
                "Comment (optional)",
                None,
                None,
                text_input("YubiKey 5", &app.identity.comment)
                    .size(TEXT_BODY)
                    .padding([8, 11])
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
                    .padding([8, 11])
                    .style(input_style(t, false))
                    .on_input(Message::WizardSetIdentityExpiry)
                    .into(),
            ),
        ]
        .spacing(SPACE_SM),
    ]
    .spacing(SPACE_SM)
    .width(Length::FillPortion(6));

    let right_options = container(
        column![
            text("Key generation options")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
            checkbox(app.identity.prefer_air_gapped)
                .label(
                    "Generate OpenPGP master key offline before transferring subkeys (recommended)"
                )
                .text_size(TEXT_SUPPORTING)
                .style(checkbox_style(t))
                .on_toggle(Message::WizardToggleAirGap),
            checkbox(app.wizard_include_piv_9a)
                .label("Generate a non-exportable hardware key in PIV slot 9a")
                .text_size(TEXT_SUPPORTING)
                .style(checkbox_style(t))
                .on_toggle(Message::WizardTogglePivKeygen),
            divider(t),
            view_photo_id_picker(app),
        ]
        .spacing(SPACE_SM),
    )
    .padding(14)
    .width(Length::FillPortion(5))
    .style(inset_panel_style(t));

    column![
        section_heading(
            t,
            "Key algorithm and identity",
            Some("Unsupported algorithms for your device firmware are blocked during validation."),
        ),
        alg_section,
        divider(t),
        row![left_identity, right_options]
            .spacing(SPACE_MD)
            .align_y(Alignment::Start),
    ]
    .spacing(SPACE_SM)
    .into()
}

fn view_photo_id_picker(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut controls = row![
        button(
            text("Choose JPEG photo...")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_CAPTION)
        )
        .padding([6, 11])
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
                    "Over 16 KB"
                } else {
                    "Ready"
                },
                if meta.exceeds_recommended_size {
                    SemanticTone::Warning
                } else {
                    SemanticTone::Success
                },
            ))
            .push(
                button(text("Remove").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                    .padding([4, 9])
                    .style(secondary_button_style(t))
                    .on_press(Message::ClearOpenPgpPhoto),
            );
    }

    let mut block = column![
        text("OpenPGP Photo ID (optional)")
            .font(FONT_UI_MEDIUM)
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
        text("Small JPEG (240x288 px, under 16 KB) attached to your public OpenPGP key via 'addphoto'.")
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
        "OpenPGP Admin PIN (required)"
    } else {
        "OpenPGP Admin PIN (optional)"
    };
    let admin_helper = if needs_admin_pin {
        "Factory default on a new YubiKey is 12345678 (minimum 8 characters)."
    } else {
        "Not needed for the currently planned steps."
    };
    let fido_label = if needs_fido_pin {
        "New FIDO2 PIN (required)"
    } else {
        "New FIDO2 PIN (optional)"
    };
    let min_fido = app.wizard_min_fido2_pin_len();
    let fido_helper = if needs_fido_pin {
        format!("No FIDO2 PIN is currently set (minimum {min_fido} characters; 6+ recommended).")
    } else {
        "A FIDO2 PIN is already set or not required by this profile.".into()
    };

    // Keep both password_field widgets at fixed indices (0 and 1) inside the left column
    // so Iced never shifts text_input focus when validation state changes while typing.
    let left_inputs = column![
        password_field(
            t,
            admin_label,
            Some(admin_helper),
            admin_err.as_deref(),
            "Enter OpenPGP Admin PIN",
            &app.wizard_admin_pin,
            app.show_wizard_pins,
            Message::WizardSetAdminPin,
            Message::ToggleWizardPinsVisible,
        ),
        password_field(
            t,
            fido_label,
            Some(&fido_helper),
            fido_err.as_deref(),
            "Enter new FIDO2 PIN",
            &app.wizard_new_pin,
            app.show_wizard_pins,
            Message::WizardSetNewFidoPin,
            Message::ToggleWizardPinsVisible,
        ),
    ]
    .spacing(SPACE_MD)
    .width(Length::FillPortion(6));

    let admin_status_row = row![
        status_tag(
            t,
            if !needs_admin_pin {
                "Not needed"
            } else if admin_err.is_none() {
                "Ready"
            } else {
                "Required"
            },
            if !needs_admin_pin {
                SemanticTone::Neutral
            } else if admin_err.is_none() {
                SemanticTone::Success
            } else {
                SemanticTone::Warning
            }
        ),
        text("OpenPGP Admin PIN")
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
    ]
    .spacing(SPACE_XS)
    .align_y(Alignment::Center);

    let fido_status_row = row![
        status_tag(
            t,
            if !needs_fido_pin {
                "Not needed"
            } else if fido_err.is_none() {
                "Ready"
            } else {
                "Required"
            },
            if !needs_fido_pin {
                SemanticTone::Neutral
            } else if fido_err.is_none() {
                SemanticTone::Success
            } else {
                SemanticTone::Warning
            }
        ),
        text("Initial FIDO2 PIN")
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
    ]
    .spacing(SPACE_XS)
    .align_y(Alignment::Center);

    let readiness_note = if app.wizard_credentials_valid() {
        "All required credentials are ready. Click Continue to review and apply."
    } else {
        "Complete the required PIN field(s) to continue, or click 'Continue (Preview only)' in the footer to inspect the plan without writing to hardware."
    };

    let right_checklist = container(
        column![
            text("Credential readiness")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
            admin_status_row,
            fido_status_row,
            divider(t),
            text(readiness_note)
                .size(TEXT_CAPTION)
                .color(if app.wizard_credentials_valid() {
                    t.success
                } else {
                    t.warning
                }),
            text("Security: PINs stay in zeroizing memory for one attempt only, are cleared immediately after execution, and are never logged or saved.")
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        ]
        .spacing(SPACE_XS),
    )
    .padding(14)
    .width(Length::FillPortion(5))
    .style(inset_panel_style(t));

    column![
        section_heading(
            t,
            heading,
            Some("Enter only the credentials required by your planned hardware steps."),
        ),
        row![left_inputs, right_checklist]
            .spacing(SPACE_MD)
            .align_y(Alignment::Start),
    ]
    .spacing(SPACE_SM)
    .into()
}

fn view_step_review(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let Some(plan) = &app.current_plan else {
        return column![
            section_heading(t, "Review planned changes", None),
            text("Connect a YubiKey to generate a setup plan.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        ]
        .spacing(SPACE_SM)
        .into();
    };

    let mut steps_col = Column::new().spacing(SPACE_XS);
    for blocker in &plan.validation_blockers {
        steps_col = steps_col.push(status_banner(
            t,
            SemanticTone::Error,
            "Blocked",
            blocker,
            None,
        ));
    }
    for warn in &plan.validation_warnings {
        steps_col = steps_col.push(status_banner(t, SemanticTone::Warning, "Note", warn, None));
    }

    if plan.steps.is_empty() {
        steps_col = steps_col.push(status_banner(
            t,
            SemanticTone::Success,
            "Already configured",
            "This YubiKey already matches all automated steps in the selected profile.",
            None,
        ));
    } else {
        for (i, pstep) in plan.steps.iter().enumerate() {
            if i > 0 {
                steps_col = steps_col.push(divider(t));
            }
            let (risk_label, risk_tone) = match pstep.risk {
                OperationRisk::NonDestructive => ("Non-destructive", SemanticTone::Success),
                OperationRisk::CredentialChange => ("Credential update", SemanticTone::Warning),
                OperationRisk::DestructiveIrreversible => ("Irreversible", SemanticTone::Error),
            };
            let dry_label = match pstep.dry_run_capability {
                DryRunCapability::SimulatedLocally => "Previewable",
                DryRunCapability::RequiresPhysicalHardware => "Hardware only",
            };
            steps_col = steps_col.push(
                column![
                    row![
                        text(format!("{}. {}", pstep.step_index, pstep.title))
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_SUPPORTING)
                            .color(t.text_primary)
                            .width(Length::Fill),
                        status_tag(t, risk_label, risk_tone),
                        mono_badge(t, dry_label),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                    text(format!(
                        "{} | Impact: {}",
                        pstep.current_state_summary, pstep.consequences
                    ))
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                ]
                .spacing(3),
            );
        }
    }

    let creds_valid = app.wizard_credentials_valid();
    let can_apply = app.wizard_acknowledged && creds_valid && plan.validation_blockers.is_empty();
    let mut apply_btn = button(text("Apply changes").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
        .padding([9, 16])
        .width(Length::Fill)
        .style(primary_button_style(t));
    if can_apply {
        apply_btn = apply_btn.on_press(Message::WizardExecuteApproved);
    }

    let mut approval_col = Column::new()
        .spacing(SPACE_SM)
        .push(
            text("Target & approval")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
        )
        .push(
            row![
                mono_badge(t, format!("#{}", plan.target_serial)),
                mono_badge(t, format!("fw {}", plan.target_firmware)),
            ]
            .spacing(SPACE_XS),
        )
        .push(status_tag(
            t,
            plan.profile_name.clone(),
            SemanticTone::Accent,
        ));

    if !creds_valid {
        let reason = app
            .wizard_fido2_pin_error()
            .or_else(|| app.wizard_admin_pin_error())
            .unwrap_or_else(|| "Required credentials are missing.".into());
        approval_col = approval_col
            .push(status_banner(
                t,
                SemanticTone::Warning,
                "Preview only",
                &reason,
                None,
            ))
            .push(
                button(
                    text("Edit credentials (Step 4)")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING),
                )
                .padding([7, 12])
                .width(Length::Fill)
                .style(secondary_button_style(t))
                .on_press(Message::WizardGoToStep(4)),
            );
    }

    approval_col = approval_col
        .push(divider(t))
        .push(
            checkbox(app.wizard_acknowledged)
                .label(format!(
                    "I confirm YubiKey #{} and authorize applying these changes.",
                    plan.target_serial
                ))
                .text_size(TEXT_SUPPORTING)
                .style(checkbox_style(t))
                .on_toggle(Message::WizardToggleAcknowledge),
        )
        .push(
            button(
                text("Preview changes (dry run)")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY),
            )
            .padding([8, 16])
            .width(Length::Fill)
            .style(secondary_button_style(t))
            .on_press(Message::WizardRunDryRun),
        )
        .push(apply_btn);

    let approval_panel = container(approval_col)
        .padding(14)
        .width(Length::FillPortion(4))
        .style(inset_panel_style(t));

    column![
        section_heading(
            t,
            "Review planned changes",
            Some("Run Preview changes first to verify every step without modifying your YubiKey."),
        ),
        row![steps_col.width(Length::FillPortion(7)), approval_panel]
            .spacing(SPACE_MD)
            .align_y(Alignment::Start),
    ]
    .spacing(SPACE_SM)
    .into()
}

fn view_step_complete(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let mut left_col = Column::new().spacing(SPACE_SM);

    if let Some(exec) = &app.last_execution {
        let (tone, tag) = if exec.is_dry_run {
            (SemanticTone::Info, "Preview only")
        } else if exec.completed_all {
            (SemanticTone::Success, "Completed")
        } else {
            (SemanticTone::Warning, "Attention needed")
        };
        left_col = left_col.push(status_banner(t, tone, tag, &exec.post_verify_summary, None));
        for (i, rec) in exec.step_results.iter().enumerate() {
            if i > 0 {
                left_col = left_col.push(divider(t));
            }
            let (badge, btone) = if rec.is_dry_run {
                ("Preview", SemanticTone::Info)
            } else if rec.succeeded {
                ("Verified", SemanticTone::Success)
            } else {
                ("Failed", SemanticTone::Error)
            };
            left_col = left_col.push(
                row![
                    status_tag(t, badge, btone),
                    column![
                        text(format!("Step {}: {}", rec.step_index, rec.title))
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_SUPPORTING)
                            .color(t.text_primary),
                        text(&rec.summary)
                            .size(TEXT_CAPTION)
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
        left_col = left_col.push(
            text("Go back to Review and run Preview changes or Apply changes.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    }

    // Build tailored "What to do next" guidance on the right column so users always know
    // exact follow-up steps (next YubiKey swap, offline OpenPGP key loading, FIDO2/SSH enrollment).
    let mut next_col = Column::new().spacing(SPACE_XS).push(
        text("What to do next")
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
    );

    let profile = app.profiles.iter().find(|p| p.id == app.wizard_profile_id);
    let uses_openpgp = profile.is_some_and(|p| p.required_apps.contains(&YubiKeyApp::OpenPgp));
    let uses_fido2 = profile.is_some_and(|p| p.required_apps.contains(&YubiKeyApp::Fido2));
    let uses_piv = profile.is_some_and(|p| p.required_apps.contains(&YubiKeyApp::Piv));

    if let Some(exec) = &app.last_execution {
        if exec.is_dry_run {
            next_col = next_col.push(
                text(format!(
                    "No hardware changes were written to #{}. Click Back to Step 5, confirm the target checkbox, and click Apply changes.",
                    exec.target_serial
                ))
                .size(TEXT_CAPTION)
                .color(t.text_secondary),
            );
        } else if !exec.completed_all {
            next_col = next_col
                .push(
                    text("Review the failed step on the left, confirm you have the right PIN for this YubiKey (or reset it on Step 1 if starting fresh), then retry.")
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary),
                )
                .push(
                    button(
                        text("Retry this key (Step 4)")
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_SUPPORTING),
                    )
                    .padding([8, 14])
                    .width(Length::Fill)
                    .style(primary_button_style(t))
                    .on_press(Message::WizardGoToStep(4)),
                );
        } else if app.wizard_target_key_count > 1
            && app.wizard_current_key_index < app.wizard_target_key_count
        {
            let next_idx = app.wizard_current_key_index + 1;
            let total = app.wizard_target_key_count;
            next_col = next_col
                .push(status_banner(
                    t,
                    SemanticTone::Success,
                    &format!("Key {} of {total} finished", app.wizard_current_key_index),
                    &format!(
                        "Unplug #{}, insert YubiKey {next_idx} of {total}, then click below.",
                        exec.target_serial
                    ),
                    None,
                ))
                .push(
                    text(format!(
                        "1. Unplug YubiKey #{} and plug in YubiKey {next_idx} of {total}.",
                        exec.target_serial
                    ))
                    .size(TEXT_CAPTION)
                    .color(t.text_secondary),
                )
                .push(
                    text(format!(
                        "2. Click the button below (then Refresh if needed) to apply the same baseline settings to Key {next_idx}."
                    ))
                    .size(TEXT_CAPTION)
                    .color(t.text_secondary),
                )
                .push(
                    text(format!(
                        "3. After all {total} keys finish, you will get the final checklist for OpenPGP subkey loading and FIDO2/SSH account enrollment."
                    ))
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                )
                .push(
                    button(
                        text(format!("Insert & Configure YubiKey {next_idx} of {total}"))
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_SUPPORTING),
                    )
                    .padding([9, 14])
                    .width(Length::Fill)
                    .style(primary_button_style(t))
                    .on_press(Message::WizardAdvanceToNextYubiKey),
                );
        } else {
            // Final key (or single key) completed successfully!
            if app.wizard_target_key_count > 1 {
                let all_serials = app
                    .wizard_provisioned_serials
                    .iter()
                    .map(|s| format!("#{s}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                next_col = next_col.push(status_banner(
                    t,
                    SemanticTone::Success,
                    &format!("All {} YubiKeys ready", app.wizard_target_key_count),
                    &format!("Baseline security applied to {all_serials}."),
                    None,
                ));
            }

            let mut step_num = 1u8;
            if uses_openpgp {
                let openpgp_desc = if app.wizard_target_key_count > 1 {
                    format!(
                        "{step_num}. Generate & load shared OpenPGP keys: create your offline master key + backup, load the same subkeys onto all {} YubiKeys, and change default OpenPGP PINs (123456 / 12345678).",
                        app.wizard_target_key_count
                    )
                } else {
                    format!(
                        "{step_num}. Generate & load OpenPGP keys: create your offline master key + backup, transfer subkeys to this YubiKey, and change default PINs (123456 / 12345678)."
                    )
                };
                next_col = next_col
                    .push(
                        text(openpgp_desc)
                            .size(TEXT_CAPTION)
                            .color(t.text_secondary),
                    )
                    .push(
                        button(
                            text(if app.wizard_target_key_count > 1 {
                                "Open OpenPGP & multi-key loader"
                            } else {
                                "Open OpenPGP key setup"
                            })
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_CAPTION),
                        )
                        .padding([7, 12])
                        .width(Length::Fill)
                        .style(primary_button_style(t))
                        .on_press(Message::SelectAppTab(AppTab::OpenPgp)),
                    );
                step_num += 1;
            }
            if uses_fido2 {
                let fido_desc = if app.wizard_target_key_count > 1 {
                    format!(
                        "{step_num}. Enroll FIDO2 & SSH on each key separately: FIDO2 keys cannot be copied, so register all {} YubiKeys on GitHub, Google, your password manager, and generate hardware SSH -sk keys.",
                        app.wizard_target_key_count
                    )
                } else {
                    format!(
                        "{step_num}. Enroll FIDO2 passkeys & SSH -sk keys: register this YubiKey on your accounts and generate hardware SSH keys."
                    )
                };
                next_col = next_col
                    .push(text(fido_desc).size(TEXT_CAPTION).color(t.text_secondary))
                    .push(
                        button(
                            text("Open FIDO2 & SSH")
                                .font(FONT_UI_MEDIUM)
                                .size(TEXT_CAPTION),
                        )
                        .padding([6, 12])
                        .width(Length::Fill)
                        .style(secondary_button_style(t))
                        .on_press(Message::SelectAppTab(AppTab::Fido)),
                    );
                step_num += 1;
            }
            if uses_piv {
                next_col = next_col
                    .push(
                        text(format!(
                            "{step_num}. Issue PIV certificates: generate a CSR and import smart card certificates for each YubiKey."
                        ))
                        .size(TEXT_CAPTION)
                        .color(t.text_secondary),
                    )
                    .push(
                        button(
                            text("Open PIV setup")
                                .font(FONT_UI_MEDIUM)
                                .size(TEXT_CAPTION),
                        )
                        .padding([6, 12])
                        .width(Length::Fill)
                        .style(secondary_button_style(t))
                        .on_press(Message::SelectAppTab(AppTab::Piv)),
                    );
                step_num += 1;
            }
            next_col = next_col
                .push(
                    text(format!(
                        "{step_num}. Save a sanitized setup report and store your backup YubiKey in a separate physical location."
                    ))
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
                )
                .push(
                    row![
                        button(
                            text("Open reports")
                                .font(FONT_UI_MEDIUM)
                                .size(TEXT_CAPTION),
                        )
                        .padding([6, 10])
                        .width(Length::Fill)
                        .style(secondary_button_style(t))
                        .on_press(Message::SelectProfilesReportsTab(
                            ProfilesReportsTab::ReportsLog,
                        )),
                        button(
                            text("Backup & recovery")
                                .font(FONT_UI_MEDIUM)
                                .size(TEXT_CAPTION),
                        )
                        .padding([6, 10])
                        .width(Length::Fill)
                        .style(secondary_button_style(t))
                        .on_press(Message::Navigate(NavPage::BackupRecovery)),
                    ]
                    .spacing(SPACE_XS),
                );
        }
    } else {
        next_col = next_col.push(
            text("Run Preview changes or Apply changes on Step 5 to see your follow-up checklist here.")
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
    }

    let next_panel = container(next_col)
        .padding(14)
        .width(Length::FillPortion(5))
        .style(inset_panel_style(t));

    column![
        section_heading(
            t,
            "Setup summary",
            Some("Verified hardware results and exact next steps to finish configuring your YubiKey(s)."),
        ),
        row![left_col.width(Length::FillPortion(6)), next_panel]
            .spacing(SPACE_MD)
            .align_y(Alignment::Start),
    ]
    .spacing(SPACE_SM)
    .into()
}
