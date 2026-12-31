//! Applications screen - topbar tabbed management for OpenPGP, PIV Smart Card,
//! FIDO2 & SSH, OATH & OTP, and All Keys & Certificates.

use crate::state::{AppTab, Message, YubiKeyGenApp};
use crate::ui::components::{
    copyable_code_block, copyable_value_row, divider, empty_state, form_field,
    format_openpgp_retries, format_piv_retries, mono_badge, page_header, password_field,
    section_heading, slot_list_row, status_banner, status_tag,
};
use crate::ui::theme::{
    FONT_MONO, FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, MAX_FORM_WIDTH, SPACE_LG, SPACE_MD, SPACE_SM,
    SPACE_XS, SemanticTone, TEXT_BODY, TEXT_CAPTION, TEXT_SUPPORTING, checkbox_style,
    destructive_button_style, editor_style, input_style, primary_button_style,
    secondary_button_style, surface_panel_style, tab_button_style,
};
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, row, text, text_editor, text_input,
};
use iced::{Alignment, Element, Length};
use ykg_core::{CryptoAlgorithm, YubiKeyApp};

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    if app.selected_device().is_none() {
        return column![
            page_header(
                t,
                "Applications",
                "Connect a YubiKey to inspect and configure OpenPGP, PIV, FIDO2, and OATH.",
                None,
            ),
            empty_state(
                t,
                "No YubiKey connected",
                "Connect a YubiKey via USB or NFC and select Refresh to manage hardware applications.",
                button(text("Refresh devices").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                    .padding([9, 16])
                    .style(primary_button_style(t))
                    .on_press(Message::RefreshDevices)
                    .into(),
            ),
        ]
        .spacing(SPACE_LG)
        .into();
    }

    match app.app_tab {
        AppTab::OpenPgp => view_openpgp(app),
        AppTab::Piv => view_piv(app),
        AppTab::Fido => view_fido(app),
        AppTab::OathOtp => view_oath_otp(app),
        AppTab::AllKeys => view_all_keys(app),
    }
}

fn view_openpgp(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let Some(dev) = app.selected_device() else {
        return Space::new().height(0).into();
    };
    let supported = app
        .capabilities
        .as_ref()
        .is_some_and(|c| c.supports_app(YubiKeyApp::OpenPgp));
    if !supported {
        return column![
            page_header(
                t,
                "OpenPGP",
                "Hardware smart card signing, encryption, and authentication.",
                None,
            ),
            empty_state(
                t,
                "OpenPGP is not supported on this model",
                format!(
                    "{} does not include an OpenPGP smart card application. Use a YubiKey 5 Series device for OpenPGP workflows.",
                    dev.model
                ),
                Space::new().height(0).into(),
            ),
        ]
        .spacing(SPACE_LG)
        .into();
    }

    let mut col = Column::new().spacing(SPACE_LG).push(page_header(
        t,
        "OpenPGP",
        "Inspect smart card slots, configure PIN and touch policies, and generate offline key setup commands.",
        None,
    ));

    if let Some(pgp) = &dev.openpgp {
        let mut status_panel = Column::new().spacing(SPACE_SM).push(
            row![
                mono_badge(t, format!("OpenPGP v{}", pgp.spec_version)),
                status_tag(
                    t,
                    if pgp.kdf_enabled {
                        "PIN hashing (KDF): On"
                    } else {
                        "PIN hashing (KDF): Off"
                    },
                    if pgp.kdf_enabled {
                        SemanticTone::Success
                    } else {
                        SemanticTone::Warning
                    }
                ),
                mono_badge(t, format!("Signatures: {}", pgp.signature_counter)),
            ]
            .spacing(SPACE_XS),
        );

        status_panel = status_panel.push(
            text(format_openpgp_retries(
                pgp.pin_retries.user_retries,
                pgp.pin_retries.reset_code_retries,
                pgp.pin_retries.admin_or_puk_retries,
            ))
            .size(TEXT_SUPPORTING)
            .color(t.text_secondary),
        );

        for slot in &pgp.slots {
            status_panel = status_panel.push(divider(t)).push(slot_list_row(
                t,
                slot,
                Some(
                    button(
                        text("Require touch")
                            .font(FONT_UI_MEDIUM)
                            .size(TEXT_CAPTION),
                    )
                    .padding([6, 11])
                    .style(secondary_button_style(t))
                    .on_press(Message::OpenPgpQuickTouchOn(slot.slot_id.clone()))
                    .into(),
                ),
            ));
        }

        status_panel = status_panel.push(divider(t)).push(
            button(
                text("Reset OpenPGP application")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING),
            )
            .padding([8, 14])
            .style(destructive_button_style(t))
            .on_press(Message::PrepareResetPlan(YubiKeyApp::OpenPgp)),
        );

        col = col.push(
            container(status_panel)
                .padding(20)
                .width(Length::Fill)
                .style(surface_panel_style(t)),
        );
    }

    let cred_panel = container(
        column![
            section_heading(
                t,
                "PIN and KDF settings",
                Some("Credentials are sent once over a private pipe, never retried automatically, and cleared immediately."),
            ),
            password_field(
                t,
                "OpenPGP Admin PIN (for enabling KDF)",
                Some("At least 8 characters. Enabling KDF hashes PINs before sending them to the card."),
                app.openpgp_kdf_error.as_deref(),
                "Enter Admin PIN",
                &app.openpgp_kdf_admin_pin,
                app.show_openpgp_pins,
                Message::SetOpenPgpKdfAdminPin,
                Message::ToggleOpenPgpPinsVisible,
            ),
            button(
                text("Enable PIN hashing (KDF)")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::ExecuteEnableOpenPgpKdf),
            divider(t),
            section_heading(t, "Change OpenPGP User PIN", None),
            password_field(
                t,
                "Current User PIN",
                None,
                None,
                "Enter current User PIN",
                &app.openpgp_cur_pin,
                app.show_openpgp_pins,
                Message::SetOpenPgpCurrentPin,
                Message::ToggleOpenPgpPinsVisible,
            ),
            password_field(
                t,
                "New User PIN",
                Some("Minimum 6 characters."),
                None,
                "Enter new User PIN",
                &app.openpgp_new_pin,
                app.show_openpgp_pins,
                Message::SetOpenPgpNewPin,
                Message::ToggleOpenPgpPinsVisible,
            ),
            password_field(
                t,
                "Confirm new User PIN",
                None,
                app.openpgp_pin_error.as_deref(),
                "Re-enter new User PIN",
                &app.openpgp_confirm_pin,
                app.show_openpgp_pins,
                Message::SetOpenPgpConfirmPin,
                Message::ToggleOpenPgpPinsVisible,
            ),
            button(
                text("Update User PIN")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::ExecuteChangeOpenPgpPin),
        ]
        .spacing(SPACE_MD),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));
    col = col.push(cred_panel);

    let mut photo_controls = row![
        button(
            text("Attach optional JPEG photo...")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING),
        )
        .padding([7, 13])
        .style(secondary_button_style(t))
        .on_press(Message::ChooseOpenPgpPhoto),
    ]
    .spacing(SPACE_XS)
    .align_y(Alignment::Center);
    if let Some(meta) = &app.openpgp_photo_meta {
        photo_controls = photo_controls
            .push(mono_badge(
                t,
                format!(
                    "{} ({:.1} KB)",
                    meta.file_name,
                    meta.size_bytes as f64 / 1024.0
                ),
            ))
            .push(
                button(text("Remove").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                    .padding([5, 10])
                    .style(secondary_button_style(t))
                    .on_press(Message::ClearOpenPgpPhoto),
            );
    }

    let mut plan_col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            "Offline OpenPGP key setup commands",
            Some("Generates validated GnuPG commands for creating an offline master key, expiring subkeys, and optional JPEG Photo ID (addphoto)."),
        ))
        .push(photo_controls);
    if let Some(meta) = &app.openpgp_photo_meta {
        plan_col = plan_col.push(text(&meta.advisory).size(TEXT_CAPTION).color(
            if meta.exceeds_recommended_size {
                t.warning
            } else {
                t.text_muted
            },
        ));
    }
    if let Some(err) = &app.openpgp_photo_error {
        plan_col = plan_col.push(text(err).size(TEXT_CAPTION).color(t.error));
    }
    plan_col = plan_col.push(
        button(
            text("Generate setup commands")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_BODY),
        )
        .padding([9, 16])
        .style(primary_button_style(t))
        .on_press(Message::GenerateOpenPgpPlan),
    );

    if let Some(cmd_plan) = &app.openpgp_commands {
        plan_col = plan_col.push(
            row![
                status_tag(t, cmd_plan.identity_uid.clone(), SemanticTone::Accent),
                mono_badge(
                    t,
                    format!(
                        "C:{} S:{} E:{} A:{}",
                        cmd_plan.certify_algorithm,
                        cmd_plan.sign_algorithm,
                        cmd_plan.encrypt_algorithm,
                        cmd_plan.auth_algorithm
                    )
                ),
                mono_badge(t, format!("Expires {}", cmd_plan.subkey_expiry)),
            ]
            .spacing(SPACE_XS),
        );
        for step in &cmd_plan.steps {
            plan_col = plan_col.push(copyable_code_block(
                t,
                &step.title,
                step.argv_preview.join(" "),
                None,
            ));
        }
    }

    col = col.push(
        container(plan_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    );

    // Multi-YubiKey OpenPGP Subkey Loader (keytocard for 1..=5 keys)
    let mut count_row = Row::new().spacing(SPACE_XS).align_y(Alignment::Center);
    for count in 1u8..=5u8 {
        let active = app.subkey_loader_count == count;
        let label = if count == 1 {
            "1 YubiKey".to_string()
        } else {
            format!("{count} YubiKeys")
        };
        count_row = count_row.push(
            button(text(label).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
                .padding([6, 12])
                .style(tab_button_style(t, active))
                .on_press(Message::SetSubkeyLoaderCount(count)),
        );
    }

    let mut loader_col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            "Load OpenPGP subkeys onto multiple YubiKeys (keytocard)",
            Some("Generates the exact per-key transfer sequence from one offline master key. Quits without saving on Keys 1..N-1 so local subkeys remain available for every backup YubiKey."),
        ))
        .push(
            column![
                text("Number of YubiKeys to provision")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                count_row,
            ]
            .spacing(6),
        )
        .push(form_field(
            t,
            "Master GPG Key ID or Fingerprint",
            Some("8 to 40 hex characters from 'gpg --list-secret-keys --keyid-format LONG'."),
            app.subkey_loader_error.as_deref(),
            text_input("A1B2C3D4E5F60718", &app.subkey_loader_key_id)
                .size(TEXT_BODY)
                .padding([9, 12])
                .style(input_style(t, app.subkey_loader_error.is_some()))
                .on_input(Message::SetSubkeyLoaderKeyId)
                .into(),
        ))
        .push(
            button(
                text("Generate multi-key transfer steps")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::GenerateSubkeyLoaderPlan),
        );

    if let Some(mplan) = &app.subkey_loader_plan {
        loader_col = loader_col.push(divider(t)).push(
            row![
                mono_badge(t, format!("Key ID {}", mplan.master_key_id)),
                status_tag(
                    t,
                    format!("{} YubiKey(s)", mplan.total_yubikeys),
                    SemanticTone::Accent
                ),
            ]
            .spacing(SPACE_XS),
        );
        for check in &mplan.pre_flight_checklist {
            loader_col = loader_col.push(
                text(format!("- {check}"))
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary),
            );
        }
        for card in &mplan.cards {
            loader_col = loader_col
                .push(divider(t))
                .push(status_banner(
                    t,
                    if card.is_final_key {
                        SemanticTone::Success
                    } else {
                        SemanticTone::Warning
                    },
                    &card.role_label,
                    &card.critical_note,
                    None,
                ))
                .push(copyable_code_block(
                    t,
                    format!("Commands for {}", card.role_label),
                    &card.commands_script,
                    None,
                ));
        }
        loader_col = loader_col.push(divider(t));
        for note in &mplan.post_transfer_notes {
            loader_col = loader_col.push(
                text(format!("- {note}"))
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
            );
        }
    }

    col.push(
        container(loader_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    )
    .into()
}

fn view_piv(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let Some(dev) = app.selected_device() else {
        return Space::new().height(0).into();
    };
    let Some(piv) = &dev.piv else {
        return column![
            page_header(
                t,
                "PIV Smart Card",
                "X.509 certificates, slot keys, and management key protection.",
                None,
            ),
            empty_state(
                t,
                "PIV is not supported on this model",
                format!(
                    "{} does not include a PIV smart card application.",
                    dev.model
                ),
                Space::new().height(0).into(),
            ),
        ]
        .spacing(SPACE_LG)
        .into();
    };

    let supported_algs = app
        .capabilities
        .as_ref()
        .and_then(|c| c.app(YubiKeyApp::Piv))
        .map(|a| {
            a.supported_algorithms
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();

    let mut status_panel = Column::new()
        .spacing(SPACE_SM)
        .push(
            row![
                status_tag(
                    t,
                    format!("Management key: {}", piv.management_key_algorithm),
                    if piv.management_key_default {
                        SemanticTone::Error
                    } else {
                        SemanticTone::Success
                    }
                ),
                status_tag(
                    t,
                    if piv.management_key_default {
                        "Default key detected"
                    } else {
                        "Custom key configured"
                    },
                    if piv.management_key_default {
                        SemanticTone::Error
                    } else {
                        SemanticTone::Success
                    }
                ),
            ]
            .spacing(SPACE_XS),
        )
        .push(
            text(format_piv_retries(
                piv.pin_retries.user_retries,
                piv.pin_retries.admin_or_puk_retries,
            ))
            .size(TEXT_SUPPORTING)
            .color(t.text_secondary),
        )
        .push(
            text(format!("Supported firmware algorithms: {supported_algs}"))
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );

    for slot in &piv.slots {
        status_panel = status_panel
            .push(divider(t))
            .push(slot_list_row(t, slot, None));
    }

    status_panel = status_panel.push(divider(t)).push(
        button(
            text("Reset PIV application")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING),
        )
        .padding([8, 14])
        .style(destructive_button_style(t))
        .on_press(Message::PrepareResetPlan(YubiKeyApp::Piv)),
    );

    let mgmt_panel = container(
        column![
            section_heading(
                t,
                "Upgrade management key to AES-256",
                Some("Replaces legacy factory 3DES keys on firmware 5.4.2 and newer."),
            ),
            password_field(
                t,
                "Current management key (hex)",
                None,
                None,
                "Enter current management key",
                &app.piv_cur_mgmt_key,
                app.show_piv_keys,
                Message::SetPivCurrentMgmtKey,
                Message::TogglePivKeysVisible,
            ),
            password_field(
                t,
                "New AES-256 management key (hex)",
                Some("64 hex characters (256 bits) recommended."),
                app.piv_mgmt_error.as_deref(),
                "Enter new AES-256 management key",
                &app.piv_new_mgmt_key,
                app.show_piv_keys,
                Message::SetPivNewMgmtKey,
                Message::TogglePivKeysVisible,
            ),
            button(
                text("Upgrade management key")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::ExecuteUpgradePivMgmtKey),
        ]
        .spacing(SPACE_MD),
    )
    .padding(20)
    .width(Length::Fill)
    .style(surface_panel_style(t));

    // CSR Planner
    let slot_btns = row![
        piv_slot_btn(app, "9a", "9a (Auth)"),
        piv_slot_btn(app, "9c", "9c (Sign)"),
        piv_slot_btn(app, "9d", "9d (Key Mgmt)"),
        piv_slot_btn(app, "9e", "9e (Card Auth)"),
    ]
    .spacing(SPACE_XS);
    let alg_btns = row![
        piv_alg_btn(app, CryptoAlgorithm::NistP384),
        piv_alg_btn(app, CryptoAlgorithm::Rsa4096),
        piv_alg_btn(app, CryptoAlgorithm::NistP256),
        piv_alg_btn(app, CryptoAlgorithm::Ed25519),
        piv_alg_btn(app, CryptoAlgorithm::Rsa2048),
    ]
    .spacing(SPACE_XS);

    let mut piv_alg_col = Column::new()
        .spacing(6)
        .push(
            text("Key algorithm (NIST P-384 / RSA-4096 recommended; legacy options remain available)")
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary),
        )
        .push(alg_btns);
    if let Some(warning) = ykg_crypto::deprecation_warning(app.piv_csr_algorithm) {
        piv_alg_col = piv_alg_col.push(status_banner(
            t,
            SemanticTone::Warning,
            "Legacy / deprecated algorithm selected",
            warning,
            None,
        ));
    }

    let mut csr_col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            "Certificate signing request (CSR) planner",
            Some("Generates commands to create a non-exportable hardware key and CSR for your CA."),
        ))
        .push(
            column![
                text("Target PIV slot")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                slot_btns,
            ]
            .spacing(6),
        )
        .push(piv_alg_col)
        .push(
            container(
                row![
                    form_field(
                        t,
                        "Common Name (CN)",
                        None,
                        None,
                        text_input("workstation.example.internal", &app.piv_csr_cn)
                            .size(TEXT_BODY)
                            .padding([9, 12])
                            .style(input_style(t, false))
                            .on_input(Message::SetPivCsrCommonName)
                            .into(),
                    ),
                    form_field(
                        t,
                        "Organization (optional)",
                        None,
                        None,
                        text_input("Example Organization", &app.piv_csr_org)
                            .size(TEXT_BODY)
                            .padding([9, 12])
                            .style(input_style(t, false))
                            .on_input(Message::SetPivCsrOrg)
                            .into(),
                    ),
                ]
                .spacing(SPACE_MD),
            )
            .max_width(MAX_FORM_WIDTH),
        )
        .push(
            button(
                text("Create CSR commands")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::GeneratePivCsrPlan),
        );

    if let Some(plan) = &app.piv_csr_plan {
        csr_col = csr_col.push(
            row![
                mono_badge(t, format!("Slot {}", plan.slot_id)),
                mono_badge(t, plan.algorithm.clone()),
                mono_badge(t, plan.subject_dn.clone()),
            ]
            .spacing(SPACE_XS),
        );
        for step in &plan.steps {
            csr_col = csr_col.push(copyable_code_block(
                t,
                &step.title,
                step.argv.join(" "),
                Some(&step.note),
            ));
        }
    }

    // Multi-line Public PEM Inspector
    let mut pem_col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            "Public certificate and CSR inspector",
            Some("Paste or load a public X.509 PEM file to verify its SHA-256 fingerprint. Private keys are rejected."),
        ))
        .push(
            column![
                text("Public PEM content")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                text_editor(&app.piv_pem_editor)
                    .placeholder("-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----")
                    .font(FONT_MONO)
                    .size(TEXT_CAPTION)
                    .height(Length::Fixed(128.0))
                    .style(editor_style(t, app.piv_pem_error.is_some()))
                    .on_action(Message::PivPemEditorAction),
            ]
            .spacing(6)
            .max_width(MAX_FORM_WIDTH),
        );
    if let Some(err) = &app.piv_pem_error {
        pem_col = pem_col.push(
            text(err)
                .font(FONT_UI_MEDIUM)
                .size(TEXT_CAPTION)
                .color(t.error),
        );
    }
    pem_col = pem_col.push(
        row![
            button(text("Inspect PEM").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                .padding([9, 16])
                .style(primary_button_style(t))
                .on_press(Message::InspectPivPem),
            button(
                text("Open PEM file...")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_BODY)
            )
            .padding([9, 16])
            .style(secondary_button_style(t))
            .on_press(Message::LoadPivPemFromFile),
        ]
        .spacing(SPACE_SM),
    );
    if let Some(info) = &app.piv_pem_inspection {
        pem_col = pem_col.push(divider(t)).push(
            column![
                row![
                    status_tag(t, info.pem_type.clone(), SemanticTone::Success),
                    mono_badge(t, format!("{} bytes DER", info.der_bytes_len)),
                ]
                .spacing(SPACE_XS),
                copyable_value_row(
                    t,
                    "SHA-256 fingerprint",
                    &info.sha256_fingerprint,
                    "SHA-256 fingerprint",
                ),
            ]
            .spacing(SPACE_XS),
        );
    }

    column![
        page_header(
            t,
            "PIV Smart Card",
            "Inspect slots 9a-9e, upgrade management keys, build CSR commands, and verify public PEM files.",
            None,
        ),
        container(status_panel)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        mgmt_panel,
        container(csr_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        container(pem_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_LG)
    .into()
}

fn view_fido(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let Some(dev) = app.selected_device() else {
        return Space::new().height(0).into();
    };

    let mut col = Column::new().spacing(SPACE_LG).push(page_header(
        t,
        "FIDO2, Passkeys, and Hardware SSH",
        "Configure your FIDO2 PIN, inspect discoverable passkeys, and build OpenSSH hardware key commands.",
        None,
    ));

    if let Some(fido) = &dev.fido2 {
        let mut status_panel = Column::new()
            .spacing(SPACE_SM)
            .push(
                row![
                    mono_badge(t, fido.ctap_version.clone()),
                    status_tag(
                        t,
                        if fido.pin_set {
                            "FIDO2 PIN set"
                        } else {
                            "FIDO2 PIN not set"
                        },
                        if fido.pin_set {
                            SemanticTone::Success
                        } else {
                            SemanticTone::Warning
                        }
                    ),
                    mono_badge(
                        t,
                        format!(
                            "Passkeys: {}/{}",
                            fido.resident_credentials.len(),
                            fido.max_resident_credentials
                        )
                    ),
                    mono_badge(t, format!("Min PIN length: {}", fido.min_pin_length)),
                ]
                .spacing(SPACE_XS),
            )
            .push(
                text("Online account passkeys must be enrolled directly through your browser on each service.")
                    .size(TEXT_SUPPORTING)
                    .color(t.text_muted),
            );

        for cred in &fido.resident_credentials {
            status_panel = status_panel.push(divider(t)).push(
                row![
                    mono_badge(t, cred.rp_id.clone()),
                    text(&cred.user_name)
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_BODY)
                        .color(t.text_primary)
                        .width(Length::Fill),
                    status_tag(t, cred.algorithm.to_string(), SemanticTone::Info),
                    mono_badge(t, cred.credential_id_preview.clone()),
                ]
                .spacing(SPACE_SM)
                .align_y(Alignment::Center),
            );
        }

        status_panel = status_panel.push(divider(t)).push(
            button(
                text("Reset FIDO2 application")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING),
            )
            .padding([8, 14])
            .style(destructive_button_style(t))
            .on_press(Message::PrepareResetPlan(YubiKeyApp::Fido2)),
        );

        col = col.push(
            container(status_panel)
                .padding(20)
                .width(Length::Fill)
                .style(surface_panel_style(t)),
        );

        let pin_panel = container(
            column![
                section_heading(
                    t,
                    "Set FIDO2 PIN",
                    Some("Required for discoverable passkeys and OpenSSH keys with user verification."),
                ),
                password_field(
                    t,
                    "New FIDO2 PIN",
                    Some("At least 6 characters recommended."),
                    None,
                    "Enter new FIDO2 PIN",
                    &app.fido_new_pin,
                    app.show_fido_pins,
                    Message::SetFidoNewPin,
                    Message::ToggleFidoPinsVisible,
                ),
                password_field(
                    t,
                    "Confirm FIDO2 PIN",
                    None,
                    app.fido_pin_error.as_deref(),
                    "Re-enter FIDO2 PIN",
                    &app.fido_confirm_pin,
                    app.show_fido_pins,
                    Message::SetFidoConfirmPin,
                    Message::ToggleFidoPinsVisible,
                ),
                button(text("Save FIDO2 PIN").font(FONT_UI_SEMIBOLD).size(TEXT_BODY))
                    .padding([9, 16])
                    .style(primary_button_style(t))
                    .on_press(Message::ExecuteSetFido2Pin),
            ]
            .spacing(SPACE_MD),
        )
        .padding(20)
        .width(Length::Fill)
        .style(surface_panel_style(t));
        col = col.push(pin_panel);
    } else {
        col = col.push(empty_state(
            t,
            "FIDO2 metadata unavailable",
            "Live FIDO2 inspection requires ykman or a FIDO2-enabled YubiKey. You can still generate OpenSSH hardware key commands below.",
            Space::new().height(0).into(),
        ));
    }

    let mut ssh_col = Column::new()
        .spacing(SPACE_MD)
        .push(section_heading(
            t,
            "Hardware SSH key planner",
            Some("Build accurate OpenSSH 8.2+ commands for FIDO2-backed SSH keys."),
        ))
        .push(form_field(
            t,
            "Key label",
            Some("Used for the local key filename and comment (letters, digits, hyphens)."),
            None,
            text_input("workstation", &app.ssh_key_name)
                .size(TEXT_BODY)
                .padding([9, 12])
                .style(input_style(t, false))
                .on_input(Message::SetSshKeyName)
                .into(),
        ))
        .push(
            row![
                button(
                    text("ecdsa-sk (P-384 / OpenSSH 2026+)")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                )
                .padding([7, 13])
                .style(tab_button_style(
                    t,
                    app.ssh_algorithm == CryptoAlgorithm::NistP384
                ))
                .on_press(Message::SetSshAlgorithm(CryptoAlgorithm::NistP384)),
                button(
                    text("ed25519-sk (Legacy / YubiKey 5)")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                )
                .padding([7, 13])
                .style(tab_button_style(
                    t,
                    app.ssh_algorithm == CryptoAlgorithm::Ed25519
                ))
                .on_press(Message::SetSshAlgorithm(CryptoAlgorithm::Ed25519)),
                button(
                    text("ecdsa-sk (P-256 / YubiKey 5)")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                )
                .padding([7, 13])
                .style(tab_button_style(
                    t,
                    app.ssh_algorithm == CryptoAlgorithm::NistP256
                ))
                .on_press(Message::SetSshAlgorithm(CryptoAlgorithm::NistP256)),
            ]
            .spacing(SPACE_XS),
        );

    if let Some(warning) = ykg_crypto::deprecation_warning(app.ssh_algorithm) {
        ssh_col = ssh_col.push(status_banner(
            t,
            SemanticTone::Warning,
            "Legacy / deprecated algorithm selected",
            warning,
            None,
        ));
    }

    ssh_col = ssh_col
        .push(
            checkbox(app.ssh_resident)
                .label("Store discoverable resident key on YubiKey (-O resident)")
                .text_size(TEXT_BODY)
                .style(checkbox_style(t))
                .on_toggle(Message::ToggleSshResident),
        )
        .push(
            checkbox(app.ssh_verify_required)
                .label("Require FIDO2 PIN in addition to physical touch (-O verify-required)")
                .text_size(TEXT_BODY)
                .style(checkbox_style(t))
                .on_toggle(Message::ToggleSshVerifyRequired),
        )
        .push(
            button(
                text("Generate SSH command")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY),
            )
            .padding([9, 16])
            .style(primary_button_style(t))
            .on_press(Message::GenerateSshPlan),
        );

    if let Some(plan) = &app.ssh_plan {
        ssh_col = ssh_col.push(copyable_code_block(
            t,
            "OpenSSH key generation command",
            plan.argv.join(" "),
            None,
        ));
        for note in &plan.accurate_option_notes {
            ssh_col = ssh_col.push(
                text(format!("- {note}"))
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary),
            );
        }
    }

    col.push(
        container(ssh_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    )
    .into()
}

fn view_oath_otp(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let Some(dev) = app.selected_device() else {
        return Space::new().height(0).into();
    };

    let mut oath_col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "OATH authenticator accounts",
        None,
    ));
    if let Some(oath) = &dev.oath {
        oath_col = oath_col.push(
            row![
                status_tag(
                    t,
                    if oath.password_protected {
                        "OATH password set"
                    } else {
                        "No OATH password"
                    },
                    if oath.password_protected {
                        SemanticTone::Success
                    } else {
                        SemanticTone::Warning
                    }
                ),
                mono_badge(t, format!("{} stored", oath.credentials.len())),
            ]
            .spacing(SPACE_XS),
        );
        for cred in &oath.credentials {
            oath_col = oath_col.push(divider(t)).push(
                row![
                    text(format!("{} - {}", cred.issuer, cred.account))
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_BODY)
                        .color(t.text_primary)
                        .width(Length::Fill),
                    mono_badge(t, cred.oath_type.clone()),
                    status_tag(
                        t,
                        if cred.touch_required {
                            "Touch required"
                        } else {
                            "Touch off"
                        },
                        if cred.touch_required {
                            SemanticTone::Accent
                        } else {
                            SemanticTone::Warning
                        }
                    ),
                ]
                .spacing(SPACE_SM)
                .align_y(Alignment::Center),
            );
        }
    } else {
        oath_col = oath_col.push(
            text("OATH credentials are not available on this device or require ykman to inspect.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    }

    let mut otp_col = Column::new().spacing(SPACE_SM).push(section_heading(
        t,
        "Yubico OTP and challenge-response slots",
        None,
    ));
    if let Some(otp) = &dev.otp {
        for (i, slot) in otp.slots.iter().enumerate() {
            if i > 0 {
                otp_col = otp_col.push(divider(t));
            }
            otp_col = otp_col.push(
                row![
                    mono_badge(t, format!("Slot {}", slot.slot_number)),
                    text(&slot.mode)
                        .size(TEXT_BODY)
                        .color(t.text_primary)
                        .width(Length::Fill),
                    status_tag(
                        t,
                        if slot.configured {
                            "Configured"
                        } else {
                            "Empty"
                        },
                        if slot.configured {
                            SemanticTone::Info
                        } else {
                            SemanticTone::Neutral
                        }
                    ),
                ]
                .spacing(SPACE_SM)
                .align_y(Alignment::Center),
            );
        }
    } else {
        otp_col = otp_col.push(
            text("Yubico OTP slot status is not available on this hardware model.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    }

    column![
        page_header(
            t,
            "OATH and OTP",
            "Inspect stored OATH accounts and OTP slots. Secret seeds are never read or displayed.",
            None,
        ),
        container(oath_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
        container(otp_col)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_LG)
    .into()
}

fn view_all_keys(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();
    let Some(dev) = app.selected_device() else {
        return Space::new().height(0).into();
    };
    let slots = dev.all_slots();
    let mut panel = Column::new().spacing(SPACE_SM);
    if slots.is_empty() {
        panel = panel.push(
            text("No OpenPGP or PIV key slots are present on this device.")
                .size(TEXT_BODY)
                .color(t.text_muted),
        );
    } else {
        for (i, slot) in slots.into_iter().enumerate() {
            if i > 0 {
                panel = panel.push(divider(t));
            }
            let fp = slot.fingerprint.as_deref().unwrap_or("Not provisioned");
            panel = panel.push(
                column![
                    slot_list_row(t, slot, None),
                    copyable_value_row(t, "Key fingerprint", fp, "Key fingerprint"),
                    row![
                        status_tag(
                            t,
                            if slot.hardware_backed {
                                "Hardware-backed"
                            } else {
                                "Software"
                            },
                            SemanticTone::Accent
                        ),
                        status_tag(
                            t,
                            if slot.exportable {
                                "Exportable"
                            } else {
                                "Non-exportable"
                            },
                            SemanticTone::Neutral
                        ),
                    ]
                    .spacing(SPACE_XS),
                ]
                .spacing(SPACE_XS),
            );
        }
    }

    column![
        page_header(
            t,
            "All Keys and Certificates",
            "Private keys generated inside the YubiKey secure element cannot be extracted.",
            None,
        ),
        container(panel)
            .padding(20)
            .width(Length::Fill)
            .style(surface_panel_style(t)),
    ]
    .spacing(SPACE_LG)
    .into()
}

fn piv_slot_btn<'a>(app: &YubiKeyGenApp, slot: &'a str, label: &'a str) -> Element<'a, Message> {
    let t = app.tokens();
    let active = app.piv_csr_slot == slot;
    button(text(label).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
        .padding([7, 12])
        .style(tab_button_style(t, active))
        .on_press(Message::SetPivCsrSlot(slot.to_string()))
        .into()
}

fn piv_alg_btn(app: &YubiKeyGenApp, alg: CryptoAlgorithm) -> Element<'_, Message> {
    let t = app.tokens();
    let active = app.piv_csr_algorithm == alg;
    button(
        text(alg.to_string())
            .font(FONT_UI_MEDIUM)
            .size(TEXT_SUPPORTING),
    )
    .padding([7, 12])
    .style(tab_button_style(t, active))
    .on_press(Message::SetPivCsrAlgorithm(alg))
    .into()
}
