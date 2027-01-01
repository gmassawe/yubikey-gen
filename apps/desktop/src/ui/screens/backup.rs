//! Backup & Recovery screen - Primary vs Backup parity comparison, GnuPG card stub switch,
//! honest hardware non-cloning guidance, and ephemeral zeroizing passphrase helper.

use crate::state::{AppTab, Message, YubiKeyGenApp};
use crate::ui::components::{
    copyable_code_block, divider, mono_badge, page_header, section_heading, status_banner,
    status_tag,
};
use crate::ui::theme::{
    FONT_MONO_MEDIUM, FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone,
    TEXT_BODY, TEXT_CAPTION, TEXT_SECTION, TEXT_SUPPORTING, banner_style, primary_button_style,
    secondary_button_style, surface_panel_style, tab_button_style,
};
use iced::widget::{Column, Row, button, column, container, row, text};
use iced::{Alignment, Element, Length};
use ykg_device::compare_devices;

pub fn view(app: &YubiKeyGenApp) -> Element<'_, Message> {
    let t = app.tokens();

    let mut col = Column::new().spacing(SPACE_MD).push(page_header(
        t,
        "Backup and Recovery",
        "Eliminate single points of failure with multi-key parity checks and offline recovery tools.",
        None,
    ));

    // Left top card: Honest non-cloning explanation + GnuPG stub switch
    let guidance = container(
        column![
            row![
                status_tag(t, "Hardware rule", SemanticTone::Warning),
                text("Hardware keys cannot be cloned")
                    .font(FONT_UI_SEMIBOLD)
                    .size(TEXT_BODY)
                    .color(t.text_primary),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center),
            text("- Private keys generated on a YubiKey cannot be extracted or copied to another key.")
                .size(TEXT_SUPPORTING)
                .color(t.text_secondary),
            text("- Enroll backup YubiKeys separately for FIDO2 passkeys and OpenSSH hardware keys.")
                .size(TEXT_SUPPORTING)
                .color(t.text_secondary),
            text("- For shared OpenPGP subkeys, create keys offline and load them onto each YubiKey.")
                .size(TEXT_SUPPORTING)
                .color(t.text_secondary),
            row![
                button(
                    text("Start multi-YubiKey setup (2+)")
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_SUPPORTING)
                )
                .padding([8, 14])
                .style(primary_button_style(t))
                .on_press(Message::WizardStartMultiKeySetup(2)),
                button(
                    text("Multi-key OpenPGP loader")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                )
                .padding([8, 14])
                .style(secondary_button_style(t))
                .on_press(Message::SelectAppTab(AppTab::OpenPgp)),
            ]
            .spacing(SPACE_XS),
            divider(t),
            copyable_code_block(
                t,
                "Switch GnuPG smart card stub after swapping YubiKeys",
                "gpg-connect-agent \"scd serialno\" \"learn --force\" /bye",
                None,
            ),
            button(
                text("Run GnuPG card stub switch")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
            )
            .padding([8, 14])
            .style(secondary_button_style(t))
            .on_press(Message::RunGpgCardStubSwitch),
        ]
        .spacing(SPACE_XS),
    )
    .padding(16)
    .width(Length::FillPortion(6))
    .style(surface_panel_style(t));

    // Right top card: Ephemeral zeroizing passphrase helper
    let mut pass_col = Column::new()
        .spacing(SPACE_SM)
        .push(section_heading(
            t,
            "Offline backup passphrase helper",
            Some("24-character unambiguous passphrase in zeroizing memory (excludes I, O, U, S, 0, 1, 2, 5). Never saved or logged."),
        ))
        .push(
            row![
                button(
                    text("Generate passphrase")
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_SUPPORTING)
                )
                .padding([8, 14])
                .style(primary_button_style(t))
                .on_press(Message::GenerateBackupPassphrase),
                button(
                    text("Clear")
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                )
                .padding([8, 12])
                .style(secondary_button_style(t))
                .on_press(Message::ClearBackupPassphrase),
            ]
            .spacing(SPACE_XS),
        )
        .push(
            button(
                text("Open blank printable sheet")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
            )
            .padding([8, 14])
            .style(secondary_button_style(t))
            .on_press(Message::ExportBlankPassphraseSheet),
        );

    if let Some(secret) = &app.ephemeral_passphrase {
        pass_col = pass_col.push(
            container(
                text(secret.expose_secret())
                    .font(FONT_MONO_MEDIUM)
                    .size(TEXT_SECTION)
                    .color(t.accent_text),
            )
            .padding(12)
            .width(Length::Fill)
            .style(banner_style(t, SemanticTone::Accent)),
        );
    }

    let pass_panel = container(pass_col)
        .padding(16)
        .width(Length::FillPortion(5))
        .style(surface_panel_style(t));

    col = col.push(
        row![guidance, pass_panel]
            .spacing(SPACE_MD)
            .align_y(Alignment::Start),
    );

    // Bottom full-width card: Side-by-side Primary vs Backup comparison
    if let Some(primary) = app.selected_device() {
        let mut cmp_col = Column::new().spacing(SPACE_SM).push(section_heading(
            t,
            "Primary and backup capability comparison",
            Some("Verify that your backup YubiKey supports the same applications and capacity."),
        ));

        let mut picker = Row::new()
            .spacing(SPACE_XS)
            .align_y(Alignment::Center)
            .push(
                text("Compare against:")
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_secondary),
            );
        for dev in &app.devices {
            let active = app.backup_compare_serial.as_deref() == Some(dev.serial.as_str());
            picker = picker.push(
                button(
                    text(format!("{} (#{})", dev.model, dev.serial))
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_CAPTION),
                )
                .padding([6, 11])
                .style(tab_button_style(t, active))
                .on_press(Message::SelectBackupCompareDevice(dev.serial.clone())),
            );
        }
        cmp_col = cmp_col.push(picker);

        if let Some(backup) = app.backup_compare_device() {
            let cmp = compare_devices(primary, backup);
            for warn in cmp.parity_warnings {
                cmp_col = cmp_col.push(status_banner(
                    t,
                    SemanticTone::Warning,
                    "Parity gap",
                    &warn,
                    None,
                ));
            }
            for (i, crow) in cmp.rows.into_iter().enumerate() {
                if i > 0 {
                    cmp_col = cmp_col.push(divider(t));
                }
                cmp_col = cmp_col.push(
                    row![
                        column![
                            text(crow.dimension)
                                .font(FONT_UI_MEDIUM)
                                .size(TEXT_SUPPORTING)
                                .color(t.text_primary),
                            text(crow.note).size(TEXT_CAPTION).color(t.text_muted),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        mono_badge(t, format!("Primary: {}", crow.primary_value)),
                        mono_badge(t, format!("Backup: {}", crow.backup_value)),
                        status_tag(
                            t,
                            if crow.compatible { "Compatible" } else { "Gap" },
                            if crow.compatible {
                                SemanticTone::Success
                            } else {
                                SemanticTone::Warning
                            }
                        ),
                    ]
                    .spacing(SPACE_XS)
                    .align_y(Alignment::Center),
                );
            }
        }

        col = col.push(
            container(cmp_col)
                .padding(16)
                .width(Length::Fill)
                .style(surface_panel_style(t)),
        );
    }

    col.into()
}
