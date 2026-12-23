//! Reusable Iced 0.14 desktop UI components adhering to Concept A (Vault Slate).

use crate::state::Message;
use crate::ui::theme::{
    FONT_MONO, FONT_MONO_MEDIUM, FONT_UI_BOLD, FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, MAX_FORM_WIDTH,
    MAX_PROSE_WIDTH, SPACE_MD, SPACE_SM, SPACE_XS, SPACE_XXS, SemanticTone, TEXT_BODY,
    TEXT_CAPTION, TEXT_SECTION, TEXT_SUPPORTING, TEXT_TITLE, ThemeTokens, banner_style,
    code_panel_style, divider_style, dot_style, input_style, inset_panel_style, progress_style,
    secondary_button_style, surface_panel_style, tag_style, text_button_style, tooltip_style,
};
use iced::widget::{
    Column, Space, button, column, container, progress_bar, row, rule, text, text_input, tooltip,
};
use iced::{Alignment, Element, Length};
use ykg_advisories::AdvisorySeverity;
use ykg_core::{SlotKeyMetadata, TouchPolicy};

/// Crisp 1px horizontal hairline divider separating grouped rows or sections.
pub fn divider<'a>(t: ThemeTokens) -> Element<'a, Message> {
    rule::horizontal(1).style(divider_style(t)).into()
}

/// Consistent page title + concise supporting subtitle + optional right-aligned primary action.
pub fn page_header<'a>(
    t: ThemeTokens,
    title: impl Into<String>,
    subtitle: impl Into<String>,
    action: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let left = column![
        text(title.into())
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_TITLE)
            .color(t.text_primary),
        text(subtitle.into())
            .size(TEXT_SUPPORTING)
            .color(t.text_muted),
    ]
    .spacing(SPACE_XXS)
    .width(Length::Fill);

    let mut header = row![left].spacing(SPACE_MD).align_y(Alignment::Center);
    if let Some(btn) = action {
        header = header.push(btn);
    }
    header.into()
}

/// Section heading without unnecessary decorative containers.
pub fn section_heading<'a>(
    t: ThemeTokens,
    title: impl Into<String>,
    subtitle: Option<&str>,
) -> Element<'a, Message> {
    let mut col = Column::new().spacing(SPACE_XXS).push(
        text(title.into())
            .font(FONT_UI_SEMIBOLD)
            .size(TEXT_SECTION)
            .color(t.text_primary),
    );
    if let Some(sub) = subtitle {
        col = col.push(
            text(sub.to_string())
                .size(TEXT_SUPPORTING)
                .color(t.text_muted),
        );
    }
    col.into()
}

/// Compact 4px-radius status tag pairing a semantic indicator dot with clear text (never color alone).
pub fn status_tag<'a>(
    t: ThemeTokens,
    label: impl Into<String>,
    tone: SemanticTone,
) -> Element<'a, Message> {
    container(
        row![
            status_dot(tone.indicator(t)),
            text(label.into())
                .font(FONT_UI_MEDIUM)
                .size(TEXT_CAPTION)
                .color(tone.fg(t)),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([4, 9])
    .style(tag_style(t, tone))
    .into()
}

/// Small 7px indicator dot.
pub fn status_dot<'a>(color: iced::Color) -> Element<'a, Message> {
    container(Space::new().width(7).height(7))
        .style(dot_style(color))
        .into()
}

/// Monospace metadata chip for technical identifiers (serials, firmware, algorithms).
pub fn mono_badge<'a>(t: ThemeTokens, label: impl Into<String>) -> Element<'a, Message> {
    container(
        text(label.into())
            .font(FONT_MONO_MEDIUM)
            .size(TEXT_CAPTION)
            .color(t.text_secondary),
    )
    .padding([4, 8])
    .style(inset_panel_style(t))
    .into()
}

/// Attaches a readable desktop tooltip to any interactive control.
pub fn with_tooltip<'a>(
    t: ThemeTokens,
    content: impl Into<Element<'a, Message>>,
    tip: impl Into<String>,
) -> Element<'a, Message> {
    tooltip(
        content,
        container(
            text(tip.into())
                .font(FONT_UI_MEDIUM)
                .size(TEXT_CAPTION)
                .color(t.text_primary),
        )
        .padding([5, 9])
        .style(tooltip_style(t)),
        tooltip::Position::Bottom,
    )
    .gap(6)
    .into()
}

/// Wraps a form input with a persistent visible label, optional helper text, and inline error.
pub fn form_field<'a>(
    t: ThemeTokens,
    label: impl Into<String>,
    helper: Option<&str>,
    error: Option<&str>,
    input: Element<'a, Message>,
) -> Element<'a, Message> {
    let mut col = Column::new().spacing(6).push(
        text(label.into())
            .font(FONT_UI_MEDIUM)
            .size(TEXT_SUPPORTING)
            .color(t.text_primary),
    );
    col = col.push(input);
    if let Some(err) = error {
        col = col.push(
            text(err.to_string())
                .font(FONT_UI_MEDIUM)
                .size(TEXT_CAPTION)
                .color(t.error),
        );
    } else if let Some(help) = helper {
        col = col.push(
            text(help.to_string())
                .size(TEXT_CAPTION)
                .color(t.text_muted),
        );
    }
    col.max_width(MAX_FORM_WIDTH).into()
}

/// Password / PIN input field with persistent visible label and Show/Hide visibility toggle.
#[allow(clippy::too_many_arguments)]
pub fn password_field<'a>(
    t: ThemeTokens,
    label: impl Into<String>,
    helper: Option<&str>,
    error: Option<&str>,
    placeholder: &str,
    value: &str,
    revealed: bool,
    on_input: impl Fn(String) -> Message + 'a,
    on_toggle_reveal: Message,
) -> Element<'a, Message> {
    let has_err = error.is_some();
    let input_row = row![
        text_input(placeholder, value)
            .secure(!revealed)
            .size(TEXT_BODY)
            .padding([9, 12])
            .style(input_style(t, has_err))
            .on_input(on_input)
            .width(Length::Fill),
        button(
            text(if revealed { "Hide" } else { "Show" })
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
        )
        .padding([9, 12])
        .style(secondary_button_style(t))
        .on_press(on_toggle_reveal),
    ]
    .spacing(SPACE_XS)
    .align_y(Alignment::Center);

    form_field(t, label, helper, error, input_row.into())
}

/// GNOME/macOS-style settings row: title + description on left, interactive control on right.
pub fn settings_row<'a>(
    t: ThemeTokens,
    title: impl Into<String>,
    description: impl Into<String>,
    control: Element<'a, Message>,
) -> Element<'a, Message> {
    row![
        column![
            text(title.into())
                .font(FONT_UI_MEDIUM)
                .size(TEXT_BODY)
                .color(t.text_primary),
            text(description.into())
                .size(TEXT_SUPPORTING)
                .color(t.text_muted),
        ]
        .spacing(2)
        .width(Length::Fill),
        control,
    ]
    .spacing(SPACE_MD)
    .align_y(Alignment::Center)
    .into()
}

/// Clean key-value row with monospace technical value and one-click Copy button.
pub fn copyable_value_row<'a>(
    t: ThemeTokens,
    label: impl Into<String>,
    value: impl Into<String>,
    copy_notice_label: impl Into<String>,
) -> Element<'a, Message> {
    let val_str = value.into();
    let copy_str = val_str.clone();
    let notice = copy_notice_label.into();
    row![
        text(label.into())
            .font(FONT_UI_MEDIUM)
            .size(TEXT_SUPPORTING)
            .color(t.text_secondary)
            .width(Length::Fixed(160.0)),
        text(val_str)
            .font(FONT_MONO)
            .size(TEXT_CAPTION)
            .color(t.text_primary)
            .width(Length::Fill),
        button(text("Copy").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
            .padding([5, 10])
            .style(text_button_style(t))
            .on_press(Message::CopyToClipboard {
                label: notice,
                content: copy_str,
            }),
    ]
    .spacing(SPACE_SM)
    .align_y(Alignment::Center)
    .into()
}

/// Clean command or code block with explicit Copy button (never forces manual retyping).
pub fn copyable_code_block<'a>(
    t: ThemeTokens,
    title: impl Into<String>,
    code: impl Into<String>,
    note: Option<&str>,
) -> Element<'a, Message> {
    let title_str = title.into();
    let code_str = code.into();
    let copy_payload = code_str.clone();
    let copy_label = title_str.clone();

    let mut col = Column::new().spacing(SPACE_XS).push(
        row![
            text(title_str)
                .font(FONT_UI_MEDIUM)
                .size(TEXT_SUPPORTING)
                .color(t.text_primary)
                .width(Length::Fill),
            button(text("Copy command").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                .padding([4, 10])
                .style(secondary_button_style(t))
                .on_press(Message::CopyToClipboard {
                    label: copy_label,
                    content: copy_payload,
                }),
        ]
        .spacing(SPACE_SM)
        .align_y(Alignment::Center),
    );

    col = col.push(
        container(
            text(code_str)
                .font(FONT_MONO)
                .size(TEXT_CAPTION)
                .color(t.accent_text),
        )
        .padding([10, 12])
        .width(Length::Fill)
        .style(code_panel_style(t)),
    );

    if let Some(n) = note {
        col = col.push(text(n.to_string()).size(TEXT_CAPTION).color(t.text_muted));
    }

    col.into()
}

/// Progressive disclosure button for revealing technical or expert-level details on demand.
pub fn disclosure_toggle<'a>(
    t: ThemeTokens,
    label_closed: &str,
    label_open: &str,
    expanded: bool,
    on_toggle: Message,
) -> Element<'a, Message> {
    let label = if expanded {
        format!("- {label_open}")
    } else {
        format!("+ {label_closed}")
    };
    button(text(label).font(FONT_UI_MEDIUM).size(TEXT_SUPPORTING))
        .padding([6, 10])
        .style(text_button_style(t))
        .on_press(on_toggle)
        .into()
}

/// Flat hairline slot row (replaces nested elevated cards inside cards).
pub fn slot_list_row<'a>(
    t: ThemeTokens,
    slot: &'a SlotKeyMetadata,
    trailing: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let alg_label = slot
        .algorithm
        .map(|a| a.to_string())
        .unwrap_or_else(|| "Empty".into());
    let alg_tone = if slot.occupied {
        SemanticTone::Success
    } else {
        SemanticTone::Neutral
    };
    let touch_tone = match slot.touch_policy {
        TouchPolicy::On | TouchPolicy::Fixed | TouchPolicy::Cached | TouchPolicy::CachedFixed => {
            SemanticTone::Accent
        }
        TouchPolicy::Off => SemanticTone::Warning,
        TouchPolicy::NotSupported => SemanticTone::Neutral,
    };

    let meta = format!(
        "{}  |  {}",
        slot.origin,
        slot.expires_at
            .map(|d| format!("Expires {}", ykg_core::format_utc_date(d)))
            .unwrap_or_else(|| "No expiration date".into())
    );

    let mut r = row![
        mono_badge(t, format!("{} {}", slot.app, slot.slot_id)),
        column![
            text(&slot.label)
                .font(FONT_UI_MEDIUM)
                .size(TEXT_BODY)
                .color(t.text_primary),
            text(meta).size(TEXT_CAPTION).color(t.text_muted),
        ]
        .spacing(2)
        .width(Length::Fill),
        status_tag(t, alg_label, alg_tone),
        status_tag(t, format!("Touch: {}", slot.touch_policy), touch_tone),
    ]
    .spacing(SPACE_SM)
    .align_y(Alignment::Center);

    if let Some(act) = trailing {
        r = r.push(act);
    }

    container(r).padding([10, 0]).width(Length::Fill).into()
}

/// Calm, actionable empty state without decorative filler.
pub fn empty_state<'a>(
    t: ThemeTokens,
    title: impl Into<String>,
    description: impl Into<String>,
    actions: Element<'a, Message>,
) -> Element<'a, Message> {
    container(
        column![
            text(title.into())
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SECTION)
                .color(t.text_primary),
            text(description.into())
                .size(TEXT_BODY)
                .color(t.text_secondary),
            Space::new().height(SPACE_XXS),
            actions,
        ]
        .spacing(SPACE_SM)
        .max_width(MAX_PROSE_WIDTH),
    )
    .padding(24)
    .width(Length::Fill)
    .style(surface_panel_style(t))
    .into()
}

/// Structured status / error banner with calm sentence-case tag and dismiss control.
pub fn status_banner<'a>(
    t: ThemeTokens,
    tone: SemanticTone,
    tag_label: &str,
    message: &str,
    dismiss_msg: Option<Message>,
) -> Element<'a, Message> {
    let mut r = row![
        status_tag(t, tag_label, tone),
        text(message.to_string())
            .size(TEXT_BODY)
            .color(t.text_primary)
            .width(Length::Fill),
    ]
    .spacing(SPACE_SM)
    .align_y(Alignment::Center);

    if let Some(msg) = dismiss_msg {
        r = r.push(
            button(text("Dismiss").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                .padding([5, 10])
                .style(secondary_button_style(t))
                .on_press(msg),
        );
    }

    container(r)
        .padding([12, 16])
        .width(Length::Fill)
        .style(banner_style(t, tone))
        .into()
}

/// Guided Setup step indicator with clear titles and determinate progress bar.
pub fn wizard_stepper<'a>(t: ThemeTokens, step: u8, total: u8) -> Element<'a, Message> {
    let titles = [
        "1. Device",
        "2. Profile",
        "3. Key & Identity",
        "4. Credentials",
        "5. Review",
        "6. Complete",
    ];
    let mut steps_row = row![].spacing(SPACE_XS).align_y(Alignment::Center);
    for (idx, title) in titles.iter().enumerate() {
        let num = (idx + 1) as u8;
        let tone = if num < step {
            SemanticTone::Success
        } else if num == step {
            SemanticTone::Accent
        } else {
            SemanticTone::Neutral
        };
        steps_row = steps_row.push(status_tag(t, *title, tone));
    }

    column![
        row![
            text(format!("Step {step} of {total}"))
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SUPPORTING)
                .color(t.accent_text),
            Space::new().width(Length::Fill),
            steps_row,
        ]
        .align_y(Alignment::Center),
        progress_bar(0.0..=f32::from(total), f32::from(step))
            .girth(4.0)
            .style(progress_style(t)),
    ]
    .spacing(SPACE_SM)
    .into()
}

pub fn severity_tone(sev: AdvisorySeverity) -> SemanticTone {
    match sev {
        AdvisorySeverity::Critical | AdvisorySeverity::High => SemanticTone::Error,
        AdvisorySeverity::Moderate => SemanticTone::Warning,
        AdvisorySeverity::Low | AdvisorySeverity::Info => SemanticTone::Info,
    }
}

/// Plain-language retry formatter for OpenPGP (eliminates raw Rust `Some(3)` output).
pub fn format_openpgp_retries(user: u8, reset: Option<u8>, admin: Option<u8>) -> String {
    let reset_str = reset.map_or_else(|| "Unavailable".into(), |v| v.to_string());
    let admin_str = admin.map_or_else(|| "Unavailable".into(), |v| v.to_string());
    format!("User PIN: {user}  |  Reset code: {reset_str}  |  Admin PIN: {admin_str}")
}

/// Plain-language retry formatter for PIV (eliminates raw Rust `Some(3)` output).
pub fn format_piv_retries(pin: u8, puk: Option<u8>) -> String {
    let puk_str = puk.map_or_else(|| "Unavailable".into(), |v| v.to_string());
    format!("PIN retries: {pin}  |  PUK retries: {puk_str}")
}

/// Bold metric value helper used sparingly for clear counts.
pub fn metric_value<'a>(
    t: ThemeTokens,
    val: impl Into<String>,
    tone: SemanticTone,
) -> Element<'a, Message> {
    text(val.into())
        .font(FONT_UI_BOLD)
        .size(TEXT_SECTION)
        .color(tone.fg(t))
        .into()
}
