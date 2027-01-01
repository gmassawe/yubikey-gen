//! Modular Concept A (Vault Slate) UI shell: topbar with contextual tabs,
//! 7-item sidebar navigation, clipped scrollable viewport, and destructive confirmation gate.

pub mod components;
pub mod screens;
pub mod theme;

use crate::icons::{UiIcon, app_brand_icon, moon_icon, sun_icon, ui_icon};
use crate::state::{AppTab, Message, NavPage, ProfilesReportsTab, SecurityTab, YubiKeyGenApp};
use crate::ui::components::{divider, status_banner, status_dot, status_tag, with_tooltip};
use crate::ui::theme::{
    FONT_MONO, FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, ICON_BRAND, ICON_NAV, ICON_SM, MAX_FORM_WIDTH,
    SIDEBAR_WIDTH, SPACE_MD, SPACE_SM, SPACE_XS, SemanticTone, TEXT_BODY, TEXT_CAPTION,
    TEXT_SECTION, TEXT_SUBSECTION, TEXT_SUPPORTING, banner_style, canvas_style, checkbox_style,
    chrome_surface_style, destructive_button_style, icon_toggle_style, input_style, nav_item_style,
    pick_list_style, scrollable_style, secondary_button_style, tab_button_style,
};
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, pick_list, row, scrollable, text,
    text_input,
};
use iced::{Alignment, Element, Length};
use ykg_advisories::AdvisorySeverity;
use ykg_core::{ThemePreference, YubiKeyApp};
use ykg_provisioning::{PlannedActionKind, REQUIRED_RESET_PHRASE};

pub const GITHUB_REPO_URL: &str = "https://github.com/gmassawe/yubikey-gen";

impl YubiKeyGenApp {
    pub fn view(&self) -> Element<'_, Message> {
        let t = self.tokens();
        let topbar = self.view_topbar();
        let sidebar = self.view_sidebar();

        let screen = match self.page {
            NavPage::Overview => screens::overview::view(self),
            NavPage::GuidedSetup => screens::wizard::view(self),
            NavPage::Applications => screens::applications::view(self),
            NavPage::Security => screens::security::view(self),
            NavPage::BackupRecovery => screens::backup::view(self),
            NavPage::ProfilesReports => screens::profiles_reports::view(self),
            NavPage::Settings => screens::settings::view(self),
            NavPage::HelpAbout => screens::help::view(self),
        };

        let mut content_col = Column::new()
            .spacing(SPACE_SM)
            .padding([14, 20])
            .width(Length::Fill);

        if let Some((is_err, msg)) = &self.status_notice {
            let (tone, tag) = if *is_err {
                (SemanticTone::Error, "Error")
            } else {
                (SemanticTone::Info, "Notice")
            };
            content_col = content_col.push(status_banner(
                t,
                tone,
                tag,
                msg,
                Some(Message::DismissNotice),
            ));
        }

        if let Some(reset_plan) = &self.pending_reset_plan {
            content_col = content_col.push(self.view_destructive_reset_panel(reset_plan));
        }

        content_col = content_col.push(screen);

        let main_pane = container(
            scrollable(
                container(content_col)
                    .width(Length::Fill)
                    .align_x(Alignment::Start)
                    .style(canvas_style(t)),
            )
            .style(scrollable_style(t, false))
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .clip(true)
        .style(canvas_style(t));

        let body = row![sidebar, main_pane].height(Length::Fill);

        container(column![topbar, body].height(Length::Fill))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(canvas_style(t))
            .into()
    }

    fn view_topbar(&self) -> Element<'_, Message> {
        let t = self.tokens();

        let brand = row![
            app_brand_icon(t.is_dark, ICON_BRAND),
            text("YubiKey Gen")
                .font(FONT_UI_SEMIBOLD)
                .size(TEXT_SUBSECTION)
                .color(t.text_primary),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let device_control: Element<'_, Message> = if self.devices.len() > 1 {
            pick_list(
                self.device_choices(),
                self.selected_device_choice(),
                Message::SelectDeviceChoice,
            )
            .text_size(TEXT_SUPPORTING)
            .padding([6, 10])
            .style(pick_list_style(t))
            .into()
        } else if let Some(d) = self.selected_device() {
            row![
                status_dot(if d.source == ykg_core::DeviceSource::PhysicalHardware {
                    t.success
                } else {
                    t.info
                }),
                text(format!("{}", d.model))
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING)
                    .color(t.text_primary),
                text(format!("#{}", d.serial))
                    .font(FONT_MONO)
                    .size(TEXT_CAPTION)
                    .color(t.accent_text),
                text(format!("v{}", d.firmware))
                    .font(FONT_MONO)
                    .size(TEXT_CAPTION)
                    .color(t.text_muted),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .into()
        } else {
            status_tag(t, "No YubiKey connected", SemanticTone::Neutral)
        };

        let refresh_label = if self.manual_scan_in_flight {
            "Scanning..."
        } else {
            "Refresh"
        };
        let mut refresh_btn = button(
            row![
                ui_icon(UiIcon::Refresh, t.is_dark, false, ICON_SM),
                text(refresh_label)
                    .font(FONT_UI_MEDIUM)
                    .size(TEXT_SUPPORTING),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([6, 11])
        .style(secondary_button_style(t));
        if !self.manual_scan_in_flight {
            refresh_btn = refresh_btn.on_press(Message::RefreshDevices);
        }
        let refresh_control = with_tooltip(t, refresh_btn, "Refresh connected YubiKeys (Ctrl+R)");

        let center_tabs = self.view_topbar_tabs();

        let light_btn = with_tooltip(
            t,
            button(sun_icon(t.is_dark, ICON_SM))
                .padding([6, 8])
                .style(icon_toggle_style(t, self.theme == ThemePreference::Light))
                .on_press(Message::SetTheme(ThemePreference::Light)),
            "Light theme",
        );
        let dark_btn = with_tooltip(
            t,
            button(moon_icon(t.is_dark, ICON_SM))
                .padding([6, 8])
                .style(icon_toggle_style(t, self.theme == ThemePreference::Dark))
                .on_press(Message::SetTheme(ThemePreference::Dark)),
            "Dark theme",
        );
        let sys_btn = with_tooltip(
            t,
            button(text("Auto").font(FONT_UI_MEDIUM).size(TEXT_CAPTION))
                .padding([6, 9])
                .style(icon_toggle_style(t, self.theme == ThemePreference::System))
                .on_press(Message::SetTheme(ThemePreference::System)),
            "Follow operating system theme",
        );

        let theme_controls = row![light_btn, dark_btn, sys_btn]
            .spacing(2)
            .align_y(Alignment::Center);

        container(
            row![
                brand,
                Space::new().width(14),
                device_control,
                refresh_control,
                Space::new().width(Length::Fill),
                center_tabs,
                Space::new().width(Length::Fill),
                theme_controls,
            ]
            .spacing(SPACE_SM)
            .align_y(Alignment::Center),
        )
        .padding([10, 18])
        .width(Length::Fill)
        .clip(true)
        .style(chrome_surface_style(t))
        .into()
    }

    fn view_topbar_tabs(&self) -> Element<'_, Message> {
        let t = self.tokens();
        match self.page {
            NavPage::Applications => {
                let items = [
                    ("OpenPGP", AppTab::OpenPgp),
                    ("PIV", AppTab::Piv),
                    ("FIDO2 & SSH", AppTab::Fido),
                    ("OATH & OTP", AppTab::OathOtp),
                    ("All Keys", AppTab::AllKeys),
                ];
                let mut r = Row::new().spacing(4).align_y(Alignment::Center);
                for (label, tab) in items {
                    let active = self.app_tab == tab;
                    r = r.push(
                        button(
                            text(label)
                                .font(if active {
                                    FONT_UI_SEMIBOLD
                                } else {
                                    FONT_UI_MEDIUM
                                })
                                .size(TEXT_SUPPORTING),
                        )
                        .padding([6, 12])
                        .style(tab_button_style(t, active))
                        .on_press(Message::SelectAppTab(tab)),
                    );
                }
                r.into()
            }
            NavPage::Security => {
                let items = [
                    ("Advisories", SecurityTab::Advisories),
                    ("Policies", SecurityTab::Policies),
                    ("Post-Quantum", SecurityTab::PqcReadiness),
                ];
                let mut r = Row::new().spacing(4).align_y(Alignment::Center);
                for (label, tab) in items {
                    let active = self.security_tab == tab;
                    r = r.push(
                        button(
                            text(label)
                                .font(if active {
                                    FONT_UI_SEMIBOLD
                                } else {
                                    FONT_UI_MEDIUM
                                })
                                .size(TEXT_SUPPORTING),
                        )
                        .padding([6, 12])
                        .style(tab_button_style(t, active))
                        .on_press(Message::SelectSecurityTab(tab)),
                    );
                }
                r.into()
            }
            NavPage::ProfilesReports => {
                let items = [
                    ("Profiles", ProfilesReportsTab::Profiles),
                    ("Reports & Log", ProfilesReportsTab::ReportsLog),
                ];
                let mut r = Row::new().spacing(4).align_y(Alignment::Center);
                for (label, tab) in items {
                    let active = self.profiles_reports_tab == tab;
                    r = r.push(
                        button(
                            text(label)
                                .font(if active {
                                    FONT_UI_SEMIBOLD
                                } else {
                                    FONT_UI_MEDIUM
                                })
                                .size(TEXT_SUPPORTING),
                        )
                        .padding([6, 12])
                        .style(tab_button_style(t, active))
                        .on_press(Message::SelectProfilesReportsTab(tab)),
                    );
                }
                r.into()
            }
            _ => Space::new().width(0).into(),
        }
    }

    fn view_sidebar(&self) -> Element<'_, Message> {
        let t = self.tokens();
        let warn_advisories = self
            .matched_advisories
            .iter()
            .filter(|a| a.severity >= AdvisorySeverity::Moderate)
            .count();

        let security_badge = if warn_advisories > 0 {
            Some((warn_advisories.to_string(), SemanticTone::Warning))
        } else {
            None
        };

        let nav = Column::new()
            .spacing(4)
            .padding([16, 12])
            .push(self.nav_btn(UiIcon::Overview, "Overview", NavPage::Overview, None))
            .push(self.nav_btn(UiIcon::Wizard, "Guided Setup", NavPage::GuidedSetup, None))
            .push(self.nav_btn(
                UiIcon::Applications,
                "Applications",
                NavPage::Applications,
                None,
            ))
            .push(self.nav_btn(
                UiIcon::Security,
                "Security",
                NavPage::Security,
                security_badge,
            ))
            .push(self.nav_btn(
                UiIcon::Backup,
                "Backup & Recovery",
                NavPage::BackupRecovery,
                None,
            ))
            .push(self.nav_btn(
                UiIcon::ProfilesReports,
                "Profiles & Reports",
                NavPage::ProfilesReports,
                None,
            ))
            .push(Space::new().height(SPACE_SM))
            .push(divider(t))
            .push(Space::new().height(SPACE_XS))
            .push(self.nav_btn(UiIcon::Settings, "Settings", NavPage::Settings, None))
            .push(self.nav_btn(UiIcon::HelpAbout, "Help & About", NavPage::HelpAbout, None));

        let (footer_dot, footer_label) = if self.ephemeral_mode {
            (t.info, "Ephemeral (no disk writes)")
        } else {
            (t.success, "Local processing only")
        };
        let footer_col = Column::new().spacing(10).push(
            row![
                status_dot(footer_dot),
                text(footer_label).size(TEXT_CAPTION).color(t.text_muted),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );

        let footer = container(footer_col).padding([12, 14]).width(Length::Fill);

        container(
            column![
                scrollable(nav)
                    .style(scrollable_style(t, true))
                    .height(Length::Fill),
                divider(t),
                footer,
            ]
            .height(Length::Fill),
        )
        .width(Length::Fixed(SIDEBAR_WIDTH))
        .height(Length::Fill)
        .clip(true)
        .style(chrome_surface_style(t))
        .into()
    }

    fn nav_btn<'a>(
        &self,
        icon: UiIcon,
        label: &str,
        target: NavPage,
        badge: Option<(String, SemanticTone)>,
    ) -> Element<'a, Message> {
        let t = self.tokens();
        let active = self.page == target;
        let mut r = row![
            ui_icon(icon, t.is_dark, active, ICON_NAV),
            text(label.to_string())
                .font(if active {
                    FONT_UI_SEMIBOLD
                } else {
                    FONT_UI_MEDIUM
                })
                .size(TEXT_BODY)
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        if let Some((count, tone)) = badge {
            r = r.push(status_tag(t, count, tone));
        }

        button(r)
            .padding([9, 12])
            .width(Length::Fill)
            .style(nav_item_style(t, active))
            .on_press(Message::Navigate(target))
            .into()
    }

    fn view_destructive_reset_panel<'a>(
        &'a self,
        plan: &'a ykg_provisioning::ProvisioningPlan,
    ) -> Element<'a, Message> {
        let t = self.tokens();
        let expected_phrase = format!("{REQUIRED_RESET_PHRASE} {}", plan.target_serial);
        let is_fido_reset = plan.steps.iter().any(|s| {
            matches!(
                s.action,
                PlannedActionKind::ResetApplication {
                    app: YubiKeyApp::Fido2
                }
            )
        });
        let step_desc = plan
            .steps
            .first()
            .map(|s| {
                if is_fido_reset {
                    format!(
                        "{}\n{}\nHardware requirement: FIDO2 reset only works within 5 seconds of plugging in the YubiKey and requires touching the key when it blinks. Unplug and re-insert this YubiKey right before clicking Erase application data.",
                        s.current_state_summary, s.consequences
                    )
                } else {
                    format!("{}\n{}", s.current_state_summary, s.consequences)
                }
            })
            .unwrap_or_default();

        container(
            column![
                row![
                    status_tag(t, "Irreversible action", SemanticTone::Error),
                    text(&plan.profile_name)
                        .font(FONT_UI_SEMIBOLD)
                        .size(TEXT_SECTION)
                        .color(t.text_primary),
                ]
                .spacing(SPACE_SM)
                .align_y(Alignment::Center),
                text(step_desc).size(TEXT_BODY).color(t.text_secondary),
                checkbox(self.reset_acknowledged)
                    .label("I understand this reset permanently erases keys and cannot be undone.")
                    .text_size(TEXT_BODY)
                    .style(checkbox_style(t))
                    .on_toggle(Message::ToggleResetAcknowledge),
                column![
                    text(format!("Type exact confirmation phrase: {expected_phrase}"))
                        .font(FONT_UI_MEDIUM)
                        .size(TEXT_SUPPORTING)
                        .color(t.text_primary),
                    text_input(&expected_phrase, &self.reset_typed_phrase)
                        .size(TEXT_BODY)
                        .padding([9, 12])
                        .style(input_style(t, false))
                        .on_input(Message::SetResetTypedPhrase),
                ]
                .spacing(6)
                .max_width(MAX_FORM_WIDTH),
                row![
                    button(text("Cancel (Esc)").font(FONT_UI_MEDIUM).size(TEXT_BODY))
                        .padding([9, 16])
                        .style(secondary_button_style(t))
                        .on_press(Message::CancelResetPlan),
                    button(
                        text("Erase application data")
                            .font(FONT_UI_SEMIBOLD)
                            .size(TEXT_BODY)
                    )
                    .padding([9, 16])
                    .style(destructive_button_style(t))
                    .on_press(Message::ExecuteResetPlan),
                ]
                .spacing(SPACE_SM),
            ]
            .spacing(SPACE_MD),
        )
        .padding(20)
        .width(Length::Fill)
        .style(banner_style(t, SemanticTone::Error))
        .into()
    }
}
