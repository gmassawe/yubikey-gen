use iced::widget::image;
use iced::{ContentFit, Element, Length};
use std::sync::LazyLock;

use crate::state::Message;

/// Raw 64x64 RGBA window taskbar/dock icon bytes.
pub const WINDOW_ICON_RGBA_64: &[u8] =
    include_bytes!("../../../assets/icons/app/window-icon-64.rgba");

fn cached_handle(bytes: &'static [u8]) -> image::Handle {
    image::Handle::from_bytes(bytes)
}

static APP_ICON_DARK_64: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/app/yubikey-gen-64.png"
    ))
});
static APP_ICON_LIGHT_64: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/app/yubikey-gen-light-64.png"
    ))
});
static APP_ICON_DARK_256: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/app/yubikey-gen-256.png"
    ))
});
static APP_ICON_LIGHT_256: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/app/yubikey-gen-light-256.png"
    ))
});

static SUN_ACTIVE_LIGHT: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/ui/sun_active_light.png"
    ))
});
static SUN_INACTIVE_DARK: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/ui/sun_inactive_dark.png"
    ))
});
static MOON_ACTIVE_DARK: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/ui/moon_active_dark.png"
    ))
});
static MOON_INACTIVE_LIGHT: LazyLock<image::Handle> = LazyLock::new(|| {
    cached_handle(include_bytes!(
        "../../../assets/icons/ui/moon_inactive_light.png"
    ))
});

struct IconHandleSet {
    dark: LazyLock<image::Handle>,
    light: LazyLock<image::Handle>,
    active_dark: LazyLock<image::Handle>,
    active_light: LazyLock<image::Handle>,
}

impl IconHandleSet {
    fn pick(&self, is_dark: bool, active: bool) -> image::Handle {
        match (is_dark, active) {
            (true, true) => (*self.active_dark).clone(),
            (false, true) => (*self.active_light).clone(),
            (true, false) => (*self.dark).clone(),
            (false, false) => (*self.light).clone(),
        }
    }
}

macro_rules! icon_handle_set {
    ($name:ident, $file:literal) => {
        static $name: IconHandleSet = IconHandleSet {
            dark: LazyLock::new(|| {
                cached_handle(include_bytes!(concat!(
                    "../../../assets/icons/ui/",
                    $file,
                    "_dark.png"
                )))
            }),
            light: LazyLock::new(|| {
                cached_handle(include_bytes!(concat!(
                    "../../../assets/icons/ui/",
                    $file,
                    "_light.png"
                )))
            }),
            active_dark: LazyLock::new(|| {
                cached_handle(include_bytes!(concat!(
                    "../../../assets/icons/ui/",
                    $file,
                    "_active_dark.png"
                )))
            }),
            active_light: LazyLock::new(|| {
                cached_handle(include_bytes!(concat!(
                    "../../../assets/icons/ui/",
                    $file,
                    "_active_light.png"
                )))
            }),
        };
    };
}

icon_handle_set!(REFRESH_ICON, "refresh");
icon_handle_set!(OVERVIEW_ICON, "overview");
icon_handle_set!(WIZARD_ICON, "wizard");
icon_handle_set!(KEY_ICON, "key");
icon_handle_set!(LAYERS_ICON, "layers");
icon_handle_set!(BACKUP_ICON, "backup");
icon_handle_set!(ALERT_ICON, "alert");
icon_handle_set!(SETTINGS_ICON, "settings");
icon_handle_set!(INFO_ICON, "info");

#[derive(Debug, Clone, Copy)]
pub enum UiIcon {
    Refresh,
    Overview,
    Wizard,
    Applications,
    Security,
    Backup,
    ProfilesReports,
    Settings,
    HelpAbout,
}

impl UiIcon {
    fn handle(self, is_dark: bool, active: bool) -> image::Handle {
        let set = match self {
            Self::Refresh => &REFRESH_ICON,
            Self::Overview => &OVERVIEW_ICON,
            Self::Wizard => &WIZARD_ICON,
            Self::Applications => &KEY_ICON,
            Self::Security => &ALERT_ICON,
            Self::Backup => &BACKUP_ICON,
            Self::ProfilesReports => &LAYERS_ICON,
            Self::Settings => &SETTINGS_ICON,
            Self::HelpAbout => &INFO_ICON,
        };
        set.pick(is_dark, active)
    }
}

/// Renders a crisp 2x UI icon at `size` logical pixels using cached GPU handles.
pub fn ui_icon<'a>(icon: UiIcon, is_dark: bool, active: bool, size: f32) -> Element<'a, Message> {
    image(icon.handle(is_dark, active))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .content_fit(ContentFit::Contain)
        .into()
}

pub fn sun_icon<'a>(is_dark: bool, size: f32) -> Element<'a, Message> {
    let handle = if is_dark {
        (*SUN_INACTIVE_DARK).clone()
    } else {
        (*SUN_ACTIVE_LIGHT).clone()
    };
    image(handle)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .content_fit(ContentFit::Contain)
        .into()
}

pub fn moon_icon<'a>(is_dark: bool, size: f32) -> Element<'a, Message> {
    let handle = if is_dark {
        (*MOON_ACTIVE_DARK).clone()
    } else {
        (*MOON_INACTIVE_LIGHT).clone()
    };
    image(handle)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .content_fit(ContentFit::Contain)
        .into()
}

pub fn app_brand_icon<'a>(is_dark: bool, size: f32) -> Element<'a, Message> {
    let handle = if size > 48.0 {
        if is_dark {
            (*APP_ICON_DARK_256).clone()
        } else {
            (*APP_ICON_LIGHT_256).clone()
        }
    } else if is_dark {
        (*APP_ICON_DARK_64).clone()
    } else {
        (*APP_ICON_LIGHT_64).clone()
    };
    image(handle)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .content_fit(ContentFit::Contain)
        .into()
}
