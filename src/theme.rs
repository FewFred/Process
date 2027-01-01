//! Thème « warm monochrome » : fond os chaud, bordures #EAEAEA, accents pastels.
//! Seuls hex de l'application : ici, dans la définition du thème.

use std::rc::Rc;

use gpui_kit::component::{Theme, ThemeConfig, ThemeConfigColors, ThemeMode};
use gpui_kit::{App, SharedString};

fn s(v: &str) -> Option<SharedString> {
    Some(SharedString::from(v))
}

fn light() -> ThemeConfig {
    let mut colors = ThemeConfigColors::default();
    colors.background = s("#F7F6F3");
    colors.foreground = s("#111111");
    colors.group_box = s("#FFFFFF");
    colors.primary = s("#111111");
    colors.primary_foreground = s("#FFFFFF");
    colors.secondary = s("#EFEDE8");
    colors.secondary_foreground = s("#111111");
    colors.muted = s("#F9F9F8");
    colors.muted_foreground = s("#787774");
    colors.accent = s("#F1EFEA");
    colors.accent_foreground = s("#111111");
    colors.border = s("#EAEAEA");
    colors.input = s("#FFFFFF");
    colors.button = s("#F7F6F3");
    colors.button_foreground = s("#111111");
    colors.button_hover = s("#EFEDE8");
    colors.button_active = s("#E7E3DA");
    colors.button_primary = s("#111111");
    colors.button_primary_foreground = s("#FFFFFF");
    colors.button_primary_hover = s("#333333");
    colors.button_primary_active = s("#333333");
    colors.danger = s("#9F2F2D");
    colors.danger_foreground = s("#FFFFFF");
    colors.danger_hover = s("#B53A37");
    colors.danger_active = s("#B53A37");
    colors.success = s("#346538");
    colors.success_foreground = s("#FFFFFF");
    colors.warning = s("#956400");
    colors.warning_foreground = s("#FFFFFF");
    colors.info = s("#1F6C9F");
    colors.info_foreground = s("#FFFFFF");
    colors.link = s("#1F6C9F");

    let mut cfg = ThemeConfig::default();
    cfg.name = "Process Inspector Light".into();
    cfg.mode = ThemeMode::Light;
    cfg.is_default = true;
    cfg.radius = Some(8);
    cfg.radius_lg = Some(8);
    cfg.shadow = Some(false);
    cfg.colors = colors;
    cfg
}

fn dark() -> ThemeConfig {
    let mut colors = ThemeConfigColors::default();
    colors.background = s("#1A1A18");
    colors.foreground = s("#F7F6F3");
    colors.group_box = s("#22221F");
    colors.primary = s("#F7F6F3");
    colors.primary_foreground = s("#111111");
    colors.secondary = s("#2A2A26");
    colors.secondary_foreground = s("#F7F6F3");
    colors.muted = s("#2A2A26");
    colors.muted_foreground = s("#A8A39B");
    colors.accent = s("#2A2A26");
    colors.accent_foreground = s("#F7F6F3");
    colors.border = s("#2E2E2A");
    colors.input = s("#22221F");
    colors.button = s("#22221F");
    colors.button_foreground = s("#F7F6F3");
    colors.button_hover = s("#2E2E2A");
    colors.button_active = s("#38382F");
    colors.button_primary = s("#F7F6F3");
    colors.button_primary_foreground = s("#111111");
    colors.button_primary_hover = s("#FFFFFF");
    colors.button_primary_active = s("#FFFFFF");
    colors.danger = s("#D97B76");
    colors.danger_foreground = s("#111111");
    colors.danger_hover = s("#E58A87");
    colors.danger_active = s("#E58A87");
    colors.success = s("#8FBC8A");
    colors.success_foreground = s("#111111");
    colors.warning = s("#D9B36A");
    colors.warning_foreground = s("#111111");
    colors.info = s("#7FB6D9");
    colors.info_foreground = s("#111111");
    colors.link = s("#7FB6D9");

    let mut cfg = ThemeConfig::default();
    cfg.name = "Process Inspector Dark".into();
    cfg.mode = ThemeMode::Dark;
    cfg.radius = Some(8);
    cfg.radius_lg = Some(8);
    cfg.shadow = Some(false);
    cfg.colors = colors;
    cfg
}

pub fn install(cx: &mut App) {
    Theme::update(cx, |theme| {
        theme.light_theme = Rc::new(light());
        theme.dark_theme = Rc::new(dark());
    });
    Theme::change(ThemeMode::Light, None, cx);
}
