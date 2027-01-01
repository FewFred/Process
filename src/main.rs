#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod app;
mod collect;
mod control;
mod detail;
mod dns;
mod export;
mod model;
mod ports;
mod report;
mod settings;
mod sha256;
mod signature;
mod theme;
mod update;

#[cfg(windows)]
fn main() {
    use gpui_kit::{AppContext as _, TaskExt as _, TitlebarOptions, WindowOptions};

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            theme::install(cx);
            let settings = settings::load();
            // Clamp the restored origin so a removed monitor cannot
            // restore the window off-screen.
            let window_bounds = if settings.window_w >= 800 && settings.window_h >= 500 {
                Some(gpui_kit::WindowBounds::Windowed(gpui_kit::Bounds {
                    origin: gpui_kit::Point::new(
                        gpui_kit::px(settings.window_x.clamp(-2000, 2000) as f32),
                        gpui_kit::px(settings.window_y.clamp(-2000, 2000) as f32),
                    ),
                    size: gpui_kit::Size::new(
                        gpui_kit::px(settings.window_w as f32),
                        gpui_kit::px(settings.window_h as f32),
                    ),
                }))
            } else {
                None
            };
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds,
                    titlebar: Some(TitlebarOptions {
                        title: Some("Inspecteur de processus".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| app::AppView::new(window, cx)),
            )
            .detach_and_log_err(cx);
        });
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Cette application cible Windows uniquement.");
}
