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

#[cfg(windows)]
fn main() {
    use gpui_kit::{AppContext as _, TaskExt as _, TitlebarOptions, WindowOptions};

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            theme::install(cx);
            gpui_kit::open_window(
                WindowOptions {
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
