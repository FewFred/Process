use std::fs;
use std::path::PathBuf;

use crate::app::SortKey;

#[derive(Default)]
pub struct Settings {
    pub dark: bool,
    pub sort: Option<SortKey>,
    pub only_network: bool,
}

fn path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|p| p.join("settings.txt"))
}

pub fn load() -> Settings {
    let mut settings = Settings::default();
    let Some(p) = path() else { return settings };
    let Ok(text) = fs::read_to_string(p) else {
        return settings;
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "dark" => settings.dark = value.trim() == "true",
            "only_network" => settings.only_network = value.trim() == "true",
            "sort" => settings.sort = SortKey::parse(value.trim()),
            _ => {}
        }
    }
    settings
}

pub fn save(dark: bool, sort: SortKey, only_network: bool) {
    let Some(p) = path() else { return };
    let _ = fs::write(
        p,
        format!(
            "dark={dark}\nonly_network={only_network}\nsort={}\n",
            sort.name()
        ),
    );
}
