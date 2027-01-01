use std::fs;
use std::path::PathBuf;

use crate::app::{ListFilter, SortKey};

#[derive(Default)]
pub struct Settings {
    pub dark: bool,
    pub sort: Option<SortKey>,
    pub filter: Option<ListFilter>,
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
            "filter" => settings.filter = ListFilter::parse(value.trim()),
            // Legacy: pre-filter settings used a single network-only flag.
            "only_network" => {
                if value.trim() == "true" {
                    settings.filter = Some(ListFilter::Network);
                }
            }
            "sort" => settings.sort = SortKey::parse(value.trim()),
            _ => {}
        }
    }
    settings
}

pub fn save(dark: bool, sort: SortKey, filter: ListFilter) {
    let Some(p) = path() else { return };
    let _ = fs::write(
        p,
        format!(
            "dark={dark}\nfilter={}\nsort={}\n",
            filter.name(),
            sort.name()
        ),
    );
}
