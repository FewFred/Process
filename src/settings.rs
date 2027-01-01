use std::fs;
use std::path::PathBuf;

use crate::app::{ListFilter, SortKey};

#[derive(Default)]
pub struct Settings {
    pub dark: bool,
    pub sort: Option<SortKey>,
    pub filter: Option<ListFilter>,
    pub interval_ms: u32,
    /// Chemins d'exécutables épinglés (stables, contrairement aux PID recyclés).
    pub pinned: Vec<String>,
    pub last_pid: Option<u32>,
    pub window_w: u32,
    pub window_h: u32,
    pub window_x: i32,
    pub window_y: i32,
}

impl Settings {
    pub fn interval(&self) -> u32 {
        if self.interval_ms >= 50 {
            self.interval_ms
        } else {
            200
        }
    }
}

fn dir() -> Option<PathBuf> {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return Some(PathBuf::from(appdata).join("ProcessInspector"));
    }
    std::env::current_exe().ok()?.parent().map(PathBuf::from)
}

fn path() -> Option<PathBuf> {
    dir().map(|d| d.join("settings.txt"))
}

pub fn parse(text: &str) -> Settings {
    let mut settings = Settings::default();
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
            "interval" => settings.interval_ms = value.trim().parse().unwrap_or(0),
            "pin" => {
                let v = value.trim();
                if !v.is_empty() && !settings.pinned.contains(&v.to_owned()) {
                    settings.pinned.push(v.to_owned());
                }
            }
            "last_pid" => settings.last_pid = value.trim().parse().ok(),
            "window_w" => settings.window_w = value.trim().parse().unwrap_or(0),
            "window_h" => settings.window_h = value.trim().parse().unwrap_or(0),
            "window_x" => settings.window_x = value.trim().parse().unwrap_or(0),
            "window_y" => settings.window_y = value.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    settings
}

pub fn load() -> Settings {
    let Some(p) = path() else {
        return Settings::default();
    };
    fs::read_to_string(p).map(|t| parse(&t)).unwrap_or_default()
}

pub fn save(
    dark: bool,
    sort: SortKey,
    filter: ListFilter,
    interval_ms: u32,
    pinned: &[String],
    last_pid: Option<u32>,
) {
    let Some(p) = path() else { return };
    let mut lines = format!(
        "dark={dark}\nfilter={}\nsort={}\ninterval={interval_ms}\n",
        filter.name(),
        sort.name(),
    );
    for pin in pinned {
        lines.push_str(&format!("pin={pin}\n"));
    }
    if let Some(pid) = last_pid {
        lines.push_str(&format!("last_pid={pid}\n"));
    }
    // Preserve the stored window size (written by save_window_size on close).
    if let Ok(existing) = fs::read_to_string(&p) {
        for line in existing.lines() {
            if line.starts_with("window_w=")
                || line.starts_with("window_h=")
                || line.starts_with("window_x=")
                || line.starts_with("window_y=")
            {
                lines.push_str(line);
                lines.push('\n');
            }
        }
    }
    if let Some(d) = dir() {
        let _ = fs::create_dir_all(&d);
    }
    write_atomic(&p, &lines);
}

/// Write via a temp file + rename so a crash mid-write cannot corrupt
/// the previous settings.
fn write_atomic(p: &std::path::Path, content: &str) {
    let tmp = p.with_extension("txt.tmp");
    if fs::write(&tmp, content).is_ok() {
        let _ = fs::rename(&tmp, p);
    }
}

/// Patch only the window geometry, preserving the rest of the file.
pub fn save_window_size(w: u32, h: u32, x: i32, y: i32) {
    let Some(p) = path() else { return };
    let existing = fs::read_to_string(&p).unwrap_or_default();
    let mut out = String::new();
    let mut seen_w = false;
    let mut seen_h = false;
    let mut seen_x = false;
    let mut seen_y = false;
    for line in existing.lines() {
        if line.starts_with("window_w=") {
            out.push_str(&format!("window_w={w}\n"));
            seen_w = true;
        } else if line.starts_with("window_h=") {
            out.push_str(&format!("window_h={h}\n"));
            seen_h = true;
        } else if line.starts_with("window_x=") {
            out.push_str(&format!("window_x={x}\n"));
            seen_x = true;
        } else if line.starts_with("window_y=") {
            out.push_str(&format!("window_y={y}\n"));
            seen_y = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !seen_w {
        out.push_str(&format!("window_w={w}\n"));
    }
    if !seen_h {
        out.push_str(&format!("window_h={h}\n"));
    }
    if !seen_x {
        out.push_str(&format!("window_x={x}\n"));
    }
    if !seen_y {
        out.push_str(&format!("window_y={y}\n"));
    }
    if let Some(d) = dir() {
        let _ = fs::create_dir_all(&d);
    }
    write_atomic(&p, &out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_keys() {
        let s = parse(
            "dark=true\nfilter=conns\nsort=cpu\ninterval=500\npin=C:\\a\\b.exe\npin=C:\\c.exe\nlast_pid=42\nwindow_w=1280\nwindow_h=800\n",
        );
        assert!(s.dark);
        assert_eq!(s.filter, Some(ListFilter::Conns));
        assert_eq!(s.sort, Some(SortKey::Cpu));
        assert_eq!(s.interval(), 500);
        assert_eq!(s.pinned, vec!["C:\\a\\b.exe", "C:\\c.exe"]);
        assert_eq!(s.last_pid, Some(42));
        assert_eq!((s.window_w, s.window_h), (1280, 800));
        assert_eq!((s.window_x, s.window_y), (0, 0));
    }

    #[test]
    fn interval_floors_at_50() {
        assert_eq!(parse("interval=10\n").interval(), 200);
        assert_eq!(parse("").interval(), 200);
        assert_eq!(parse("interval=50\n").interval(), 50);
    }

    #[test]
    fn legacy_only_network_maps_to_network_filter() {
        assert_eq!(
            parse("only_network=true\n").filter,
            Some(ListFilter::Network)
        );
    }
}
