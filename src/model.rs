use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cmd: Arc<Vec<String>>,
    pub cpu: f32,
    pub memory: u64,
    pub virtual_memory: u64,
    pub accumulated_cpu_time: u64,
    pub run_time: u64,
    pub start_time: u64,
    pub disk_read: u64,
    pub disk_written: u64,
    pub user_id: Option<String>,
    pub session_id: Option<u32>,
    pub environ: Arc<Vec<String>>,
    /// true when exe/cmd are missing for a non-System process: likely protected.
    pub access_denied: bool,
    pub listen_count: usize,
    pub conn_count: usize,
}

#[derive(Clone, Debug)]
pub struct SocketInfo {
    pub pid: u32,
    pub proto: &'static str, // "tcp" | "udp"
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub state: Option<&'static str>, // TCP only, English key; French label in UI
    pub is_listen: bool,             // TCP LISTEN or UDP bound
}

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub host_pid: Option<u32>,
    pub description: Option<String>,
    pub state: String, // French
    pub start_type: Option<String>,
    pub account: Option<String>,
    pub binary_path: Option<String>,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct FileVersion {
    pub company: Option<String>,
    pub description: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub taken_at: SystemTime,
    pub processes: Vec<ProcInfo>,
    pub sockets: Vec<SocketInfo>,
    pub services: HashMap<u32, Vec<ServiceInfo>>,
    pub all_services: Vec<ServiceInfo>,
    pub is_admin: bool,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base: usize,
    pub size: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessMemory {
    pub working_set: usize,
    pub peak_working_set: usize,
    pub pagefile_usage: usize,
    pub peak_pagefile_usage: usize,
    pub private_usage: usize,
    pub page_faults: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessDetail {
    pub modules: Vec<ModuleInfo>,
    pub memory: Option<ProcessMemory>,
    pub thread_count: Option<u32>,
    pub handle_count: Option<u32>,
    pub priority: Option<String>,
    pub error: Option<String>,
}

pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h} h {m:02} min {s:02} s")
    } else {
        format!("{m} min {s:02} s")
    }
}

/// Unix seconds to a civil date in UTC, no external crate.
pub fn fmt_unix(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

pub fn state_fr(state: Option<&str>) -> &'static str {
    match state {
        Some("listen") => "Écoute",
        Some("established") => "Établie",
        Some("syn_sent") => "SynSent",
        Some("syn_received") => "SynReceived",
        Some("fin_wait1") => "FinWait1",
        Some("fin_wait2") => "FinWait2",
        Some("close_wait") => "CloseWait",
        Some("closing") => "Closing",
        Some("last_ack") => "LastAck",
        Some("time_wait") => "TimeWait",
        Some("closed") => "Fermée",
        _ => "Inconnue",
    }
}

pub fn fmt_mem(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes >= GB {
        format!("{:.1} Go", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} Mo", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{} Ko", bytes / KB)
    } else {
        format!("{bytes} o")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_scales() {
        assert_eq!(fmt_mem(0), "0 o");
        assert_eq!(fmt_mem(1024), "1 Ko");
        assert_eq!(fmt_mem(1024 * 1024), "1.0 Mo");
        assert_eq!(fmt_mem(1024 * 1024 * 1024), "1.0 Go");
    }

    #[test]
    fn duration_formats() {
        assert_eq!(fmt_duration(0), "0 min 00 s");
        assert_eq!(fmt_duration(65), "1 min 05 s");
        assert_eq!(fmt_duration(3661), "1 h 01 min 01 s");
    }

    #[test]
    fn unix_epoch() {
        assert_eq!(fmt_unix(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(fmt_unix(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }

    #[test]
    fn state_mapping() {
        assert_eq!(state_fr(Some("listen")), "Écoute");
        assert_eq!(state_fr(Some("established")), "Établie");
        assert_eq!(state_fr(None), "Inconnue");
    }
}
