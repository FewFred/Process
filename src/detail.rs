use crate::model::{ModuleInfo, ProcessDetail, ProcessMemory};

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(windows)]
fn collect_modules(pid: u32) -> Vec<ModuleInfo> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    // Merge both snapshots: on 64-bit Windows the first can return only
    // part of the list (e.g. 32-bit modules), so never stop early.
    let mut out = Vec::new();
    for flags in [TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32] {
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(flags, pid) }) else {
            continue;
        };
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = unsafe { Module32FirstW(snap, &mut entry) }.is_ok();
        while ok {
            if !out
                .iter()
                .any(|m: &ModuleInfo| m.base == entry.modBaseAddr as usize)
            {
                out.push(ModuleInfo {
                    name: wide_to_string(&entry.szModule),
                    path: wide_to_string(&entry.szExePath),
                    base: entry.modBaseAddr as usize,
                    size: entry.modBaseSize,
                });
            }
            entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
            ok = unsafe { Module32NextW(snap, &mut entry) }.is_ok();
        }
        let _ = unsafe { CloseHandle(snap) };
    }
    out.sort_by_key(|m| std::cmp::Reverse(m.size));
    out
}

#[cfg(not(windows))]
fn collect_modules(_pid: u32) -> Vec<ModuleInfo> {
    Vec::new()
}

#[cfg(windows)]
fn thread_count(pid: u32) -> Option<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) }.is_ok();
    let mut found = None;
    while ok {
        if entry.th32ProcessID == pid {
            found = Some(entry.cntThreads);
            break;
        }
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        ok = unsafe { Process32NextW(snap, &mut entry) }.is_ok();
    }
    let _ = unsafe { CloseHandle(snap) };
    found
}

#[cfg(not(windows))]
fn thread_count(_pid: u32) -> Option<u32> {
    None
}

fn priority_name(class: u32) -> String {
    // Valeurs winnt.h : IDLE 0x40, NORMAL 0x20, HIGH 0x80, REALTIME 0x100,
    // BELOW_NORMAL 0x4000, ABOVE_NORMAL 0x8000.
    match class {
        0x40 => "Inactif",
        0x20 => "Normale",
        0x80 => "Élevée",
        0x100 => "Temps réel",
        0x4000 => "Inférieure à normale",
        0x8000 => "Supérieure à normale",
        _ => "Inconnue",
    }
    .to_owned()
}

pub fn collect_detail(pid: u32) -> ProcessDetail {
    let mut detail = ProcessDetail {
        modules: collect_modules(pid),
        thread_count: thread_count(pid),
        ..Default::default()
    };
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
        };
        use windows::Win32::System::Threading::{
            GetPriorityClass, GetProcessHandleCount, OpenProcess, PROCESS_QUERY_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        };
        let handle =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
                .or_else(|_| unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) })
                .or_else(|_| unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) });
        match handle {
            Ok(h) => {
                let mut counters = PROCESS_MEMORY_COUNTERS_EX {
                    cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                    ..Default::default()
                };
                if unsafe {
                    GetProcessMemoryInfo(
                        h,
                        &mut counters as *mut _ as *mut PROCESS_MEMORY_COUNTERS,
                        counters.cb,
                    )
                }
                .is_ok()
                {
                    detail.memory = Some(ProcessMemory {
                        working_set: counters.WorkingSetSize,
                        peak_working_set: counters.PeakWorkingSetSize,
                        pagefile_usage: counters.PagefileUsage,
                        peak_pagefile_usage: counters.PeakPagefileUsage,
                        private_usage: counters.PrivateUsage,
                        page_faults: counters.PageFaultCount,
                    });
                }
                let mut handles = 0u32;
                if unsafe { GetProcessHandleCount(h, &mut handles) }.is_ok() {
                    detail.handle_count = Some(handles);
                }
                detail.priority = Some(priority_name(unsafe { GetPriorityClass(h) }));
                let _ = unsafe { CloseHandle(h) };
            }
            Err(_) => {
                if detail.modules.is_empty() {
                    detail.error = Some("Accès refusé : processus système ou protégé.".to_owned());
                }
            }
        }
    }
    if detail.modules.is_empty() && detail.error.is_none() {
        detail.error = Some("Aucun module chargé détecté.".to_owned());
    }
    detail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_names_match_winnt() {
        assert_eq!(priority_name(0x40), "Inactif");
        assert_eq!(priority_name(0x20), "Normale");
        assert_eq!(priority_name(0x80), "Élevée");
        assert_eq!(priority_name(0x100), "Temps réel");
        assert_eq!(priority_name(0x4000), "Inférieure à normale");
        assert_eq!(priority_name(0x8000), "Supérieure à normale");
        assert_eq!(priority_name(0x99), "Inconnue");
    }

    #[test]
    fn wide_to_string_stops_at_nul() {
        let buf: Vec<u16> = "kernel32.dll\0rest".encode_utf16().collect();
        assert_eq!(wide_to_string(&buf), "kernel32.dll");
        assert_eq!(wide_to_string(&[]), "");
    }
}
