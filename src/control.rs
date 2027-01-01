//! Actions sur les processus et les services. Nécessite souvent l'élévation.

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn thread_ids(pid: u32) -> Vec<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }) else {
        return Vec::new();
    };
    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut ids = Vec::new();
    let mut ok = unsafe { Thread32First(snap, &mut entry) }.is_ok();
    while ok {
        if entry.th32OwnerProcessID == pid {
            ids.push(entry.th32ThreadID);
        }
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        ok = unsafe { Thread32Next(snap, &mut entry) }.is_ok();
    }
    let _ = unsafe { CloseHandle(snap) };
    ids
}

#[cfg(windows)]
fn set_threads(pid: u32, suspend: bool) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenThread, ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME,
    };
    let mut done = 0;
    for tid in thread_ids(pid) {
        let Ok(h) = (unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, tid) }) else {
            continue;
        };
        if suspend {
            unsafe { SuspendThread(h) };
        } else {
            unsafe { ResumeThread(h) };
        }
        done += 1;
        let _ = unsafe { CloseHandle(h) };
    }
    if done == 0 {
        return Err(format!("aucun thread accessible pour le PID {pid}"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_threads(_pid: u32, _suspend: bool) -> Result<(), String> {
    Err("non-Windows".to_owned())
}

/// Descendants (enfants, petits-enfants…) d'un PID, parents d'abord.
/// Fonction pure, testée.
pub fn descendants(root: u32, pairs: &[(u32, Option<u32>)]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut frontier = vec![root];
    while let Some(p) = frontier.pop() {
        for (pid, ppid) in pairs {
            if *ppid == Some(p) && !out.contains(pid) {
                out.push(*pid);
                frontier.push(*pid);
            }
        }
    }
    out
}

/// Termine les descendants puis le processus lui-même, dans cet ordre.
/// Best effort : un processus déjà mort ne bloque pas le reste de l'arbre.
/// Retourne le nombre de processus effectivement terminés.
pub fn terminate_tree(root: u32, pairs: &[(u32, Option<u32>)]) -> usize {
    let mut done = 0;
    for pid in descendants(root, pairs).into_iter().rev() {
        if crate::collect::terminate_process(pid).is_ok() {
            done += 1;
        }
    }
    if crate::collect::terminate_process(root).is_ok() {
        done += 1;
    }
    done
}

pub fn suspend_process(pid: u32) -> Result<(), String> {
    set_threads(pid, true)
}

pub fn resume_process(pid: u32) -> Result<(), String> {
    set_threads(pid, false)
}

pub fn set_priority(pid: u32, class: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            OpenProcess, SetPriorityClass, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SET_INFORMATION,
        };
        let h = unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
        let r = unsafe {
            SetPriorityClass(
                h,
                windows::Win32::System::Threading::PROCESS_CREATION_FLAGS(class),
            )
        };
        let _ = unsafe { CloseHandle(h) };
        r.map_err(|e| format!("SetPriorityClass({pid}): {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, class);
        Err("non-Windows".to_owned())
    }
}

pub fn set_affinity(pid: u32, mask: usize) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            OpenProcess, SetProcessAffinityMask, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SET_INFORMATION,
        };
        let h = unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
        let r = unsafe { SetProcessAffinityMask(h, mask) };
        let _ = unsafe { CloseHandle(h) };
        r.map_err(|e| format!("SetProcessAffinityMask({pid}): {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, mask);
        Err("non-Windows".to_owned())
    }
}

/// Libère l'affinité sur tous les processeurs du groupe (masque système).
pub fn set_affinity_all(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            GetProcessAffinityMask, OpenProcess, SetProcessAffinityMask,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
        };
        let h = unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
        let mut process_mask = 0usize;
        let mut system_mask = 0usize;
        let r = unsafe { GetProcessAffinityMask(h, &mut process_mask, &mut system_mask) };
        let r = r.and_then(|()| unsafe { SetProcessAffinityMask(h, system_mask) });
        let _ = unsafe { CloseHandle(h) };
        r.map_err(|e| format!("affinité {pid}: {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err("non-Windows".to_owned())
    }
}

// ---------- Services ----------

#[cfg(windows)]
fn open_service(
    name: &str,
    access: u32,
) -> Result<windows::Win32::System::Services::SC_HANDLE, String> {
    use windows::Win32::System::Services::{OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT};
    let scm = unsafe {
        OpenSCManagerW(
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )
    }
    .map_err(|e| format!("OpenSCManagerW: {e}"))?;
    let w = wide(name);
    let svc = unsafe { OpenServiceW(scm, windows::core::PCWSTR(w.as_ptr()), access) };
    let _ = unsafe { windows::Win32::System::Services::CloseServiceHandle(scm) };
    svc.map_err(|e| format!("OpenServiceW({name}): {e}"))
}

#[cfg(windows)]
fn service_action(
    name: &str,
    op: fn(windows::Win32::System::Services::SC_HANDLE) -> windows::core::Result<()>,
) -> Result<(), String> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, SERVICE_PAUSE_CONTINUE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_START, SERVICE_STOP,
    };
    let svc = open_service(
        name,
        SERVICE_QUERY_CONFIG
            | SERVICE_QUERY_STATUS
            | SERVICE_START
            | SERVICE_STOP
            | SERVICE_PAUSE_CONTINUE,
    )?;
    let r = op(svc);
    let _ = unsafe { CloseServiceHandle(svc) };
    r.map_err(|e| format!("action service {name}: {e}"))
}

#[cfg(not(windows))]
fn service_action(
    _name: &str,
    _op: fn(windows::Win32::System::Services::SC_HANDLE) -> windows::core::Result<()>,
) -> Result<(), String> {
    Err("non-Windows".to_owned())
}

pub fn service_start(name: &str) -> Result<(), String> {
    service_action(name, |svc| unsafe {
        windows::Win32::System::Services::StartServiceW(svc, None)
    })
}

pub fn service_stop(name: &str) -> Result<(), String> {
    service_action(name, |svc| unsafe {
        let mut status = windows::Win32::System::Services::SERVICE_STATUS::default();
        windows::Win32::System::Services::ControlService(
            svc,
            windows::Win32::System::Services::SERVICE_CONTROL_STOP,
            &mut status,
        )
    })
}

pub fn service_pause(name: &str) -> Result<(), String> {
    service_action(name, |svc| unsafe {
        let mut status = windows::Win32::System::Services::SERVICE_STATUS::default();
        windows::Win32::System::Services::ControlService(
            svc,
            windows::Win32::System::Services::SERVICE_CONTROL_PAUSE,
            &mut status,
        )
    })
}

pub fn service_continue(name: &str) -> Result<(), String> {
    service_action(name, |svc| unsafe {
        let mut status = windows::Win32::System::Services::SERVICE_STATUS::default();
        windows::Win32::System::Services::ControlService(
            svc,
            windows::Win32::System::Services::SERVICE_CONTROL_CONTINUE,
            &mut status,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descendants_finds_grandchildren() {
        let pairs = [
            (1, Some(0)),
            (2, Some(1)),
            (3, Some(2)),
            (4, Some(1)),
            (5, Some(99)),
        ];
        let d = descendants(1, &pairs);
        assert_eq!(d.len(), 3);
        assert!(d.contains(&2) && d.contains(&3) && d.contains(&4));
        assert!(!d.contains(&5));
        assert!(descendants(3, &pairs).is_empty());
    }
    #[test]
    #[ignore]
    fn probe_control_self() {
        let pid = std::process::id();
        set_affinity_all(pid).expect("set_affinity_all sur self");
        set_priority(pid, 0x20).expect("set_priority NORMAL sur self");
        set_priority(pid, 0x80).expect("set_priority HIGH sur self");
        set_priority(pid, 0x20).expect("retour NORMAL");
        println!("contrôle self OK (pid {pid})");
    }

    #[test]
    #[ignore]
    fn probe_terminate_tree_own_child() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 30 127.0.0.1"])
            .spawn()
            .expect("spawn cmd");
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let killed = terminate_tree(pid, &[(pid, Some(std::process::id()))]);
        assert!(killed >= 1, "terminate_tree a tué {killed}");
        let _ = child.wait();
        println!("terminate_tree OK: {killed} processus (pid {pid})");
    }
}
