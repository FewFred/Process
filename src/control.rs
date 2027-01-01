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
            OpenProcess, SetPriorityClass, PROCESS_SET_INFORMATION,
        };
        let h = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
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
            OpenProcess, SetProcessAffinityMask, PROCESS_SET_INFORMATION,
        };
        let h = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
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

// ---------- Services ----------

#[cfg(windows)]
fn open_service(
    name: &str,
    access: u32,
) -> Result<windows::Win32::System::Services::SC_HANDLE, String> {
    use windows::Win32::System::Services::{OpenSCManagerW, OpenServiceW, SC_MANAGER_ALL_ACCESS};
    let scm = unsafe {
        OpenSCManagerW(
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            SC_MANAGER_ALL_ACCESS,
        )
    }
    .map_err(|e| format!("OpenSCManagerW: {e}"))?;
    let w = wide(name);
    let svc = unsafe { OpenServiceW(scm, windows::core::PCWSTR(w.as_ptr()), access) }
        .map_err(|e| format!("OpenServiceW({name}): {e}"))?;
    let _ = unsafe { windows::Win32::System::Services::CloseServiceHandle(scm) };
    Ok(svc)
}

#[cfg(windows)]
fn service_action(
    name: &str,
    op: fn(windows::Win32::System::Services::SC_HANDLE) -> windows::core::Result<()>,
) -> Result<(), String> {
    use windows::Win32::System::Services::{CloseServiceHandle, SERVICE_ALL_ACCESS};
    let svc = open_service(name, SERVICE_ALL_ACCESS)?;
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
            windows::Win32::System::Services::SERVICE_STOP,
            &mut status,
        )
    })
}

pub fn service_pause(name: &str) -> Result<(), String> {
    service_action(name, |svc| unsafe {
        let mut status = windows::Win32::System::Services::SERVICE_STATUS::default();
        // SERVICE_PAUSE = 128 (winserv.h)
        windows::Win32::System::Services::ControlService(svc, 128, &mut status)
    })
}

pub fn service_continue(name: &str) -> Result<(), String> {
    service_action(name, |svc| unsafe {
        let mut status = windows::Win32::System::Services::SERVICE_STATUS::default();
        // SERVICE_CONTINUE = SERVICE_PAUSE_CONTINUE = 64
        windows::Win32::System::Services::ControlService(
            svc,
            windows::Win32::System::Services::SERVICE_PAUSE_CONTINUE,
            &mut status,
        )
    })
}
