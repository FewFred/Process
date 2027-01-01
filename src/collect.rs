use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, SystemTime};

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::model::{FileVersion, ProcInfo, ServiceInfo, Snapshot, SocketInfo};

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn pwstr_to_string(p: windows::core::PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe {
        let mut len = 0usize;
        while *p.0.add(len) != 0 {
            len += 1;
            if len > 8192 {
                return None;
            }
        }
        let s = std::slice::from_raw_parts(p.0 as *const u16, len);
        let s = String::from_utf16_lossy(s).trim().to_owned();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

// ---------- TCP / UDP tables ----------

fn port_be(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn rows_from_buf<T: Copy>(buf: &[u8]) -> Vec<T> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    let offset = std::mem::align_of::<T>().max(4);
    if buf.len() < offset {
        return Vec::new();
    }
    let max = (buf.len() - offset) / std::mem::size_of::<T>();
    let n = count.min(max);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let ptr = unsafe { buf.as_ptr().add(offset + i * std::mem::size_of::<T>()) as *const T };
        out.push(unsafe { std::ptr::read_unaligned(ptr) });
    }
    out
}

fn fetch_table(mut call: impl FnMut(Option<*mut c_void>, &mut u32) -> u32) -> Vec<u8> {
    let mut size: u32 = 64 * 1024;
    let mut buf = vec![0u8; size as usize];
    loop {
        let r = call(Some(buf.as_mut_ptr() as *mut c_void), &mut size);
        if r == 0 {
            // NO_ERROR
            buf.truncate(size as usize);
            return buf;
        }
        if r == 122 {
            // ERROR_INSUFFICIENT_BUFFER
            if size as usize > 64 * 1024 * 1024 {
                return Vec::new();
            }
            buf = vec![0u8; size as usize];
            continue;
        }
        return Vec::new();
    }
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_received",
        5 => "established",
        6 => "fin_wait1",
        7 => "fin_wait2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "closed",
        _ => "closed",
    }
}

#[cfg(windows)]
/// Compte écoute / connexions par PID. Fonction pure, testée.
pub fn aggregate_counts(sockets: &[SocketInfo]) -> (HashMap<u32, usize>, HashMap<u32, usize>) {
    let mut listen: HashMap<u32, usize> = HashMap::new();
    let mut conn: HashMap<u32, usize> = HashMap::new();
    for s in sockets {
        if s.is_listen {
            *listen.entry(s.pid).or_default() += 1;
        } else {
            *conn.entry(s.pid).or_default() += 1;
        }
    }
    (listen, conn)
}

fn collect_sockets() -> (Vec<SocketInfo>, Vec<String>) {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut out = Vec::new();
    let mut errors = Vec::new();

    // TCP v4
    {
        let buf = fetch_table(|p, size| unsafe {
            GetExtendedTcpTable(p, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        });
        if buf.is_empty() {
            errors.push("table TCP IPv4 illisible".to_owned());
        }
        for r in rows_from_buf::<MIB_TCPROW_OWNER_PID>(&buf) {
            let listen = r.dwState == 2;
            out.push(SocketInfo {
                pid: r.dwOwningPid,
                proto: "tcp",
                local_ip: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: port_be(r.dwLocalPort),
                remote_ip: (!listen)
                    .then(|| Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).to_string()),
                remote_port: (!listen).then(|| port_be(r.dwRemotePort)),
                state: Some(tcp_state_name(r.dwState)),
                is_listen: listen,
            });
        }
    }
    // TCP v6
    {
        let buf = fetch_table(|p, size| unsafe {
            GetExtendedTcpTable(
                p,
                size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        });
        if buf.is_empty() {
            errors.push("table TCP IPv6 illisible".to_owned());
        }
        for r in rows_from_buf::<MIB_TCP6ROW_OWNER_PID>(&buf) {
            let listen = r.dwState == 2;
            out.push(SocketInfo {
                pid: r.dwOwningPid,
                proto: "tcp",
                local_ip: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                local_port: port_be(r.dwLocalPort),
                remote_ip: (!listen).then(|| Ipv6Addr::from(r.ucRemoteAddr).to_string()),
                remote_port: (!listen).then(|| port_be(r.dwRemotePort)),
                state: Some(tcp_state_name(r.dwState)),
                is_listen: listen,
            });
        }
    }
    // UDP v4
    {
        let buf = fetch_table(|p, size| unsafe {
            GetExtendedUdpTable(p, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
        });
        if buf.is_empty() {
            errors.push("table UDP IPv4 illisible".to_owned());
        }
        for r in rows_from_buf::<MIB_UDPROW_OWNER_PID>(&buf) {
            out.push(SocketInfo {
                pid: r.dwOwningPid,
                proto: "udp",
                local_ip: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: port_be(r.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: None,
                is_listen: true,
            });
        }
    }
    // UDP v6
    {
        let buf = fetch_table(|p, size| unsafe {
            GetExtendedUdpTable(p, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
        });
        if buf.is_empty() {
            errors.push("table UDP IPv6 illisible".to_owned());
        }
        for r in rows_from_buf::<MIB_UDP6ROW_OWNER_PID>(&buf) {
            out.push(SocketInfo {
                pid: r.dwOwningPid,
                proto: "udp",
                local_ip: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                local_port: port_be(r.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: None,
                is_listen: true,
            });
        }
    }
    (out, errors)
}

#[cfg(not(windows))]
fn collect_sockets() -> (Vec<SocketInfo>, Vec<String>) {
    (Vec::new(), Vec::new())
}

// ---------- Services ----------

fn state_fr(code: u32) -> String {
    match code {
        1 => "Arrêté".to_owned(),
        2 => "Démarrage en cours".to_owned(),
        3 => "Arrêt en cours".to_owned(),
        4 => "En cours d'exécution".to_owned(),
        5 => "Reprise en cours".to_owned(),
        6 => "Pause en cours".to_owned(),
        7 => "En pause".to_owned(),
        _ => "Inconnu".to_owned(),
    }
}

fn query_description(svc: windows::Win32::System::Services::SC_HANDLE) -> Option<String> {
    use windows::Win32::System::Services::{
        QueryServiceConfig2W, SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTIONW,
    };
    let mut needed = 0u32;
    let _ = unsafe { QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, None, &mut needed) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let r = unsafe {
        QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, Some(&mut buf), &mut needed)
    };
    r.ok()?;
    if buf.len() < std::mem::size_of::<SERVICE_DESCRIPTIONW>() {
        return None;
    }
    let desc = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const SERVICE_DESCRIPTIONW) };
    pwstr_to_string(desc.lpDescription)
}

fn start_type_fr(code: u32) -> String {
    // winserv.h : BOOT=0, SYSTEM=1, AUTO=2, DEMAND=3, DISABLED=4.
    match code {
        0 => "Démarrage".to_owned(),
        1 => "Système".to_owned(),
        2 => "Automatique".to_owned(),
        3 => "Manuelle".to_owned(),
        4 => "Désactivé".to_owned(),
        _ => "Inconnu".to_owned(),
    }
}

#[cfg(windows)]
fn query_config(
    svc: windows::Win32::System::Services::SC_HANDLE,
) -> (Option<String>, Option<String>, Option<String>, Vec<String>) {
    use windows::Win32::System::Services::QueryServiceConfigW;
    let mut needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
    if needed == 0 {
        return (None, None, None, Vec::new());
    }
    let mut buf = vec![0u8; needed as usize];
    let ok =
        unsafe { QueryServiceConfigW(svc, Some(buf.as_mut_ptr() as *mut _), needed, &mut needed) };
    if ok.is_err() {
        return (None, None, None, Vec::new());
    }
    let cfg = unsafe {
        std::ptr::read_unaligned(
            buf.as_ptr() as *const windows::Win32::System::Services::QUERY_SERVICE_CONFIGW
        )
    };
    let deps = if cfg.lpDependencies.is_null() {
        Vec::new()
    } else {
        // Stay inside the buffer: the list is double-NUL terminated, but a
        // truncated buffer must never be read past its end.
        let end = unsafe { buf.as_mut_ptr().add(buf.len()) as *mut u16 };
        let mut v = Vec::new();
        unsafe {
            let mut p = cfg.lpDependencies.0;
            while p < end {
                let start = p;
                while p < end && *p != 0 {
                    p = p.add(1);
                }
                if p >= end {
                    break;
                }
                let len = p.offset_from(start) as usize;
                if len > 0 {
                    v.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                        start, len,
                    )));
                }
                p = p.add(1);
                if p >= end || *p == 0 {
                    break;
                }
                p = p.add(1);
            }
        }
        v
    };
    (
        Some(start_type_fr(cfg.dwStartType.0)),
        pwstr_to_string(cfg.lpServiceStartName),
        pwstr_to_string(cfg.lpBinaryPathName),
        deps,
    )
}

#[derive(Clone)]
struct SvcMeta {
    description: Option<String>,
    start_type: Option<String>,
    account: Option<String>,
    binary_path: Option<String>,
    dependencies: Vec<String>,
    /// When the metadata was fetched; refreshed after 60 s so
    /// reconfigured services do not stay stale forever.
    at: SystemTime,
}

#[cfg(windows)]
fn collect_services(
    cache: &mut HashMap<String, SvcMeta>,
) -> (HashMap<u32, Vec<ServiceInfo>>, Vec<ServiceInfo>) {
    use windows::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO,
        SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_STATE_ALL, SERVICE_WIN32,
    };
    let scm = match unsafe {
        OpenSCManagerW(
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    } {
        Ok(h) => h,
        Err(_) => return (HashMap::new(), Vec::new()),
    };
    let mut out: HashMap<u32, Vec<ServiceInfo>> = HashMap::new();
    let mut all: Vec<ServiceInfo> = Vec::new();
    let mut buf: Vec<u8> = vec![0; 256 * 1024];
    let mut resume = 0u32;
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        let r = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(&mut buf),
                &mut needed,
                &mut count,
                Some(&mut resume),
                windows::core::PCWSTR::null(),
            )
        };
        let n = count as usize;
        let size =
            std::mem::size_of::<windows::Win32::System::Services::ENUM_SERVICE_STATUS_PROCESSW>();
        let max = buf.len() / size;
        for i in 0..n.min(max) {
            let e = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(i * size)
                    as *const windows::Win32::System::Services::ENUM_SERVICE_STATUS_PROCESSW)
            };
            let name = pwstr_to_string(e.lpServiceName).unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let display = pwstr_to_string(e.lpDisplayName).unwrap_or_else(|| name.clone());
            let pid = e.ServiceStatusProcess.dwProcessId;
            // Metadata is mostly stable: refetch at most every 60 s.
            let stale = cache
                .get(&name)
                .is_none_or(|m| m.at.elapsed().is_ok_and(|d| d.as_secs() >= 60));
            let meta = if !stale {
                cache.get(&name).unwrap().clone()
            } else {
                use windows::Win32::System::Services::{
                    CloseServiceHandle, OpenServiceW, SERVICE_QUERY_CONFIG,
                };
                let w = wide(&name);
                let m = match unsafe {
                    OpenServiceW(scm, windows::core::PCWSTR(w.as_ptr()), SERVICE_QUERY_CONFIG)
                } {
                    Ok(svc) => {
                        let description = query_description(svc);
                        let (start_type, account, binary_path, dependencies) = query_config(svc);
                        let _ = unsafe { CloseServiceHandle(svc) };
                        SvcMeta {
                            description,
                            start_type,
                            account,
                            binary_path,
                            dependencies,
                            at: SystemTime::now(),
                        }
                    }
                    Err(_) => SvcMeta {
                        description: None,
                        start_type: None,
                        account: None,
                        binary_path: None,
                        dependencies: Vec::new(),
                        at: SystemTime::now(),
                    },
                };
                cache.insert(name.clone(), m.clone());
                m
            };
            let info = ServiceInfo {
                name: name.clone(),
                display_name: display,
                host_pid: (pid != 0).then_some(pid),
                description: meta.description,
                state: state_fr(e.ServiceStatusProcess.dwCurrentState.0),
                start_type: meta.start_type,
                account: meta.account,
                binary_path: meta.binary_path,
                dependencies: meta.dependencies,
            };
            all.push(info.clone());
            if pid != 0 {
                out.entry(pid).or_default().push(info);
            }
        }
        match r {
            Ok(()) => break,
            Err(err) if err.code() == windows::Win32::Foundation::ERROR_MORE_DATA.to_hresult() => {
                if needed as usize <= buf.len() {
                    buf.resize(buf.len().saturating_mul(2).max(needed as usize + 4096), 0);
                } else {
                    buf.resize(needed as usize + 4096, 0);
                }
            }
            Err(_) => break,
        }
    }
    let _ = unsafe { CloseServiceHandle(scm) };
    for v in out.values_mut() {
        v.sort_by(|a, b| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
        });
    }
    all.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
    });
    (out, all)
}

#[cfg(not(windows))]
fn collect_services(
    _cache: &mut HashMap<String, SvcMeta>,
) -> (HashMap<u32, Vec<ServiceInfo>>, Vec<ServiceInfo>) {
    (HashMap::new(), Vec::new())
}

// ---------- File version ----------

fn ver_query_string(block: *const c_void, subblock: &str) -> Option<String> {
    use windows::Win32::Storage::FileSystem::VerQueryValueW;
    let w = wide(subblock);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok =
        unsafe { VerQueryValueW(block, windows::core::PCWSTR(w.as_ptr()), &mut ptr, &mut len) };
    if !ok.as_bool() || ptr.is_null() || len == 0 {
        return None;
    }
    // len est un nombre de WCHAR, pas d'octets.
    let count = len as usize;
    let slice = unsafe { std::slice::from_raw_parts(ptr as *const u16, count) };
    let end = slice.iter().position(|&c| c == 0).unwrap_or(count);
    let s = String::from_utf16_lossy(&slice[..end]).trim().to_owned();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn file_version(path: &Path) -> FileVersion {
    #[cfg(not(windows))]
    {
        let _ = path;
        FileVersion::default()
    }
    #[cfg(windows)]
    {
        use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW};
        let Some(p) = path.to_str() else {
            return FileVersion::default();
        };
        let w = wide(p);
        let size = unsafe { GetFileVersionInfoSizeW(windows::core::PCWSTR(w.as_ptr()), None) };
        if size == 0 {
            return FileVersion::default();
        }
        let mut buf = vec![0u8; size as usize];
        if unsafe {
            GetFileVersionInfoW(
                windows::core::PCWSTR(w.as_ptr()),
                None,
                size,
                buf.as_mut_ptr() as *mut c_void,
            )
        }
        .is_err()
        {
            return FileVersion::default();
        }
        let block = buf.as_ptr() as *const c_void;
        // Translation pairs: first entry is (lang, codepage).
        let mut prefixes: Vec<String> = Vec::new();
        {
            use windows::Win32::Storage::FileSystem::VerQueryValueW;
            let sub = wide("\\VarFileInfo\\Translation");
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let mut len: u32 = 0;
            if unsafe {
                VerQueryValueW(
                    block,
                    windows::core::PCWSTR(sub.as_ptr()),
                    &mut ptr,
                    &mut len,
                )
            }
            .as_bool()
                && !ptr.is_null()
                && len >= 4
            {
                let words =
                    unsafe { std::slice::from_raw_parts(ptr as *const u16, (len / 2) as usize) };
                for pair in words.as_chunks::<2>().0 {
                    prefixes.push(format!(
                        "\\StringFileInfo\\{:04x}{:04x}\\",
                        pair[0], pair[1]
                    ));
                }
            }
        }
        if prefixes.is_empty() {
            prefixes.push("\\StringFileInfo\\040904b0\\".to_owned()); // en-US
            prefixes.push("\\StringFileInfo\\040c04b0\\".to_owned()); // fr-FR
        }
        let get = |key: &str| -> Option<String> {
            for p in &prefixes {
                if let Some(v) = ver_query_string(block, &format!("{p}{key}")) {
                    return Some(v);
                }
            }
            None
        };
        FileVersion {
            company: get("CompanyName"),
            description: get("FileDescription"),
            product: get("ProductName"),
            version: get("FileVersion"),
        }
    }
}

// ---------- Actions ----------

pub fn terminate_process(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
            .map_err(|e| format!("OpenProcess({pid}): {e}"))?;
        let r = unsafe { TerminateProcess(h, 1) };
        let _ = unsafe { CloseHandle(h) };
        r.map_err(|e| format!("TerminateProcess({pid}): {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err("non-Windows".to_owned())
    }
}

pub fn open_file_location(path: &Path) {
    // /select,"chemin" : un seul argument ; guillemets pour les noms avec virgule.
    let arg = format!("/select,\"{}\"", path.display());
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("explorer").raw_arg(&arg).spawn();
}

// ---------- Worker ----------

pub struct Worker {
    pub paused: std::sync::Arc<AtomicBool>,
}

pub fn spawn_worker(interval_ms: u32) -> (Worker, Receiver<Snapshot>) {
    let (tx, rx): (Sender<Snapshot>, Receiver<Snapshot>) = mpsc::channel();
    let paused = std::sync::Arc::new(AtomicBool::new(false));
    let paused_w = paused.clone();
    std::thread::spawn(move || {
        let mut sys = System::new();
        let mut svc_cache: HashMap<String, SvcMeta> = HashMap::new();
        loop {
            if paused_w.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing()
                    .with_cpu()
                    .with_memory()
                    .with_disk_usage()
                    .with_exe(UpdateKind::OnlyIfNotSet)
                    .with_cmd(UpdateKind::OnlyIfNotSet)
                    .with_environ(UpdateKind::OnlyIfNotSet)
                    .with_user(UpdateKind::OnlyIfNotSet),
            );
            let (sockets, mut errors) = collect_sockets();
            let (services, all_services) = collect_services(&mut svc_cache);
            let (by_pid_listen, by_pid_conn) = aggregate_counts(&sockets);
            let mut processes: Vec<ProcInfo> = sys
                .processes()
                .values()
                .map(|p| {
                    let exe: Option<PathBuf> = p.exe().map(Path::to_path_buf);
                    let ppid: Option<u32> = p.parent().map(|v| v.as_u32());
                    let denied = exe.is_none() && p.pid().as_u32() != 0 && p.pid().as_u32() != 4;
                    ProcInfo {
                        pid: p.pid().as_u32(),
                        ppid,
                        name: p.name().to_string_lossy().into_owned(),
                        exe,
                        cmd: std::sync::Arc::new(
                            p.cmd()
                                .iter()
                                .map(|s| s.to_string_lossy().into_owned())
                                .collect(),
                        ),
                        cpu: p.cpu_usage(),
                        memory: p.memory(),
                        virtual_memory: p.virtual_memory(),
                        // sysinfo Windows : (user+sys) / 10^7, en millisecondes.
                        accumulated_cpu_time: p.accumulated_cpu_time() / 1000,
                        run_time: p.run_time(),
                        start_time: p.start_time(),
                        disk_read: p.disk_usage().total_read_bytes,
                        disk_written: p.disk_usage().total_written_bytes,
                        user_id: p.user_id().map(|u| u.to_string()),
                        session_id: p.session_id().map(|v| v.as_u32()),
                        environ: std::sync::Arc::new(
                            p.environ()
                                .iter()
                                .map(|s| s.to_string_lossy().into_owned())
                                .collect(),
                        ),
                        access_denied: denied,
                        listen_count: by_pid_listen.get(&p.pid().as_u32()).copied().unwrap_or(0),
                        conn_count: by_pid_conn.get(&p.pid().as_u32()).copied().unwrap_or(0),
                    }
                })
                .collect();
            processes.sort_by_key(|p| p.pid);
            let snap = Snapshot {
                taken_at: SystemTime::now(),
                processes,
                sockets,
                services,
                all_services,
                is_admin: is_admin(),
                errors: std::mem::take(&mut errors),
            };
            if tx.send(snap).is_err() {
                break;
            }
            // One sleep of the full interval: slicing at 100 ms would
            // silently double a 50 ms setting. Pause is checked next loop.
            std::thread::sleep(Duration::from_millis(interval_ms as u64));
        }
    });
    (Worker { paused }, rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(pid: u32, listen: bool) -> SocketInfo {
        SocketInfo {
            pid,
            proto: "tcp",
            local_ip: "127.0.0.1".into(),
            local_port: 80,
            remote_ip: None,
            remote_port: None,
            state: None,
            is_listen: listen,
        }
    }

    #[test]
    fn aggregate_counts_separates_listen_and_conn() {
        let socks = vec![sock(1, true), sock(1, true), sock(1, false), sock(2, false)];
        let (listen, conn) = aggregate_counts(&socks);
        assert_eq!(listen.get(&1), Some(&2));
        assert_eq!(conn.get(&1), Some(&1));
        assert_eq!(conn.get(&2), Some(&1));
        assert!(!listen.contains_key(&2));
    }

    #[test]
    fn start_type_fr_known_codes() {
        assert_eq!(start_type_fr(0).as_str(), "Démarrage");
        assert_eq!(start_type_fr(1).as_str(), "Système");
        assert_eq!(start_type_fr(2).as_str(), "Automatique");
        assert_eq!(start_type_fr(3).as_str(), "Manuelle");
        assert_eq!(start_type_fr(4).as_str(), "Désactivé");
        assert_eq!(start_type_fr(99).as_str(), "Inconnu");
    }
}
