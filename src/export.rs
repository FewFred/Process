//! Export du rapport d'un processus : texte ou JSON, à côté de l'exécutable.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::model::{fmt_mem, FileVersion, ProcInfo, ProcessDetail, ServiceInfo, SocketInfo};
use crate::report;

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn jstr(v: &Option<String>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_owned(),
    }
}

fn json_opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string())
        .unwrap_or_else(|| "null".to_owned())
}

fn jarr(items: &[String]) -> String {
    let v: Vec<String> = items
        .iter()
        .map(|i| format!("\"{}\"", json_escape(i)))
        .collect();
    format!("[{}]", v.join(", "))
}

pub fn build_json(
    p: &ProcInfo,
    version: Option<&FileVersion>,
    services: &[ServiceInfo],
    sockets: &[SocketInfo],
    dns: &HashMap<IpAddr, Option<String>>,
    detail: Option<&ProcessDetail>,
) -> String {
    let listens: Vec<&SocketInfo> = sockets.iter().filter(|s| s.is_listen).collect();
    let conns: Vec<&SocketInfo> = sockets.iter().filter(|s| !s.is_listen).collect();
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"pid\": {},\n", p.pid));
    out.push_str(&format!(
        "  \"ppid\": {},\n",
        p.ppid
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_owned())
    ));
    out.push_str(&format!("  \"name\": \"{}\",\n", json_escape(&p.name)));
    out.push_str(&format!(
        "  \"exe\": {},\n",
        jstr(&p.exe.as_ref().map(|e| e.display().to_string()))
    ));
    out.push_str(&format!(
        "  \"cmd\": {},\n",
        jarr(&p.cmd.iter().map(|c| c.to_string()).collect::<Vec<_>>())
    ));
    out.push_str(&format!(
        "  \"cpu_percent\": {},\n  \"memory_bytes\": {},\n  \"virtual_memory_bytes\": {},\n",
        if p.cpu.is_finite() { p.cpu } else { 0.0 },
        p.memory,
        p.virtual_memory
    ));
    out.push_str(&format!(
        "  \"start_time_unix\": {},\n  \"run_time_seconds\": {},\n  \"accumulated_cpu_time_seconds\": {},\n",
        p.start_time, p.run_time, p.accumulated_cpu_time
    ));
    out.push_str(&format!(
        "  \"disk_read_bytes\": {},\n  \"disk_written_bytes\": {},\n  \"access_denied\": {},\n",
        p.disk_read, p.disk_written, p.access_denied
    ));
    out.push_str("  \"version\": {");
    if let Some(v) = version {
        out.push_str(&format!(
            "\"company\": {}, \"description\": {}, \"product\": {}, \"version\": {}",
            jstr(&v.company),
            jstr(&v.description),
            jstr(&v.product),
            jstr(&v.version)
        ));
    } else {
        out.push_str(
            "\"company\": null, \"description\": null, \"product\": null, \"version\": null",
        );
    }
    out.push_str("},\n");
    out.push_str("  \"services\": [");
    for (i, s) in services.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!(
            "{{\"name\": \"{}\", \"display_name\": \"{}\", \"state\": \"{}\", \"start_type\": {}, \"account\": {}, \"binary_path\": {}, \"dependencies\": {}}}",
            json_escape(&s.name),
            json_escape(&s.display_name),
            json_escape(&s.state),
            jstr(&s.start_type),
            jstr(&s.account),
            jstr(&s.binary_path),
            jarr(&s.dependencies),
        ));
    }
    out.push_str("],\n");
    out.push_str("  \"listens\": [");
    for (i, s) in listens.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!(
            "{{\"proto\": \"{}\", \"local_ip\": \"{}\", \"local_port\": {}, \"description\": \"{}\"}}",
            s.proto,
            json_escape(&s.local_ip),
            s.local_port,
            json_escape(&report::describe_listen(s))
        ));
    }
    out.push_str("],\n  \"connections\": [");
    for (i, s) in conns.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let host = s
            .remote_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .and_then(|a| dns.get(&a).cloned().flatten());
        out.push_str(&format!(
            "{{\"proto\": \"{}\", \"local_ip\": \"{}\", \"local_port\": {}, \"remote_ip\": {}, \"remote_port\": {}, \"hostname\": {}, \"state\": {}, \"description\": \"{}\"}}",
            s.proto,
            json_escape(&s.local_ip),
            s.local_port,
            jstr(&s.remote_ip.clone()),
            json_opt(s.remote_port),
            jstr(&host),
            jstr(&s.state.map(str::to_owned)),
            json_escape(&report::describe_conn(s, dns))
        ));
    }
    out.push_str("],\n");
    if let Some(d) = detail {
        out.push_str("  \"modules\": [");
        for (i, m) in d.modules.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!(
                "{{\"name\": \"{}\", \"path\": \"{}\", \"base\": \"0x{:X}\", \"size\": {}}}",
                json_escape(&m.name),
                json_escape(&m.path),
                m.base,
                m.size
            ));
        }
        out.push_str("],\n");
        out.push_str(&format!(
            "  \"thread_count\": {},\n  \"handle_count\": {},\n",
            json_opt(d.thread_count),
            json_opt(d.handle_count)
        ));
    }
    out.push('}');
    out
}

pub fn build_txt(
    p: &ProcInfo,
    version: Option<&FileVersion>,
    services: &[ServiceInfo],
    sockets: &[SocketInfo],
    dns: &HashMap<IpAddr, Option<String>>,
    detail: Option<&ProcessDetail>,
) -> String {
    let mut out = report::build_report(p, version, services, sockets, dns);
    if let Some(d) = detail {
        if !d.modules.is_empty() {
            out.push_str(&format!("\n\nModules chargés ({}):", d.modules.len()));
            for m in &d.modules {
                out.push_str(&format!(
                    "\n- {} (0x{:X}, {}): {}",
                    m.name,
                    m.base,
                    fmt_mem(m.size as u64),
                    m.path
                ));
            }
        }
        if let Some(n) = d.thread_count {
            out.push_str(&format!("\nThreads : {n}"));
        }
        if let Some(n) = d.handle_count {
            out.push_str(&format!("\nHandles : {n}"));
        }
    }
    // shortcut: environ volontairement exclu (peut contenir des secrets).
    out
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

/// Snapshot complet en CSV : une ligne par processus, puis une par socket.
pub fn snapshot_csv(snap: &crate::model::Snapshot) -> String {
    let mut out = String::from("kind,pid,ppid,name,exe,cpu,memory,listen,conn,proto,local_ip,local_port,remote_ip,remote_port,state\n");
    let row = |fields: &[String]| fields.join(",") + "\n";
    for p in &snap.processes {
        out.push_str(&row(&[
            "process".to_owned(),
            p.pid.to_string(),
            p.ppid.map(|v| v.to_string()).unwrap_or_default(),
            csv_field(&p.name),
            p.exe
                .as_ref()
                .map(|e| csv_field(&e.to_string_lossy()))
                .unwrap_or_default(),
            if p.cpu.is_finite() {
                p.cpu.to_string()
            } else {
                "0".to_owned()
            },
            p.memory.to_string(),
            p.listen_count.to_string(),
            p.conn_count.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ]));
    }
    for s in &snap.sockets {
        out.push_str(&row(&[
            "socket".to_owned(),
            s.pid.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            s.proto.to_owned(),
            csv_field(&s.local_ip),
            s.local_port.to_string(),
            csv_field(&s.remote_ip.clone().unwrap_or_default()),
            s.remote_port.map(|v| v.to_string()).unwrap_or_default(),
            csv_field(s.state.unwrap_or_default()),
        ]));
    }
    out
}

fn output_dir() -> Result<PathBuf, String> {
    let dir = if let Some(appdata) = std::env::var_os("APPDATA") {
        PathBuf::from(appdata).join("ProcessInspector")
    } else {
        std::env::current_exe()
            .map_err(|e| e.to_string())?
            .parent()
            .ok_or("chemin de l'exécutable introuvable")?
            .to_path_buf()
    };
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

pub fn write_snapshot_csv(snap: &crate::model::Snapshot) -> Result<PathBuf, String> {
    let dir = output_dir()?;
    let file = dir.join("snapshot.csv");
    std::fs::write(&file, snapshot_csv(snap))
        .map_err(|e| format!("écriture {}: {e}", file.display()))?;
    Ok(file)
}

pub fn write_export(pid: u32, json: bool, content: &str) -> Result<PathBuf, String> {
    let dir = output_dir()?;
    let file = dir.join(format!(
        "rapport-{pid}.{}",
        if json { "json" } else { "txt" }
    ));
    std::fs::write(&file, content).map_err(|e| format!("écriture {}: {e}", file.display()))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn proc() -> ProcInfo {
        ProcInfo {
            pid: 42,
            ppid: Some(1),
            name: "test.exe".into(),
            exe: Some(PathBuf::from(r"C:\test.exe")),
            cmd: std::sync::Arc::new(vec!["test.exe".into()]),
            cpu: 1.0,
            memory: 1024,
            virtual_memory: 2048,
            accumulated_cpu_time: 10,
            run_time: 20,
            start_time: 0,
            disk_read: 0,
            disk_written: 0,
            user_id: None,
            session_id: None,
            environ: std::sync::Arc::new(vec![]),
            access_denied: false,
            listen_count: 0,
            conn_count: 0,
        }
    }

    #[test]
    fn json_escape_quotes_and_newlines() {
        assert_eq!(json_escape("a\"b\nc\\d"), "a\\\"b\\nc\\\\d");
    }

    #[test]
    fn snapshot_csv_has_header_and_rows() {
        let snap = crate::model::Snapshot {
            taken_at: std::time::SystemTime::now(),
            processes: vec![proc()],
            sockets: vec![],
            services: HashMap::new(),
            all_services: vec![],
            is_admin: false,
            errors: vec![],
        };
        let csv = snapshot_csv(&snap);
        assert!(csv.starts_with("kind,pid,ppid"), "{csv}");
        assert!(csv.contains("process,42,1,test.exe"), "{csv}");
    }

    #[test]
    fn csv_rows_have_15_columns_and_keep_exe() {
        let snap = crate::model::Snapshot {
            taken_at: std::time::SystemTime::now(),
            processes: vec![ProcInfo {
                pid: 42,
                ppid: Some(1),
                name: "x.exe".into(),
                exe: Some(std::path::PathBuf::from("C:\\a\\x.exe")),
                cmd: std::sync::Arc::new(vec![]),
                cpu: 1.5,
                memory: 10,
                virtual_memory: 20,
                accumulated_cpu_time: 3,
                run_time: 4,
                start_time: 5,
                disk_read: 0,
                disk_written: 0,
                user_id: None,
                session_id: None,
                environ: std::sync::Arc::new(vec![]),
                access_denied: false,
                listen_count: 1,
                conn_count: 2,
            }],
            sockets: vec![SocketInfo {
                pid: 42,
                proto: "tcp",
                local_ip: "127.0.0.1".into(),
                local_port: 8080,
                remote_ip: Some("93.184.216.34".into()),
                remote_port: Some(443),
                state: Some("established"),
                is_listen: false,
            }],
            services: std::collections::HashMap::new(),
            all_services: vec![],
            is_admin: false,
            errors: vec![],
        };
        let csv = snapshot_csv(&snap);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains("C:\\a\\x.exe"));
        assert!(lines[1].contains(",1.5,"));
        assert_eq!(lines[1].split(',').count(), 15);
        assert_eq!(lines[2].split(',').count(), 15);
        assert!(lines[2].contains("127.0.0.1"));
        assert!(lines[2].contains(",8080,"));
    }

    #[test]
    fn json_contains_identity() {
        let json = build_json(&proc(), None, &[], &[], &HashMap::new(), None);
        assert!(json.contains("\"pid\": 42"), "{json}");
        assert!(json.contains("\"name\": \"test.exe\""), "{json}");
    }
}
