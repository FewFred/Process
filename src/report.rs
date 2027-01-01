use std::collections::HashMap;
use std::net::IpAddr;

use crate::model::{state_fr, FileVersion, ProcInfo, ServiceInfo, SocketInfo};
use crate::ports;

pub fn describe_listen(s: &SocketInfo) -> String {
    let proto_up = s.proto.to_uppercase();
    match ports::lookup(s.local_port, s.proto) {
        Some(info) => format!(
            "Expose le port {}/{} sur {} ({} : {})",
            s.local_port, proto_up, s.local_ip, info.name, info.role
        ),
        None => format!(
            "Expose le port {}/{} sur {} (port non répertorié)",
            s.local_port, proto_up, s.local_ip
        ),
    }
}

pub fn describe_conn(s: &SocketInfo, dns: &HashMap<IpAddr, Option<String>>) -> String {
    let proto_up = s.proto.to_uppercase();
    let remote = match (s.remote_ip.as_deref(), s.remote_port) {
        (Some(ip), Some(p)) => {
            let host = ip
                .parse::<IpAddr>()
                .ok()
                .and_then(|a| dns.get(&a).cloned().flatten())
                .map(|h| format!(" ({h})"))
                .unwrap_or_default();
            format!("{ip}:{p}{host}")
        }
        _ => "?".to_owned(),
    };
    // Service known: prefer remote port (client), fall back to local port (server).
    let known = s
        .remote_port
        .and_then(|p| ports::lookup(p, s.proto))
        .or_else(|| ports::lookup(s.local_port, s.proto));
    let via = match known {
        Some(info) => format!("{} ({})", proto_up, info.name),
        None => proto_up.clone(),
    };
    let state = state_fr(s.state);
    format!(
        "Communique depuis le port local {} vers {} via {} (État : {})",
        s.local_port, remote, via, state
    )
}

pub fn build_report(
    p: &ProcInfo,
    version: Option<&FileVersion>,
    services: &[ServiceInfo],
    sockets: &[SocketInfo],
    dns: &HashMap<IpAddr, Option<String>>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Processus : {} (PID {})", p.name, p.pid));
    if let Some(ppid) = p.ppid {
        out.push_str(&format!("\nParent : PID {ppid}"));
    }
    if let Some(exe) = &p.exe {
        out.push_str(&format!("\nChemin : {}", exe.display()));
    } else {
        out.push_str("\nChemin : inaccessible (accès refusé probable)");
    }
    if !p.cmd.is_empty() {
        out.push_str(&format!("\nLigne de commande : {}", p.cmd.join(" ")));
    }
    out.push_str(&format!(
        "\nMémoire : {} (virtuelle : {})",
        crate::model::fmt_mem(p.memory),
        crate::model::fmt_mem(p.virtual_memory)
    ));
    out.push_str(&format!(
        "\nDémarrage : {} · durée : {} · CPU cumulé : {}",
        crate::model::fmt_unix(p.start_time),
        crate::model::fmt_duration(p.run_time),
        crate::model::fmt_duration(p.accumulated_cpu_time)
    ));
    out.push_str(&format!(
        "\nDisque : lu {} · écrit {}",
        crate::model::fmt_mem(p.disk_read),
        crate::model::fmt_mem(p.disk_written)
    ));
    if let Some(v) = version {
        if let Some(c) = &v.company {
            out.push_str(&format!("\nÉditeur : {c}"));
        }
        if let Some(d) = &v.description {
            out.push_str(&format!("\nDescription : {d}"));
        }
        if let Some(vv) = &v.version {
            out.push_str(&format!("\nVersion : {vv}"));
        }
        if let Some(pr) = &v.product {
            out.push_str(&format!("\nProduit : {pr}"));
        }
    }
    if !services.is_empty() {
        out.push_str("\n\nServices hébergés :");
        for s in services {
            out.push_str(&format!(
                "\n- {} ({}) : {}",
                s.display_name,
                s.name,
                s.description.as_deref().unwrap_or("pas de description")
            ));
        }
    }
    let listens: Vec<_> = sockets.iter().filter(|s| s.is_listen).collect();
    let conns: Vec<_> = sockets.iter().filter(|s| !s.is_listen).collect();
    if !listens.is_empty() {
        out.push_str("\n\nPorts en écoute :");
        for s in &listens {
            out.push_str(&format!("\n- {}", describe_listen(s)));
        }
    }
    if !conns.is_empty() {
        out.push_str("\n\nConnexions actives :");
        for s in &conns {
            out.push_str(&format!("\n- {}", describe_conn(s, dns)));
        }
    }
    if listens.is_empty() && conns.is_empty() {
        out.push_str("\n\nAucune activité réseau détectée.");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::path::PathBuf;

    fn proc(pid: u32, name: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: Some(1),
            name: name.into(),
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

    fn socket(
        proto: &'static str,
        local_port: u16,
        remote_ip: Option<&str>,
        remote_port: Option<u16>,
        is_listen: bool,
    ) -> SocketInfo {
        SocketInfo {
            pid: 1,
            proto,
            local_ip: "0.0.0.0".into(),
            local_port,
            remote_ip: remote_ip.map(String::from),
            remote_port,
            state: Some("established"),
            is_listen,
        }
    }

    #[test]
    fn listen_known_and_unknown() {
        let known = describe_listen(&socket("tcp", 443, None, None, true));
        assert!(known.contains("HTTPS"), "{known}");
        let unknown = describe_listen(&socket("tcp", 65000, None, None, true));
        assert!(unknown.contains("port non répertorié"), "{unknown}");
    }

    #[test]
    fn conn_shows_hostname_when_resolved() {
        let mut dns = HashMap::new();
        dns.insert(
            "8.8.8.8".parse::<IpAddr>().unwrap(),
            Some("dns.google".into()),
        );
        let s = socket("tcp", 50000, Some("8.8.8.8"), Some(53), false);
        let text = describe_conn(&s, &dns);
        assert!(text.contains("8.8.8.8:53 (dns.google)"), "{text}");
        let empty: HashMap<IpAddr, Option<String>> = HashMap::new();
        assert!(!describe_conn(&s, &empty).contains("dns.google"));
    }

    #[test]
    fn report_contains_identity_and_no_network() {
        let report = build_report(&proc(42, "test.exe"), None, &[], &[], &HashMap::new());
        assert!(report.contains("Processus : test.exe (PID 42)"), "{report}");
        assert!(
            report.contains("Aucune activité réseau détectée."),
            "{report}"
        );
    }
}
