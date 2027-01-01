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
