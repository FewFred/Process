use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub struct PortInfo {
    pub port: u16,
    pub proto: &'static str, // "tcp", "udp" or "both"
    pub name: &'static str,
    pub role: &'static str, // French, short
}

const ENTRIES: &[PortInfo] = &[
    PortInfo {
        port: 20,
        proto: "tcp",
        name: "FTP data",
        role: "Transfert de fichiers FTP, canal de données",
    },
    PortInfo {
        port: 21,
        proto: "tcp",
        name: "FTP",
        role: "Transfert de fichiers FTP, canal de contrôle",
    },
    PortInfo {
        port: 22,
        proto: "tcp",
        name: "SSH",
        role: "Accès distant sécurisé et tunnels chiffrés",
    },
    PortInfo {
        port: 23,
        proto: "tcp",
        name: "Telnet",
        role: "Accès distant en clair, à éviter",
    },
    PortInfo {
        port: 25,
        proto: "tcp",
        name: "SMTP",
        role: "Envoi et relais de courriel",
    },
    PortInfo {
        port: 53,
        proto: "both",
        name: "DNS",
        role: "Résolution de noms d'hôtes en adresses IP",
    },
    PortInfo {
        port: 67,
        proto: "udp",
        name: "DHCP serveur",
        role: "Attribution automatique d'adresses IP",
    },
    PortInfo {
        port: 68,
        proto: "udp",
        name: "DHCP client",
        role: "Demande d'adresse IP automatique",
    },
    PortInfo {
        port: 69,
        proto: "udp",
        name: "TFTP",
        role: "Transfert de fichiers trivial, sans authentification",
    },
    PortInfo {
        port: 80,
        proto: "tcp",
        name: "HTTP",
        role: "Web en clair",
    },
    PortInfo {
        port: 88,
        proto: "both",
        name: "Kerberos",
        role: "Authentification unique du domaine Active Directory",
    },
    PortInfo {
        port: 110,
        proto: "tcp",
        name: "POP3",
        role: "Récupération de courriel, en clair",
    },
    PortInfo {
        port: 123,
        proto: "udp",
        name: "NTP",
        role: "Synchronisation de l'heure",
    },
    PortInfo {
        port: 135,
        proto: "tcp",
        name: "RPC / DCE",
        role: "Appels de procédure distants Windows",
    },
    PortInfo {
        port: 139,
        proto: "tcp",
        name: "NetBIOS",
        role: "Partage de fichiers et sessions NetBIOS",
    },
    PortInfo {
        port: 143,
        proto: "tcp",
        name: "IMAP",
        role: "Lecture de courriel sur le serveur",
    },
    PortInfo {
        port: 161,
        proto: "udp",
        name: "SNMP",
        role: "Supervision et collecte de métriques réseau",
    },
    PortInfo {
        port: 162,
        proto: "udp",
        name: "SNMP trap",
        role: "Alertes envoyées par un équipement SNMP",
    },
    PortInfo {
        port: 389,
        proto: "tcp",
        name: "LDAP",
        role: "Annuaire Active Directory, en clair",
    },
    PortInfo {
        port: 443,
        proto: "tcp",
        name: "HTTPS",
        role: "Web chiffré",
    },
    PortInfo {
        port: 445,
        proto: "tcp",
        name: "SMB",
        role: "Partage de fichiers et d'imprimantes Windows",
    },
    PortInfo {
        port: 465,
        proto: "tcp",
        name: "SMTPS",
        role: "Envoi de courriel chiffré",
    },
    PortInfo {
        port: 500,
        proto: "udp",
        name: "IKE / ISAKMP",
        role: "Négociation des tunnels VPN IPsec",
    },
    PortInfo {
        port: 514,
        proto: "both",
        name: "Syslog",
        role: "Collecte de journaux système",
    },
    PortInfo {
        port: 636,
        proto: "tcp",
        name: "LDAPS",
        role: "Annuaire Active Directory chiffré",
    },
    PortInfo {
        port: 993,
        proto: "tcp",
        name: "IMAPS",
        role: "Lecture de courriel chiffrée",
    },
    PortInfo {
        port: 995,
        proto: "tcp",
        name: "POP3S",
        role: "Récupération de courriel chiffrée",
    },
    PortInfo {
        port: 1025,
        proto: "tcp",
        name: "bhyve / alt SMTP",
        role: "Serveur de courriel secondaire ou proxy SMTP",
    },
    PortInfo {
        port: 111,
        proto: "both",
        name: "rpcbind",
        role: "Registre RPC sous Unix, souvent associé à NFS",
    },
    PortInfo {
        port: 1433,
        proto: "tcp",
        name: "SQL Server",
        role: "Base de données Microsoft SQL Server",
    },
    PortInfo {
        port: 1434,
        proto: "udp",
        name: "SQL Browser",
        role: "Découverte des instances SQL Server",
    },
    PortInfo {
        port: 1521,
        proto: "tcp",
        name: "Oracle DB",
        role: "Base de données Oracle",
    },
    PortInfo {
        port: 1701,
        proto: "udp",
        name: "L2TP",
        role: "Tunnel VPN L2TP",
    },
    PortInfo {
        port: 1723,
        proto: "tcp",
        name: "PPTP",
        role: "Tunnel VPN PPTP, protocole vieillissant",
    },
    PortInfo {
        port: 2049,
        proto: "both",
        name: "NFS",
        role: "Partage de fichiers réseau Unix",
    },
    PortInfo {
        port: 2181,
        proto: "tcp",
        name: "ZooKeeper",
        role: "Coordination distribuée, souvent devant Kafka",
    },
    PortInfo {
        port: 2375,
        proto: "tcp",
        name: "Docker",
        role: "API Docker en clair, accès à risque élevé",
    },
    PortInfo {
        port: 2376,
        proto: "tcp",
        name: "Docker TLS",
        role: "API Docker chiffrée",
    },
    PortInfo {
        port: 25565,
        proto: "tcp",
        name: "Minecraft",
        role: "Serveur de jeu Minecraft",
    },
    PortInfo {
        port: 2869,
        proto: "both",
        name: "UPnP",
        role: "Découverte de périphériques locaux",
    },
    PortInfo {
        port: 3268,
        proto: "tcp",
        name: "AD Global Catalog",
        role: "Catalogue global Active Directory",
    },
    PortInfo {
        port: 3269,
        proto: "tcp",
        name: "AD Global Catalog SSL",
        role: "Catalogue global Active Directory chiffré",
    },
    PortInfo {
        port: 3306,
        proto: "tcp",
        name: "MySQL / MariaDB",
        role: "Base de données MySQL",
    },
    PortInfo {
        port: 3389,
        proto: "tcp",
        name: "RDP",
        role: "Bureau à distance Windows",
    },
    PortInfo {
        port: 4500,
        proto: "udp",
        name: "IPsec NAT-T",
        role: "VPN IPsec traversant un NAT",
    },
    PortInfo {
        port: 5000,
        proto: "tcp",
        name: "UPnP / dev local",
        role: "Serveur UPnP ou application de développement",
    },
    PortInfo {
        port: 5432,
        proto: "tcp",
        name: "PostgreSQL",
        role: "Base de données PostgreSQL",
    },
    PortInfo {
        port: 5353,
        proto: "udp",
        name: "LLMNR",
        role: "Résolution de noms locaux NetBIOS",
    },
    PortInfo {
        port: 5355,
        proto: "udp",
        name: "WS-Discovery",
        role: "Découverte de services Windows dans le réseau local",
    },
    PortInfo {
        port: 5900,
        proto: "tcp",
        name: "VNC",
        role: "Contrôle à distance de bureau",
    },
    PortInfo {
        port: 5985,
        proto: "tcp",
        name: "WinRM HTTP",
        role: "Gestion à distance PowerShell, en clair",
    },
    PortInfo {
        port: 5986,
        proto: "tcp",
        name: "WinRM HTTPS",
        role: "Gestion à distance PowerShell, chiffrée",
    },
    PortInfo {
        port: 6080,
        proto: "tcp",
        name: "HTTP alt",
        role: "Service web secondaire, souvent un proxy",
    },
    PortInfo {
        port: 6379,
        proto: "tcp",
        name: "Redis",
        role: "Cache et base clé-valeur en mémoire",
    },
    PortInfo {
        port: 6443,
        proto: "tcp",
        name: "Kubernetes API",
        role: "API de contrôle Kubernetes, chiffrée",
    },
    PortInfo {
        port: 8000,
        proto: "tcp",
        name: "HTTP alt",
        role: "Service web secondaire ou application de développement",
    },
    PortInfo {
        port: 8009,
        proto: "tcp",
        name: "AJP",
        role: "Connecteur Apache vers Tomcat",
    },
    PortInfo {
        port: 8080,
        proto: "tcp",
        name: "HTTP alt",
        role: "Service web secondaire ou proxy",
    },
    PortInfo {
        port: 8443,
        proto: "tcp",
        name: "HTTPS alt",
        role: "Service web chiffré secondaire",
    },
    PortInfo {
        port: 8888,
        proto: "tcp",
        name: "HTTP alt",
        role: "Service web secondaire, souvent un proxy",
    },
    PortInfo {
        port: 9000,
        proto: "tcp",
        name: "PHP-FPM / alt",
        role: "Processeur PHP ou service web secondaire",
    },
    PortInfo {
        port: 9200,
        proto: "tcp",
        name: "Elasticsearch",
        role: "Recherche et indexation de données",
    },
    PortInfo {
        port: 9300,
        proto: "tcp",
        name: "Elasticsearch cluster",
        role: "Communication entre nœuds Elasticsearch",
    },
    PortInfo {
        port: 9999,
        proto: "tcp",
        name: "Alt service",
        role: "Service d'administration ou web secondaire",
    },
    PortInfo {
        port: 11211,
        proto: "tcp",
        name: "Memcached",
        role: "Cache clé-valeur en mémoire",
    },
    PortInfo {
        port: 27017,
        proto: "tcp",
        name: "MongoDB",
        role: "Base de données documentaire MongoDB",
    },
];

static BY_PROTO: LazyLock<HashMap<(u16, &'static str), PortInfo>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for e in ENTRIES {
        match e.proto {
            "both" => {
                m.insert((e.port, "tcp"), *e);
                m.insert((e.port, "udp"), *e);
            }
            p => {
                m.insert((e.port, p), *e);
            }
        }
    }
    m
});

static BY_PORT: LazyLock<HashMap<u16, PortInfo>> =
    LazyLock::new(|| ENTRIES.iter().map(|e| (e.port, *e)).collect());

pub fn lookup(port: u16, proto: &str) -> Option<PortInfo> {
    BY_PROTO
        .get(&(port, proto))
        .copied()
        .or_else(|| BY_PORT.get(&port).copied().filter(|e| e.proto == "both"))
}

#[allow(dead_code)]
pub fn count() -> usize {
    ENTRIES.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn at_least_50() {
        assert!(count() >= 50);
        assert_eq!(lookup(443, "tcp").unwrap().name, "HTTPS");
        assert_eq!(lookup(53, "udp").unwrap().name, "DNS");
        assert!(lookup(65000, "tcp").is_none());
        // Un port TCP-only ne doit pas être renvoyé pour UDP.
        assert!(lookup(20, "udp").is_none());
        assert_eq!(lookup(53, "tcp").unwrap().name, "DNS");
    }
}
