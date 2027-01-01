use std::net::IpAddr;
use std::sync::mpsc::Sender;

/// Reverse DNS via getnameinfoW. Buffer layout is a raw sockaddr_in / sockaddr_in6,
/// so no WinSock union types are needed.
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        use windows::Win32::Networking::WinSock::{
            getnameinfo, socklen_t, WSAStartup, SOCKADDR, WSADATA,
        };
        static INIT: OnceLock<()> = OnceLock::new();
        INIT.get_or_init(|| unsafe {
            let mut data = WSADATA::default();
            let _ = WSAStartup(2, &mut data);
        });
        let mut addr: [u8; 28] = [0; 28];
        let len: i32 = match ip {
            IpAddr::V4(v4) => {
                addr[0..2].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
                addr[4..8].copy_from_slice(&v4.octets());
                16
            }
            IpAddr::V6(v6) => {
                addr[0..2].copy_from_slice(&23u16.to_ne_bytes()); // AF_INET6
                addr[8..24].copy_from_slice(&v6.octets());
                28
            }
        };
        let mut node = vec![0u8; 256];
        let r = unsafe {
            getnameinfo(
                addr.as_ptr() as *const SOCKADDR,
                socklen_t(len),
                Some(&mut node),
                None,
                0,
            )
        };
        if r != 0 {
            return None;
        }
        let end = node.iter().position(|&b| b == 0).unwrap_or(node.len());
        let s = String::from_utf8_lossy(&node[..end]).trim().to_owned();
        if s.is_empty() || s == ip.to_string() {
            None
        } else {
            Some(s)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        None
    }
}

/// Only globally routable addresses get a reverse lookup. Private, loopback,
/// link-local, CGNAT and documentation ranges have no meaningful PTR record.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(o[0] == 10
                || o[0] == 127
                || o[0] == 0
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || (224..=255).contains(&o[0]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xff00) == 0xff00 // multicast
                || s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        }
    }
}

pub fn spawn_lookup(ip: IpAddr, tx: Sender<(IpAddr, Option<String>)>) {
    std::thread::spawn(move || {
        let _ = tx.send((ip, reverse_lookup(ip)));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    #[ignore]
    fn probe_reverse_lookup() {
        let r = reverse_lookup("8.8.8.8".parse().unwrap());
        println!("8.8.8.8 -> {r:?}");
        assert!(r.is_some());
    }

    #[test]
    fn public_only() {
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_public_ip(IpAddr::V6(Ipv6Addr::from([
            0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::from([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::from([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::from([
            0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]))));
    }
}
