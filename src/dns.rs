use std::net::IpAddr;
use std::sync::mpsc::Sender;

/// Reverse DNS via getnameinfoW. Buffer layout is a raw sockaddr_in / sockaddr_in6,
/// so no WinSock union types are needed.
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    #[cfg(windows)]
    {
        use windows::Win32::Networking::WinSock::{getnameinfo, socklen_t, SOCKADDR};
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

pub fn spawn_lookup(ip: IpAddr, tx: Sender<(IpAddr, Option<String>)>) {
    std::thread::spawn(move || {
        let _ = tx.send((ip, reverse_lookup(ip)));
    });
}
