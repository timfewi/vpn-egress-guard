//! Conservative public unicast scope. A global address is not proof of a
//! public route. The host policy also rejects subnet routes. Mesh peers need
//! their own rule.
use std::net::IpAddr;

pub const MESH4: &str = "100.64.0.0/10";
pub const MESH6: &str = "fd7a:115c:a1e0::/48";
/// Never a single remote IPv4 host, on the local network or beyond it.
pub const UNADDRESSED4: &[&str] = &["0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3"];

pub const DENY4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
pub const ALLOW6: &str = "2000::/3";
pub const DENY6: &[&str] = &["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"];

pub fn contains(prefix: &str, addr: IpAddr) -> bool {
    let Some((network, bits)) = prefix.split_once('/') else {
        return false;
    };
    let Ok(n) = bits.parse::<u32>() else {
        return false;
    };
    match (network.parse::<IpAddr>(), addr) {
        (Ok(IpAddr::V4(base)), IpAddr::V4(ip)) => {
            (u32::from(base) ^ u32::from(ip)).leading_zeros() >= n
        }
        (Ok(IpAddr::V6(base)), IpAddr::V6(ip)) => {
            (u128::from(base) ^ u128::from(ip)).leading_zeros() >= n
        }
        _ => false,
    }
}

pub fn unicast(ip: IpAddr) -> bool {
    let denied = if ip.is_ipv4() {
        DENY4
    } else {
        if !contains(ALLOW6, ip) {
            return false;
        }
        DENY6
    };
    !denied.iter().any(|prefix| contains(prefix, ip))
}
