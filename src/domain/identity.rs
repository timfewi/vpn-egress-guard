//! Identity values shared by the independent path observers and writer protocol.
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stamp {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) length: u64,
    pub(crate) change: (i64, i64),
    pub(crate) modified: (i64, i64),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Path {
    pub index: u32,
    pub uplink: u32,
    pub v4: Ipv4Addr,
    pub v6: Ipv6Addr,
    pub resolver: IpAddr,
    pub resolver_stamp: Stamp,
    pub gateway4: Ipv4Addr,
    pub gateway6: Ipv6Addr,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Observed {
    pub path: Path,
    pub events: Uuid,
}

pub fn label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
