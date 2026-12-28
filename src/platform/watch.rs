//! Passive Linux route invalidation. Events never supply positive route evidence.
use std::io::{self, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::thread::JoinHandle;

use nix::libc;
use nix::poll::{PollFd, PollFlags, poll};
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvmsg, socket,
};
use tokio::sync::watch;
use uuid::Uuid;

const LOST: &str = "route event stream unavailable";
const GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_ROUTE
    | libc::RTMGRP_IPV4_RULE) as u32
    | (1 << (libc::RTNLGRP_IPV6_RULE - 1));

pub(crate) struct Monitor {
    pub(crate) dhcp: Option<crate::domain::policy::DhcpProfile>,
    driver: JoinHandle<()>,
    receiver: watch::Receiver<Option<Uuid>>,
}

impl Monitor {
    /// Subscribe before taking snapshots. The thread owns the descriptor.
    pub fn open(dhcp: Option<crate::domain::policy::DhcpProfile>) -> Result<Self, &'static str> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkRoute,
        )
        .map_err(|_| LOST)?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, GROUPS)).map_err(|_| LOST)?;
        let (sender, receiver) = watch::channel(Some(Uuid::new_v4()));
        // The only sender goes away if the driver fails. A finite poll timeout
        // also lets the driver exit after the final subscriber goes away.
        let driver = std::thread::Builder::new()
            .spawn(move || {
                let mut buffer = vec![0; 65536];
                while !sender.is_closed() {
                    match next_change(&fd, &mut buffer) {
                        Ok(false) => continue,
                        Ok(true) => {
                            sender.send_replace(Some(Uuid::new_v4()));
                        }
                        Err(_) => break,
                    }
                }
                sender.send_replace(None);
            })
            .map_err(|_| LOST)?;
        Ok(Self {
            driver,
            receiver,
            dhcp,
        })
    }

    pub fn stamp(&self) -> Result<Uuid, &'static str> {
        let stamp = *self.receiver.borrow();
        if self.driver.is_finished() || self.receiver.has_changed().is_err() {
            return Err(LOST);
        }
        stamp.ok_or(LOST)
    }

    /// Treat both None and channel closure as loss, even with a cached stamp.
    pub fn subscribe(&self) -> watch::Receiver<Option<Uuid>> {
        let mut receiver = self.receiver.clone();
        receiver.mark_unchanged();
        receiver
    }
}

fn next_change(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<bool> {
    let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
    if poll(&mut fds, 500u16)? == 0 {
        return Ok(false);
    }
    if fds[0].revents() != Some(PollFlags::POLLIN) {
        return Err(io::Error::other(LOST));
    }
    let (len, sender, flags) = {
        let mut iov = [IoSliceMut::new(buffer)];
        let msg = recvmsg::<NetlinkAddr>(fd.as_raw_fd(), &mut iov, None, MsgFlags::empty())?;
        (msg.bytes, msg.address.map(|addr| addr.pid()), msg.flags)
    };
    let data = buffer.get(..len).ok_or(io::ErrorKind::InvalidData)?;
    validate_datagram(data, sender, flags).map_err(io::Error::other)
}

/// Check framing only. The sender port comes from sockaddr_nl, not nlmsg_pid,
/// which can identify the requester even in a kernel multicast notification.
/// Return whether any message can change which interface traffic leaves by.
#[doc(hidden)]
pub fn validate_datagram(
    mut data: &[u8],
    sender: Option<u32>,
    flags: MsgFlags,
) -> Result<bool, &'static str> {
    let mut relevant = false;
    if sender != Some(0) || !flags.is_empty() || data.is_empty() {
        return Err(LOST);
    }
    while !data.is_empty() {
        let header = data.first_chunk::<16>().ok_or(LOST)?;
        let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let bits = u16::from_ne_bytes([header[6], header[7]]);
        if bits & libc::NLM_F_DUMP_INTR as u16 != 0 {
            return Err(LOST);
        }
        let fixed = match kind {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => 16,
            libc::RTM_NEWADDR | libc::RTM_DELADDR => 8,
            libc::RTM_NEWROUTE | libc::RTM_DELROUTE | libc::RTM_NEWRULE | libc::RTM_DELRULE => 12,
            // Includes NLMSG_OVERRUN, NLMSG_ERROR and unexpected dump controls.
            _ => return Err(LOST),
        };
        let mut attrs = data.get(16 + fixed..len).ok_or(LOST)?;
        relevant |= redirects(kind, data[17]);
        while !attrs.is_empty() {
            let attr = attrs.first_chunk::<4>().ok_or(LOST)?;
            let size = usize::from(u16::from_ne_bytes([attr[0], attr[1]]));
            if size < 4 {
                return Err(LOST);
            }
            attrs = attrs.get(size.next_multiple_of(4)..).ok_or(LOST)?;
        }
        data = &data[len..];
    }
    Ok(relevant)
}

/// Address renewals and routes to single peers are routine. The filter only
/// trusts the outgoing interface, and every check samples all routes again.
fn redirects(kind: u16, prefix_length: u8) -> bool {
    match kind {
        libc::RTM_NEWADDR | libc::RTM_DELADDR => false,
        libc::RTM_NEWROUTE | libc::RTM_DELROUTE => prefix_length == 0,
        _ => true,
    }
}
