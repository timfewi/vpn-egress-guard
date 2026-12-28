use nix::{libc, sys::socket::MsgFlags};
use vpn_egress_guard::platform::watch::validate_datagram;

fn frame(kind: u16, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[..4].copy_from_slice(&(len as u32).to_ne_bytes());
    bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
    bytes
}

fn accepted(bytes: &[u8]) -> bool {
    validate_datagram(bytes, Some(0), MsgFlags::empty()).is_ok()
}

#[test]
fn accepts_batched_notifications_with_padded_attributes() {
    let mut bytes = frame(libc::RTM_NEWLINK, 40);
    bytes[32..34].copy_from_slice(&5_u16.to_ne_bytes());
    for (kind, len) in [
        (libc::RTM_DELLINK, 32),
        (libc::RTM_NEWADDR, 24),
        (libc::RTM_DELADDR, 24),
        (libc::RTM_NEWROUTE, 28),
        (libc::RTM_DELROUTE, 28),
        (libc::RTM_NEWRULE, 28),
        (libc::RTM_DELRULE, 28),
    ] {
        bytes.extend(frame(kind, len));
    }
    assert!(accepted(&bytes));
}

#[test]
fn requires_complete_kernel_datagram() {
    let bytes = frame(libc::RTM_NEWROUTE, 28);
    for sender in [None, Some(42)] {
        assert!(validate_datagram(&bytes, sender, MsgFlags::empty()).is_err());
    }
    for flags in [MsgFlags::MSG_TRUNC, MsgFlags::MSG_CTRUNC] {
        assert!(validate_datagram(&bytes, Some(0), flags).is_err());
    }
    for end in 0..bytes.len() {
        assert!(!accepted(&bytes[..end]));
    }
}

#[test]
fn rejects_loss_even_after_valid_event() {
    let first = frame(libc::RTM_NEWADDR, 24);
    for kind in [libc::NLMSG_OVERRUN, libc::NLMSG_ERROR, libc::NLMSG_DONE] {
        let mut bytes = first.clone();
        bytes.extend(frame(kind as u16, 16));
        assert!(!accepted(&bytes));
    }
    let mut interrupted = first;
    interrupted[6..8].copy_from_slice(&(libc::NLM_F_DUMP_INTR as u16).to_ne_bytes());
    assert!(!accepted(&interrupted));
}

#[test]
fn rejects_bad_lengths_and_trailing_fragments() {
    let mut bytes = frame(libc::RTM_DELRULE, 28);
    bytes.push(0);
    assert!(!accepted(&bytes));
    for len in [0, 15, 16, 27, 29, u32::MAX] {
        bytes[..4].copy_from_slice(&len.to_ne_bytes());
        assert!(!accepted(&bytes));
    }
    for size in [0, 1, 3, 5, u16::MAX] {
        let mut bytes = frame(libc::RTM_NEWADDR, 28);
        bytes[24..26].copy_from_slice(&size.to_ne_bytes());
        assert!(!accepted(&bytes));
    }
}

#[test]
fn only_links_rules_and_default_routes_redirect_traffic() {
    let redirects = |bytes: &[u8]| validate_datagram(bytes, Some(0), MsgFlags::empty()).unwrap();
    let route = |kind, prefix| {
        let mut bytes = frame(kind, 28);
        bytes[17] = prefix;
        bytes
    };
    let mut routine = Vec::new();
    for kind in [libc::RTM_NEWADDR, libc::RTM_DELADDR] {
        routine.extend(frame(kind, 24));
    }
    for kind in [libc::RTM_NEWROUTE, libc::RTM_DELROUTE] {
        for prefix in [1, 24, 32, 128] {
            routine.extend(route(kind, prefix));
        }
    }
    assert!(!redirects(&routine));
    for change in [
        frame(libc::RTM_NEWLINK, 32),
        frame(libc::RTM_DELLINK, 32),
        frame(libc::RTM_NEWRULE, 28),
        frame(libc::RTM_DELRULE, 28),
        route(libc::RTM_NEWROUTE, 0),
        route(libc::RTM_DELROUTE, 0),
    ] {
        assert!(redirects(&change));
        assert!(redirects(
            &[routine.clone(), change, routine.clone()].concat()
        ));
    }
}
