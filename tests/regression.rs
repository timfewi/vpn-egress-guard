use std::{fs, process::Command};
use vpn_egress_guard::{
    domain::lease::{Evidence, acknowledged, remaining},
    domain::machine::{Decision, Machine, State},
};

#[test]
fn translated_readback_intervals_stay_inside_the_original_window() {
    for start in [0, u64::MAX - 10_000] {
        for age in 0..=8_000 {
            let sent = start + age;
            let ttl = 8_000 - age;
            assert_eq!(remaining(start, sent), ttl);
            for delay in [0, 1_999, 2_000] {
                // Full TTL read back with one millisecond of uncertainty.
                let expected = if delay < 2_000 && ttl > delay + 1 {
                    Some(start + 7_999)
                } else {
                    None
                };
                assert_eq!(
                    acknowledged(start, sent, sent + delay, ttl, ttl, 1),
                    expected
                );
                // At 1999 ms, another millisecond of rounding crosses the deadline.
                if delay == 1_999 {
                    assert_eq!(acknowledged(start, sent, sent + delay, ttl, ttl, 2), None);
                }
            }
        }
    }
}

#[test]
fn tied_timestamps_never_make_replies_interchangeable() {
    for a in 0..3 {
        for b in 0..3 {
            if a == b {
                continue;
            }
            for first_ack in 0..3 {
                let mut m = Machine::with_session(uuid::Uuid::from_u128(1));
                assert!(m.confirm_close(m.epoch(), true));
                let mut issue = || {
                    let barrier = m.select().unwrap();
                    assert!(m.confirm_close(barrier, true));
                    m.begin((), 10).unwrap()
                };
                let old = issue();
                let current = issue();
                let latest = m.begin((), 10).unwrap();
                let tickets = [old, current, latest];
                for i in [a, b, 3 - a - b] {
                    let expected = if i == 2 {
                        Decision::Submit(latest)
                    } else {
                        Decision::Ignore
                    };
                    assert_eq!(m.observe(tickets[i], &(), true, 11), expected);
                }
                let result = m.confirm_grant(tickets[first_ack], Some(50), 12);
                assert_eq!(result.is_ok(), first_ack == 2);
                // Either a replay or a previously valid reply after uncertainty.
                let close = m.confirm_grant(latest, Some(60), 13).unwrap_err();
                assert_eq!(m.state(13), State::Unknown);
                assert_eq!(m.deadline(), None);
                if let Err(stale) = result {
                    assert!(!m.confirm_close(stale, true));
                }
                assert!(m.confirm_close(close, true));
                assert_eq!(m.state(14), State::Locked);
            }
        }
    }
}

#[test]
fn escaped_duplicates_and_wrong_types_are_rejected_without_echo() {
    let input = include_str!("../examples/evidence.json");
    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(input).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-path-marker");
    let cli = std::path::absolute(env!("CARGO_BIN_EXE_vpnctl")).unwrap();
    for (key, value) in fields {
        let escaped = format!(r#"\u{:04x}{}"#, key.as_bytes()[0], &key[1..]);
        let marker = format!("private-value-{key}");
        for bad in [
            input.replacen('{', &format!(r#"{{"{escaped}":{value},"#), 1),
            input.replace(
                &format!(r#""{key}": {value}"#),
                &format!(r#""{escaped}":"{marker}""#),
            ),
        ] {
            let error = Evidence::parse(bad.as_bytes())
                .err()
                .expect("accepted malformed object");
            assert!(!error.contains(&marker));
            fs::write(&path, bad).unwrap();
            let out = Command::new(&cli)
                .env_clear()
                .args(["explain", "--offline"])
                .arg(&path)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
            let diagnostic = String::from_utf8(out.stderr).unwrap();
            assert!(!diagnostic.contains("private-"));
            assert!(!diagnostic.contains(&escaped));
        }
    }
}
