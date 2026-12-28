use std::{fs, process::Command};
use vpn_egress_guard::{
    domain::lease::{Evidence, acknowledged, allowance, remaining},
    domain::machine::{Decision, Machine, State},
};

const EXAMPLE: &str = include_str!("../examples/evidence.json");

#[test]
fn freshness_is_not_a_lease() {
    let mut observation = Evidence::parse(EXAMPLE.as_bytes()).unwrap();
    assert!(observation.agrees());
    assert_eq!(remaining(10, 10 + observation.age_ms), 0);
    observation.age_ms = 10_000;
    assert!(!observation.agrees());
    observation.age_ms = 0;
    observation.observed_generation += 1;
    assert!(!observation.agrees());
    for key in ["ipv4", "ipv6", "dns", "identity", "reachable", "routes"] {
        let negative = EXAMPLE.replace(&format!("\"{key}\": true"), &format!("\"{key}\": false"));
        assert!(!Evidence::parse(negative.as_bytes()).unwrap().agrees());
    }
}

#[test]
fn checked_subtraction_even_at_unsigned_extremes() {
    for duration in [0, 1, 7_999, 8_000, 9_999, 10_000, u64::MAX] {
        for queue in [0, 1, 10_000, u64::MAX] {
            for budget in [0, 1, 2_000, u64::MAX] {
                let expected =
                    10_000_i128 - i128::from(duration) - i128::from(queue) - i128::from(budget);
                assert_eq!(allowance(duration, queue, budget), expected.max(0) as u64);
            }
        }
    }
    assert_eq!(remaining(100, 99), 0);
    assert_eq!(remaining(u64::MAX - 400, u64::MAX), 0);
}

#[test]
fn queue_write_and_uncertain_expiry_consume_the_original_budget() {
    let start = 10_000;
    let mut now = start + 5_300;
    assert_eq!(remaining(start, now), 2_700);
    now += 1_500;
    assert_eq!(remaining(start, now), 1_200);
    assert_eq!(
        acknowledged(start, now, now + 100, 1_200, 1_160, 10),
        Some(now + 1_150)
    );
    for (elapsed, ttl, readback) in [
        (0, 1_201, 1_200),
        (2_000, 1_000, 950),
        (100, 1_200, 0),
        (50, 1_200, 1_211),
        (90, 1_200, 100),
    ] {
        assert_eq!(
            acknowledged(start, now, now + elapsed, ttl, readback, 10),
            None
        );
    }
    assert!(acknowledged(start, now, now - 1, 1, 1, 0).is_none());
    // Sleep advances elapsed time, irrespective of any civil clock changes.
    now += 4_000;
    assert_eq!(remaining(start, now), 0);
}

#[test]
fn stale_or_overlong_grant_never_announces_ready() {
    for (now, deadline) in [(11, None), (11, Some(10_011)), (100, Some(99))] {
        let mut m = Machine::with_session(uuid::Uuid::from_u128(1));
        assert!(m.confirm_close(m.epoch(), true));
        let e = m.select().unwrap();
        assert!(m.confirm_close(e, true));
        let t = m.begin((), 10).unwrap();
        assert_eq!(m.observe(t, &(), true, 10), Decision::Submit(t));
        assert!(m.confirm_grant(t, deadline, now).is_err());
        assert_eq!(m.state(now), State::Unknown);
    }
}

#[test]
fn offline_cli_strict_object_no_echo() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("evidence");
    let run = |body: &str| {
        fs::write(&input, body).unwrap();
        Command::new(std::path::absolute(env!("CARGO_BIN_EXE_vpnctl")).unwrap())
            .args(["explain", "--offline"])
            .arg(&input)
            .env_clear()
            .output()
            .unwrap()
    };
    for (body, verdict) in [
        (EXAMPLE.to_string(), "ready\n"),
        (EXAMPLE.replace("9999", "10000"), "locked\n"),
    ] {
        let out = run(&body);
        assert!(out.status.success());
        assert_eq!(out.stdout, verdict.as_bytes());
    }
    for bad in [
        EXAMPLE.replace("9999", "1.0"),
        EXAMPLE.replace("9999", "-1"),
        EXAMPLE.replace("9999", "18446744073709551616"),
        EXAMPLE.replace("9999", "1,\"age_ms\": 1"),
        EXAMPLE.replace("9999", "1,\"sensitive\": 2"),
        EXAMPLE.replace("true", "1"),
        format!("{EXAMPLE} {{}}"),
        "[true,true,true,true,true,true,1,1,0]".into(),
        "{}".into(),
        " ".repeat(4096) + EXAMPLE,
    ] {
        let out = run(&bad);
        assert!(out.status.code().unwrap() > 0);
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive"));
    }
}
