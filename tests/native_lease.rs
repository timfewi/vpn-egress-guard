//! Native timer observations and deterministic writer traces, without nft or a device.
#[path = "support/nft.rs"]
mod nft;
use serde_json::{Value, json};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::{
        identity::{Observed, Path, Stamp},
        lease,
        machine::Ticket,
        policy::DNS4,
    },
    enforcement::{
        readback::{self, Identity},
        render,
        worker::{Backend, Binding, Change, Entry, Writer},
    },
    protocol::worker::{FAILED, Proof, Receipt, Request},
};

fn identity(index: u32) -> Identity {
    Identity {
        expected_index: index,
        index_before: index,
        index_after: index,
    }
}
fn timer(duration: u64, residual: u64) -> Value {
    json!({"elem":{"val":"tailscale0", "timeout":duration, "expires":residual}})
}
fn listing(residual: &str) -> String {
    nft::LISTING.replace(
        "flags timeout",
        &format!(
            "flags timeout\n        elements = {{ \"tailscale0\" timeout 7s expires {residual} }}"
        ),
    )
}
fn view(
    first: Value,
    text: &str,
    last: Value,
    id: Identity,
    continuous: bool,
) -> Result<Entry, &'static str> {
    let (links, mut image) = nft::fixture();
    let mut encode = |elements| {
        nft::named(&mut image, "set", "lease")["elem"] = elements;
        serde_json::to_vec(&image).unwrap()
    };
    readback::observe_lease(
        &encode(first),
        text.as_bytes(),
        &encode(last),
        &links,
        continuous,
        id,
        100,
    )?
    .entry
    .ok_or(FAILED)
}
fn sample(id: Identity, continuous: bool, residual: u64) -> Result<Entry, &'static str> {
    let elements = json!([timer(7, residual)]);
    view(
        elements.clone(),
        &listing(&format!("{residual}s")),
        elements,
        id,
        continuous,
    )
}

#[test]
fn numeric_key_requires_two_independent_observations_and_a_prepared_owner() {
    for index in [3, 73, 3005] {
        let id = identity(index);
        assert_eq!(sample(id, true, 6).unwrap().index, index);
        assert!(
            render::grant(index, 7000)
                .unwrap()
                .contains(&format!("{{ {index} timeout 7s }}"))
        );
        assert!(sample(id, false, 6).is_err());
        for other in [0, 1, index + 1] {
            for mismatch in [
                Identity {
                    expected_index: other,
                    ..id
                },
                Identity {
                    index_before: other,
                    ..id
                },
                Identity {
                    index_after: other,
                    ..id
                },
            ] {
                assert!(sample(mismatch, true, 6).is_err());
            }
        }
    }
    for index in [0, 1, 1 << 31, u32::MAX] {
        assert!(sample(identity(index), true, 6).is_err());
        assert!(render::grant(index, 7000).is_err());
    }
}

#[test]
fn decimal_unresolved_renamed_and_partial_elements_are_not_native_grants() {
    let one = json!([timer(7, 6)]);
    let mut bad = vec![
        json!([]),
        json!(null),
        json!([timer(7, 6), timer(7, 6)]),
        json!([{"elem":{"val":"tailscale0","timeout":7}}]),
    ];
    for val in [
        json!(73),
        json!("73"),
        json!("073"),
        json!("renamed0"),
        json!("tailscale0 "),
        json!(null),
    ] {
        let mut elements = one.clone();
        elements[0]["elem"]["val"] = val;
        bad.push(elements);
    }
    for malformed in bad {
        for (a, b) in [
            (&malformed, &one),
            (&one, &malformed),
            (&malformed, &malformed),
        ] {
            assert!(view(a.clone(), &listing("6s"), b.clone(), identity(73), true).is_err());
        }
    }
    for text in [
        nft::LISTING.to_owned(),
        listing("6s").replace("tailscale0\" timeout", "73\" timeout"),
        listing("6s").replace("level 1", "level 2"),
        listing("6s").replace("timeout 7s", "timeout 6s"),
    ] {
        assert!(view(one.clone(), &text, one.clone(), identity(73), true).is_err());
    }
}

#[test]
fn all_three_readings_must_share_a_nonincreasing_plausible_timer() {
    for (before, text, after, ok) in [
        (7, "7s", 6, true),
        (7, "6s", 6, true),
        (7, "6s", 5, false),
        (6, "6s", 7, false),
        (6, "7s", 6, false),
        (7, "5s", 6, false),
        (6, "6000ms", 6, false),
        (6, "6.0s", 6, false),
    ] {
        assert_eq!(
            view(
                json!([timer(7, before)]),
                &listing(text),
                json!([timer(7, after)]),
                identity(73),
                true
            )
            .is_ok(),
            ok
        );
    }
    for (ttl, left) in [
        (0, 0),
        (7, 0),
        (7, 8),
        (9, 6),
        (700, 6),
        (7000, 6),
        (7000, 20),
        (7500, 6999),
        (u64::MAX, u64::MAX),
    ] {
        let rows = json!([timer(ttl, left)]);
        assert!(view(rows.clone(), &listing("6s"), rows, identity(73), true).is_err());
    }
}

#[test]
fn millisecond_resolution_cannot_be_substituted_mid_read() {
    let before = json!([timer(7000, 6980)]);
    let after = json!([timer(7000, 6920)]);
    let check = |text: &str, last| view(before.clone(), &listing(text), last, identity(73), true);
    let entry = check("6s950ms", after.clone()).unwrap();
    assert_eq!(entry.confirmed(73, 7000, 500, 900, 1000), Some(7800));
    for text in [
        "6s900ms", "6s990ms", "6s1000ms", "6950ms", "6s0950ms", "+6s950ms",
    ] {
        assert!(check(text, after.clone()).is_err());
    }
    assert!(check("6s950ms", json!([timer(7, 6)])).is_err());
    assert!(check("6s950ms", json!([timer(7000, 6800)])).is_err());
}

#[test]
fn admit_only_the_whole_effect_inside_both_clock_bounds() {
    let entry = sample(identity(73), true, 6).unwrap();
    assert_eq!(entry.confirmed(73, 7000, 500, 900, 1000), Some(5900));
    for (oldest, submitted, observed) in [
        (901, 900, 1000),
        (500, 900, 899),
        (500, 900, 2900),
        (500, 1501, 1502),
        (500, u64::MAX, u64::MAX),
        (u64::MAX - 1000, u64::MAX - 900, u64::MAX - 800),
    ] {
        assert_eq!(entry.confirmed(73, 7000, oldest, submitted, observed), None);
    }
    assert_eq!(entry.confirmed(73, 6000, 500, 900, 1000), None);
    assert_eq!(entry.confirmed(74, 7000, 500, 900, 1000), None);
    assert_eq!(
        sample(identity(73), true, 2)
            .unwrap()
            .confirmed(73, 7000, 500, 900, 1000),
        None
    );
    // Even before the two-second write budget, upper rounding could cross 10500.
    let full = sample(identity(73), true, 7).unwrap();
    assert!(full.confirmed(73, 7000, 500, 1500, 2500).is_some());
    assert!(full.confirmed(73, 7000, 500, 1500, 2501).is_none());
}

struct Device {
    now: u64,
    stamp: Stamp,
    events: Uuid,
    id: Identity,
    residual: u64,
    fault: &'static str,
    writes: Vec<(u64, &'static str)>,
}
impl Backend for Device {
    fn live(&self) -> bool {
        true
    }
    fn now(&self) -> u64 {
        self.now
    }
    fn resolver_matches(&self, path: &Path) -> bool {
        path.resolver_stamp == self.stamp
    }
    fn profile(&self) -> Result<Stamp, &'static str> {
        Ok(self.stamp)
    }
    fn events(&self) -> Result<Uuid, &'static str> {
        Ok(self.events)
    }
    async fn path(&self) -> Result<Observed, &'static str> {
        Ok(Observed {
            events: self.events,
            path: Path {
                index: 73,
                uplink: 8,
                resolver_stamp: self.stamp,
                resolver: DNS4.into(),
                v4: "100.72.4.5".parse().unwrap(),
                v6: "fd7a:115c:a1e0::45".parse().unwrap(),
                gateway4: "192.0.2.9".parse().unwrap(),
                gateway6: "fe80::9".parse().unwrap(),
            },
        })
    }
    async fn inspect(&mut self, expected: Option<Binding>) -> Result<Option<Entry>, &'static str> {
        let Some(binding) = expected else {
            return Ok(None);
        };
        assert_eq!(binding.index, self.id.expected_index);
        assert_eq!(binding.events, Uuid::from_u128(48));
        match self.fault {
            "lost reply" => return Err(FAILED),
            "removed" => return Ok(None),
            "same-index recreation" => self.events = Uuid::from_u128(49),
            "late" => self.now += 2000,
            _ => (),
        }
        sample(self.id, true, self.residual).map(Some)
    }
    async fn write(&mut self, change: Change) -> Result<Option<Entry>, &'static str> {
        match change {
            Change::Close => {
                self.writes.push((self.now, "close"));
                self.now += 30;
                self.writes.push((self.now, "closed"));
                Ok(None)
            }
            Change::Install { binding, ttl_ms } => {
                assert_eq!(ttl_ms, 7000);
                self.writes.push((self.now, "install"));
                self.now += 100;
                self.inspect(Some(binding)).await
            }
        }
    }
}
async fn prepare() -> (Device, Writer, Proof) {
    let mut d = Device {
        now: 470,
        stamp: serde_json::from_value(
            json!({"device":4,"inode":9,"length":32,"change":[1,1],"modified":[1,1]}),
        )
        .unwrap(),
        events: Uuid::from_u128(48),
        id: identity(73),
        residual: 6,
        fault: "",
        writes: vec![],
    };
    let mut w = Writer::start(&mut d).await.unwrap();
    let proof = Proof {
        ticket: Ticket {
            epoch: w.epoch(),
            attempt: 1,
            start_ms: d.now,
        },
        profile: d.stamp,
        path: d.path().await.unwrap().path,
    };
    w.handle(&mut d, Request::Prepare { proof }).await.unwrap();
    d.now = 900;
    (d, w, proof)
}
fn submit(proof: Proof) -> Request {
    Request::Submit {
        proof,
        ttl_ms: 7000,
    }
}

#[tokio::test]
async fn audit_neither_renews_nor_moves_the_first_conservative_end() {
    let (mut d, mut w, proof) = prepare().await;
    let epoch = w.epoch();
    assert_eq!(
        w.handle(&mut d, submit(proof)).await,
        Ok(Receipt::Installed {
            ticket: proof.ticket,
            until: 5900
        })
    );
    assert_eq!(proof.ticket.start_ms + lease::INTERVAL, 3500);
    for (now, left) in [
        (1500, 6),
        (2000, 5),
        (2500, 5),
        (3000, 4),
        (3500, 4),
        (5899, 2),
    ] {
        d.now = now;
        d.residual = left;
        assert_eq!(
            w.handle(&mut d, Request::Inspect { epoch }).await,
            Ok(Receipt::Status {
                epoch,
                until: Some(5900)
            })
        );
    }
    d.now = 5900;
    assert!(w.handle(&mut d, Request::Inspect { epoch }).await.is_err());
    assert_eq!(
        d.writes,
        [
            (470, "close"),
            (500, "closed"),
            (900, "install"),
            (5900, "close"),
            (5930, "closed")
        ]
    );
}

#[tokio::test]
async fn a_stale_or_lost_monitor_stamp_blocks_submission_before_any_mutation() {
    for events in [Uuid::nil(), Uuid::from_u128(49)] {
        let (mut d, mut w, proof) = prepare().await;
        d.events = events;
        assert!(w.handle(&mut d, submit(proof)).await.is_err());
        assert_eq!(
            d.writes,
            [
                (470, "close"),
                (500, "closed"),
                (900, "close"),
                (930, "closed")
            ]
        );
    }
}

#[tokio::test]
async fn loss_or_replacement_during_install_closes_serially_without_replay() {
    for fault in [
        "lost reply",
        "same-index recreation",
        "removed",
        "partial",
        "deleted",
        "changed index",
        "late",
    ] {
        let (mut d, mut w, proof) = prepare().await;
        d.fault = fault;
        match fault {
            "partial" => d.residual = 2,
            "deleted" => d.id.index_after = 0,
            "changed index" => d.id.index_after = 74,
            _ => (),
        }
        assert!(w.handle(&mut d, submit(proof)).await.is_err());
        let detected = if fault == "late" { 3000 } else { 1000 };
        assert!(d.writes.ends_with(&[
            (900, "install"),
            (detected, "close"),
            (detected + 30, "closed")
        ]));
        assert!(!w.guarding());
        d.fault = "";
        assert!(w.handle(&mut d, submit(proof)).await.is_err());
        assert_eq!(
            d.writes
                .iter()
                .filter(|(_, name)| *name == "install")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn inconsistent_audits_retire_even_with_an_intact_base_and_positive_timer() {
    for fault in [
        "same-index recreation",
        "deleted",
        "replaced",
        "removed",
        "partial",
        "frozen",
        "late",
        "clock regression",
    ] {
        let (mut d, mut w, proof) = prepare().await;
        w.handle(&mut d, submit(proof)).await.unwrap();
        d.now = 3500;
        d.residual = 4;
        d.fault = fault;
        match fault {
            "deleted" => d.id.index_before = 0,
            "replaced" => d.id.index_after = 74,
            "partial" => d.residual = 2,
            "frozen" => d.residual = 6,
            "clock regression" => {
                d.now = 999;
                d.residual = 6;
            }
            _ => (),
        }
        let epoch = w.epoch();
        assert!(
            w.handle(&mut d, Request::Inspect { epoch }).await.is_err(),
            "{fault}"
        );
        assert!(!w.guarding());
        assert!(
            d.writes
                .ends_with(&[(d.now - 30, "close"), (d.now, "closed")])
        );
    }
}
