use serde_json::json;
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::identity::Stamp,
    domain::identity::{Observed, Path},
    domain::machine::{Epoch, Ticket},
    domain::policy::DNS4,
    enforcement::readback as nft,
    enforcement::worker::{Backend, Binding, Change, Entry, Writer},
    platform::files::CheckedFile,
    protocol::worker::{FAILED, Proof, Receipt, Request},
};

fn stamp() -> Stamp {
    let tmp = tempfile::tempdir().unwrap();
    let base = File::open(tmp.path()).unwrap();
    fs::write(tmp.path().join("file"), Uuid::new_v4().as_bytes()).unwrap();
    CheckedFile::open(&base, &["file"], base.metadata().unwrap().uid())
        .unwrap()
        .read(64)
        .unwrap()
        .1
}
struct Log {
    profile: Stamp,
    sample: Observed,
    now: u64,
    delay: u64,
    live: bool,
    entry: Option<Entry>,
    changes: Vec<Change>,
    failure: &'static str,
}
impl Log {
    fn new() -> Self {
        Self {
            profile: stamp(),
            sample: Observed {
                events: Uuid::new_v4(),
                path: Path {
                    index: 5,
                    uplink: 2,
                    gateway4: "192.0.2.1".parse().unwrap(),
                    gateway6: "fe80::1".parse().unwrap(),
                    resolver_stamp: stamp(),
                    v4: "100.77.1.8".parse().unwrap(),
                    v6: "fd7a:115c:a1e0::8".parse().unwrap(),
                    resolver: DNS4.into(),
                },
            },
            now: 1000,
            delay: 0,
            live: true,
            entry: None,
            changes: vec![],
            failure: "",
        }
    }
    fn proof(&self, w: &Writer, attempt: u64) -> Proof {
        Proof {
            ticket: Ticket {
                epoch: w.epoch(),
                attempt,
                start_ms: self.now,
            },
            profile: self.profile,
            path: self.sample.path,
        }
    }
}
impl Backend for Log {
    fn resolver_matches(&self, path: &Path) -> bool {
        path.resolver_stamp == self.sample.path.resolver_stamp
    }
    fn live(&self) -> bool {
        self.live
    }
    fn now(&self) -> u64 {
        self.now
    }
    fn profile(&self) -> Result<Stamp, &'static str> {
        if self.failure == "disabled" {
            Err(FAILED)
        } else {
            Ok(self.profile)
        }
    }
    fn events(&self) -> Result<Uuid, &'static str> {
        Ok(self.sample.events)
    }
    async fn path(&self) -> Result<Observed, &'static str> {
        Ok(self.sample)
    }
    async fn inspect(&mut self, _: Option<Binding>) -> Result<Option<Entry>, &'static str> {
        if self.failure == "missing" {
            Err(FAILED)
        } else {
            Ok(self.entry)
        }
    }
    async fn write(&mut self, change: Change) -> Result<Option<Entry>, &'static str> {
        self.changes.push(change);
        match change {
            Change::Close if self.failure == "close" => return Err(FAILED),
            Change::Close => self.entry = None,
            Change::Install { binding, ttl_ms } => {
                let index = binding.index;
                self.now += self.delay;
                self.entry = Some(Entry {
                    index,
                    ttl_ms,
                    remaining_ms: ttl_ms - 10,
                    rounding_ms: 20,
                });
                match self.failure {
                    "timeout" => return Err(FAILED),
                    "foreign" => self.entry.as_mut().unwrap().index = 100,
                    "expired" => self.entry.as_mut().unwrap().remaining_ms = 0,
                    "late event" => self.sample.events = Uuid::new_v4(),
                    "peer lost" => self.live = false,
                    _ => (),
                }
            }
        }
        Ok(self.entry)
    }
}
async fn prepare() -> (Log, Writer, Proof) {
    let mut b = Log::new();
    let mut w = Writer::start(&mut b).await.unwrap();
    let proof = b.proof(&w, 1);
    assert_eq!(
        w.handle(&mut b, Request::Prepare { proof }).await,
        Ok(Receipt::Prepared {
            ticket: proof.ticket
        })
    );
    (b, w, proof)
}
fn submit(proof: Proof) -> Request {
    Request::Submit {
        proof,
        ttl_ms: 6000,
    }
}

#[tokio::test]
async fn only_current_authenticated_proof_can_open() {
    for failure in [
        "caller",
        "session",
        "profile",
        "generation",
        "attempt",
        "snapshot",
        "resolver_replaced",
        "route",
        "events",
        "missing",
        "disabled",
        "queue",
        "future",
    ] {
        let (mut b, mut w, mut proof) = prepare().await;
        match failure {
            "caller" => b.live = false,
            "session" => proof.ticket.epoch.session = Uuid::new_v4(),
            "profile" => b.profile = stamp(),
            "generation" => proof.ticket.epoch.generation += 1,
            "attempt" => proof.ticket.attempt += 1,
            "snapshot" => proof.path.index += 1,
            "resolver_replaced" => b.sample.path.resolver_stamp = stamp(),
            "route" => b.sample.path.index += 1,
            "events" => b.sample.events = Uuid::new_v4(),
            "queue" => b.now += 2001,
            "future" => b.now -= 1,
            _ => b.failure = failure,
        }
        assert!(w.handle(&mut b, submit(proof)).await.is_err(), "{failure}");
        assert_eq!(b.changes, [Change::Close, Change::Close]);
    }
}
#[tokio::test]
async fn ambiguous_completion_is_followed_by_serial_reconciliation() {
    for failure in [
        "timeout",
        "expired",
        "foreign",
        "late event",
        "peer lost",
        "delay",
    ] {
        let (mut b, mut w, proof) = prepare().await;
        let events = b.sample.events;
        b.failure = failure;
        if failure == "delay" {
            b.delay = 2000;
        }
        assert!(w.handle(&mut b, submit(proof)).await.is_err());
        assert_eq!(
            b.changes,
            [
                Change::Close,
                Change::Install {
                    binding: Binding {
                        index: 5,
                        events,
                        gateway: b.sample.path.gateway4
                    },
                    ttl_ms: 6000
                },
                Change::Close
            ]
        );
        assert!(b.entry.is_none());
        assert!(w.handle(&mut b, submit(proof)).await.is_err());
    }
}
#[tokio::test]
async fn supersession_and_close_barriers_invalidate_older_work() {
    for switch in [true, false] {
        let (mut b, mut w, proof) = prepare().await;
        let request = if switch {
            Request::Close {
                epoch: Epoch {
                    generation: 1,
                    ..w.epoch()
                },
            }
        } else {
            Request::Prepare {
                proof: b.proof(&w, 2),
            }
        };
        w.handle(&mut b, request).await.unwrap();
        assert!(w.handle(&mut b, submit(proof)).await.is_err());
        assert!(b.changes.iter().all(|c| *c == Change::Close));
    }
}
#[tokio::test]
async fn failed_close_poison_and_live_lease_crash_bound() {
    let (mut b, mut w, proof) = prepare().await;
    let receipt = w.handle(&mut b, submit(proof)).await.unwrap();
    let Receipt::Installed { until, ticket } = receipt else {
        panic!()
    };
    assert_eq!(ticket, proof.ticket);
    assert!(until <= ticket.start_ms + 10_000);
    let epoch = w.epoch();
    assert_eq!(
        w.handle(&mut b, Request::Inspect { epoch }).await.unwrap(),
        Receipt::Status {
            epoch,
            until: Some(until)
        }
    );
    assert_eq!(b.changes.len(), 2);
    // If both parties die, this last finite kernel TTL is all that remains.
    let residual = b.entry.unwrap();
    assert!(b.now + residual.remaining_ms <= ticket.start_ms + 10_000);
    b.failure = "close";
    b.live = false;
    assert!(w.retire(&mut b).await.is_err());
    b.live = true;
    assert!(w.handle(&mut b, submit(proof)).await.is_err());
    b.failure = "";
    w.retire(&mut b).await.unwrap();
    assert!(b.entry.is_none());
    let fresh = Writer::start(&mut b).await.unwrap();
    assert_ne!(fresh.epoch().session, epoch.session);
}
#[tokio::test]
async fn table_loss_after_ack_blocks_status_and_renewal() {
    let (mut b, mut w, proof) = prepare().await;
    w.handle(&mut b, submit(proof)).await.unwrap();
    b.failure = "missing";
    let epoch = w.epoch();
    assert!(w.handle(&mut b, Request::Inspect { epoch }).await.is_err());
    assert_eq!(b.changes.last(), Some(&Change::Close));
}

#[test]
fn inspect_kernel_shape_not_just_success_exit_status() {
    let mut table = json!({"nftables":[
        {"table":{"family":"inet","name":"vpn_guard"}},
        {"chain":{"family":"inet","table":"vpn_guard","type":"filter","prio":10,"name":"output","hook":"output","policy":"drop"}},
        {"chain":{"family":"inet","table":"vpn_guard","type":"filter","prio":10,"name":"forward","hook":"forward","policy":"drop"}},
        {"set":{"family":"inet","table":"vpn_guard","name":"lease","type":"iface_index","flags":["timeout"]}}
    ]});
    let parse = |t: &serde_json::Value| nft::parse(t.to_string().as_bytes(), None);
    let baseline = parse(&table).unwrap();
    assert!(baseline.entry.is_none());
    for (time, remaining) in [(6, 5), (6000, 5000)] {
        table["nftables"][3]["set"]["elem"] =
            json!([{"elem":{"val":9,"timeout":time,"expires":remaining}}]);
        let ready = parse(&table).unwrap();
        assert!(baseline.same_base(&ready));
        assert_eq!(ready.entry.unwrap().remaining_ms, 5000);
    }
    table["nftables"][1]["chain"]["handle"] = json!(99);
    assert!(!baseline.same_base(&parse(&table).unwrap()));
    let mut extra = table.clone();
    extra["nftables"][3]["set"]["elem"] = json!([2, 3]);
    assert!(parse(&extra).is_err());
    table["nftables"][2]["chain"]["policy"] = json!("accept");
    assert!(parse(&table).is_err());
    assert!(nft::parse(b"{\"nftables\":[]}", None).is_err());
}
