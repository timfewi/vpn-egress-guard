//! Deterministic effect traces. Times below are supplied observations, not
//! measured Linux latency. Use the same scheduler, machine and writer as live.
use std::{
    fs,
    future::{pending, ready},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::Mutex,
};
use uuid::Uuid;
use vpn_egress_guard::{
    controller::{
        goal::{Goal, at_start},
        scheduler::{CAPACITY, Dispatch, audit_delay, inbox, session},
    },
    domain::{
        identity::{Observed, Path, Stamp},
        lease::{self, continuous},
        machine::{Decision, Epoch, Machine, State, Ticket},
        policy::DNS4,
        profile::{Choice, Intent, Mode},
    },
    enforcement::worker::{Backend, Binding, Change, Entry, Fence, Writer},
    platform::status,
    protocol::worker::{FAILED, Proof, Receipt, Request},
    provider::catalog::{Action, Local},
};

#[tokio::test]
async fn full_queue_slow_read_and_churn_cannot_overtake_a_lock() {
    let (tx, mut scheduler, stop) = inbox();
    let partial = tx.connection();
    for i in 0..CAPACITY {
        tx.connection().offer(i, false).unwrap();
    }
    assert!(tx.connection().offer(42, false).is_err());
    let slow = stop.read(pending::<Result<(), &str>>());
    tokio::pin!(slow);
    tokio::select! { biased; _=&mut slow=>panic!("premature cancellation"), _=ready(())=>{} }
    tx.connection().offer(100, true).unwrap();
    tokio::select! { biased; result=&mut slow=>assert!(result.is_err()), _=ready(())=>panic!("observation blocked lock") }
    let during = tx.connection();
    let next = scheduler
        .next(ready(Ok(())), ready(()), ready("late probe"))
        .await
        .unwrap();
    assert!(matches!(next, Dispatch::Lock(100)));
    assert!(stop.pending());
    assert!(tx.connection().offer(101, true).is_err());
    scheduler.finish_lock().unwrap();
    assert!(!stop.pending());
    for gate in [partial, during] {
        assert!(gate.offer(55, false).is_err());
    }
    tx.connection().offer(77, false).unwrap();
    assert!(matches!(
        scheduler
            .next(pending(), pending(), pending::<()>())
            .await
            .unwrap(),
        Dispatch::Command(77)
    ));
    assert!(
        scheduler
            .next(ready(Err(FAILED)), ready(()), ready(()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn completed_probe_beats_status_pressure_but_is_obsolete_after_lock() {
    let (tx, mut scheduler, _) = inbox();
    let mut m = Machine::with_session(Uuid::from_u128(8));
    assert!(m.confirm_close(m.epoch(), true));
    let select = m.select().unwrap();
    assert!(m.confirm_close(select, true));
    let ticket = m.begin((), 100).unwrap();
    for i in 0..CAPACITY {
        tx.connection().offer(i, false).unwrap();
    }
    assert!(
        matches!(scheduler.next(pending(),ready(()),ready(ticket)).await.unwrap(),Dispatch::Completed(t) if t==ticket)
    );
    // At 2800 the next 500 ms idle tick would be late. Pull it forward
    // for the original target even if commands keep arriving before then.
    let target = ticket.start_ms + lease::INTERVAL;
    assert_eq!(target, 3100);
    assert_eq!(audit_delay(2800, 3300, None), 500); // locked or probe pending
    assert_eq!(audit_delay(2800, 3300, Some(target)), 280);
    assert_eq!(audit_delay(3079, 3300, Some(target)), 1);
    assert_eq!(audit_delay(3080, 3300, Some(target)), 0);
    assert_eq!(audit_delay(3101, 3300, Some(target)), 0);
    assert_eq!(audit_delay(2800, 2801, Some(target)), 1);
    assert!(matches!(
        scheduler
            .next(pending(), ready(()), pending::<()>())
            .await
            .unwrap(),
        Dispatch::Audit
    ));
    tx.connection().offer(99, true).unwrap();
    assert!(matches!(
        scheduler
            .next(pending(), ready(()), pending::<()>())
            .await
            .unwrap(),
        Dispatch::Lock(_)
    ));
    let lock = m.lock();
    assert_eq!(m.state(101), State::Unknown);
    assert!(m.confirm_close(lock, true));
    assert_eq!(m.observe(ticket, &(), true, 102), Decision::Ignore);
    assert_eq!(m.state(103), State::Locked);
}

struct Preferences(Mutex<Vec<&'static str>>);
impl Local for Preferences {
    async fn exchange(&self, action: Action) -> Result<Vec<u8>, &'static str> {
        let prefs=br#"{"CorpDNS":true,"ExitNodeAllowLANAccess":false,"ExitNodeIP":"","ExitNodeID":"","AutoExitNode":"any"}"#;
        let (op,body):(&str,&[u8])=match action {
            Action::Status=>("get",br#"{"BackendState":"Running","Version":"1.106.5","Peer":{"a":{"ID":"node1","DNSName":"lake-9.mullvad.ts.net.","ExitNodeOption":true,"Online":true}}}"#),
            Action::Patch(_)=>("patch",prefs),
            Action::Prefs=>("confirm",prefs),
        };
        self.0.lock().unwrap().push(op);
        Ok(body.to_vec())
    }
}
#[tokio::test]
async fn failed_close_or_expired_authority_never_writes_preferences() {
    for acknowledged in [true, false] {
        let (_tx, _scheduler, stop) = inbox::<()>();
        let api = Preferences(Mutex::default());
        let mut m = Machine::<()>::with_session(Uuid::from_u128(1));
        assert!(m.confirm_close(m.epoch(), true));
        let selection = m.select().unwrap();
        assert_eq!(m.confirm_close(selection, acknowledged), acknowledged);
        assert!(
            stop.preferences(m.state(10), &api, &Intent::Auto, None, || false)
                .await
                .is_err()
        );
        assert_eq!(
            stop.preferences(m.state(11), &api, &Intent::Auto, None, || true)
                .await
                .is_ok(),
            acknowledged
        );
        let trace = api.0.into_inner().unwrap();
        if acknowledged {
            assert_eq!(trace, ["get", "patch", "confirm"]);
        } else {
            assert!(trace.is_empty());
            assert_eq!(m.state(12), State::Unknown);
        }
    }
}

#[test]
fn every_session_starts_locked_without_a_deadline() {
    let epoch = |id, generation| Epoch {
        session: Uuid::from_u128(id),
        generation,
    };
    assert!(session::<()>(epoch(123, 1)).is_err());
    assert!(session::<()>(epoch(0, 0)).is_err());
    let fresh = session::<()>(epoch(123, 0)).unwrap();
    assert_eq!(fresh.state(100), State::Locked);
    assert_eq!(fresh.deadline(), None);
}

struct Record {
    root: tempfile::TempDir,
    path: PathBuf,
    owner: u32,
}
impl Record {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let record = Self {
            path: root.path().join("intent.json"),
            owner: root.path().metadata().unwrap().uid(),
            root,
        };
        record.directory(0o700);
        record
    }
    fn directory(&self, mode: u32) {
        fs::set_permissions(self.root.path(), fs::Permissions::from_mode(mode)).unwrap();
    }
    fn start(&self, mode: Mode, configured: &Intent) -> Result<Option<Goal>, &'static str> {
        at_start(mode, configured, &self.path, self.owner)
    }
}
fn pinned(id: &str) -> Intent {
    Intent::Pinned(id.into())
}

#[test]
fn manual_start_discards_a_choice_or_fails_before_dispatch() {
    let record = Record::new();
    status::save(&record.path, &Choice::Selected(Intent::Auto)).unwrap();
    record.directory(0o755);
    assert!(record.start(Mode::Manual, &Intent::Auto).is_err());
    assert!(record.path.exists());
    record.directory(0o700);
    for _ in 0..2 {
        assert!(record.start(Mode::Manual, &Intent::Auto).unwrap().is_none());
        assert!(!record.path.exists());
    }
}

#[test]
fn automatic_start_repeats_a_permitted_choice_but_never_opens_a_lock() {
    let record = Record::new();
    let wanted = |configured: &Intent| {
        record
            .start(Mode::Auto, configured)
            .unwrap()
            .map(|goal| goal.intent().clone())
    };
    assert!(wanted(&Intent::Auto) == Some(Intent::Auto));
    assert!(wanted(&pinned("node1")) == Some(pinned("node1")));
    status::save(&record.path, &Choice::Selected(pinned("node2"))).unwrap();
    assert!(wanted(&Intent::Auto) == Some(pinned("node2")));
    assert!(wanted(&pinned("node1")) == Some(pinned("node1")));
    status::save(&record.path, &Choice::Locked).unwrap();
    assert!(wanted(&Intent::Auto).is_none());
    assert!(wanted(&pinned("node1")).is_none());
    fs::write(&record.path, "damaged").unwrap();
    assert!(wanted(&Intent::Auto).is_none());
}

#[test]
fn only_an_automatic_goal_moves_after_consecutive_rejections() {
    for (intent, moves) in [(Intent::Auto, true), (pinned("node1"), false)] {
        let mut goal = Goal::new(intent);
        for _ in 0..2 {
            goal.reject();
        }
        goal.verified();
        for _ in 0..2 {
            goal.reject();
            assert!(!goal.exhausted());
        }
        goal.reject();
        assert_eq!(goal.exhausted(), moves);
    }
    let mut goal = Goal::new(Intent::Auto);
    for id in ["node2", "node3"] {
        for _ in 0..3 {
            goal.reject();
        }
        assert!(goal.exhausted());
        goal.replace(id.into());
        assert!(!goal.exhausted());
        assert!(*goal.intent() == pinned(id));
    }
}

struct Effects {
    on_submit: Option<Box<dyn FnOnce()>>,
    now: u64,
    awake: u64,
    profile: Stamp,
    fence: Fence,
    trace: Vec<(u64, &'static str)>,
    until: Option<u64>,
    fault: &'static str,
}
impl Effects {
    fn advance(&mut self, ms: u64) {
        self.now += ms;
        self.awake += ms;
    }
}
impl Backend for Effects {
    fn resolver_matches(&self, path: &Path) -> bool {
        path.resolver_stamp == self.profile
    }
    fn now(&self) -> u64 {
        self.now
    }
    fn live(&self) -> bool {
        self.fault != "socket" && continuous((0, 0), (self.now, self.awake))
    }
    fn profile(&self) -> Result<Stamp, &'static str> {
        Ok(self.profile)
    }
    fn events(&self) -> Result<Uuid, &'static str> {
        if self.fault == "loss" {
            Err(FAILED)
        } else {
            Ok(Uuid::from_u128(7))
        }
    }
    async fn path(&self) -> Result<Observed, &'static str> {
        Ok(Observed {
            events: self.events()?,
            path: Path {
                index: 9,
                uplink: 2,
                gateway4: "192.0.2.1".parse().unwrap(),
                gateway6: "fe80::1".parse().unwrap(),
                resolver_stamp: self.profile,
                v4: "100.64.0.2".parse().unwrap(),
                v6: "fd7a:115c:a1e0::2".parse().unwrap(),
                resolver: DNS4.into(),
            },
        })
    }
    async fn inspect(&mut self, _: Option<Binding>) -> Result<Option<Entry>, &'static str> {
        self.trace.push((self.now, "read"));
        Ok(self.until.filter(|end| *end > self.now).map(|end| Entry {
            index: 9,
            ttl_ms: 6000,
            remaining_ms: end - self.now,
            rounding_ms: 20,
        }))
    }
    async fn write(&mut self, change: Change) -> Result<Option<Entry>, &'static str> {
        let flight = self.fence.enter()?;
        assert!(self.fence.enter().is_err());
        match change {
            Change::Close => {
                self.trace.push((self.now, "close"));
                flight.reaped();
                self.advance(20);
                if self.fault == "close" {
                    return Err(FAILED);
                }
                self.until = None;
                self.trace.push((self.now, "confirmed"));
            }
            Change::Install { binding, ttl_ms } => {
                assert_eq!(binding.events, Uuid::from_u128(7));
                assert_eq!((binding.index, ttl_ms), (9, 6000));
                self.trace.push((self.now, "submit"));
                if let Some(lock) = self.on_submit.take() {
                    lock();
                    assert!(self.fence.enter().is_err());
                }
                if self.fault == "unreaped" {
                    self.now += 800;
                    self.trace.push((self.now, "fenced"));
                    return Err(FAILED);
                }
                flight.reaped();
                self.advance(if self.fault == "late" { 2100 } else { 30 });
                self.until = Some(self.now + ttl_ms);
                self.trace.push((self.now, "installed"));
                self.advance(20);
                if self.fault == "lost reply" {
                    return Err(FAILED);
                }
            }
        }
        self.inspect(self.until.map(|_| Binding {
            gateway: "192.0.2.1".parse().unwrap(),
            index: 9,
            events: Uuid::from_u128(7),
        }))
        .await
    }
}
async fn prepare() -> (Effects, Writer, Proof) {
    let profile = serde_json::from_str(
        r#"{"device":1,"inode":2,"length":32,"change":[1,1],"modified":[1,1]}"#,
    )
    .unwrap();
    let mut b = Effects {
        on_submit: None,
        now: 80,
        awake: 80,
        profile,
        fence: Fence::new(),
        trace: vec![],
        until: None,
        fault: "",
    };
    let mut w = Writer::start(&mut b).await.unwrap();
    let proof = Proof {
        ticket: Ticket {
            epoch: w.epoch(),
            attempt: 1,
            start_ms: b.now,
        },
        profile,
        path: b.path().await.unwrap().path,
    };
    w.handle(&mut b, Request::Prepare { proof }).await.unwrap();
    b.advance(1000);
    (b, w, proof)
}
fn submit(proof: Proof) -> Request {
    Request::Submit {
        proof,
        ttl_ms: 6000,
    }
}

#[tokio::test]
async fn stopped_controller_and_status_cannot_extend_the_timer() {
    let (mut b, mut w, proof) = prepare().await;
    let Receipt::Installed { until, .. } = w.handle(&mut b, submit(proof)).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        b.trace,
        [
            (80, "close"),
            (100, "confirmed"),
            (100, "read"),
            (100, "read"),
            (1100, "read"),
            (1100, "submit"),
            (1130, "installed"),
            (1150, "read")
        ]
    );
    assert_eq!(until, 7060);
    assert_eq!(b.until, Some(7130));
    assert!(b.until.unwrap() + 20 <= lease::deadline(proof.ticket.start_ms).unwrap());
    let epoch = w.epoch();
    for _ in 0..11 {
        b.advance(500);
        assert_eq!(
            w.handle(&mut b, Request::Inspect { epoch }).await.unwrap(),
            Receipt::Status {
                epoch,
                until: Some(until)
            }
        );
        assert_eq!(b.until, Some(7130));
    }
    b.advance(410);
    assert!(w.handle(&mut b, Request::Inspect { epoch }).await.is_err());
    assert!(b.trace.ends_with(&[(7080, "confirmed"), (7080, "read")]));
    assert!(b.until.is_none());
}

#[tokio::test]
async fn socket_event_loss_and_resume_retire_even_without_an_operator() {
    for fault in ["socket", "loss", "suspend", "expired"] {
        let (mut b, mut w, proof) = prepare().await;
        w.handle(&mut b, submit(proof)).await.unwrap();
        b.fault = fault;
        b.advance(500);
        if fault == "suspend" {
            b.now += 101;
        }
        if fault == "expired" {
            b.advance(6000);
        }
        let detected = b.now;
        let epoch = w.epoch();
        assert!(w.handle(&mut b, Request::Inspect { epoch }).await.is_err());
        assert!(b.trace.ends_with(&[
            (detected, "close"),
            (detected + 20, "confirmed"),
            (detected + 20, "read")
        ]));
        b.fault = "";
        assert!(w.handle(&mut b, submit(proof)).await.is_err());
        assert!(b.until.is_none());
    }
    assert!(!continuous((10, 20), (9, 21)));
    assert!(!continuous((10, 20), (1000, 19)));
}

#[tokio::test]
async fn lost_reply_late_commit_and_ambiguous_cleanup_are_never_ready() {
    for fault in ["late", "lost reply", "unreaped"] {
        let (mut b, mut w, proof) = prepare().await;
        b.fault = fault;
        assert!(w.handle(&mut b, submit(proof)).await.is_err());
        if fault == "unreaped" {
            assert_eq!(b.trace.last(), Some(&(1900, "fenced")));
            assert!(w.retire(&mut b).await.is_err());
            assert!(b.fence.enter().is_err());
            assert_eq!(b.trace.last(), Some(&(1900, "fenced")));
        } else {
            let end = if fault == "late" { 3240 } else { 1170 };
            assert!(
                b.trace
                    .ends_with(&[(end - 20, "close"), (end, "confirmed"), (end, "read")])
            );
            assert!(b.until.is_none());
        }
    }
}

#[tokio::test]
async fn lock_waits_for_the_only_writer_and_failed_close_cannot_acknowledge() {
    let (tx, mut scheduler, stop) = inbox();
    let (mut b, mut w, proof) = prepare().await;
    let epoch = Epoch {
        generation: 1,
        ..w.epoch()
    };
    // Queue while the only writer owns the transaction. A lock signal must
    // not drop that transaction, even if the caller now discards the reply.
    let urgent = tx.connection();
    b.on_submit = Some(Box::new(move || urgent.offer(epoch, true).unwrap()));
    let submitted = w.handle(&mut b, submit(proof));
    assert!(matches!(submitted.await, Ok(Receipt::Installed { .. })));
    assert!(stop.pending());
    let Dispatch::Lock(close) = scheduler
        .next(ready(Ok(())), ready(()), ready(()))
        .await
        .unwrap()
    else {
        panic!()
    };
    b.fault = "close";
    assert!(
        w.handle(&mut b, Request::Close { epoch: close })
            .await
            .is_err()
    );
    assert_eq!(b.until, Some(7130));
    assert!(
        b.trace
            .ends_with(&[(1150, "read"), (1150, "close"), (1170, "close")])
    );
    b.fault = "";
    assert!(w.handle(&mut b, submit(proof)).await.is_err());
    assert!(b.until.is_none());
    assert_eq!(
        b.trace.iter().filter(|(_, name)| *name == "submit").count(),
        1
    );
}

#[tokio::test]
async fn lost_public_reply_signals_session_fault_even_when_client_process_lives() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::{net::UnixStream, sync::Notify};
    use vpn_egress_guard::{
        platform::{
            control::{self, Permit},
            wire,
        },
        protocol::control::{Command, Operation, Request, Response, Role},
    };
    #[derive(Default)]
    struct Server {
        seen: Notify,
        disconnected: Notify,
        failed: AtomicBool,
    }
    impl control::Backend for Server {
        fn role(&self, _: u32) -> Role {
            Role::Operator
        }
        fn delivery_failed(&self) {
            self.failed.store(true, Ordering::SeqCst);
        }
        async fn execute(&self, permit: Permit, _: Command) -> Response {
            assert!(permit.valid(Operation::Verify));
            self.seen.notify_one();
            self.disconnected.notified().await;
            assert!(!permit.valid(Operation::Verify));
            Response::Ok {}
        }
    }
    let server = Server::default();
    let (mut client, socket) = UnixStream::pair().unwrap();
    let disconnect = async {
        wire::send(
            &mut client,
            &Request {
                version: 1,
                command: Command::Verify {},
            },
        )
        .await
        .unwrap();
        server.seen.notified().await;
        drop(client);
        server.disconnected.notify_one();
    };
    let (_, delivery) = tokio::join!(disconnect, control::handle(socket, &server));
    assert!(delivery.is_err());
    assert!(server.failed.load(Ordering::SeqCst));
}
