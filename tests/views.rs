use rustix::{
    pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
    termios::{LocalModes, Winsize, tcgetattr, tcsetwinsize},
};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    process::{Child, Command as Program, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};
use vpn_egress_guard::{
    client::{
        picker::{Picker, Step, search},
        view::{self, Style},
    },
    controller::journal::Journal,
    domain::{
        diagnosis::{Check, Checks, Outcome, Reason},
        lease::Evidence,
        machine::State,
        profile::{Intent, Mode},
    },
    platform::{
        control::{self, Backend, Permit},
        terminal::{Key, keys},
    },
    protocol::control::{
        Code, Command, Details, Health, Listing, Node, Response, Role, Round, Selection,
    },
};

const PLAIN: Style = Style { color: false };

fn all(outcome: Outcome) -> Checks {
    Checks {
        path: outcome,
        exit: outcome,
        dns: outcome,
        ipv4: outcome,
        ipv6: outcome,
    }
}
fn ready() -> Details {
    Details {
        health: Health {
            phase: State::Ready,
            lease_remaining_seconds: 7,
        },
        mode: Mode::Auto,
        selection: Some(Selection::Pinned),
        exit: Some("lake-3".into()),
        round: Some(Round {
            checks: all(Outcome::Passed),
            age_seconds: 2,
        }),
        reason: None,
        retry_seconds: None,
    }
}
fn blocked(reason: Reason, retry_seconds: Option<u64>) -> Details {
    let mut checks = all(Outcome::Passed);
    if let Reason::Failed(check) = reason {
        checks.note(check, false);
    }
    checks.ipv6 = Outcome::Unknown;
    Details {
        health: Health {
            phase: State::Locked,
            lease_remaining_seconds: 0,
        },
        round: Some(Round {
            checks,
            age_seconds: 75,
        }),
        reason: Some(reason),
        retry_seconds,
        ..ready()
    }
}

#[test]
fn ready_view_names_the_exit_and_every_check() {
    assert_eq!(
        view::overview(&ready(), PLAIN),
        "VPN  READY

  Traffic      Verified VPN path
  Exit         lake-3 (pinned)
  Mode         Auto (reconnects by itself)

  Checks       IPv4 OK     IPv6 OK
               DNS  OK     Exit OK
  Last check   2s ago
  Lease        7s left, renews by itself
"
    );
}

#[test]
fn blocked_view_gives_a_reason_and_the_next_step() {
    let text = view::overview(&blocked(Reason::Failed(Check::Dns), Some(2)), PLAIN);
    for line in [
        "VPN  LOCKED",
        "  Traffic      Blocked",
        "  Checks       IPv4 OK     IPv6 --",
        "               DNS  FAIL   Exit OK",
        "  Last check   1m 15s ago",
        "  Reason       DNS check failed",
        "  Next         Checking again in 2s",
    ] {
        assert!(text.lines().any(|found| found == line), "{line}\n{text}");
    }
    assert!(!text.contains("Lease"));

    let held = Details {
        selection: None,
        exit: None,
        round: None,
        mode: Mode::Manual,
        ..blocked(Reason::Held, None)
    };
    let text = view::overview(&held, PLAIN);
    for part in [
        "None selected",
        "Manual (waits for a command)",
        "No current result",
        "Waiting for an operator",
        "Run vpnctl select or vpnctl verify",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
}

#[test]
fn an_unconfirmed_state_never_claims_blocked_or_verified_traffic() {
    let mut details = blocked(Reason::Enforcement, Some(0));
    details.health.phase = State::Unknown;
    for text in [
        view::overview(&details, PLAIN),
        view::unreachable("controller is not running", PLAIN),
    ] {
        assert!(text.starts_with("VPN  UNKNOWN\n"));
        assert!(!text.contains("Blocked") && !text.contains("Verified"));
    }
}

#[test]
fn color_changes_nothing_but_escape_sequences() {
    let details = blocked(Reason::NetworkChanged, Some(1));
    let mut text = view::overview(&details, Style { color: true });
    assert!(text.contains("\x1b[1;33mLOCKED\x1b[0m"));
    while let Some(start) = text.find('\x1b') {
        let end = start + text[start..].find('m').unwrap();
        text.replace_range(start..=end, "");
    }
    assert_eq!(text, view::overview(&details, PLAIN));
}

#[test]
fn journal_names_the_cause_and_forgets_other_targets() {
    let pin = |id: &str| Intent::Pinned(id.into());
    let mut journal = Journal::held();
    assert_eq!(journal.reason(), Some(Reason::Held));
    journal.aim(&pin("node1"));
    assert_eq!(journal.reason(), None);
    journal.sampled("lake-1");
    journal.passed(all(Outcome::Passed), 10);
    journal.changed();
    assert_eq!(journal.reason(), Some(Reason::NetworkChanged));

    let mut checks = all(Outcome::Passed);
    checks.note(Check::Dns, false);
    journal.failed(checks, 20);
    journal.changed();
    assert_eq!(journal.reason(), Some(Reason::Failed(Check::Dns)));
    journal.aim(&pin("node1"));
    assert_eq!(journal.exit(), Some("lake-1"));
    assert_eq!(journal.round(), Some((checks, 20)));

    journal.closed(Reason::Enforcement);
    journal.changed();
    assert_eq!(journal.reason(), Some(Reason::NetworkChanged));
    journal.failed(all(Outcome::Unknown), 30);
    assert_eq!(journal.reason(), Some(Reason::Incomplete));
    journal.unavailable(40);
    assert_eq!(journal.reason(), Some(Reason::Failed(Check::Exit)));

    journal.aim(&pin("node2"));
    assert!(journal.exit().is_none() && journal.round().is_none() && journal.reason().is_none());
}

#[test]
fn results_that_disagree_are_failures_even_if_each_passed() {
    let mut evidence = Evidence::parse(include_bytes!("../examples/evidence.json")).unwrap();
    let mut checks = all(Outcome::Passed);
    checks.refute(&evidence);
    assert_eq!(checks.failure(), None);
    evidence.identity = false;
    evidence.ipv4 = false;
    checks.refute(&evidence);
    assert_eq!(checks.failure(), Some(Check::Exit));
    assert_eq!(checks.ipv4, Outcome::Failed);
    assert_eq!(checks.dns, Outcome::Passed);
}

fn listing(names: &[&str]) -> Vec<Listing> {
    names
        .iter()
        .zip(1..)
        .map(|(name, handle)| Listing {
            handle,
            name: format!("{name}.mullvad.ts.net"),
        })
        .collect()
}

#[test]
fn a_country_prefix_hides_names_that_only_contain_it() {
    let names = ["xa-lake-1", "yb-xan-1", "yb-moor-1"];
    let found = |query| search(&names, |name| name, query);
    assert_eq!(found("xa"), [&"xa-lake-1"]);
    assert_eq!(found("XAN"), [&"yb-xan-1"]);
    assert_eq!(found("yb"), [&"yb-xan-1", &"yb-moor-1"]);
    assert_eq!(found("").len(), 3);
    assert!(found("zz").is_empty());

    let exits = listing(&names);
    let kept: Vec<_> = exits.iter().take(1).collect();
    let text = view::exits(&kept, exits.len(), Some("xa-lake-1"), PLAIN);
    assert!(text.starts_with("VPN exits  1 of 3\n"));
    assert!(text.contains("       1  xa-lake-1  (active)\n"));
    assert_eq!(
        view::exits(&[], 3, None, PLAIN),
        "VPN exits  none of 3 match\n"
    );
}

#[test]
fn picker_starts_at_the_active_exit_and_follows_the_search() {
    let exits = listing(&["yb-moor-1", "xa-lake-2", "xa-lake-1"]);
    let choose = |keys: &[Key], active| {
        let mut picker = Picker::new(&exits, active);
        for key in keys {
            match picker.press(*key, 2) {
                Step::Stay => (),
                Step::Cancel => return None,
                Step::Choose(name) => return Some(name),
            }
        }
        panic!("no decision")
    };
    let word = |text: &str| text.chars().map(Key::Char).collect::<Vec<_>>();
    let entered = |mut keys: Vec<Key>| {
        keys.push(Key::Enter);
        choose(&keys, None)
    };
    assert_eq!(
        choose(&[Key::Enter], Some("yb-moor-1")).unwrap(),
        "yb-moor-1"
    );
    assert_eq!(entered(vec![]).unwrap(), "auto");
    assert_eq!(entered(word("xa")).unwrap(), "xa-lake-1");
    assert_eq!(
        entered([word("xa"), vec![Key::Down]].concat()).unwrap(),
        "xa-lake-2"
    );
    assert_eq!(
        entered([word("xa"), vec![Key::PageDown, Key::PageDown]].concat()).unwrap(),
        "xa-lake-2"
    );
    assert_eq!(
        entered([word("zz"), vec![Key::Enter, Key::Clear], word("yb")].concat()).unwrap(),
        "yb-moor-1"
    );
    assert_eq!(choose(&[Key::Up, Key::Cancel], None), None);

    let mut picker = Picker::new(&exits, Some("yb-moor-1"));
    let drawn = picker.draw(6, PLAIN);
    assert_eq!(drawn.lines().count(), 6, "{drawn}");
    assert!(drawn.contains("> yb-moor-1  (active)"));
    picker.press(Key::Char('\u{7}'), 2);
    picker.press(Key::Char('z'), 2);
    assert!(picker.draw(6, PLAIN).contains("No exit matches"));
}

#[test]
fn keys_decode_without_leaking_unknown_sequences() {
    assert_eq!(
        keys(b"a\x1b[A\x1bOB\x1b[5~\x1b[6~\x1b[1;5C\x7f\x15\r"),
        [
            Key::Char('a'),
            Key::Up,
            Key::Down,
            Key::PageUp,
            Key::PageDown,
            Key::Backspace,
            Key::Clear,
            Key::Enter
        ]
    );
    assert_eq!(keys(b"\x1b"), [Key::Cancel]);
    assert_eq!(keys(b"\x03"), [Key::Cancel]);
    assert_eq!(keys("\u{e9}\x1b[".as_bytes()), []);
}

/// Answers like a controller and records the choice.
struct Peer(Mutex<Vec<String>>, Role);
impl Backend for Peer {
    fn role(&self, _: u32) -> Role {
        self.1
    }
    async fn execute(&self, _: Permit, command: Command) -> Response {
        match command {
            Command::Status {} => Response::Health {
                health: ready().health,
            },
            Command::Details {} => Response::Details { details: ready() },
            Command::List {} => Response::Candidates {
                candidates: listing(&["lake-3", "moor-1", "lake-1"]),
            },
            Command::Select {
                node: Node::Named { name },
            } => {
                self.0.lock().unwrap().push(name);
                Response::Ok {}
            }
            _ => Response::Error {
                code: Code::VerificationFailed,
            },
        }
    }
}

struct Service {
    root: tempfile::TempDir,
    peer: Arc<Peer>,
    _runtime: tokio::runtime::Runtime,
}
impl Service {
    fn start(role: Role) -> Self {
        let root = tempfile::tempdir().unwrap();
        let peer = Arc::new(Peer(Mutex::default(), role));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let backend = peer.clone();
        let _guard = runtime.enter();
        let listener = tokio::net::UnixListener::bind(root.path().join("control")).unwrap();
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = control::handle(stream, &*backend).await;
            }
        });
        Self {
            root,
            peer,
            _runtime: runtime,
        }
    }
    fn program(&self, args: &[&str]) -> Program {
        let mut program = Program::new(std::path::absolute(env!("CARGO_BIN_EXE_vpnctl")).unwrap());
        program
            .env_clear()
            .arg("--socket")
            .arg(self.root.path().join("control"))
            .args(args);
        program
    }
    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = self.program(args).output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap())
    }
}

#[test]
fn redirected_output_keeps_its_shape_and_human_output_is_opt_in() {
    let service = Service::start(Role::Operator);
    for (args, expected) in [
        (&["status"][..], "ready\n"),
        (
            &["--json", "status"],
            "{\"result\":\"health\",\"health\":{\"phase\":\"ready\",\"lease_remaining_seconds\":7}}\n",
        ),
        (&["list", "moor"], "2 moor-1.mullvad.ts.net\n"),
        (&["select", "lake-1"], "ok\n"),
    ] {
        assert_eq!(service.run(args), (true, expected.into()), "{args:?}");
    }
    assert_eq!(
        service.run(&["--human", "status"]),
        (true, view::overview(&ready(), PLAIN))
    );
    let (refused, text) = service.run(&["--human", "verify"]);
    assert!(!refused && text.contains("VPN  READY"));
    for args in [
        &["watch"][..],
        &["select"],
        &["--human", "select"],
        &["--json", "watch"],
        &["list", "a b"],
        &["details"],
    ] {
        assert_eq!(service.run(args), (false, String::new()), "{args:?}");
    }
}

#[test]
fn an_observer_sees_only_the_state() {
    let service = Service::start(Role::Observer);
    assert_eq!(
        service.run(&["--human", "status"]),
        (true, "VPN  READY\n".into())
    );
    assert_eq!(service.run(&["--human", "list"]), (false, String::new()));
}

struct Session {
    child: Child,
    master: File,
    slave: File,
    output: mpsc::Receiver<Vec<u8>>,
    seen: String,
}
impl Session {
    fn open(mut program: Program) -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = File::options()
            .read(true)
            .write(true)
            .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
            .open(name.to_str().unwrap())
            .unwrap();
        tcsetwinsize(
            &slave,
            Winsize {
                ws_row: 20,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .unwrap();
        let stream = || Stdio::from(slave.try_clone().unwrap());
        let child = program
            .stdin(stream())
            .stdout(stream())
            .stderr(stream())
            .spawn()
            .unwrap();
        let master = File::from(master);
        let mut reader = master.try_clone().unwrap();
        let (sender, output) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(count @ 1..) = reader.read(&mut buffer) {
                if sender.send(buffer[..count].to_vec()).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            master,
            slave,
            output,
            seen: String::new(),
        }
    }
    fn expect(&mut self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.seen.contains(text) {
            let left = deadline.saturating_duration_since(Instant::now());
            let bytes = self
                .output
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("missing {text:?} in {:?}", self.seen));
            self.seen.push_str(&String::from_utf8_lossy(&bytes));
        }
        let end = self.seen.find(text).unwrap() + text.len();
        self.seen.drain(..end);
    }
    fn press(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
    }
    fn single_key(&self) -> bool {
        !tcgetattr(&self.slave)
            .unwrap()
            .local_modes
            .intersects(LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG)
    }
    /// Every way out must hand back a usable terminal.
    fn finish(mut self) -> bool {
        let status = self.child.wait().unwrap();
        let modes = tcgetattr(&self.slave).unwrap().local_modes;
        assert!(modes.contains(LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG));
        status.success()
    }
}

#[test]
fn searching_in_a_terminal_selects_the_named_exit() {
    let service = Service::start(Role::Operator);
    let mut session = Session::open(service.program(&["select"]));
    session.expect("\x1b[?1049h");
    session.expect("> lake-3");
    session.expect("Esc to cancel");
    assert!(session.single_key());
    session.press(b"moo");
    session.expect("> moor-1");
    session.press(b"\r");
    session.expect("\x1b[?1049l");
    session.expect("Checking, this can take a few seconds");
    session.expect("Verified VPN path");
    session.expect("renews by itself");
    assert!(session.finish());
    assert_eq!(*service.peer.0.lock().unwrap(), ["moor-1"]);
}

#[test]
fn leaving_a_terminal_view_restores_it_and_changes_nothing() {
    let service = Service::start(Role::Operator);
    for (args, leave) in [
        (&["select"][..], &b"\x1b"[..]),
        (&["select"], b"\x03"),
        (&["watch"], b"q"),
        (&["watch"], b""),
    ] {
        let mut session = Session::open(service.program(args));
        session.expect(if args == ["watch"] {
            "Verified VPN path"
        } else {
            "Esc to cancel"
        });
        assert!(session.single_key());
        if leave.is_empty() {
            let pid = rustix::process::Pid::from_child(&session.child);
            rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        } else {
            session.press(leave);
        }
        session.expect("\x1b[?1049l");
        assert!(session.finish());
    }
    assert!(service.peer.0.lock().unwrap().is_empty());
}

#[test]
fn watch_reports_a_vanished_controller_instead_of_the_last_state() {
    let service = Service::start(Role::Operator);
    let mut session = Session::open(service.program(&["watch"]));
    session.expect("READY");
    std::fs::remove_file(service.root.path().join("control")).unwrap();
    session.expect("UNKNOWN");
    session.expect("controller is not running");
    session.press(b"q");
    assert!(session.finish());
}
