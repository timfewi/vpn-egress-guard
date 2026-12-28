//! Boot and runtime ownership. Both must hold the same exclusive fence.
use crate::{
    domain::{
        identity::{Observed, Stamp},
        lease::continuous,
        policy::{CONTROLLER, Links, TUNNEL, WORKER},
    },
    enforcement::{
        nft::Filter,
        readback::Identity,
        worker::{Backend, Binding, Budget, Change, Entry, Writer},
    },
    platform::{
        clock::{boottime, sample},
        files,
        private_channel::{read, send},
        profile::RuntimeProfile,
        routes,
        watch::Monitor,
        wire::{self, Peer},
    },
    protocol::worker::{FAILED, Receipt, Request, SOCKET},
};
use rustix::{
    fs::{FlockOperation, Mode, OFlags, flock},
    io::{FdFlags, fcntl_setfd},
    net::netdevice::{index_to_name, name_to_index},
    process::geteuid,
};
use std::{
    fs::File,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    time::{interval, timeout},
};
use uuid::Uuid;

const LOCK: &str = "/run/vpn-guard.writer";
const ALARM: &str = "worker fault: closure required";
fn exclusive(create: bool) -> Result<File, &'static str> {
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if create {
        flags |= OFlags::CREATE;
    }
    let file =
        File::from(rustix::fs::open(LOCK, flags, Mode::from_raw_mode(0o644)).map_err(|_| FAILED)?);
    let metadata = file.metadata().map_err(|_| FAILED)?;
    if metadata.uid() != 0
        || !metadata.is_file()
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
    {
        return Err(FAILED);
    }
    flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| FAILED)?;
    // Keep the flock on the same open file description across exec. Only the
    // two pinned helpers ever run here. On parent death even a late helper
    // must release the fence before a replacement owner can start.
    fcntl_setfd(&file, FdFlags::empty()).map_err(|_| FAILED)?;
    Ok(file)
}
fn links(early: bool) -> Result<Links, &'static str> {
    let fixed = if early {
        "/run/credentials/vpn-egress-guard-init.service/links"
    } else {
        "/run/credentials/vpn-egress-guard-worker.service/links"
    };
    read_links(fixed)
}

fn read_links(fixed: &str) -> Result<Links, &'static str> {
    let bytes = files::offline(fixed.as_ref(), 8192).map_err(|_| FAILED)?;
    let links: Links = crate::protocol::object(&bytes)?;
    links.valid().then_some(links).ok_or(FAILED)
}
fn run(future: impl Future<Output = Result<(), &'static str>>) -> Result<(), &'static str> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| FAILED)?
        .block_on(future)
}

pub fn guard(args: &[String]) -> Result<(), &'static str> {
    // Only the root router unit receives this credential. Never put the
    // address into a generated unit, the Nix store or the public socket.
    if args == ["router-address"] && geteuid().is_root() {
        let wiring = read_links("/run/credentials/vpn-egress-guard-router.service/links")?;
        println!("{}", wiring.dhcp.ok_or(FAILED)?.router);
        return Ok(());
    }
    let early = args == ["initialize"];
    if !early && args != ["close"] {
        return Err("invalid guard operation");
    }
    if !geteuid().is_root() {
        return Err(FAILED);
    }
    let _fence = exclusive(true)?;
    run(async {
        // Install and verify total drop before even decoding host wiring.
        Filter::new(None).reset().await?;
        if early {
            Filter::new(Some(links(true)?)).reset().await?;
        }
        Ok(())
    })
}

struct Linux<'a> {
    monitor: &'a Monitor,
    filter: &'a mut Filter,
    peer: Peer,
    channel: OwnedFd,
    clocks: (u64, u64),
}

/// Local SIOCGIFINDEX/SIOCGIFNAME queries on an existing AF_UNIX fd. Neither
/// a new socket family nor a name supplied by the controller is needed.
fn tunnel_index(channel: &OwnedFd) -> Result<u32, &'static str> {
    let index = name_to_index(channel, TUNNEL).map_err(|_| FAILED)?;
    if index <= 1 || index_to_name(channel, index).map_err(|_| FAILED)? != TUNNEL {
        return Err(FAILED);
    }
    Ok(index)
}

pub(super) struct Tunnel<'a> {
    pub(super) expected: Binding,
    index_before: u32,
    channel: &'a OwnedFd,
    monitor: &'a Monitor,
}
impl Linux<'_> {
    fn tunnel(&self, expected: Binding) -> Result<Tunnel<'_>, &'static str> {
        let index_before = tunnel_index(&self.channel)?;
        if expected.events.is_nil()
            || index_before != expected.index
            || expected.events != self.events()?
        {
            return Err(FAILED);
        }
        Ok(Tunnel {
            expected,
            index_before,
            channel: &self.channel,
            monitor: self.monitor,
        })
    }
}
impl Tunnel<'_> {
    pub(super) fn finish(self) -> Result<Identity, &'static str> {
        let index_after = tunnel_index(self.channel)?;
        if self.expected.events != self.monitor.stamp()? {
            return Err(FAILED);
        }
        Ok(Identity {
            expected_index: self.expected.index,
            index_before: self.index_before,
            index_after,
        })
    }
}

impl Backend for Linux<'_> {
    fn resolver_matches(&self, path: &crate::domain::identity::Path) -> bool {
        routes::same_resolver(path)
    }
    fn live(&self) -> bool {
        self.peer.uid() == Ok(CONTROLLER)
            && wire::connected(&self.channel)
            && continuous(self.clocks, sample())
    }
    fn now(&self) -> u64 {
        boottime()
    }
    fn profile(&self) -> Result<Stamp, &'static str> {
        let profile = RuntimeProfile::load()?;
        if profile.dhcp != self.monitor.dhcp {
            return Err(FAILED);
        }
        Ok(profile.stamp())
    }
    fn events(&self) -> Result<Uuid, &'static str> {
        self.monitor.stamp()
    }
    async fn path(&self) -> Result<Observed, &'static str> {
        routes::sample(self.monitor).await
    }
    async fn inspect(&mut self, expected: Option<Binding>) -> Result<Option<Entry>, &'static str> {
        let budget = Budget::new(sample(), false);
        let tunnel = expected.map(|binding| self.tunnel(binding)).transpose()?;
        self.filter.checked(budget, tunnel).await
    }
    async fn write(&mut self, change: Change) -> Result<Option<Entry>, &'static str> {
        match change {
            Change::Close => {
                self.filter.reset().await?;
                Ok(None)
            }
            Change::Install { binding, ttl_ms } => {
                let budget = Budget::new(sample(), true);
                let tunnel = self.tunnel(binding)?;
                if !self.live() {
                    return Err(FAILED);
                }
                self.filter.install(budget, tunnel, ttl_ms).await
            }
        }
    }
}

async fn session(
    s: &mut UnixStream,
    backend: &mut Linux<'_>,
    writer: &mut Writer,
    term: &mut tokio::signal::unix::Signal,
) -> Result<(), &'static str> {
    let mut changes = backend.monitor.subscribe();
    let mut tick = interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    if !backend.live() {
        return Err(FAILED);
    }
    send(
        s,
        Receipt::Closed {
            epoch: writer.epoch(),
        },
    )
    .await?;
    loop {
        // This select never drops an in-flight write or partial frame.
        let request: Request = tokio::select! {
            biased;
            _=term.recv()=>return Ok(()),
            available=wire::available(s)=>{
                available.map_err(|_|FAILED)?;
                timeout(Duration::from_millis(300),read(s)).await.map_err(|_|FAILED)??
            }
            _=tick.tick()=>{
                writer.handle(backend,Request::Inspect{epoch:writer.epoch()}).await?;
                tick.reset();
                continue;
            }
            changed=changes.changed()=>{
                if changed.is_err() || changes.borrow().is_none() || writer.guarding(){return Err(FAILED);}
                continue;
            }
        };
        let receipt = writer.handle(backend, request).await?;
        if !backend.live() {
            return Err(FAILED);
        }
        send(s, receipt).await?;
    }
}
async fn serve() -> Result<(), &'static str> {
    let mut term = signal(SignalKind::terminate()).map_err(|_| FAILED)?;
    let wiring = links(false)?;
    let dhcp = wiring.dhcp.clone();
    let mut filter = Filter::new(Some(wiring));
    filter.reset().await?;
    let monitor = Monitor::open(dhcp)?;
    // Private RuntimeDirectory is owned by this service account. No path
    // component is client-controlled. Replacing a stale socket needs the fence.
    if std::path::Path::new(SOCKET)
        .try_exists()
        .map_err(|_| FAILED)?
    {
        std::fs::remove_file(SOCKET).map_err(|_| FAILED)?;
    }
    let listener = UnixListener::bind(SOCKET).map_err(|_| FAILED)?;
    loop {
        let (mut stream, _) = tokio::select! {
            _=term.recv()=>return filter.reset().await,
            result=listener.accept()=>result.map_err(|_|FAILED)?,
        };
        let Ok(peer) = Peer::authenticate(&stream) else {
            continue;
        };
        if peer.uid() != Ok(CONTROLLER) {
            continue;
        }
        let mut backend = Linux {
            monitor: &monitor,
            filter: &mut filter,
            peer,
            channel: stream.as_fd().try_clone_to_owned().map_err(|_| FAILED)?,
            clocks: sample(),
        };
        let mut writer = Writer::start(&mut backend).await?;
        let result = session(&mut stream, &mut backend, &mut writer, &mut term).await;
        drop(stream);
        // No subsequent client can be accepted before a confirmed close.
        if writer.retire(&mut backend).await.is_err() {
            eprintln!("{ALARM}");
            Filter::new(None).reset().await?;
            return Err(FAILED);
        }
        if result.is_ok() {
            return Ok(());
        }
        eprintln!("{ALARM}");
        monitor.stamp()?;
    }
}

pub fn worker() -> Result<(), &'static str> {
    if geteuid().as_raw() != WORKER {
        return Err(FAILED);
    }
    let _fence = exclusive(false)?;
    run(async {
        let result = serve().await;
        if result.is_err() {
            eprintln!("{ALARM}");
            Filter::new(None).reset().await?;
        }
        result
    })
}
