//! Privileged entry points and the controller side of the private channel.
use crate::{
    files, lease,
    machine::{Epoch, Ticket},
    nft::Filter,
    policy::{CONTROLLER, Links, WORKER},
    profile::RuntimeProfile,
    routes::{self, Observed},
    watch::Monitor,
    wire::{self, Peer},
    worker::{Backend, Change, Entry, FAILED, Proof, Receipt, Request, Writer},
};
use rustix::{
    fs::{FlockOperation, Mode, OFlags, flock},
    process::geteuid,
};
use serde::{Deserialize, Serialize};
use std::{fs::File, os::unix::fs::MetadataExt, time::Duration};
use tokio::{
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    time::{interval, timeout},
};
use uuid::Uuid;

const SOCKET: &str = "/run/vpn-guard-worker/control.sock";
const LOCK: &str = "/run/vpn-guard.writer";
const ALARM: &str = "worker fault: closure required";
const EXCHANGE: Duration = Duration::from_millis(2800);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    version: u8,
    message: T,
}
async fn send<T: Serialize>(s: &mut UnixStream, message: T) -> Result<(), &'static str> {
    timeout(
        Duration::from_millis(300),
        wire::send(
            s,
            &Envelope {
                version: 1,
                message,
            },
        ),
    )
    .await
    .map_err(|_| FAILED)?
}
async fn read<T: serde::de::DeserializeOwned + Serialize>(
    s: &mut UnixStream,
) -> Result<T, &'static str> {
    let envelope: Envelope<T> = wire::receive(s).await?;
    if envelope.version != 1 {
        return Err(FAILED);
    }
    Ok(envelope.message)
}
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
    Ok(file)
}
fn links(early: bool) -> Result<Links, &'static str> {
    let fixed = if early {
        "/run/credentials/vpn-controller-guard.service/links"
    } else {
        "/run/credentials/vpn-controller-worker.service/links"
    };
    let bytes = files::offline(fixed.as_ref(), 8192).map_err(|_| FAILED)?;
    let links: Links = crate::object(&bytes)?;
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
}
impl Backend for Linux<'_> {
    fn live(&self) -> bool {
        self.peer.uid() == Ok(CONTROLLER)
    }
    fn now(&self) -> u64 {
        lease::boottime()
    }
    fn profile(&self) -> Result<files::Stamp, &'static str> {
        Ok(RuntimeProfile::load()?.stamp())
    }
    fn events(&self) -> Result<Uuid, &'static str> {
        self.monitor.stamp()
    }
    async fn path(&self) -> Result<Observed, &'static str> {
        routes::sample(self.monitor).await
    }
    async fn inspect(&mut self) -> Result<Option<Entry>, &'static str> {
        self.filter.inspect().await
    }
    async fn write(&mut self, change: Change) -> Result<Option<Entry>, &'static str> {
        match change {
            Change::Close => {
                self.filter.reset().await?;
                Ok(None)
            }
            Change::Install { index, ttl_ms } => self.filter.install(index, ttl_ms).await,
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
            changed=changes.changed()=>{
                if changed.is_err() || changes.borrow().is_none() || writer.guarding(){return Err(FAILED);}
                continue;
            }
            _=tick.tick()=>{
                writer.handle(backend,Request::Inspect{epoch:writer.epoch()}).await?;
                continue;
            }
            available=wire::available(s)=>{
                available.map_err(|_|FAILED)?;
                timeout(Duration::from_millis(300),read(s)).await.map_err(|_|FAILED)??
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
    let mut filter = Filter::new(Some(links(false)?));
    filter.reset().await?;
    let monitor = Monitor::open()?;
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

/// Only controller orchestration can create the real client. A failed or
/// ambiguous exchange retires the stream rather than reusing its framing.
pub struct Client {
    socket: UnixStream,
    peer: Peer,
    valid: bool,
}
impl Client {
    pub async fn connect() -> Result<(Self, Epoch), &'static str> {
        if geteuid().as_raw() != CONTROLLER {
            return Err(FAILED);
        }
        timeout(EXCHANGE, async {
            let mut socket = UnixStream::connect(SOCKET).await.map_err(|_| FAILED)?;
            let peer = Peer::authenticate(&socket)?;
            if peer.uid() != Ok(WORKER) {
                return Err(FAILED);
            }
            let Receipt::Closed { epoch } = read(&mut socket).await? else {
                return Err(FAILED);
            };
            if epoch.generation != 0 || epoch.session.is_nil() {
                return Err(FAILED);
            }
            Ok((
                Self {
                    socket,
                    peer,
                    valid: true,
                },
                epoch,
            ))
        })
        .await
        .map_err(|_| FAILED)?
    }
    pub async fn lost(&self) {
        let _ = wire::available(&self.socket).await;
    }
    async fn exchange(&mut self, request: Request) -> Result<Receipt, &'static str> {
        if !self.valid || self.peer.uid() != Ok(WORKER) {
            return Err(FAILED);
        }
        self.valid = false;
        let result = timeout(EXCHANGE, async {
            send(&mut self.socket, request).await?;
            read(&mut self.socket).await
        })
        .await
        .map_err(|_| FAILED)??;
        self.valid = self.peer.uid() == Ok(WORKER);
        self.valid.then_some(result).ok_or(FAILED)
    }
    pub async fn close(&mut self, epoch: Epoch) -> Result<(), &'static str> {
        (self.exchange(Request::Close { epoch }).await? == Receipt::Closed { epoch })
            .then_some(())
            .ok_or(FAILED)
    }
    pub async fn inspect(&mut self, epoch: Epoch, until: Option<u64>) -> Result<(), &'static str> {
        (self.exchange(Request::Inspect { epoch }).await? == Receipt::Status { epoch, until })
            .then_some(())
            .ok_or(FAILED)
    }
    pub async fn prepare(&mut self, proof: Proof) -> Result<(), &'static str> {
        (self.exchange(Request::Prepare { proof }).await?
            == Receipt::Prepared {
                ticket: proof.ticket,
            })
        .then_some(())
        .ok_or(FAILED)
    }
    pub async fn submit(&mut self, proof: Proof) -> Result<u64, &'static str> {
        let Ticket { start_ms, .. } = proof.ticket;
        // Reserve transit and independent resampling time beyond the write
        // budget. The worker derives its own upper bound at submission.
        let ttl_ms =
            lease::remaining(start_ms, lease::boottime()).saturating_sub(500) / 1000 * 1000;
        if ttl_ms == 0 {
            return Err(FAILED);
        }
        match self.exchange(Request::Submit { proof, ttl_ms }).await? {
            Receipt::Installed { ticket, until } if ticket == proof.ticket => Ok(until),
            _ => Err(FAILED),
        }
    }
}
