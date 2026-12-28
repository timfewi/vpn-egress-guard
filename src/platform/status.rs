//! Observation only. Neither record can restore evidence or grant authority.
//! Callers supply fixed paths under trusted ancestors and serialize writers.
use crate::{
    domain::{
        machine::State,
        profile::{Choice, Intent, valid_id},
    },
    platform::files,
    protocol::status::{Export, TTL, evaluate, tag},
};
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, statat, unlinkat};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    ffi::OsStr,
    fs::{File, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
use uuid::Uuid;

const LIMIT: u64 = 512;
const ERROR: &str = "storage unavailable";
type Result<T, E = &'static str> = std::result::Result<T, E>;

pub fn boot() -> Result<Uuid> {
    let bytes = files::offline(Path::new("/proc/sys/kernel/random/boot_id"), 64)
        .map_err(|_| "boot unavailable")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "boot unavailable")?;
    let id = Uuid::parse_str(text.trim_end()).map_err(|_| "boot unavailable")?;
    (!id.is_nil()).then_some(id).ok_or("boot unavailable")
}

pub fn publish(
    path: &Path,
    boot: Uuid,
    now: u64,
    state: State,
    deadline: Option<u64>,
) -> Result<()> {
    let limit = now.saturating_add(TTL);
    let expires_ms = if state == State::Ready {
        deadline.unwrap_or(now).min(limit)
    } else {
        limit
    };
    // Replace even a previously fresh Ready when acknowledgement is missing.
    let state = evaluate(state, !boot.is_nil(), expires_ms.saturating_sub(now));
    replace(
        path,
        PUBLIC,
        &Export {
            version: 1,
            boot_tag: tag(boot),
            issued_ms: now,
            expires_ms,
            state,
        },
    )
}

pub(crate) fn export(path: &Path, owner: u32) -> Option<Export> {
    load(path, PUBLIC, owner)
}
/// An explicit null records a lock. An absent key is not canonical.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: u8,
    intent: Option<Intent>,
}

fn valid(intent: &Intent) -> bool {
    match intent {
        Intent::Auto => true,
        Intent::Pinned(id) => valid_id(id),
    }
}

pub fn save(path: &Path, choice: &Choice) -> Result<()> {
    let intent = match choice {
        Choice::Locked => None,
        Choice::Selected(intent) if valid(intent) => Some(intent.clone()),
        Choice::Selected(_) => return Err("invalid intent"),
    };
    replace(path, PRIVATE, &Saved { version: 1, intent })
}

/// Only a missing file means that no choice was made. Anything unreadable
/// may have been a lock and must not be treated as absent.
pub fn restore(path: &Path, owner: u32) -> Result<Option<Choice>> {
    let (dir, name) = parent(path, PRIVATE)?;
    if let Err(rustix::io::Errno::NOENT) = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        return Ok(None);
    }
    let saved: Saved = load(path, PRIVATE, owner).ok_or(ERROR)?;
    if saved.version != 1 || !saved.intent.as_ref().is_none_or(valid) {
        return Err(ERROR);
    }
    Ok(Some(saved.intent.map_or(Choice::Locked, Choice::Selected)))
}

pub fn forget(path: &Path) -> Result<()> {
    let (dir, name) = parent(path, PRIVATE)?;
    match unlinkat(&dir, name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => dir.sync_all().map_err(|_| ERROR),
        Err(_) => Err(ERROR),
    }
}

#[derive(Clone, Copy)]
struct Modes {
    dir: u32,
    file: u32,
}
const PUBLIC: Modes = Modes {
    dir: 0o755,
    file: 0o644,
};
const PRIVATE: Modes = Modes {
    dir: 0o700,
    file: 0o600,
};

fn parent(path: &Path, modes: Modes) -> Result<(File, &OsStr)> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir =
        File::from(open(path.parent().ok_or(ERROR)?, flags, Mode::empty()).map_err(|_| ERROR)?);
    if dir.metadata().map_err(|_| ERROR)?.mode() & 0o7777 != modes.dir {
        return Err(ERROR);
    }
    Ok((dir, path.file_name().ok_or(ERROR)?))
}

fn load<T: DeserializeOwned + Serialize>(path: &Path, modes: Modes, owner: u32) -> Option<T> {
    let (dir, name) = parent(path, modes).ok()?;
    if dir.metadata().ok()?.uid() != owner {
        return None;
    }
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let current = || {
        openat(&dir, name, flags, Mode::empty())
            .ok()
            .map(File::from)
    };
    let file = current()?;
    let stamp = |file: &File| {
        let m = file.metadata().ok()?;
        (m.is_file()
            && m.uid() == owner
            && m.nlink() == 1
            && m.mode() & 0o7777 == modes.file
            && m.len() <= LIMIT)
            .then_some((m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec()))
    };
    let before = stamp(&file)?;
    let mut bytes = Vec::new();
    (&file).take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != before.2 || stamp(&file)? != before || stamp(&current()?)? != before {
        return None;
    }
    // Only accept our canonical encoding, not serde's positional struct or
    // object-shaped unit variant alternatives.
    let value: T = serde_json::from_slice(&bytes).ok()?;
    (serde_json::to_vec(&value).ok()? == bytes).then_some(value)
}

fn replace(path: &Path, modes: Modes, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| ERROR)?;
    if bytes.len() as u64 > LIMIT {
        return Err(ERROR);
    }
    let (dir, name) = parent(path, modes)?;
    let tmp = format!(".{}.tmp", Uuid::new_v4());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut file = File::from(
        openat(&dir, tmp.as_str(), flags, Mode::from_bits_truncate(0o600)).map_err(|_| ERROR)?,
    );
    let result = (|| {
        let meta = file.metadata().map_err(|_| ERROR)?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != dir.metadata().map_err(|_| ERROR)?.uid()
        {
            return Err(ERROR);
        }
        file.write_all(&bytes).map_err(|_| ERROR)?;
        file.set_permissions(Permissions::from_mode(modes.file))
            .map_err(|_| ERROR)?;
        file.sync_all().map_err(|_| ERROR)?;
        renameat(&dir, tmp.as_str(), &dir, name).map_err(|_| ERROR)
    })();
    if result.is_err() {
        let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
    }
    result?;
    dir.sync_all().map_err(|_| ERROR)
}
