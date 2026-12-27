//! Bounded regular files. Only the caller knows the trust anchor and owner.
use rustix::fs::{Mode, OFlags, openat};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileError {
    Unavailable,
    Unsafe,
    TooLarge,
    Replaced,
}

impl FileError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "file unavailable",
            Self::Unsafe => "unsafe file",
            Self::TooLarge => "file too large",
            Self::Replaced => "file changed",
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stamp {
    device: u64,
    inode: u64,
    length: u64,
    change: (i64, i64),
    modified: (i64, i64),
}

fn stamp(file: &File, owner: u32, directory: bool) -> Result<Stamp, FileError> {
    let m = file.metadata().map_err(|_| FileError::Unavailable)?;
    if m.uid() != owner
        || m.mode() & 0o022 != 0
        || (if directory {
            !m.is_dir()
        } else {
            !m.is_file() || m.nlink() != 1 || m.mode() & 0o7111 != 0
        })
    {
        return Err(FileError::Unsafe);
    }
    Ok(Stamp {
        device: m.dev(),
        inode: m.ino(),
        length: m.len(),
        change: (m.ctime(), m.ctime_nsec()),
        modified: (m.mtime(), m.mtime_nsec()),
    })
}

fn bounded(file: &File, limit: u64) -> Result<Vec<u8>, FileError> {
    let meta = file.metadata().map_err(|_| FileError::Unavailable)?;
    if !meta.is_file() {
        return Err(FileError::Unsafe);
    }
    if meta.len() > limit {
        return Err(FileError::TooLarge);
    }
    let mut bytes = vec![];
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| FileError::Unavailable)?;
    if bytes.len() as u64 > limit {
        return Err(FileError::TooLarge);
    }
    Ok(bytes)
}

fn flags() -> OFlags {
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY
}

/// The offline reader returns untrusted bytes, never runtime policy.
pub fn offline(path: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let fd = rustix::fs::open(path, flags(), Mode::empty()).map_err(|_| FileError::Unavailable)?;
    bounded(&File::from(fd), limit)
}

fn walk(root: &File, parts: &[&str], owner: u32) -> Result<(File, Vec<Stamp>), FileError> {
    let mut file = root.try_clone().map_err(|_| FileError::Unavailable)?;
    let mut stamps = vec![stamp(&file, owner, true)?];
    if parts.is_empty() {
        return Err(FileError::Unsafe);
    }
    for (i, &part) in parts.iter().enumerate() {
        if part.is_empty() || matches!(part, "." | "..") || part.contains('/') {
            return Err(FileError::Unsafe);
        }
        let dir = i + 1 < parts.len();
        let mut mode = flags();
        if dir {
            mode |= OFlags::DIRECTORY;
        }
        file = File::from(
            openat(&file, part, mode, Mode::empty()).map_err(|_| FileError::Unavailable)?,
        );
        stamps.push(stamp(&file, owner, dir)?);
    }
    Ok((file, stamps))
}

/// A held descriptor and a plan to re-walk the same names at read completion.
/// Even a validated read here is not a credential and cannot activate policy.
pub struct CheckedFile<'a> {
    root: &'a File,
    parts: &'a [&'a str],
    owner: u32,
    file: File,
    stamps: Vec<Stamp>,
}

impl<'a> CheckedFile<'a> {
    pub fn open(root: &'a File, parts: &'a [&'a str], owner: u32) -> Result<Self, FileError> {
        let (file, stamps) = walk(root, parts, owner)?;
        Ok(Self {
            root,
            parts,
            owner,
            file,
            stamps,
        })
    }

    pub fn read(self, limit: u64) -> Result<(Vec<u8>, Stamp), FileError> {
        let bytes = bounded(&self.file, limit)?;
        let end = stamp(&self.file, self.owner, false)?;
        let (_, current) =
            walk(self.root, self.parts, self.owner).map_err(|_| FileError::Replaced)?;
        if self.stamps != current
            || current.last() != Some(&end)
            || end.length != bytes.len() as u64
        {
            return Err(FileError::Replaced);
        }
        Ok((bytes, end))
    }
}

pub(crate) fn system_file(parts: &[&str], limit: u64) -> Result<(Vec<u8>, Stamp), FileError> {
    let root = File::open("/").map_err(|_| FileError::Unavailable)?;
    CheckedFile::open(&root, parts, 0)?.read(limit)
}
