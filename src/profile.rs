//! Parsing is independent of permission to activate the profile.
use crate::files::{self, Stamp};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const LIMIT: u64 = 16 * 1024;
const PATH: &[&str] = &["etc", "vpn-egress-guard", "profile.toml"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema {
    schema_version: u32,
    enabled: bool,
    provider: String,
    policy: String,
    selection: String,
    exit_id: Option<String>,
}

#[derive(PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Intent {
    Auto,
    Pinned(String),
}

pub fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[derive(PartialEq, Eq, Clone)]
pub struct Profile {
    enabled: bool,
    selection: Intent,
}

impl Profile {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() as u64 > LIMIT {
            return Err("profile too large");
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid encoding")?;
        let input: Schema = toml::from_str(text).map_err(|_| "invalid profile schema")?;
        if input.schema_version != 1 {
            return Err("unsupported profile version");
        }
        if input.provider != "tailscale-mullvad" || input.policy != "strict" {
            return Err("unsupported policy");
        }
        let selection = match (input.selection.as_str(), input.exit_id) {
            ("auto", None) => Intent::Auto,
            ("pinned", Some(id)) if valid_id(&id) => Intent::Pinned(id),
            _ => return Err("invalid selection"),
        };
        Ok(Self {
            enabled: input.enabled,
            selection,
        })
    }

    pub fn enabled_intent(&self) -> Result<&Intent, &'static str> {
        self.enabled
            .then_some(&self.selection)
            .ok_or("profile disabled")
    }
}

pub fn validate(path: &Path) -> Result<(), &'static str> {
    let bytes = files::offline(path, LIMIT).map_err(files::FileError::message)?;
    Profile::parse(&bytes).map(|_| ())
}

/// Never deserialized from a request, simulated principal or saved intent.
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeProfile {
    intent: Intent,
    stamp: Stamp,
}

impl RuntimeProfile {
    pub fn load() -> Result<Self, &'static str> {
        let (bytes, stamp) = files::system_file(PATH, LIMIT).map_err(files::FileError::message)?;
        let intent = Profile::parse(&bytes)?.enabled_intent()?.clone();
        Ok(Self { intent, stamp })
    }
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    pub fn stamp(&self) -> Stamp {
        self.stamp
    }
}
