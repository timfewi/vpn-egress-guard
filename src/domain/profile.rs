//! Parsing is independent of permission to activate the profile.
use serde::{Deserialize, Serialize};
pub const LIMIT: u64 = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema {
    schema_version: u32,
    enabled: bool,
    provider: String,
    policy: String,
    mode: Option<String>,
    selection: String,
    exit_id: Option<String>,
    dhcp: Option<super::policy::DhcpProfile>,
}

/// Whether the controller opens verified access by itself or only on request.
/// Neither mode grants anything without a complete fresh verification.
#[derive(PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Auto,
    Manual,
}

#[derive(PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Intent {
    Auto,
    Pinned(String),
}

/// The operator's last durable decision, never evidence or a grant.
#[derive(PartialEq, Eq, Clone)]
pub enum Choice {
    Locked,
    Selected(Intent),
}

impl Intent {
    /// Only an automatic profile leaves the choice of exit to the operator.
    pub fn permits(&self, requested: &Intent) -> bool {
        matches!(self, Intent::Auto) || self == requested
    }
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
    pub dhcp: Option<super::policy::DhcpProfile>,
    pub mode: Mode,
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
        let mode = match input.mode.as_deref() {
            None | Some("auto") => Mode::Auto,
            Some("manual") => Mode::Manual,
            Some(_) => return Err("invalid mode"),
        };
        let selection = match (input.selection.as_str(), input.exit_id) {
            ("auto", None) => Intent::Auto,
            ("pinned", Some(id)) if valid_id(&id) => Intent::Pinned(id),
            _ => return Err("invalid selection"),
        };
        if input.dhcp.as_ref().is_some_and(|p| !p.valid()) {
            return Err("invalid DHCP wiring");
        }
        Ok(Self {
            dhcp: input.dhcp,
            mode,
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
