//! What auto mode opens again after a closure. Manual mode never has a goal.
//! A goal selects what to verify. It is neither evidence nor a grant.
use crate::{
    domain::{
        lease,
        profile::{Choice, Intent, Mode},
    },
    platform::status,
};
use std::path::Path;

/// Let a burst of related route changes finish before sampling the path.
pub const SETTLE: u64 = 500;
/// Keep the pace of regular checks after a failed attempt.
pub const RETRY: u64 = lease::INTERVAL;
const REJECTIONS: u8 = 3;

pub struct Goal {
    intent: Intent,
    replaceable: bool,
    rejected: u8,
}
impl Goal {
    /// Only an automatic choice may move to another exit. A pin never does.
    pub fn new(intent: Intent) -> Self {
        Self {
            replaceable: intent == Intent::Auto,
            intent,
            rejected: 0,
        }
    }
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    /// False for an operator's or the profile's pin.
    pub fn automatic(&self) -> bool {
        self.replaceable
    }
    pub fn verified(&mut self) {
        self.rejected = 0;
    }
    pub fn reject(&mut self) {
        self.rejected = self.rejected.saturating_add(1);
    }
    pub fn exhausted(&self) -> bool {
        self.replaceable && self.rejected >= REJECTIONS
    }
    pub fn replace(&mut self, id: String) {
        self.intent = Intent::Pinned(id);
        self.rejected = 0;
    }
}

/// Manual mode discards an earlier choice or fails before dispatch. Auto mode
/// repeats it if the profile still permits it. A lock stays locked, and so
/// does a record that cannot be read.
pub fn at_start(
    mode: Mode,
    configured: &Intent,
    record: &Path,
    owner: u32,
) -> Result<Option<Goal>, &'static str> {
    if mode == Mode::Manual {
        status::forget(record)?;
        return Ok(None);
    }
    let intent = match status::restore(record, owner) {
        Ok(Some(Choice::Locked)) => return Ok(None),
        Ok(Some(Choice::Selected(saved))) if configured.permits(&saved) => saved,
        Ok(_) => configured.clone(),
        Err(_) => {
            eprintln!("saved choice unreadable: staying locked");
            return Ok(None);
        }
    };
    Ok(Some(Goal::new(intent)))
}
