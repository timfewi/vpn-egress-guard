use crate::{
    domain::{
        identity::Stamp,
        profile::{Intent, LIMIT, Mode, Profile},
    },
    platform::files,
};
const PATH: &[&str] = &["etc", "vpn-egress-guard", "profile.toml"];
/// Never deserialized from a request, simulated principal or saved intent.
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeProfile {
    pub dhcp: Option<crate::domain::policy::DhcpProfile>,
    pub mode: Mode,
    intent: Intent,
    stamp: Stamp,
}

impl RuntimeProfile {
    pub fn load() -> Result<Self, &'static str> {
        let (bytes, stamp) = files::system_file(PATH, LIMIT).map_err(files::FileError::message)?;
        let profile = Profile::parse(&bytes)?;
        let intent = profile.enabled_intent()?.clone();
        Ok(Self {
            intent,
            stamp,
            mode: profile.mode,
            dhcp: profile.dhcp,
        })
    }
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    pub fn stamp(&self) -> Stamp {
        self.stamp
    }
}
