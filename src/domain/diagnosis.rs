//! What an operator may read about a verification round. No decision uses it.
use super::lease::Evidence;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Path,
    Exit,
    Dns,
    Ipv4,
    Ipv6,
}

/// A round stops at its first failure, so later results can stay unknown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    #[default]
    Unknown,
    Passed,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checks {
    pub path: Outcome,
    pub exit: Outcome,
    pub dns: Outcome,
    pub ipv4: Outcome,
    pub ipv6: Outcome,
}
impl Checks {
    pub fn note(&mut self, check: Check, passed: bool) {
        let result = match check {
            Check::Path => &mut self.path,
            Check::Exit => &mut self.exit,
            Check::Dns => &mut self.dns,
            Check::Ipv4 => &mut self.ipv4,
            Check::Ipv6 => &mut self.ipv6,
        };
        *result = if passed {
            Outcome::Passed
        } else {
            Outcome::Failed
        };
    }
    /// Results that passed alone can still disagree with each other.
    pub fn refute(&mut self, evidence: &Evidence) {
        for (check, agrees) in [
            (Check::Path, evidence.routes),
            (Check::Exit, evidence.identity),
            (Check::Dns, evidence.dns),
            (Check::Ipv4, evidence.ipv4),
            (Check::Ipv6, evidence.ipv6),
        ] {
            if !agrees {
                self.note(check, false);
            }
        }
    }
    /// A missing path or exit explains every later failure, so name it first.
    pub fn failure(&self) -> Option<Check> {
        [
            (Check::Path, self.path),
            (Check::Exit, self.exit),
            (Check::Dns, self.dns),
            (Check::Ipv4, self.ipv4),
            (Check::Ipv6, self.ipv6),
        ]
        .into_iter()
        .find_map(|(check, outcome)| (outcome == Outcome::Failed).then_some(check))
    }
}

/// Why traffic is closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Nothing opens before an operator selects or verifies.
    Held,
    NetworkChanged,
    /// The worker or its confirmation of the current state was lost.
    Enforcement,
    Failed(Check),
    /// A round or request ended without a failed result.
    Incomplete,
}
