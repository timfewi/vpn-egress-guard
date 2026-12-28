//! Readable text for terminals. Scripts use the JSON replies instead.
use crate::{
    domain::{
        diagnosis::{Check, Outcome, Reason},
        machine::State,
        profile::Mode,
    },
    protocol::control::{Details, Listing, Selection, relay},
};
use std::fmt::Write;

#[derive(Clone, Copy)]
pub enum Tone {
    Heading,
    Good,
    Warning,
    Bad,
    Muted,
}

#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
}
impl Style {
    pub fn paint(self, text: &str, tone: Tone) -> String {
        if !self.color {
            return text.into();
        }
        let code = match tone {
            Tone::Heading => "1;36",
            Tone::Good => "1;32",
            Tone::Warning => "1;33",
            Tone::Bad => "1;31",
            Tone::Muted => "2",
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
    /// Pad before painting. Escape sequences have no width.
    fn row(self, out: &mut String, label: &str, value: &str) {
        let label = self.paint(&format!("{label:<11}"), Tone::Muted);
        let _ = writeln!(out, "  {label}  {value}");
    }
    fn cell(self, name: &str, outcome: Outcome, width: usize) -> String {
        let (word, tone) = match outcome {
            Outcome::Passed => ("OK", Tone::Good),
            Outcome::Failed => ("FAIL", Tone::Bad),
            Outcome::Unknown => ("--", Tone::Muted),
        };
        format!("{name:<4} {}", self.paint(&format!("{word:<width$}"), tone))
    }
}

fn duration(seconds: u64) -> String {
    match (seconds / 3600, seconds / 60 % 60, seconds % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, m, _) => format!("{h}h {m}m"),
    }
}

fn explain(reason: Reason) -> &'static str {
    match reason {
        Reason::Held => "Waiting for an operator",
        Reason::NetworkChanged => "The network changed",
        Reason::Enforcement => "The enforcement session ended",
        Reason::Incomplete => "A check or request did not finish",
        Reason::Failed(Check::Path) => "No usable network path",
        Reason::Failed(Check::Exit) => "The exit is not available",
        Reason::Failed(Check::Dns) => "DNS check failed",
        Reason::Failed(Check::Ipv4) => "IPv4 check failed",
        Reason::Failed(Check::Ipv6) => "IPv6 check failed",
    }
}

/// The only line an observer may see.
pub fn heading(phase: State, style: Style) -> String {
    let (word, tone) = match phase {
        State::Ready => ("READY", Tone::Good),
        State::Locked => ("LOCKED", Tone::Warning),
        State::Selecting => ("SELECTING", Tone::Warning),
        State::Verifying => ("VERIFYING", Tone::Warning),
        State::Unknown => ("UNKNOWN", Tone::Bad),
    };
    format!(
        "{}  {}\n",
        style.paint("VPN", Tone::Heading),
        style.paint(word, tone)
    )
}

pub fn overview(details: &Details, style: Style) -> String {
    let phase = details.health.phase;
    let mut out = heading(phase, style);
    out.push('\n');
    style.row(
        &mut out,
        "Traffic",
        match phase {
            State::Ready => "Verified VPN path",
            State::Unknown => "Closure not confirmed",
            _ => "Blocked",
        },
    );
    let exit = match (details.exit.as_deref(), details.selection) {
        (Some(name), Some(Selection::Pinned)) => format!("{name} (pinned)"),
        (Some(name), Some(Selection::Automatic)) => format!("{name} (automatic)"),
        (Some(name), None) => name.into(),
        (None, Some(Selection::Pinned)) => "Pinned, not reached yet".into(),
        (None, Some(Selection::Automatic)) => "Automatic, not reached yet".into(),
        (None, None) => "None selected".into(),
    };
    style.row(&mut out, "Exit", &exit);
    style.row(
        &mut out,
        "Mode",
        match details.mode {
            Mode::Auto => "Auto (reconnects by itself)",
            Mode::Manual => "Manual (waits for a command)",
        },
    );
    out.push('\n');
    if let Some(round) = &details.round {
        let checks = &round.checks;
        for (label, left, right) in [
            ("Checks", ("IPv4", checks.ipv4), ("IPv6", checks.ipv6)),
            ("", ("DNS", checks.dns), ("Exit", checks.exit)),
        ] {
            let cells = format!(
                "{}   {}",
                style.cell(left.0, left.1, 4),
                style.cell(right.0, right.1, 0)
            );
            style.row(&mut out, label, &cells);
        }
        style.row(
            &mut out,
            "Last check",
            &format!("{} ago", duration(round.age_seconds)),
        );
    } else {
        style.row(&mut out, "Checks", "No current result");
    }
    if phase == State::Ready {
        let lease = duration(details.health.lease_remaining_seconds);
        style.row(
            &mut out,
            "Lease",
            &format!("{lease} left, renews by itself"),
        );
        return out;
    }
    if let Some(reason) = details.reason {
        style.row(
            &mut out,
            "Reason",
            &style.paint(explain(reason), Tone::Warning),
        );
    }
    let next = match (phase, details.retry_seconds) {
        (State::Selecting | State::Verifying, _) => "Checking now".into(),
        (_, Some(0)) => "Checking again now".into(),
        (_, Some(seconds)) => format!("Checking again in {}", duration(seconds)),
        (_, None) => "Run vpnctl select or vpnctl verify".into(),
    };
    style.row(&mut out, "Next", &next);
    out
}

/// Say nothing about traffic when nobody answered.
pub fn unreachable(reason: &str, style: Style) -> String {
    let mut out = heading(State::Unknown, style);
    out.push('\n');
    style.row(&mut out, "Reason", &style.paint(reason, Tone::Warning));
    out
}

pub fn exits(found: &[&Listing], total: usize, active: Option<&str>, style: Style) -> String {
    let title = style.paint("VPN exits", Tone::Heading);
    if found.is_empty() {
        return format!("{title}  none of {total} match\n");
    }
    let mut out = format!("{title}  {} of {total}\n\n", found.len());
    let header = style.paint(&format!("{:>8}  EXIT", "HANDLE"), Tone::Muted);
    let _ = writeln!(out, "{header}");
    for item in found {
        let name = relay(&item.name);
        let note = if active == Some(name) {
            format!("  {}", style.paint("(active)", Tone::Good))
        } else {
            String::new()
        };
        let _ = writeln!(out, "{:>8}  {name}{note}", item.handle);
    }
    let _ = writeln!(
        out,
        "\n  {}",
        style.paint(
            "vpnctl select NAME picks one, vpnctl select opens a search",
            Tone::Muted
        )
    );
    out
}
