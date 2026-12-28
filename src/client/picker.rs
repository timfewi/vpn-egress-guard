//! Search and choose an exit by name. Pure state, drawn by the caller.
use crate::{
    client::view::{Style, Tone},
    platform::terminal::Key,
    protocol::control::{Listing, relay},
};

/// Names start with their country. Show a country before names that merely
/// contain the same letters.
pub fn search<'a, T>(items: &'a [T], name: impl Fn(&T) -> &str, query: &str) -> Vec<&'a T> {
    let query = query.to_ascii_lowercase();
    let starting: Vec<_> = items
        .iter()
        .filter(|item| name(item).starts_with(&query))
        .collect();
    if !starting.is_empty() {
        return starting;
    }
    items
        .iter()
        .filter(|item| name(item).contains(&query))
        .collect()
}
pub fn searchable(query: &str) -> bool {
    query.len() <= 63
        && query
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

const AUTO: &str = "auto";

pub enum Step {
    Stay,
    Cancel,
    Choose(String),
}

pub struct Picker {
    names: Vec<String>,
    active: Option<String>,
    query: String,
    cursor: usize,
}
impl Picker {
    pub fn new(exits: &[Listing], active: Option<&str>) -> Self {
        let mut names: Vec<String> = exits.iter().map(|e| relay(&e.name).into()).collect();
        names.sort_unstable();
        names.insert(0, AUTO.into());
        let cursor = names
            .iter()
            .position(|name| Some(name.as_str()) == active)
            .unwrap_or(0);
        Self {
            names,
            active: active.map(Into::into),
            query: String::new(),
            cursor,
        }
    }
    fn found(&self) -> Vec<&String> {
        search(&self.names, |name| name, &self.query)
    }
    fn refine(&mut self, change: impl FnOnce(&mut String)) {
        change(&mut self.query);
        self.cursor = 0;
    }
    pub fn press(&mut self, key: Key, page: usize) -> Step {
        let last = self.found().len().saturating_sub(1);
        match key {
            Key::Cancel => return Step::Cancel,
            Key::Enter => {
                if let Some(name) = self.found().get(self.cursor) {
                    return Step::Choose((*name).clone());
                }
            }
            Key::Up => self.cursor = self.cursor.saturating_sub(1),
            Key::Down => self.cursor = (self.cursor + 1).min(last),
            Key::PageUp => self.cursor = self.cursor.saturating_sub(page),
            Key::PageDown => self.cursor = (self.cursor + page).min(last),
            Key::Clear => self.refine(String::clear),
            Key::Backspace => self.refine(|query| {
                query.pop();
            }),
            Key::Char(c) => {
                if searchable(&format!("{}{c}", self.query)) {
                    self.refine(|query| query.push(c));
                }
            }
        }
        Step::Stay
    }
    /// Entries that fit between the search line and the help line.
    pub fn page(rows: usize) -> usize {
        rows.saturating_sub(4).max(1)
    }
    pub fn draw(&self, rows: usize, style: Style) -> String {
        let found = self.found();
        let page = Self::page(rows);
        let first = self
            .cursor
            .saturating_sub(page / 2)
            .min(found.len().saturating_sub(page));
        let exits = found.iter().filter(|name| **name != AUTO).count();
        let count = style.paint(&format!("{exits} exits"), Tone::Muted);
        let label = style.paint("Search:", Tone::Heading);
        let mut lines = vec![format!("{label} {}_  {count}", self.query), String::new()];
        for (index, name) in found.iter().enumerate().skip(first).take(page) {
            let note = match name.as_str() {
                AUTO => style.paint("  let Tailscale suggest one", Tone::Muted),
                other if self.active.as_deref() == Some(other) => {
                    style.paint("  (active)", Tone::Good)
                }
                _ => String::new(),
            };
            lines.push(if index == self.cursor {
                format!("{}{note}", style.paint(&format!("> {name}"), Tone::Heading))
            } else {
                format!("  {name}{note}")
            });
        }
        if found.is_empty() {
            lines.push("  No exit matches".into());
        }
        lines.push(String::new());
        lines.push(style.paint(
            "Type to search, arrows to move, Enter to select, Esc to cancel",
            Tone::Muted,
        ));
        lines.join("\n")
    }
}
