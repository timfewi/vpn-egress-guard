//! Full-screen output with single-key input. Dropping the screen restores the
//! previous terminal state, so handle signals instead of dying from them.
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcgetwinsize,
    tcsetattr,
};
use std::{
    io::{IsTerminal, Write, stdin, stdout},
    time::Duration,
};
use tokio::{
    signal::unix::{Signal, SignalKind, signal},
    time::sleep,
};

const FAILED: &str = "terminal unavailable";
/// Short enough to feel immediate while typing.
const POLL: Duration = Duration::from_millis(20);
// Alternate screen, hidden cursor and no line wrapping.
const ENTER: &str = "\x1b[?1049h\x1b[?25l\x1b[?7l";
const LEAVE: &str = "\x1b[?7h\x1b[?25h\x1b[?1049l";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Up,
    Down,
    PageUp,
    PageDown,
    Enter,
    Backspace,
    Clear,
    Cancel,
}

/// Decode one read. Unknown sequences and bytes outside ASCII are ignored.
pub fn keys(mut bytes: &[u8]) -> Vec<Key> {
    let mut found = Vec::new();
    while let Some((&first, rest)) = bytes.split_first() {
        bytes = rest;
        let key = match first {
            b'\r' | b'\n' => Key::Enter,
            0x7f | 0x08 => Key::Backspace,
            0x03 | 0x04 => Key::Cancel,
            0x15 => Key::Clear,
            0x10 => Key::Up,
            0x0e => Key::Down,
            b' '..=b'~' => Key::Char(first.into()),
            0x1b if !matches!(rest.first(), Some(b'[' | b'O')) => Key::Cancel,
            0x1b => {
                let end = rest[1..]
                    .iter()
                    .position(|b| (0x40..=0x7e).contains(b))
                    .map_or(rest.len(), |n| n + 2);
                let (sequence, tail) = rest.split_at(end);
                bytes = tail;
                match &sequence[1..] {
                    b"A" => Key::Up,
                    b"B" => Key::Down,
                    b"5~" => Key::PageUp,
                    b"6~" => Key::PageDown,
                    _ => continue,
                }
            }
            _ => continue,
        };
        found.push(key);
    }
    found
}

pub fn interactive() -> bool {
    stdin().is_terminal() && stdout().is_terminal()
}

/// Color only where a person reads it and has not opted out.
pub fn color() -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    stdout().is_terminal()
        && !set("NO_COLOR")
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

pub struct Signals {
    stop: [Signal; 3],
    resize: Signal,
}
impl Signals {
    pub fn listen() -> Result<Self, &'static str> {
        let open = |kind| signal(kind).map_err(|_| FAILED);
        Ok(Self {
            stop: [
                open(SignalKind::interrupt())?,
                open(SignalKind::terminate())?,
                open(SignalKind::hangup())?,
            ],
            resize: open(SignalKind::window_change())?,
        })
    }
    /// True asks the program to stop, false to draw again.
    pub async fn stopped(&mut self) -> bool {
        let [interrupt, terminate, hangup] = &mut self.stop;
        tokio::select! {
            _ = interrupt.recv() => true,
            _ = terminate.recv() => true,
            _ = hangup.recv() => true,
            _ = self.resize.recv() => false,
        }
    }
}

pub struct Screen {
    saved: Termios,
}
impl Screen {
    pub fn open() -> Result<Self, &'static str> {
        if !interactive() {
            return Err("this view needs a terminal");
        }
        let saved = tcgetattr(stdin()).map_err(|_| FAILED)?;
        let mut single = saved.clone();
        single.input_modes -= InputModes::ICRNL | InputModes::IXON;
        single.local_modes -=
            LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG | LocalModes::IEXTEN;
        // Return at once with whatever has arrived.
        single.special_codes[SpecialCodeIndex::VMIN] = 0;
        single.special_codes[SpecialCodeIndex::VTIME] = 0;
        let screen = Self { saved };
        tcsetattr(stdin(), OptionalActions::Now, &single).map_err(|_| FAILED)?;
        write(ENTER)?;
        Ok(screen)
    }
    pub fn rows(&self) -> usize {
        match tcgetwinsize(stdin()) {
            Ok(size) if size.ws_row > 0 => size.ws_row.into(),
            _ => 24,
        }
    }
    pub fn draw(&self, text: &str) -> Result<(), &'static str> {
        let mut frame = String::from("\x1b[H");
        for (index, line) in text.lines().take(self.rows()).enumerate() {
            if index > 0 {
                frame.push_str("\r\n");
            }
            frame.push_str(line);
            frame.push_str("\x1b[K");
        }
        frame.push_str("\x1b[J");
        write(&frame)
    }
    /// Wait for at least one byte. Dropping the future loses no input.
    pub async fn keys(&self) -> Result<Vec<Key>, &'static str> {
        loop {
            let mut buffer = [0; 1024];
            let count = rustix::io::read(stdin(), &mut buffer).map_err(|_| FAILED)?;
            if count > 0 {
                return Ok(keys(&buffer[..count]));
            }
            sleep(POLL).await;
        }
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = write(LEAVE);
        let _ = tcsetattr(stdin(), OptionalActions::Flush, &self.saved);
    }
}
fn write(text: &str) -> Result<(), &'static str> {
    let mut out = stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| FAILED)
}
