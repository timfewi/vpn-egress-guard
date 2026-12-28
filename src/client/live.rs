//! Terminal sessions with the controller. The controller decides, this only
//! asks, draws and passes a chosen name on.
use crate::{
    client::{
        picker::{Picker, Step},
        view::{self, Style, Tone},
    },
    domain::machine::State,
    platform::{
        control::call,
        terminal::{Key, Screen, Signals},
    },
    protocol::control::{Code, Command, Listing, Response},
};
use std::{path::Path, time::Duration};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};

type Result<T> = std::result::Result<T, &'static str>;
const UNEXPECTED: &str = "invalid response";
/// Never leave an old READY on the screen while the controller is silent.
const PATIENCE: Duration = Duration::from_secs(2);
const PAUSE: Duration = Duration::from_secs(1);

pub fn refusal(code: Code) -> &'static str {
    match code {
        Code::Unauthorized => "not permitted for this account",
        Code::InvalidRequest => "request rejected, check the exit with vpnctl list",
        Code::UnsupportedVersion => "client and controller versions differ",
        Code::Unavailable => "the controller could not complete the request",
        Code::VerificationFailed => "verification failed, no access was granted",
        Code::SelectionRemovalFailed => "locked, but the choice could not be saved",
    }
}

/// An observer may only read the state, an operator the whole picture.
pub async fn overview(path: &Path, style: Style) -> Result<String> {
    match call(path, Command::Details {}).await? {
        Response::Details { details } => Ok(view::overview(&details, style)),
        Response::Error {
            code: Code::Unauthorized,
        } => match call(path, Command::Status {}).await? {
            Response::Health { health } => Ok(view::heading(health.phase, style)),
            Response::Error { code } => Err(refusal(code)),
            _ => Err(UNEXPECTED),
        },
        Response::Error { code } => Err(refusal(code)),
        _ => Err(UNEXPECTED),
    }
}

/// The exit that currently carries traffic, if any.
pub async fn active(path: &Path) -> Option<String> {
    match call(path, Command::Details {}).await {
        Ok(Response::Details { details }) if details.health.phase == State::Ready => details.exit,
        _ => None,
    }
}

pub async fn exits(path: &Path) -> Result<Vec<Listing>> {
    match call(path, Command::List {}).await? {
        Response::Candidates { candidates } => Ok(candidates),
        Response::Error { code } => Err(refusal(code)),
        _ => Err(UNEXPECTED),
    }
}

/// Signal handlers outlive a closed screen, so keep Ctrl-C working afterwards.
pub async fn interruptible<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    let mut signals = Signals::listen()?;
    let mut work = std::pin::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return result,
            stop = signals.stopped() => if stop {
                return Err("interrupted");
            },
        }
    }
}

pub async fn watch(path: &Path, style: Style) -> Result<()> {
    let mut signals = Signals::listen()?;
    let screen = Screen::open()?;
    let (sender, mut views) = mpsc::channel(1);
    let path = path.to_owned();
    tokio::spawn(async move {
        loop {
            let view = timeout(PATIENCE, overview(&path, style))
                .await
                .unwrap_or(Err("the controller does not answer in time"))
                .unwrap_or_else(|reason| view::unreachable(reason, style));
            if sender.send(view).await.is_err() {
                return;
            }
            sleep(PAUSE).await;
        }
    });
    let help = style.paint("Updated every second, q to quit", Tone::Muted);
    let mut text = view::unreachable("Waiting for the controller", style);
    loop {
        screen.draw(&format!("{text}\n{help}"))?;
        tokio::select! {
            stop = signals.stopped() => if stop {
                return Ok(());
            },
            pressed = screen.keys() => {
                if pressed?.iter().any(|key| matches!(key, Key::Cancel | Key::Char('q'))) {
                    return Ok(());
                }
            }
            Some(view) = views.recv() => text = view,
        }
    }
}

/// None if the person cancels.
pub async fn pick(path: &Path, style: Style) -> Result<Option<String>> {
    let exits = exits(path).await?;
    let mut picker = Picker::new(&exits, active(path).await.as_deref());
    let mut signals = Signals::listen()?;
    let screen = Screen::open()?;
    loop {
        let rows = screen.rows();
        screen.draw(&picker.draw(rows, style))?;
        tokio::select! {
            stop = signals.stopped() => if stop {
                return Ok(None);
            },
            pressed = screen.keys() => {
                for key in pressed? {
                    match picker.press(key, Picker::page(rows)) {
                        Step::Stay => (),
                        Step::Cancel => return Ok(None),
                        Step::Choose(name) => return Ok(Some(name)),
                    }
                }
            }
        }
    }
}
