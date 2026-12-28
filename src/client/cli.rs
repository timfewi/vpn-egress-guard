use crate::{
    client::{live, offline, picker, status, view},
    domain::{machine::State, policy::CONTROLLER},
    platform::{clock::boottime, control, status::boot, terminal},
    protocol::{
        control::{Command, Node, Response, SOCKET, relay},
        status::EXPORT,
    },
};
use std::{io::IsTerminal, path::Path};

const USAGE: &str = "Check and choose the VPN exit that traffic may use.

Usage: vpnctl [--json | --human] [--socket ABSOLUTE_PATH] COMMAND

  status                    Show the exit, its checks and why traffic is blocked
  watch                     Keep that view up to date, q to quit
  list [TEXT]               List exits that start with TEXT or contain it
  select                    Search for an exit and select it
  select auto|HANDLE|NAME   Select an exit directly
  verify                    Check the current choice now
  lock                      Block traffic until the next select or verify

Without a running service:

  status --export
  profile validate --offline FILE
  explain --offline FILE

A terminal shows the readable view and redirected output one short line.
--json and --human choose the format, NO_COLOR=1 turns colors off.

A check that shows -- did not finish because another one failed first.
An offline verdict is not a traffic grant. Status never renews a grant.";
const INVALID: &str = "invalid arguments, see vpnctl --help";

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Json,
    /// One word or plain lines, for scripts.
    Plain,
    Human,
}

fn command(args: &[&str]) -> Result<Command, &'static str> {
    Ok(match args {
        ["status"] => Command::Status {},
        ["list"] => Command::List {},
        ["list", text] if picker::searchable(text) => Command::List {},
        ["verify"] => Command::Verify {},
        ["lock"] => Command::Lock {},
        ["select", name] => Command::Select {
            node: match *name {
                "auto" => Node::Auto {},
                value if value.bytes().all(|c| c.is_ascii_digit()) => Node::Pinned {
                    candidate: value.parse().map_err(|_| INVALID)?,
                },
                value => Node::Named { name: value.into() },
            },
        },
        _ => return Err(INVALID),
    })
}

fn print_response(response: Response, json: bool) -> Result<(), &'static str> {
    if json {
        println!(
            "{}",
            serde_json::to_string(&response).map_err(|_| "invalid response")?
        );
    }
    match response {
        Response::Error { code } => return Err(live::refusal(code)),
        _ if json => (),
        Response::Ok {} => println!("ok"),
        Response::Candidates { candidates } => {
            for item in candidates {
                println!("{} {}", item.handle, item.name);
            }
        }
        Response::Health { health } => println!(
            "{}",
            serde_json::json!(health.phase)
                .as_str()
                .ok_or("invalid state")?
        ),
        Response::Details { .. } => return Err("invalid response"),
    }
    Ok(())
}

/// Replies for scripts. Their shape is part of the interface.
async fn answer(path: &Path, args: &[&str], json: bool) -> Result<(), &'static str> {
    let mut response = control::call(path, command(args)?).await?;
    if let (["list", text], Response::Candidates { candidates }) = (args, &mut response) {
        let kept: Vec<_> = picker::search(candidates, |item| relay(&item.name), text)
            .into_iter()
            .map(|item| item.handle)
            .collect();
        candidates.retain(|item| kept.contains(&item.handle));
    }
    print_response(response, json)
}

/// Views for people. A changed or refused choice ends with the current state.
async fn converse(path: &Path, args: &[&str]) -> Result<(), &'static str> {
    let style = view::Style {
        color: terminal::color(),
    };
    let picked;
    let command = match args {
        ["status"] => {
            print!("{}", live::overview(path, style).await?);
            return Ok(());
        }
        ["list", text @ ..] => {
            command(args)?;
            let mut exits = live::exits(path).await?;
            exits.sort_by(|a, b| a.name.cmp(&b.name));
            let text = text.first().copied().unwrap_or_default();
            let found = picker::search(&exits, |item| relay(&item.name), text);
            let active = live::active(path).await;
            print!(
                "{}",
                view::exits(&found, exits.len(), active.as_deref(), style)
            );
            return Ok(());
        }
        ["select"] => {
            let Some(name) = live::pick(path, style).await? else {
                println!("Nothing changed");
                return Ok(());
            };
            picked = name;
            command(&["select", &picked])?
        }
        _ => command(args)?,
    };
    if let ["select", ..] | ["verify"] = args {
        println!("Checking, this can take a few seconds");
    }
    let response = live::interruptible(control::call(path, command)).await?;
    if let Ok(text) = live::overview(path, style).await {
        print!("\n{text}");
    }
    match response {
        Response::Error { code } => Err(live::refusal(code)),
        _ => Ok(()),
    }
}

pub fn run(args: &[String]) -> Result<(), &'static str> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match &words[..] {
        ["--help"] | ["-h"] => {
            println!("{USAGE}");
            return Ok(());
        }
        ["profile", "validate", "--offline", path] => {
            offline::validate(path.as_ref())?;
            println!("valid");
            return Ok(());
        }
        ["explain", "--offline", path] => {
            println!(
                "{}",
                if offline::explain(path.as_ref())? {
                    "ready"
                } else {
                    "locked"
                }
            );
            return Ok(());
        }
        ["status", "--export"] => {
            let state = boot().map_or(State::Unknown, |boot| {
                status::read(Path::new(EXPORT), boot, boottime(), CONTROLLER)
            });
            println!("{}", serde_json::json!({"state":state}));
            return Ok(());
        }
        _ => (),
    }
    let mut socket = None;
    let mut format = None;
    let mut positional = Vec::new();
    let mut iter = words.into_iter();
    while let Some(word) = iter.next() {
        match word {
            "--socket" if socket.is_none() => socket = Some(iter.next().ok_or(INVALID)?),
            "--json" if format.is_none() => format = Some(Format::Json),
            "--human" if format.is_none() => format = Some(Format::Human),
            other if other.starts_with('-') => return Err(INVALID),
            other => positional.push(other),
        }
    }
    let path = Path::new(socket.unwrap_or(SOCKET));
    let format = format.unwrap_or(if std::io::stdout().is_terminal() {
        Format::Human
    } else {
        Format::Plain
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime unavailable")?
        .block_on(async {
            match (&positional[..], format) {
                (["watch"], Format::Human | Format::Plain) => {
                    let style = view::Style {
                        color: terminal::color(),
                    };
                    live::watch(path, style).await
                }
                (args, Format::Human) => converse(path, args).await,
                (args, format) => answer(path, args, format == Format::Json).await,
            }
        })
}
