use crate::{
    control::{self, Command, Node, Response},
    lease,
    policy::CONTROLLER,
    profile, status,
};
use std::path::Path;

const USAGE:&str="vpnctl [--json | --human] [--socket ABSOLUTE_PATH] status | list | select auto|HANDLE|NAME | verify | lock
vpnctl status --export
vpnctl profile validate --offline FILE
vpnctl explain --offline FILE

An offline verdict is not a traffic grant. Status never renews a grant.";
const INVALID: &str = "invalid arguments";

fn command(args: &[&str]) -> Result<Command, &'static str> {
    Ok(match args {
        ["status"] => Command::Status {},
        ["list"] => Command::List {},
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
        Response::Error { .. } => return Err("request denied or unavailable"),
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
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), &'static str> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match &words[..] {
        ["--help"] | ["-h"] => {
            println!("{USAGE}");
            return Ok(());
        }
        ["profile", "validate", "--offline", path] => {
            profile::validate(path.as_ref())?;
            println!("valid");
            return Ok(());
        }
        ["explain", "--offline", path] => {
            println!(
                "{}",
                if lease::explain(path.as_ref())? {
                    "ready"
                } else {
                    "locked"
                }
            );
            return Ok(());
        }
        ["status", "--export"] => {
            let state = status::boot().map_or(crate::machine::State::Unknown, |boot| {
                status::read(
                    Path::new(crate::daemon::EXPORT),
                    boot,
                    lease::boottime(),
                    CONTROLLER,
                )
            });
            println!("{}", serde_json::json!({"state":state}));
            return Ok(());
        }
        _ => (),
    }
    let mut socket = None;
    let mut json = None;
    let mut positional = Vec::new();
    let mut iter = words.into_iter();
    while let Some(word) = iter.next() {
        match word {
            "--socket" if socket.is_none() => socket = Some(iter.next().ok_or(INVALID)?),
            "--json" | "--human" if json.is_none() => json = Some(word == "--json"),
            other if other.starts_with('-') => return Err(INVALID),
            other => positional.push(other),
        }
    }
    let cmd = command(&positional)?;
    let path = Path::new(socket.unwrap_or(control::SOCKET));
    let response = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime unavailable")?
        .block_on(control::call(path, cmd))?;
    print_response(response, json.unwrap_or(false))
}
