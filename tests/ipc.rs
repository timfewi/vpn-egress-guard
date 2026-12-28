use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};
use vpn_egress_guard::{
    domain::machine::State,
    platform::control::{self, Backend, Permit},
    platform::wire,
    protocol::control::{Code, Command, Health, Operation, Response, Role},
};

struct Recorder {
    role: Role,
    calls: Mutex<Vec<Operation>>,
}
impl Backend for Recorder {
    fn role(&self, _uid: u32) -> Role {
        self.role
    }
    async fn execute(&self, permit: Permit, command: Command) -> Response {
        let op = command.operation();
        assert!(permit.valid(op));
        assert!(!permit.valid(Operation::Direct));
        self.calls.lock().unwrap().push(op);
        match op {
            Operation::Status => Response::Health {
                health: Health {
                    phase: State::Locked,
                    lease_remaining_seconds: 0,
                },
            },
            Operation::List => Response::Candidates { candidates: vec![] },
            _ => Response::Ok {},
        }
    }
}
fn backend(role: Role) -> Arc<Recorder> {
    Arc::new(Recorder {
        role,
        calls: Mutex::default(),
    })
}
async fn talk(body: &[u8], size: u32, recorder: Arc<Recorder>) -> Response {
    let (mut client, server) = UnixStream::pair().unwrap();
    let handler = tokio::spawn(async move { control::handle(server, &*recorder).await });
    client.write_u32(size).await.unwrap();
    client.write_all(body).await.unwrap();
    client.shutdown().await.unwrap();
    let result = timeout(Duration::from_secs(2), wire::receive(&mut client))
        .await
        .unwrap()
        .unwrap();
    handler.await.unwrap().unwrap();
    result
}
async fn send(body: Value, recorder: Arc<Recorder>) -> Response {
    let data = body.to_string();
    talk(data.as_bytes(), data.len() as u32, recorder).await
}

#[tokio::test]
async fn observer_is_not_a_controller_and_cannot_self_promote() {
    let recorder = backend(Role::Observer);
    for op in ["status", "details", "list", "lock", "select", "verify"] {
        let mut cmd = json!({"command":op});
        if op == "select" {
            cmd["node"] = json!({"mode":"auto"});
        }
        let response = send(json!({"version":1,"command":cmd}), recorder.clone()).await;
        if op == "status" {
            assert!(matches!(response, Response::Health { .. }));
        } else {
            assert!(matches!(
                response,
                Response::Error {
                    code: Code::Unauthorized
                }
            ));
        }
    }
    for body in [
        json!({"version":1,"role":"operator","command":{"command":"lock"}}),
        json!({"version":1,"command":{"command":"lock","uid":0}}),
        json!({"version":1,"command":{"command":"direct","minutes":1}}),
        json!({"version":1,"command":{"command":"verify","evidence":{}}}),
    ] {
        assert!(matches!(
            send(body, recorder.clone()).await,
            Response::Error {
                code: Code::InvalidRequest
            }
        ));
    }
    assert!(matches!(
        recorder.calls.lock().unwrap().as_slice(),
        [Operation::Status]
    ));
}
#[tokio::test]
async fn malformed_frames_never_reach_the_backend() {
    let recorder = backend(Role::Operator);
    for (body, size) in [
        ("", 0),
        ("", 65_537),
        ("{}", 100),
        ("", u32::MAX),
        ("[]", 2),
        ("abc", 3),
    ] {
        assert!(matches!(
            talk(body.as_bytes(), size, recorder.clone()).await,
            Response::Error { .. }
        ));
    }
    for body in [
        r#"{"version":1,"command":["lock"]}"#,
        r#"{"version":1,"command":{"command":"select","node":["auto"]}}"#,
        r#"{"version":1,"version":1,"command":{"command":"lock"}}"#,
        r#"{"version":1,"command":{"command":"lock","command":"status"}}"#,
        r#"{"version":1,"command":{"command":"lock"}} {}"#,
    ] {
        assert!(matches!(
            talk(body.as_bytes(), body.len() as u32, recorder.clone()).await,
            Response::Error { .. }
        ));
    }
    assert!(matches!(
        send(
            json!({"version":2,"command":{"command":"lock"}}),
            recorder.clone()
        )
        .await,
        Response::Error {
            code: Code::UnsupportedVersion
        }
    ));
    assert!(recorder.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn never_translate_positional_or_object_shaped_tags_into_health() {
    let valid = br#"{ "health": { "lease_remaining_seconds":5, "phase":"re\u0061dy" }, "result":"health" }"#;
    let frame = [&(valid.len() as u32).to_be_bytes()[..], valid].concat();
    assert!(matches!(
        wire::receive::<Response>(&mut frame.as_slice()).await,
        Ok(Response::Health {
            health: Health {
                phase: State::Ready,
                lease_remaining_seconds: 5
            }
        })
    ));
    for body in [
        r#"{"result":"health","health":["ready",5]}"#,
        r#"{"result":"health","health":{"phase":{"ready":null},"lease_remaining_seconds":5}}"#,
        r#"{"result":"candidates","candidates":[[7,"example"]]}"#,
    ] {
        let frame = [&(body.len() as u32).to_be_bytes()[..], body.as_bytes()].concat();
        assert!(
            wire::receive::<Response>(&mut frame.as_slice())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn cli_round_trip_against_actual_handler_on_temporary_listener() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("listener.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let executable = std::path::absolute(env!("CARGO_BIN_EXE_vpnctl")).unwrap();
    for (args, expected) in [
        (&["status"][..], "health"),
        (&["list"], "candidates"),
        (&["lock"], "ok"),
        (&["verify"], "ok"),
        (&["select", "auto"], "ok"),
        (&["select", "7"], "ok"),
        (&["select", "lake-1"], "ok"),
    ] {
        let cli = tokio::process::Command::new(&executable)
            .current_dir(dir.path())
            .env_clear()
            .arg("--socket")
            .arg(&socket)
            .arg("--json")
            .args(args)
            .output();
        let recorder = backend(Role::Operator);
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            control::handle(stream, &*recorder).await.unwrap();
        };
        let (out, _) = timeout(Duration::from_secs(5), async { tokio::join!(cli, server) })
            .await
            .unwrap();
        let out = out.unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["result"], expected);
        assert_eq!(recorder.calls.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn cli_refuses_unsolicited_fields_and_invalid_framing() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("peer");
    let listener = UnixListener::bind(&socket).unwrap();
    let executable = std::path::absolute(env!("CARGO_BIN_EXE_vpnctl")).unwrap();
    for reply in [
        "",
        r#"{"result":"ok","secret":"private-marker"}"#,
        r#"{"result":"error","code":"unauthorized"}"#,
        r#"{"result":"candidates","candidates":[]}"#,
    ] {
        let cli = tokio::process::Command::new(&executable)
            .env_clear()
            .arg("--socket")
            .arg(&socket)
            .args(["--json", "lock"])
            .output();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 4];
            stream.read_exact(&mut header).await.unwrap();
            let mut data = vec![0; u32::from_be_bytes(header) as usize];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&data).unwrap(),
                json!({"version":1,"command":{"command":"lock"}})
            );
            stream.write_u32(reply.len() as u32).await.unwrap();
            stream.write_all(reply.as_bytes()).await.unwrap();
        };
        let (result, _) = timeout(Duration::from_secs(5), async { tokio::join!(cli, server) })
            .await
            .unwrap();
        let out = result.unwrap();
        assert!(!out.status.success());
        for data in [out.stdout, out.stderr] {
            assert!(!String::from_utf8_lossy(&data).contains("private-marker"));
        }
    }
}
