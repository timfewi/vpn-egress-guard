use serde_json::json;
use std::{
    collections::BTreeSet,
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_egress_guard::{
    domain::{
        diagnosis::{Check, Checks, Outcome},
        profile::Intent,
    },
    provider::catalog::{Action, Local},
    provider::local,
    provider::probe::{Family, LOOKUP, Query, Reply, Web},
    provider::trace::Trace,
    provider::{self, Routes},
};

struct Api(AtomicU8);
impl Local for Api {
    async fn exchange(&self, action: Action) -> Result<Vec<u8>, &'static str> {
        let name = if self.0.load(Ordering::SeqCst) == 0 {
            "r-a"
        } else {
            "r-b"
        };
        let data = match action {
            Action::Status => {
                json!({"Version":"1.104.4","BackendState":"Running", "Peer":{"test":{"ID":"node1","DNSName":format!("{name}.mullvad.ts.net."),"Online":true,"ExitNodeOption":true}}, "ExitNodeStatus":{"ID":"node1","Online":true}})
            }
            Action::Prefs => {
                json!({"ExitNodeID":"node1","ExitNodeIP":"","ExitNodeAllowLANAccess":false,"CorpDNS":true})
            }
            Action::Patch(_) => panic!("verification must never mutate preferences"),
        };
        Ok(data.to_string().into_bytes())
    }
}
struct Paths(AtomicU8);
impl Routes for Paths {
    type Path = u8;
    async fn sample(&self) -> Result<u8, &'static str> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

struct Service {
    damage: &'static str,
    nonces: Mutex<BTreeSet<String>>,
}
impl Web for Service {
    async fn get(&self, family: Family, query: Query) -> Result<Reply, &'static str> {
        let mut status = 200;
        // Synthetically constructed public-shaped responses, never dialled.
        let ip = if family == Family::V4 {
            "51.251.251.253"
        } else {
            "2a00:100:100::123"
        };
        let body=match query {
            Query::Provider => {
                let relay=match self.damage {"relay"=>"r-z","split" if family==Family::V6=>"r-b",_=>"r-a"};
                json!({"ip":ip,"mullvad_exit_ip":self.damage!="exit","mullvad_exit_ip_hostname":relay}).to_string()
            }
            Query::Independent if family==Family::V6 => match self.damage {
                "partial"=>return Err("no IPv6"), "lookup"=>return Err(LOOKUP), "wrong"=>"2a00:100:100::124".into(),
                "family"=>"51.251.251.253".into(), "timeout"=>std::future::pending().await,
                "size"=>"x".repeat(16_385),"redirect"=>{status=302;ip.to_string()},_=>ip.to_string(),
            },
            Query::Independent=>ip.into(),
            Query::Config=>json!({"dns_leak_domain":if self.damage=="suffix" {"dnsleak.example.mullvad.net.invalid"}else{"dnsleak.test.mullvad.net"}}).to_string(),
            Query::Dns(name)=>{
                assert!(name.ends_with(".dnsleak.test.mullvad.net"));
                assert!(self.nonces.lock().unwrap().insert(name));
                match self.damage {
                    "parse"=>"[".into(), "empty"=>"[]".into(), "private"=>r#"[{"ip":"127.0.0.1","mullvad_dns":true,"mullvad_dns_hostname":"bridge"}]"#.into(),
                    _=>json!([{"ip":ip,"mullvad_dns":self.damage!="untrusted" || family==Family::V4,"mullvad_dns_hostname":"other-resolver"}]).to_string(),
                }
            }
        };
        Ok(Reply {
            status,
            body: body.into_bytes(),
        })
    }
}

async fn approves(damage: &'static str) -> bool {
    observe(damage).await.0
}
async fn observe(damage: &'static str) -> (bool, Checks) {
    let trace = Trace::default();
    let api = Api(AtomicU8::default());
    let paths = Paths(AtomicU8::default());
    let intent = Intent::Pinned("node1".into());
    let web = Service {
        damage,
        nonces: Mutex::default(),
    };
    let before = provider::snapshot(&api, &paths, &intent, &trace)
        .await
        .unwrap();
    if damage == "routes" {
        paths.0.store(1, Ordering::SeqCst);
    }
    if damage == "rotation" {
        api.0.store(1, Ordering::SeqCst);
    }
    let Ok((_, facts)) = provider::inspect(&api, &paths, &intent, &web, &before, &trace).await
    else {
        return (false, trace.checks());
    };
    assert_eq!(web.nonces.lock().unwrap().len(), 6);
    let evidence = facts.evidence(12, 12, 100);
    let mut checks = trace.checks();
    checks.refute(&evidence);
    (evidence.agrees(), checks)
}

#[tokio::test]
async fn only_consistent_observations_can_agree() {
    assert!(approves("").await);
    for failure in [
        "relay",
        "split",
        "exit",
        "partial",
        "wrong",
        "family",
        "size",
        "redirect",
        "suffix",
        "parse",
        "empty",
        "private",
        "untrusted",
        "routes",
        "rotation",
    ] {
        assert!(!approves(failure).await, "{failure}");
    }
}

#[tokio::test]
async fn a_failed_round_names_the_check_that_failed() {
    for (damage, expected) in [
        ("", None),
        ("exit", Some(Check::Ipv4)),
        ("relay", Some(Check::Exit)),
        ("split", Some(Check::Exit)),
        ("rotation", Some(Check::Exit)),
        ("routes", Some(Check::Path)),
        ("partial", Some(Check::Ipv6)),
        ("wrong", Some(Check::Ipv6)),
        ("lookup", Some(Check::Dns)),
        ("suffix", Some(Check::Dns)),
        ("untrusted", Some(Check::Dns)),
    ] {
        let (approved, checks) = observe(damage).await;
        assert_eq!(approved, expected.is_none(), "{damage}");
        assert_eq!(checks.failure(), expected, "{damage}");
        assert!(expected.is_some() || checks.ipv6 == Outcome::Passed);
    }
}

#[tokio::test]
async fn stalled_observer_cannot_hold_verification() {
    assert!(
        !tokio::time::timeout(Duration::from_secs(4), approves("timeout"))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn automatic_verification_rejects_a_new_id_even_with_the_same_relay_label() {
    struct Automatic(AtomicU8);
    impl Local for Automatic {
        async fn exchange(&self, action: Action) -> Result<Vec<u8>, &'static str> {
            let id = if self.0.load(Ordering::SeqCst) == 0 {
                "node1"
            } else {
                "node2"
            };
            let reply = match action {
                Action::Status => json!({
                    "Version":"1.106.5", "BackendState":"Running",
                    "Peer":{"key":{"ID":id,"DNSName":"r-a.mullvad.ts.net.",
                        "Online":true,"ExitNodeOption":true}},
                    "ExitNodeStatus":{"ID":id,"Online":true}
                }),
                Action::Prefs => json!({
                    "ExitNodeID":id, "AutoExitNode":"any", "ExitNodeIP":"",
                    "ExitNodeAllowLANAccess":false, "CorpDNS":true
                }),
                Action::Patch(_) => panic!("read-only verification"),
            };
            Ok(reply.to_string().into_bytes())
        }
    }

    let api = Automatic(AtomicU8::new(0));
    let paths = Paths(AtomicU8::new(0));
    let intent = Intent::Auto;
    let trace = Trace::default();
    let before = provider::snapshot(&api, &paths, &intent, &trace)
        .await
        .unwrap();
    for changed in [false, true] {
        api.0.store(u8::from(changed), Ordering::SeqCst);
        let web = Service {
            damage: "",
            nonces: Mutex::default(),
        };
        let (_, facts) = provider::inspect(&api, &paths, &intent, &web, &before, &trace)
            .await
            .unwrap();
        assert_eq!(facts.evidence(12, 12, 100).agrees(), !changed);
    }
}

#[tokio::test]
async fn actual_http_codec_limits_chunked_failed_and_malformed_replies() {
    for (reply, success) in [
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_owned(),
            true,
        ),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n{}".into(),
            false,
        ),
        ("broken\r\n".into(), false),
        (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n{}",
                "a".repeat(1_048_577)
            ),
            false,
        ),
    ] {
        let (client, mut peer) = tokio::io::duplex(8192);
        let server = async move {
            let mut request = [0; 512];
            let n = peer.read(&mut request).await.unwrap();
            assert!(request[..n].starts_with(b"GET /localapi/v0/status HTTP/1.1\r\n"));
            let _ = peer.write_all(reply.as_bytes()).await;
        };
        let (_, response) = tokio::join!(server, local::http(client, Action::Status));
        assert_eq!(response.is_ok(), success);
        if success {
            assert_eq!(response.unwrap(), b"{}");
        }
    }
}
