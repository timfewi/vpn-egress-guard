use serde_json::{Value, json};
use std::sync::Mutex;
use vpn_egress_guard::{
    domain::profile::Intent,
    provider::catalog::{Action, Catalog, Local, apply, current, successor},
};

struct Fake {
    status: Vec<u8>,
    patch: Value,
    prefs: Value,
    calls: Mutex<Vec<&'static str>>,
}

fn report() -> Value {
    json!({"BackendState":"Running", "Version":"1.106.5",
        "Peer":{"slot":{"ID":"fixture7", "DNSName":"Lake-9.Mullvad.ts.net.", "Online":true, "ExitNodeOption":true}},
        "ExitNodeStatus":{"Online":true,"ID":"fixture7"}})
}
fn pin() -> Intent {
    Intent::Pinned("fixture7".into())
}
fn prefs(auto: bool) -> Value {
    let mut value = json!({"CorpDNS":true,"ExitNodeAllowLANAccess":false,"ExitNodeIP":"","ExitNodeID":"fixture7"});
    if auto {
        value["AutoExitNode"] = json!("any");
    }
    value
}
fn fake(data: Value, auto: bool) -> Fake {
    Fake {
        status: data.to_string().into_bytes(),
        patch: prefs(auto),
        prefs: prefs(auto),
        calls: Mutex::default(),
    }
}
impl Local for Fake {
    async fn exchange(&self, action: Action) -> Result<Vec<u8>, &'static str> {
        let mut calls = self.calls.lock().unwrap();
        let body = action.body();
        match action {
            Action::Status => {
                assert!(body.is_empty());
                calls.push("status");
                Ok(self.status.clone())
            }
            Action::Prefs => {
                assert!(body.is_empty());
                calls.push("prefs");
                Ok(self.prefs.to_string().into_bytes())
            }
            Action::Patch(intent) => {
                calls.push("patch");
                let automatic = matches!(intent, Intent::Auto);
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({
                        "ExitNodeID": if automatic { "" } else { "fixture7" },
                        "ExitNodeIP": "", "CorpDNS": true, "ExitNodeAllowLANAccess": false,
                        "AutoExitNode": if automatic { "any" } else { "" },
                        "ExitNodeIPSet": true, "ExitNodeIDSet": true, "CorpDNSSet": true,
                        "AutoExitNodeSet": automatic, "ExitNodeAllowLANAccessSet": true
                    })
                );
                Ok(self.patch.to_string().into_bytes())
            }
        }
    }
}

#[tokio::test]
async fn lost_authority_after_discovery_prevents_mutation() {
    let api = fake(report(), false);
    assert!(
        vpn_egress_guard::provider::catalog::apply_if(&api, &pin(), None, || false)
            .await
            .is_err()
    );
    assert_eq!(*api.calls.lock().unwrap(), ["status"]);
}

#[tokio::test]
async fn only_continuous_identities_keep_handles() {
    let mut catalog = Catalog::default();
    let api = fake(report(), false);
    let first = catalog.refresh(&api).await.unwrap();
    let handle = first[0].handle;
    assert_ne!(handle, 0);
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        json!([{"handle":handle,"name":"lake-9.mullvad.ts.net"}])
    );
    let expected = catalog.by_handle(handle).unwrap();
    assert_eq!(expected.relay, "lake-9");
    for key in ["LaKe-9", "lake-9.mullvad.ts.net."] {
        assert!(catalog.by_name(key).unwrap() == expected);
    }
    for key in ["lake", "lake-9..", "lake-9.mullvad.ts.net.invalid"] {
        assert!(catalog.by_name(key).is_none());
    }
    assert!(first == catalog.refresh(&api).await.unwrap());
    apply(&api, &pin(), Some(&expected)).await.unwrap();
    for (field, value) in [
        ("ID", json!("fixture8")),
        ("DNSName", json!("hill.mullvad.ts.net")),
        ("Online", json!(false)),
        ("ExitNodeOption", json!(false)),
    ] {
        let mut changed = report();
        changed["Peer"]["slot"][field] = value;
        let changed = fake(changed, false);
        assert!(apply(&changed, &pin(), Some(&expected)).await.is_err());
        assert_eq!(*changed.calls.lock().unwrap(), ["status"]);
    }
    let mut renamed = report();
    renamed["Peer"]["slot"]["DNSName"] = json!("forest.mullvad.ts.net");
    let second = catalog.refresh(&fake(renamed, false)).await.unwrap();
    assert!(catalog.by_handle(handle).is_none());
    assert!(second[0].handle > handle);
    assert!(catalog.refresh(&fake(Value::Null, false)).await.is_err());
    assert!(catalog.by_handle(second[0].handle).is_none());
    assert!(catalog.by_name("forest").is_none());
    assert!(catalog.refresh(&api).await.unwrap()[0].handle > second[0].handle);
}

#[tokio::test]
async fn malformed_and_oversized_data_revoke() {
    let mut catalog = Catalog::default();
    let mut api = fake(report(), true);
    api.status.resize(1024 * 1024, b' ');
    assert!(catalog.refresh(&api).await.is_ok());
    api.status.push(b' ');
    assert!(catalog.refresh(&api).await.is_err());
    assert!(catalog.by_name("lake-9").is_none());
    let peer = r#""DNSName":"","Online":false,"ExitNodeOption":false"#;
    for entries in [
        &format!(r#""a":{{"ID":"p",{peer}}},"\u0061":{{"ID":"q",{peer}}}"#),
        &format!(r#""a":{{"ID":"p",{peer}}},"b":{{"ID":"p",{peer}}}"#),
        &format!(r#""a":{{"ID":"p","ID":"q",{peer}}}"#),
        &format!(r#""a":{{"ID":"",{peer}}}"#),
        r#""a":["p","",true,true]"#,
    ] {
        api.status =
            format!(r#"{{"Version":"1.106.5","BackendState":"Running","Peer":{{{entries}}}}}"#)
                .into_bytes();
        assert!(catalog.refresh(&api).await.is_err());
    }
}

#[tokio::test]
async fn updates_pass_from_the_minimum_release_and_other_versions_fail_closed() {
    let cases: Value =
        serde_json::from_str(include_str!("fixtures/tailscale-releases.json")).unwrap();
    for (group, expected) in [("accepted", true), ("rejected", false)] {
        for version in cases[group].as_array().unwrap() {
            let mut data = report();
            data["Version"] = version.clone();
            let api = fake(data, true);
            assert_eq!(
                current(&api, &Intent::Auto).await.is_ok(),
                expected,
                "{version}"
            );
            assert_eq!(apply(&api, &Intent::Auto, None).await.is_ok(), expected);
            assert_eq!(Catalog::default().refresh(&api).await.is_ok(), expected);
        }
    }
}

#[tokio::test]
async fn a_changed_response_shape_is_invalid_and_never_an_empty_list() {
    for field in ["ID", "DNSName", "Online", "ExitNodeOption"] {
        let mut data = report();
        data["Version"] = json!("1.200.1");
        data["Peer"]["slot"].as_object_mut().unwrap().remove(field);
        let error = Catalog::default().refresh(&fake(data, true)).await.err();
        assert_eq!(error, Some("invalid local response"), "{field}");
    }
    for (path, value) in [
        ("/Peer/slot/Expired", json!("no")),
        ("/Peer/slot/Expired", json!(null)),
        ("/ExitNodeStatus", json!(null)),
        ("/ExitNodeStatus", json!(true)),
        ("/ExitNodeStatus", json!({"ID":"fixture7"})),
    ] {
        let mut data = report();
        data["Peer"]["slot"]["Expired"] = json!(false);
        *data.pointer_mut(path).unwrap() = value;
        let error = Catalog::default().refresh(&fake(data, true)).await.err();
        assert_eq!(error, Some("invalid local response"), "{path}");
    }
    let mut unused = report();
    unused.as_object_mut().unwrap().remove("ExitNodeStatus");
    assert!(current(&fake(unused, true), &Intent::Auto).await.is_err());
    for field in [
        "CorpDNS",
        "ExitNodeAllowLANAccess",
        "ExitNodeIP",
        "ExitNodeID",
    ] {
        let mut api = fake(report(), true);
        api.prefs.as_object_mut().unwrap().remove(field);
        let error = current(&api, &Intent::Auto).await.err();
        assert_eq!(error, Some("invalid local response"), "{field}");
    }
}

#[tokio::test]
async fn automatic_requires_trusted_offer_and_online_match() {
    for dns in [
        "a.b.mullvad.ts.net",
        "a.mullvad.ts.net.invalid",
        "a_.mullvad.ts.net",
        "-a.mullvad.ts.net",
        "a.mullvad.ts.net..",
        "mullvad.ts.net",
    ] {
        let mut data = report();
        data["Peer"]["slot"]["DNSName"] = json!(dns);
        let api = fake(data, true);
        assert!(apply(&api, &Intent::Auto, None).await.is_err());
        assert_eq!(*api.calls.lock().unwrap(), ["status"]);
        assert!(current(&api, &Intent::Auto).await.is_err());
    }
    for (key, value) in [
        ("BackendState", json!("Stopped")),
        ("ExitNodeStatus", Value::Null),
        ("ExitNodeStatus", json!({"ID":"fixture7","Online":false})),
        ("ExitNodeStatus", json!({"ID":"other","Online":true})),
    ] {
        let mut data = report();
        data[key] = value;
        assert!(current(&fake(data, true), &Intent::Auto).await.is_err());
    }
}

#[tokio::test]
async fn automatic_snapshot_requires_the_resolved_online_offer() {
    let mut status = report();
    status["Version"] = json!("1.106.5");
    status["Peer"]["alternate"] = json!({
        "ID":"fixture8", "DNSName":"lake-8.mullvad.ts.net.",
        "Online":true, "ExitNodeOption":true
    });
    for (target, ok) in [
        ("fixture7", true),
        ("fixture8", false),
        ("auto:any", false),
        ("", false),
        ("unknown", false),
    ] {
        let mut api = fake(status.clone(), true);
        api.prefs["ExitNodeID"] = json!(target);
        assert_eq!(current(&api, &Intent::Auto).await.is_ok(), ok, "{target}");
    }
    for (key, value) in [
        ("Online", json!(false)),
        ("Expired", json!(true)),
        ("ExitNodeOption", json!(false)),
        ("DNSName", json!("lake-9.example.org.")),
    ] {
        let mut data = status.clone();
        data["Peer"]["slot"][key] = value;
        let api = fake(data, true);
        assert!(current(&api, &Intent::Auto).await.is_err());
        assert!(apply(&api, &Intent::Auto, None).await.is_err());
    }
}

#[tokio::test]
async fn automatic_preferences_may_resolve_but_must_not_change_a_resolved_target() {
    let mut status = report();
    status["Version"] = json!("1.106.5");
    status["Peer"]["alternate"] = json!({
        "ID":"fixture8", "DNSName":"lake-8.mullvad.ts.net.",
        "Online":true, "ExitNodeOption":true
    });
    for (patch, readback, ok) in [
        ("", "auto:any", true),
        ("auto:any", "auto:any", true),
        ("auto:any", "fixture7", true),
        ("", "fixture7", true),
        ("fixture7", "fixture7", true),
        ("fixture7", "fixture8", false),
        ("fixture7", "", false),
        ("fixture7", "auto:any", false),
        ("unknown", "fixture7", false),
        ("auto:any", "unknown", false),
    ] {
        let mut api = fake(status.clone(), true);
        api.patch["ExitNodeID"] = json!(patch);
        api.prefs["ExitNodeID"] = json!(readback);
        assert_eq!(
            apply(&api, &Intent::Auto, None).await.is_ok(),
            ok,
            "{patch} -> {readback}"
        );
        if ok && readback != "fixture7" {
            assert!(current(&api, &Intent::Auto).await.is_err());
        }
    }
}

#[tokio::test]
async fn masked_writes_need_independent_safe_readback() {
    for (intent, auto) in [(pin(), false), (Intent::Auto, true)] {
        let ok = fake(report(), auto);
        apply(&ok, &intent, None).await.unwrap();
        assert_eq!(*ok.calls.lock().unwrap(), ["status", "patch", "prefs"]);
        for (field, value) in [
            ("CorpDNS", json!(false)),
            ("ExitNodeAllowLANAccess", json!(true)),
            ("ExitNodeIP", json!("192.0.2.1")),
            ("AutoExitNode", json!("wrong")),
            ("ExitNodeID", json!("different")),
            ("CorpDNS", Value::Null),
        ] {
            let mut api = fake(report(), auto);
            api.prefs[field] = value;
            assert!(apply(&api, &intent, None).await.is_err());
            assert_eq!(*api.calls.lock().unwrap(), ["status", "patch", "prefs"]);
            assert!(current(&api, &intent).await.is_err());
        }
    }
}

#[tokio::test]
async fn snapshot_excludes_counters_but_binds_version_and_preferences() {
    let mut data = report();
    let baseline = current(&fake(data.clone(), true), &Intent::Auto)
        .await
        .unwrap();
    data["Peer"]["slot"]["RxBytes"] = json!(99);
    assert!(
        baseline
            == current(&fake(data.clone(), true), &Intent::Auto)
                .await
                .unwrap()
    );
    assert!(baseline != current(&fake(data.clone(), false), &pin()).await.unwrap());
    data["Version"] = json!("1.106.7");
    assert!(baseline != current(&fake(data, true), &Intent::Auto).await.unwrap());
}

#[tokio::test]
async fn successor_is_the_next_eligible_exit_in_relay_order() {
    let peer = |id: &str, relay: &str, online: bool| json!({"ID":id, "DNSName":format!("{relay}.mullvad.ts.net."), "Online":online, "ExitNodeOption":true});
    let mut data = report();
    data["Peer"] = json!({
        "a": peer("n1", "hill-1", true),
        "b": peer("n2", "hill-2", false),
        "c": peer("n3", "hill-3", true),
        "d": peer("n4", "lake-1", true),
    });
    for (active, expected) in [("n1", "n3"), ("n3", "n4"), ("n4", "n1"), ("n2", "n1")] {
        data["ExitNodeStatus"]["ID"] = json!(active);
        let api = fake(data.clone(), false);
        assert_eq!(successor(&api).await.unwrap().id, expected);
        assert_eq!(*api.calls.lock().unwrap(), ["status"]);
    }
    data.as_object_mut().unwrap().remove("ExitNodeStatus");
    assert_eq!(
        successor(&fake(data.clone(), false)).await.unwrap().id,
        "n1"
    );
    data["Peer"] = json!({"b": peer("n2", "hill-2", false)});
    assert!(successor(&fake(data, false)).await.is_err());
}
