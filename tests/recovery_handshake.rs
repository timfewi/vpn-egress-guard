//! Independent numeric specimens exercise the real three-read admission path.
#[path = "support/nft.rs"]
mod nft;
use nft::{LISTING, fixture, named};
use serde_json::{Value, json, to_vec};
use vpn_egress_guard::enforcement::{
    readback::{Identity, observe, observe_lease},
    render::base,
};

fn closed(before: &Value, text: &str, after: &Value) -> bool {
    let (links, _) = fixture();
    observe(
        &to_vec(before).unwrap(),
        text.as_bytes(),
        &to_vec(after).unwrap(),
        Some(&links),
        true,
    )
    .is_ok()
}

fn element(local: &str, port: u64, id: u64, expires: u64) -> Value {
    json!({"elem":{"val":{"concat":[local,port,id]},"expires":expires}})
}

fn with_text(family: u8, entries: &str) -> String {
    let (start, rest) = LISTING
        .split_once(&format!("set recovery{family} {{"))
        .unwrap();
    let end = rest.replacen(
        "timeout 2s",
        &format!("timeout 2s\n        elements = {{ {entries} }}"),
        1,
    );
    format!("{start}set recovery{family} {{{end}")
}

#[test]
fn only_the_listener_adds_and_only_the_inverse_syn_ack_consumes() {
    let (mut links, _) = fixture();
    links.recovery4 = "100.70.9.8".parse().unwrap();
    links.recovery6 = "fd7a:115c:a1e0::78".parse().unwrap();
    let text = base(Some(&links)).unwrap();
    assert_eq!(text.matches("@recovery").count(), 4);
    assert!(!text.contains("update "));
    assert!(!text.contains(" mark "));
    for (family, ip, peer) in [
        (4, "ip", links.recovery4.to_string()),
        (6, "ip6", links.recovery6.to_string()),
    ] {
        let mut lines = text
            .lines()
            .filter(|l| l.contains(&format!("@recovery{family}")));
        let syn = lines.next().unwrap();
        let reply = lines.next().unwrap();
        assert!(syn.contains(&format!("recovery_observe iifname \"tailscale0\" {ip} saddr {peer} tcp dport 22 tcp flags == syn ct direction original ct state new socket cgroupv2 level 1 \"vpnrecovery.slice\" add @recovery{family}")));
        assert!(!syn.contains("accept"));
        assert!(reply.contains(&format!("output oifname \"tailscale0\" meta skuid 0 {ip} daddr {peer} tcp sport 22 tcp flags == syn,ack ct direction reply ct state established {ip} saddr . tcp dport . ct id @recovery{family} accept")));
        assert!(text.contains(&format!("socket cgroupv2 level 1 \"vpnrecovery.slice\" {ip} daddr {peer} tcp sport 22 ct direction reply ct state established accept")));
        assert!(lines.next().is_none());
    }
}

#[test]
fn no_partial_graph_or_relaxed_predicate_in_either_family() {
    let (_, image) = fixture();
    assert!(closed(&image, LISTING, &image));
    for family in [4, 6] {
        for label in [
            format!("guard-syn{family}"),
            format!("guard-synack{family}"),
        ] {
            let mut short = image.clone();
            short["nftables"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["rule"]["comment"] != label);
            let companion = LISTING
                .lines()
                .filter(|l| !l.contains(&label))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!closed(&short, &companion, &short));
            let count = named(&mut image.clone(), "rule", &label)["expr"]
                .as_array()
                .unwrap()
                .len();
            for i in 0..count {
                let mut bad = image.clone();
                named(&mut bad, "rule", &label)["expr"]
                    .as_array_mut()
                    .unwrap()
                    .remove(i);
                assert!(!closed(&bad, LISTING, &bad), "{label}, removed {i}");
            }
        }
        let set = format!("recovery{family}");
        for (field, value) in [
            ("flags", json!(["dynamic"])),
            ("size", json!(129)),
            ("timeout", json!(3)),
            ("type", json!("ipv4_addr")),
            ("handle", json!(11)),
        ] {
            let mut bad = image.clone();
            named(&mut bad, "set", &set)[field] = value;
            assert!(!closed(&bad, LISTING, &bad));
        }
        for (prefix, path, value) in [
            ("syn", "/3/match/right", json!(0xc2)),
            ("syn", "/3/match/op", json!("in")),
            ("syn", "/4/match/right", json!(1)),
            ("syn", "/5/match/right", json!(2)),
            ("syn", "/6/match/right", json!("vpntransport.slice")),
            ("syn", "/7/set/op", json!("update")),
            ("syn", "/7/set/set", json!("@lease")),
            ("syn", "/7/set/elem/concat/2/ct/key", json!("mark")),
            ("synack", "/1/match/right", json!(39801)),
            ("synack", "/4/match/right", json!(16)),
            ("synack", "/5/match/right", json!(0)),
            ("synack", "/6/match/op", json!("==")),
            (
                "synack",
                "/7/match/right",
                json!(format!("@recovery{}", 10 - family)),
            ),
            (
                "synack",
                "/7/match/left/concat/0/payload/field",
                json!("daddr"),
            ),
            (
                "synack",
                "/7/match/left/concat/1/payload/field",
                json!("sport"),
            ),
        ] {
            let mut bad = image.clone();
            *named(&mut bad, "rule", &format!("guard-{prefix}{family}"))["expr"]
                .pointer_mut(path)
                .unwrap() = value;
            assert_ne!(bad, image);
            assert!(!closed(&bad, LISTING, &bad), "{family} {prefix} {path}");
        }
    }
}

#[test]
fn even_mutually_consistent_broadenings_and_handle_drift_fail() {
    let (_, image) = fixture();
    let mut changed = image.clone();
    changed["nftables"][0]["metainfo"]["release_name"] = json!("another");
    assert!(!closed(&image, LISTING, &changed));
    assert!(closed(&changed, LISTING, &changed));
    for (kind, name, path, value, old, new) in [
        (
            "chain",
            "recovery_observe",
            "/prio",
            json!(11),
            "hook input priority 10",
            "hook input priority 11",
        ),
        (
            "set",
            "recovery4",
            "/size",
            json!(256),
            "size 128",
            "size 256",
        ),
        (
            "rule",
            "guard-syn4",
            "/expr/7/set/op",
            json!("update"),
            "add @recovery4",
            "update @recovery4",
        ),
        (
            "rule",
            "guard-synack4",
            "/expr/4/match/right",
            json!(16),
            "flags == 0x12",
            "flags == 0x10",
        ),
    ] {
        let mut bad = image.clone();
        *named(&mut bad, kind, name).pointer_mut(path).unwrap() = value;
        let changed = LISTING.replacen(old, new, 1);
        assert_ne!(LISTING, changed);
        assert!(!closed(&bad, &changed, &bad));
    }
    for (kind, name) in [
        ("chain", "recovery_observe"),
        ("rule", "guard-synack4"),
        ("rule", "guard-syn6"),
        ("set", "recovery6"),
    ] {
        let mut next = image.clone();
        let handle = &mut named(&mut next, kind, name)["handle"];
        let revised = LISTING.replace(&format!("handle {handle}\n"), "handle 999\n");
        *handle = json!(999);
        assert!(closed(&next, &revised, &next));
        assert!(!closed(&image, &revised, &next));
        assert!(!closed(&next, LISTING, &image));
    }
}

#[test]
fn companion_corroborates_each_hook_schema_level_operation_and_tuple() {
    let (_, image) = fixture();
    for (old, new) in [
        ("hook input", "hook forward"),
        ("policy accept;", "policy drop;"),
        ("flags dynamic,timeout", "flags timeout"),
        ("timeout 2s", "timeout 2ms"),
        ("typeof ip6 daddr", "typeof ip daddr"),
        ("iifname", "oifname"),
        ("tcp flags == 0x2 ", "tcp flags == 0x12 "),
        ("ct direction 0", "ct direction 1"),
        ("ct state 0x8", "ct state 0x2"),
        ("tcp flags == 0x12", "tcp flags 0x12"),
        (
            "level 1 \"vpnrecovery.slice\" add",
            "level 2 \"vpnrecovery.slice\" add",
        ),
        ("add @recovery6", "update @recovery6"),
        ("ct id } comment", "ct id } accept comment"),
        (
            "ip saddr . tcp dport . ct id",
            "tcp dport . ip saddr . ct id",
        ),
        ("@recovery6 accept", "@recovery4 accept"),
        (". ct id", ". ct mark"),
    ] {
        let changed = LISTING.replacen(old, new, 1);
        assert_ne!(changed, LISTING);
        assert!(!closed(&image, &changed, &image), "{old} -> {new}");
    }
}

#[test]
fn churn_may_differ_in_all_three_readings_even_at_zero_whole_seconds() {
    let (_, mut first) = fixture();
    let mut last = first.clone();
    named(&mut first, "set", "recovery4")["elem"] =
        json!([element("100.72.4.4", 65535, u32::MAX.into(), 0)]);
    named(&mut last, "set", "recovery6")["elem"] = json!([element("fd7a:115c:a1e0::44", 1, 0, 2)]);
    for sep in [", ", ",\n             "] {
        let text = with_text(
            6,
            &format!("fd00::8 . 44100 . 1 expires 1s{sep}fd00::8 . 44100 . 2 expires 0s"),
        );
        assert!(closed(&first, &text, &last));
        assert!(closed(&last, &text, &first));
    }
}

#[test]
fn dynamic_set_counts_can_include_expired_entries_but_never_expand_capacity() {
    let (_, mut first) = fixture();
    let mut last = first.clone();
    let set = named(&mut first, "set", "recovery4");
    set["count"] = json!(2);
    set["elem"] = json!([element("100.72.4.4", 45525, 123, 0)]);
    // The kernel hides expired keys before reclaiming their allocation.
    named(&mut last, "set", "recovery6")["count"] = json!(1);
    let batch = with_text(4, "100.72.4.4 . 45525 . 123 expires 0s");
    let counted = batch.replacen("size 128", "size 128\t# count 1", 1);
    assert!(closed(&first, &counted, &last));
    let empty = LISTING.replace("size 128", "size 128\t# count 2");
    assert!(closed(&last, &empty, &first));
    for bad in [
        json!(0),
        json!(129),
        json!(-1),
        json!(null),
        json!("1"),
        json!(true),
    ] {
        let mut changed = first.clone();
        named(&mut changed, "set", "recovery4")["count"] = bad;
        assert!(!closed(&changed, &counted, &last));
        assert!(!closed(&last, &counted, &changed));
    }
    for suffix in ["0", "129", "01", "-1", "1 extra", "1\t# count 1"] {
        let invalid = counted.replace("# count 1", &format!("# count {suffix}"));
        assert!(!closed(&first, &invalid, &last));
    }
    let mut changed = first.clone();
    named(&mut changed, "set", "lease")["count"] = json!(1);
    assert!(!closed(&changed, &counted, &last));
    let two = "100.72.4.4 . 45525 . 123 expires 0s, 100.72.4.4 . 45526 . 124 expires 1s";
    let undercount = with_text(4, two).replacen("size 128", "size 128\t# count 1", 1);
    assert!(!closed(&first, &undercount, &last));
    let set = named(&mut first, "set", "recovery4");
    set["count"] = json!(1);
    set["elem"]
        .as_array_mut()
        .unwrap()
        .push(element("100.72.4.4", 45526, 124, 1));
    assert!(!closed(&first, &counted, &last));
}

#[test]
fn invalid_witnesses_on_either_side_do_not_disappear_in_normalization() {
    let (_, image) = fixture();
    let one = element("fd00::7", 42, 7, 0);
    let mut invalid = vec![
        json!(null),
        json!([one, element("fd00:0::7", 42, 7, 1)]),
        json!([element("100.72.4.4", 42, 7, 0)]),
        json!([element("fd00::7%eth0", 42, 7, 0)]),
        json!([element("fd00::7", 0, 7, 0)]),
        json!([element("fd00::7", 65536, 7, 0)]),
        json!([element("fd00::7", 42, 1 << 32, 0)]),
        json!([element("fd00::7", 42, 7, 3)]),
        json!([{"elem":{"val":{"concat":["fd00::7",42,7]}}}]),
        json!(
            (0..129)
                .map(|id| element("fd00::7", 42, id, 1))
                .collect::<Vec<_>>()
        ),
    ];
    for (path, v) in [
        ("/elem/expires", json!(-1)),
        ("/elem/expires", json!(false)),
        ("/elem/val/concat", json!(["fd00::7", 42])),
        ("/elem/val/concat/2", json!("11")),
        ("/elem/val", json!([["fd00::7", 42, 7]])),
    ] {
        let mut bad = one.clone();
        *bad.pointer_mut(path).unwrap() = v;
        invalid.push(json!([bad]));
    }
    for path in ["", "/elem", "/elem/val"] {
        let mut extra = one.clone();
        extra.pointer_mut(path).unwrap()["timeout"] = json!(2);
        invalid.push(json!([extra]));
    }
    for entries in invalid {
        let mut bad = image.clone();
        named(&mut bad, "set", "recovery6")["elem"] = entries;
        assert!(!closed(&bad, LISTING, &image));
        assert!(!closed(&image, LISTING, &bad));
    }
}

#[test]
fn reject_ambiguous_units_duplicate_keys_and_invalid_text_capacity() {
    let (_, image) = fixture();
    let good = "fd00::7 . 1 . 2 expires 0s";
    for body in [
        "",
        "fd00::1 . 10 . 2 expires 1ms",
        "fd00::1 . 10 . 2 expires 3s",
        "fd00::1 . 0 . 2 expires 1s",
        "fd00::1 . 65536 . 2 expires 1s",
        "fd00::1 . 1 . 4294967296 expires 1s",
        "fd00::1 . +1 . 2 expires 1s",
        "100.72.4.4 . 1 . 2 expires 1s",
        "fd00::7 . 1 . 2 . 3 expires 1s",
        &format!("{good},"),
        &format!("{good},\n fd00:0::7 . 1 . 2 expires 1s"),
        &format!("{good} accept"),
        &format!("{good} }}\n elements = {{ {good}"),
    ] {
        assert!(!closed(&image, &with_text(6, body), &image), "{body}");
    }
    let entries = (0..129)
        .map(|id| format!("fd00::1 . 1 . {id} expires 0s"))
        .collect::<Vec<_>>();
    assert!(closed(
        &image,
        &with_text(6, &entries[..128].join(", ")),
        &image
    ));
    assert!(!closed(&image, &with_text(6, &entries.join(", ")), &image));
}

#[test]
fn witness_never_substitutes_for_a_lease_identity_or_positive_timer() {
    let (links, mut image) = fixture();
    named(&mut image, "set", "recovery4")["elem"] = json!([element("100.72.4.4", 42, 11, 0)]);
    let text = with_text(4, "100.72.4.4 . 42 . 11 expires 0s");
    let check = |first: &Value, middle: &str, last: &Value, index, continuity, elapsed| {
        observe_lease(
            &to_vec(first).unwrap(),
            middle.as_bytes(),
            &to_vec(last).unwrap(),
            &links,
            continuity,
            Identity {
                expected_index: 63,
                index_before: 63,
                index_after: index,
            },
            elapsed,
        )
        .is_ok()
    };
    assert!(!check(&image, &text, &image, 63, true, 20));
    let active = |left| {
        let mut result = image.clone();
        named(&mut result, "set", "lease")["elem"] =
            json!([{"elem":{"val":"tailscale0","timeout":7,"expires":left}}]);
        result
    };
    let middle = text.replace(
        "flags timeout",
        "flags timeout\n        elements = { \"tailscale0\" timeout 7s expires 6s }",
    );
    let mut last = active(6);
    named(&mut last, "set", "recovery4")["elem"] = json!([]);
    assert!(check(&active(7), &middle, &last, 63, true, 20));
    assert!(!check(&active(7), &middle, &last, 63, false, 20));
    assert!(!check(&active(7), &middle, &last, 64, true, 20));
    assert!(!check(&active(7), &middle, &last, 63, true, 2000));
    assert!(!check(&last, &middle, &active(7), 63, true, 20));
    assert!(!check(&active(7), &middle, &active(0), 63, true, 20));
    assert!(!check(
        &last,
        &middle.replace("6s", "0s"),
        &last,
        63,
        true,
        20
    ));
    assert!(!closed(&last, &middle, &last));
}
