#[path = "support/nft.rs"]
mod nft;
use nft::{LISTING, fixture};
use serde_json::{Value, json};
use vpn_egress_guard::enforcement::readback::{closed, observe};

fn matches(image: &Value, text: &str) -> bool {
    let (links, _) = fixture();
    let bytes = serde_json::to_vec(image).unwrap();
    observe(&bytes, text.as_bytes(), &bytes, Some(&links), true).is_ok()
}

#[test]
fn a_structural_example_cannot_substitute_for_linux_evidence() {
    let (links, mut image) = fixture();
    let bytes = serde_json::to_vec(&image).unwrap();
    assert!(closed(&bytes, Some(&links)).is_err());
    assert!(matches(&image, LISTING));
    let legacy: Value = serde_json::from_str(include_str!("fixtures/closed.json")).unwrap();
    let legacy_links = serde_json::from_value(legacy["links"].clone()).unwrap();
    let old = serde_json::to_vec(&legacy["image"]).unwrap();
    assert!(closed(&old, Some(&legacy_links)).is_ok());
    assert!(observe(&old, LISTING.as_bytes(), &old, Some(&legacy_links), true).is_err());
    // Each change on its own broke the original one-image comparison.
    for (label, path) in [
        ("guard-1", "/expr/2/match/left/socket"),
        ("guard-1", "/expr/5/match/right"),
        ("guard-1", "/expr/6/match/right"),
        ("guard-11", "/expr/2/match/right/set"),
    ] {
        let mut single = legacy["image"].clone();
        *nft::named(&mut single, "rule", label)
            .pointer_mut(path)
            .unwrap() = nft::named(&mut image, "rule", label)
            .pointer(path)
            .unwrap()
            .clone();
        assert!(
            closed(&serde_json::to_vec(&single).unwrap(), Some(&legacy_links)).is_err(),
            "{path}"
        );
    }
}

#[test]
fn boot_requires_both_drop_chains_and_no_exceptions() {
    let (_, mut image) = fixture();
    image["nftables"].as_array_mut().unwrap().retain(|row| {
        row.get("metainfo").is_some()
            || row.get("table").is_some()
            || row["set"]["name"] == "lease"
            || matches!(row["chain"]["name"].as_str(), Some("output" | "forward"))
    });
    let bare = "table inet vpn_guard { # handle 10
        set lease { # handle 11
            type iface_index
            flags timeout
        }
        chain output { # handle 12
            type filter hook output priority 10; policy drop;
        }
        chain forward { # handle 13
            type filter hook forward priority 10; policy drop;
        }
    }";
    let bytes = serde_json::to_vec(&image).unwrap();
    let boot = |text: &str| observe(&bytes, text.as_bytes(), &bytes, None, true).is_ok();
    assert!(boot(bare));
    assert!(!boot(LISTING));
    assert!(!boot(&bare.replace("drop", "accept")));
    assert!(!boot(&bare.replace("chain forward", "chain output")));
    assert!(!matches(&image, bare));
}

#[test]
fn every_socket_needs_one_exact_companion_on_the_same_rule() {
    let (_, image) = fixture();
    for (from, to) in [
        ("level 1", "level 10"),
        ("level 1", ""),
        (
            "socket",
            "socket cgroupv2 level 1 \"vpnrecovery.slice\" socket",
        ),
        ("vpntransport.slice", "vpnrecovery.slice"),
        ("# handle 101", "# handle 1001"),
        ("# handle 12\n", "# handle 13\n"),
        ("guard-2\"", "guard-5\""),
        ("1.1.1.1 tcp", "1.1.1.2 tcp"),
        (
            "accept comment",
            "socket cgroupv2 level 1 \"vpntransport.slice\" accept comment",
        ),
    ] {
        let bad = LISTING.replacen(from, to, 1);
        assert_ne!(bad, LISTING);
        assert!(!matches(&image, &bad), "{from} -> {to}");
    }
}

#[test]
fn numeric_ct_requires_exact_type_operator_and_slice() {
    let (_, image) = fixture();
    for (key, wrong) in [
        ("2/match/left/socket/key", json!("transparent")),
        ("2/match/right", json!("vpntransport.slice")),
        ("5/match/right", json!(0)),
        ("5/match/right", json!("1")),
        ("6/match/right", json!(4)),
        ("6/match/op", json!("==")),
        ("6/match/right", json!("established")),
    ] {
        let mut bad = image.clone();
        *nft::named(&mut bad, "rule", "guard-1")
            .pointer_mut(&format!("/expr/{key}"))
            .unwrap() = wrong;
        assert!(!matches(&bad, LISTING), "{key}");
    }
    for key in ["level", "other"] {
        let mut bad = image.clone();
        nft::named(&mut bad, "rule", "guard-1")["expr"][2]["match"]["left"]["socket"][key] =
            json!(1);
        assert!(!matches(&bad, LISTING));
    }
}

#[test]
fn coalescing_the_last_two_denials_does_not_permit_a_gap_or_overlap() {
    let (_, image) = fixture();
    for comment in ["guard-11", "guard-12"] {
        for (addr, len) in [("224.0.0.0", 4), ("224.0.0.0", 2), ("225.0.0.0", 3)] {
            let mut bad = image.clone();
            let set = nft::named(&mut bad, "rule", comment)["expr"][2]["match"]["right"]["set"]
                .as_array_mut()
                .unwrap();
            *set.last_mut().unwrap() = json!({"prefix":{"addr":addr,"len":len}});
            let label = format!("\"{comment}\"");
            let line = LISTING.lines().find(|line| line.contains(&label)).unwrap();
            let text =
                LISTING.replace(line, &line.replace("224.0.0.0/3", &format!("{addr}/{len}")));
            assert!(!matches(&bad, &text));
        }
    }
}

#[test]
fn two_json_readings_must_agree_even_when_the_text_matches_one() {
    let (links, mut image) = fixture();
    let old = serde_json::to_vec(&image).unwrap();
    nft::named(&mut image, "rule", "guard-1")["handle"] = json!(773);
    let new = serde_json::to_vec(&image).unwrap();
    let text = LISTING.replace("# handle 101", "# handle 773");
    let check = |a: &[u8], b: &[u8], ok| observe(a, text.as_bytes(), b, Some(&links), ok);
    let first = observe(&old, LISTING.as_bytes(), &old, Some(&links), true).unwrap();
    assert!(!first.same_base(&check(&new, &new, true).unwrap()));
    assert!(check(&new, &old, true).is_err());
    assert!(check(&old, &new, true).is_err());
    assert!(check(&new, &new, false).is_err());
    assert!(check(&new, b"", true).is_err());
}

#[test]
fn truncated_oversized_and_unrecognized_views_fail_closed() {
    let (_, mut image) = fixture();
    for text in [
        "".to_owned(),
        LISTING.trim_end_matches(['}', '\n']).to_owned(),
        format!("{LISTING}{LISTING}"),
        format!("{LISTING}\0"),
        format!("{LISTING}{}", " ".repeat(512 * 1024)),
    ] {
        assert!(!matches(&image, &text));
    }
    nft::named(&mut image, "set", "lease")["elem"] =
        json!([{"elem":{"val":9,"timeout":7,"expires":6}}]);
    assert!(!matches(&image, LISTING));
    nft::named(&mut image, "set", "lease")["elem"] = json!([]);
    image["nftables"].as_array_mut().unwrap().remove(0);
    assert!(!matches(&image, LISTING));
}
