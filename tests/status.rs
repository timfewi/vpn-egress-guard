use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
};
use uuid::Uuid;
use vpn_egress_guard::{
    client::status::read,
    domain::machine::State::*,
    domain::profile::{Choice, Intent},
    platform::status::{forget, publish, restore, save},
    protocol::status::evaluate,
};

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn crash_expiry_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o755);
    let path = dir.path().join("status.json");
    let owner = dir.path().metadata().unwrap().uid();
    let id = Uuid::from_u128(123);
    let at = |now| read(&path, id, now, owner);
    assert_eq!(at(10), Unknown);
    publish(&path, id, 10, Ready, Some(50)).unwrap();
    let old = fs::File::open(&path).unwrap();
    assert_eq!(old.metadata().unwrap().mode() & 0o7777, 0o644);
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains(&id.to_string()));
    assert!(!text.contains(&id.simple().to_string()));
    assert_eq!(at(9), Unknown);
    assert_eq!(at(49), Ready);
    assert_eq!(at(50), Unknown);
    assert_eq!(read(&path, Uuid::from_u128(124), 10, owner), Unknown);
    assert_eq!(read(&path, id, 10, owner ^ 1), Unknown);
    for state in [Ready, Locked] {
        publish(&path, id, 10, state, Some(5000)).unwrap();
        assert_ne!(
            old.metadata().unwrap().ino(),
            path.metadata().unwrap().ino()
        );
        assert_eq!(at(1509), state);
        assert_eq!(at(1510), Unknown);
    }
    for state in [Selecting, Verifying, Ready] {
        publish(&path, id, 10, state, None).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("\"state\":\"unknown\"")
        );
        assert_eq!(at(10), Unknown);
    }
    assert_eq!(evaluate(Ready, true, 1501), Unknown);
    assert_eq!(evaluate(Ready, false, 1), Unknown);
}

#[test]
fn malformed_or_untrusted_export() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o755);
    let path = dir.path().join("status.json");
    let owner = dir.path().metadata().unwrap().uid();
    let id = Uuid::from_u128(99);
    publish(&path, id, 1, Ready, Some(2000)).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    for bad in [
        text.replace("1501", "1502"),
        text.replace("1501", "\"1501\""),
        text.replace("\"ready\"", "{\"ready\":null}"),
        text.replace('{', "{\"version\":1,"),
        format!("{text}{{}}"),
        "x".repeat(513),
    ] {
        fs::write(&path, bad).unwrap();
        assert_eq!(read(&path, id, 100, owner), Unknown);
    }
    fs::write(&path, text).unwrap();
    chmod(&path, 0o666);
    assert_eq!(read(&path, id, 100, owner), Unknown);
    chmod(&path, 0o644);
    let alias = dir.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert_eq!(read(&alias, id, 100, owner), Unknown);
    fs::hard_link(&path, dir.path().join("link")).unwrap();
    assert_eq!(read(&path, id, 100, owner), Unknown);
}

#[test]
fn private_choice_only() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    let path = dir.path().join("intent.json");
    let owner = dir.path().metadata().unwrap().uid();
    let pinned = Choice::Selected(Intent::Pinned("example-1".into()));
    save(&path, &pinned).unwrap();
    assert!(restore(&path, owner) == Ok(Some(pinned)));
    assert!(restore(&path, owner ^ 1).is_err());
    let old = fs::File::open(&path).unwrap();
    assert_eq!(old.metadata().unwrap().mode() & 0o7777, 0o600);
    let automatic = Choice::Selected(Intent::Auto);
    save(&path, &automatic).unwrap();
    assert_ne!(
        old.metadata().unwrap().ino(),
        path.metadata().unwrap().ino()
    );
    assert!(save(&path, &Choice::Selected(Intent::Pinned("../bad".into()))).is_err());
    assert!(restore(&path, owner) == Ok(Some(automatic.clone())));
    chmod(dir.path(), 0o755);
    assert!(restore(&path, owner).is_err());
    assert!(save(&path, &automatic).is_err());
    chmod(dir.path(), 0o700);
    chmod(&path, 0o644);
    assert!(restore(&path, owner).is_err());
    chmod(&path, 0o600);
    for bad in [
        r#"{"version":1,"intent":"auto","state":"ready"}"#,
        r#"{"version":1,"intent":{"pinned":"../bad"}}"#,
        r#"[1,"auto"]"#,
    ] {
        fs::write(&path, bad).unwrap();
        assert!(restore(&path, owner).is_err());
    }
    forget(&path).unwrap();
    forget(&path).unwrap();
    assert!(!path.exists());
}

#[test]
fn a_lock_record_is_neither_missing_nor_a_selection() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    let path = dir.path().join("intent.json");
    let owner = dir.path().metadata().unwrap().uid();
    assert!(restore(&path, owner) == Ok(None));
    save(&path, &Choice::Locked).unwrap();
    assert_eq!(fs::read(&path).unwrap(), br#"{"version":1,"intent":null}"#);
    assert!(restore(&path, owner) == Ok(Some(Choice::Locked)));
    for damaged in ["", r#"{"version":1}"#, r#"{"version":2,"intent":null}"#] {
        fs::write(&path, damaged).unwrap();
        assert!(restore(&path, owner).is_err());
    }
    fs::remove_file(&path).unwrap();
    symlink(dir.path().join("absent"), &path).unwrap();
    assert!(restore(&path, owner).is_err());
}
