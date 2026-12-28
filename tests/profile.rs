use std::{
    fs::{self, File, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    process::Command,
};
use vpn_egress_guard::{
    domain::profile::{Intent, LIMIT, Mode, Profile},
    platform::files::{CheckedFile, FileError},
};

const EXAMPLE: &str = include_str!("../examples/profile.example.toml");

#[test]
fn syntax_does_not_activate_a_disabled_profile() {
    assert!(
        Profile::parse(EXAMPLE.as_bytes())
            .unwrap()
            .enabled_intent()
            .is_err()
    );
    let auto = EXAMPLE.replace("false", "true");
    assert!(matches!(
        Profile::parse(auto.as_bytes()).unwrap().enabled_intent(),
        Ok(Intent::Auto)
    ));
    let pin = auto.replace("selection = \"auto\"", "selection = \"pinned\"");
    assert!(Profile::parse(pin.as_bytes()).is_err());
    let selected = format!("{pin}exit_id = 'n-Test_8'\n");
    assert!(
        matches!(Profile::parse(selected.as_bytes()).unwrap().enabled_intent(),Ok(Intent::Pinned(id)) if id == "n-Test_8")
    );
    for id in [
        "",
        "a/b",
        "n test",
        "..",
        "-option",
        "url:123",
        &"x".repeat(65),
    ] {
        assert!(Profile::parse(format!("{pin}exit_id = '{id}'\n").as_bytes()).is_err());
    }
}

#[test]
fn reject_schema_extensions_and_type_coercions() {
    for key in [
        "token", "endpoint", "hook", "import", "lan", "direct", "enabled", "exit_id",
    ] {
        assert!(Profile::parse(format!("{EXAMPLE}{key} = 'marker'\n").as_bytes()).is_err());
    }
    for malformed in [
        EXAMPLE.replace("false", "'true'"),
        EXAMPLE.replace("= 1", "= 2"),
        EXAMPLE.replace("strict", "relaxed"),
        EXAMPLE.replace("enabled", "unknown"),
        EXAMPLE.replace("selection = \"auto\"", "selection = \"direct\""),
        EXAMPLE.replace("mode = \"auto\"", "mode = \"direct\""),
        EXAMPLE.replace("mode = \"auto\"", "mode = true"),
        EXAMPLE.replace("tailscale-mullvad", "other"),
        format!("{EXAMPLE}enabled = false\n"),
    ] {
        assert!(Profile::parse(malformed.as_bytes()).is_err());
    }
    assert!(Profile::parse(&[0xff]).is_err());
    assert!(Profile::parse(&vec![b' '; LIMIT as usize + 1]).is_err());
}

#[test]
fn untrusted_owner_mode_special_files_links_and_missing_names() {
    let dir = tempfile::tempdir().unwrap();
    let root = File::open(dir.path()).unwrap();
    let owner = root.metadata().unwrap().uid();
    let file = dir.path().join("policy");
    let open = || CheckedFile::open(&root, &["policy"], owner);
    assert!(open().is_err());
    fs::create_dir(&file).unwrap();
    assert!(open().is_err());
    fs::remove_dir(&file).unwrap();
    fs::write(&file, EXAMPLE).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    assert!(CheckedFile::open(&root, &["policy"], owner.wrapping_add(1)).is_err());
    assert_eq!(open().unwrap().read(LIMIT).unwrap().0, EXAMPLE.as_bytes());
    assert!(matches!(open().unwrap().read(1), Err(FileError::TooLarge)));
    fs::set_permissions(&file, Permissions::from_mode(0o620)).unwrap();
    assert!(open().is_err());
    fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
    fs::hard_link(&file, dir.path().join("second")).unwrap();
    assert!(open().is_err());
    fs::remove_file(dir.path().join("second")).unwrap();
    symlink("policy", dir.path().join("alias")).unwrap();
    assert!(CheckedFile::open(&root, &["alias"], owner).is_err());
    symlink(".", dir.path().join("aliasdir")).unwrap();
    assert!(CheckedFile::open(&root, &["aliasdir", "policy"], owner).is_err());
    assert!(CheckedFile::open(&root, &["..", "policy"], owner).is_err());
    fs::set_permissions(dir.path(), Permissions::from_mode(0o777)).unwrap();
    assert!(open().is_err());
}

#[test]
fn replacing_either_parent_or_file_invalidates_the_held_descriptor() {
    for replace_parent in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = File::open(dir.path()).unwrap();
        let parent = dir.path().join("group");
        fs::create_dir(&parent).unwrap();
        let file = parent.join("profile");
        fs::write(&file, EXAMPLE).unwrap();
        let held = CheckedFile::open(&root, &["group", "profile"], root.metadata().unwrap().uid())
            .unwrap();
        if replace_parent {
            fs::rename(&parent, dir.path().join("old")).unwrap();
            fs::create_dir(&parent).unwrap();
        } else {
            fs::rename(&file, parent.join("old")).unwrap();
        }
        fs::write(&file, EXAMPLE).unwrap();
        assert!(matches!(held.read(LIMIT), Err(FileError::Replaced)));
    }
}

#[test]
fn validator_ignores_home_and_redacts_values() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("private-marker");
    let cli = std::path::absolute(env!("CARGO_BIN_EXE_vpnctl")).unwrap();
    let call = || {
        Command::new(&cli)
            .env_clear()
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path())
            .args(["profile", "validate", "--offline"])
            .arg(&input)
            .output()
            .unwrap()
    };
    fs::write(dir.path().join("profile.toml"), EXAMPLE).unwrap();
    assert!(!call().status.success());
    fs::write(&input, format!("{EXAMPLE}key = 'private-marker'\n")).unwrap();
    let bad = call();
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("marker"));
    fs::write(input.as_path(), EXAMPLE).unwrap();
    assert_eq!(call().stdout, b"valid\n");
}

#[test]
fn dhcp_wiring_is_optional_and_bounded() {
    let parse =
        |s: &str| Profile::parse(format!("{EXAMPLE}\n[dhcp]\ninterface='net0'\n{s}\n").as_bytes());
    assert!(Profile::parse(EXAMPLE.as_bytes()).unwrap().dhcp.is_none());
    let profile = parse("router='192.168.42.1'\nuser=1000").unwrap();
    assert!(profile.enabled_intent().is_err());
    assert_eq!(profile.dhcp.unwrap().user, 1000);
    for invalid in [
        "router='8.8.8.8'\nuser=1000",
        "router='192.168.42.255'\nuser=1000",
        "router='192.168.42.1'\nuser=39801",
        "router='192.168.42.1'\nuser=0",
        "router='192.168.42.1'\nuser=1000\nports=[22]",
        "user=1000",
    ] {
        assert!(parse(invalid).is_err());
    }
}

#[test]
fn mode_is_automatic_unless_manual_is_requested() {
    let mode = |text: &str| Profile::parse(text.as_bytes()).unwrap().mode;
    assert_eq!(mode(EXAMPLE), Mode::Auto);
    assert_eq!(mode(&EXAMPLE.replace("mode = \"auto\"\n", "")), Mode::Auto);
    let manual = EXAMPLE.replace("mode = \"auto\"", "mode = \"manual\"");
    assert_eq!(mode(&manual), Mode::Manual);
    assert!(
        Profile::parse(manual.as_bytes())
            .unwrap()
            .enabled_intent()
            .is_err()
    );
}
