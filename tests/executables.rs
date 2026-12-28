use std::{path::PathBuf, process::Command};

fn programs() -> [(&'static str, PathBuf); 3] {
    [
        ("vpnctl", env!("CARGO_BIN_EXE_vpnctl")),
        (
            "vpn-egress-guard-daemon",
            env!("CARGO_BIN_EXE_vpn-egress-guard-daemon"),
        ),
        (
            "vpn-egress-guard-init",
            env!("CARGO_BIN_EXE_vpn-egress-guard-init"),
        ),
    ]
    // rules_rust sets the same variables to paths relative to the runfiles
    // workspace. Resolve before changing cwd and clearing the child's PATH.
    .map(|(name, path)| (name, std::path::absolute(path).unwrap()))
}

#[test]
fn exact_version_without_environment_or_services() {
    let dir = tempfile::tempdir().unwrap();
    for (name, program) in programs() {
        let output = Command::new(program)
            .env_clear()
            .current_dir(&dir)
            .arg("--version")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            output.stdout,
            format!("{name} {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
        );
        assert!(output.stderr.is_empty());
    }
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn refuse_authority_switches_without_echoing_arguments() {
    for (_, program) in programs() {
        for command in [
            "--grant",
            "--fake-clock",
            "--simulate",
            "direct",
            "--version",
        ] {
            let output = Command::new(&program)
                .env_clear()
                .args([command, "private-marker"])
                .output()
                .unwrap();
            assert!(output.status.code().is_some_and(|code| code > 0));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains("private-marker"));
        }
    }
}
