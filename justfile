set shell := ["sh", "-eu", "-c"]
set positional-arguments

# Use the pinned toolchain inside and outside the development shell.
dev := "nix develop --no-update-lock-file --no-warn-dirty --command"

[private]
default:
    @printf 'VPN Egress Guard  ·  just <recipe>\n'
    @just --list --unsorted --list-heading ''

# ── Try it ────────────────────────────────────────────────────────────────────

# Run vpnctl from this checkout, e.g. just vpnctl --help.
[group('Try it')]
[no-exit-message]
vpnctl *args:
    @{{ dev }} cargo run --quiet --locked --bin vpnctl -- "$@"

# Compare a sample firewall snapshot with the closed policy, offline.
[group('Try it')]
demo:
    @{{ dev }} cargo run --quiet --locked --example guard-sim < tests/fixtures/closed.json

# ── Development ───────────────────────────────────────────────────────────────

# Open a shell with the pinned tools.
[group('Development')]
shell:
    @nix develop --no-update-lock-file

# Build the binaries and the offline simulator.
[group('Development')]
build:
    @{{ dev }} cargo build --locked --bins --example guard-sim

# Format the Rust and Bazel files.
[group('Development')]
fmt:
    @{{ dev }} cargo fmt --all
    @{{ dev }} buildifier BUILD.bazel MODULE.bazel build/*.bazel build/*.bzl

# ── Tests ─────────────────────────────────────────────────────────────────────

# Run all Cargo tests or one suite, e.g. just test lease.
[group('Tests')]
test suite="":
    @{{ dev }} cargo test --locked {{ if suite == "" { "--all-targets" } else { '--test "$1"' } }}

# Run all Bazel tests or one suite, e.g. just bazel-test lease.
[group('Tests')]
bazel-test suite="":
    @{{ dev }} bazel test --lockfile_mode=error --nocache_test_results {{ if suite == "" { "//:fast_tests" } else { '"//:$1_test"' } }}

# Evaluate the lab definition without starting a virtual machine.
[group('Tests')]
lab-eval:
    @nix eval --no-update-lock-file --no-warn-dirty --raw .#qualification.x86_64-linux.drvPath
    @echo

# Boot the disposable labs side by side or one: debian, setup, recovery or failure. Requires KVM.
[group('Tests')]
vm-test lab="":
    @nix build --no-update-lock-file --no-warn-dirty --no-link --print-out-paths --print-build-logs {{ if lab == "" { ".#vmTests.x86_64-linux.debian .#vmTests.x86_64-linux.setup .#vmTests.x86_64-linux.recovery .#vmTests.x86_64-linux.failure" } else { '".#vmTests.x86_64-linux.$1"' } }}

# ── Checks ────────────────────────────────────────────────────────────────────

# Check formatting, dependency pins, architecture and lab assertions.
[group('Checks')]
check:
    @git diff --check HEAD
    @{{ dev }} cargo fmt --all -- --check
    @{{ dev }} buildifier -mode=check BUILD.bazel MODULE.bazel build/*.bazel build/*.bzl
    @{{ dev }} python3 -IB ci/locks.py
    @{{ dev }} python3 -IB ci/architecture.py --self-test
    @{{ dev }} python3 -IB ci/architecture.py
    @{{ dev }} python3 -IB qualification/evidence.py --self-test
    @{{ dev }} python3 -IB qualification/adapter_test.py
    @{{ dev }} python3 -IB qualification/recovery_test.py

# Run everything that public CI runs, or one part: static, tests or release.
[group('Checks')]
ci *parts:
    @{{ dev }} ci/check.sh "$@"
