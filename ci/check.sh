#!/usr/bin/env bash
# Run inside the repository's Nix shell, from its root.
set -euo pipefail
[[ $(bazel --version) == "bazel $(<.bazelversion)" ]]
unset CARGO_BAZEL_REPIN REPIN
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
lock=--lockfile_mode=error
programs=(//:vpnctl //:vpn-controllerd //:vpn-controller-guard //:guard-sim)

nix flake check --no-update-lock-file
cargo fmt --all -- --check
buildifier -mode=check BUILD.bazel MODULE.bazel build/*.bazel build/*.bzl
python3 -IB ci/locks.py
python3 -IB ci/architecture.py --self-test
python3 -IB ci/architecture.py

# Only preparation should need public downloads. No repinning during a check.
cargo fetch --locked --target x86_64-unknown-linux-gnu
bazel fetch "$lock" "${programs[@]}" //:fast_tests
export CARGO_NET_OFFLINE=true
cargo build --locked --bins --example guard-sim
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets -- --color never | tee "$tmp/cargo.log"
bazel build "$lock" --nofetch "${programs[@]}"
bazel query "$lock" --nofetch 'tests(//:fast_tests)' > "$tmp/suites"
bazel test "$lock" --nofetch --nocache_test_results //:fast_tests
python3 -IB ci/compare.py "$tmp" \
  "$(bazel info "$lock" bazel-bin)" "$(bazel info "$lock" bazel-testlogs)"
git diff --exit-code -- Cargo.lock Cargo.Bazel.lock MODULE.bazel.lock flake.lock
