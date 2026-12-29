#!/usr/bin/env bash
# Run inside the repository's Nix shell, from its root. Without arguments all
# parts run in order. Public CI gives each part its own machine.
set -euo pipefail
# Nixpkgs labels its build of the release source with this suffix.
[[ $(bazel --version) == "bazel $(<.bazelversion)- (@non-git)" ]]
unset CARGO_BAZEL_REPIN REPIN
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
lock=--lockfile_mode=error
programs=(//:vpnctl //:vpn-egress-guard-daemon //:vpn-egress-guard-init)

# Only preparation should need public downloads. No repinning during a check.
fetch_crates() {
  cargo fetch --locked --target x86_64-unknown-linux-gnu
  export CARGO_NET_OFFLINE=true
}

static() {
  nix flake check --no-update-lock-file
  cargo fmt --all -- --check
  buildifier -mode=check BUILD.bazel MODULE.bazel build/*.bazel build/*.bzl
  python3 -IB ci/locks.py
  python3 -IB ci/architecture.py --self-test
  python3 -IB ci/architecture.py
  python3 -IB qualification/evidence.py --self-test
  python3 -IB qualification/adapter_test.py
  python3 -IB qualification/recovery_test.py
  fetch_crates
  cargo clippy --locked --all-targets -- -D warnings
}

tests() {
  fetch_crates
  bazel fetch "$lock" "${programs[@]}" //:guard-sim //:fast_tests
  # Build side by side, then test in order so that timing cases stay undisturbed.
  (
    cargo build --locked --bins --example guard-sim
    cargo test --locked --all-targets --no-run
  ) &
  local cargo=$!
  bazel build "$lock" --nofetch "${programs[@]}" //:guard-sim //:fast_tests
  wait "$cargo"
  cargo test --locked --all-targets --color never -- --color never 2>&1 | tee "$tmp/cargo.log"
  bazel query "$lock" --nofetch 'tests(//:fast_tests)' >"$tmp/suites"
  bazel test "$lock" --nofetch --nocache_test_results //:fast_tests
  python3 -IB ci/compare.py "$tmp" \
    "$(bazel info "$lock" bazel-bin)" "$(bazel info "$lock" bazel-testlogs)"
}

release() {
  bazel fetch "$lock" "${programs[@]}" //:release_bundle
  bazel build "$lock" --nofetch -c opt "${programs[@]}" //:release_bundle
  out=$(bazel info "$lock" --nofetch -c opt bazel-bin)
  python3 -IB ci/check-bundle.py "$out"
  python3 -IB ci/artifacts.py "$out/release.tar"
}

(($#)) || set -- static tests release
for part; do
  case $part in
    static | tests | release) "$part" ;;
    *)
      echo "Unknown part: $part" >&2
      exit 2
      ;;
  esac
done
git diff --exit-code -- Cargo.lock Cargo.Bazel.lock MODULE.bazel.lock flake.lock
