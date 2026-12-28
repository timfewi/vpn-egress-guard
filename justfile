# Use the project toolchain even when invoked outside the development shell.
dev := "nix develop --no-update-lock-file --command"

# List available commands.
default:
    @just --list

# Enter the pinned development shell.
shell:
    nix develop --no-update-lock-file

# Check formatting, dependency pins and architecture.
check:
    {{ dev }} bash -euc ' \
        cargo fmt --all -- --check; \
        buildifier -mode=check BUILD.bazel MODULE.bazel build/*.bazel build/*.bzl; \
        python3 -IB ci/locks.py; \
        python3 -IB ci/architecture.py --self-test; \
        python3 -IB ci/architecture.py'

# Build all binaries and the offline simulator.
build:
    {{ dev }} cargo build --locked --bins --example guard-sim

# Run all Cargo tests.
test:
    {{ dev }} cargo test --locked --all-targets

# Run the Bazel test suites without cached test results.
bazel-test:
    {{ dev }} bazel test --lockfile_mode=error --nocache_test_results //:fast_tests

# Run the offline simulator with the closed fixture.
demo:
    {{ dev }} cargo run --locked --example guard-sim < tests/fixtures/closed.json

# Run the complete repository checks.
ci:
    {{ dev }} ci/check.sh
