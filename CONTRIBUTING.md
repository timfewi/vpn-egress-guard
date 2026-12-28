# Contributing to the experimental guard

Start with the [offline demo](README.md), [trust boundary](docs/threat-model.md)
and [behavior matrix](docs/migration.md). No public CI test needs a VPN account,
administrator rights, a running daemon, real DNS or a host configuration.
Use generated identities, injected observations, temporary files, in-memory
TLS and local Unix peers. Never reproduce a fault on an operator machine.
Read [SECURITY.md](SECURITY.md) before reporting anything sensitive.

Name profiles by network behavior and recovery requirements. Keep hardware
classes and private deployment history out of public names and examples.
Keep real device names, network addresses, personal paths, local table names,
captures and approval records outside this public repository. Use synthetic
fixtures and supply host values through private configuration. Review the
staged diff and commit identity before publishing. Ignore rules only cover
some common filenames and do not protect tracked files.

Start a source change at the [authority map](docs/architecture.md#source-map),
not a new top-level module. Run `python3 -IB ci/architecture.py --self-test`
and `python3 -IB ci/architecture.py` inside the locked shell. Keep effect
constructors private. Give synthetic suites typed data, never a production
flag for bypassing peer checks or replacing a live writer.

Work on a branch and open a pull request. A repository ruleset rejects direct
pushes to `main`, including for administrators.

## Tested development environment

The x86_64 Linux path used flake-enabled Nix 2.35.6, Bazel 8.7.0,
Crate Universe from rules_rust 0.67.0, rustc 1.99.1, Cargo 1.99.0,
GCC 16.2.0, GNU ld 2.46, Python 3.14.10 and Buildifier 10.2.0.
Use the locked shell and a kernel supporting Unix peer pidfds. Allow space
for the initial Nix bootstrap. Run from a clone with no credentials, private
configuration or ambient compiler overrides.

```sh
nix develop --no-update-lock-file
cargo fmt --all
buildifier BUILD.bazel MODULE.bazel build/*.bazel build/*.bzl
cargo test --locked --test lease
bazel test --lockfile_mode=error --nocache_test_results //:lease_test
python3 -IB qualification/evidence.py --self-test
python3 -IB qualification/adapter_test.py
python3 -IB qualification/recovery_test.py
nix eval --no-update-lock-file --raw .#qualification.x86_64-linux.drvPath
ci/check.sh
git diff --check
```

The full [CI entry point](docs/ci.md) runs flake checks, all tests and builds,
format checks, Clippy with warnings denied, pin comparison and offline demos.
Stage new flake sources locally before evaluating them. Never resolve a test
binary by searching PATH. See [build notes](docs/build.md) before touching
native inputs, TLS or the lockfiles.

The named inventory includes `readback`, `lifecycle` and `path_evidence`.
Use the [change map](docs/operations.md#what-changed) to find fixtures and
effect owners. Changes to suites or counts require a reviewed matching update
to the [evidence schema](qualification/schema.json) and documentation. Do not
ignore, filter or rename away a failing case. Keep synthetic examples out of
the release payload except for the disabled profile. VM **evaluation** is
not execution. The [disposable lab](qualification/README.md) needs separate
reviewed artifacts and an isolated operator, never a privileged CI job.

## Development shortcuts

The Nix shell includes `just`. If you already have it installed, run these
commands directly from the checkout. Each recipe uses the locked Nix shell.

| Command | Action |
| --- | --- |
| `just` | List recipes. |
| `just shell` | Open the development shell. |
| `just check` | Check formatting, dependency pins and architecture. |
| `just build` | Build the binaries and simulator with Cargo. |
| `just test` | Run all Cargo test targets. |
| `just bazel-test` | Run the Bazel fast suites without cached test results. |
| `just demo` | Run the offline simulator against the closed fixture. |
| `just ci` | Run the full `ci/check.sh` workflow. |

## A reviewable change

1. Start a small local branch from a clean revision. Write a failing synthetic
   case for the expected state, side effects and error path. Exercise both
   runners, then implement the smallest shared change. Keep live constructors
   separate from fixtures. Register new test targets and runfiles explicitly.
2. Review all intended and untracked paths, the staged diff, provenance and
   logs. Record the test counts, counterexample, limits and any follow-up.
   Do not include generated outputs, live settings or secrets in any commit.
3. For policy, time, identity, privileges, network contacts or update behavior,
   update the threat model, matrix and decision record. Require independent
   security and host integration review. Show both allowed and denied flows,
   closure after failure and the impact on locked recovery. Repeat isolated
   qualification with the exact artifacts before deployment.
4. Review dependency provenance, licenses, attribution, feature changes and
   hashes explicitly. The project uses the [PolyForm Noncommercial
   License 1.0.0](LICENSE). Confirm the right to contribute under those
   terms and preserve any required notices and attribution. Use the
   [private reporting channel](SECURITY.md#report-privately) for security
   issues. Follow the [release gates](docs/release.md) before publishing
   any build.
