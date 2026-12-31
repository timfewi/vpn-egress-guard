# Contributing

Set up the checkout with the [offline walkthrough](README.md#try-it-offline).
All development and tests run offline after the first download. You never need
a VPN account, root access, a running service or a host configuration.

## Commands

Run `just` to see every recipe. These are the ones you need day to day. They
use the pinned Nix toolchain, so you can run them from any shell.

| Command | What it does |
| --- | --- |
| `just fmt` | Formats the Rust and Bazel files. |
| `just check` | Checks formatting, dependency pins, architecture and lab assertions. |
| `just test` | Runs all Cargo tests. `just test lease` runs one suite. |
| `just bazel-test` | Runs all Bazel tests. `just bazel-test lease` runs one suite. |
| `just ci` | Runs everything that [public CI](.github/workflows/ci.yml) runs. This takes much longer. |

## Make a change

1. **Create a branch.** Direct pushes to `main` are rejected for everyone.
2. **Find the owner.** Extend the module that owns the behavior and
   locate its tests in `BUILD.bazel`.
3. **Write a failing test first.** Cover the expected state, side effects and
   the error path with synthetic data. Register new suites and the files they
   need in `BUILD.bazel`, because Cargo and Bazel must run the same cases.
4. **Make the smallest change that passes.** Use `just fmt`, `just check` and
   `just test` while you work.
5. **Run `just ci`.** Stage new files first, because Nix only sees files that
   Git tracks.
6. **Review and open a pull request.** Read the whole staged diff, including
   new files and your commit identity. Describe the test counts, the failing
   case you started from, known limits and any follow-up.

## Rules

**Keep private data out.** Use generated identities and synthetic fixtures.
Never commit real device names, addresses, personal paths, firewall table
names, captures, approval records, secrets or generated outputs. `.gitignore`
covers only some common names. Name profiles by network behavior, not by
hardware or deployment history.

**Test without a live system.** Use injected observations, temporary files,
in-memory TLS and local Unix peers. Never reproduce a fault on an operator
machine.

**Keep the safety boundaries.** Constructors with live effects stay private
and separate from fixtures. Never add a production flag that bypasses peer
checks or replaces a live writer. Tests must not look up binaries through
`PATH`.

**Keep every test case.** Do not ignore, filter or rename away a failing case.
If the number of suites or cases changes, update the
[evidence schema](qualification/schema.json) and the documentation too.

## Changes that need more care

- **Policy, time, identity, privileges, network contacts or updates:** Update
  the affected documentation. Show allowed and denied
  flows, closure after a failure and the effect on recovery while locked. These
  changes need an independent security and host integration review. Repeat the
  isolated qualification with the exact artifacts before deployment.
- **Name lookups, units or the NixOS module:** Also run `just vm-test`. It boots
  the disposable [Debian](qualification/README.md#debian-name-lookup-lab) and
  [setup](qualification/README.md#private-setup-lab) labs side by side and needs
  KVM. Public CI does not run them.
- **Tailscale releases:** Raise the
  [minimum release](src/provider/minimum-tailscale-release) only when the guard
  needs a newer behavior. Rust and Nix read this file and share the
  [version cases](tests/fixtures/tailscale-releases.json).
- **Dependencies, TLS or lockfiles:** Review sources, licenses, attribution, feature changes and hashes.
- **Release contents:** The disabled example profile is the only synthetic
  example allowed in the release archive. Follow the
  [release checks](docs/installation.md#reviewed-release) before publishing a build.
- **The disposable lab:** `just lab-eval` does not run it. A
  [real run](qualification/README.md) needs separately reviewed artifacts and
  an isolated operator, never a privileged CI job.

## Security and license

Report security issues through the
[private channel](SECURITY.md#report-privately), never in a public issue.

The project uses the [PolyForm Noncommercial License 1.0.0](LICENSE). Make
sure you have the right to contribute under those terms and keep any required
notices and attribution.
