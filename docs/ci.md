# What a public check proves

From the root of a clean clone on x86_64 Linux with Git and flake-enabled Nix:

```sh
just ci
```

This runs `ci/check.sh` in the pinned Nix shell, the same command as the
public workflow. Without `just`, run
`nix develop --no-update-lock-file --command bash ci/check.sh`.

The script has three independent parts. Public CI runs each one on its own
machine at the same time. Locally, `just ci` runs all of them in order and
`just ci tests` runs one.

| Part | Covers |
| --- | --- |
| `static` | Step 1 below |
| `tests` | Steps 2 and 3 |
| `release` | Step 4 |

Allow time and disk for the initial [toolchain download](build.md). Use a recent
kernel with Unix peer pidfds even for the local socket tests. No account,
privileged operation, installed service, real address lookup or packet is
required. The first run downloads public, locked build inputs. After preparation,
Cargo runs offline and Bazel builds and tests with fetching disabled. Test in a
clean, disposable environment without private files, host sockets, settings,
credentials, user tool overrides or shared writable caches. Do not rely on a
build sandbox alone to isolate untrusted changes.

1. Evaluate the disabled, explicitly opted-in and conflicting host configs.
   Check the actual Bazel version, Rust formatting, Buildifier and
   Clippy with warnings denied. Refuse lockfile updates. `ci/locks.py` also
   checks package identity, public source URL and SHA-256 across the two
   crate graphs, including development and target-specific entries. Exercise
   the [architecture checker](architecture.md#source-map) and its negative
   controls and run the [evidence validator](qualification.md) self-test.
   Run `python3 -IB qualification/adapter_test.py` and
   `python3 -IB qualification/recovery_test.py` for the independent
   [lab assertions](../qualification/README.md#offline-assertions-and-private-replay)
   with mocked helpers, synthetic paired observations and no privileges.
   Include dual-stack capture consistency, SSH listener ownership, expiry,
   fresh versus existing sessions and the 1, 2 and 64 endpoint deadline checks.
   These Python tests are separate from the Rust totals, not system results.
2. Build the three programs and test driver separately. Run all Cargo targets
   and uncached `//:fast_tests`. `ci/compare.py` matches every `tests/*.rs`
   against the queried suite, counts *passing Rust cases*, and requires the
   same unique case names **within each suite**. Check Cargo harness boundaries
   and Bazel log labels, not just totals. Empty integration suites, ignored or
   filtered cases, repeated suites, missing logs and mismatched totals fail.
   Require the same counts as the evidence format (25 suites, 166 cases per
   runner). Zero-case binary harnesses are
   not counted as tests. Add new integration files to `SUITES` and declare
   every included file and child executable in `BUILD.bazel`.
3. Run real binaries using Cargo metadata and Bazel output directories, not
   `PATH`. Require offline `ready` at 9,999 ms, `locked` at 10,000 ms, a valid
   disabled profile and a trace in which a late success cannot undo a lock.
   Each child gets an empty environment and a 30-second limit. The Rust suites
   also cover empty or oversized frames, lost acknowledgements, path changes,
   generated time bounds, reordering, redaction and in-memory TLS.
4. Build `//:release_bundle` and its three `-c opt` programs. Check every
   member against the expected files and SPDX graph. Exercise the staging
   reader with malformed headers, corrupted payloads and mismatched review
   data. A local comparison of copies tests the command, **not** independent
   reproducibility. No service is activated and no VM is launched. The separate
   [lab evaluation](../qualification/README.md) and host execution remain
   operator responsibilities.

For example, the nested command `["lock"]` was accepted by the generic Rust
decoder as if it were `{"command":"lock"}`. An array could also stand in for
the health object. The framed decoder now checks the entire typed shape after
duplicate-aware parsing on both sockets. The regression requires rejection
before dispatch, while retaining JSON whitespace, escaping and key reordering.

## Trust boundaries

The public workflow uses disposable hosted Linux jobs, `pull_request` (not a
privileged base-branch trigger), pushes to `main` and Monday reruns. Only
repository read permission is requested. Checkout does not persist credentials.
The Nix bootstrap runs before checkout, with a pinned installer URL and no
GitHub access token in the Nix configuration. Both actions use full commit IDs.
No repository secrets, OIDC, private caches, deployment environment, artifact
uploads, network capabilities, signing or publication jobs. Review action
source, bootstrap provenance, disk capacity and runner isolation again before
enabling hosted builds. A local pass does not mean hosted CI ran.

On the weekly run a maintainer must separately check upstream advisories and
supported versions, including Rustls features, AWS-LC, Ring, bundled roots,
the provider client, native toolchain, Nix inputs, actions and installer.
The scheduled build exercises the pins, **not** a vulnerability scan or an
automatic upgrade. Review changed hashes, rights, notices, build scripts and
feature graphs in a small change, rerun the tests, and record the disposition.
Do not release with an unresolved security issue.

Use three distinct, owner-controlled jobs on reviewed immutable inputs only:

* Clean rebuilds on two independent builders per architecture, with no shared
  outputs. Compare optimized member bytes, inventory and complete tar digests.
* Isolated host qualification of those exact bytes with synthetic traffic,
  recovery and failed update drills. Never attach a pull request or its
  artifacts to a privileged runner. Keep captures and settings private.
* An explicit release decision after legal, provenance, privacy and security
  review. Bind approvals and any later signature to qualified digests, not
  mutable branches. A successful public job cannot promote anything.
