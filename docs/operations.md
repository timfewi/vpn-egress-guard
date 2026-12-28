# Operator handoff

**Review candidate only. Leave the service disabled and keep the previous
qualified release path available.** The source review does not authorize
deploying the service or publishing a binary release.
A build, a JSON verdict and a systemd `active` state answer different questions.
None establishes where packets went. If protection is in doubt, isolate upstream
or physically and use the independent console. Do not remove the filter.

## What changed

| Review area | Starting points | What to check |
| --- | --- | --- |
| Authority and compatibility | [Source map](architecture.md#source-map), [behavior matrix](migration.md), [decision](decisions/0003-boundaries.md) | One package, seven module roots, three executables, v1 control and separate research view. Only the guard or worker may own the writer, never both. |
| Closed policy | [Network contract](network-policy.md), `tests/readback.rs`, `tests/native_policy.rs` | Match the intended ordered predicates and same-handle socket levels across both representations. Timer and ND behavior need real packet confirmation. |
| Recovery while closed | [Independent trials](../qualification/README.md#closed-ssh-trials), `tests/recovery_handshake.rs` | Require both the observed listener for new SYN-ACKs and the connected socket for ordinary replies. Neither proves permission for applications. |
| Revocation | [Worker traces](worker.md), [commands](status.md), `tests/lifecycle.rs`, `tests/native_lease.rs` | Bind named timers to both numeric samples. Lock wins admission over normal work. Reap or fence helpers. Auto mode repeats a choice only after confirmed closure and with fresh evidence. A lock outlives a restart. Unknown is not locked. |
| Effective path | [Provider](provider.md), [privacy](privacy.md), `tests/path_evidence.rs`, `tests/native_routes.rs` | Compare complete dual-stack rules and tables, effective UID paths, resolver and exit identity around observations. One static namespace only. |
| Installation and qualification | [Exact staging](installation.md), [packet lab](../qualification/README.md), [evidence gate](qualification.md) | Verify opt bytes through unit projection and installed state. Keep Cargo development, lab wiring and real host approvals separate. |

## Local checks, no host changes

From the reviewed clean Git root on x86_64 Linux run the [public check](ci.md)
as a non-root user. The initial [preparation](build.md) may download pinned
public inputs. No account, external probe, live service or elevated access.

```sh
git status --porcelain=v1
git rev-parse HEAD 'HEAD^{tree}'
nix develop --no-update-lock-file --command bash ci/check.sh
```

Require clean status, 25 matching integration suites and 166 named passes per
runner, no skips, the offline examples, and a checked unsigned archive. Stop
on any mismatch. After preparation, to repeat individual checks **offline**
enter `nix develop --offline --no-update-lock-file` and run:

```sh
set -eu
cargo test --locked --offline --all-targets
bazel test --lockfile_mode=error --nofetch --nocache_test_results //:fast_tests
cargo run --locked --offline --quiet --example guard-sim < tests/fixtures/closed.json
cargo run --locked --offline --quiet --example guard-sim < tests/fixtures/path.json
bazel build --lockfile_mode=error --nofetch -c opt //:vpnctl //:vpn-egress-guard-daemon //:vpn-egress-guard-init //:release_bundle
out=$(bazel info --lockfile_mode=error --nofetch -c opt bazel-bin)
python3 -IB ci/check-bundle.py "$out"
python3 -IB ci/artifacts.py "$out/release.tar"
python3 -IB nix/bundle.py inventory "$out/release.tar"
nix flake check --offline --no-update-lock-file
nix eval --offline --no-update-lock-file --raw .#qualification.x86_64-linux.drvPath
python3 -IB qualification/evidence.py --self-test
python3 -IB qualification/adapter_test.py
python3 -IB qualification/recovery_test.py
```

Both synthetic replays should return `true` for the structural closed table
and path. The Python suites check paired listings, listener identity, SSH
transcripts, packet controls and size-specific timers using synthetic inputs
only. No grant is requested. The derivation path means
**evaluation only**. Never build that placeholder as a qualification run.
Record revision, tools, complete logs,
all 16 member digests including the manifest, and whole-tar SHA-256 privately.
A local rebuild or two copies from one cache are not independent builds.

## Installation and external acceptance, pending

1. Build owners use two clean builders with separate stores and outputs. Keep
   original archives `A` and `B`. Run `python3 -IB nix/bundle.py compare "$A" "$B"`
   and verify provenance, costs, digests, link inputs and notices independently.
   Use the [staging command and review format](installation.md) for a local,
   inert installation. There is no fallback to the Cargo development package.
2. The lab owner prepares a disconnected disposable KVM builder and a distinct
   compatible previous pair. Use **only there** the [isolated substitution and
   run commands](../qualification/README.md#operator-only-execution-outside-the-development-environment)
   with `TAR`, `REVIEW`, `PREVIOUS_TAR`, `PREVIOUS_REVIEW`. Use lab policy
   identities, not host secrets. Record positive controls before denials and
   both ends of each flow. A synthetic wire or absent provider cannot prove
   a live grant. Keep [raw pairs and sanitized replays](../qualification/README.md#offline-assertions-and-private-replay)
   separate. The lab provider is inert. Only with the socket, controller
   and worker stopped may the lab hold the writer fence and install a test
   element. This is not a provider verification. Require the exact
   live name and both index mappings. The deliberately unresolved old index
   after recreation is a denial test only. Require new, non-multiplexed SSH
   and a confirmed surviving session after lock, missing profile and rollback
   on both families. Verify the timed key appeared, then expired without reset.
   A wrong source or wrong listener slice must get no reply despite successful
   unguarded prechecks. Check applications independently. Run the separate
   [size trials](../qualification/README.md#closed-policy-costs) on pinned
   tools and real service slices at 1, 2 and 64 endpoints. Reject even one
   late call or incomplete bracket. Never attach a privileged runner to
   unreviewed changes.
3. With authorization, the host and provider owners separately qualify the
   exact bytes, all helper closures, generated units and **real** root-owned
   policy. Require the [host prerequisites](recovery.md), independent console,
   both recovery families, static networkd, one namespace, the supported client
   and real browser path. Measure packet, timing, power and [cost](benchmarks.md)
   cases. Check operator, observer, credentials, slices and every other network
   producer. Keep private wiring, account material and records out of the store.
4. From the clean checkout use `python3 -IB qualification/evidence.py check "$REPORT"`
   on the protected report. A nonzero exit blocks consideration. Zero only means
   consistent. Authenticate the receipts, dates and [manual checklist](qualification.md#manual-sign-off-all-outstanding).
   No activation hook consumes this result. Only a separate owner decision may
   allow a cold installation using `services.vpnEgressGuard.archive` and `review`.
   The default is off. Neither `qualifiedHost` nor `independentRecovery` can
   substitute for a rehearsal. Never test a change by switching a live host.

## Console diagnostics on a separately authorized host

Keep output private. Inspect the scoped file view first. If activation is
unsafe, **do not query the socket**: a request can start the controller. On an
already running, reviewed system use the default socket, never a CLI override.

```sh
vpnctl status --export
systemctl show -p ActiveState -p SubState -p MainPID -p Requires -p After \
  vpn-egress-guard-base.service vpn-egress-guard-init.service vpn-egress-guard-worker.service \
  vpn-egress-guard.socket vpn-egress-guard.service systemd-networkd.service tailscaled.service sshd.service
vpnctl --json status
```

* The research view is file-only and expires within 1500 ms. Missing, stale
  or foreign data means `unknown`. A successful command exit alone is not a
  healthy state. Operator and observer may query `phase` and
  `lease_remaining_seconds`. Neither status query renews a grant. `verify`
  **can open** using the profile choice and contacts external systems. Never
  use it as a health check. `list` exposes private identifiers.
* Check the actual manager configuration, process identities, cgroups, helpers,
  file ownership, digests and startup ordering against the reviewed projection.
  Base before guard before network producers. A missing profile must prevent
  selection, not remove the base. Invalid wiring must not start producers.
* On the isolated console an authorized administrator can bracket
  `nft -a -n list table inet vpn_guard` with two reads of
  `nft -a -j -n list table inet vpn_guard`. Compare the complete ordered
  [policy](network-policy.md), handles, level-one slices and empty lease when
  closed. Check all three key samples independently. Short-lived listener
  keys are not application leases. A matching count alone is insufficient.
  Compare `ip -j -d link show`, `ip -j -4 rule show`,
  `ip -j -4 route show table all` and their IPv6 equivalents with the qualified
  [topology](provider.md#which-paths-are-observed). Check both UID lookups,
  resolver identity and event continuity. A lookup is not a packet observation.
* A rejected profile, path or provider observation needs correction while
  closed. A lost reply, failed readback, missing base, writer fault, abnormal
  wake, stale export or conflicting observations require isolation and a
  fresh close. Do not infer safety by waiting ten seconds. Check restricted
  service logs and redacted timelines under the [retention rules](privacy.md).

## Maintenance, failed upgrade and rollback

1. Prove an independent console and both new and established SSH recovery
   while locked. SSH can fail with the tunnel. Retain the prior bootable
   generation, its exact optimized bundle, unit projections, kernel, helpers,
   credentials, resolver, bootstrap, links and profile with their review hashes.
   Missing or untested fallback means **no upgrade**.
2. Request `vpnctl lock` as the operator. Require `ok`, fresh `locked`, the
   correct empty-lease readback, a lock record in `/var/lib/vpn-egress-guard/intent.json`
   (no file in manual mode) and packet confirmation. An interrupted or failed lock is not success.
   Maintain external isolation. Stop socket activation and the controller,
   then the worker and its children, confirming exclusive writer release
   before final guard closure. Never race a pending writer, break the fence,
   flush the firewall or switch to Direct. Follow [recovery](recovery.md).
3. Stage the complete replacement offline. Verify hashes before boot. Failures
   before transition leave the prior generation in place. For a failed boot,
   wrong hash, failed guard, missing credential or packet discrepancy, keep
   the machine isolated. From the console cold boot the **previous matching
   set**, restoring its protected policy files as well as the generation.
   Never mix generations or restore intent, leases, status, tickets or evidence.
4. Confirm new session, custody, closed ordering, empty lease, no stale choice,
   new and existing recovery paths, denial controls and exact prior hashes.
   In auto mode the lock record keeps the replacement closed. Never delete it
   to start a trial, because a missing record selects automatically.
   Rehearse on actual media, not just a standby VM. Remain closed until a new
   explicit operator choice or verification is authorized. Requalify before
   normal traffic. Escalate unresolved uncertainty privately and stay isolated.

[Source acceptance, deployment and publication](release.md) are separate human
decisions. Independent builds, lab execution, hardware, provider consent,
measurements, real rollback, rights, disclosure route and owner sign-off are
all outstanding. This runbook is not a release approval.
