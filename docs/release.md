# Unsigned candidate and release gates

**The unsigned build is for local review only.** Signing, binary publication
and deployment each require separate approval. The
first build target is x86_64 Linux. The service defaults to off. A successful
build demonstrates a source and archive contract, not working host protection.
Keep the previous qualified release and matching configuration available. Use
the [operator handoff](operations.md) for the change map, diagnostics and cold
rollback. A prior source revision alone is not a qualified fallback image.

## Rebuild and inspect

Start at the root of a clean clone of the reviewed revision. Prepare the public
inputs described in [build notes](build.md), without personal settings or
remote execution. From the pinned shell:

```sh
ci/check.sh
bazel build --lockfile_mode=error --nofetch -c opt //:vpnctl //:vpn-egress-guard-daemon //:vpn-egress-guard-init //:release_bundle
out=$(bazel info --lockfile_mode=error -c opt bazel-bin)
python3 -IB ci/check-bundle.py "$out"
python3 -IB ci/artifacts.py "$out/release.tar"
python3 -IB nix/bundle.py inventory "$out/release.tar"
sha256sum "$out/release.tar"
```

The sole bundle output is `bazel-bin/release.tar`. This is an unsigned USTAR
archive with sorted regular files, fixed permissions, zero numeric ownership
and modification times and no generated directory entries. The packaging
action uses an explicit input list and the locked Python interpreter. It does
not inspect the working directory, Git state, host policy, clock or user home.
Do not extract untrusted archives. The local checker reads entries as streams,
checks metadata, paths and exact bytes, and resolves inventory relationships.

| Content | Interpretation |
| --- | --- |
| `bin/vpnctl`, `bin/vpn-egress-guard-daemon`, `bin/vpn-egress-guard-init` | Exact optimized Bazel outputs, not Cargo copies. The private network worker is a mode of the daemon. |
| `policy/profile.example.toml` | Unmodified, disabled syntax example. No host wiring or active configuration. |
| `systemd/` | Early unconditional base and guard, runtime writer, controller and socket, two reserved slices and three producer drop-ins. Templates only, not activated. |
| `sbom.spdx.json` | SPDX 2.3 package inventory from both locked views, plus native and integration prerequisites. |
| `SHA256SUMS` | Lowercase SHA-256, two spaces, exact relative name and LF for every other file in name order. Detects inconsistency, not authenticity. |

This is **not** a static or standalone installer. The ELF interpreter and
shared libraries depend on the matching Nix runtime closure (glibc and
libgcc). Check the interpreter, runpath and required libraries of each staged
binary. The target must provide the qualified systemd, Tailscale, nftables
and iproute2 integration, service identities, wiring, trusted files and
independent recovery in [recovery](recovery.md). The default Nix package is
built separately with Cargo and cannot inherit Bazel evidence. Never bundle
a live profile, local overrides, accounts, caches, captures or the simulator.

## What the inventory means

The SPDX graph includes all public Cargo lock entries (including tests and
other platforms), exact registry checksums and declared license expressions.
It is a conservative input inventory, **not** an assertion that every crate
is linked. Direct development edges are distinguished. The native inventory
covers both providers: AWS-LC 5.16.0 inside aws-lc-sys 0.48.0, Ring's bundled
C and assembly, the locked native runtime, compilers and the full support
utility path supplied to build scripts. These are inputs, not evidence that
each tool ran. Cargo's component version comes from the pinned executable,
not the enclosing Rust distribution. Review the compiled feature graph
separately, including the [Rustls difference](build.md).
The inventory namespace binds document contents and staged payload digests.
The creation timestamp is normalized to the pinned Nix input revision for
reproducibility. The SPDX data license covers document metadata only.
The root package declares `PolyForm-Noncommercial-1.0.0` from Cargo.toml
and carries the [official license URL](https://polyformproject.org/licenses/noncommercial/1.0.0).
Keep the [license text](../LICENSE) or that URL and all required notices
with every copy. Dependencies retain their own licenses. A `NOASSERTION`
field leaves the corresponding question open.

Before any release, reconcile the graph with actual link inputs, transitive
native sources, runtime closure, toolchain, build utilities and every staged
file. Review bundled licenses and required notices individually, including
AWS-LC and its third-party components, Ring, WebPKI roots, Unicode data and
compiler runtime exceptions. Check target-specific and dual-license choices.
Preserve required text and credit contributors. Any unresolved ownership,
attribution, redistribution or contributor terms block publication.

Inspect the pinned sources, not just package labels. In particular check both
`LICENSE` and `aws-lc/LICENSE` in aws-lc-sys and its embedded notices, Ring's
`LICENSE`, `LICENSE-BoringSSL` and `LICENSE-other-bits`, the three Rustls license
files, unicode-ident's `LICENSE-UNICODE` and the WebPKI roots data license.
Investigate crates without conventional notice files (including asn1-rs-impl),
legacy slash expressions normalized in the SPDX graph and sources not present
in a target-only download. Inventory Nix support roots and their transitive
licenses separately. The project license leaves third-party attribution and
contribution rights to be verified separately. The archive alone does not
establish that those obligations have been met.

## Independent gates

1. **Source review.** Rehearse the public path in an independent clean clone
   with an empty home and no private access. Use fake settings markers and
   check that logs, cacheable paths and artifacts do not contain their values.
   Inspect every proposed ref, including deleted blobs, authors and trailers,
   remotes, lock URLs, examples, workflow permissions, logs and outputs. Scan
   history and artifacts for secrets privately. Reject private history or
   uncertain rights. Verify the approved project license against the source
   and inventory. Confirm that GitHub private vulnerability reporting is
   enabled and the [report form](../SECURITY.md#report-privately) is reachable.
   The owner must approve notices, attribution, the reporting process and the
   exact source refs before any publication.
2. **Reproducibility.** On two clean, independent builders of the same
   architecture use the same reviewed revision, pins, target set and opt mode.
   Use separate stores and output paths with no shared action outputs. Prepare
   public downloads, then run the checks above. Record platform, revision,
   tool versions, lock hashes, commands, test counts, ELF dependencies,
   file modes, sorted member digests and complete archive digest privately.
   Compare the whole tar first, then manifests, programs, policy, units and
   SPDX bytes. Investigate differences in native paths, build IDs, flags,
   features, timestamps and link inputs. Do not patch artifacts after testing.
   No promotion until they agree. Qualify x86_64 first, aarch64 separately.
3. **Isolated host qualification.** Test the exact bundled files and support
   closure on disposable hosts with synthetic traffic and packet captures.
   Verify closed paths before any grant, boot failures and invalid profiles,
   real privileges, identity loss, wrong exit, stale observations, DNS changes,
   event loss, interface recreation, worker and daemon death, failed close,
   shutdown and sleep prevention or proven close-before-sleep and fresh wake.
   Exercise IPv4 and IPv6, new and established flows, forwarding, LAN, peers,
   SSH while locked and independent recovery without Direct. Measure detection,
   confirmed revocation and effective kernel expiry from the oldest observation
   separately. Verify real application namespaces and [resource budgets](benchmarks.md).
   Qualify every package or resolver variant separately. Retain compatibility
   measures until all consuming pins pass.
4. **Change control.** Rehearse failed update and rollback while closed with
   the previous compatible binaries, units and policies. Restore no grant.
   Revalidate before allowing traffic. Missing recovery, exact identity or
   evidence is a stop condition. A separate owner release decision is required
   to bind any later signature to qualified digests. Source approval alone is
   never sufficient.

## Decision record, still open

Keep originals outside the checkout. After independent builds, with two distinct
local files and the private operational report, use these offline gates:

```sh
python3 -IB nix/bundle.py compare "$A" "$B"
python3 -IB qualification/evidence.py check "$REPORT"
```

The first matches all 16 entries, including the manifest, and the complete
tar without extraction. The second rejects missing, stale or inconsistent
records. A pass cannot prove independent builders, truth, custody or authority.
Authenticate every receipt in the [sign-off checklist](qualification.md).

* **Human source acceptance:** inspect history, proposed refs, provenance,
  private data, remaining risk and the actual diff. No automatic acceptance.
* **Deployment:** separate approval after [staging](installation.md), all
  [isolated lab cases](../qualification/README.md), real provider permission,
  hardware and browser packet observations, timing, costs, power failure and
  [closed rollback with the previous matching policy](recovery.md). Pending.
* **Publication:** no release or source distribution until ownership, license,
  attribution, notices, contribution terms, privacy, security review and a
  tested [private reporting route](../SECURITY.md) are resolved. Neither
  deployment approval nor local verification grants publication rights.
