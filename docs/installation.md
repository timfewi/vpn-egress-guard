# Exact artifact installation contract

**Disabled by default. Not approved for host use.** `packages.x86_64-linux.default`
remains a separate Cargo developer build. There is no `package` option, path
search, fallback build, wrapper or post-install ELF rewrite in the module.
A green evaluation cannot authorize a switch. Do not copy policy contents,
tunnel state, credentials or approval records into this tree or a Nix expression.

## Identity chain

From the reviewed, clean checkout and its pinned development shell:

```sh
bazel build --lockfile_mode=error --nofetch -c opt //:vpnctl //:vpn-egress-guard-daemon //:vpn-egress-guard-init //:release_bundle
out=$(bazel info --lockfile_mode=error -c opt bazel-bin)
python3 -IB ci/check-bundle.py "$out"
python3 -IB ci/artifacts.py "$out/release.tar"
python3 -IB nix/bundle.py inventory "$out/release.tar"
nix eval --offline --impure --json --expr '
  let f = builtins.getFlake ("git+file://" + toString ./.);
      a = import ./nix/artifact.nix { pkgs = f.inputs.nixpkgs.legacyPackages.x86_64-linux; };
  in { inherit (a) helpers integration; }'
nix flake check --offline --no-update-lock-file
```

Compare with the independent builder using `python3 -IB nix/bundle.py compare
"$A" "$B"`. Comparison streams no data to disk, prints both digest columns and
returns nonzero on any difference. Distinct inodes are necessary, not proof
of independence. Check provenance, cleanliness and the complete dependency
closure separately. Never manufacture an approval by trusting the bundle's
own manifest or copying the output of these commands without review.

For **offline staging only**, supply `TAR` and `REVIEW` as absolute paths to a
local regular opt archive and a private, independently reviewed JSON object
containing only the following non-secret values. Reject duplicate JSON keys
before converting the record to Nix. No URLs or references to a mutable tag.

* `revision`: exact lowercase 40-hex source commit, checked by the reviewer
  against this checkout and both builder attestations. No VCS data in the tar.
* `target`, `sha256`, `members`: exactly the inventory format above, including
  `SHA256SUMS` itself. Digests here and below are lowercase SHA-256 hex.
* `helpers`, `integration`: full store output paths for all ten support roots
  and the four projection source hashes from `artifact.nix`. Match the pinned
  Nixpkgs, toolchain and kernel. Also verify the actual NAR hashes and rendered
  unit hashes on each isolated host. A store path alone is not a content audit.
* `policy`: hashes named `links`, `bootstrap`, `profile`, `resolver` for
  `links.json`, `bootstrap.conf`, `profile.toml` under `/etc/vpn-egress-guard/`
  and the regular `/etc/resolv.conf`, respectively. Only these digests belong
  in the module. Digests may disclose low-entropy choices. Protect the store.

```sh
export TAR REVIEW
nix build --offline --impure --no-link --print-out-paths --expr '
  let f = builtins.getFlake ("git+file://" + toString ./.);
      a = import ./nix/artifact.nix { pkgs = f.inputs.nixpkgs.legacyPackages.x86_64-linux; };
  in a.package {
    archive = builtins.toPath (builtins.getEnv "TAR");
    review = builtins.fromJSON (builtins.readFile (builtins.getEnv "REVIEW"));
  }'
```

`artifact.nix` checks the archive hash, inventory shape, local example and
unit sources, integration, policy identities and helper pins at evaluation.
`bundle.py` rechecks the supplied snapshot at build time. It accepts only the
canonical sorted USTAR (128 MiB maximum), exact regular headers, modes, zero
padding and trailer, a disabled example, the expected SPDX target and all
manifest and member hashes. It writes allowlisted names only. `readelf` must
report x86-64, the pinned glibc interpreter, glibc and libgcc RUNPATH in that
order and the expected four libraries. No execution of staged programs.
`nix-store -q --references "$staged"` should name glibc and libgcc. Check
`(cd "$staged" && sha256sum --strict -c SHA256SUMS && sha256sum SHA256SUMS)`
against the independent inventory. A bad payload cannot build a generation.

## Projection and boot

Only an isolated, reviewed system may explicitly supply `archive` and `review`
under `services.vpnEgressGuard` and opt into `enable`, `qualifiedHost` and
`independentRecovery`. The last two are separate human assertions, not a
signature, runtime grant or evidence check. The option fixture uses a non-tar
input and cannot realize a system. Evaluation checks disabled, explicit,
conflicting owner, removed ordering, missing attestations and identity drift.

| Role | Source to effective command or dependency |
| --- | --- |
| Base and guard | `units.nix` reads the exact hashed fragments. It projects ExecStart and ExecStop onto `$staged/bin/vpn-egress-guard-init` with `close`, `initialize` and final `close` unchanged. The unconditional base has no input preflight. |
| Producers | Guard needs the base, both reserved slices, matching links credential and bootstrap file. networkd, sshd and tailscaled require and follow guard. The latter rechecks the bootstrap digest and has a private resolver bind. |
| Worker | `$staged/bin/vpn-egress-guard-daemon --network-worker`, UID 39802, CAP_NET_ADMIN only, protected credential rechecked, private socket and exclusive fence, no Internet address families. |
| Controller | `$staged/bin/vpn-egress-guard-daemon`, UID 39801, no capabilities, bound to worker and tailscaled. Both restart directly after a crash, so the controller returns with them. An explicit stop still stops it. Verify regular profile and resolver digests before start. Pin their identities for this session. Missing profile must not prevent early closure or SSH recovery. |
| CLI and helpers | `$staged/bin/vpnctl` and both services enter the system path. A system build check rejects shadowed programs, `nft` or `ip`. Runtime helpers use fixed `/run/current-system/sw/bin/` paths. All support outputs enter `system.extraDependencies`. |

Require static networkd `uplink0` with explicit `DHCP = "no"`,
`IPv6AcceptRA = false`, IPv4 /24 and IPv6 /64. No initrd networking, competing
firewall or resolver manager. Verify **before boot** the existing authenticated
client preferences, no accepted routes or managed netfilter, operator identity,
recovery SSH, inbound controls, sole group and slice membership, no other
producers and the actual generated drop-ins. Later `tailscale set` cannot
protect an unreviewed first start. Do not switch a running generation, mutate
wiring during startup or allow automatic policy replacement. Rehearse a cold
transition under independent isolation with [the recovery procedure](recovery.md).
Kernel, service, resolver, credentials and packet behavior remain unqualified.

Keep `/var/lib/vpn-egress-guard` on persistent storage. On a host that discards
its root file system at boot, auto mode otherwise finds no record and selects
the profile's exit, even after a pin or a `vpnctl lock`.

## Experimental DHCP evaluation

The static contract above is the default. The separate
`services.vpnEgressGuard.dhcp` option changes only the host wiring when the
service is enabled. All archive, review, qualification and recovery gates
still apply. Use [matching profile and links data](profile.md#experimental-dhcp-wiring).
Use a single module to manage the guard services, socket and executables.

* Support one NetworkManager device named in the private profile, IPv4 DHCP on a /24,
  link-local IPv6, loopback and `tailscale0`. Both exit families and both
  resolver routes remain mandatory. Additional devices, physical IPv6 default
  routes and unsupported route shapes fail the path check. On a network that
  announces IPv6, limit that connection to link-local IPv6. Verify the effect
  of guest bridges and container interfaces before deployment.
* NetworkManager follows the early guard and router policy rule. Only its
  root slice gets UDP 68 to 67 for broadcast and the configured router.
  Other DHCP servers may require rebinding by broadcast. Check packet sockets
  separately in an isolated lab. Disable NetworkManager DNS management,
  resolved and resolvconf. Provision the reviewed regular resolver file with
  one tunnel nameserver. Keep Tailscale DNS enabled. Only the transport slice
  can reach Mullvad upstream DNS at `10.64.0.1` and `fc00:bbbb:bbbb:bb01::1`
  through the tunnel. Verify bootstrap DNS separately.
* Keep `services.tailscale.port` at 41641. The guard allows tunnel traffic by this
  source port, so exits, relays and direct peers work without a fixed address
  list. See the [additional rules](network-policy.md#dhcp-additions).
* Retain the NixOS inbound firewall and a separate nftables table for guard
  output and forwarding. Reject global ruleset flushes and raw rulesets.
  Set `services.vpnEgressGuard.reviewedInputTable` in the host configuration
  only if a separate input table is required. Review every rendered table and reload operation. Table names alone do
  not establish isolation. Never share ownership of `inet vpn_guard`.
* The router unit reads the reviewed links credential at start. It saves
  the validated address in a root-only runtime directory to remove the
  exact rule on stop, when credentials may be unavailable. Rule 5100 ignores
  the main default route. A separate timed key in the same transaction
  permits one UID to contact the configured on-link gateway over TCP ports
  80, 443 and 8080. Switching to a different gateway clears this key. An
  address cannot authenticate a router. A different network may reuse it.
* Use an independent local console. OpenSSH must be off. The sleep target
  requires a service that stops the socket, controller and worker and
  confirms total drop before suspend. In DHCP mode systemd signals the
  worker first so an in-flight close can finish. The remaining process
  group is killed on timeout or worker exit. On resume the service requests a
  fresh start. In auto mode the controller then selects and verifies by itself
  unless an operator locked it. Hibernation stays disabled. Qualify boot, failure to close,
  wake, a failed restart, network changes, expiry and cold rollback under isolation.

Run the following checks separately. The kernel test creates disposable
user and network namespaces with dummy interfaces and substitute cgroups.
The optional route probe reads host iproute2 JSON with a synthetic resolver
and event clock. Set `GUARD_TEST_INTERFACE` and `GUARD_TEST_ROUTER` locally to the reviewed
interface name and IPv4 address. Keep both out of source control.

```sh
nix eval --offline --no-update-lock-file --raw .#checks.x86_64-linux.dhcp.drvPath
cargo test --locked --features dhcp-probes --test render dhcp_kernel -- --ignored
cargo test --locked --features dhcp-probes --test native_routes dhcp_route_vocabulary -- --ignored
```

These checks do not qualify a host, prove DNS attribution, exercise a real
network change or demonstrate a successful sleep cycle.
