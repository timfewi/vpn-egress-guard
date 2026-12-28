# Disposable NixOS packet lab

**Definition, not results.** Normal packages and checks never depend on the VM
run. These two commands only evaluate a graph and public *synthetic* file
identities. The default uses deliberately non-tar inputs and cannot boot.

```sh
nix eval --no-update-lock-file --raw .#qualification.x86_64-linux.drvPath
nix eval --no-update-lock-file --json .#lib.x86_64-linux.labPolicy
```

## Offline assertions and private replay

From the repository root, use `python3 -IB qualification/adapter_test.py`.
Public CI runs these portable tests separately from the Rust inventory. They
exercise the guest's observation code with mocks and temporary in-memory
records. No packets, privileges, real interface lookups, nft commands or VM.
The Python checker does not run the product, its renderer or its simulator.

Only in the disconnected lab described below, the driver collects the following:

* A read-only check at each closed checkpoint. Compare the whole laboratory
  policy against the independent numeric specification in `tests/fixtures/native.json`,
  including the guarded jump and ordered transport rules, not its synthetic handle numbers.
  The bad-update check instead requires both unconditional drop chains and
  **zero** rules. For each check read `nft -a -j -n list table inet vpn_guard`,
  then `nft -a -n list table inet vpn_guard`, then repeat the JSON read. Match
  ordered predicates, numeric conntrack values, IPv4 deny coverage, labels,
  handles and exact level-one slice on the corresponding text rule. The
  older single JSON example cannot demonstrate that missing level.
* For the timed experiments only, acquire the writer lock with the socket,
  worker and controller inactive. The helper inherits the lock. Install an
  **integer** key, require the string `tailscale0` in both JSON images and
  text, and require matching forward and reverse index lookups bracketing
  the operation. Monitor link events through subsequent checks. A queued
  event or error invalidates continuity. Confirm the timer still exists
  after the rejected close and the wrong-route trial, not just at install.
  During the active window repeat the full check with 50 ms between samples
  and require a final active check before flushing.
* After deliberate recreation, start a new observation interval. Require a
  **different** current index, the old index absent from the interface list,
  and the old decimal string as the sole JSON value (decimal text, possibly
  quoted). Require the same stale element before and after the two wrong-index
  probes. Only this negative accepts an unresolved value. Reuse, a remaining
  name, expiry before a control or missing evidence fails the experiment.
  The stale text spelling and identity behavior still need kernel confirmation.
* Compare the original grant, both residuals and the intervening text timer
  under the [unit and rounding limits](../docs/network-policy.md#independent-installation-barrier).
  Intersect possible expiry intervals without renewal. Each command has a
  150 ms budget, plus 150 ms to reap on failure. An unreaped child prevents
  another write. Require a full sample within 2000 ms (exclusive), monotone
  boot and awake clocks within 100 ms of each other's elapsed times and a
  conservative end no later than origin + 10000 ms. The three-second test
  delays submission by at least 1100 ms. The eight-second tests use submission
  as origin. These are synthetic origins, **not** provider timestamps.

The guest records one mode line (`boot`, `closed`, `expiry`, `changes` or
`window`) then one JSON object per phase in a fresh mode-0600 `/run/lab-pair-*`
file. Preserve the raw ASCII strings `before`, `listing` and `after` (each at
most 512 KiB), continuity, clock pairs [boot, awake] in milliseconds and the
lease or null. Each lease includes both [index, reverse name, absent old index
or zero] observations. The driver copies these files before each shutdown to
its **private** test output alongside synthetic pcaps. Do not send captures to
shared stores, logs, source control or CI. Restrict access to the entire builder
and its output, not just the guest files. Preserve originals and hashes under
private custody. Incomplete runs or missing controls are failures.

Review and sanitize a separate copy offline. Use the lab's public wiring.
Replace private identifiers consistently across every view or construct an
entirely synthetic case. Preserve types, ordering, associations, clock deltas,
uncertainty and discrepancies. Never fill gaps or turn an incomplete record
into evidence. From the same reviewed checkout, with `COPY` pointing to one
such trace (newline terminated, at most 4 MiB per record), run:

```sh
python3 -IB qualification/adapter.py < "$COPY"
```

Zero prints `consistent lab record only:` and the mode. Other outcomes block
review. The driver also checks separate subject and peer observations with
`python3 -IB qualification/adapter.py packets` on a JSON map of
`family/protocol/source-port` to [subject, peer] presence booleans. Require
both sides for TCP and UDP controls (43000 through 43003) and initial UDP
(43100 and 43101), neither for wrong route and index (43102 through 43105).
The first family in each pair of trials is IPv4. Review the pcaps and the
probe results separately. An empty capture is not a denial. Unlike the
[single-image simulator](../docs/network-policy.md#independent-installation-barrier),
trace replay checks both JSON samples and successive phases. Neither can prove
the authenticity of recorded inputs, packet behavior or a live grant.

## Operator-only execution, outside the development environment

Use a disposable x86_64-linux builder with KVM and `nixos-test`, private Nix
store and logs, pinned `flake.lock`, enough memory for four 1536 MiB guests
plus the host, separate console and **no external networking**. Prepare public
Nix inputs including QEMU, VDE, driver, kernel modules, tcpdump, Python,
OpenSSH, `ty`, `ruff` and the [support closure](../docs/installation.md)
first. Disconnect, confirm no bridge, proxy, forward, external cache, remote
builder or host network share. Clear QEMU and test driver overrides. Require
both a distinct compatible previous optimized bundle and the candidate, with
separate reviewed records in the installation format. Both must match the
current unit and integration sources and tool pins. Use the `candidate` and
`previous` lab policy hashes above, **not** any real host values. Check the
actual candidate and previous revision identities and both manifests first.
Never pass account material. Do not run any guest helper directly on a host.

```sh
# Four absolute local paths, not URLs. Review files contain public hashes only.
export TAR REVIEW PREVIOUS_TAR PREVIOUS_REVIEW
expr='let f = builtins.getFlake ("git+file://" + toString ./.);
          local = prefix: {
            archive = builtins.toPath (builtins.getEnv (prefix + "TAR"));
            review = builtins.fromJSON (builtins.readFile (builtins.getEnv (prefix + "REVIEW")));
          };
      in f.lib.x86_64-linux.mkQualification {
        candidate = local ""; previous = local "PREVIOUS_";
      }'
nix eval --offline --impure --raw --expr "($expr).drvPath"
# On the independent disposable builder only. Realizes and runs the test.
nix build --offline --no-link --print-out-paths --impure -L --expr "$expr"
```

Use a fresh store for the experiment, not a cached successful test. A failed
preflight, assertion, lint, kernel dialect, driver timeout or absent observation
is a blocker. Do not downgrade it to a skip. The driver limit is 900 seconds,
boot waits 120, ordinary commands 30 and individual echoes 0.65. On timeout
isolate first. Stop the guests via their independent consoles or QEMU, never
by removing the firewall. `finally` terminates remaining VMs. Destroy only
the disposable environment under the lab owner's retention rules.

## What the scripts actually test

`default.nix` removes QEMU user networking and DHCP. The test driver uses a
virtio console independent of the guest IP stack. Named VDE segments 1, 2 and
3 carry `uplink0`, a VLAN backing a **synthetic** `tailscale0`, and a separate
forwarding injector on the peer. No default gateway. Every global-looking
address is a local alias on the peer, with explicit host routes only. DNS,
verifier and transport are byte echoes on the relevant ports, not service
claims. The lab provider is `sleep` in the real transport slice with no API,
account or login. No substitute can return valid evidence. Guard, worker,
controller, credentials, projected units, SSH and kernel filter are real.
Only the test module overrides the producer. No product test switch exists.

| Driver phase | Required observations |
| --- | --- |
| Positive controls | Separate unguarded `control` on the same wires first. `wire.py` and `traffic.py` require IPv4/IPv6 TCP/UDP echoes including forwarded paths. Both sides record per-probe source ports. Shut this guest down before starting `dut`. |
| Closed boot | Peer capture starts before subject boot. Require base before guard before producers, matching staged binaries, worker-only CAP_NET_ADMIN at runtime, credentials, UIDs, private fence, socket role separation, locked status, failed verify, no element. Check IPv6 solicitation and response, hop limit, loopback versus remote reply and sleep inhibition. |
| Rules | Paired packet observations for physical and mesh paths, DNS, alternative DNS, verifier and transport privileges, LAN, peers and forwarding. Require source-matched SSH using ephemeral guest keys over both families, established session across lock, new session and denied alternate peer. No Direct. |
| Faults | Stop worker for an unacknowledged close, check stale export becomes unknown. Kill each peer, require closure and fresh session. `loss.py` requires an increased kernel drop count on the stopped writer's actual routing socket, then its retirement. |
| Kernel only | Stop socket, controller and worker. `kernel.py` holds the same exclusive flock, checks a closed baseline, installs a timed element **only here**, then flushes only that element and compares the full baseline on exit. Test new and established flows, intentionally failed atomic close, delayed submission, expiry while probing past 10 seconds, route replacement and link recreation with a different index. Never return an authorization receipt to the service. |
| Cold recovery | Restart without profile, require closed SSH and no grant. Boot with bad credential, require unconditional drop and absent producers. Shut down the failed image and boot `fallback` with its distinct previous pair, exact executables and fresh lock. Recheck recovery. |

Retain the private driver log, derivation and generation identities, rendered
units, package and policy hashes, tool versions, boot order, netlink drops,
clock traces and paired capture outputs (`synthetic-*`) with zero kernel
capture drops. Even these synthetic captures and guest output must not enter
public caches or source. Use `CLOCK_BOOTTIME` in the subject, bound its wall
clock drift for packet timestamp conversion, record oldest start, submission,
first positive readback, last echo, last allowed outbound packet, detection
and confirmed empty-set readback separately. The script allows 5 ms conversion
drift and rounds up another millisecond. Reject clock steps, missing controls,
ambiguous units or any traffic after the ceiling. Review full traces, including
peer packets, not only summaries. Do not subtract timestamps across hosts.

Use the fresh paired `locked-ssh`, `missing-ssh` and `fallback-ssh` captures
for the three separate recovery attempts. In each family require the allowed
reply, the attempted alternate source and **no** reply to that source on both
ends. These guests reuse addresses. An earlier boot's replies cannot establish
recovery on the next boot.

## Still required separately

The extra wires intentionally violate the production route topology. Neither
this kernel experiment nor the offline suites prove an end-to-end live grant.
On separately authorized, isolated hardware with independent recovery, repeat
with a real pre-provisioned Tailscale/Mullvad account, actual TUN, one host
namespace, static dual stack, all route rules, managed resolver, nonce probes,
ACLs, browser NSS and browser network namespace verified. Exercise wrong exit,
real event loss, slow checks under load, killed processes during writes, failed
and late effects, network rotation, dual-stack DNS changes, unexpected resume,
shutdown, power interruption and rollback on the same disk. Measure from the
oldest **provider** observation, not the lab's artificial timer origin. Verify
3000 ms recheck target, 10000 ms hard ceiling, idle costs and probe rates.
Require separate observations of real packets and independent review before
any decision. Nothing here activates a host or approves a release.
