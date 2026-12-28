# Recovery, update and host qualification

**Disabled by default, not deployment instructions.** Importing the NixOS
module creates no users, units, paths or rules unless explicitly enabled.
`services.vpnEgressGuard.enable` also requires the independent `qualifiedHost`
attestation, `independentRecovery`, compatible host options and the exact
[archive and review inputs](installation.md). No flag replaces testing or
overrides runtime checks. Cargo builds are development-only. Never transfer
evidence between implementations, bundles, projections or policies.

## Required topology before any activation

* x86_64 Linux, unified cgroups, systemd activation and credentials, peer pidfds,
  nftables with numeric interface-index element and timeout readback, compatible
  `ip -j` output and effective UID route lookups. The four UIDs 39801 to 39804
  must be free, singly owned and assigned as in [status](status.md). Designate
  operator and observer access outside the module. Research clients must not
  join the control, writer or Tailscale operator groups.
* No initrd or other early networking, uncontrolled network producers, other
  filter managers, network namespaces in scope, pre-existing writable socket
  paths, raw socket capabilities for users or general-purpose proxies. Enabling
  requires an independently reviewed **inbound** security policy. This is not
  an inbound firewall. Require static networkd on `uplink0`, Tailscale TUN,
  reviewed local client release, client-only routing, no subnet acceptance,
  no competing netfilter management, and managed DNS with the resolver layout
  in [network policy](network-policy.md). Check that tunnel DNS management
  preserves the qualified regular file view. Disable on conflicting platforms.
* Only the controller may be Tailscale operator. Pre-provision authentication
  outside any source, derivation or credential example. Check the installed
  service preferences independently. No automatic account setup. Reserve
  `vpntransport.slice` and `vpnrecovery.slice` for the named services alone.
* Stage an administrator-written, regular [profile](profile.md) at the fixed
  path. Independently provide reviewed root-owned wiring files under the same
  protected directory, not in Git or the Nix store. `links.json` is a bounded
  JSON object with `recovery4`, `recovery6` (addresses of the **one** approved
  SSH peer), `bootstrap4`, `bootstrap6` (public DNS addresses) and `transport`
  (nonempty public address array). Make it readable only to the manager, which
  supplies a read-only service credential. `bootstrap.conf` is a dedicated
  resolv.conf for the tunnel service containing only the two approved servers.
  No client can add exceptions. Qualify ACLs, source binding, resolver fallback,
  address rotation and exact cgroup/UID matches before use.

## Ordering and faults

The unconditional base requires neither profile nor credentials. Then install
closed exceptions after both slices exist. Network producers **require** the
confirmed early guard, not just a relative startup order. The worker takes the
writer fence before the controller receives a fresh closed session. Starting
the socket does not authorize requests. Startup with disabled, missing, unsafe
or replaced policy fails closed. A locked service offers no bypass. Keep sleep,
hibernation and hybrid modes disabled. A suspend-capable host would need a
non-bypassable pre-sleep barrier: cancel all attempts, invalidate the session,
confirm closure before allowing sleep, then start a new closed session on wake.
An unexpected resume is a fault, not permission to continue using a lease.

1. Before maintenance prove independent console recovery and approved SSH
   reply traffic while locked. Verify active and new SSH connections. A tunnel
   failure may also remove SSH. Never rely on SSH as the sole recovery path.
2. Request lock, verify closed policy and no timed element independently. If
   unreachable, unknown, missing rules or failed close, isolate the machine
   physically or upstream, stop the controller and fence the worker including
   its children, then re-establish and confirm unconditional drop. Do not flush
   the filter. Inspect ownership, ordering, logs, resolver and route evidence
   locally. Keep the network isolated if any part is uncertain.
3. For an update, stop activation and renewal first. Preserve the previous
   compatible **binary, service, wiring and policy** set and its validated
   digests. Replace all under confirmed closure. Restart via the same early
   ordering. Never restore an active element, stale status or evidence. Verify
   fresh selection and actual packets before restoring normal access.
4. On failure roll back that entire set while isolated and closed, re-check
   unit privilege and dependency order and requalify. On shutdown stop the
   controller first, close in the worker and stop its process group before
   final guard closure. Drop remains installed until the namespace ends.

## Disposable rehearsal and separate acceptance

The [test driver](../qualification/README.md) uses an independent virtio
console. With no tunnel login, confirm new and existing recovery SSH over a
synthetic private wire, stop the subject and cold boot it with no profile.
Require producer dependencies to hold and the filter to remain closed. A
second cold boot with a bad credential must leave the **unconditional** base
and no producers. From the console boot the previous independently reviewed
image with its own matching policy. Require the previous exact executable
paths, a new worker session, empty lease, no stale intent, locked status,
verified SSH and no Direct. A standby VM is a cold-image drill, not evidence
of rollback on the target disk. Rehearse on real media separately. If no
compatible previous pair exists, there is no approved upgrade.

Pending external gates: boot with failed filter and malformed inputs, daemon
and worker death during writes, managed rotation, DNS and route loss, interface
recreation, exits of both families, existing and new flows, exact kernel TTL,
forwarding, SSH recovery, unsupported sleep, update failure, rollback and power
off. Use disposable isolated hosts with the exact staged files. Capture and
review packet results privately. Block deployment if any condition is missing.
