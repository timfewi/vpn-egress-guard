# Host evaluation and recovery

**Experimental. Keep the module disabled.** Provider approval and host
qualification are pending. To evaluate the disabled NixOS module, run
this from the checkout.

```sh
nix eval --no-update-lock-file --raw .#checks.x86_64-linux.disabled.drvPath
```

Import `inputs.vpn-egress-guard.nixosModules.default` with
`services.vpnEgressGuard.enable = false;`. See the [module](../nix/module.nix)
for option constraints and the [profiles](profile.md) for network choices.
Evaluation alone cannot establish that the firewall works.

## Release checks

- Use two independent optimized Bazel builds of the same clean revision.
  Cargo builds and synthetic fixtures are for development only.
- Compare the original archives and check the private evidence report offline.
  Keep both archives, live configuration, credentials and reports outside Git.

  ```sh
  python3 -IB nix/bundle.py compare "$A" "$B"
  python3 -IB qualification/evidence.py check "$REPORT"
  ```

- Verify provenance, archive inventory, helper binaries, rendered units and
  policy hashes independently against the [artifact checks](../nix/artifact.nix).
  Passing checks cannot prove independent builds or authenticate captures.
- Run the [isolated lab](../qualification/README.md) and qualify the exact
  host separately. Verify default drop before networking, exclusive firewall
  ownership, inbound protection, DNS and both IP families, lease expiry,
  failure handling and rollback. Require a tested independent console.

## Recovery

1. From the console, request `vpnctl lock` and independently confirm the
   closed firewall rules and absence of an active lease.
2. If closure is uncertain, isolate the machine physically or upstream.
   Stop the controller and worker, including child processes. Restore and
   verify unconditional drop under exclusive ownership. Never flush the
   firewall, switch to Direct or retry selection to diagnose an alarm.
3. Keep the machine isolated during rollback. Restore the previous matched
   binaries, units, wiring and policy together. Never restore an active
   lease or old evidence. Verify boot order, fresh checks and actual packet
   behavior before reconnecting. Stay isolated if any check fails.
