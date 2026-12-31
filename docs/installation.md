# NixOS setup and recovery

**Experimental.** No one has qualified the guard on a real device yet. Read
[what is unproven](#what-is-unproven) before you enable it.

## Set up a NetworkManager device

This setup builds the package from source and writes all files itself. It
fits one x86_64 NixOS device with a screen, a keyboard and a single network
interface, such as a laptop on Wi-Fi.

You need Tailscale with the
[Mullvad add-on](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes).
Log in with `sudo tailscale login` **before** you enable the guard.

1. Look up your interface and router. `ip link` lists the interface, such as
   `wlan0`. `ip route show default` prints the router address after `via`.
2. Add the flake input and the module.

   ```nix
   # flake.nix
   inputs.vpn-egress-guard.url = "github:timfewi/vpn-egress-guard";

   # modules list of your nixosSystem
   inputs.vpn-egress-guard.nixosModules.default
   ```

3. Set the options.

   ```nix
   services.vpnEgressGuard = {
     enable = true;
     dhcp = true;
     interface = "wlan0";
     router = "192.168.1.1";
     confirmLocalAccess = true;
   };
   ```

   `confirmLocalAccess` is your confirmation that you can log in at the
   device itself and can pick the previous generation in its boot menu. The
   guard turns the network off until an exit is verified. OpenSSH must stay
   off.
4. Run `sudo nixos-rebuild boot`, then restart. If an option is missing or
   conflicts, the build stops and names the setting and the value it needs.
5. Run `sudo vpnctl status`. Traffic opens when it shows `READY`. If it stays
   `LOCKED`, the output names the failed check. If `vpnctl` finds no service,
   the early firewall failed five times and the network stays off by design.
   `systemctl --failed` names the unit. Restart, or go back as described below.

To go back, choose the previous generation in the boot menu. Then set
`enable = false` and rebuild.

| Option | Default | Meaning |
| --- | --- | --- |
| `interface` | required | The only network interface besides `lo` and `tailscale0`. |
| `router` | required | Home router. Its web page stays reachable for `user` while an exit is verified. Other networks work without this access. |
| `user` | `1000` | Local user ID for the router page. |
| `mode` | `"auto"` | `"manual"` contacts Mullvad and ipify only after a command. See [privacy](status.md#privacy). |
| `reviewedInputTable` | none | Name of one additional nftables input table that you have checked yourself. |

The module enables NetworkManager, the nftables firewall and Tailscale. It
turns off resolved and resolvconf, IPv6 addresses from router advertisements
on the uplink, and hibernation. Suspend closes the guard first.
Until the tunnel is up, Tailscale looks up its own servers at Quad9 (`9.9.9.9`).
The options, including the router address, end up in the world-readable Nix
store.

**Updates.** The guard accepts stable Tailscale 1.x releases from the
[minimum release](../src/provider/minimum-tailscale-release) on. It still
validates each response field it uses and stays locked if one is missing or
changes its type. A nixpkgs update rebuilds the package. Nothing needs to be
confirmed again.

This setup does **not** compare nftables, iproute2, systemd, Tailscale and the
kernel with a reviewed record. You trust the versions in your nixpkgs. The build
only checks the Tailscale release and requires Linux 6.5 or newer. The
[reviewed release](#reviewed-release) pins their exact store paths.

## Networks that stay locked

The guard only opens on a path that it fully recognizes:

- **More interfaces.** A wired adapter, a dock, or bridges from Docker,
  libvirt and other virtual machines keep it locked.
- **Other address ranges.** The network must use IPv4 with a `/24` prefix.
  Many hotels, companies and iPhone hotspots do not.
- **Login pages.** Captive portals cannot open.

## What is unproven

The [setup lab](../qualification/README.md#private-setup-lab) boots these
options against a DHCP router and checks the closed state, the network path
and the generated files. It uses a stand-in for Tailscale and cannot reach
Mullvad. These points have no evidence yet:

- `READY` with a real Mullvad exit on a real device
- real Wi-Fi, roaming, suspend and long running times
- behavior of future Tailscale releases. The packet filter and the exit checks
  do not rely on it, but a release can keep the guard locked.
- an independent security review of a release

## Reviewed release

This stricter path replaces the source build and the generated files with
artifacts and files that you have checked yourself. Set `archive`, `review`,
`qualifiedHost` and `independentRecovery`. The static profile requires it.
The record names the exact helper packages, so each nixpkgs update needs a
new review. A mismatch names the part of the record that differs.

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
- Write the [wiring files](profile.md#wiring-files) and put their SHA-256
  hashes in `review.policy`.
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
