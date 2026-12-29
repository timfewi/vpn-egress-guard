{
  nixpkgs,
  system,
  pkgs,
  module,
  package,
}:
let
  inherit (nixpkgs) lib;
  evaluate =
    settings:
    (lib.nixosSystem {
      inherit system;
      modules = [
        module
        {
          system.stateVersion = "25.11";
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/synthetic";
            fsType = "ext4";
          };
        }
        settings
      ];
    }).config;
  artifacts = import ./artifact.nix { inherit pkgs; };
  inherit (artifacts) fixture;
  synthetic = import ./fixture.nix fixture;
  opt = artifacts.package fixture;
  off = evaluate { };
  on = evaluate synthetic;
  dhcpSettings = (
    lib.recursiveUpdate (removeAttrs synthetic [ "systemd" ]) {
      services.vpnEgressGuard.dhcp = true;
      networking.firewall.enable = true;
      networking.nftables.enable = true;
      services.openssh.enable = false;
      networking.useNetworkd = false;
      networking.networkmanager.enable = true;
    }
  );
  dhcpHost = evaluate dhcpSettings;
  unsafeDhcp = evaluate (
    lib.recursiveUpdate dhcpSettings {
      networking.nftables.flushRuleset = true;
      systemd.targets.sleep.requires = lib.mkForce [ ];
      services.tailscale.port = 0;
      services.tailscale.package = pkgs.tailscale.overrideAttrs { version = "1.106.4"; };
      systemd.services.NetworkManager.serviceConfig.Slice = lib.mkForce "system.slice";
    }
  );
  modified = attrs: evaluate (lib.recursiveUpdate synthetic attrs);
  bad = modified {
    networking.firewall.enable = true;
    services.vpnEgressGuard = {
      qualifiedHost = false;
      independentRecovery = false;
    };
    systemd.services.tailscaled.requires = lib.mkForce [ ];
  };
  wrong = modified { services.vpnEgressGuard.review.sha256 = fixture.review.members.SHA256SUMS; };
  changed = attrs: !(artifacts.valid (lib.recursiveUpdate fixture { review = attrs; }));
  violations = c: map (v: v.message) (builtins.filter (v: !v.assertion) c.assertions);
  units = on.systemd.services;
  guard = units.vpn-egress-guard-init;
  writer = units.vpn-egress-guard-worker;
  controller = units.vpn-egress-guard;
  named = name: builtins.elem name;
  proof =
    label: verified:
    assert verified;
    pkgs.runCommand "guard-${label}-evaluation" { } "touch $out";
in
{
  disabled = proof "disabled" (
    !off.services.vpnEgressGuard.enable
    && !off.services.vpnEgressGuard.qualifiedHost
    && !(off.systemd.services ? vpn-egress-guard-init)
    && !(off.systemd.services ? vpn-egress-guard)
    && !(off.systemd.sockets ? vpn-egress-guard)
    && !(off.users.users ? vpnegress)
    && !(off.users.groups ? vpnwriter)
    && !(off.systemd.slices ? vpntransport)
    && off.services.vpnEgressGuard.archive == null
    && off.services.vpnEgressGuard.review == { }
    && !off.services.vpnEgressGuard.independentRecovery
  );
  dhcp = proof "dhcp" (
    lib.assertMsg (violations dhcpHost == [ ]) (builtins.toJSON (violations dhcpHost))
    && dhcpHost.systemd.services.NetworkManager.serviceConfig.Slice == "vpnmanager.slice"
    && named "vpn-egress-guard-init.service" dhcpHost.systemd.services.NetworkManager.requires
    && named "vpn-egress-guard-router.service" dhcpHost.systemd.services.NetworkManager.requires
    && dhcpHost.systemd.services.vpn-egress-guard-router.serviceConfig.RuntimeDirectoryMode == "0700"
    && dhcpHost.systemd.services.vpn-egress-guard-worker.serviceConfig.KillMode == "mixed"
    && named "vpn-egress-guard-sleep.service" dhcpHost.systemd.targets.sleep.requires
    && named "vpn-egress-guard-worker.service" dhcpHost.systemd.services.vpn-egress-guard-sleep.conflicts
    && dhcpHost.networking.networkmanager.dns == "none"
    && dhcpHost.systemd.sleep.settings.Sleep.AllowSuspend
    && !dhcpHost.services.openssh.enable
    && named "--accept-dns=true" dhcpHost.services.tailscale.extraSetFlags
    && named "vpnEgressGuard: conflicting firewall owner" (violations unsafeDhcp)
    && named "vpnEgressGuard: mandatory suspend fence missing" (violations unsafeDhcp)
    && named "vpnEgressGuard: pre-provisioned Tailscale client required" (violations unsafeDhcp)
    && named "vpnEgressGuard: unsupported Tailscale release" (violations unsafeDhcp)
    && named "vpnEgressGuard: service fencing or producer ordering changed" (violations unsafeDhcp)
  );
  enabled = proof "enabled" (
    lib.assertMsg (violations on == [ ]) (builtins.toJSON (violations on))
    && opt.drvPath != package.drvPath
    && named opt on.environment.systemPackages
    && controller.serviceConfig.ExecStart == "${opt}/bin/vpn-egress-guard-daemon"
    && writer.serviceConfig.ExecStart == "${opt}/bin/vpn-egress-guard-daemon --network-worker"
    && guard.serviceConfig.ExecStart == "${opt}/bin/vpn-egress-guard-init initialize"
    && guard.serviceConfig.ExecStop == "${opt}/bin/vpn-egress-guard-init close"
    && units.vpn-egress-guard-base.serviceConfig.ExecStart == guard.serviceConfig.ExecStop
    && !(units.vpn-egress-guard-base.serviceConfig ? ExecStartPre)
    && writer.serviceConfig ? ExecStartPre
    && controller.serviceConfig ? ExecStartPre
    && on.users.users.vpnegress.uid == 39801
    && on.users.users.vpnguard.uid == 39802
    && on.users.users.vpnobserver.uid == 39803
    && on.users.users.vpnoperator.uid == 39804
    && controller.serviceConfig.User == "vpnegress"
    && controller.serviceConfig.CapabilityBoundingSet == ""
    && controller.serviceConfig.AmbientCapabilities == ""
    && controller.serviceConfig.StateDirectoryMode == "0700"
    && controller.serviceConfig.TemporaryFileSystem == "/var:ro"
    && controller.serviceConfig.BindPaths == "/var/lib/vpn-egress-guard"
    && controller.serviceConfig.SupplementaryGroups == "vpnwriter"
    && writer.serviceConfig.User == "vpnguard"
    && writer.serviceConfig.Group == "vpnwriter"
    && writer.serviceConfig.CapabilityBoundingSet == "CAP_NET_ADMIN"
    && writer.serviceConfig.AmbientCapabilities == "CAP_NET_ADMIN"
    && !(lib.hasInfix "AF_INET" writer.serviceConfig.RestrictAddressFamilies)
    && guard.serviceConfig.Type == "oneshot"
    && guard.unitConfig.DefaultDependencies == "no"
    && named "network-pre.target" guard.before
    && named "vpn-egress-guard-base.service" guard.requires
    && named "vpn-egress-guard-worker.service" controller.bindsTo
    && writer.serviceConfig.RestartMode == "direct"
    && units.tailscaled.serviceConfig.RestartMode == "direct"
    && controller.unitConfig.StartLimitIntervalSec == "0"
    && writer.unitConfig.StartLimitIntervalSec == "0"
    && named "vpn-egress-guard-worker.service" controller.after
    && named "vpn-egress-guard-init.service" writer.after
    &&
      lib.all
        (
          name:
          named "vpn-egress-guard-init.service" units.${name}.requires
          && named "vpn-egress-guard-init.service" units.${name}.after
        )
        [
          "tailscaled"
          "sshd"
          "systemd-networkd"
        ]
    && units.tailscaled.serviceConfig.Slice == "vpntransport.slice"
    && units.sshd.serviceConfig.Slice == "vpnrecovery.slice"
    && on.systemd.sockets.vpn-egress-guard.socketConfig.SocketMode == "0660"
    && on.systemd.sockets.vpn-egress-guard.socketConfig.SocketGroup == "vpncontrol"
    && !on.systemd.sleep.settings.Sleep.AllowSuspend
    && lib.hasInfix "--network-worker" on.systemd.units."vpn-egress-guard-worker.service".text
    &&
      lib.hasInfix "vpn-egress-guard-init initialize"
        on.systemd.units."vpn-egress-guard-init.service".text
  );
  rejected = proof "rejected" (
    named "vpnEgressGuard: conflicting firewall owner" (violations bad)
    && named "vpnEgressGuard: independent qualification required" (violations bad)
    && named "vpnEgressGuard: independent recovery required" (violations bad)
    && named "vpnEgressGuard: service fencing or producer ordering changed" (violations bad)
    && named "vpnEgressGuard: missing or mismatched review inputs" (violations wrong)
    && !(artifacts.valid {
      archive = null;
      review = { };
    })
    && changed { members."systemd/vpn-egress-guard.service" = fixture.review.sha256; }
    && changed { members."extra" = fixture.review.sha256; }
    && changed { helpers.nftables = "unreviewed"; }
    && changed { integration."module.nix" = fixture.review.sha256; }
    && changed { policy.links = ""; }
    && changed { target = "aarch64-linux"; }
  );
}
