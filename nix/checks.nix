{ nixpkgs, system, pkgs, module, package }:
let
  inherit (nixpkgs) lib;
  evaluate = settings: (lib.nixosSystem {
    inherit system;
    modules = [ module {
      system.stateVersion = "25.11";
      boot.loader.grub.enable = false;
      fileSystems."/" = { device = "/dev/synthetic"; fsType = "ext4"; };
    } settings ];
  }).config;
  synthetic = {
    services.vpnController = { enable = true; qualifiedHost = true; };
    networking = { firewall.enable = false; useDHCP = false; useNetworkd = true; resolvconf.enable = false; };
    services.resolved.enable = false;
    services.openssh.enable = true;
    services.tailscale = { enable = true; useRoutingFeatures = "client"; };
  };
  off = evaluate {};
  on = evaluate synthetic;
  bad = evaluate (lib.recursiveUpdate synthetic {
    networking.firewall.enable = true;
    services.vpnController.qualifiedHost = false;
  });
  violations = c: map (v: v.message) (builtins.filter (v: !v.assertion) c.assertions);
  units = on.systemd.services;
  guard = units.vpn-controller-guard;
  writer = units.vpn-controller-worker;
  controller = units.vpn-controller;
  named = name: builtins.elem name;
  proof = label: verified: assert verified; pkgs.runCommand "guard-${label}-evaluation" {} "touch $out";
in {
  disabled = proof "disabled" (
    !off.services.vpnController.enable && !off.services.vpnController.qualifiedHost
    && !(off.systemd.services ? vpn-controller-guard) && !(off.systemd.services ? vpn-controller)
    && !(off.systemd.sockets ? vpn-controller) && !(off.users.users ? vpncontroller)
    && !(off.users.groups ? vpnwriter) && !(off.systemd.slices ? vpntransport)
    && off.services.vpnController.package.drvPath == package.drvPath
  );
  enabled = proof "enabled" (
    lib.assertMsg (violations on == []) (builtins.toJSON (violations on))
    && on.services.vpnController.package.drvPath == package.drvPath
    && on.users.users.vpncontroller.uid == 39801 && on.users.users.vpnguard.uid == 39802
    && on.users.users.vpnobserver.uid == 39803 && on.users.users.vpnoperator.uid == 39804
    && controller.serviceConfig.User == "vpncontroller" && controller.serviceConfig.CapabilityBoundingSet == ""
    && controller.serviceConfig.AmbientCapabilities == "" && controller.serviceConfig.StateDirectoryMode == "0700"
    && controller.serviceConfig.SupplementaryGroups == "vpnwriter"
    && writer.serviceConfig.User == "vpnguard" && writer.serviceConfig.Group == "vpnwriter"
    && writer.serviceConfig.CapabilityBoundingSet == "CAP_NET_ADMIN" && writer.serviceConfig.AmbientCapabilities == "CAP_NET_ADMIN"
    && !(lib.hasInfix "AF_INET" writer.serviceConfig.RestrictAddressFamilies)
    && guard.serviceConfig.Type == "oneshot" && guard.unitConfig.DefaultDependencies == "no"
    && named "network-pre.target" guard.before && named "vpn-controller-base.service" guard.requires
    && named "vpn-controller-worker.service" controller.bindsTo && named "vpn-controller-worker.service" controller.after
    && named "vpn-controller-guard.service" writer.after
    && lib.all (name: named "vpn-controller-guard.service" units.${name}.requires && named "vpn-controller-guard.service" units.${name}.after) [ "tailscaled" "sshd" "systemd-networkd" ]
    && units.tailscaled.serviceConfig.Slice == "vpntransport.slice" && units.sshd.serviceConfig.Slice == "vpnrecovery.slice"
    && on.systemd.sockets.vpn-controller.socketConfig.SocketMode == "0660"
    && on.systemd.sockets.vpn-controller.socketConfig.SocketGroup == "vpncontrol"
    && !on.systemd.sleep.settings.Sleep.AllowSuspend
    && lib.hasInfix "--network-worker" on.systemd.units."vpn-controller-worker.service".text
    && lib.hasInfix "vpn-controller-guard initialize" on.systemd.units."vpn-controller-guard.service".text
  );
  rejected = proof "rejected" (
    named "vpnController: conflicting firewall owner" (violations bad)
    && named "vpnController: independent qualification and recovery required" (violations bad)
  );
}
