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
  tailscale = import ./tailscale.nix { inherit lib; };
  releases = lib.importJSON ../tests/fixtures/tailscale-releases.json;
  schema = lib.importJSON ../qualification/schema.json;
  # Every setting that the setup guide asks a private user for, on top of
  # what the installer writes for a laptop.
  privateSettings = {
    networking.networkmanager.enable = true;
    networking.useDHCP = lib.mkDefault true;
    services.vpnEgressGuard = {
      enable = true;
      dhcp = true;
      interface = "wlan0";
      router = "192.168.1.1";
      confirmLocalAccess = true;
    };
  };
  privateHost = evaluate privateSettings;
  privateWith = attrs: messages (evaluate (lib.recursiveUpdate privateSettings attrs));
  only =
    attrs:
    messages (evaluate {
      services.vpnEgressGuard = attrs;
    });
  messages = c: map (lib.removePrefix "vpnEgressGuard: ") (violations c);
  # A single problem yields a single message that names its fix.
  explains =
    fragments: found:
    lib.assertMsg (
      builtins.length found == builtins.length fragments
      && lib.all (part: lib.any (lib.hasInfix part) found) fragments
    ) (builtins.toJSON { inherit fragments found; });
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
    && off.services.vpnEgressGuard.review == null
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
    && dhcpHost.system.extraDependencies != [ ]
    && !(dhcpHost.system.activationScripts ? vpnEgressGuardFiles)
    && explains [
      "networking.nftables.flushRuleset = false; (now true)"
      "mandatory suspend fence missing"
      "services.tailscale.port = 41641; (now 0)"
      "Tailscale 1.106.4 is not supported"
      "default tailscale, openssh, systemd and kernel packages"
      "service fencing or producer ordering changed"
    ] (messages unsafeDhcp)
  );
  setup = proof "setup" (
    explains [ ] (messages privateHost)
    && named package privateHost.environment.systemPackages
    && privateHost.networking.networkmanager.dns == "none"
    && privateHost.networking.nftables.tables ? vpn-egress-guard-uplink
    && named "vpn-egress-guard-init.service" privateHost.systemd.services.NetworkManager.requires
    && named "vpn-egress-guard-sleep.service" privateHost.systemd.targets.sleep.requires
    && privateHost.systemd.services.tailscaled.serviceConfig.Slice == "vpntransport.slice"
    && privateHost.system.activationScripts.vpnEgressGuardFiles.deps == [ "etc" ]
    &&
      explains
        [
          "services.vpnEgressGuard.dhcp = true"
        ]
        (only {
          enable = true;
        })
    &&
      explains
        [
          "services.vpnEgressGuard.interface to"
          "services.vpnEgressGuard.router to"
          "services.vpnEgressGuard.confirmLocalAccess = true"
        ]
        (only {
          enable = true;
          dhcp = true;
        })
    && explains [ "services.openssh.enable = false; (now true)" ] (privateWith {
      services.openssh.enable = true;
    })
    && explains [ "services.resolved.enable = false; (now true)" ] (privateWith {
      services.resolved.enable = true;
    })
    && explains [ "networking.nftables.extraDeletions" ] (privateWith {
      networking.nftables.extraDeletions = "flush ruleset";
    })
    && explains [ "networking.networkmanager.insertNameservers" ] (privateWith {
      networking.networkmanager.insertNameservers = [ "192.0.2.53" ];
    })
    && explains [ "unknown nftables tables: disguised" ] (privateWith {
      services.vpnEgressGuard.reviewedInputTable = "disguised";
      networking.nftables.tables.disguised = {
        name = "vpn_guard";
        family = "inet";
        content = "";
      };
    })
    &&
      explains
        [
          "environment.etc already writes /etc/resolv.conf. Remove environment.etc.\"disguised\"."
        ]
        (privateWith {
          environment.etc.disguised = {
            target = "./resolv.conf";
            text = "";
          };
        })
    &&
      explains
        [
          "Move the settings from environment.etc.\"NetworkManager/conf.d/99-local.conf\" to networking.networkmanager.settings"
        ]
        (privateWith {
          environment.etc."NetworkManager/conf.d/99-local.conf".text = "[main]\ndns=default\n";
        })
    && explains [ "/etc/NetworkManager/conf.d can override the resolver settings" ] (privateWith {
      environment.etc.disguised = {
        target = "NetworkManager/./conf.d";
        source = ./.;
      };
    })
    &&
      explains [ "networking.networkmanager.settings.main.dns = \"none\"; (now \"default\")" ]
        (privateWith {
          networking.networkmanager.settings.main.dns = "default";
        })
    && explains [ "environment.etc already writes /etc/vpn-egress-guard. Remove" ] (privateWith {
      environment.etc."vpn-egress-guard".source = ./.;
    })
    && explains [ ] (privateWith {
      environment.etc."vpn-egress-guard-notes".text = "";
    })
    && explains [ "unknown nftables tables: vpn_guard" ] (
      messages (
        evaluate (
          lib.recursiveUpdate dhcpSettings {
            networking.nftables.tables.vpn_guard = {
              enable = false;
              family = "inet";
              content = "";
            };
          }
        )
      )
    )
    && explains [ "/etc/resolv.conf cannot be a link. Set mode = \"0644\" in" ] (
      messages (evaluate (lib.recursiveUpdate dhcpSettings { environment.etc."resolv.conf".text = ""; }))
    )
    && explains [ ] (
      messages (
        evaluate (
          lib.recursiveUpdate dhcpSettings {
            environment.etc."resolv.conf" = {
              text = "";
              mode = "0644";
            };
          }
        )
      )
    )
    && explains [ "unknown nftables tables: vpn_guard" ] (privateWith {
      services.vpnEgressGuard.reviewedInputTable = "vpn_guard";
      networking.nftables.tables.vpn_guard = {
        family = "inet";
        content = "";
      };
    })
    &&
      explains
        [
          "archive is not set"
          "services.vpnEgressGuard.qualifiedHost = true"
          "services.vpnEgressGuard.independentRecovery = true"
          "interface and router only apply without archive"
        ]
        (privateWith {
          services.vpnEgressGuard.review = { };
        })
    && explains [ "review needs exactly the fields" ] (
      artifacts.problems (fixture // { review = null; })
    )
    && explains [ "Tailscale 1.107.2 is not supported" ] (privateWith {
      services.tailscale.package = pkgs.tailscale.overrideAttrs { version = "1.107.2"; };
    })
    && explains [ ] (privateWith {
      services.tailscale.package = pkgs.tailscale.overrideAttrs { version = "1.108.0"; };
    })
    && lib.any (lib.hasInfix "networking.firewall.backend") (privateWith {
      services.firewalld.enable = true;
      networking.firewall.backend = "firewalld";
    })
    && lib.any (lib.hasInfix "interface and router only apply without archive") (
      messages (
        evaluate (lib.recursiveUpdate dhcpSettings { services.vpnEgressGuard.interface = "wlan0"; })
      )
    )
  );
  tailscale = proof "tailscale-releases" (
    lib.all tailscale.supported releases.accepted
    && !(lib.any tailscale.supported releases.rejected)
    && tailscale.supported tailscale.minimum
    && tailscale.supported pkgs.tailscale.version
  );
  # The evidence schema records the toolchain of the pinned lab, not a limit
  # for users. It must follow this flake's own nixpkgs revision.
  schema = proof "schema" (
    lib.all (name: schema."$defs".helpers.properties.${name}.const == artifacts.helpers.${name}) (
      builtins.attrNames artifacts.helpers
    )
    && schema.properties.record.properties.hardware.properties.tailscale.const == pkgs.tailscale.version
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
    && named "nft_socket" on.boot.kernelModules
    && named "systemd-modules-load.service" units.vpn-egress-guard-base.after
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
    explains [
      "networking.firewall.enable = false; (now true)"
      "services.vpnEgressGuard.qualifiedHost = true"
      "services.vpnEgressGuard.independentRecovery = true"
      "service fencing or producer ordering changed"
    ] (messages bad)
    && explains [ "review.sha256 differs from the archive" ] (messages wrong)
    && explains [ "archive is not set" ] (artifacts.problems (fixture // { archive = null; }))
    && explains [ "review.helpers differs in nftables, as after a nixpkgs update" ] (
      artifacts.problems (
        lib.recursiveUpdate fixture { review.helpers.nftables = "/nix/store/other-nftables"; }
      )
    )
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
