{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnEgressGuard;
  inherit (lib) mkIf mkOption types;
  artifacts = import ./artifact.nix { inherit pkgs; };
  inputs = { inherit (cfg) archive review; };
  valid = artifacts.valid inputs;
  package = artifacts.package inputs;
  user = uid: group: {
    inherit uid group;
    isSystemUser = true;
  };
  accounts = {
    vpnegress = user 39801 "vpnegress";
    vpnguard = user 39802 "vpnwriter";
    vpnobserver = user 39803 "vpncontrol";
    vpnoperator = user 39804 "vpncontrol";
  };
  ts = config.services.tailscale;
  ssh = config.services.openssh;
  net = config.networking;
  dhcp = cfg.dhcp;
  route =
    action:
    toString (
      pkgs.writeShellScript "guard-router-${action}" ''
        set -eu
        export PATH=${lib.makeBinPath [ pkgs.coreutils ]}
        # A oneshot unit may have lost its credentials by ExecStop. Delete
        # only the exact rule installed at start, even after input rotation.
        state=/run/vpn-egress-guard-router/address
        ${
          if action == "add" then
            ''
              ${wiring}
              router=$(${package}/bin/vpn-egress-guard-init router-address)
              printf '%s\n' "$router" > "$state"
            ''
          else
            ''
              read -r router < "$state"
              test -n "$router"
            ''
        }
        exec ${pkgs.iproute2}/bin/ip -4 rule ${action} priority 5100 to "$router/32" table main suppress_prefixlength 0
      ''
    );
  flags = [
    "--operator=vpnegress"
    "--accept-routes=false"
    "--netfilter-mode=off"
  ]
  ++ lib.optionals dhcp [
    "--accept-dns=true"
    "--exit-node-allow-lan-access=false"
  ];
  static =
    n:
    (n.matchConfig.Name or "") == "uplink0"
    && (n.networkConfig.DHCP or null) == "no"
    && (n.networkConfig.IPv6AcceptRA or null) == false
    && lib.any (lib.hasSuffix "/24") n.address
    && lib.any (lib.hasSuffix "/64") n.address;
  check = assertion: message: {
    inherit assertion;
    message = "vpnEgressGuard: " + message;
  };
  baseUnits = import ./units.nix { inherit lib package; };
  early = baseUnits.services.vpn-egress-guard-init;
  raw =
    if !dhcp then
      baseUnits
    else
      baseUnits
      // {
        slices = baseUnits.slices // {
          vpnmanager = baseUnits.slices.vpntransport // {
            description = "Reserved DHCP client cgroup";
          };
        };
        services =
          removeAttrs baseUnits.services [
            "systemd-networkd"
            "sshd"
          ]
          // {
            vpn-egress-guard-init = early // {
              requires = early.requires ++ [ "vpnmanager.slice" ];
              after = early.after ++ [ "vpnmanager.slice" ];
              before = early.before ++ [ "NetworkManager.service" ];
            };
            NetworkManager = {
              requires = [
                "vpn-egress-guard-init.service"
                "vpn-egress-guard-router.service"
              ];
              after = [
                "vpn-egress-guard-init.service"
                "vpn-egress-guard-router.service"
              ];
              serviceConfig.Slice = "vpnmanager.slice";
            };
            # Signal the writer first so a close in progress can finish.
            # systemd still kills the whole group on timeout or main exit.
            vpn-egress-guard-worker = lib.recursiveUpdate baseUnits.services.vpn-egress-guard-worker {
              serviceConfig.KillMode = "mixed";
            };
            vpn-egress-guard-router = {
              requires = [ "vpn-egress-guard-init.service" ];
              after = [ "vpn-egress-guard-init.service" ];
              before = [ "NetworkManager.service" ];
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
                CapabilityBoundingSet = "CAP_NET_ADMIN";
                RuntimeDirectory = "vpn-egress-guard-router";
                RuntimeDirectoryMode = "0700";
                LoadCredential = "links:/etc/vpn-egress-guard/links.json";
                ExecStart = route "add";
                ExecStop = route "del";
              };
            };
            # Fence socket activation and the single writer before clearing both
            # leases. A failed close fails sleep.target. Reopen only on resume.
            vpn-egress-guard-sleep = {
              before = [ "sleep.target" ];
              after = [
                "vpn-egress-guard-worker.service"
                "vpn-egress-guard.service"
                "vpn-egress-guard.socket"
              ];
              conflicts = [
                "vpn-egress-guard-worker.service"
                "vpn-egress-guard.service"
                "vpn-egress-guard.socket"
              ];
              unitConfig = {
                StopWhenUnneeded = true;
                RefuseManualStop = true;
              };
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
                ExecStart = "${package}/bin/vpn-egress-guard-init close";
                ExecStop = "${pkgs.systemd}/bin/systemctl --no-block start vpn-egress-guard.socket vpn-egress-guard.service";
                TimeoutStartSec = 10;
              };
            };
          };
      };
  preflight =
    name: text:
    toString (
      pkgs.writeShellScript "guard-check-${name}" ''
        set -eu
        export PATH=${lib.makeBinPath [ pkgs.coreutils ]}
        ${text}
      ''
    );
  identity = key: file: ''
    test -f ${file} && test ! -L ${file} || exit 1
    printf '%s  %s\n' '${cfg.review.policy.${key}}' ${file} | sha256sum --strict --status -c -
  '';
  wiring = identity "links" ''"$CREDENTIALS_DIRECTORY/links"'';
  bootstrap = identity "bootstrap" "/etc/vpn-egress-guard/bootstrap.conf";
  verify = name: text: { serviceConfig.ExecStartPre = preflight name text; };
  units = lib.recursiveUpdate raw {
    services = {
      vpn-egress-guard-init = verify "guard" (wiring + bootstrap);
      vpn-egress-guard-worker = verify "worker" wiring;
      vpn-egress-guard = verify "controller" (
        identity "profile" "/etc/vpn-egress-guard/profile.toml" + identity "resolver" "/etc/resolv.conf"
      );
      tailscaled = verify "bootstrap" bootstrap;
    };
  };
  # Inspect effective settings, not just the input fragments. Do not lose a
  # fence or a capability boundary to another module's higher-priority value.
  contains =
    expected: actual: lib.all (k: (actual.${k} or null) == expected.${k}) (builtins.attrNames expected);
  preserves =
    name:
    let
      spec = units.services.${name};
      live = config.systemd.services.${name};
    in
    live.enable
    && contains spec.serviceConfig live.serviceConfig
    && contains (spec.unitConfig or { }) live.unitConfig
    && (!lib.hasPrefix "vpn-egress-guard" name || spec.serviceConfig == live.serviceConfig)
    && lib.all (key: lib.all (v: builtins.elem v live.${key}) (spec.${key} or [ ])) [
      "requires"
      "bindsTo"
      "after"
      "before"
      "conflicts"
      "wantedBy"
    ];
  helperPaths = {
    ip = pkgs.iproute2;
    nft = pkgs.nftables;
  }
  // lib.genAttrs artifacts.binaryNames (_: package);
  pathCheck = pkgs.runCommand "guard-system-path" { } (
    lib.concatStrings (
      lib.mapAttrsToList (name: owner: ''
        test "$(readlink -e ${config.system.path}/bin/${name})" = "${owner}/bin/${name}" || exit 1
      '') helperPaths
    )
    + "touch $out"
  );
in
{
  options.services.vpnEgressGuard = {
    enable = lib.mkEnableOption "experimental verified outbound policy";
    dhcp = lib.mkEnableOption "the single-device DHCP and local console profile";
    reviewedInputTable = mkOption {
      type = types.nullOr (types.strMatching "[a-zA-Z][a-zA-Z0-9_-]*");
      default = null;
      description = "Optional name of one independently reviewed input table for the DHCP profile.";
    };
    archive = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Local, reviewed, optimized release.tar, never a package to rebuild.";
    };
    review = mkOption {
      type = types.attrsOf types.raw;
      default = { };
      description = "Independent non-secret revision, target, archive, member, integration, policy and helper identities.";
    };
    qualifiedHost = mkOption {
      type = types.bool;
      default = false;
      description = "Separate administrator attestation of the exact host and artifacts, not a bypass for runtime validation.";
    };
    independentRecovery = mkOption {
      type = types.bool;
      default = false;
      description = "Independent console recovery and rollback have been rehearsed while closed.";
    };
  };
  config = mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = [
          (check valid "missing or mismatched review inputs")
          (check cfg.qualifiedHost "independent qualification required")
          (check cfg.independentRecovery "independent recovery required")
          (check (pkgs.stdenv.hostPlatform.system == "x86_64-linux") "unsupported host platform")
          (check (
            if dhcp then
              net.firewall.enable
              && net.nftables.enable
              && !net.nftables.flushRuleset
              && net.nftables.ruleset == ""
              && net.nftables.rulesetFile == null
              && !(net.nftables.tables ? vpn_guard)
              && lib.all (name: name == "nixos-fw" || name == cfg.reviewedInputTable) (
                builtins.attrNames net.nftables.tables
              )
            else
              !net.firewall.enable && !net.nftables.enable
          ) "conflicting firewall owner")
          (check (
            if dhcp then
              net.networkmanager.enable
              && net.networkmanager.dns == "none"
              && !net.useNetworkd
              && !config.systemd.network.enable
              && !net.useDHCP
              && !net.dhcpcd.enable
              && !config.boot.initrd.network.enable
            else
              net.useNetworkd
              && config.systemd.network.enable
              && !net.networkmanager.enable
              && !net.useDHCP
              && !net.dhcpcd.enable
              && !config.boot.initrd.network.enable
              && lib.any static (builtins.attrValues config.systemd.network.networks)
          ) "unsupported uplink configuration")
          (check (!config.services.resolved.enable && !net.resolvconf.enable) "conflicting resolver manager")
          (check (
            if dhcp then !ssh.enable else ssh.enable && !ssh.startWhenNeeded && ssh.ports == [ 22 ]
          ) "unexpected recovery service configuration")
          (check (
            ts.enable
            && ts.interfaceName == "tailscale0"
            && ts.useRoutingFeatures == "client"
            && !ts.openFirewall
            && ts.port == 41641
            && ts.authKeyFile == null
            && ts.extraSetFlags == flags
            && ts.extraUpFlags == [ ]
            && ts.extraDaemonFlags == [ ]
            && ts.relayServerPort == null
          ) "pre-provisioned Tailscale client required")
          (check (builtins.elem ts.package.version [
            "1.106.5"
            "1.106.6"
          ]) "unsupported Tailscale release")
          (check (
            ts.package == pkgs.tailscale
            && ssh.package == pkgs.openssh
            && config.systemd.package == pkgs.systemd
            && config.boot.kernelPackages.kernel == pkgs.linuxPackages.kernel
          ) "unsupported helper or kernel override")
        ];
      }
      (mkIf (valid && dhcp) {
        networking.networkmanager.dns = "none";
        networking.dhcpcd.enable = false;
        systemd.targets.sleep.requires = [ "vpn-egress-guard-sleep.service" ];
        assertions = [
          (check (builtins.elem "vpn-egress-guard-sleep.service" config.systemd.targets.sleep.requires) "mandatory suspend fence missing")
        ];
      })
      (mkIf valid {
        environment.systemPackages = [
          package
          pkgs.iproute2
          pkgs.nftables
        ];
        system.extraDependencies = builtins.attrValues artifacts.support;
        system.checks = [ pathCheck ];
        users.groups = {
          vpnwriter = { };
          vpnegress = { };
          vpncontrol = { };
        };
        users.users = accounts;
        systemd = units // {
          sleep.settings.Sleep = {
            AllowSuspend = dhcp;
            AllowHibernation = false;
            AllowHybridSleep = false;
            AllowSuspendThenHibernate = false;
          };
        };
        services.tailscale.extraSetFlags = flags;
        assertions = [
          (check (lib.all preserves (builtins.attrNames units.services)) "service fencing or producer ordering changed")
          (check (
            lib.all (
              name:
              contains accounts.${name} config.users.users.${name}
              && config.users.users.${name}.extraGroups == [ ]
            ) (builtins.attrNames accounts)
            && config.users.groups.vpnwriter.members == [ ]
          ) "reserved identity changed")
          (check (
            config.systemd.sockets.vpn-egress-guard.enable
            && contains units.sockets.vpn-egress-guard.socketConfig config.systemd.sockets.vpn-egress-guard.socketConfig
          ) "control socket changed")
          (check (
            config.systemd.sleep.settings.Sleep.AllowSuspend == dhcp
            && lib.all (k: config.systemd.sleep.settings.Sleep.${k} == false) [
              "AllowHibernation"
              "AllowHybridSleep"
              "AllowSuspendThenHibernate"
            ]
          ) "unexpected sleep policy")
        ];
      })
    ]
  );
}
