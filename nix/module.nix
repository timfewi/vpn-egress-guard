{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnController;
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
    vpncontroller = user 39801 "vpncontroller";
    vpnguard = user 39802 "vpnwriter";
    vpnobserver = user 39803 "vpncontrol";
    vpnoperator = user 39804 "vpncontrol";
  };
  ts = config.services.tailscale;
  ssh = config.services.openssh;
  net = config.networking;
  flags = [
    "--operator=vpncontroller"
    "--accept-routes=false"
    "--netfilter-mode=off"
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
    message = "vpnController: " + message;
  };
  raw = import ./units.nix { inherit lib package; };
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
      vpn-controller-guard = verify "guard" (wiring + bootstrap);
      vpn-controller-worker = verify "worker" wiring;
      vpn-controller = verify "controller" (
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
    && contains spec.unitConfig live.unitConfig
    && (!lib.hasPrefix "vpn-controller" name || spec.serviceConfig == live.serviceConfig)
    && lib.all (key: lib.all (v: builtins.elem v live.${key}) spec.${key}) [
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
  options.services.vpnController = {
    enable = lib.mkEnableOption "experimental verified outbound policy";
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
          (check (!net.firewall.enable && !net.nftables.enable) "conflicting firewall owner")
          (check (
            net.useNetworkd
            && config.systemd.network.enable
            && !net.networkmanager.enable
            && !net.useDHCP
            && !net.dhcpcd.enable
            && !config.boot.initrd.network.enable
            && lib.any static (builtins.attrValues config.systemd.network.networks)
          ) "static networkd uplink required")
          (check (!config.services.resolved.enable && !net.resolvconf.enable) "conflicting resolver manager")
          (check (
            ssh.enable && !ssh.startWhenNeeded && ssh.ports == [ 22 ]
          ) "dedicated SSH service required for recovery")
          (check (
            ts.enable
            && ts.interfaceName == "tailscale0"
            && ts.useRoutingFeatures == "client"
            && !ts.openFirewall
            && ts.authKeyFile == null
            && ts.extraSetFlags == flags
            && ts.extraUpFlags == [ ]
            && ts.extraDaemonFlags == [ ]
            && ts.relayServerPort == null
          ) "pre-provisioned Tailscale client required")
          (check (
            ts.package == pkgs.tailscale
            && ssh.package == pkgs.openssh
            && config.systemd.package == pkgs.systemd
            && config.boot.kernelPackages.kernel == pkgs.linuxPackages.kernel
          ) "unsupported helper or kernel override")
        ];
      }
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
          vpncontroller = { };
          vpncontrol = { };
        };
        users.users = accounts;
        systemd = units // {
          sleep.settings.Sleep = {
            AllowSuspend = false;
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
            config.systemd.sockets.vpn-controller.enable
            && contains units.sockets.vpn-controller.socketConfig config.systemd.sockets.vpn-controller.socketConfig
          ) "control socket changed")
          (check (lib.all (k: config.systemd.sleep.settings.Sleep.${k} == false) [
            "AllowSuspend"
            "AllowHibernation"
            "AllowHybridSleep"
            "AllowSuspendThenHibernate"
          ]) "sleep must remain inhibited")
        ];
      })
    ]
  );
}
