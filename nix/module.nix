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
  tailscale = import ./tailscale.nix { inherit lib; };
  release = { inherit (cfg) archive review; };
  reviewed = cfg.archive != null || cfg.review != null;
  valid =
    if reviewed then
      artifacts.valid release
    else
      cfg.dhcp && cfg.interface != null && cfg.router != null;
  package = if reviewed then artifacts.package release else pkgs.callPackage ./package.nix { };
  setup = import ./setup.nix {
    inherit
      lib
      pkgs
      package
      cfg
      ;
  };
  policy = if reviewed then cfg.review.policy else setup.policy;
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
  # One message names every setting that differs and the value it needs.
  expect =
    topic: wanted:
    let
      show = lib.generators.toPretty { multiline = false; };
      wrong = lib.filterAttrs (_: setting: setting.now != setting.want) wanted;
      change = name: setting: "${name} = ${show setting.want}; (now ${show setting.now})";
    in
    check (wrong == { }) "${topic}: ${lib.concatStringsSep " " (lib.mapAttrsToList change wrong)}";
  is = now: want: { inherit now want; };
  guardTable = "vpn_guard";
  uplinkTable = "vpn-egress-guard-uplink";
  inputTables = [
    "nixos-fw"
    uplinkTable
  ]
  ++ lib.optional (
    cfg.reviewedInputTable != null && cfg.reviewedInputTable != guardTable
  ) cfg.reviewedInputTable;
  foreignTables = builtins.attrNames (
    lib.filterAttrs (
      key: table: !(builtins.elem key inputTables && builtins.elem table.name inputTables)
    ) net.nftables.tables
  );
  # Match the file or folder that an entry writes, not the name it goes by.
  # Appending to a path resolves parts such as "./" and "../".
  etcPath = entry: toString (/. + "/etc/${builtins.unsafeDiscardStringContext entry.target}");
  within = folder: path: path == folder || lib.hasPrefix "${folder}/" path;
  etcEntries = lib.filterAttrs (
    _: entry: entry.enable && lib.any (within (etcPath entry)) setup.paths
  ) config.environment.etc;
  etcLinks = lib.filterAttrs (
    _: entry: entry.mode == "symlink" && builtins.elem (etcPath entry) setup.paths
  ) etcEntries;
  # NetworkManager reads this folder after its main file.
  overrides = "/etc/NetworkManager/conf.d";
  etcOverrides = lib.filterAttrs (
    _: entry: entry.enable && (within overrides (etcPath entry) || within (etcPath entry) overrides)
  ) config.environment.etc;
  etcTargets = entries: lib.concatMapStringsSep ", " etcPath (builtins.attrValues entries);
  etcNames =
    entries:
    lib.concatMapStringsSep ", " (name: "environment.etc.\"${name}\"") (builtins.attrNames entries);
  privateAddress =
    types.strMatching "(10[.][0-9]{1,3}|172[.](1[6-9]|2[0-9]|3[01])|192[.]168)[.][0-9]{1,3}[.][0-9]{1,3}"
    // {
      description = "private IPv4 address such as 192.168.1.1";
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
    printf '%s  %s\n' '${policy.${key}}' ${file} | sha256sum --strict --status -c -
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
    dhcp = lib.mkEnableOption "the profile for one NetworkManager interface and a local console";
    interface = mkOption {
      type = types.nullOr (types.strMatching "[a-zA-Z][a-zA-Z0-9_-]{0,14}");
      default = null;
      example = "wlan0";
      description = "The only network interface of this device, as listed by `ip link`.";
    };
    router = mkOption {
      type = types.nullOr privateAddress;
      default = null;
      example = "192.168.1.1";
      description = ''
        Address of the home router, as printed by `ip route show default`.
        While an exit is verified, `user` can open its web page. Other
        networks work too, without access to their routers.
      '';
    };
    user = mkOption {
      type = types.ints.between 1000 59999;
      default = 1000;
      description = "Local user ID that can open the web page of the home router.";
    };
    mode = mkOption {
      type = types.enum [
        "auto"
        "manual"
      ];
      default = "auto";
      description = "Whether checks start by themselves or only after `vpnctl select` or `vpnctl verify`.";
    };
    confirmLocalAccess = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Confirms that you can log in with the screen and keyboard of this
        device and can start the previous generation from its boot menu.
      '';
    };
    reviewedInputTable = mkOption {
      type = types.nullOr (types.strMatching "[a-zA-Z][a-zA-Z0-9_-]*");
      default = null;
      description = "Optional name of one additional nftables input table that you have checked yourself.";
    };
    archive = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = ''
        Optional reviewed release.tar. Together with `review` it replaces the
        package built from source and the generated files.
      '';
    };
    review = mkOption {
      type = types.nullOr (types.attrsOf types.raw);
      default = null;
      description = "Independent non-secret revision, target, archive, member, integration, policy and helper identities for `archive`.";
    };
    qualifiedHost = mkOption {
      type = types.bool;
      default = false;
      description = "For a reviewed release: administrator attestation of the exact host and artifacts, not a bypass for runtime validation.";
    };
    independentRecovery = mkOption {
      type = types.bool;
      default = false;
      description = "For a reviewed release: independent console recovery and rollback have been rehearsed while closed.";
    };
  };
  config = mkIf cfg.enable (
    lib.mkMerge [
      {
        services.tailscale.extraSetFlags = flags;
        assertions = [
          (check (
            pkgs.stdenv.hostPlatform.system == "x86_64-linux"
          ) "only x86_64-linux is supported, not ${pkgs.stdenv.hostPlatform.system}")
        ];
      }
      (mkIf (!reviewed) {
        assertions = [
          (check dhcp "set services.vpnEgressGuard.dhcp = true for a NetworkManager device. The static profile needs a reviewed release in archive and review.")
        ];
      })
      (mkIf (!reviewed && dhcp) {
        assertions = [
          (check (cfg.interface != null)
            "set services.vpnEgressGuard.interface to the network interface of this device, for example \"wlan0\". The command `ip link` lists it."
          )
          (check (cfg.router != null)
            "set services.vpnEgressGuard.router to the address of your home router, for example \"192.168.1.1\". The command `ip route show default` prints it."
          )
          (check cfg.confirmLocalAccess "set services.vpnEgressGuard.confirmLocalAccess = true once you have logged in with this device's own screen and keyboard and found the previous generation in its boot menu. The guard blocks the network until an exit is verified, and OpenSSH stays off.")
          (check (lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.5") "Linux 6.5 or newer is required, not ${config.boot.kernelPackages.kernel.version}. Set boot.kernelPackages = pkgs.linuxPackages.")
          (check (
            config.services.resolved.enable || etcEntries == { }
          ) "environment.etc already writes ${etcTargets etcEntries}. Remove ${etcNames etcEntries}.")
        ];
      })
      (mkIf reviewed {
        assertions = [
          (check valid "the release review does not match: ${lib.concatStringsSep "; " (artifacts.problems release)}. Repeat the review, or remove archive and review to build from source.")
          (check cfg.qualifiedHost "set services.vpnEgressGuard.qualifiedHost = true after qualifying this exact host and release")
          (check cfg.independentRecovery "set services.vpnEgressGuard.independentRecovery = true after rehearsing recovery and rollback from an independent console")
          (check (
            config.services.resolved.enable || etcLinks == { }
          ) "${etcTargets etcLinks} cannot be a link. Set mode = \"0644\" in ${etcNames etcLinks}.")
          (check (cfg.interface == null && cfg.router == null)
            "interface and router only apply without archive and review. A reviewed release reads its own links.json and profile.toml."
          )
          (check
            (
              ts.package == pkgs.tailscale
              && ssh.package == pkgs.openssh
              && config.systemd.package == pkgs.systemd
              && config.boot.kernelPackages.kernel == pkgs.linuxPackages.kernel
            )
            "a reviewed release needs the default tailscale, openssh, systemd and kernel packages of its nixpkgs revision"
          )
        ];
      })
      (mkIf (reviewed || dhcp) {
        assertions = [
          (expect "Tailscale client" {
            "services.tailscale.enable" = is ts.enable true;
            "services.tailscale.interfaceName" = is ts.interfaceName "tailscale0";
            "services.tailscale.useRoutingFeatures" = is ts.useRoutingFeatures "client";
            "services.tailscale.openFirewall" = is ts.openFirewall false;
            "services.tailscale.port" = is ts.port 41641;
            "services.tailscale.authKeyFile" = is ts.authKeyFile null;
            "services.tailscale.extraSetFlags" = is ts.extraSetFlags flags;
            "services.tailscale.extraUpFlags" = is ts.extraUpFlags [ ];
            "services.tailscale.extraDaemonFlags" = is ts.extraDaemonFlags [ ];
            "services.tailscale.relayServerPort" = is ts.relayServerPort null;
          })
          (check (tailscale.supported ts.package.version) "Tailscale ${ts.package.version} is not supported. Use a stable release from ${tailscale.minimum} on, for example by updating nixpkgs.")
          (expect "resolver" {
            "services.resolved.enable" = is config.services.resolved.enable false;
            "networking.resolvconf.enable" = is net.resolvconf.enable false;
          })
        ];
      })
      (mkIf dhcp {
        networking = {
          networkmanager = {
            enable = lib.mkDefault true;
            dns = mkIf (!config.services.resolved.enable) "none";
          };
          dhcpcd.enable = false;
          resolvconf.enable = lib.mkDefault false;
          nftables = {
            enable = lib.mkDefault true;
            # The guard proves an IPv4-only uplink. An address from a router
            # advertisement would keep it closed.
            tables.${uplinkTable} = {
              family = "ip6";
              content = ''
                chain input {
                  type filter hook input priority filter - 1; policy accept;
                  iifname != { "lo", "tailscale0" } icmpv6 type nd-router-advert drop
                }
              '';
            };
          };
        };
        services.resolved.enable = lib.mkDefault false;
        services.tailscale = {
          enable = lib.mkDefault true;
          useRoutingFeatures = lib.mkDefault "client";
        };
        assertions = [
          (expect "firewall" {
            "networking.firewall.enable" = is net.firewall.enable true;
            "networking.firewall.backend" = is net.firewall.backend "nftables";
            "networking.nftables.enable" = is net.nftables.enable true;
            "networking.nftables.flushRuleset" = is net.nftables.flushRuleset false;
            "networking.nftables.extraDeletions" = is net.nftables.extraDeletions "";
            "networking.nftables.ruleset" = is net.nftables.ruleset "";
            "networking.nftables.rulesetFile" = is net.nftables.rulesetFile null;
          })
          (check (foreignTables == [ ])
            "unknown nftables tables: ${lib.concatStringsSep ", " foreignTables}. Remove them, or name one input table that you have checked in services.vpnEgressGuard.reviewedInputTable. ${guardTable} is reserved for the guard."
          )
          (expect "NetworkManager" (
            {
              "networking.networkmanager.enable" = is net.networkmanager.enable true;
              "networking.networkmanager.insertNameservers" = is net.networkmanager.insertNameservers [ ];
              "networking.networkmanager.appendNameservers" = is net.networkmanager.appendNameservers [ ];
              "networking.useNetworkd" = is net.useNetworkd false;
              "systemd.network.enable" = is config.systemd.network.enable false;
              "networking.useDHCP" = is net.useDHCP false;
              "networking.dhcpcd.enable" = is net.dhcpcd.enable false;
              "boot.initrd.network.enable" = is config.boot.initrd.network.enable false;
            }
            // lib.optionalAttrs (!config.services.resolved.enable) {
              "networking.networkmanager.dns" = is net.networkmanager.dns "none";
            }
            // lib.optionalAttrs (net.networkmanager.settings ? main.dns) {
              "networking.networkmanager.settings.main.dns" = is net.networkmanager.settings.main.dns "none";
            }
          ))
          (check (etcOverrides == { })
            "${etcTargets etcOverrides} can override the resolver settings of NetworkManager. Move the settings from ${etcNames etcOverrides} to networking.networkmanager.settings."
          )
          (expect "remote login" { "services.openssh.enable" = is ssh.enable false; })
        ];
      })
      (mkIf (reviewed && !dhcp) {
        assertions = [
          (expect "firewall" {
            "networking.firewall.enable" = is net.firewall.enable false;
            "networking.nftables.enable" = is net.nftables.enable false;
          })
          (expect "static uplink" {
            "networking.useNetworkd" = is net.useNetworkd true;
            "systemd.network.enable" = is config.systemd.network.enable true;
            "networking.networkmanager.enable" = is net.networkmanager.enable false;
            "networking.useDHCP" = is net.useDHCP false;
            "networking.dhcpcd.enable" = is net.dhcpcd.enable false;
            "boot.initrd.network.enable" = is config.boot.initrd.network.enable false;
          })
          (check (lib.any static (builtins.attrValues config.systemd.network.networks)) "systemd.network.networks needs one entry for uplink0 with a /24 and a /64 address, DHCP = \"no\" and IPv6AcceptRA = false")
          (expect "SSH recovery" {
            "services.openssh.enable" = is ssh.enable true;
            "services.openssh.startWhenNeeded" = is ssh.startWhenNeeded false;
            "services.openssh.ports" = is ssh.ports [ 22 ];
          })
        ];
      })
      (mkIf (valid && dhcp) {
        systemd.targets.sleep.requires = [ "vpn-egress-guard-sleep.service" ];
        assertions = [
          (check (builtins.elem "vpn-egress-guard-sleep.service" config.systemd.targets.sleep.requires) "mandatory suspend fence missing")
        ];
      })
      (mkIf (valid && reviewed) {
        system.extraDependencies = builtins.attrValues artifacts.support;
      })
      (mkIf (valid && !reviewed) {
        system.activationScripts.vpnEgressGuardFiles = lib.stringAfter [ "etc" ] "${setup.install}\n";
        system.checks = [ setup.check ];
      })
      (mkIf valid {
        boot.kernelModules = [
          "nf_tables"
          "nft_ct"
          "nft_socket"
        ];
        environment.systemPackages = [
          package
          pkgs.iproute2
          pkgs.nftables
        ];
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
