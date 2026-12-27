{ config, lib, pkgs, ... }:
let
  cfg = config.services.vpnController;
  inherit (lib) mkIf mkOption types;
  user = uid: group: { inherit uid group; isSystemUser = true; };
  check = assertion: message: { inherit assertion; message = "vpnController: " + message; };
  units = import ./units.nix { inherit lib; };
in {
  options.services.vpnController = {
    enable = lib.mkEnableOption "experimental verified outbound policy";
    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ./package.nix {};
      defaultText = lib.literalExpression "the public vpn-egress-guard derivation";
      description = "Package with all three binaries. Qualify the exact installed bytes separately.";
    };
    qualifiedHost = mkOption {
      type = types.bool;
      default = false;
      description = "Separate administrator attestation of the static topology, recovery, resolver, credentials and installed artifacts. Does not bypass runtime validation.";
    };
  };
  config = mkIf cfg.enable {
    assertions = [
      (check cfg.qualifiedHost "independent qualification and recovery required")
      (check (pkgs.stdenv.hostPlatform.system == "x86_64-linux") "unsupported host platform")
      (check (!config.networking.firewall.enable && !config.networking.nftables.enable) "conflicting firewall owner")
      (check (config.networking.useNetworkd && !config.networking.networkmanager.enable && !config.networking.useDHCP && !config.boot.initrd.network.enable) "only static networkd with no preboot networking is supported")
      (check (!config.services.resolved.enable && !config.networking.resolvconf.enable) "conflicting resolver manager")
      (check (config.services.openssh.enable && !config.services.openssh.startWhenNeeded && config.services.openssh.ports == [ 22 ]) "dedicated SSH service required for recovery")
      (check (config.services.tailscale.enable && config.services.tailscale.interfaceName == "tailscale0" && config.services.tailscale.useRoutingFeatures == "client" && !config.services.tailscale.openFirewall && config.services.tailscale.authKeyFile == null) "pre-provisioned Tailscale client required")
    ];
    environment.systemPackages = [ cfg.package pkgs.iproute2 pkgs.nftables ];
    users.groups = { vpnwriter = {}; vpncontroller = {}; vpncontrol = {}; };
    users.users = {
      vpncontroller = user 39801 "vpncontroller";
      vpnguard = user 39802 "vpnwriter";
      vpnobserver = user 39803 "vpncontrol";
      vpnoperator = user 39804 "vpncontrol";
    };
    systemd = units // {
      sleep.settings.Sleep = {
        AllowSuspend = false;
        AllowHibernation = false;
        AllowHybridSleep = false;
        AllowSuspendThenHibernate = false;
      };
    };
    # No automatic login or configuration of a remote account. This only
    # constrains an independently provisioned daemon on a qualified host.
    services.tailscale.extraSetFlags = [
      "--operator=vpncontroller" "--accept-routes=false" "--netfilter-mode=off"
    ];
  };
}
