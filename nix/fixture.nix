# Synthetic option graph for evaluation, not a deployable configuration.
{ archive, review }: {
  services.vpnEgressGuard = {
    inherit archive review;
    enable = true;
    qualifiedHost = true;
    independentRecovery = true;
  };
  networking = {
    firewall.enable = false;
    useDHCP = false;
    useNetworkd = true;
    resolvconf.enable = false;
  };
  systemd.network.networks."20-uplink" = {
    matchConfig.Name = "uplink0";
    address = [
      "192.0.2.2/24"
      "2001:db8:1::2/64"
    ];
    networkConfig = {
      DHCP = "no";
      IPv6AcceptRA = false;
    };
  };
  services.resolved.enable = false;
  services.openssh.enable = true;
  services.tailscale = {
    enable = true;
    useRoutingFeatures = "client";
  };
}
