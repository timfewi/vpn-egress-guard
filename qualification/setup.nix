# A NetworkManager device with nothing but the documented options, booted
# next to a home router. Only the Tailscale daemon is a stand-in. The recovery
# scenario also holds the exclusive writer lock while the early unit asks for it.
{
  pkgs,
  module,
  scenario,
}:
let
  inherit (pkgs) lib;
  home = name: {
    virtualisation = {
      qemu.networkingOptions = lib.mkForce [ ];
      vlans = lib.mkForce [ ];
      restrictNetwork = true;
      interfaces.${name} = {
        vlan = 1;
        assignIP = false;
      };
      memorySize = 1024;
    };
    documentation.enable = false;
    services.timesyncd.enable = false;
    system.stateVersion = "25.11";
  };
in
pkgs.testers.runNixOSTest {
  name = "guard-private-${scenario}";
  globalTimeout = 300;
  nodes = {
    router = {
      imports = [ (home "lan0") ];
      networking = {
        useDHCP = false;
        firewall.enable = false;
        interfaces.lan0 = {
          ipv4.addresses = [
            {
              address = "192.168.1.1";
              prefixLength = 24;
            }
          ];
          ipv6.addresses = [
            {
              address = "2001:db8:5::1";
              prefixLength = 64;
            }
          ];
        };
      };
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
      services.radvd = {
        enable = true;
        config = ''
          interface lan0 {
            AdvSendAdvert on;
            MinRtrAdvInterval 3;
            MaxRtrAdvInterval 4;
            prefix 2001:db8:5::/64 { };
          };
        '';
      };
      services.dnsmasq = {
        enable = true;
        resolveLocalQueries = false;
        settings = {
          port = 0;
          interface = "lan0";
          dhcp-range = [ "192.168.1.100,192.168.1.150,1h" ];
          dhcp-option = [ "option:router,192.168.1.1" ];
        };
      };
      systemd.services.page = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${lib.getExe pkgs.python3} -IB -m http.server 80 --directory ${pkgs.emptyDirectory}";
      };
    };
    unguarded = {
      imports = [ (home "wlan0") ];
      networking.networkmanager.enable = true;
    };
    device = {
      imports = [
        (home "wlan0")
        module
      ];
      services.vpnEgressGuard = {
        enable = true;
        dhcp = true;
        interface = "wlan0";
        router = "192.168.1.1";
        confirmLocalAccess = true;
      };
      system.switch.enable = true;
      systemd.services.hold-writer = {
        enable = scenario == "recovery";
        wantedBy = [ "vpn-egress-guard-base.service" ];
        before = [ "vpn-egress-guard-base.service" ];
        unitConfig.DefaultDependencies = false;
        serviceConfig = {
          Type = "exec";
          RemainAfterExit = true;
          ExecStart = "${pkgs.util-linux}/bin/flock /run/vpn-guard.writer ${pkgs.coreutils}/bin/sleep 3";
        };
      };
      systemd.services.tailscaled-set.enable = false;
      systemd.services.tailscaled.serviceConfig = {
        Type = "simple";
        ExecStart = [
          ""
          "${lib.getExe pkgs.python3} -IB ${./tailscale_stub.py} 1.200.1 ${pkgs.iproute2}/bin/ip"
        ];
        ExecStopPost = "";
      };
    };
  };
  testScript =
    builtins.readFile ./setup_common.py
    + "\n"
    + builtins.readFile (
      {
        setup = ./setup_scenario.py;
        recovery = ./setup_recovery.py;
        failure = ./setup_failure.py;
      }
      .${scenario}
    );
}
