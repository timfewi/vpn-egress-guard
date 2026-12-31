# Generated wiring for one NetworkManager device. The guard still validates
# every file at run time. The build runs the shipped parser on the profile.
{
  lib,
  pkgs,
  package,
  cfg,
}:
let
  device = { inherit (cfg) interface router user; };
  bootstrap4 = "9.9.9.9";
  # The DHCP policy has no SSH recovery rule. The format needs valid addresses.
  unusedRecovery = {
    recovery4 = "100.64.0.1";
    recovery6 = "fd7a:115c:a1e0::1";
  };
  texts = {
    links = builtins.toJSON (
      unusedRecovery
      // {
        inherit bootstrap4;
        bootstrap6 = "2620:fe::fe";
        dhcp = device;
        transport = [ ];
      }
    );
    profile = ''
      schema_version = 1
      enabled = true
      provider = "tailscale-mullvad"
      policy = "strict"
      mode = "${cfg.mode}"
      selection = "auto"

      [dhcp]
      interface = "${device.interface}"
      router = "${device.router}"
      user = ${toString device.user}
    '';
    bootstrap = "nameserver ${bootstrap4}\n";
    resolver = "nameserver 100.100.100.100\n";
  };
  destinations = {
    links = "/etc/vpn-egress-guard/links.json";
    profile = "/etc/vpn-egress-guard/profile.toml";
    bootstrap = "/etc/vpn-egress-guard/bootstrap.conf";
    resolver = "/etc/resolv.conf";
  };
  files = builtins.mapAttrs (name: pkgs.writeText "vpn-egress-guard-${name}") texts;
in
{
  paths = builtins.attrValues destinations;
  policy = builtins.mapAttrs (_: builtins.hashString "sha256") texts;

  # A new profile file closes a running lease, so unchanged files stay. Any
  # replaced resolver or bootstrap file, even an identical one, detaches the
  # mount that gives tailscaled its own resolver. Compare what the daemon sees.
  # NixOS restarts the units in the list at the end of a switch. An activation
  # by hand has no such step. No daemon runs yet during a boot.
  install = pkgs.writeShellScript "vpn-egress-guard-files" ''
    set -eu
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.systemd
      ]
    }
    place() {
      if test ! -L "$2" && test -f "$2" \
        && test "$(stat -c %u:%g:%a:%h "$2")" = 0:0:644:1 && cmp -s "$1" "$2"; then
        return
      fi
      next=$(mktemp "$2.XXXXXXXX")
      cat "$1" > "$next"
      chmod 0644 "$next"
      mv -Tf "$next" "$2"
    }
    file() {
      stat -c %d:%i "$1" 2> /dev/null || echo none
    }
    install -d -o root -g root -m 0755 /etc/vpn-egress-guard
    ${lib.concatStringsSep "\n" (
      lib.mapAttrsToList (name: file: "place ${file} ${destinations.${name}}") files
    )}
    daemon=$(systemctl show -P MainPID tailscaled.service 2> /dev/null || echo 0)
    if test "''${daemon:-0}" != 0 \
      && test "$(file "/proc/$daemon/root${destinations.resolver}")" != "$(file ${destinations.bootstrap})"; then
      if test -n "''${NIXOS_ACTION-}"; then
        mkdir -p /run/nixos
        echo tailscaled.service >> /run/nixos/activation-restart-list
      else
        systemctl try-restart tailscaled.service
      fi
    fi
  '';

  check = pkgs.runCommand "vpn-egress-guard-profile" { } ''
    ${package}/bin/vpnctl profile validate --offline ${files.profile} > "$out"
  '';
}
