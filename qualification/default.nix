# Definition only. The default inputs exercise evaluation, not a runnable VM.
{ pkgs, module }:
let
  inherit (pkgs) lib;
  artifacts = import ../nix/artifact.nix { inherit pkgs; };
  # Only these pure assertions run in the test driver. Guest effects remain
  # in their separate scripts on the named private lab machines.
  checks = pkgs.linkFarm "closed-lab-checks" (
    map
      (name: {
        inherit name;
        path = ./. + ("/" + name);
      })
      [
        "adapter.py"
        "budget.py"
        "listener.py"
        "packets.py"
        "recovery.py"
        "wire.py"
      ]
  );
  sshd = lib.getExe' pkgs.openssh "sshd";
  tools = input: {
    inherit sshd;
    nft = lib.getExe' pkgs.nftables "nft";
    systemctl = lib.getExe' pkgs.systemd "systemctl";
    kernel = pkgs.linuxPackages.kernel.modDirVersion;
    vpn-egress-guard-init = "${artifacts.package input}/bin/vpn-egress-guard-init";
  };
  ssh = {
    enable = true;
    startWhenNeeded = false;
    authorizedKeysInHomedir = true;
    settings = {
      PermitRootLogin = "prohibit-password";
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      AllowTcpForwarding = false;
    };
  };
  files = previous: {
    links = builtins.toJSON (builtins.fromJSON (builtins.readFile ../tests/fixtures/native.json)).links;
    profile = (if previous then "# fallback lab profile\n" else "") + ''
      schema_version = 1
      enabled = true
      provider = "tailscale-mullvad"
      policy = "strict"
      mode = "manual"
      selection = "auto"
    '';
    resolver = "nameserver 100.100.100.100\n";
    bootstrap = "nameserver 9.9.9.9\nnameserver 2606:4700:4700::1111\n";
  };
  policy = previous: builtins.mapAttrs (_: builtins.hashString "sha256") (files previous);
  labPolicy = {
    candidate = policy false;
    previous = policy true;
  };
  fixture =
    previous:
    let
      archive = if previous then ../examples/evidence.json else artifacts.fixture.archive;
    in
    {
      inherit archive;
      review = artifacts.fixture.review // {
        sha256 = builtins.hashFile "sha256" archive;
        policy = policy previous;
      };
    };
  network = { config, ... }: {
    # The test driver adds only the named private VDE links below. Remove
    # qemu-vm's implicit user-mode NIC rather than relying on guest routes.
    virtualisation = {
      qemu.networkingOptions = lib.mkForce [ ];
      vlans = lib.mkForce [ ];
      restrictNetwork = true;
      interfaces = {
        uplink0.vlan = 1;
        labwire0.vlan = 2;
        injector0.vlan = 3;
      };
      memorySize = 1536;
    };
    assertions = [
      {
        assertion =
          config.virtualisation.qemu.networkingOptions == [ ]
          && config.virtualisation.forwardPorts == [ ]
          && config.virtualisation.vlans == [ ];
        message = "No external NICs or host forwards in the packet lab";
      }
    ];
    networking = {
      useDHCP = false;
      firewall.enable = false;
      useNetworkd = true;
    };
    services.timesyncd.enable = false;
    systemd.network.wait-online.enable = false;
    boot.kernelModules = [
      "8021q"
      "nf_tables"
      "nft_socket"
      "nf_conntrack"
    ];
    environment.systemPackages = with pkgs; [
      python3
      tcpdump
      iproute2
      openssh
      util-linux
      procps
      nftables
    ];
    environment.etc = {
      "lab/traffic.py".source = ./traffic.py;
      "lab/wire.py".source = ./wire.py;
      "lab/loss.py".source = ./loss.py;
      "lab/adapter.py".source = ./adapter.py;
      "lab/listener.py".source = ./listener.py;
      "lab/sshd-path".text = sshd;
    };
    system.stateVersion = "25.11";
  };
  protected =
    previous: input:
    { ... }:
    let
      content = files previous;
      text = key: pkgs.writeText "lab-${key}" content.${key};
    in
    {
      imports = [
        module
        (import ../nix/fixture.nix input)
      ];
      environment.etc = {
        "lab/kernel.py".source = ./kernel.py;
        "lab/capture.py".source = ./capture.py;
        "lab/budget.py".source = ./budget.py;
        "lab/tools.json".text = builtins.toJSON (tools input);
        "lab/expected.json".source = ../tests/fixtures/native.json;
      };
      system.activationScripts.labFiles = {
        deps = [ "etc" ];
        text = ''
          d=/etc/vpn-egress-guard
          install -d -m755 "$d"
          install -m600 ${text "links"} "$d/links.json"
          install -m600 ${text "bootstrap"} "$d/bootstrap.conf"
          install -m644 ${text "profile"} "$d/profile.toml"
          install -m644 ${text "resolver"} /etc/lab-resolver
          mv -Tf /etc/lab-resolver /etc/resolv.conf
          if test -e /var/lib/lab-no-profile; then mv "$d/profile.toml" "$d/missing"; fi
          if test -e /var/lib/lab-bad-update; then printf '{}\n' > "$d/links.json"; fi
        '';
      };
      # Inert provider substitute: NO API/socket/credentials or network login.
      # The real drop-in, bootstrap preflight, slice and controller binding stay.
      systemd.services.tailscaled.serviceConfig = {
        Type = "simple";
        ExecStart = [
          ""
          "${pkgs.coreutils}/bin/sleep infinity"
        ];
        ExecStopPost = "";
      };
      systemd.services.tailscaled-set.enable = false;
      services.openssh = ssh;
      boot.kernel.sysctl."net.ipv4.conf.all.rp_filter" = 0;
    };
  mkQualification =
    { candidate, previous }:
    assert artifacts.valid candidate && artifacts.valid previous;
    assert
      candidate.review.policy == labPolicy.candidate && previous.review.policy == labPolicy.previous;
    assert candidate.review.sha256 != previous.review.sha256;
    pkgs.testers.runNixOSTest {
      name = "guard-closed-paths";
      globalTimeout = 900;
      nodeDefaults = network;
      nodes = {
        dut = protected false candidate;
        fallback = protected true previous;
        peer = { ... }: {
          services.resolved.enable = false;
          # Exercise the supported bare SYN, not ECN or TCP Fast Open.
          boot.kernel.sysctl = {
            "net.ipv4.tcp_ecn" = 0;
            "net.ipv4.tcp_fastopen" = 0;
          };
        };
        control = { ... }: {
          services.resolved.enable = false;
          services.openssh = ssh;
          systemd.slices.vpnrecovery.description = "Private SSH precheck";
          systemd.services.sshd.serviceConfig.Slice = "vpnrecovery.slice";
        };
      };
      testScript = ''
        candidate_package = "${artifacts.package candidate}"
        previous_package = "${artifacts.package previous}"
        lab_library = "${checks}"
        lab_fixture = "${../tests/fixtures/native.json}"
        candidate_tools = ${builtins.toJSON (tools candidate)}
      ''
      + builtins.readFile ./scenarios.py;
    };
in
{
  inherit mkQualification labPolicy;
  evaluation = mkQualification {
    candidate = fixture false;
    previous = fixture true;
  };
}
