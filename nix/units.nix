# Consume the same simple single-value unit files as the unsigned bundle.
# Reject duplicate, multiline and unsupported directives rather than silently
# providing different systemd policies in the two installation formats.
{ lib, package }:
let
  parse =
    source:
    let
      step =
        acc: line:
        let
          header = builtins.match "[[]([A-Za-z]+)[]]" line;
          entry = builtins.match "^([A-Za-z]+)=(.*)$" line;
          section = acc.section;
          key = builtins.elemAt entry 0;
        in
        if line == "" then
          acc
        else if header != null then
          acc // { section = builtins.head header; }
        else
          assert entry != null && section != "";
          assert !(builtins.hasAttr key (acc.data.${section} or { }));
          acc // { data = lib.recursiveUpdate acc.data { ${section}.${key} = builtins.elemAt entry 1; }; };
    in
    (builtins.foldl' step {
      section = "";
      data = { };
    } (lib.splitString "\n" (builtins.readFile source))).data;
  words = s: if s == "" then [ ] else lib.splitString " " s;
  unit =
    data:
    let
      u = data.Unit;
    in
    {
      after = words (u.After or "");
      before = words (u.Before or "");
      requires = words (u.Requires or "");
      wants = words (u.Wants or "");
      bindsTo = words (u.BindsTo or "");
      conflicts = words (u.Conflicts or "");
      wantedBy = words (data.Install.WantedBy or "");
      unitConfig = builtins.removeAttrs u [
        "Description"
        "After"
        "Before"
        "Requires"
        "Wants"
        "BindsTo"
        "Conflicts"
      ];
    }
    // lib.optionalAttrs (u ? Description) { description = u.Description; };
  service =
    source:
    let
      data = parse source;
    in
    unit data
    // {
      serviceConfig = lib.mapAttrs (
        name: value:
        if
          builtins.elem name [
            "ExecStart"
            "ExecStop"
          ]
        then
          assert lib.hasPrefix "/run/current-system/sw/bin/" value;
          "${package}/bin/" + lib.removePrefix "/run/current-system/sw/bin/" value
        else
          value
      ) (data.Service or { });
    };
  socket =
    source:
    let
      data = parse source;
    in
    unit data // { socketConfig = data.Socket; };
  slice =
    source:
    let
      data = parse source;
    in
    unit data // { sliceConfig = data.Slice; };
in
{
  services = {
    vpn-egress-guard-base = service ../systemd/vpn-egress-guard-base.service;
    vpn-egress-guard-init = service ../systemd/vpn-egress-guard-init.service;
    vpn-egress-guard-worker = service ../systemd/vpn-egress-guard-worker.service;
    vpn-egress-guard = service ../systemd/vpn-egress-guard.service;
    systemd-networkd = service ../systemd/systemd-networkd.service.d/egress.conf;
    tailscaled = service ../systemd/tailscaled.service.d/egress.conf;
    sshd = service ../systemd/sshd.service.d/egress.conf;
  };
  sockets.vpn-egress-guard = socket ../systemd/vpn-egress-guard.socket;
  slices = {
    vpntransport = slice ../systemd/vpntransport.slice;
    vpnrecovery = slice ../systemd/vpnrecovery.slice;
  };
}
