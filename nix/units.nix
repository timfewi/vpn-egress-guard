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
    vpn-controller-base = service ../systemd/vpn-controller-base.service;
    vpn-controller-guard = service ../systemd/vpn-controller-guard.service;
    vpn-controller-worker = service ../systemd/vpn-controller-worker.service;
    vpn-controller = service ../systemd/vpn-controller.service;
    systemd-networkd = service ../systemd/systemd-networkd.service.d/egress.conf;
    tailscaled = service ../systemd/tailscaled.service.d/egress.conf;
    sshd = service ../systemd/sshd.service.d/egress.conf;
  };
  sockets.vpn-controller = socket ../systemd/vpn-controller.socket;
  slices = {
    vpntransport = slice ../systemd/vpntransport.slice;
    vpnrecovery = slice ../systemd/vpnrecovery.slice;
  };
}
