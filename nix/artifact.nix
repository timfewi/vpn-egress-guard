# Evaluation checks identities. A separate derivation validates the canonical
# archive and ELF linkage before these paths can enter a system generation.
{ pkgs }:
let
  inherit (pkgs) lib;
  target = "x86_64-linux";
  sources =
    builtins.listToAttrs (
      map (path: {
        name = "systemd/" + lib.removePrefix (toString ../systemd + "/") (toString path);
        value = builtins.hashFile "sha256" path;
      }) (lib.filesystem.listFilesRecursive ../systemd)
    )
    // {
      "policy/profile.example.toml" = builtins.hashFile "sha256" ../examples/profile.example.toml;
    };
  integration = lib.genAttrs [
    "artifact.nix"
    "bundle.py"
    "module.nix"
    "setup.nix"
    "tailscale.nix"
    "units.nix"
  ] (file: builtins.hashFile "sha256" (./. + "/${file}"));
  binaryNames = [
    "vpnctl"
    "vpn-egress-guard-daemon"
    "vpn-egress-guard-init"
  ];
  generated = [
    "SHA256SUMS"
    "sbom.spdx.json"
  ]
  ++ map (b: "bin/${b}") binaryNames;
  runtime = {
    glibc = pkgs.stdenv.cc.libc;
    libgcc = pkgs.stdenv.cc.cc.lib;
  };
  support = runtime // {
    inherit (pkgs)
      bashNonInteractive
      coreutils
      iproute2
      nftables
      openssh
      systemd
      tailscale
      ;
    kernel = pkgs.linuxPackages.kernel;
  };
  # Match text from an independent review record. Retain the actual context
  # via runtime below and the module's system.extraDependencies.
  helpers = builtins.mapAttrs (_: p: builtins.unsafeDiscardStringContext (toString p)) support;
  policyNames = [
    "profile"
    "links"
    "bootstrap"
    "resolver"
  ];
  keys =
    attrs: names:
    builtins.isAttrs attrs && builtins.attrNames attrs == lib.sort builtins.lessThan names;
  hex =
    size: s:
    builtins.isString s
    && builtins.match "[0-9a-f]{${toString size}}" s != null
    && builtins.match "0+" s == null;
  hashes = attrs: names: keys attrs names && lib.all (hex 64) (builtins.attrValues attrs);
  describe =
    expected: actual:
    if builtins.isAttrs actual then
      lib.concatStringsSep ", " (
        builtins.filter (name: (expected.${name} or null) != (actual.${name} or null)) (
          builtins.attrNames (expected // actual)
        )
      )
    else
      "no attribute set";
  reviewNames = [
    "revision"
    "target"
    "sha256"
    "members"
    "helpers"
    "policy"
    "integration"
  ];
  # Each entry names one part of the record that does not match. Later parts
  # are only compared once the record has every field.
  problems =
    { archive, review }:
    if archive == null then
      [ "archive is not set" ]
    else if !(builtins.pathExists archive) then
      [ "archive does not exist" ]
    else if !(keys review reviewNames) then
      [ "review needs exactly the fields ${lib.concatStringsSep ", " reviewNames}" ]
    else
      lib.optional (!(hex 40 review.revision)) "review.revision is no full commit hash"
      ++ lib.optional (review.target != target) "review.target is not ${target}"
      ++ lib.optional (
        !(hex 64 review.sha256) || builtins.hashFile "sha256" archive != review.sha256
      ) "review.sha256 differs from the archive"
      ++ lib.optional (
        !(hashes review.members (generated ++ builtins.attrNames sources))
        || lib.any (name: review.members.${name} != sources.${name}) (builtins.attrNames sources)
      ) "review.members differs from this source revision"
      ++ lib.optional (
        review.integration != integration
      ) "review.integration differs in ${describe integration review.integration}"
      ++ lib.optional (
        review.helpers != helpers
      ) "review.helpers differs in ${describe helpers review.helpers}, as after a nixpkgs update"
      ++ lib.optional (
        !(hashes review.policy policyNames)
      ) "review.policy needs one SHA-256 for each of ${lib.concatStringsSep ", " policyNames}";
  valid = input: problems input == [ ];
  package =
    args@{ archive, review }:
    if !(valid args) then
      throw "vpnEgressGuard: the release review does not match"
    else
      pkgs.runCommand "vpn-egress-guard-opt-${builtins.substring 0 12 review.sha256}"
        {
          approved = builtins.toJSON { inherit (review) target sha256 members; };
          runtime = builtins.toJSON (builtins.mapAttrs (_: toString) runtime);
          nativeBuildInputs = [
            pkgs.python3
            pkgs.stdenv.cc.bintools
          ];
          bundle = builtins.path {
            path = archive;
            name = "release.tar";
          };
        }
        ''
          python3 -IB ${./bundle.py} stage "$bundle" "$out"
        '';
in
{
  inherit
    support
    helpers
    integration
    sources
    problems
    valid
    package
    binaryNames
    ;
  # Evaluation only. Not a tar, so even an accidental realization fails.
  fixture = rec {
    archive = ../examples/profile.example.toml;
    review = {
      inherit helpers integration target;
      sha256 = builtins.hashFile "sha256" archive;
      revision = builtins.substring 0 40 review.sha256;
      members = sources // lib.genAttrs generated (n: builtins.hashString "sha256" n);
      policy = lib.genAttrs policyNames (n: builtins.hashString "sha256" n);
    };
  };
}
