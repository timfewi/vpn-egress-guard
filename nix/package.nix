{
  lib,
  rustPlatform,
  cmake,
  perl,
}:
rustPlatform.buildRustPackage {
  pname = "vpn-egress-guard";
  version = (fromTOML (builtins.readFile ../Cargo.toml)).package.version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../LICENSE
      ../src
      ../systemd
      ../tests
      ../examples
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  nativeBuildInputs = [
    cmake
    perl
  ];
  cargoBuildFlags = [ "--bins" ];
  cargoTestFlags = [ "--tests" ];
  # Match the locked aws-lc-sys source used by Cargo and Bazel. Keep the
  # Nixpkgs system library settings intact for all other dependencies.
  preBuild = ''
    unset AWS_LC_SYS_USE_SYSTEM
  '';
  postInstall = ''
    install -Dm644 LICENSE "$out/share/licenses/vpn-egress-guard/LICENSE"
  '';
  meta = {
    description = "Experimental managed VPN egress guard";
    mainProgram = "vpnctl";
    platforms = [ "x86_64-linux" ];
  };
}
