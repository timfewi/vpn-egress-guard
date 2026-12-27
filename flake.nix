{
  description = "Offline development and checks for VPN Egress Guard";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/1e69be93f90631933f1b6cb823bc985c152d2575";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib stdenv;
      # Nixpkgs adds a non-Git suffix when bootstrapping from the release
      # tarball. Build that same pinned source with the upstream release label.
      bazel = pkgs.bazel_8.overrideAttrs (old: {
        buildPhase = builtins.replaceStrings
          [ ''export EMBED_LABEL="${old.version}- (@non-git)"'' ]
          [ ''export EMBED_LABEL="${old.version}"'' ] old.buildPhase;
      });
      native = with pkgs; [
        stdenv.cc stdenv.cc.bintools bash coreutils diffutils gawk gnugrep
        gnused findutils gnumake perl cmake ninja pkg-config python3 gzip gnutar
        unzip patch which file
      ];
    in {
      packages.${system}.default = pkgs.callPackage ./nix/package.nix {};
      nixosModules.default = import ./nix/module.nix;
      nixosModules.vpnController = self.nixosModules.default;
      checks.${system} = import ./nix/checks.nix {
        inherit nixpkgs system pkgs;
        module = self.nixosModules.default;
        package = self.packages.${system}.default;
      };
      devShells.${system}.default = pkgs.mkShell {
        packages = [ bazel ] ++ native ++ (with pkgs; [
          git cacert buildifier cargo rustc clippy rustfmt time
        ]);
        BAZEL_SH = "${pkgs.bash}/bin/bash";
        GUARD_NATIVE_PATH = lib.makeBinPath native;
        GUARD_RUST = "${pkgs.rustc.unwrapped}";
        GUARD_CARGO = "${pkgs.cargo}";
        # Static upstream Crate Universe generator for Linux without an FHS loader.
        CARGO_BAZEL_GENERATOR_URL = "https://github.com/bazelbuild/rules_rust/releases/download/0.67.0/cargo-bazel-x86_64-unknown-linux-musl";
        CARGO_BAZEL_GENERATOR_SHA256 = "10ce0abf68766b184cfa36b736022b31dbb5bd653d1154942fb02ab96ca77b97";
        shellHook = ''
          export CC="${stdenv.cc}/bin/cc" CXX="${stdenv.cc}/bin/c++"
          export XDG_CACHE_HOME="$PWD/target/tool-cache"
        '';
      };
    };
}
