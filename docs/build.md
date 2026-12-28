# Build inputs and test resolution

Run commands from the repository root in `nix develop --no-update-lock-file`.
First use prepares public inputs and needs network access. The shell builds
Bazel 8.7.0 from the Nixpkgs release source with the numeric release label at
compile time, not the distribution's extra non-Git suffix. This initial
bootstrap is substantial. Verify `bazel --version` against `.bazelversion`.
No wrapper replaces the version response. Use Git-tracked inputs only.

```sh
bazel build --lockfile_mode=error //:vpnctl //:vpn-egress-guard-daemon //:vpn-egress-guard-init
bazel query --lockfile_mode=error 'tests(//:fast_tests)'
bazel test --lockfile_mode=error --nocache_test_results //:fast_tests
cargo build --locked --bins
cargo test --locked --all-targets
```

Rustc and its standard library come from the same Nix sysroot for both builds.
`build/toolchain.bzl` exposes those files to `rules_rust` and the Bzlmod host
tools. Do not select an unpinned compiler with rustup. The shell supplies the
Nix GCC wrapper with libc headers, binutils (assembler and linker), CMake,
Ninja, GNU Make, Perl, pkg-config and Python. Bazel selects the compiler via
`CC` and `CXX`, and Rust build scripts use a separate Nix-only search path.
Use the upstream pinned static Linux generator so that Crate Universe needs
no host FHS loader. The checkouts' `target/` and `bazel-*` paths are disposable
outputs. Keep caches private. Do not add a remote executor or credentials.

## TLS parity

Inspect both feature sets when changing any native or TLS dependency:

```sh
cargo tree --locked -e normal -f '{p} {f}'
cargo tree --locked -e normal,dev -f '{p} {f}'
```

* Cargo normal: reqwest 0.13.5 with `rustls-no-provider`, Rustls 0.23.49 with
  `std`, `tls12` and `aws_lc_rs`, AWS-LC 1.20.0 / sys 0.48.0. No Ring.
* Cargo tests add Ring 0.17.14 via rcgen and tokio-rustls, enabling the Rustls
  Ring feature. Crate Universe resolves **one** graph including these features
  for Bazel. Thus both providers can be compiled even for a normal Bazel build.
  This is a deliberate feature difference, not a choice left to the linker.
  Both native build scripts compile their pinned C and assembly inputs.
* Always construct the client with AWS-LC and bundled WebPKI roots. Never
  install a global implicit provider. The in-memory TLS tests use Ring-backed
  rcgen and explicitly choose AWS-LC on both endpoints. They check a successful
  handshake, wrong DNS name and rejection of the synthetic issuer by production
  roots without opening a network connection.

Integration tests launch the Cargo-built programs via `CARGO_BIN_EXE_*` or
Bazel's declared `data` in the test runfiles root. No PATH search, fallback to
installed binaries or live service is needed. A version or failure test must
exercise each separate file, not just the shared parser.

## Updating

Review changes to exact dependency versions in `Cargo.toml`, regenerate the
Cargo lock, inspect normal and dev trees, then run `CARGO_BAZEL_REPIN=1 bazel
build //:vpnctl` and a normal `bazel test //:fast_tests` to repin the generated
`Cargo.Bazel.lock` and `MODULE.bazel.lock`. Review URLs, hashes, platform,
licenses, native sources and tool pins, then rerun locked builds and tests. Do
not use repinning in CI. A package version change also updates the `VERSION`
constant in `BUILD.bazel`, the module version in `MODULE.bazel` and the
qualification schema. Keep both runners' observable behavior aligned.
