# 0001: Cargo owns dependencies, Bazel owns the release graph

**Decision.** Target x86_64 Linux first. Pin one public Nix development shell
including Rust, the native compiler and linker, assembly and build tools,
Python, linters and an exact Bazel. Track the flake lock, numeric Bazel pin,
Bzlmod lock, Cargo manifest and Cargo lock together. Use `rules_rust` and
Crate Universe `crate.from_cargo` for real Bazel library, program and test
targets. Do not wrap a Cargo build in a Bazel action. Keep tests and the
inert example out of the optimized unsigned bundle.

Cargo alone is simpler and idiomatic for individual contributors. It remains
the reference build, but does not by itself describe the independently tested
programs, native inputs, policy, service files and deterministic inventory as
one release target. Bazel gives explicit edges and selective tests at the cost
of a second resolver view, native build-script integration and cache overhead.
Nix pins the environment and evaluates disabled host integration. It is not a
substitute for either build or evidence of an independently rebuilt package.

**Review rule.** Compare normal and development TLS features, especially
reqwest, Rustls, AWS-LC and Ring. Choose the provider explicitly, account for
C and assembly, and test certificate rejection as well as success without
live endpoints. Run the same Rust regressions against explicitly resolved
outputs, never an ambient installed binary. Compare observable behavior,
not binary equality across tools. Require exact bytes between optimized
Bazel outputs and archive members. Reject lock drift, empty test suites,
private build inputs and credentials. Clean rebuild comparison and host
qualification remain separate release gates.
