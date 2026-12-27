"""Expose the pinned Nix Rust distribution to both Bzlmod and rustc actions."""

def _nix_tools(ctx):
    rust = ctx.getenv("GUARD_RUST")
    cargo = ctx.getenv("GUARD_CARGO")
    native = ctx.getenv("GUARD_NATIVE_PATH")
    if not rust or not cargo or not native:
        fail("Enter the pinned nix develop shell before using Bazel")
    for tool in ["rustc", "rustdoc"]:
        ctx.symlink(rust + "/bin/" + tool, "bin/" + tool)
    ctx.symlink(rust + "/lib", "lib")
    ctx.symlink(cargo + "/bin/cargo", "bin/cargo")
    ctx.template("BUILD.bazel", ctx.attr.build_file, {"{native_path}": native})

nix_tools = repository_rule(
    implementation = _nix_tools,
    attrs = {"build_file": attr.label(mandatory = True)},
)
