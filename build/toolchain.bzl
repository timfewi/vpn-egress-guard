"""Expose the pinned Nix Rust distribution to both Bzlmod and rustc actions."""

def _nix_tools(ctx):
    rust = ctx.getenv("GUARD_RUST")
    cargo = ctx.getenv("GUARD_CARGO")
    native = ctx.getenv("GUARD_NATIVE_PATH")
    python = ctx.getenv("GUARD_PYTHON")
    inventory = ctx.getenv("GUARD_NATIVE_INVENTORY")
    if not rust or not cargo or not native or not python or not inventory:
        fail("Enter the pinned nix develop shell before using Bazel")
    for tool in ["rustc", "rustdoc"]:
        ctx.symlink(rust + "/bin/" + tool, "bin/" + tool)
    ctx.symlink(rust + "/lib", "lib")
    ctx.symlink(cargo + "/bin/cargo", "bin/cargo")
    ctx.symlink(python, "bin/python3")

    # The Cargo binary version can differ from its Rust distribution version.
    # Ask only the executable from the pinned input, never a tool on PATH.
    version = ctx.execute([cargo + "/bin/cargo", "--version"])
    fields = version.stdout.strip().split(" ")
    if version.return_code or len(fields) < 2 or fields[0] != "cargo":
        fail("Unable to identify the pinned Cargo component")
    packages = json.decode(inventory)
    packages["BUILD_DEPENDENCY_OF"]["cargo"] = fields[1]
    ctx.file("native.json", json.encode(packages), executable = False)
    ctx.template("BUILD.bazel", ctx.attr.build_file, {"{native_path}": native})

nix_tools = repository_rule(
    implementation = _nix_tools,
    attrs = {"build_file": attr.label(mandatory = True)},
)
