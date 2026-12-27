"""One opt-only archive from declared files, not a crawl of an output tree."""

def _bundle(ctx):
    out = ctx.actions.declare_file("release.tar")
    args = ctx.actions.args()
    args.add_all(["-IB", ctx.file.script, ctx.var["COMPILATION_MODE"], out])
    args.add_all([ctx.file.manifest, ctx.file.lock, ctx.file.crates, ctx.file.flake, ctx.file.native, ctx.file.example])
    args.add_all(ctx.files.programs)
    args.add_all(ctx.files.units)
    ctx.actions.run(
        mnemonic = "UnsignedBundle",
        executable = ctx.file.python,
        arguments = [args],
        inputs = [
            ctx.file.script,
            ctx.file.manifest,
            ctx.file.lock,
            ctx.file.crates,
            ctx.file.flake,
            ctx.file.native,
            ctx.file.example,
        ] + ctx.files.programs + ctx.files.units,
        outputs = [out],
    )
    return [DefaultInfo(files = depset([out]))]

release_archive = rule(
    implementation = _bundle,
    attrs = {
        "programs": attr.label_list(mandatory = True),
        "units": attr.label_list(allow_files = True, mandatory = True),
        "example": attr.label(allow_single_file = True, mandatory = True),
        "manifest": attr.label(allow_single_file = True, mandatory = True),
        "lock": attr.label(allow_single_file = True, mandatory = True),
        "crates": attr.label(allow_single_file = True, mandatory = True),
        "flake": attr.label(allow_single_file = True, mandatory = True),
        "native": attr.label(allow_single_file = True, default = "@guard_rust//:native.json"),
        "python": attr.label(allow_single_file = True, cfg = "exec", default = "@guard_rust//:bin/python3"),
        "script": attr.label(allow_single_file = True, default = "//build:release.py"),
    },
)
