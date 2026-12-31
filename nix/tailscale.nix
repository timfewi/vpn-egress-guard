# The same release policy as src/provider/catalog.rs, evaluated before a build.
# Both read one minimum and pass the same cases in tests/fixtures.
{ lib }:
let
  stable =
    version:
    let
      number = "(0|[1-9][0-9]{0,8})";
      parts = builtins.match "${number}[.]${number}[.]${number}" version;
      release = map lib.toInt parts;
    in
    if parts != null && lib.mod (builtins.elemAt release 1) 2 == 0 then release else null;
  minimum = lib.fileContents ../src/provider/minimum-tailscale-release;
in
{
  inherit minimum;
  supported =
    version:
    stable version != null
    && lib.versions.major version == lib.versions.major minimum
    && lib.versionAtLeast version minimum;
}
