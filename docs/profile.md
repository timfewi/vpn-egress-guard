# Profile v1

`vpnctl profile validate --offline examples/profile.example.toml` prints
`valid` for the disabled example. It reads only the named regular file, without
activating policy, contacting a service, searching a home directory or treating
validation as proof of ownership. Use bounded UTF-8 TOML (16 KiB maximum).

| Key | Required value |
| --- | --- |
| `schema_version` | integer `1` |
| `enabled` | boolean, `false` in the shipped example |
| `provider` | `"tailscale-mullvad"` |
| `policy` | `"strict"` |
| `selection` | `"auto"` or `"pinned"` |
| `exit_id` | only and always for pinned selection. 1 to 64 ASCII characters starting with a letter or digit, then letters, digits, `_` or `-` |

A stable ID is not a DNS label, address or list handle. It must still match a
fresh eligible exit before use. Unknown and duplicate fields, type conversions,
imports, endpoints, credentials, hooks, Direct and LAN keys are invalid. Errors
are nonzero with static categories (unavailable, unsafe, oversized, changed,
encoding, schema, version, policy or selection), never input or parser dumps.

At runtime the early guard must confirm default drop **before** opening
`/etc/vpn-egress-guard/profile.toml`. Require root-owned directories and a
single-link non-executable regular file, none writable by group or others.
Use a root-written 0644 file with no secrets or 0640 with read-only service
group access. No symlinks, including store links. The loader walks from `/`
with descriptor-relative no-follow opens, bounds reads, checks file metadata
and repeats the walk to detect inode, content and directory replacement. The
controller and worker must independently compare the active stamp and recheck
at grant time. This does not protect against a malicious administrator.

While the service is enabled a missing, invalid, disabled or unsafe file is a
failure, **not** a request to remove the filter. Replace while closed and restart
through guarded ordering. Never reuse the previous profile's evidence. Keep
the module disabled until host qualification and independent recovery exist.
