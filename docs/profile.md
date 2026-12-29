# Profile v1

Validate the [disabled example](../examples/profile.example.toml) with
`just vpnctl profile validate --offline examples/profile.example.toml`.
Use UTF-8 TOML up to 16 KiB. Unknown and duplicate keys fail validation.

| Key | Required value |
| --- | --- |
| `schema_version` | integer `1` |
| `enabled` | boolean, `false` in the shipped example |
| `provider` | `"tailscale-mullvad"` |
| `policy` | `"strict"` |
| `mode` | optional, `"auto"` (default) or `"manual"` |
| `selection` | `"auto"` or `"pinned"` |
| `exit_id` | required only for pinned selection. 1 to 64 ASCII characters starting with a letter or digit, then letters, digits, `_` or `-` |

Use the stable exit ID for a pin. Names, addresses and temporary list handles
cannot substitute for it. Keep credentials and live profiles outside Git.

## Mode and selection

`mode` controls when checks start. In `auto`, the controller resumes the last
choice on startup and retries after changes or failures. In `manual`, it waits
for `vpnctl select` or `vpnctl verify` in each of those cases.

`selection` controls which exit to use. Automatic selection moves to the next
eligible exit after three consecutive failures. A pin stays fixed.
`vpnctl lock` holds in either mode until the next select or verify command.

## DHCP

Static addressing is the default. For experimental NetworkManager evaluation,
add this table to a disabled profile and match it in the links credential.

```toml
[dhcp]
interface = "net0"
router = "192.168.42.1"
user = 1000
```

Use a private IPv4 gateway and a local UID from 1000 to 59999 excluding
39801–39804. This UID gets router web access only. Keep the recovery fields
in the credential and set `transport` to an empty list. DHCP requires a local
console and OpenSSH disabled. See [host evaluation](installation.md).
