# Profile v1

The [NixOS setup](installation.md#set-up-a-networkmanager-device) writes this
file for you. Edit it by hand only for a reviewed release.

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
39801–39804. This UID gets router web access only. DHCP requires a local
console and OpenSSH disabled.

## Wiring files

A [reviewed release](installation.md#reviewed-release) reads four files. They
must be regular files owned by root that no one else can write. In
`environment.etc` this takes `mode = "0644"`.

| File | Content |
| --- | --- |
| `/etc/vpn-egress-guard/profile.toml` | The profile above with `enabled = true` |
| `/etc/vpn-egress-guard/links.json` | The addresses for the packet filter, see below |
| `/etc/vpn-egress-guard/bootstrap.conf` | `nameserver` lines that Tailscale uses before the tunnel is up |
| `/etc/resolv.conf` | Exactly `nameserver 100.100.100.100` |

All fields of `links.json` except `dhcp` are required. Unknown fields fail.

| Field | Value |
| --- | --- |
| `dhcp` | The same `interface`, `router` and `user` as in the profile, omitted for the static profile |
| `recovery4`, `recovery6` | Tailnet addresses of the device that may use SSH recovery. The DHCP profile ignores them but needs valid addresses. |
| `bootstrap4`, `bootstrap6` | Public addresses of the bootstrap name servers |
| `transport` | Up to 64 public addresses for the tunnel in the static profile, `[]` with DHCP |

```json
{
  "dhcp": { "interface": "net0", "router": "192.168.42.1", "user": 1000 },
  "recovery4": "100.64.0.1",
  "recovery6": "fd7a:115c:a1e0::1",
  "bootstrap4": "9.9.9.9",
  "bootstrap6": "2620:fe::fe",
  "transport": []
}
```
