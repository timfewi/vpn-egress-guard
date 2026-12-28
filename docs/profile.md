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
| `mode` | optional, `"auto"` (default) or `"manual"` |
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

## Automatic and manual mode

`mode` decides whether the controller acts without a command. It is separate
from `selection`, which decides the exit. Neither weakens a check.

* **`auto`** selects and verifies after every start, repeats an operator's last
  selection, checks again right after a network change and retries failures.
  After three failed checks in a row an automatic selection moves to the next
  eligible exit in name order. This also happens on a network without Internet
  access. `vpnctl select auto` returns to Tailscale's suggestion. A pin never
  moves. `vpnctl lock` holds until the next `select` or `verify`.
* **`manual`** discards the saved choice at startup and waits for `vpnctl select`
  or `vpnctl verify` after every start, change and failure. Choose it if
  unattended contact with the [verification services](privacy.md) is unwanted.

## Experimental DHCP wiring

Choose the profile by network configuration. The default uses static addressing.
For a single interface managed by NetworkManager with IPv4 DHCP, append
this optional table to a **disabled** profile. The values below are examples.

```toml
[dhcp]
interface = "net0"
router = "192.168.42.1"
user = 1000
```

The independent links credential must include the same object under
`dhcp`. Use a 1–15 byte interface name starting with an ASCII letter
and containing only ASCII letters, digits, hyphens or underscores. The names
`lo`, `uplink0` and `tailscale0` are reserved. Use a private IPv4 address
with a host octet from 1 through 254
and a local user ID from 1000 through 59999 outside 39801–39804. This ID
only permits router web traffic. It confers no control socket access.
The worker checks the profile against its credential before granting access.
The original recovery fields remain required in the links schema but create
no SSH exceptions in DHCP mode. `transport` must be an empty list. A roaming
device meets exits, relays and peers that no fixed list can name, so the
[DHCP rules](network-policy.md#dhcp-additions) bind the tunnel service's port instead. Keep real inputs outside the repository.
See [installation and limits](installation.md#experimental-dhcp-evaluation).
