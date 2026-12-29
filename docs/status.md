# Status and privacy

Use `vpnctl status` for one reading or `vpnctl watch` for updates. Neither
renews access. Operators (root or UID 39804) can see the exit and failed
checks and run [control commands](../README.md#vpnctl-commands). Observers
(UID 39803) see only the state.

| State | Meaning |
| --- | --- |
| `ready` | The last check confirmed a temporary grant. |
| `locked` | The guard reported application traffic blocked. |
| `unknown` | Enforcement is unconfirmed. |

A failed or missing lock reply leaves closure uncertain. Follow the
[recovery procedure](installation.md#recovery) before trying another exit.

## Read-only integration

`vpnctl status --export` reads `/run/vpn-guard-status/status.json` without
opening the control socket. It prints one JSON field, such as `{"state":"ready"}`.
The observation expires within 1500 ms and a ready reading expires no later
than the grant. Missing, stale or untrusted files yield `unknown`.

On timeout, command failure or unexpected output, display `unknown` immediately.
Never use a cached reading to authorize traffic.

## Privacy

Live checks can run while applications are blocked. Each full round sends
up to eleven HTTPS requests to Mullvad and ipify, including six unique DNS
challenges. Providers can correlate addresses, names and timing. Use
[manual mode](profile.md#mode-and-selection) to prevent unattended starts.

Auto mode saves the exit choice or lock in `intent.json`. Treat pins, terminal
output, logs and backups as sensitive. Restrict access and delete copies
under local retention rules. Use synthetic data for reports.
