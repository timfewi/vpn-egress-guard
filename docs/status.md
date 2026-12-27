# Local commands and redacted health

`vpnctl [--json | --human] [--socket ABSOLUTE_PATH] COMMAND` speaks v1 on
`/run/vpn-controller/control.sock` by default. An explicit local socket changes
only the CLI's destination and cannot configure the listener. It may belong to
the caller, root or the controller. Never trust a substituted socket for system
health. Success requires a positive matching reply. A failed operation or
bad frame has a nonzero exit status. Failure is not confirmation of closure.

| Command | Operator (UID 39804 or root) | Observer (39803) | Research reader |
| --- | --- | --- | --- |
| `status` | yes | yes | no |
| `list` | yes | no | no |
| `select auto`, `select HANDLE`, `select NAME` | yes | no | no |
| `verify`, `lock` | yes | no | no |
| `status --export` (file only) | yes | yes | yes |
| Direct, LAN, router or portal exception | no | no | no |

Reserve these local identities. The Unix socket mode is a separate admission
barrier, **not** the decision. Require kernel peer credentials and a live
SO_PEERPIDFD. Bind authorization to one command and lifetime. No Polkit
fallback, numeric PID lookup, inherited role token or request field can
change the role. Do not share descriptors or accounts between trust domains.
The inherited listener must be the one expected systemd Unix socket. A
connection carries one request and response. Limit concurrent handlers to 32
and queued calls to 16. The frame is 1 to 65536 UTF-8 JSON bytes prefixed by a
four-byte big-endian size. Bound request and reply I/O to one second each,
controller dispatch to 14 seconds and the entire CLI exchange to 17 seconds.

```json
{"version":1,"command":{"command":"select","node":{"mode":"pinned","candidate":7}}}
```

Handles come from the current `list`, not a saved profile. A named lookup uses
`{"mode":"named","name":"lake-9"}` and automatic mode uses `{"mode":"auto"}`.
A lock request is `{"version":1,"command":{"command":"lock"}}`. Success is
`{"result":"ok"}`. An `error` has a bounded code, for example `unauthorized`.
Control `health` now contains only `phase` and `lease_remaining_seconds`.
No peer, address, raw evidence, generation or active exit appears in health.
Only an authorized operator can list current candidate names and handles.
Status may check enforcement and trigger closure on uncertainty but **never**
causes renewal. Periodic verification runs independently of queries.

## State and recovery

The daemon starts with a new worker session and a verified close. First boot
without saved intent stays locked. `verify` with no active selection uses the
administrator's profile choice. An auto profile permits operator selection of
an eligible pin. A pinned profile cannot be overridden. Changing a selection
requires closure before preference changes and complete fresh verification.
`lock` cancels outstanding reads, closes the grant and clears the saved choice.
A failed removal is reported separately. Inspect storage before restarting.
Only versioned auto or pinned intent lives in `/var/lib/vpn-controller/intent.json`
(0600 inside a 0700 directory). Never save grants, tickets, evidence or handles.
After restart, validate the restored hint against current policy and the live
catalog and check again while closed. Missing, stale or invalid policy is a
failure. Reload through a guarded restart. Shutdown and route-event loss
cancel probes. An unexpected wake invalidates the process session. Suspend
requires separately guaranteed pre-sleep closure and is otherwise unsupported.

The read-only research view is `/run/vpn-guard-status/status.json`, atomically
replaced in a dedicated directory. It contains only format version, a
purpose-specific boot freshness tag, elapsed issue and expiry times and state.
The tag is not authentication. Readers check owner, permissions, regular file,
canonical form, boot match and elapsed expiry. `vpnctl status --export` reads
no socket and prints only `{"state":"ready"}`, `locked` or `unknown` in that
shape. No raw boot ID or provider identifier is exported. A publication lasts
at most 1500 ms and never beyond the acknowledged grant when ready. A query
cannot change this bound. A dead daemon's last observation may remain visible
for that interval. Treat absent, untrusted, foreign-boot, stale, future or
intermediate state as unknown. Do not use any health response as authority.
