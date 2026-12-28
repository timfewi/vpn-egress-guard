# Local commands and redacted health

`vpnctl [--json | --human] [--socket ABSOLUTE_PATH] COMMAND` speaks v1 on
`/run/vpn-egress-guard/control.sock` by default. An explicit local socket changes
only the CLI's destination and cannot configure the listener. It may belong to
the caller, root or the controller. Never trust a substituted socket for system
health. Success requires a positive matching reply. A failed operation or
bad frame has a nonzero exit status. Failure is not confirmation of closure.

| Command | Operator (UID 39804 or root) | Observer (39803) | Research reader |
| --- | --- | --- | --- |
| `status` | yes | yes | no |
| `details` (sent by `status`, `watch`, `list` and `select` in a terminal) | yes | no | no |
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
(four reserved for operators) and queued regular calls to 16 plus one lock. The frame is 1 to 65536 UTF-8 JSON bytes prefixed by a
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
Only an authorized operator can list current candidate names and handles or
read the active exit.
Status may check enforcement and trigger closure on uncertainty but **never**
causes renewal. Periodic verification runs independently of queries.

## Details for operators

An operator can already list and select exits, so `details` may name the
current one. The reply contains:

| Field | Meaning |
| --- | --- |
| `health` | The same two fields as `status` |
| `mode` | `auto` or `manual` from the profile |
| `selection` | `automatic`, `pinned` or null |
| `exit` | Relay label of the latest sampled exit or null |
| `round` | Age of the latest finished round and one result each for `path`, `exit`, `dns`, `ipv4` and `ipv6`: `passed`, `failed` or `unknown` |
| `reason` | Why traffic is closed: `held`, `network_changed`, `enforcement`, `incomplete` or `{"failed":CHECK}`. Always null when ready |
| `retry_seconds` | Time until the next automatic attempt or null |

The request only reads what the controller already recorded. Unlike `status` it
does not check enforcement, so its phase can be as old as the last regular audit.
No decision uses these fields. They are neither evidence nor a grant.

A round stops at its first failure to close without delay. The remaining
results stay `unknown`, and a failed name lookup counts as a DNS failure.
`held` means that nothing opens before `select` or `verify`: after a lock, after
a manual start or because the saved choice is unreadable. Selecting another
exit clears all earlier results.

## Output formats

| Output | Default | Format |
| --- | --- | --- |
| Readable view | In a terminal, or with `--human` | For people. Wording and layout can change |
| Plain | Redirected output | One word for `status`, `ok` after a change, `HANDLE NAME` lines for `list` |
| `--json` | Never | The reply of the requested command |

`watch` and the search of `select` need a terminal. They restore it on `q`,
Escape, Ctrl-C and termination. `watch` shows `UNKNOWN` when the controller does
not answer within two seconds, instead of keeping the last state. The search
sends the chosen name like `select NAME`. `list TEXT` filters on the client. If
any name starts with the text, only those names match. Otherwise it finds
names that contain it. Colors need a terminal and stay off with `NO_COLOR` or
`TERM=dumb`.

## State and recovery

Every startup invalidates the export, authenticates a fresh worker session and
requires a verified close before dispatch. The profile's
[mode](profile.md#automatic-and-manual-mode) decides what happens next:

| Event | Auto (default) | Manual |
| --- | --- | --- |
| Start or restart | Repeat the operator's last selection if the profile permits it, otherwise use the profile's choice | Discard any saved choice and wait |
| Link, rule or default route changed | Close, then check again after 500 ms | Close and wait |
| Check failed, worker session lost | Close, then retry every three seconds | Close and wait |
| Three failed checks in a row | Move an automatic selection to the next eligible exit. Never replace a pin | Wait |
| `lock` | Stay locked, also after a restart, until `select` or `verify` | Stay locked until `select` or `verify` |

Repeating a choice restores **no** grant. Each attempt needs a confirmed closure
and complete fresh evidence. `verify` with no active selection repeats the
current choice. After a lock or in manual mode it uses the administrator's
profile choice. An auto profile permits operator selection of
an eligible pin. A pinned profile cannot be overridden. Changing a selection
requires closure before preference changes and complete fresh verification.

Only a versioned auto, pinned or locked choice lives in
`/var/lib/vpn-egress-guard/intent.json` (0600 inside a 0700 directory). Never save
grants, tickets, evidence or handles. In auto mode a missing file means that
nobody chose yet and an unreadable or unsafe one keeps the controller locked.
`lock` cancels outstanding reads, closes the grant and records the lock (auto) or
removes the choice (manual). A failed write, unlink or directory sync cannot
produce a successful lock and is reported as `selection_removal_failed`. Inspect
storage before restarting. If removal still fails on a manual restart, dispatch
cannot start. A crash before receiving the lock reply is neither proof of
closure nor of a recorded lock. Recheck from the console. After a successful
lock, an earlier accepted connection, queued selection or late check cannot
reopen the gate. Use a new connection and explicitly select or verify again. Missing, stale or invalid policy is a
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

## Lock admission and loss

The priority barrier begins when the authenticated request is admitted, not
when a remote human starts a CLI. It invalidates older and partially read
accepted connections, rejects new requests during closure and drains old work.
Observers cannot fill the operator reserve. Handler exhaustion, unaccepted
kernel backlog and scheduling starvation are not delivery guarantees. Treat
unavailable, partial and lost replies as unknown. Do not retry an open command
automatically. A public socket hangup invalidates the permit, even with a live
PID. A failed success delivery or mutation timeout retires the controller
session. A successful socket write cannot prove that the human saw the reply.
A lost worker receipt poisons that stream. Neither the file nor the client's
last known health certifies subsequent kernel state.
