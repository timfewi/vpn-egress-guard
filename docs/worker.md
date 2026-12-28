# Network writer

`vpn-egress-guard-init initialize` takes an exclusive root-created writer lock,
atomically replaces only `inet vpn_guard` with unconditional output and forward
drop, then reads it back. Only then does it read the fixed service-manager
credential `links` and install the closed exception inventory. No profile is
needed. `close` replaces the table with total drop. No argument opens it.
The network must remain down on failure. Keep the two reserved service slices
alive before installation and through closure. Lock ownership spans the whole
worker lifetime. A manual guard invocation while the worker owns the lock is
an error, **not** a confirmed close. Request `lock` through the controller or
isolate the machine and fence the worker first.

## Private boundary

`vpn-egress-guard-daemon --network-worker` runs as a separate dedicated UID (39802)
with only CAP_NET_ADMIN. Its sole Unix socket is in its own non-client-writable
runtime directory. One connected controller UID (39801) at a time. Both peers
require kernel credentials and process-lifetime pidfds. A versioned, bounded
JSON protocol accepts only close, prepare, submit and inspect. No client-supplied
command, arbitrary path, URL, evidence report, clock, rules or duration override.
A request can only **reduce** the computed remaining time. Do not share either
service UID. The worker has no public control listener or HTTP duties.

1. On connect, install and read back a closed table, then return a new random
   session at generation zero. Require a larger generation on each subsequent
   close and a strictly newer attempt on prepare. A single mutable writer
   owns all operations. Supersession invalidates earlier work.
2. Before probing, bind the ticket, policy stamp, interface index, address
   pair, resolver and a worker-local event stamp to an independently sampled
   path. Inspect the base and any existing grant. Repeat checks at submit.
   Load the enabled root file independently. The controller, not the worker,
   is trusted for authenticated provider semantics. Never accept a raw peer
   report at the privileged boundary.
3. Use CLOCK_BOOTTIME from the oldest observation. Reserve 2000 ms for writing
   and confirmation. The controller additionally withholds 500 ms for transit
   and resampling, then rounds **down** to whole seconds. The worker recomputes
   remaining time including queueing, rejecting zero, overflow or excess. A
   sample synthetic transaction for index 7 with 4 seconds left:

   ```text
   flush set inet vpn_guard lease
   add element inet vpn_guard lease { 7 timeout 4s }
   ```

   This is one batch, never separate commands. Only leased rules reference
   this set, always alongside the tunnel name. All changes use a fixed `nft`
   executable, no shell, a cleared environment, bounded output and a 150 ms
   command deadline. Timeout kills and reaps before reconciliation. Only the
   owner may touch the table. Reject incompatible concurrent firewall managers.
4. Verify readback shape, priority, chains, drop policies, rule order and lease
   references. Compare the entire kernel image captured just after installation,
   including static metadata, set schemas, labels and handles. Separately
   validate the [time-varying listener observations](network-policy.md#listener-evidence-not-an-inbound-permission)
   in each view and discard their keys. Churn, exhaustion and the appearance
   of new keys after reset never signal permission. For the lease require exactly the expected
   index, timeout and a safe positive remaining lifetime. The kernel key
   remains numeric even when the element is printed as `tailscale0`. Before
   installation (or an active inspection), query that fixed name on the local
   socket descriptor using SIOCGIFINDEX and confirm the reverse SIOCGIFNAME.
   Compare to the prepared path and its non-nil worker event stamp. Repeat
   both directions after JSON, numeric text, JSON. Fail on any lost event,
   changed stamp, device or name. Do not retry on a new device. An unresolved
   decimal string is not an index witness. This assumes timely notification,
   a single namespace and exclusive table ownership. An undelivered change
   and restoration between samples can evade detection.

   Check both the earliest safe status expiry and latest possible kernel
   expiry against the original bound. The seconds and milliseconds encodings
   must be unambiguous. With rounding margin R, residual L and timestamps
   S (submit), O (observed), report at most S + L - R. O + L + R must cover
   S + requested TTL without exceeding the oldest start + 10000. Intersect
   subsequent expiry intervals with this feasible range. Reject an increased
   residual or changed timeout or units. A passive check never moves the
   original status end. Require a qualified timer resolution and scheduling
   bound.
5. A missing table, lost event, failed acknowledgement, wrong token, replay,
   overdue write, changed base or peer death invalidates the session. Alarm
   without identifiers. Retry physical closure, never reuse the authority of a
   failed connection. The controller hangs up, connects again and continues with
   a new session at generation zero, which exists only after a confirmed close.
   If that fails, it exits and systemd restarts it. Recheck while idle. Stop the controller before the worker,
   then close with the guard after writer exit. No competing close can race an
   unreaped open. On worker loss the controller must return unknown. Only a
   still-intact base and kernel timer can bound residual access after both die.

A successful recorder run proves no kernel behavior. Qualify numeric index and
expiry encoding, cgroups, lost netlink events, process death during apply,
clock rounding, actual packets and service ordering on each supported kernel.
A missing base has **no timeout safety guarantee**. The emergency remedy is
isolation and confirmed reinstallation, not removal of the filter.

## Scheduling and time bounds

The controller's one scheduler polls a reserved lock slot before topology
changes, probe completions, audits or ordinary calls. A lock wakes and drops
read-only catalog and snapshot work. A spawned verification is aborted by the
owner. Its result has no effect after supersession. The worker checks messages
before its idle 500 ms audit and coalesced events. Each non-close request also
audits the current grant and event stamp. No tick or event cancels a started
write. Both processes compare elapsed and awake time from a common session
origin. Regression or divergence greater than 100 ms retires that session.
This is fault detection, not a way to make suspend safe. Inhibit sleep.

| Operation | Requested bound or action (ms) |
| --- | --- |
| LocalAPI GET or PATCH | 750 each. Only PATCH is non-interruptible by lock. A timeout does not prove that the provider rejected it. Remain closed and re-read on fresh explicit selection. |
| Route helper / nft command | 450 / 150 each, plus 150 for kill and reap on failure. Three sequential nft reads cost up to 450, a write with all three up to 600 before cleanup. No successful receipt on timeout. |
| Private frame / complete client exchange | 300 per send and initial worker request read, 2800 for a client round trip including queue and reply. A timeout abandons the stream, not the writer. |
| Lock after admission | At most one outstanding exchange (2800) or PATCH (750), then one close exchange (2800). The 5600 budget doubles if the worker ended its session and both need a new connection (2800 each). It excludes local scheduling, CPU and durable file operations. Never promise confirmed closure after a timeout. |
| Verification | Target 3000 between starts, never overlap checks. Wake for inspection 20 ms before that target or at the earlier 500 ms idle audit. A slow check, audit or dispatch can still delay the next start. No status request starts one. |
| TTL / write | Absolute maximum oldest start + 10000. Recompute just before submission, reserving 2000. Confirm strictly before 2000 elapses, respecting `network-policy.md` rounding bounds. |

### From request to helpers

The private client in `controller/worker_client.rs` sends one typed request.
`enforcement/service.rs` serializes it through `Writer::handle`. Only its Linux
backend reaches `Filter` in `enforcement/nft.rs` and the fixed executable in
`platform/process.rs`. The boot guard and worker share a writer lock. The
following are successful-path **helper** budgets, not measured latencies:

| Path | Serial nft invocations | Other helpers | Requested helper time (ms) |
| --- | ---: | --- | ---: |
| Guard initialize | total-drop reset then wired reset, 4 each | none | 600 + 600 |
| Guard close, worker start, new session, explicit close or retirement (each) | 1 replacement + 3 reads | none | 600 |
| Idle or requested inspect | 3 reads | none | 450 |
| Prepare | audit (3) | one route sample | 450 + 450 |
| Submit | audit (3), then install (1 + 3) after path checks | one route sample | 450 + 450 + 600 |

For each path sample, `platform/routes.rs` joins link state and both families.
Per family it joins all-table routes, rules, and two destinations (sentinel
and resolver) each queried for two UIDs: 13 read-only `ip` processes in one
concurrent wave. Each has 450 ms, not an assurance the wave finishes in 450:
spawns, parsing, file checks and scheduling can serialize. Even the nominal
pre-submit audit plus route wave could exceed the controller's 500 ms reserve.
Recompute and reject, never round up or issue a shorter unrequested grant.
An idle audit already running, a failed operation, reaping and one or more
serialized recovery attempts can also outlast the client exchange. Never
infer closure from a client timeout or send another mutation past a fence.

The pure `worker::Budget` tracks both clocks from one origin and from each
preceding boundary. The Linux adapter charges the preflight, enforces the
450 ms read bracket and 600 ms mutation-plus-read envelope, including gaps,
and shortens each remaining command allowance to at most 150 ms. Equality
at a deadline is too late. Measure from **before** spawn through pipe I/O,
exit and reap. Recheck a ready result after polling. A failed operation may
use a separate 150 ms to kill and wait, never to obtain a successful result.
Synchronous spawn cannot be preempted. No receipt is returned on a missed
deadline. A post-read device check, parsing and baseline comparison must
also finish within the original 2000 ms. Three individual 512 KiB ceilings
allow at most 1.5 MiB of raw listing bytes per bracket, not including decoded
trees. The [grouped policy](network-policy.md#transport-dispatch) keeps five
socket selectors at every supported size, not constant parsing time.

On error, `Writer::retire` invalidates pending and active authority **before**
attempting a physical reset. Late or disconnected closes cannot mint an
acknowledgement. A successful reset discards the old table including both
observation sets, while a failed reset discards the baseline. A subsequent
reset may establish new handles. Inspection or renewal may not. Both ends
compare typed receipts to the current request and check expiry, including
after queueing. The controller still checks its own generation, pending lock,
path and original deadline before publishing readiness.

File sync, kernel scheduling, process creation and uninterruptible sleep do
not have hard real-time guarantees. Require bounded local storage and qualify
these bounds on the actual host. The helper fence is set before spawn. Only
confirmed exit clears it. Uncertain reaping prevents **all** subsequent nft
calls including fallback, even through a new adapter in that process. The
writer flock is inherited by the fixed helpers across exec, so even parent
death cannot transfer ownership while that descriptor remains open. Require
service cgroup cleanup and verify descriptor retention on the pinned helpers.
Do not override the fence. Isolate from the console if uncertain. A late
relative timer can start after submission, even after userspace has timed out.
No code can undo earlier traffic by detecting that later. Measure the actual
last packet and effective expiry, not just the error or the close receipt.

### Reproducible synthetic traces

Run `cargo test --locked --offline --test policy_budget` or
`bazel test --lockfile_mode=error //:policy_budget_test`. The independent
fixture grows from 1 to 64 endpoints, up to 128 distinct keys per family
in **each** sample, with closed and active brackets. Check the 512 KiB edge
by padding each view and then adding one byte. Mutate the last key and a
late transport handle. Inject 149 vs 150 ms, a reduced 23 ms final allowance,
1999 vs 2000 ms confirmation, skew, a session lost during close, replacement,
an expired lease amid valid new keys, and an unreaped writer. Expect no
second writer and no stale or extended grant. These fixtures cannot establish
actual cgroup lookup time, helper scheduling, cleanup or effective kernel
expiry. Measure at 1, 2 and 64 endpoints with the installed pinned tools
and real slices in the isolated lab before considering enablement.

`cargo test --locked --offline --test lifecycle` checks timestamps in elapsed
milliseconds. These are injected delays, not performance or packet results.

* Close 80, confirmed/oldest observation 100, submit 1100, effective 1130,
  read 1150. Timeout 6000, residual 5980, margin 20. Earliest reported end
  7060, modeled kernel expiry 7130, upper bound 7150, hard deadline 10100.
  A stopped controller produces no renewal. Eleven 500 ms inspections keep
  the same end. At 7060 the writer detects expiry and confirms close at 7080.
* Socket or event loss detected 1650, confirmed close 1670. Simulated resume
  adds 101 asleep, detection 1751, confirmed 1771. A previously expired
  element detected at 7650 requires a new closed readback at 7670 too.
* Lost install reply at 1150 leads to serial close at 1170. Late effect 3200,
  read 3220, confirmed close 3240, no ready. Unreaped at 1900 (an injected
  800 ms stall, not the helper limit) leaves unknown with no competing close. A failed
  explicit close at 1150 and retry at 1170 never produce a closed receipt.
* A full 16-call queue and indefinitely pending read yield to lock on the
  next poll even with ready change, tick and completion. A dropped Unix peer
  cannot collect a later success. In manual mode a stale hint after interrupted
  removal is discarded on restart or blocks startup, never authorizes a PATCH.
  In auto mode a saved choice authorizes a PATCH only after confirmed closure.
  A lock record or an unreadable file never does.
* Previous start 100, next target 3100, idle audit due 3300. With no pending
  check the audit wakes at 3080 instead. Commands do not reset this deadline.
  The lead is a scheduling allowance, not a measured latency or extra TTL.

The `native_lease` suite uses the same writer and a synthetic named readback:
close 470, confirmed and prepared 500, submit 900, observed 1000. A seven-second
grant reading six seconds has margin 1000, conservative end 5900 and latest
possible end 8000, inside 10500. Idle reads every 500 through the next target
3500 and a final check at 5899 return 5900. With no renewal the next audit at
5900 leads to serial closure confirmed at 5930. Loss of acknowledgement,
deletion or reuse during install instead causes reconciliation at 1000 and
confirmation at 1030. A new monitor epoch before submit blocks the install.
A changed index, implausible timer or missing element on recheck also retires
the session. These times do not guarantee that any real close will succeed.
