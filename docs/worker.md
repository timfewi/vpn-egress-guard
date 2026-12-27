# Network writer

`vpn-controller-guard initialize` takes an exclusive root-created writer lock,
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

`vpn-controllerd --network-worker` runs as a separate dedicated UID (39802)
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
   executable, no shell, a cleared environment, bounded output and a 650 ms
   command deadline. Timeout kills and reaps before reconciliation. Only the
   owner may touch the table. Reject incompatible concurrent firewall managers.
4. Verify readback shape, priority, chains, drop policies, rule order and lease
   references. Compare the entire kernel image captured just after installation,
   except metadata and the expiring element. Require exactly the expected
   index, timeout and a safe positive remaining lifetime. Check both the
   earliest safe status expiry and latest possible kernel expiry against
   the original bound. The seconds and milliseconds encodings must be
   unambiguous. Require a qualified timer resolution and scheduling bound.
5. A missing table, lost event, failed acknowledgement, wrong token, replay,
   overdue write, changed base or peer death invalidates the session. Alarm
   without identifiers. Retry physical closure, never reuse the authority of a
   failed connection. Recheck while idle. Stop the controller before the worker,
   then close with the guard after writer exit. No competing close can race an
   unreaped open. On worker loss the controller must return unknown. Only a
   still-intact base and kernel timer can bound residual access after both die.

A successful recorder run proves no kernel behavior. Qualify numeric index and
expiry encoding, cgroups, lost netlink events, process death during apply,
clock rounding, actual packets and service ordering on each supported kernel.
A missing base has **no timeout safety guarantee**. The emergency remedy is
isolation and confirmed reinstallation, not removal of the filter.
