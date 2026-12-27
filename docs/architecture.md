# Design: one writer, expiring grants

This is the intended security boundary, not a claim of host qualification.
Tailscale supplies the tunnel. This system selects a managed Mullvad exit,
checks it and constrains local egress. It does not create its own VPN.

For the original entry points, observed restart behavior, effect imports and
the order of changes see [decision 0003](decisions/0003-boundaries.md). The
traces below specify requirements, not measured latencies or a release grant.

| Component | Owned effects | Not authority for |
| --- | --- | --- |
| `vpn-controller-guard` | With network administration capability, install an atomic default-drop base for output and forwarding at boot. Initialize or close on failure and shutdown. | Opening, renewal, user input, profile-dependent startup |
| `vpn-controllerd` | Unprivileged orchestration, v1 Unix endpoint, bounded LocalAPI discovery and preference changes, route observations, TLS probes, intent and status publication | Arbitrary system commands, filter writes, client-supplied evidence |
| Private network worker | Separate restricted process with network administration capability. Authenticate only the controller. Independently validate the active profile and operation. Serialize fixed filter transactions and verify kernel results. | HTTP, general client sockets, caller-provided rules or programs |
| `vpnctl` | Offline validation/explanation or a typed request to `/run/vpn-controller/control.sock` | Runtime policy, principals, leases, URLs or evidence injection |
| Research reader | Atomic read-only, boot-bound, expiring state summary | Control, selection, listing, verification, identifiers |

The service manager orders the early guard before all network producers, then
the worker and controller. It must fence the runtime writer before final guard
closure. The tunnel service, not the controller, applies tunnel route and DNS
changes. No unrestricted host shell or firewall language crosses IPC.

## Decision path

1. Establish closure, start a new unpredictable session, and read the single
   root-controlled `/etc/vpn-egress-guard/profile.toml` via checked descriptors.
   A syntax check alone cannot activate it. Reject replacements during reads.
   Replacing a profile means invalidation, confirmed close and fresh checks.
2. Authenticate one bounded, deadline-limited request per connection. v1 uses
   a big-endian four-byte length and 1 to 65536 bytes of JSON. Bind permission
   to peer lifetime and operation. Status is read-only. Distinguish list, select,
   verify and lock. Reject everything else. Persist at most selection intent.
3. Invalidate the prior generation. Require a close acknowledgement **before**
   changing preferences, exit, routes or DNS. Resolve automatic or pinned intent
   against current eligible stable identities and read back preferences.
4. Bind each check to session, generation, unique attempt and immutable path
   snapshot. Sample elapsed time before the first observation. Check identity,
   preferences, effective routes for verifier and applications, tunnel, resolver
   and event continuity around concurrent dual-stack IP and DNS probes. Discard
   superseded attempts even within one generation. A pending recheck does not
   move the old deadline. Never refresh through a status request.
5. On agreement submit only a bounded typed grant. The worker checks peer,
   session, generation, attempt, active policy, path and remaining time again.
   Round down after subtracting elapsed time and write budget. Verify the
   effective expiration against the original deadline. Only a positive kernel
   acknowledgement and still-current snapshot permit `ready`. Reconcile late
   or ambiguous writes under the same writer. Never race a pending open with
   an independent close. Worker disconnect or controller loss stops renewal.
6. Publish only bounded status. Readers treat foreign boot, missing, malformed
   or expired status as `unknown`. A stale export cannot extend kernel access.
   Offline `ready` describes evidence alone and is never fed to this path.

## Failure traces

* `ready → select → close times out`: invalidate outstanding work immediately,
  report `unknown`, alarm and retry. A late successful probe cannot change this
  state. No preference write occurs. Confirming closure permits `locked`, not
  automatic acceptance of the abandoned request.
* A check starts at elapsed 1000 ms, finishes at 7000 and waits 1500 in a queue.
  The original deadline is 11000. At 8500 with 2000 ms reserved, at most **500
  ms** remains before the client transit reserve. The client cannot request
  a whole second, so it refuses the grant even though the input is still fresh.
  A late acknowledgement never resets time.
* Any mismatch, lock, loss of a route event stream, wake or restart invalidates
  in-flight evidence and requests closure. Only confirmed closure yields
  `locked`. On loss of the base policy do not infer safety from a timer.
