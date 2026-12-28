# Design: one writer, expiring grants

This is the intended security boundary, not a claim of host qualification.
Tailscale supplies the tunnel. This system selects a managed Mullvad exit,
checks it and constrains local egress. It does not create its own VPN.

For the original entry points, observed restart behavior, effect imports and
the order of changes see [decision 0003](decisions/0003-boundaries.md). The
traces below specify requirements, not measured latencies or a release grant.

| Component | Owned effects | Not authority for |
| --- | --- | --- |
| `vpn-egress-guard-init` | With network administration capability, install an atomic default-drop base for output and forwarding at boot. Initialize or close on failure and shutdown. | Opening, renewal, user input, profile-dependent startup |
| `vpn-egress-guard-daemon` | Unprivileged orchestration, v1 Unix endpoint, bounded LocalAPI discovery and preference changes, route observations, TLS probes, intent and status publication | Arbitrary system commands, filter writes, client-supplied evidence |
| Private network worker | Separate restricted process with network administration capability. Authenticate only the controller. Independently validate the active profile and operation. Serialize fixed filter transactions and verify kernel results. | HTTP, general client sockets, caller-provided rules or programs |
| `vpnctl` | Offline validation/explanation or a typed request to `/run/vpn-egress-guard/control.sock` | Runtime policy, principals, leases, URLs or evidence injection |
| Research reader | Atomic read-only, boot-bound, expiring state summary | Control, selection, listing, verification, identifiers |

The service manager orders the early guard before all network producers, then
the worker and controller. It must fence the runtime writer before final guard
closure. The tunnel service, not the controller, applies tunnel route and DNS
changes. No unrestricted host shell or firewall language crosses IPC.

## Source map

The package root now declares seven groups and the shared version/exit helper.
The bin roots choose a role. Paths below are relative to `src/`. Left-hand
names identify the former sibling modules.

| Former module(s) | Current owner | Permitted internal dependencies |
| --- | --- | --- |
| `address`, `lease`, `machine`, `policy`, profile parser, stamp and path values | [domain](../src/domain/mod.rs) | none. Session IDs, observations and time arrive as data. `diagnosis` describes results for display. |
| `control` schemas, `strict`, listing, status record and private worker messages | [protocol](../src/protocol/mod.rs) | domain. No peers, files or live effects. |
| `files`, profile loader, `process`, `routes`, `watch`, `wire`, clock, socket authentication, status storage | [platform](../src/platform/mod.rs) | domain and protocol. Two separate sockets, checked descriptors and bounded process I/O. `terminal` owns single-key input and restores the previous mode. |
| `catalog`, `local`, `probe`, `tls`, `provider` | [provider](../src/provider/mod.rs) | lower three. Owns provider I/O and paired observations, never a firewall handle. `trace` records single results without changing them. |
| `worker`, `nft`, `render`, privileged half of `writer_service` | [enforcement](../src/enforcement/mod.rs) | lower three. Only its private service can connect the generic writer to Linux. |
| `daemon`, controller half of `writer_service` | [controller](../src/controller/mod.rs) | lower three and provider. `commands` accepts calls, `goal` holds what auto mode reopens, `journal` keeps the operator's view and is never read for a decision, `verification` owns probes, `worker_client` speaks typed private messages. |
| `cli`, offline helpers and status reader | [client](../src/client/mod.rs) | lower three. No private socket, privileged adapter or provider. `view` and `picker` are pure, `live` talks to the controller. |

The public test surface includes data, pure renderers and traits for synthetic
peers, paths and in-memory transactions. Only `service::{guard,worker}` can
take the root-owned writer lock, construct the private `Filter`, and call
`nft` via the bounded child adapter. `platform::routes` constructs only `ip`
lookups. `provider::local::SystemApi` and `probe::Https` are crate-private.
The controller can request a preference patch after closure but cannot submit
filter text. `Stamp`, `Path`, `Epoch` and `Ticket` identify observations, not
authority. Only a live authenticated session can turn their comparison into
an effect. Rust visibility and the CI dependency check guard against accidental
coupling, not a hostile change to this crate or to its dependencies.

`ci/architecture.py` uses the pinned compiler's token trees, not a line grep.
It expands grouped `use` paths before renaming, checks re-exports, direct
paths and `super` depth in nested modules, and rejects root aliases, source
inclusion and wildcard re-exports. It also checks common OS imports in the
pure layers and restricts child-process construction to the three adapter
files. Run its `--self-test` for accepted and forbidden cases. This is a
conservative source check, not Rust name resolution: it can flag local names
that shadow layer names, does not expand macros, and cannot see behavior
behind traits, new dependencies or generated code. Review those, the bin
composition and changes to the checker itself separately.

```mermaid
sequenceDiagram
    participant O as Operator 39804
    participant C as Controller 39801
    participant P as LocalAPI and probes
    participant W as Worker 39802
    participant K as Kernel
    O->>C: v1 select (UID and live pidfd)
    C->>W: invalidate generation, close
    W->>K: exclusive reset and readback
    alt closure confirmed
        W-->>C: Closed(session, generation)
        C->>P: change preference, sample from t0
        C->>W: Prepare(ticket, profile, path)
        W-->>C: independently sampled, prepared
        C->>P: concurrent v4, v6 and DNS observations
        alt lock during verification
            O->>C: lock
            C->>C: discard probe, invalidate export and intent
            C->>W: close newer generation
            W->>K: serialize reset after any outstanding write
            W-->>C: matching Closed or unknown
        else matching fresh evidence
            C->>W: Submit(ticket, remaining budget)
            W->>K: install, read back before t0 + 10000 ms
            W-->>C: exact receipt with conservative expiry
        end
    else failed close or lost receipt
        C->>C: unknown, no preference write or grant
        W->>K: reconcile under same fence
    end
    Note over C,K: Restart or peer loss invalidates old authority
    C->>W: new authenticated connection
    W->>K: reset, compare, issue new session only if closed
    W-->>C: generation zero, no restored grant
    C->>C: auto: repeat permitted choice unless locked, manual: forget it or fail startup
```

## Decision path

1. Establish closure, start a new unpredictable session, and read the single
   root-controlled `/etc/vpn-egress-guard/profile.toml` via checked descriptors.
   A syntax check alone cannot activate it. Reject replacements during reads.
   Replacing a profile means invalidation, confirmed close and fresh checks.
2. Authenticate one bounded, deadline-limited request per connection. v1 uses
   a big-endian four-byte length and 1 to 65536 bytes of JSON. Bind permission
   to peer lifetime and operation. Status is read-only. Distinguish list, select,
   verify and lock. Reject everything else. Persist at most selection intent
   or a lock.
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
  `locked`. Auto mode then starts a complete new check, except after a lock. On loss of the base policy do not infer safety from a timer.

## Review boundaries after integration

* `domain::policy` supplies the classifier and the inert renderer. At reset,
  `enforcement::nft::Filter` obtains JSON, text and JSON in sequence under
  the writer fence. `enforcement::readback::observe` checks the ordered
  predicates against policy, binds the missing cgroup level to the handle
  in the text and rejects change across the reads. The inert single-image
  comparison never establishes a baseline. Later audits also check continuity.
  This catches serialization and readback drift, not a mistake shared by the
  policy itself. [Real packets](network-policy.md) must test those assumptions.
* `controller::scheduler` admits locks ahead of ready work, interrupts reads
  and invalidates earlier connections. `verification` keeps the oldest start
  through submission. A started preference mutation or writer exchange runs
  to its bounded result. Unknown cleanup fences further effects. See the
  [timelines](worker.md#scheduling-and-time-bounds) and [restart rules](status.md).
* `platform::topology` checks the ordered routing policy. The worker samples
  independently. The provider owns exit identity, HTTPS and DNS attribution.
  Neither [synthetic observations](provider.md) nor a reported health state
  can be submitted as live authority by an operator.
* The [installation](installation.md) joins the optimized files, service
  projection, helpers and policy hashes. The [qualification report](qualification.md)
  and [isolated lab](../qualification/README.md) are outside the runtime trust
  path. No product component accepts them in place of a check. See the
  [runbook](operations.md) for custody, diagnostics and closed rollback.
