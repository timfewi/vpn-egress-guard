# 0003: Separate decisions from effects within one package

**Decision.** Keep three installed programs, one library and two build systems.
Use module visibility and a checked import graph inside the package. Keep process
isolation, Unix peer checks, systemd ordering and the kernel as the actual trust
boundaries. Multiple versioned crates would not isolate a compromised process.
Conversely, leaving every adapter public makes it too easy to add a second writer.

## Starting point (source observations, not host tests)

Historical paths below are relative to `src/` before the split. `lib.rs::entry`
handles `--version` before opening files, sockets or a runtime. The `bin/` files
select four roles:

* `vpnctl.rs` calls `cli::run`. Offline profile validation and explanation read
  bounded files. Live requests use `control::call` and `wire`, never nft or HTTP.
  The observer can read `status::read` or ask for status, not list or select.
* `vpn-egress-guard-daemon.rs` normally calls `daemon::run` as UID 39801. `control`
  imports `wire::Peer` and mixes authorization, schemas and socket I/O.
  `daemon` imports `catalog`, `local`, `provider`, `probe`, `watch`, `machine`,
  `status` and the private client from `writer_service`. It owns preferences,
  evidence, the activated listener and generation, not network administration.
* The same binary with `--network-worker` calls `writer_service::worker` as
  UID 39802. `worker::Writer` checks the authenticated session, profile stamp,
  event stamp, independently sampled path and deadline. `writer_service::Linux`
  implements its effects using `routes`, `watch` and `nft::Filter`.
* `vpn-egress-guard-init.rs` calls `writer_service::guard` as root. The same
  exclusive lock guards boot total drop, configured base and final close. Only
  `nft` sends `render` batches via `process::invoke`. The guard cannot grant.

## Walkthrough of the imported behavior

1. UID 39804 sends v1 `select auto`. `control::dispatch` checks peer lifetime
   and operation. `Controller::select` invalidates the epoch and awaits a closed
   receipt before `catalog::apply_if`. `begin` samples the oldest time, path
   and selected exit. Prepare, dual-stack verification, the second snapshot,
   submit and matching readback precede `ready`. Only intent is saved.
2. With start 1000 ms, completion 7000 and submission decision 8500, the
   11000 deadline leaves 500 ms after the 2000 ms write reserve. The client
   subtracts another 500 and rounds down to seconds: **no install**. A late
   completion after generation change is discarded. A write with a missing
   reply differs: it may have taken effect and requires serialized closure.
3. `lock` drops the probe and invalidates the export. `Machine::confirm_close`
   needs a matching receipt. `status::forget` unlinks and syncs the private
   directory before success. On failed close the state is unknown, the stream
   is retired and no preference change is allowed. A failed unlink returns an
   error even if physical closure succeeded.
4. On restart `Writer::start` establishes closure under a fresh session. The
   imported `Controller::drive` tries a saved selection again, even if an
   earlier removal was interrupted. It cannot restore evidence, but can initiate
   fresh verification without a new command. A stale public export can outlive
   a crash until its deadline (at most 1500 ms). Neither is proof of closure.

## Sequence and review gates

First preserve the two-runner suite and offline examples. Move pure policy,
time arithmetic and transitions to domain, schemas to protocol, and file,
clock, peer and Linux adapters to platform. Split controller commands and
scheduling from provider reads, client UI and exclusive enforcement. Check
imports in CI. Then address these gaps in order:

* `nft::parse` counted expressions and labels without reconstructing the
  predicates of the first image. `policy` distinguished kernel discovery from
  arbitrary senders but `render` emitted no equivalent principal test.
* `daemon::drive` awaited provider and writer I/O in dispatch. Busy polling,
  process cleanup and interrupted removal need explicit failure semantics.
* `routes::check_rules` did not prove precedence. Sample lookups do not prove
  application-wide policy. Recheck both families, resolver and exit identity.
* Bind installation to reviewed bytes rather than a developer build. Define
  disposable host tests, validate evidence offline and rehearse rollback
  before considering activation. Unit tests cannot establish packet behavior,
  actual timer bounds, recovery reachability or provider compatibility.

## Amendment: automatic mode

The first split discarded every saved choice at startup, so each restart,
network change or worker fault needed an operator command. The profile's `mode`
now decides. `auto` repeats a permitted choice, but unlike the imported behavior
in step 4 it runs only after a confirmed closure, a lock is recorded durably
instead of deleted, and an unreadable record stays locked. The worker is
unchanged: it still ends its session on any doubt and trusts no saved state.
`manual` keeps the previous behavior.
