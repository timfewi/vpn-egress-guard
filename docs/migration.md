# Behavior and verification matrix

Suite names refer to `tests/NAME.rs`. Run them with `cargo test --locked
--test NAME` or `bazel test --lockfile_mode=error //:NAME_test` in the pinned
shell. The [public check](ci.md) runs and compares both inventories.
Offline checks cannot discharge the last column. No production settings or
previous grants are an input to a fresh installation.

| Behavior | Public check | Design choice | Still to qualify |
| --- | --- | --- | --- |
| `vpnctl`, `vpn-egress-guard-daemon`, `vpn-egress-guard-init`, version and nonzero errors | `executables`: exact version and refusals | No privileged defaults in CLI | Installed file ownership |
| `vpn-egress-guard.service`, `vpn-egress-guard.socket`, `vpn-egress-guard-init.service`, `services.vpnEgressGuard` | policy and module evaluation: ordering and capabilities | Separate runtime writer, disabled opt-in | Boot, restart and failed unit dependencies |
| Policy set by administrator | profile: schema, mode, owner and replacement | One bounded versioned root file, not launch flags, home or checkout settings | Real filesystem and update procedure |
| `list`, `select auto` and explicit pinning | `catalog`, `ipc`: catalog freshness and selected stable ID | Revalidate handles, never silently fail over a pin. Automatic change after three failed checks needs a new closed generation | Managed account eligibility, provider rotation |
| Running supported LocalAPI, masked selection and preference readback | `catalog`, `provider`: offline, duplicate, malformed and stale peers | Reject unapproved domains and unsafe DNS or LAN preferences | Exact LocalAPI versions and socket permissions |
| Selected relay plus independent address agreement | provider: before/after, partial family, timeout, malformed HTTPS | Require matching effective app and probe paths, not just route presence | Endpoint behavior, trust roots, routing tables |
| Provider-attributed DNS, not literal relay equality | provider and network: wrong attribution or fallback | Strict resolver policy, no ordinary pre-grant queries | Split DNS, cache and fallback on host |
| `verify`, periodic renewal and oldest observation bound | `lease`, `transitions`, `regression`: delays, generation changes, failed writes | Per-attempt ordering and explicit unknown on unconfirmed closure, not grace after failure | Measured detection and kernel expiry |
| `lock`, startup and shutdown closure | transitions and worker: races, stale replies and loss | Require confirmation before changing selection. No Direct or drain-to-bypass | Death, late writes, suspend and resume |
| Default drop for output and forwarding | `network`, `render`, `watch`, `worker`: dual stack, established flows and renderer | No blanket LAN or established exceptions. Only the [DHCP profile](profile.md#experimental-dhcp-wiring) supports leased tailnet and router web access | Real packets including recovery SSH replies |
| Local v1 framing and authenticated `status`, `list`, `select`, `verify`, `lock` | ipc: actual Unix frames, invalid input and denied actions | Separate operator and observer permissions, observation no longer implies lock | Service credentials and process lifetime |
| Private health and restart intent | `status`, `ipc`: expired exports, redaction and restart | Dedicated read-only research view, no active identity in health, no restored grant. Auto mode repeats the choice with fresh checks | Boot rollover, stale files and recovery |
| Cargo builds and Rust TLS tests | `executables`, `tls`, `provider` on both runners | Add Bazel graph, pinned Nix shell and unsigned packaging | Independent builds, licenses and dependency review |
| Closed baseline before any grant | `readback`, `native_policy`: ordered expressions, independent cgroup evidence, handles, empty boot and ND | Reject unknown, duplicate, inconsistent or incomplete paired listings | Actual nft listings, timers and ND packets |
| Transport endpoint and DNS isolation | `transport_dispatch`: both families, 1 to 64 peers, sole jump and exact leaves | One root/uplink/slice check per graph, not per address | Listing and packet timings under load |
| Closed SSH recovery | `recovery_handshake`: paired listener observations, immutable policy, malformed entries and unchanged lease checks | Narrow SYN-ACK proof from the listener rather than a blanket reply | Listener ownership, expiry, fresh and established sessions on both families |
| Bounded policy verification | `policy_budget`: all inventory sizes, full sets, clock, reaping and generation races | Include spawn, inter-call gaps and queued-response expiry in rejection checks | Actual per-call and cumulative timings with real slices |
| Single writer through lock, loss and restart | `lifecycle`, `native_lease`: named timers, device replacement, full queue, interrupted reads, helper fence, late effects and failed removal | Manual mode never replays saved intent. Auto mode does so only after confirmed closure, never past a lock | Host scheduling, cleanup and measured last packet |
| Strict dual-stack application and verifier paths | `path_evidence`, `native_routes`: UID query arguments, paired routing, resolver and exit mutations | Reject extra policy rules and changed identities, not only bad default routes | Actual TUN, browser namespace and provider |
| Disabled installation | `nix/checks.nix`, `ci/artifacts.py`, evidence self-test | Bind reviewed opt bytes to units, helper closure and policy hashes | [Staged identity](installation.md), [disposable lab](../qualification/README.md) and same-disk rollback |

The [worker](worker.md) and [host integration](recovery.md) still require
real kernel, service and recovery exercises. An in-memory test of a transport
or a synthetic transaction is not evidence that the full deployment works.

Before publishing a release, verify the rights to each contribution,
preserve required attribution and obtain owner approval for the exact
[source revision](release.md#independent-gates). Preserve safe behavior
and keep identifiers out of status. Do not carry private configurations
or credentials into source, CI or artifacts.
