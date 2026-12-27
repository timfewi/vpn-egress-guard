# Behavioral migration matrix

Test names below identify the planned public suites and what each must prove.
Offline checks cannot discharge the last column. No production settings or
previous grants are an input to a fresh installation.

| Behavior retained | Public check | Intentional change | Still to qualify |
| --- | --- | --- | --- |
| `vpnctl`, `vpn-controllerd`, `vpn-controller-guard`, version and nonzero errors | executable tests: exact version and refusals | No privileged defaults in CLI | Installed file ownership |
| `vpn-controller.service`, `vpn-controller.socket`, `vpn-controller-guard.service`, `services.vpnController` | policy and module evaluation: ordering and capabilities | Separate runtime writer, disabled opt-in | Boot, restart and failed unit dependencies |
| Policy set by administrator | profile: schema, mode, owner and replacement | One bounded versioned root file, not launch flags, home or checkout settings | Real filesystem and update procedure |
| `list`, `select auto` and explicit pinning | provider: catalog freshness and selected stable ID | Revalidate handles, never silently fail over a pin. Automatic change needs a new closed generation | Managed account eligibility, provider rotation |
| Running supported LocalAPI, masked selection and preference readback | provider: offline, duplicate, malformed and stale peers | Reject unapproved domains and unsafe DNS or LAN preferences | Exact LocalAPI versions and socket permissions |
| Selected relay plus independent address agreement | provider: before/after, partial family, timeout, malformed HTTPS | Require matching effective app and probe paths, not just route presence | Endpoint behavior, trust roots, routing tables |
| Provider-attributed DNS, not literal relay equality | provider and network: wrong attribution or fallback | Strict resolver policy, no ordinary pre-grant queries | Split DNS, cache and fallback on host |
| `verify`, periodic renewal and oldest observation bound | lease and transitions: delays, generation changes, failed writes | Per-attempt ordering and explicit unknown on unconfirmed closure, not grace after failure | Measured detection and kernel expiry |
| `lock`, startup and shutdown closure | transitions and worker: races, stale replies and loss | Require confirmation before changing selection. No Direct or drain-to-bypass | Death, late writes, suspend and resume |
| Default drop for output and forwarding | network and worker: dual stack, established flows and renderer | No router UI, LAN, arbitrary mesh, subnet or blanket established exceptions | Real packets including recovery SSH replies |
| Local v1 framing and authenticated `status`, `list`, `select`, `verify`, `lock` | ipc: actual Unix frames, invalid input and denied actions | Separate operator and observer permissions, observation no longer implies lock | Service credentials and process lifetime |
| Private health and restart intent | ipc: expired exports, redaction and restart | Dedicated read-only research view, no active identity in health, no restored grant | Boot rollover, stale files and recovery |
| Cargo builds and Rust TLS tests | executable and provider suites under both runners | Add Bazel graph, pinned Nix shell and unsigned packaging | Independent builds, licenses and dependency review |

Publication remains blocked pending owner approval, attribution and rights
review. Compatibility means matching the safe behavior, not retaining unsafe
options or disclosing identifiers in status. Do not carry private configurations
or credentials into source, CI or artifacts.
