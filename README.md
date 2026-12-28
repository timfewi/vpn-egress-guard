# VPN Egress Guard

[![Public checks](https://github.com/timfewi/vpn-egress-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/timfewi/vpn-egress-guard/actions/workflows/ci.yml)
[Offline demo](#try-it-offline) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Contributing](CONTRIBUTING.md) · [PolyForm Noncommercial 1.0.0](#license)

VPN Egress Guard is a Rust controller for Linux that checks whether traffic
leaves through the selected Mullvad exit node on Tailscale. It compares the
exit identity, routes, public IPv4 and IPv6 addresses, and DNS observations.
A separate worker grants outbound access through nftables for a limited time.

> [!WARNING]
> **Experimental and disabled by default.** No host has passed deployment
> qualification. Use the offline examples below. Enabling the guard on a
> machine you depend on could cut off remote access.

## Try it offline

Use a non-root account on x86_64 Linux with Git and Nix (`flakes` and
`nix-command` enabled). The first build downloads dependencies and may compile
Bazel from source. The simulation needs no VPN account, running daemon or
firewall changes.

```sh
git clone https://github.com/timfewi/vpn-egress-guard.git
cd vpn-egress-guard
nix develop --no-update-lock-file
just demo
```

The simulator prints **`true`** when the [synthetic ruleset](tests/fixtures/closed.json)
matches the closed policy. It never inspects your machine's firewall.

### See why one millisecond matters

Stay in the same shell. Build the CLI, validate the example profile and ask
the CLI to explain the [sample evidence](examples/evidence.json).

```sh
just build
target/debug/vpnctl profile validate --offline examples/profile.example.toml
target/debug/vpnctl explain --offline examples/evidence.json
```

The first command after the build prints `valid`. The second prints `ready`.
Now change only the age of the observations in a temporary copy.

```sh
expired=$(mktemp)
sed 's/9999/10000/' examples/evidence.json > "$expired"
target/debug/vpnctl explain --offline "$expired"
rm -- "$expired"
```

| Evidence age | Verdict | What changed |
| --- | --- | --- |
| 9,999 ms | `ready` | All checks agree and the evidence is still fresh. |
| 10,000 ms | `locked` | The same observations have reached the expiry limit. |

Both verdicts exit successfully. **An offline verdict cannot authorize
traffic.** Even at 9,999 ms, a live worker may have too little time left to
apply and verify a grant safely.

## How access is controlled

| Component | Responsibility |
| --- | --- |
| `vpn-controller-guard` | Installs a default-drop policy before networking starts. |
| `vpn-controllerd` | Accepts authenticated local commands, selects an exit and checks the path. Tailscale operates the tunnel. |
| Network worker | Independently validates the request, updates nftables and reads the rules back from the kernel. |
| `vpnctl` | Validates offline examples and sends operator requests to the controller. |

A new selection requires confirmed closure. After a restart, the controller
waits for explicit operator action. Reading status never renews a grant.
If the worker is unavailable, enforcement is **unknown**.

The controller aims to recheck every three seconds. Traffic can pass through
a changed exit before the next check detects it. The design requires grants
to expire within ten seconds of the **oldest observation's start**, assuming
an intact, qualified base policy and timer. See the [network policy](docs/network-policy.md)
and [network writer](docs/worker.md) for the enforcement details.

## Live operation and privacy

The only live profile targets [Tailscale's paid Mullvad add-on](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes).
VPN access is purchased separately. Provider approval and host qualification
are still pending.

Verification contacts Mullvad and ipify even while ordinary applications
are blocked. At the target interval, full rounds would send about **220 HTTPS
requests per minute** plus DNS lookups. Addresses, timing and random challenge
names can be correlated. Read the [privacy analysis](docs/privacy.md) before
considering live checks. The guard cannot guarantee anonymity.

The first evaluation target is a single static NixOS network namespace with
systemd, nftables and Unix peer pidfds on x86_64 Linux. Other architectures,
containers, alternate namespaces, sleep and competing firewall managers are
outside the tested scope. There are no general exceptions for direct access,
LAN traffic, forwarding or captive portals. Recovery requires a tested
console and a narrow SSH reply path.

## Development and review

Run `just` to list the [development commands](CONTRIBUTING.md#development-shortcuts).
Use `just check` for formatting, dependency pins and architecture checks.
`just test` runs Cargo tests and `just bazel-test` runs the Bazel suites.
`just ci` runs the [complete workflow](docs/ci.md), which compares 24 suites
and 135 cases per runner.

| Goal | Start here |
| --- | --- |
| Understand the design | [Source map](docs/architecture.md#source-map) · [Threat model](docs/threat-model.md) · [Build inputs](docs/build.md) |
| Interpret a result | [Profile](docs/profile.md) · [Status protocol](docs/status.md) · [Operator runbook](docs/operations.md) |
| Review deployment requirements | [Installation contract](docs/installation.md) · [Recovery](docs/recovery.md) · [Release gates](docs/release.md) |
| Review the evidence | [Disposable lab](qualification/README.md) · [Evidence checker](docs/qualification.md) · [Measurements](docs/benchmarks.md) |

Cargo builds are for development. The installation contract accepts only a
reviewed, optimized Bazel archive. Public CI evaluates the host configuration
without enabling services. The evidence checker verifies report consistency
and cannot authenticate a report or approve a release.

## Security

Read the [security policy](SECURITY.md) and
[report vulnerabilities privately](https://github.com/timfewi/vpn-egress-guard/security/advisories/new).
Keep live policies, credentials, addresses and logs out of public issues.

## License

The project's own code is licensed under the [PolyForm Noncommercial
License 1.0.0](LICENSE) (SPDX `PolyForm-Noncommercial-1.0.0`). The terms
describe permitted personal uses and the organizations that qualify
regardless of funding. When sharing copies, include the license or its
[official URL](https://polyformproject.org/licenses/noncommercial/1.0.0)
and preserve any required notices. Third-party components retain their
respective licenses.
