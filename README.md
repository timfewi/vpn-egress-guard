# vpn-egress-guard
A Linux VPN egress controller for verifying exit paths and enforcing outbound network policy with nftables.

**Source available under the [PolyForm Noncommercial License 1.0.0](LICENSE).**
The project permits noncommercial use and modification. Commercial use
requires separate permission, subject to the permitted purposes in the
license. See [License](#license) for redistribution terms.

**Experimental, disabled by default, not qualified for deployment.** Tailscale
operates the tunnel. This controller selects an eligible Mullvad exit and
checks its identity, routes, public IPv4 and IPv6 addresses and DNS attribution.
A separate worker owns short nftables grants. It is not a VPN implementation,
an anonymity guarantee or a general firewall.

## Before using a live connection

The offline examples need no subscription. The only supported live profile
requires [Tailscale's paid Mullvad add-on](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes).
The guard includes no VPN access. Personal, noncommercial use with a VPN
you pay for is an intended use. A subscription does not give the provider
permission to integrate the guard into a commercial product.

Verification contacts Mullvad and ipify even while ordinary applications
are blocked. At the three-second target, full checks would generate about
220 HTTPS requests per minute, plus DNS lookups. The addresses, timing and
random challenge names can be correlated. Read the [privacy details](docs/privacy.md)
before considering a live setup. Provider approval and host qualification
remain outstanding.

## Five-minute tour after toolchain preparation

Start in a fresh clone on x86_64 Linux with Git and Nix (flakes and nix-command
enabled). Use a non-root account. The first run downloads pinned public inputs
and compiles Bazel from source, which can take much longer than the tour.
No VPN account, system changes or service startup are needed.

```sh
nix develop --no-update-lock-file
bazel build --lockfile_mode=error //:vpnctl //:vpn-controllerd //:vpn-controller-guard //:guard-sim
cargo build --locked --bins --example guard-sim
bazel test --lockfile_mode=error --nocache_test_results //:fast_tests
cargo test --locked --all-targets
bazel-bin/vpnctl profile validate --offline examples/profile.example.toml
bazel-bin/vpnctl explain --offline examples/evidence.json
bazel-bin/guard-sim < tests/fixtures/closed.json
expired=$(mktemp)
sed 's/9999/10000/' examples/evidence.json > "$expired"
bazel-bin/vpnctl explain --offline "$expired"
rm -- "$expired"
```

Expect **valid**, **ready**, **true**, then **locked**, one per line. `true`
means the fixture matches the closed policy. The synthetic observations
agree at 9,999 ms. At 10,000 ms they have expired. Both evidence verdicts
exit successfully. Malformed input fails without echoing its contents.
An offline result **cannot authorize traffic**. Even fresh evidence may have
no time left for a safe write. Run `ci/check.sh` in the shell for both
builds, per-suite test comparison, linting, inert host evaluation and unsigned
archive checks. The current inventory is 24 suites and 135 cases per runner.

## Review or operate

* Start with the [change map and runbook](docs/operations.md). The design
  uses [seven authority boundaries](docs/architecture.md#source-map). A
  controller restart requires a new explicit operator action, even with
  saved intent. An unavailable writer is not evidence of closure.
* The [installation contract](docs/installation.md) consumes **only** the
  reviewed optimized Bazel archive. The default Cargo package is for
  development. Keep the prior compatible bundle and policy until qualified.
* [Disposable tests](qualification/README.md) are defined separately and have
  not run on real systems. The [evidence checker](docs/qualification.md) tests
  private reports for consistency, not authenticity. Neither public CI nor
  the checker enables services or approves publication.

## How it fits together

* The early guard installs default drop before networking or profile loading.
  The controller handles authenticated local commands, selection and checks
  without network administration privileges. Only a confirmed close permits a
  new selection. The network worker independently checks the active profile,
  session, generation, path and time limit, then verifies kernel readback.
* A three-second recheck target is not a detection guarantee. A changed exit
  can carry traffic before detection. With a qualified intact base and timer,
  a lease must end within ten seconds of the **oldest observation start**.
  Uncertain enforcement means unknown. Health reads never renew a lease.
* No Direct, LAN, router, captive portal or forwarding exception. Recovery
  requires a separately tested console and a narrow SSH reply path. Do not
  install the example as a way to enable the system.

| Platform | Status |
| --- | --- |
| x86_64 Linux with flake-enabled Nix and Unix peer pidfds | Development and offline checks. The first host target is a single static NixOS namespace with systemd, nftables, Tailscale and Mullvad. Evaluation only. |
| aarch64 Linux | Requires separate toolchain, builds and qualification. |
| Other operating systems, containers, alternate namespaces, sleep or competing firewall owners | Unsupported. |

See [build inputs](docs/build.md), [architecture](docs/architecture.md),
[threats](docs/threat-model.md), [profile](docs/profile.md),
[operator protocol](docs/status.md), [privacy](docs/privacy.md),
[recovery](docs/recovery.md), [measurements](docs/benchmarks.md) and
[release gates](docs/release.md). Read [contributing](CONTRIBUTING.md) and
[security](SECURITY.md) before sharing anything. If you suspect a security
issue, [report it privately](https://github.com/timfewi/vpn-egress-guard/security/advisories/new).
There is no supported production release.

## License

The project's own code is licensed under the [PolyForm Noncommercial
License 1.0.0](LICENSE) (SPDX `PolyForm-Noncommercial-1.0.0`). The terms
describe permitted personal uses and the organizations that qualify
regardless of funding. When sharing copies, include the license or its
[official URL](https://polyformproject.org/licenses/noncommercial/1.0.0)
and preserve any required notices. Third-party components retain their
respective licenses.
