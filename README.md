# VPN Egress Guard

[![Public checks](https://github.com/timfewi/vpn-egress-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/timfewi/vpn-egress-guard/actions/workflows/ci.yml)

Is your traffic really leaving through the Mullvad exit you selected in
Tailscale? VPN Egress Guard checks the exit identity, routes, public IPv4 and
IPv6 addresses, and DNS. Its nftables firewall lets applications out only for
short periods while all of these checks agree.

> [!WARNING]
> The guard is experimental and disabled by default. Provider approval and
> host qualification are still pending. The offline walkthrough below is safe
> to run: it needs no VPN, root access or firewall changes.

[Try it](#try-it-offline) · [Commands](#vpnctl-commands) · [How it works](#how-it-works) · [Limits](#limits-and-privacy) · [Contributing](CONTRIBUTING.md) · [Documentation](#documentation)

## Try it offline

You need x86_64 Linux, a non-root account, Git, [`just`](https://just.systems)
and Nix with the `flakes` and `nix-command` features. NixOS is not required.
If you don't have `just`, run `nix develop` in the checkout first. That shell
includes it.

```sh
git clone https://github.com/timfewi/vpn-egress-guard.git
cd vpn-egress-guard
just build
```

The first build downloads the toolchain and can take a while. Then check the
[example profile](examples/profile.example.toml) and a set of
[sample observations](examples/evidence.json).

```sh
just vpnctl profile validate --offline examples/profile.example.toml
just vpnctl explain --offline examples/evidence.json
```

This prints `valid` and `ready`. Now let the DNS check fail:

```sh
sed 's/"dns": true/"dns": false/' examples/evidence.json > target/dns-failed.json
just vpnctl explain --offline target/dns-failed.json
```

The verdict changes to `locked`, although the IP addresses still match. The
same happens if you raise `age_ms` from 9999 to 10000, because the observations
have then expired. An offline verdict only explains the rules. It never
authorizes traffic.

Finally, run `just demo`. It compares a
[sample firewall snapshot](tests/fixtures/closed.json) with the rules expected
while applications are blocked and prints `true`. Your own firewall is neither
read nor changed.

## vpnctl commands

From the checkout, put `just` in front of each command.

| Command | What it does |
| --- | --- |
| `vpnctl --help` | Lists all commands. |
| `vpnctl profile validate --offline FILE` | Checks a TOML profile. |
| `vpnctl explain --offline FILE` | Prints `ready` or `locked` for sample observations. |
| `vpnctl status --export` | Prints the state as JSON for apps and scripts, or `unknown` without a fresh, trusted status file. |

The remaining commands need a running controller. Operators can use all of
them. Observers can use `status` and `watch` and see only the state.

| Command | What it does |
| --- | --- |
| `vpnctl status` | Shows the exit, its checks and why traffic is blocked. |
| `vpnctl watch` | Keeps that view up to date until you press `q`. |
| `vpnctl list [TEXT]` | Lists exits that start with or contain the text. |
| `vpnctl select` | Searches for an exit. `select auto`, `select NAME` and `select HANDLE` skip the search. |
| `vpnctl verify` | Checks the current choice now. |
| `vpnctl lock` | Blocks traffic until the next `select` or `verify`. |

When a check fails, `vpnctl status` names the reason and the next attempt:

```text
VPN  LOCKED

  Traffic      Blocked
  Exit         lake-9 (pinned)
  Mode         Auto (reconnects by itself)

  Checks       IPv4 OK     IPv6 --
               DNS  FAIL   Exit OK
  Last check   1s ago
  Reason       DNS check failed
  Next         Checking again in 2s
```

`--` marks a check that did not finish because another one failed first. See
the [status guide](docs/status.md) for permissions and output formats.

## How it works

1. `vpn-egress-guard-init` installs a default-drop policy before networking
   starts.
2. `vpn-egress-guard-daemon` selects an exit and checks the path. Tailscale
   operates the tunnel.
3. A separate network worker validates the result again, opens the firewall
   briefly and reads the rules back from the kernel.
4. The controller aims to repeat the checks every three seconds. Access is
   designed to expire within ten seconds of the start of the oldest observation.

In **auto** mode, the default, the controller reconnects by itself after a
start, a network change or a failed check. In **manual** mode it waits for a
command. `vpnctl lock` holds in both modes, even across a restart. If the
worker is unavailable, enforcement is **unknown**, not locked.

Read more about the [modes](docs/profile.md#automatic-and-manual-mode), the
[network policy](docs/network-policy.md) and the [worker](docs/worker.md).

## Limits and privacy

- **No anonymity guarantee.** Traffic can pass through a changed exit until
  the next check detects it.
- **Checks contact third parties.** They reach Mullvad and ipify even while
  applications are blocked, at a target rate of about 220 HTTPS requests per
  minute plus DNS lookups. These can be correlated. Read the
  [privacy analysis](docs/privacy.md) first.
- **Paid VPN access.** Live use needs
  [Tailscale's Mullvad add-on](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes),
  which is purchased separately.
- **Narrow target.** The evaluation covers one NixOS network namespace on
  x86_64 Linux with systemd, nftables and Unix peer pidfds. Other
  architectures, containers, alternate namespaces, sleep and competing
  firewall managers are outside the tested scope.
- **No general exceptions.** Neither profile opens the LAN, direct Internet
  access, forwarding or captive portals.

Two network profiles exist. **Static** is the default and uses
systemd-networkd, a tested console and a narrow SSH reply path.
**[DHCP](docs/installation.md#experimental-dhcp-evaluation)** is experimental
and unqualified. It uses one NetworkManager interface, needs local console
access with OpenSSH disabled, and lets verified applications reach devices in
the same tailnet.

## Work with a coding agent

Open the checkout in your agent and invoke the `$vpn-egress-guard` skill. If
your agent has no project skills, ask it to read the
[skill instructions](.agents/skills/vpn-egress-guard/SKILL.md). The skill stays
offline and needs no live credentials. Example prompts:

- “Use $vpn-egress-guard to build vpnctl, validate the example profile and explain why a failed DNS check returns locked.”
- “Use $vpn-egress-guard to add a read-only status indicator using vpnctl status --export. Test ready, locked and unknown with synthetic data.”
- “Use $vpn-egress-guard to import the module in my NixOS configuration, keep it disabled and evaluate the result without switching.”

## Documentation

| Goal | Start here |
| --- | --- |
| Change the code | [Contributing](CONTRIBUTING.md) · [Build inputs](docs/build.md) · [CI](docs/ci.md) |
| Understand the design | [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) |
| Interpret a result | [Profile](docs/profile.md) · [Status protocol](docs/status.md) · [Operator runbook](docs/operations.md) |
| Review a deployment | [Installation contract](docs/installation.md) · [Recovery](docs/recovery.md) · [Release gates](docs/release.md) |
| Review the evidence | [Disposable lab](qualification/README.md) · [Evidence checker](docs/qualification.md) · [Measurements](docs/benchmarks.md) |

`just build` creates development binaries. A deployment accepts only a
reviewed, optimized Bazel archive.

## Security

[Report vulnerabilities privately](https://github.com/timfewi/vpn-egress-guard/security/advisories/new)
and read the [security policy](SECURITY.md). Keep live policies, credentials,
addresses and logs out of public issues.

## License

The project's own code is licensed under the [PolyForm Noncommercial
License 1.0.0](LICENSE) (SPDX `PolyForm-Noncommercial-1.0.0`). The terms
describe permitted personal uses and the organizations that qualify
regardless of funding. When sharing copies, include the license or its
[official URL](https://polyformproject.org/licenses/noncommercial/1.0.0)
and preserve any required notices. Third-party components retain their
respective licenses.
