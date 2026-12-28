# VPN Egress Guard

[![Public checks](https://github.com/timfewi/vpn-egress-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/timfewi/vpn-egress-guard/actions/workflows/ci.yml)
[Start here](#try-it-offline) · [vpnctl commands](#vpnctl-command-guide) · [Use an agent](#work-with-a-coding-agent) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Contributing](CONTRIBUTING.md) · [PolyForm Noncommercial 1.0.0](#license)

How can you tell whether your traffic is leaving through the Mullvad exit
you selected in Tailscale? VPN Egress Guard checks the exit identity, routes,
public IPv4 and IPv6 addresses, and DNS. It uses nftables to limit outbound
access to short periods while those checks agree.

**Start with `vpnctl`**, the command-line tool for VPN Egress Guard. You can
validate a profile and explore exit checks on x86_64 Linux without starting
a service. This guide uses Nix to provide the build tools. You do not need
NixOS for the walkthrough.

> [!TIP]
> **Try it without touching your network.**
> Explore VPN exit verification, DNS checks and firewall policies with the built-in offline simulator. No VPN subscription, root access or firewall changes required.

## Try it offline

You'll use `vpnctl` to see how DNS and time affect an exit check, then
inspect a simulated firewall. All observations come from example files.

### 1. Open the development shell

Use a non-root account on x86_64 Linux with Git and Nix. Enable the
`flakes` and `nix-command` features in Nix. The first build needs internet
access to download dependencies and may take a while to compile Bazel.

```sh
git clone https://github.com/timfewi/vpn-egress-guard.git
cd vpn-egress-guard
nix develop --no-update-lock-file
```

The shell includes Rust, Bazel and `just`. Run the remaining commands from
the repository root in this shell. If you already cloned the project, start
with the `nix develop` command.

### 2. Build and run `vpnctl`

```sh
just build
target/debug/vpnctl --help
```

The help output lists the available commands. Use `target/debug/vpnctl`
throughout this guide so you run the binary you just built.

### 3. Validate a profile and explain an exit check

Pass the [example profile](examples/profile.example.toml) and the
[sample observations](examples/evidence.json) to the two offline commands.

```sh
target/debug/vpnctl profile validate --offline examples/profile.example.toml
target/debug/vpnctl explain --offline examples/evidence.json
```

You should see `valid` for the profile and `ready` for the observations.
Open the JSON file and look at `dns` and `age_ms`. The DNS check passed,
and the observations are 9,999 milliseconds old.

### 4. Change one observation at a time

What happens if the IP addresses still match but DNS verification fails?
Try it in a temporary copy. Then start again from the original sample and
age the observations by one millisecond.

```sh
sample=$(mktemp)
sed 's/"dns": true/"dns": false/' examples/evidence.json > "$sample"
target/debug/vpnctl explain --offline "$sample"

sed 's/9999/10000/' examples/evidence.json > "$sample"
target/debug/vpnctl explain --offline "$sample"
rm -- "$sample"
```

| DNS check | Age | Verdict | Why |
| --- | ---: | --- | --- |
| Passed | 9,999 ms | `ready` | All checks agree and the observations are fresh. |
| Failed | 9,999 ms | `locked` | Matching addresses alone are insufficient. |
| Passed | 10,000 ms | `locked` | The observations have expired. |

Both `ready` and `locked` are successful explanations. Read the verdict
even when the command exits with code zero. **An offline verdict cannot
authorize traffic.** Even at 9,999 ms a live worker may have too little
time left to apply and verify a grant safely.

### 5. Check the closed firewall policy with `guard-sim`

```sh
just demo
```

Look for **`true`** on the last line. The simulator compared a
[synthetic nftables snapshot](tests/fixtures/closed.json) with the rules
expected when ordinary application traffic is blocked. Your own firewall
was never queried or changed.

Run `exit` to leave the shell when you're done.

## vpnctl command guide

The table uses `vpnctl` as shorthand for the executable. Only the first
three rows are needed for the walkthrough.

| Command | What it does | What it needs |
| --- | --- | --- |
| `vpnctl --help` | Lists command syntax. | The CLI alone |
| `vpnctl profile validate --offline FILE` | Checks a TOML profile. | A local profile |
| `vpnctl explain --offline FILE` | Prints `ready` or `locked` for supplied observations. | A local JSON file |
| `vpnctl status --export` | Reads a redacted JSON summary without opening the control socket. | A fresh, trusted status file for a known state |
| `vpnctl status` | Shows the exit, its checks and why traffic is blocked. Observers see only the state. | A running controller and observer or operator access |
| `vpnctl watch` | Keeps the same view up to date until you press `q`. | A terminal, a running controller and observer or operator access |
| `vpnctl list [TEXT]` | Lists exits, optionally only those that start with or contain the text. | A running controller and operator access |
| `vpnctl select` | Opens a search. `select auto`, `select NAME` and `select HANDLE` skip it. | A terminal for the search, a running controller and operator access |
| `vpnctl verify`, `lock` | Checks the current choice now, or blocks traffic until the next choice. | A running controller and operator access |

While a check fails, the readable view names the cause and the next attempt:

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

A round stops at its first failure. `--` marks a check that did not finish.
Redirected output keeps its short form for scripts, and `--json` its schema.

For an app or dashboard, use `vpnctl status --export`. If the summary is
missing, stale or untrusted, the CLI prints `{"state":"unknown"}`. This is
expected on a fresh checkout. The offline examples never populate that
file. See the [status and permissions guide](docs/status.md) for details.

## Work with a coding agent

Open the cloned repository in your coding agent. If it supports project
skills, invoke `$vpn-egress-guard`. Otherwise, ask it to read the
[skill instructions](.agents/skills/vpn-egress-guard/SKILL.md) directly.
Give it access to the target project if you want it to edit another app.

Start with one of these prompts.

- **Try vpnctl on Linux** — “Use $vpn-egress-guard to build vpnctl, validate the example profile and explain why both changed samples return locked.”
- **Add a status indicator** — “Use $vpn-egress-guard to add a read-only status indicator using vpnctl status --export. Test ready, locked and unknown with synthetic data.”
- **Optional for NixOS users** — “Use $vpn-egress-guard to import the module in my NixOS configuration, keep it disabled and evaluate the result without switching.”

The skill keeps the walkthrough offline and separates development from
host activation. No live credentials are needed.

## How access is controlled

| Component | Responsibility |
| --- | --- |
| `vpn-egress-guard-init` | Installs a default-drop policy before networking starts. |
| `vpn-egress-guard-daemon` | Accepts authenticated local commands, selects an exit and checks the path. Tailscale operates the tunnel. |
| Network worker | Independently validates the request, updates nftables and reads the rules back from the kernel. |
| `vpnctl` | Validates offline examples and sends operator requests to the controller. |

A new selection requires confirmed closure. In the default **auto** mode the
controller selects and verifies by itself after a start, a network change or a
failed check. In **manual** mode it waits for an operator command. `vpnctl lock`
stays locked in both modes, even across a restart. Reading status never renews
a grant. See [profile modes](docs/profile.md#automatic-and-manual-mode).
If the worker is unavailable, enforcement is **unknown**.

The controller aims to recheck every three seconds. Traffic can pass through
a changed exit before the next check detects it. The design requires grants
to expire within ten seconds of the **oldest observation's start**, assuming
an intact, qualified base policy and timer. See the [network policy](docs/network-policy.md)
and [network writer](docs/worker.md) for the enforcement details.

## Live operation and privacy

The guard is experimental and disabled by default. The supported provider is [Tailscale's paid Mullvad add-on](https://tailscale.com/docs/features/exit-nodes/mullvad-exit-nodes).
VPN access is purchased separately. Provider approval and host qualification
are still pending.

Verification contacts Mullvad and ipify even while ordinary applications
are blocked. At the target interval, full rounds would send about **220 HTTPS
requests per minute** plus DNS lookups. Addresses, timing and random challenge
names can be correlated. Read the [privacy analysis](docs/privacy.md) before
considering live checks. The guard cannot guarantee anonymity.

The evaluation target is a single NixOS network namespace with systemd,
nftables and Unix peer pidfds on x86_64 Linux. Other architectures,
containers, alternate namespaces, sleep and competing firewall managers are
outside the tested scope. Neither profile grants general access to the LAN,
direct Internet traffic, forwarding or captive portals.

Choose the profile by network configuration and recovery requirements.

* **Static** (default) uses systemd-networkd, a tested console and a narrow
  SSH reply path.
* **[DHCP](docs/installation.md#experimental-dhcp-evaluation)** uses one
  NetworkManager interface and requires local console access with OpenSSH
  disabled. Verified applications can also reach devices in the same tailnet.
  This profile is experimental and remains unqualified.

## Development and review

Run `just` to list the [development commands](CONTRIBUTING.md#development-shortcuts).
Use `just check` for formatting, dependency pins and architecture checks.
`just test` runs Cargo tests and `just bazel-test` runs the Bazel suites.
`just ci` runs the [complete workflow](docs/ci.md), which compares 25 suites
and 166 cases per runner.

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
