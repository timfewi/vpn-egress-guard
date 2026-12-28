---
name: vpn-egress-guard
description: Build and use vpnctl on Linux to validate VPN Egress Guard profiles, explain offline Tailscale/Mullvad exit checks, or integrate read-only JSON status into an app. Also supports optional NixOS module evaluation.
---

# VPN Egress Guard with `vpnctl`

Resolve the guard checkout relative to [this README](../../../README.md).
Keep its root distinct from the user's target application or host configuration.
If the skill was copied alone, locate the matching source checkout before
using its commands. Follow the target project's conventions for edits and tests.

Choose the requested task below. Run guard commands at the guard root and
target tests in the target checkout. Use synthetic data for development.
The module is experimental. Keep host networking, VPN settings, services
and firewall rules unchanged during this workflow.

## Start with `vpnctl` on Linux

For a first run, follow the [offline walkthrough](../../../README.md#try-it-offline).
The documented build uses Git and flake-enabled Nix on x86_64 Linux.
Nix provides the tools. No NixOS module, service or VPN account is required.
The build can download dependencies.

```sh
nix develop --no-update-lock-file --command just build
target/debug/vpnctl --help
target/debug/vpnctl profile validate --offline examples/profile.example.toml
target/debug/vpnctl explain --offline examples/evidence.json
```

- Expect the CLI usage, then `valid` for the profile and `ready` for the evidence.
  Use the explicit binary path to avoid picking up another version from PATH.
- For a separate firewall simulation, run `nix develop --no-update-lock-file --command just demo`.
  This invokes `guard-sim`. Its `true` result describes only the closed fixture.
- Change one field per temporary copy of [the original evidence](../../../examples/evidence.json).
  Setting `dns` to false or `age_ms` to 10000 should independently yield
  `locked`. Compare stdout and exit status. Both verdicts exit successfully.
- If a check fails, report the failing command and sanitized result.
  Keep the original fixtures intact. Never infer live health from a demo.

## Integrate `vpnctl status --export` into an app

Use the file-based export for a read-only indicator. Without a fresh,
trusted summary it returns `{"state":"unknown"}`, even after a successful
offline walkthrough. Plain `vpnctl status` requires an authorized connection
to a running controller and prints a view for people in a terminal. Never
substitute it for the export in an app.

Read [the status contract](../../../docs/status.md) and locate the target's
existing process runner, state model, UI and test harness. Implement the
smallest change that carries a fresh observation to the requested surface.

1. Put a narrow adapter around the trusted installation's `vpnctl status --export`.
   Use an argument vector, a bounded timeout and an injectable runner. Test
   with a fake runner. Do not start a daemon or require a working VPN.
2. On success accept a single JSON object with one `state` field whose value
   is `ready`, `locked` or `unknown`. For example, `{"state":"ready"}`.
   Treat a missing executable, timeout, nonzero exit, malformed output,
   unexpected fields or unsupported state as `unknown`.
3. Display the observation as informational. The CLI validates the redacted
   file and exports no expiry timestamp. Refresh on demand and invalidate
   stale or failed reads. Never extend a previous `ready` after a failure or
   use it to authorize traffic. Avoid exposing raw output in logs or UI.
4. Test all three states, broken output, unavailable commands and a transition
   from `ready` to failure. Verify that only the export command is requested.
   Run the target's tests and check the rendered view when applicable.

Keep the application independent of the control socket. The export path
needs no operator commands, peer lists, credentials or automatic retries of
selection. If an installed CLI is unavailable, ship the tested adapter with
an honest unavailable state and document that live integration is unverified.

## Optional NixOS module evaluation

Use this section only when the user asks to integrate the host module.
Skip it for CLI use and application development. The goal is to verify the
module import while leaving the host's network policy unchanged.

Read [the installation contract](../../../docs/installation.md) and inspect
[the module](../../../nix/module.nix) and [evaluation checks](../../../nix/checks.nix).
Identify the intended host and existing flake input conventions. Reuse an
existing pin or pin the reviewed source revision. Avoid unrelated lock updates.

For a flake input named `vpn-egress-guard`, the entry in the target's
`nixosSystem` modules list is `inputs.vpn-egress-guard.nixosModules.default`.
Keep `services.vpnEgressGuard.enable = false;` in the target module. If the
target already enables the service, do not silently disable or replace it.
Report the existing configuration and clarify the requested migration.

Evaluate the guard's disabled check with
`nix eval --no-update-lock-file --raw .#checks.x86_64-linux.disabled.drvPath`.
In the target flake, replace `HOST` with the actual configuration name and run
`nix eval --no-update-lock-file --json .#nixosConfigurations.HOST.config.services.vpnEgressGuard.enable`.
Expect `false`. Run the target's evaluation checks and review the diff for
unexpected changes to units, firewall ownership and unrelated pins.

Stop at evaluation. The Cargo build and synthetic review fixtures cannot
supply deployment artifacts. Live deployment requires independently reviewed
optimized Bazel artifacts, [qualification](../../../docs/qualification.md),
[recovery](../../../docs/recovery.md) and the [release gates](../../../docs/release.md).
Keep real policy files, credentials and approval records outside source control.

## Report the result

List the changed paths, commands run, expected and observed results, and
any missing prerequisites. Distinguish synthetic tests, host evaluation
and live observations. State which remain unverified.
