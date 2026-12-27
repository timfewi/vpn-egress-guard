# Managed selection and verification

A profile enables **only** the Tailscale Mullvad integration. The controller
uses Tailscale's Unix LocalAPI. Provision a root-owned service and grant its
operator capability to the isolated controller account only. Ordinary users,
observers, researchers and the network worker must not be Tailscale operators.
Constrain access to the socket independently. The operator capability may also
allow other preferences outside this program: the controller is trusted. The
HTTP client checks the kernel peer UID, limits headers and decoded bodies
(1 MiB) and allows 750 ms including connection and reading. No HTTP over TCP
is used for control. Failure to authenticate, parse or meet a deadline fails
closed. There is no raw API forwarding.

## Identity and intent

* Require Running and the reviewed version branches 1.102 (patch 3 or later),
  1.104 (4+) or 1.106 (5+). This is a compatibility allowlist, not a claim that
  these versions remain secure. Review security updates before deployment.
* List online exit options with a unique stable ID and exactly one DNS label
  under `mullvad.ts.net`. A handle identifies an entry, not authority. Discard
  old handles on failed refresh and re-list after restart. Match exact full
  names or short labels, not partial strings.
* After confirmed closure check the current catalog again. Pin by stable ID
  or request automatic selection. Only mask the required exit preferences,
  clear explicit exit IP, disallow LAN access and require managed DNS. A
  successful PATCH is insufficient. Read preferences back separately. Never
  silently substitute another peer for a pin. Automatic selection can choose
  an ineligible peer, which cannot receive a grant.
* Around each check compare the online selected ID and canonical label,
  preferences, supported version, effective paths and resolver. A change
  invalidates the snapshot, including a change between two eligible exits.
  Close before selecting again. List results are private to authorized local
  operators. Logs and public status must contain none of this information.

## Intended contacts, not an online test

The three-second target is measured between verification starts, not between
successful renewals. A complete round makes up to eleven HTTPS requests in
parallel groups, with two seconds per request and 2700 ms for the group:

| Service | Calls per complete round | Purpose |
| --- | ---: | --- |
| `am.i.mullvad.net` | 2 address checks + 1 configuration | Check both address families, exit flag and exact relay. Obtain DNS challenge suffix. |
| `api64.ipify.org` | 2 | Independent plain IP response on each family. Require equality with provider report. |
| Random single-use names under a `dnsleak.` domain within `mullvad.net` | 6 | Three challenges per family. Every nonempty answer set must identify only plausible public, provider-attributed resolvers. |

Use the qualified system resolver, validate a public unicast target for each
family, pin it for the connection and bind both source and device. Check TLS
hostname and trust roots with the explicit AWS-LC configuration. No redirects,
proxies, plaintext fallback, persistent connections, key logging or alternate
resolver. Reject status errors, malformed replies, ambiguous families and
bodies over 16 KiB, including chunked replies. DNS answers must be attributed
to the provider, **not** to the same relay name. They sample resolver behavior,
not all applications. A changed route, conflicting fallback or missing
observation is a denial, never a partial success.

The tunnel service separately contacts its control plane, relays, peers and
resolvers. HTTPS observers learn the exit address, timing, hostname and TLS
metadata. DNS observes names and unique labels. Validate endpoint contracts,
rate limits, the TLS chain, the installed resolver, tunnel operator access and
provider behavior in isolation before enabling. No probe or credential is
needed for the in-memory tests. A verified interface does not prevent an
exit rotation during a valid lease or prove the path taken by every packet.
