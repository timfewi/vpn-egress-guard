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

* Require Running and **1.106.5** or **1.106.6** from the installed LocalAPI, including
  during selection. The codec also covers the historical 1.102.3, 1.104.4
  through 1.104.6 and 1.106.5 through 1.106.7 fixtures. Reject suffixes,
  prereleases and unknown patches. Compare the actual pinned response before
  qualification. The version string alone neither authenticates the binary
  nor establishes patch security.
* List online, non-expired exit options with a unique stable ID and exactly one DNS label
  under `mullvad.ts.net`. A handle identifies an entry, not authority. Discard
  old handles on failed refresh and re-list after restart. Match exact full
  names or short labels, not partial strings.
* After confirmed closure check the current catalog again. Pin by stable ID
  or request automatic selection. Only mask the required exit preferences,
  clear explicit exit IP, disallow LAN access and require managed DNS. A
  successful PATCH is insufficient. Read preferences back separately. Never
  silently substitute another peer for a pin. Automatic selection can choose
  an ineligible peer, which cannot receive a grant. In
  [auto mode](profile.md#automatic-and-manual-mode) an automatic selection that fails three
  checks in a row moves to the next eligible exit in name order, after a
  confirmed closure. Repeat a request only if Tailscale's current preferences
  no longer match the wanted exit.
* With `AutoExitNode` set to `any`, an empty `ExitNodeID` or `auto:any`
  can acknowledge a pending selection. Both leave the guard closed. A
  resolved ID must belong to the eligible catalog and stay unchanged from
  the PATCH result to the preference read. A pending ID can resolve during
  that interval. For each verification snapshot, require the resolved ID
  to equal the online `ExitNodeStatus.ID` and match an eligible peer.
  A matching relay label alone cannot identify the selected node. See
  [Tailscale's preference model](https://github.com/tailscale/tailscale/blob/v1.106.5/ipn/prefs.go)
  and [selection logic](https://github.com/tailscale/tailscale/blob/v1.106.5/ipn/ipnlocal/local.go).
* Around each check compare the online selected ID, directory key and canonical label,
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
family (at most 32 returned addresses, reject mixed public and private), pin
it for the connection and bind both source and device. Check TLS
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

## Which paths are observed

`tests/fixtures/topology.json` is constructed data for iproute2 7.3.0, not a
host dump. The supported view is one static networkd namespace, one physical
Ethernet `uplink0`, loopback and the actual `tailscale0` TUN. Check names,
distinct indices, flags, state, TUN kind, absence of masters or alternate
interfaces. Require both managed defaults, host source routes, one directly
connected physical IPv4 /24 and IPv6 /64, one static main gateway per family
(IPv6 link local), local delivery and narrow mesh/link-local plumbing. No
extra tables, noncanonical prefixes, nexthops, subnet or secondary defaults.

The complete ordered routing-policy database in each family is mandatory:

| Priority | Selector | Result |
| ---: | --- | --- |
| 0 | all | local |
| 5210 | `0x80000/0xff0000` only | main |
| 5230 | same mark | default |
| 5250 | same mark | unreachable |
| 5270 | all | 52 |
| 32766 | all | main |
| 32767 | IPv4 only, all | default |

Marked service traffic is distinct from unmarked applications. Rule checks
reject action/selector combinations, masks, extra rows or precedence changes
that could invalidate that distinction. The only early bypass is marked.
Neither unmarked UID can select another rule: after local delivery both must
reach the managed table, which must cover the sentinel and resolver. A UID
range, goto, extra table, different mark, unknown selector or changed priority
invalidates that reasoning. All UIDs must be free of policy-routing exceptions.

### Query and reply are different evidence

A complete sample uses 13 read-only invocations of the fixed system `ip`:

* One `-j -d link show`. Only `ifindex`, `ifname`, `link_type`, `operstate`,
  `flags` and, on the tunnel alone, `linkinfo` (`info_kind: tun`,
  `info_data: {type: tun}`) are reviewed. The constructed example models
  **reduced** links. Unreviewed extra diagnostics in a full host dump are a
  denial. Do not remove them from live evidence or mistake a replay for
  compatibility with an actual device.
* For each family F (`-4` or `-6`), `-j F rule show` and
  `-j F route show table all`. No row filtering. Only the IPv4 managed
  default can explicitly have link scope. Require a separate managed host
  route to each DNS address, local kernel routes for loopback, physical and
  TUN sources, IPv4 loopback /8 and the loopback and uplink broadcasts.
  The TUN IPv6 source is a local /128 (often printed as the bare address),
  not an additional main-table unicast route. Each non-loopback interface
  needs its own kernel `fe80::/64` route, distinct local link-local host and
  local `ff00::/8` multicast route. Neither address may be the gateway.
  The physical source and gateway must not be the public lookup target.
  A different prefix, absent link-local setup, extra source or additional
  main TUN host route needs separate review and fails here.
* Eight separate `-j F route get ADDRESS uid UID` calls: 65534 (representative
  ordinary app) and 39801 (verifier) each to `9.9.9.9` and `100.100.100.100`,
  and each to `2620:fe::fe` and `fd7a:115c:a1e0::53`. One row per request:
  matching `dst`, `dev: tailscale0`, `table: 52`, the local mesh `prefsrc`,
  empty `flags` and absent or unicast `type`. IPv4 must echo the requested
  numeric `uid` and have empty `cache`. IPv6 instead requires `from: "::"`,
  a numeric `metric` and `pref: medium` agreeing with the corresponding route.
  Any UID echo must match. Never synthesize one. Absence only works in this
  IPv6 dialect with both independent queries, agreement on source for both
  destinations and the complete rules and tables above.

These local queries send no traffic. Each response is at most 512 KiB and
4096 rows. Failure to query either UID is not a fallback. A sample is not a trace
of every flow. Privileged marks, forwarded traffic, containers, different
network or mount namespaces, browser proxies, encrypted resolver overrides
and alternative NSS views are outside that claim.

The single managed resolver is read twice per sample through checked root
file descriptors. Bind its metadata as well as value to the controller and
worker snapshots, with fresh comparison during worker audits. Compare gateway,
source, link indices and event token across probes. Even a transient netlink
change invalidates the observation. Kernel liveness, real JSON spellings,
resolver isolation during changes and the actual selected browser path still
require isolated and real-provider observations. If any assumption differs,
remain closed rather than adding permissive aliases.

### Inert path replay

Run `cargo run --locked --offline --quiet --example guard-sim < tests/fixtures/path.json`
in the prepared shell. Expect `true`. Change the IPv6 `from` to a specific
source, omit one UID query or add a selector and expect `false`. The bounded
object has only `kind: "path_observation"` and `snapshot`. Supply `links`, a
`resolver` string and family objects `4` and `6` with `rules`, `routes` and
`lookups`. Each lookup has the requested `uid` and `dst`, plus unmodified
`rows`. Order of queries is irrelevant, not rule precedence. The inert source
consumes each tuple exactly once, with constant resolver metadata and a fixed
non-nil event stamp. No part of this envelope is accepted over live IPC.

Earlier synthetic responses put an IPv4-style UID echo on IPv6, omitted
`from` and did not model the full local and connected routes. The corrected
examples retain the original fault cases. `tests/native_routes.rs` records
the actual argument vectors used by the shared sampler without invoking ip.
