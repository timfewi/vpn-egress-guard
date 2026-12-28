# Packet and route contract

One qualified host namespace with static uplink `uplink0`, TUN `tailscale0`
and loopback. Reserve the service accounts in the host module. Grant neither
raw sockets nor packet marks to ordinary users. No competing firewall, VRF,
UID rules, forwarded traffic, split defaults, accepted subnet routes, alternate
links, untrusted local proxy, alternate NSS service or early networking. No
DHCP. Reject an unqualified topology rather than adding broad exceptions.

## Output inventory

This is the entire allowlist. Each line is outbound only. Both families apply
unless noted. `policy::rules` is the input for the classifier and renderer.
Base rules last while the managed table is installed. A leased rule additionally
requires an unexpired element for the current interface index. Output and
forwarding otherwise **drop**, including established application flows and
packets that would reach an uplink during reconnection.

| Socket identity | Interface and exact scope | Protocol | Lifetime and reason |
| --- | --- | --- | --- |
| Local processes | lo to loopback addresses only | TCP/UDP except destination 53, 853 | Base, local IPC. No resolver proxy. |
| No socket identity (ND only) | uplink0 to `fe80::/10` or `ff02::/16` | ICMPv6 types 135/136 only, code 0, hop limit 255 | Base, static IPv6 link setup. No IPv4 IP exception for ARP. |
| Root Tailscale service in `vpntransport.slice` | uplink0 to the configured bootstrap resolver per family | UDP/TCP destination 53 | Base, resolve control endpoints. Use a private resolver view for that service. |
| Same tunnel service | uplink0 to the finite, reviewed public transport address set | TCP 443 or UDP 3478/41641 | Base, control, relays and fixed-port traversal. Rotate addresses only through closed reconfiguration. |
| Verifier service UID 39801 | tailscale0 to the built-in Tailscale resolver addresses | UDP/TCP destination 53 | Base, provider and nonce lookups. |
| Same verifier | tailscale0 to public unicast only | TCP 443 | Base, fixed HTTPS probes. TLS and host allowlisting are checked in the controller, not inferred from port 443. |
| Root SSH listener in `vpnrecovery.slice` | tailscale0 to just the preauthorized peer's two tailnet addresses | TCP source 22, conntrack reply direction and established | Base, SSH replies only, including the first SYN-ACK to a new authorized session. Not a generic mesh or established-flow permit. |
| Ordinary local processes | tailscale0 to the built-in resolver addresses only | UDP/TCP destination 53 | Lease, managed DNS. |
| Ordinary local processes | tailscale0 to public unicast only | TCP/UDP except destination 53, 853 | Lease, application Internet traffic. No unrestricted interface pass. |

Service manager credentials describe physical wiring, not a second selection
profile. Require one tailnet peer pair, two public bootstrap addresses and
1 to 64 public transport addresses. No programmable expressions. Restrict the
recovery listener using host authentication and the tailnet ACL. Qualify SSH
peer assignment, socket ownership, cgroup matching, and both existing and new
sessions separately. A broken transport can break this exception too, so require
an independent console. The guard does not configure inbound authentication.

| Dual-stack case, both new and established | Closed | Leased |
| --- | --- | --- |
| App Internet via tunnel / managed DNS | no | yes |
| App uplink, bootstrap DNS, mesh peer, LAN, routed subnet or other resolver | no | no |
| Approved SSH response / approved transport bootstrap | yes | yes |
| Arbitrary SSH peer, generic reply, forwarding | no | no |

## Path evidence

Read `ip` JSON via the [fixed query and reply contract](provider.md#query-and-reply-are-different-evidence).
Bind both UID-specific requests even without an IPv6 UID echo. Check link
name, index and flags, both table 52 defaults and other tunnel prefixes.
Reject ambiguous routing policy, multipath, explicit subnet routing and
UID-specific rules. Check effective routing and source for an ordinary UID and
the verifier to a public sentinel per family and **both** built-in resolver
addresses, even though only one nameserver may be configured. This is a
local lookup, not a packet. Compare immutable samples before and after probes
and independently at the writer. Subscribe to link, address, route and rule
changes before sampling. Reject interruptions, loss, malformed events and
changes, even if a later sample looks identical. An unprivileged kernel that
will not report the requested routes is unsupported, not a reason to grant
the verifier network administration capability.

Require one nameserver, either `100.100.100.100` or `fd7a:115c:a1e0::53`, in
regular root-controlled `/etc/resolv.conf`. Reject fallback, search options,
symlinks and other directives. Require that same resolver view for all apps
and the verifier, including NSS. Reject caching stubs or split DNS outside
this contract. The tunnel service's separate bootstrap resolver is not an
application fallback. Encrypted application DNS hidden inside allowed data is
not identifiable here. TLS attribution of all nonce responses is necessary
but does not prove future DNS behavior. An interface grant is not peer
attestation. Detection, confirmed closure and expiry have different latencies.
These are offline design constraints, not evidence of kernel packet behavior.

## Independent installation barrier

The guard and worker each replace only `inet vpn_guard` in a single batch.
Under exclusive ownership, reset and inspection require **three** successful
reads with pinned nftables 1.1.7: `-a -j -n list table inet vpn_guard`
(schema 1), `-a -n list table inet vpn_guard`, then repeat the JSON read.
Neither a process exit code nor a hash of the first image is sufficient.
`enforcement/readback.rs` maps policy rows directly to
ordered JSON matches, independently of `enforcement/render.rs`. It compares
names, families, drop chains at priority 10, timeout set, output expressions,
labels and final accept. There is no implicit accept or forward exception.
No wiring means the same drop chains and set but **zero** rules. Base installation
requires an empty or absent element list. No identified baseline means no grant.

* Limit each view to 512 KiB. Require integer-only JSON. Reject duplicate keys
  at any depth, unknown fields, unrecognized operators, aliases, expression
  reordering or extra rows. JSON whitespace and object key ordering do not
  matter. Release nickname is
  informational. Handles must be positive, unique by kind and stable in later
  listings. An explicit reset establishes new handles after a fresh full check.
  The structural parser can inspect headerless test fragments, but they cannot
  establish or match a live baseline. Compare both identified bases, including
  handles, row by row. For recovery require integer direction `== 1` and state
  `in 2`. Only the aligned last two IPv4 exclusions, `224.0.0.0/4` and
  `240.0.0.0/4`, are coalesced to `224.0.0.0/3`. This covers the same final
  one-eighth of the space. Require every other prefix in order.
* Match the complete ASCII text against the validated JSON: table, set,
  output chain and rules, then empty forward chain, including declarations,
  braces, comments and corresponding handles. JSON omits the cgroup level.
  Require `socket cgroupv2 level 1` with the expected quoted slice at the
  exact position on each applicable line. Require `ct direction 1 ct state 0x2`
  on the recovery rows. Ignore only blank lines and leading or trailing spaces
  and tabs. A substring, adjacent rule or comment cannot supply a selector.
* At 150 ms per command, a reset plus three reads budgets 600 ms, inspection
  alone 450 ms. A failed command may take another 150 ms to reap. Do not
  abandon a helper to meet the aggregate deadline. Check elapsed boot and
  awake clock continuity and require completion strictly before 2,000 ms.
  A partial or contradictory read means unknown, not confirmed closure.
  This is not an atomic snapshot. A change and restoration between samples
  or a change after the last read can evade detection.
* Only the single lease element varies. Require exactly one named element
  in all three views on an active read, none on a closed read. Bind the name
  to a [worker-observed](worker.md) numeric index in 2 through INT_MAX.
  Neither the name by itself, the old synthetic integer nor a decimal string
  is evidence. The two JSON residuals must count down or stay level within
  elapsed time plus one resolution margin. The companion must show the same
  name and timeout with a residual between those two values. Timeout and
  positive remaining lifetime are a pair, not independently guessed. Accept
  1 through 8 whole seconds (allow 1000 ms error either way) or whole seconds
  in milliseconds from 1000 through 8000 (20 ms error allowance). Reject
  ambiguous small millisecond residuals, overlong values or missing fields.
  The writer also checks the requested TTL, index, expiry and original deadline.
  These are **qualification assumptions**, not measurements. Verify native
  units, resolution, kernel rounding and time to effective installation on the
  pinned system before enabling. Never compensate for a discrepancy by adding
  time. Unexpected output is enforcement unknown and requires reconciliation.

`tests/fixtures/closed.json` is a synthetic structural example with explicit
socket levels, symbolic conntrack values and unmerged exclusions. It is not
a native observation. Run `cargo run --locked --offline --quiet --example guard-sim
< tests/fixtures/closed.json` in the development shell. Expect `true`, or
`false` after changing any selector. This operation only decodes stdin. It
cannot invoke nft. Compare the synthetic dialect against actual listings,
including empty, active and expiring sets, cgroup values, conntrack direction,
ND and legitimate control traffic in the isolated lab. A difference blocks
qualification, even if the two offline builds agree.

For a closed numeric replay, supply `guard-sim` one JSON object with exactly
`kind: "nft_observation"`, `links` (wiring), `image` (native JSON), `listing`
(companion text), `continuity: true` and `lease: null`. The offline bracket uses
the supplied image twice. A mismatch or lost continuity returns `false`.
See `tests/support/nft.rs` and `tests/fixtures/native.nft` for an independent
synthetic example. For an active replay replace null with an object containing
integer fields `expected_index`, `index_before`, `index_after`, `ttl_ms`,
`oldest_ms`, `submitted_ms` and `observed_ms`. See `tests/native_lease.rs` for
paired time and identity examples including real drift between synthetic
readings. Only the live adapter takes both independent samples. Neither
operation grants access or reads the host.
