# Packet and route contract

One qualified host namespace with static uplink `uplink0`, TUN `tailscale0`
and loopback. Reserve the service accounts in the host module. Grant neither
raw sockets nor packet marks to ordinary users. No competing firewall, VRF,
UID rules, forwarded traffic, split defaults, accepted subnet routes, alternate
links, untrusted local proxy, alternate NSS service or early networking. The
experimental profile replaces the uplink rows as described in
[DHCP additions](#dhcp-additions). Reject an unqualified topology rather than
adding broad exceptions.

## Output inventory

This is the entire allowlist. Each line is outbound only. Both families apply
unless noted. `policy::rules` describes ordinary output. The renderer also
uses `Links::handshakes` for the two stateful exceptions below.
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
| Root SSH socket in `vpnrecovery.slice` | tailscale0 to just the preauthorized peer's two tailnet addresses | TCP source 22, conntrack reply direction and established | Base, connected SSH replies only. |
| UID zero, matching listener observation | tailscale0 to the configured same-family recovery peer | TCP source 22, exactly SYN and ACK, conntrack reply and established, same inverse key | At most two seconds per observation. Never an application grant. |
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
| Approved SSH response (connected or witnessed handshake) / approved transport bootstrap | yes | yes |
| Arbitrary SSH peer, generic reply, forwarding | no | no |

## DHCP additions

The [DHCP profile](profile.md#experimental-dhcp-wiring) uses the reviewed interface
in place of `uplink0`, omits both SSH rows and the fixed transport list, and
adds these rows:

| Socket identity | Exact scope | Protocol | Lifetime and reason |
| --- | --- | --- | --- |
| Root Tailscale service in `vpntransport.slice` | physical link, any IPv4 host (not `0.0.0.0/8`, `127.0.0.0/8` or `224.0.0.0/3`) | UDP **source** 41641 | Base, WireGuard to exits on any port, STUN and direct peers, also on the local network. |
| Same tunnel service | physical link to public IPv4 unicast only | TCP 443 | Base, control and relays. |
| Same tunnel service | tailscale0 to `10.64.0.1` and `fc00:bbbb:bbbb:bb01::1` | UDP/TCP destination 53 | Base, provider DNS inside the tunnel. |
| Ordinary local processes | tailscale0 to `100.64.0.0/10` and `fd7a:115c:a1e0::/48` | TCP/UDP except destination 53, 853 | Lease, devices in the same tailnet. Restrict them with the tailnet ACL. |
| Ordinary local processes | lo to the same two ranges | TCP/UDP except destination 53, 853 | Base, the device's own tailnet address. The kernel delivers it locally. |
| NetworkManager in `vpnmanager.slice` | physical link to broadcast and the router | UDP 68 to 67 | Base, address renewal. |
| One reviewed local user | physical link to the router | TCP 80, 443, 8080 | Separate timed key, router administration. |

The module requires `services.tailscale.port = 41641`. Only a root process in the
tunnel slice passes the source port rule. Applications never gain direct LAN
or Internet access. ICMP, and therefore ping, stays blocked. The tunnel
service has no physical IPv6 path.

## Listener evidence, not an inbound permission

With valid wiring only, a separate filter chain `recovery_observe` at input
priority 10 observes a **bare SYN** to TCP 22 arriving on `tailscale0`
from the configured family peer. Require original direction (0), new state
(mask 8), flags exactly 0x02 and the level-1 `vpnrecovery.slice` socket.
Its only action is to **add**, not update, the destination address, TCP
source port and conntrack ID, in that order. The chain has neutral accept
policy, no accept rule and cannot override a drop in another base chain.
Neither inbound authorization nor SSH authentication is the guard's job.

Each of `recovery4` and `recovery6` holds at most 128 dynamic timeout keys,
each for two seconds. A SYN-ACK (flags exactly 0x12) may lack the connected
socket match. Require the complete second SSH row above, looking up the
source address, destination port and conntrack ID in the matching family
set. No generic established, marks, payload or other port exceptions. No
userspace request can insert or renew a key. See the [limits](threat-model.md#recovery)
before treating even a successful connection as evidence of availability.

## Transport dispatch

For `n` endpoints the flat decision model has `4 + 3n` transport rows:
four bootstrap accepts and three literal service accepts per endpoint. The old
graph repeated the same socket lookup on each row, up to 196 times. Resolving
all these cgroups during a single numeric listing could exceed even the whole
write budget. The installed graph instead has **one** `jump transport`, at the
first transport row. Only `uplink0`, UID zero and a level-1 `vpntransport.slice`
socket together reach that regular chain. Its leaves preserve family, exact
address, protocol, destination port, verdict and original row label in order.
It has no hook or policy. A miss returns to the next output rule, not to an
accept. Moving later transport tests here cannot skip a denial: intervening
rules are also conditional accepts and have no side effects. In particular
a non-DNS service on a bootstrap-only address gets no
exception. Forwarding still has no rules. `goto`, a second entry, changing the
guard or moving any leaf out of the chain invalidates the entire observation.

The DHCP graph adds a second entry, `jump upstream`, for the tunnel service's
provider DNS on `tailscale0`. The same rules apply to that chain. It keeps the
whole DHCP graph at four socket selectors.

The static graph has 20 output rules (including the jump), two input rules and at most
196 leaves, with five socket selectors in all. At most 39 address characters, five port digits,
three label digits and 20 handle digits suffice. Budget 128 bytes per batch
leaf (longest is 127 including newline), 160 per numeric text leaf and 512
per single-line JSON leaf with normal nft spacing. Even allowing 8 KiB for the
rest of the batch, 32 KiB per listing for fixed rows, metadata and lease,
and 160 bytes per witness for two full sets (40 KiB), each is below 172 KiB.
Excessive padding or unexpected formatting never
increases the hard 512 KiB per-view limit. Constant socket work does not make
parsing, rule installation or per-packet chain traversal constant time. Check
latencies with actual slices and maximum wiring before enabling.

`guard-sim` alone accepts `{"kind":"policy_text","links":...}`. For example,
pipe `python3 -IB -c 'import json; print(json.dumps(dict(kind="policy_text",
links=json.load(open("tests/fixtures/native.json"))["links"])))'` to the
test driver. Expect one JSON string with the full closed replacement batch,
or `false` for invalid wiring such as an empty list. No table is installed.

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
every link, rule or default route change, even if a later sample looks
identical. Validate address messages and routes with a longer prefix but do not
close for them: a DHCP renewal and a new peer route are routine, a lease only
opens `tailscale0`, and each check samples the complete path again. An unprivileged kernel that
will not report the requested routes is unsupported, not a reason to grant
the verifier network administration capability.

Require one nameserver, either `100.100.100.100` or `fd7a:115c:a1e0::53`, in
regular root-controlled `/etc/resolv.conf`. Reject fallback, search options,
symlinks and other directives. Require that same resolver view for all apps
and the verifier, including NSS. Reject caching stubs or split DNS outside
this contract. The tunnel service's separate bootstrap resolver is not an
application fallback.

A name service daemon such as nscd sends lookups under its own UID. Before a
lease only the verifier UID may query the resolver, so the first check could
never pass. The controller unit therefore sees an empty `/var` with only its
state directory. The C library finds no daemon at `/var/run/nscd/socket` and
queries the resolver itself. Applications may keep using nscd, which works once
a lease is active. The [Debian lab](../qualification/README.md#debian-name-lookup-lab)
covers both cases.

Encrypted application DNS hidden inside allowed data is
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
names, families, drop chains at priority 10, timeout set, every expression,
label and verdict. JSON declarations precede rules grouped in chain order:
output, forward, then transport and recovery_observe when wired, or transport
and upstream in the DHCP graph. There is no
implicit output accept or forward exception.
No wiring means the same drop chains and set but **zero** rules. Base installation
requires an empty or absent lease element list. No identified baseline means no grant.

* Limit each view to 512 KiB. Require integer-only JSON. Reject duplicate keys
  at any depth, unknown fields, unrecognized operators, aliases, expression
  reordering or extra rows. JSON whitespace and object key ordering do not
  matter. The release nickname is informational but must be stable across
  live reads. Handles must be positive, unique by kind and stable in later
  listings. An explicit reset establishes new handles after a fresh full check.
  The structural parser can inspect headerless test fragments, but they cannot
  establish or match a live baseline. Compare both identified bases, including
  handles, row by row. For recovery replies require integer direction `== 1` and state
  `in 2`. Only the aligned last two IPv4 exclusions, `224.0.0.0/4` and
  `240.0.0.0/4`, are coalesced to `224.0.0.0/3`. This covers the same final
  one-eighth of the space. Require every other prefix in order.
* Match the complete ASCII text against the validated JSON: table, sets,
  output chain and rules, empty forward chain, then the private transport
  and listener observation chains when wired, including declarations,
  braces, comments and corresponding handles. JSON omits the cgroup level.
  Require `socket cgroupv2 level 1` with the expected quoted slice at the
  exact position on each applicable line. Require `ct direction 1 ct state 0x2`
  on replies and `ct direction 0 ct state 0x8` on observations. Ignore only blank lines and leading or trailing spaces
  and tabs. A substring, adjacent rule or comment cannot supply a selector.
* At 150 ms per command, a reset plus three reads budgets 600 ms, inspection
  alone 450 ms. A failed command may take another 150 ms to reap. Do not
  abandon a helper to meet the aggregate deadline. Check elapsed boot and
  awake clock continuity and require completion strictly before 2,000 ms.
  A partial or contradictory read means unknown, not confirmed closure.
  This is not an atomic snapshot. A change and restoration between samples
  or a change after the last read can evade detection.
* Listener observations can arrive or expire independently at any point in
  a bracket, even immediately after a reset. Require the exact set schemas,
  handles and rules throughout. Validate each set's volatile contents in **each**
  view before excluding them from base comparison. Absent or empty is fine.
  Check family, nonzero 16-bit port, unsigned 32-bit ID, typed tuple uniqueness,
  capacity and 0 to 2 whole seconds remaining. Zero may mean a fraction of a
  second, never proof of a lease. Reject omitted expiry, extra fields or other
  units. Text may wrap after a comma. A table replacement destroys all old keys.
* For these two recovery sets, nftables 1.1.7 can report an allocation
  `count` in JSON and append a tab and `# count N` to the `size 128` line.
  Expired entries may still occupy slots after their keys disappear.
  Validate each reported count separately as an integer from 1 through 128
  covering at least the visible entries. Never require counts to match
  across samples or use them as evidence of a handshake or a lease.
* For the application lease require exactly one named element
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

`tests/fixtures/closed.json` is an inert legacy ungrouped example with explicit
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
