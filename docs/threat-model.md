# Threat model and deployment boundary

**Goal:** keep ordinary local applications in one qualified Linux host network
namespace off the network unless a selected managed exit has fresh, consistent
evidence. Even then permit only the intended Internet path, not every destination
on that interface. Forwarding is out of policy. The installation is disabled by
default. Offline validation and simulation neither install nor attest a guard.

## Trust

Trust the kernel (including the elapsed clock, socket credentials and packet
filter), boot chain, administrator, service manager, privileged tunnel service,
small network worker, early guard and controller. The controller is trusted for
evidence but must not have network administration privileges. Isolate service
accounts, executable paths, state and socket parents from client writes.
Only the designated controller may manage the tunnel via its local API. A user
who can change that service, its socket, routing, or the filter is privileged.

Treat local clients, their environment, saved intent, files, discovery results,
network replies and link events as fallible or hostile. Bound their size and
duration. Authenticate subjects from the kernel, not JSON. Check profile trust
separately from schema validity. Require both the provider and an independent
IP observation, authenticated transport, matching relay, both address families,
resolver attribution and route agreement. Even consistent observations depend
on the trustworthiness of those services and the TLS trust roots.

Trust the pinned nft executable and kernel to report the same namespace
faithfully. JSON and text are complementary representations, not independent
trust roots. Matching handles and ordered rows detect visible replacement
across the bracket, not handle reuse, a change restored between samples or
mutation after the last read. A second owner of the guard table remains unsupported.
The regular transport chain relies on exactly one caller. An extra entry
would bypass the uplink, UID and socket checks, so both representations
must prove the entire graph, not just the presence of the intended jump.

IPv6 neighbour discovery is a packet-shape exception, **not** a kernel UID
attestation. The output hook cannot reliably attribute socketless ND to a
principal. The exception only admits solicitation or advertisement with code
zero, hop limit 255 on the static uplink to link-local unicast or link-scoped
multicast. Forbid untrusted `CAP_NET_RAW`, packet sockets, frame injection,
privileged network helpers and raw socket delegation. Without that separation
this host is unsupported. Validate valid ND and the negative cases on the
actual kernel before relying on IPv6 or recovery.

## Failure envelope

* Start closed **before** ordinary networking, including when policy is absent,
  disabled or malformed. A failed initial guard must block dependent services.
  Refuse overlapping firewall owners, early networking, unsupported resolvers,
  alternate namespaces and unreviewed route/management arrangements.
* Invalidate on a changed profile, exit, link, lost monitor, logout, incomplete
  check, timeout or contradiction. Revoke existing flows too. Missing rules,
  uncertain completion or a failed close mean **unknown**, not locked. Alarm,
  stop new grants and retry closure. A missing table has no expiry guarantee.
* A live grant can outlast an unnoticed peer change. Target checks every three
  seconds, not a three-second safety guarantee. Model detection, dispatch,
  confirmed revocation and the kernel deadline separately. With an intact base
  and qualified clock, expiry is at most ten seconds from the oldest observation
  start, even on controller loss. Interface checks cannot prove the peer used by
  a particular packet. Close before sleep and restart closed on wake. If this
  cannot be ordered and confirmed, suspend is unsupported.
* No protection against compromised trusted components, preboot traffic,
  privileged proxies, arbitrary containers, covert channels, application DNS
  hidden in encrypted payloads or denial of service. This is not anonymity.
  The tunnel provider sees connections. HTTPS address checks and resolver
  challenges expose egress addresses, random query names, timing and frequency
  to the corresponding services. Do not log bodies, addresses or identities.

## Recovery

An initial SYN-ACK may have root credentials and a conntrack reply but no
matching connected socket at output. Move **only** that exception's cgroup
check to the incoming bare SYN's listener. Trust the level-one slice to
contain only the intended root listener. Require exclusive port ownership,
authenticated peer addresses, SSH authentication and reliable conntrack in
this namespace. No alternate listeners, socket handoff, user-controlled
root process, delegated low ports, NAT, untracked traffic or helper-created
expectations. A listener replacement may inherit the benefit of an old key
for up to two seconds. Stop traffic and reset the table before changing
ownership, peer or wiring. A socket lookup is not authentication.

The [key](network-policy.md#listener-evidence-not-an-inbound-permission) is
not a secret or a unique connection certificate. ID collision or reuse
with the same addresses and ports, a replay or a retransmitted SYN-ACK can
match a live key. Adding the same SYN again does not refresh its expiry.
After expiry or a reset, retransmission may fail unless another qualifying
SYN creates new evidence. Exhausting either 128-key set can prevent new
connections, not open a broader permission. Never use these observations
as a lease, device proof or means to extend access.

Exact flags exclude ECN negotiation and other flag variants on this path.
Flags do **not** prove absence of data, validate TCP sequence numbers or rule
out TCP Fast Open. Require Fast Open and data-bearing handshakes disabled
and qualify the actual listener and stack. Ordinary SSH data still requires
the connected root socket in its slice. Unsupported behavior, saturation,
loss of the tunnel or a failed reset may strand recovery. Use total drop
without wiring, report unconfirmed enforcement as unknown, and never fall
back to a broad established or port-only rule.

Before enabling, qualify an independent console and narrow SSH response path
to an approved management peer for both existing and newly authorized sessions.
Never assume a blanket established-flow exception. On alarm use the console,
isolate the host, stop renewal, re-establish and confirm default drop, diagnose
the policy owner and verify the loaded profile. Restore compatible binaries and
policy together while closed. Never flush to allow traffic. Resume only after
new observations and a confirmed grant. No Direct, general LAN or portal bypass.
Packet behavior, boot ordering, sleep and recovery require isolated host tests.

The [DHCP evaluation](installation.md#experimental-dhcp-evaluation)
additionally trusts the NetworkManager service, the narrow router rule and
the local console. It omits recovery SSH. Assume hostile DHCP and reused
gateway addresses. A lease bounds router access but cannot identify the
access point, prevent traffic to a lookalike router or detect a network change that
produces no monitored network event. Do not send sensitive information over
plain HTTP. Verify physical link and DNS behavior with independent captures.
