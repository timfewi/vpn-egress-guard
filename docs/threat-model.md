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
mutation after the last read. A second firewall owner remains unsupported.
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

Before enabling, qualify an independent console and narrow SSH response path
to an approved management peer for both existing and newly authorized sessions.
Never assume a blanket established-flow exception. On alarm use the console,
isolate the host, stop renewal, re-establish and confirm default drop, diagnose
the policy owner and verify the loaded profile. Restore compatible binaries and
policy together while closed. Never flush to allow traffic. Resume only after
new observations and a confirmed grant. No Direct, router, LAN or portal bypass.
Packet behavior, boot ordering, sleep and recovery require isolated host tests.
