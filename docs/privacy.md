# Privacy of exit verification

Offline explanation reads supplied evidence without contacting a provider. Live verification generates traffic even while ordinary applications are blocked. While rechecking an active selection, the controller targets three seconds between starts. Selection and explicit verification can also trigger checks. Reading status or restarting does not renew access.

## What leaves the machine

A complete round makes up to eleven HTTPS GETs, plus system resolver lookups:

* `am.i.mullvad.net`: `/json` over IPv4 and IPv6 for the observed address and relay, plus `/config` for the DNS challenge domain.
* `api64.ipify.org`: `/` over each family to compare the observed addresses independently.
* Mullvad DNS challenges: three per family, each using a fresh random label under a validated `dnsleak.` subdomain of `mullvad.net`. A GET to `/` on that name checks resolver attribution.

HTTPS services see the connecting address, request, timing and TLS metadata. The address is what the check measures, not necessarily the intended exit. DNS infrastructure can observe queried names and timing. A unique label can link a lookup to its HTTPS request. Repeated rounds may be correlated. Tailscale separately communicates with control services, relays, peers and resolvers. These checks do not establish anonymity or cover every application's DNS behavior. Confirm service terms, request limits and external retention separately before enabling.

## Local visibility and deletion

The controller processes peer identities, preferences, routes, addresses and probe replies in memory. Operator `list` exposes candidate names and handles. Control health reports phase and remaining lease seconds. The read-only status file contains version, a boot-specific tag, elapsed issue and expiry times and state. Readers can correlate updates within a boot. `status --export` prints only state. Validity ends within 1500 ms and, for ready, no later than the grant. Expiry means unknown, not file deletion. Updates replace the file atomically.

`intent.json` records automatic or pinned selection, never evidence or grants. It may survive a crash but is discarded, not replayed, at startup. Treat a pin as sensitive. Use `vpnctl lock` and check both closure and intent removal. If removal fails, resolve it before restart. Clearing intent does not erase the administrator's profile, tunnel preferences or external records. For cleanup, keep enforcement closed and stop the publisher before removing residual runtime status.

Worker alarms use fixed messages. Journal retention, backups and captured CLI output are controlled separately. Restrict access and expire or delete copies under local policy. Do not publish raw logs, lists, profiles, status files, probe replies or captures. Reproduce reports with synthetic values instead.

## Contact budget and boundaries

At the 3000 ms start target, uninterrupted full checks imply about 220 HTTPS
requests per minute (120 fresh names) before manual requests. This is a
planning rate, not a measurement or provider permission. Resolver lookups,
retransmission and traversal can generate additional packets. The client
uses pinned WebPKI roots with no dynamic trust or external certificate lookup.
LocalAPI, Unix control and kernel route lookups are local. Only the tunnel
service may use the reviewed physical bootstrap DNS and fixed transport
addresses for control, relay and traversal. SSH replies go to one approved
peer. Link-local discovery is visible to the adjacent network. Compare the
actual packet inventory on both sides. A browser with another resolver,
namespace or proxy is not qualified by the controller's checks.
