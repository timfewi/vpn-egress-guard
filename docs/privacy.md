# Privacy of exit verification

Offline explanation reads supplied evidence without contacting a provider. Live verification generates traffic even while ordinary applications are blocked. While rechecking an active selection, the controller targets three seconds between starts. Selection and explicit verification can also trigger checks. In auto mode the controller also starts checks by itself after a restart, a network change or a failure, and retries every three seconds until a check succeeds or an operator locks it. This contacts the services below without a command. Use `mode = "manual"` or `vpnctl lock` to prevent it. Reading status does not renew access.

## What leaves the machine

A complete round makes up to eleven HTTPS GETs, plus system resolver lookups:

* `am.i.mullvad.net`: `/json` over IPv4 and IPv6 for the observed address and relay, plus `/config` for the DNS challenge domain.
* `api64.ipify.org`: `/` over each family to compare the observed addresses independently.
* Mullvad DNS challenges: three per family, each using a fresh random label under a validated `dnsleak.` subdomain of `mullvad.net`. A GET to `/` on that name checks resolver attribution.

HTTPS services see the connecting address, request, timing and TLS metadata. The address is what the check measures, not necessarily the intended exit. DNS infrastructure can observe queried names and timing. A unique label can link a lookup to its HTTPS request. Repeated rounds may be correlated. Tailscale separately communicates with control services, relays, peers and resolvers. These checks do not establish anonymity or cover every application's DNS behavior. Confirm service terms, request limits and external retention separately before enabling.

## Local visibility and deletion

The controller processes peer identities, preferences, routes, addresses and probe replies in memory. Operator `list` exposes candidate names and handles. Operator `details` adds the current exit label, the result of each check and the reason for a closure, so a terminal running `vpnctl status` or `watch` displays the exit. The controller keeps only the latest round in memory. Control health reports phase and remaining lease seconds. The read-only status file contains version, a boot-specific tag, elapsed issue and expiry times and state. Readers can correlate updates within a boot. `status --export` prints only state. Validity ends within 1500 ms and, for ready, no later than the grant. Expiry means unknown, not file deletion. Updates replace the file atomically.

`intent.json` records an automatic, pinned or locked choice, never evidence or grants. Auto mode repeats it after a restart, manual mode discards it. Treat a pin as sensitive. `vpnctl lock` replaces the pin with a lock record in auto mode and removes the file in manual mode. If that fails, resolve it before restart. Clearing the choice does not erase the administrator's profile, tunnel preferences or external records. For cleanup, keep enforcement closed and stop the publisher before removing residual runtime status.

Worker alarms use fixed messages. Journal retention, backups and captured CLI output are controlled separately. Restrict access and expire or delete copies under local policy. Do not publish raw logs, lists, profiles, status files, probe replies or captures. Reproduce reports with synthetic values instead.

## Contact budget and boundaries

At the 3000 ms start target, uninterrupted full checks imply about 220 HTTPS
requests per minute (120 fresh names) before manual requests. This is a
planning rate, not a measurement or provider permission. Resolver lookups,
retransmission and traversal can generate additional packets. The client
uses pinned WebPKI roots with no dynamic trust or external certificate lookup.
LocalAPI, Unix control and kernel route lookups are local. Only the tunnel
service may use the reviewed physical bootstrap DNS and transport
addresses for control, relay and traversal. The DHCP profile allows it any
exit, relay or peer address, so peers on the same local network can see
encrypted tunnel packets and their addresses. SSH replies go to one approved
peer. Link-local discovery is visible to the adjacent network. Compare the
actual packet inventory on both sides. A browser with another resolver,
namespace or proxy is not qualified by the controller's checks.
