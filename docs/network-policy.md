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
| Kernel | uplink0 to IPv6 link-local or link multicast | ND solicitation/advertisement, hop limit 255 | Base, static IPv6 link setup. No IPv4 IP exception for ARP. |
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

Read `ip` JSON via a fixed executable and argument vocabulary. Check link
name, index and flags, both table 52 defaults and other tunnel prefixes.
Reject ambiguous routing policy, multipath, explicit subnet routing and
UID-specific rules. Check effective routing and source for an ordinary UID and
the verifier to a public sentinel per family and the active resolver. This is a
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
