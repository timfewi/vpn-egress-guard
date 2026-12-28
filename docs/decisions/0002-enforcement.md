# 0002: Separate tunnel control from short-lived firewall grants

**Decision.** Delegate tunnel operation to Tailscale. Before ordinary networking or profile loading, the guard installs and reads back default drop for output and forwarding. It cannot grant access. A writer lock excludes the guard while the private `vpn-egress-guard-daemon --network-worker` process owns runtime changes. Fence that worker before final guard closure. A busy lock is not proof of closure.

The controller handles client requests, Tailscale LocalAPI preferences and external verification without `CAP_NET_ADMIN`. Only the isolated controller account should receive tunnel operator access. It remains trusted for provider evidence. The worker has `CAP_NET_ADMIN` but accepts only typed operations from the authenticated controller, not HTTP, shell commands or supplied rules. It independently checks the enabled profile, session, generation, attempt and path. Selection changes require confirmed closure first.

**Why two representations.** Numeric JSON supports exact structural comparison
but omits the socket cgroup hierarchy level. Require a complete numeric text
listing bracketed by two policy-checked JSON readings. Only the same rule,
order, slice and handle can supply the missing evidence. Reject either view
alone, inconsistent brackets, unsupported formatting and late observations.

**Transport dispatch.** Listing a separate socket selector per endpoint
can exceed the helper deadline. Factor only the common physical root/slice
condition into a single jump. Keep the unhooked destination chain private,
including bootstrap DNS. Check both the sole incoming edge and every leaf
in both representations. Never buy availability by reducing identity checks
or extending the deadline.

**Listener identity.** A socket lookup on a fresh SYN-ACK is not reliable.
Observe the listening slice on a new tunnel SYN and bind only its exact
root SYN-ACK to a two-second inverse-tuple lookup. Keep all connected socket
checks. A blanket reply or SSH source-port permission would trust unrelated
processes. Verify static schemas and rules without demanding that transient
keys stand still. [Residual risks](../threat-model.md#recovery) require a
separate console and real dual-stack tests, not just a successful replay.

**Why leases.** A permanent allow rule with a userspace watchdog could survive both processes. Instead, an atomic nftables update leases the tunnel index under rules that also constrain interface name and destinations. Count 10,000 ms from the oldest observation on `CLOCK_BOOTTIME`, not from installation. Reserve 2000 ms for writing and confirmation. The controller withholds another 500 ms for transit and resampling and rounds down to seconds. The worker checks remaining time again and verifies kernel expiry by readback. Pending checks never extend a lease. An ambiguous write means unknown, alarm and serialized closure retries.

A single privileged daemon would simplify coordination but expose network administration to client and provider parsers. Trusting only the tunnel interface would miss exit changes on the same link. Even with checks targeted every three seconds, traffic can use a changed exit before detection and confirmed revocation. Short leases trade availability during slow checks for bounded residual access only while the base rules and kernel timer remain intact.

**Enablement blockers.** Keep disabled until the exact Linux integration demonstrates exclusive firewall ownership, early boot and shutdown ordering, service isolation, peer lifetime checks, cgroup matching, resolver and route agreement in the application namespace, and independent recovery while locked. Verify dual-stack packets, existing flows, interface recreation, process loss and actual timeout bounds in isolation. Reject competing firewall managers and unsupported namespaces. Suspend requires confirmed pre-sleep closure and fresh verification on wake. A missing table provides no timeout protection.
