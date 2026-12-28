# Security and reporting

**Experimental. No supported production release.** Do not enable this on a
machine you depend on. A missing filter, a privileged compromise or an
unqualified startup path can defeat the policy. Even on a qualified host the
exit can change before it is detected. Read the [threat model](docs/threat-model.md)
and [recovery procedure](docs/recovery.md). Use the [operator runbook](docs/operations.md)
to distinguish a stale research view, a failed lock and a verified closed
table. Do not retry a selection to diagnose an alarm.

## Report privately

No owner-confirmed private reporting route or response commitment has been
provided. **Publication is blocked** until the maintainer establishes and
tests a private channel, names its recipients and documents triage and
coordinated disclosure here. Do not assume a repository reporting feature is
enabled. Do not submit a vulnerability in a public issue, pull request, CI log
or discussion. If you already have an independently authenticated private
channel to the owner, confirm a secure reporting route there first. Otherwise
retain the details privately until one is confirmed.

Use a minimal synthetic example with the affected version, relevant command,
expected and actual states, and possible impact. Never send live credentials,
peer lists, account identifiers, raw captures, policies, real addresses or
unredacted logs. Do not test a suspected leak against a production system.

For an enforcement alarm, use an independent console. Isolate the system,
stop renewal and restore confirmed closure under the exclusive writer.
Unknown is **not** locked. Never clear the firewall or switch to Direct as a
recovery step. Keep diagnostic material restricted and apply the local
[retention policy](docs/privacy.md).

## Evidence and supply chain

Treat an unexpected artifact, helper or policy hash like a failed qualification.
Preserve the previous matched generation under isolation. A passing offline
report cannot authenticate the author, its captures or builder independence.
Invalidate affected approvals on an incident or lost custody. Verify the full
[installation chain](docs/installation.md) and rehearse rollback before any
new operator decision. Do not share reports or low-entropy digests publicly.
