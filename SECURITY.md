# Security and reporting

**Experimental. No supported production release.** Do not enable this on a
machine you depend on. A missing filter, a privileged compromise or an
unqualified startup path can defeat the policy. Even on a qualified host the
exit can change before it is detected. Read the [threat model](docs/threat-model.md)
and [recovery procedure](docs/recovery.md).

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
