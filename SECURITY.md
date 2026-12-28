# Security and reporting

**Experimental. No supported production release.** Do not enable this on a
machine you depend on. A missing filter, a privileged compromise or an
unqualified startup path can defeat the policy. Even on a qualified host the
exit can change before it is detected. Read the [threat model](docs/threat-model.md)
and [recovery procedure](docs/recovery.md). Use the [operator runbook](docs/operations.md)
to distinguish a stale research view, a failed lock and a verified closed
table. Do not retry a selection to diagnose an alarm.

## Report privately

Sign in to GitHub and [report a vulnerability privately](https://github.com/timfewi/vpn-egress-guard/security/advisories/new).
You can also open the repository's [Security tab](https://github.com/timfewi/vpn-egress-guard/security)
and choose **Report a vulnerability**. The project maintainer is
[@timfewi](https://github.com/timfewi). GitHub also grants access to
authorized repository security administrators.

Keep the details out of public issues, pull requests, discussions and CI logs.
If the form is unavailable, retain the details privately until you can use
the form or independently confirm another private channel with the maintainer.

Use a minimal synthetic example with the affected version, relevant command,
expected and actual states, and possible impact. Never send live credentials,
peer lists, account identifiers, raw captures, policies, real addresses or
unredacted logs. Do not test a suspected leak against a production system.

## Triage and coordinated disclosure

The maintainer reviews the report in GitHub's private advisory thread,
checks the affected revisions and impact, and may ask for a smaller
reproduction. Priorities include unexpected traffic while locked, loss of
recovery access and disclosure of private data. Use the same thread for
follow-up, mitigations and coordination of a fix and disclosure date.
Discuss any public credit with the maintainer before disclosure.
The project has no guaranteed response or remediation time.

## Operator response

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
