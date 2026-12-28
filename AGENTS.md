# Public repository privacy

Never put private or device-specific data in this repository, even in
untracked or ignored files. Keep real hostnames, interface names, network
addresses, firewall table names, personal paths, credentials, packet captures
and deployment records in private host management outside the checkout.

Name profiles and options after network behavior, independent of hardware
class and deployment history. Use the public project name for installed
services, programs and paths.

Keep the implementation generic. Accept host-specific values through
validated configuration. Use only synthetic data in tests, fixtures,
examples and documentation.

Before staging, committing or publishing, review all changes, including new
files, generated artifacts, commit messages and author metadata. If you find
private data, stop publication and report the issue without quoting the data.
Do not rely on `.gitignore` to prevent disclosure.
