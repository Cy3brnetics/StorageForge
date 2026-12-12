# Security policy

StorageForge logs in to machines as root and changes disks, filesystems, firewalls and network devices, so a hole in it is a hole in every
machine it manages. Reports are welcome, and they are taken seriously.

## Reporting a vulnerability

Please report it privately, never in a public issue, pull request or discussion. Either way works:

- **GitHub:** **Report a vulnerability** on the repository's [Security tab](https://github.com/Cy3brnetics/StorageForge/security/advisories/new).
- **Email:** [contact@gabemurk.com](mailto:contact@gabemurk.com), with `StorageForge security` in the subject.

Say what you found, how to reproduce it, which version or commit, and what an attacker would need (an account and which role, an enrolled
host, a network position). A proof on throwaway machines is better than one on real ones; please don't test against machines that are not
yours.

## What happens next

StorageForge is maintained by one person, so these are targets, not guarantees:

| Step | Target |
| :--- | :--- |
| Acknowledge your report | 7 days |
| Say whether it is accepted, and how severe it is | 14 days |
| A fix for a critical or high-severity issue | 30 days after it is accepted |
| A fix for anything else | the next release |
| Public disclosure | once a fix is released, or 90 days after the report, whichever comes first, unless we agree otherwise |

You will hear how it is going at each step. A vulnerability that is being exploited goes ahead of everything else.

When a fix is released, it gets a **GitHub security advisory** (with a CVE where it qualifies), an entry in the [changelog](CHANGELOG.md),
and credit to you unless you'd rather not be named. There is no bug bounty.

## Supported versions

| Version | Security fixes |
| :--- | :--- |
| The newest release (`vX.Y.Z`, see [Releases](https://github.com/Cy3brnetics/StorageForge/releases)) | Yes |
| `main` | Yes: fixes land here first |
| The `mcp`, `proxy` and `mcp-proxy` branches | Yes, as `main` is merged into them |
| Older releases | No: upgrade to the newest |

## What has been looked at

The security audits are in `notebook/` (the newest is `notebook/Audit 2026-11-05`), each with what it read, what it did not reach, and
every finding with its fix. They are partial, and say so. [docs/security.md](docs/security.md) describes the design, including
[what to do if a key may have leaked](docs/security.md#if-a-key-may-have-leaked).

StorageForge is provided under the [Apache License 2.0](LICENSE) with no warranty of any kind and no liability (sections 7 and 8). Its
security features are designed to reduce risk, not to rule it out: keep backups, and a way into each machine that doesn't depend on it.
