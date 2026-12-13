# Administration

Keys, accounts, the audit trail, backups and sites. The **Audit** tab holds more than its name suggests: the audit log, your own password, backups, accounts, invite links and roles.

Full detail: [Security](../security.md), [Operations](../operations.md), [Disaster recovery](../disaster-recovery.md).

## Key vault and bindings

SSH private keys live encrypted in the database, under a secret that is never stored there.

![Keys panel](../images/features/panel-keys.jpg)

1. **Generate a key** (ed25519 or RSA 4096). The private key is made in the vault and never leaves.
2. **Install on a host** runs `ssh-copy-id` with the host user's password once, and checks that key login works.
3. **Bind** it. A binding says which key and user may reach which host, glob or CIDR, and for what: `scan`, `checksum` or `deploy`.

At run time a key is decrypted into locked memory and given to a short-lived `ssh-agent`. Rotate the secret with `vault rotate-secret`. `vault policy generate-only` refuses imported keys, so a key can't be reused across clients.

Backups never contain the vault secret. **Keep it somewhere else**: without it the vault can't be decrypted.

## Host identity

Hosts are pinned to their SSH host key and machine id. A machine claiming a name in the index is refused, and a changed host key must be confirmed against its fingerprint. A signed deploy runs only on the machine it was signed for.

## Keys added by hand

Scans read `authorized_keys` for root and accounts with UID 1000 and up. `hosts keys` lists them against the vault, and `hosts allow-key` accepts one. Generate-only sites raise an alert for the rest.

## Accounts and sign-in

People sign in at the sign-in service's portal (Authelia, shipped in the stack), with a password and a second factor: a code from an authenticator app or a security key. There are no accounts to make in the web UI and no password to set there. The **Audit** tab lists the people who have used it, with the role their groups give them, and can turn one off here whatever the sign-in service says.

![Accounts](../images/features/panel-accounts.jpg)

A session at the sign-in service lasts 8 hours, or 30 minutes without use. Open pages clear themselves when it ends. Commands on hosts, and anything else that once asked for the password again, ask for a fresh second factor taken in the last 5 minutes. The last enabled admin can't be removed. CLI: `user` (the people the web UI has seen) and `authelia user` (the accounts).

## Sign-in service

The proxy asks the sign-in service about every request before it reaches the app, and tells the app who it is and their groups. Whatever a browser sends in those headers is replaced, and the app believes them only from the proxy. A group gives a role (**Audit** tab, **Roles**, or `authelia groups`), and a person in no mapped group gets nothing. The portal shows the operator's logo, icon and name from the branding settings, and no product's. `authelia init` writes its configuration and secrets, `authelia user add` makes an account, and `authelia migrate` moves the accounts the web UI had. See [operations](../operations.md#the-sign-in-service).

## Break-glass sign-in

When the sign-in service is down or nobody can sign in, root on the machine makes a one-time code (`breakglass --minutes N`) and opens the web UI through a Unix socket that only an SSH forward reaches: `ssh -L 8442:<socket> root@host`. Nothing on a network can reach it. See [security](../security.md#break-glass).

## Roles

An account can do only what its role allows. Built-in roles can't be changed:

| Role | Allows |
| :--- | :--- |
| `search` | File search only |
| `viewer` | Browsing and searching, and reading logs, plans and deploys |
| `operator` | Also scans, plans, scripts, deploys, including destructive ones, deploy setup and Git sync |
| `admin` | Everything, including keys, accounts, settings and raw commands |

![Roles](../images/features/panel-roles.jpg)

**New role** builds a custom one from the permission catalogue (`permissions.py`). High-risk permissions, which can lead to root on hosts, are marked. `hosts.command` is the one that lets someone write raw commands, and only `admin` has it by default. CLI: `role`.

## Audit log

Every connection, scan, sign-in, plan save and deploy is appended to a hash chain, and an HMAC keys it when the vault is unlocked.

![Audit panel](../images/features/panel-audit.jpg)

**Verify chain** or `audit verify` finds an edited, deleted or reordered row. It also tells you about entries written with no key:

![Verify result naming entries written with the vault locked](../images/features/panel-audit-verified.jpg)

That warning appears here because this lab server was started before `vault init` ran, so it had no audit key until a restart. Entries like these could be rewritten by anyone who can write the database. Initialise the vault before the first start, as both install routes do.

## Activity log

`/api/log` merges the audit log, deploy runs, scan jobs, installed-task runs and logs fetched from hosts into one list, with filters and CSV, JSON or text export. CLI: `log`. It has no screen in the web UI.

## Backups and restore

![Backups](../images/features/panel-backups.jpg)

Each night at `STORAGEFORGE_BACKUP_HOUR` the server writes an **essentials** backup and keeps 14. It holds everything a rescan can't rebuild: encrypted keys, users, designs, plans, settings, deploy state and the audit log. A **full** backup also has the file index. Set a host and folder to copy each backup off the machine, and the panel warns until you do. Those copies are encrypted with a key from the vault secret.

`restore` replaces the database, with the server stopped, and refuses another site's backup because a backup holds that site's keys. See [Operations](../operations.md#backups) and [Disaster recovery](../disaster-recovery.md).

## Sites and reset

One install holds one site, usually one client.

- **`site init --name`** names a new site, refuses imported keys and prints the first admin's link.
- **`reset --site-name NAME`** archives this site out of the new one's reach and starts over with a new database, vault and secret. It refuses while the server runs, or while jobs or deploy access remain on the old machines, unless given `--abandon-deployed`.
- **`docker/sf-site`** runs several isolated sites on one machine: `new`, `list`, `up`, `down`, `logs`, `admin`, `reset`, `archive`, `remove`. Each has its own database, vault, secrets, certificate, port and network.
- **`sf-site audit`** reports keys and machines shared between sites. **`sf-site overview`** shows every site's hosts, last scan, open alerts and last backup.

Generated scripts on a named site carry a `# Site:` line. See [Starting a new site](../operations.md#starting-a-new-site).

## Retire a host

**Retire…** on a host's menu, `hosts remove NAME`, or `DELETE /api/hosts/<name>` removes it from search, the graph, the scheduler and alerts. The audit log and deploy history stay. A remote node's tunnel is revoked with its host. It is refused while anything is deployed there or a scan is running.

## Databases

SQLite by default, or PostgreSQL with the `postgres` extra. See [Database](../database.md). The lab runs SQLite only. CI runs the test suite on both.


## Host operations

Open **Host operations** in a workspace to run its StorageForge commands. For example, Moves includes file transfers and archives, while Audit Log & Backups includes backup and restore. Select a host with the CLI installed, fill in the arguments, and choose **Run**. Output and interactive prompts appear in the workspace. Execution requires console access and uses the selected host’s SSH account. Controller maintenance commands belong under Administration.
