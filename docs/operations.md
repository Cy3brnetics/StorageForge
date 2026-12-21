# Operations

## Configuration

Everything is set with environment variables. In Docker, put them in `.env` next to `docker-compose.yml`; compose passes the ones it lists.

### Server

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `STORAGEFORGE_DB` | `~/.local/share/storageforge/index.db` (`/app/data/index.db` in the image) | SQLite path or `postgresql://…` URL |
| `STORAGEFORGE_DATA_DIR` | `~/.local/share/storageforge` (`/app/data`) | `known_hosts`, SSH home, SQLite temp files |
| `STORAGEFORGE_VAULT_SECRET` / `_FILE` | required | Unlocks the vault; at least 32 characters |
| `STORAGEFORGE_ENCLAVE` | off | `vm`: the server runs the [key enclave](security.md#key-enclave) itself and does not start without it. `vsock:CID:PORT` or `fc:PATH:PORT`: an enclave something else runs. In Docker, `docker-compose.enclave.yml` sets `vm` and passes `/dev/kvm`; it needs `STORAGEFORGE_KVM_GID`, the group of `/dev/kvm` on the Docker host. Off: the vault's keys are opened in the web app, as before |
| `STORAGEFORGE_ENCLAVE_IMAGE_DIR` | `/usr/share/storageforge/enclave` in the image | With `vm`: the folder `enclave/image/build.sh` wrote (`vmlinux`, `bzImage`, `initramfs.cpio.gz`, `SHA256SUMS`) |
| `STORAGEFORGE_AGENT_IMAGE` | | The [agent's](agent.md) image, by digest: `registry/storageforge-agent@sha256:…`. A tag is refused. Unset, no agent can be installed |
| `STORAGEFORGE_AGENT_IMAGE_SIG` | `image.sig` in `STORAGEFORGE_AGENT_DIR` | The file with the SSH signature of that digest, made by the release key or by a key the operator put on their hosts, with the release key's ML-DSA-87 block after it once the release signers name one (at most 16 KiB). Not a secret. A host runs no agent image without it |
| `STORAGEFORGE_AGENT_DIR` | `/usr/share/storageforge/agent` in the image | Where `storageforge-agentctl` is, for x86_64 and arm64 (`agent/build.sh` writes the folder). The server sends it to a host when the agent is set up there |
| `STORAGEFORGE_VAULT_SECRET_APART` | off | `1`: this server is not given the vault secret, and refuses to start if it is. The [starter](security.md#key-enclave) (`vault starter --watch`) or a person on the Keys page unlocks the key enclave. `docker-compose.enclave.yml` sets it |
| `STORAGEFORGE_ENCLAVE_RUN_DIR` | the runtime folder | Where the server's enclave has its socket and its address file (`enclave.addr`). A starter in another container shares this folder |
| `STORAGEFORGE_ENCLAVE_STEPUP` | | `required`: whoever unlocks the key enclave from here tells it to ask for a [step-up](security.md#key-enclave) before it makes or changes a key, even when the database shows it no enrolled person. Set it where the starter runs |
| `STORAGEFORGE_HOST_SHARE_FILE` | `/etc/storageforge/host_share` | The host's share of the vault key, where the [second lock](security.md#layers) is on (`vault second-lock on`). Readable only by its owner, and kept out of backups of the database and the secret |
| `STORAGEFORGE_ENCLAVE_KEY` | pinned at first contact | The key the configured key enclave has to show for its [channel](security.md#layers), as `vault enclave-pin` prints it. Only for an enclave that something else runs: one the server starts is pinned by the server |
| `STORAGEFORGE_ENCLAVE_VMM` | Firecracker where installed, else QEMU | With `vm`: `firecracker` or `qemu`, to insist on one |
| `STORAGEFORGE_ENCLAVE_IMAGE` | | With `vm`: the image digest to insist on; a different image is not started |
| `STORAGEFORGE_ENCLAVE_SIGNERS` | | With `vm`: an allowed-signers file. The image is started only if its `SHA256SUMS.sig` is signed by a key in it, in the namespace `storageforge-enclave` (`enclave/image/sign.sh`), and, where the file has an `mldsa87` line, with the release key's ML-DSA-87 block too |
| `STORAGEFORGE_VAULT_NEW_SECRET` | | The new secret for `vault rotate-secret` |
| `STORAGEFORGE_SESSION_SECRET` / `_FILE` | random per start | Signs session cookies; at least 32 characters |
| `STORAGEFORGE_SESSION_ROTATE_HOURS` | `24` | How often the session-signing key [changes by itself](security.md#layers). Nobody is signed out by it. `0`: the session secret signs directly, as before 0.5.5 |
| `STORAGEFORGE_KEK_ROTATE_DAYS` | `30` | How often the vault key is derived again and every key rewrapped under it, without anyone handing over the vault secret. `0`: only when `vault rotate-secret` is run |
| `STORAGEFORGE_LISTEN`, `STORAGEFORGE_PORT` | `127.0.0.1`, `8080` (`0.0.0.0` in the image) | Where `serve` listens. `unix:PATH` listens on a Unix socket instead (mode 0660, in a folder of its own that is closed to others), and only whoever can open it, the proxy, is believed for identity headers ([Install](install.md#5-without-docker)) |
| `STORAGEFORGE_COOKIE_SECURE` | `0` (`1` in compose) | `Secure` `__Host-` cookie; needs HTTPS |
| `STORAGEFORGE_PROXY_HOPS` | `0` (`1` in compose) | Trust `X-Forwarded-For` from this many proxies (`2` with another proxy in front of the stack's) |
| `STORAGEFORGE_HOST_LOGS` | `1` | `0` stops scans collecting host journals |
| `STORAGEFORGE_LOG_KEEP_DAYS`, `STORAGEFORGE_LOG_KEEP_ROWS` | `30`, `500000` | How long a host's log lines are kept, counted from when they arrived, and how many per host |
| `STORAGEFORGE_LOG_RATE_PER_DAY` | rows ÷ days: 16,666 | Lines one host may store a day, with one day saved up. Lines over it are counted and not stored, routine ones first, so a flood never costs older lines. At the default a host at its rate fills its rows in exactly its days |
| `STORAGEFORGE_LOG_COUNT_KEEP_DAYS` | `400` | How long the counts per unit, level and 5 minutes are kept: they outlive the lines, and the [anomalies](deployments.md#reporting-alerts-and-drift) are worked out from them |
| `STORAGEFORGE_NETCONSOLE_LISTEN` | off | Where the [netconsole](deployments.md#kernel-messages-over-netconsole) receiver listens for kernel messages over UDP, such as `0.0.0.0:6666`. With compose, publish the UDP port as well |
| `STORAGEFORGE_PROXY_HOST` | none (`proxy` in compose) | Believe those headers only on requests from this host (name or address), not from anything else that can reach the app |
| `STORAGEFORGE_PROXY_TLS_HEADERS` | `0` (`1` in compose, which takes `0` from `.env`) | The proxy named by `STORAGEFORGE_PROXY_HOST` overwrites `X-SF-TLS-Group` and `X-SF-TLS-Protocol`, so believe them: each session's and host report's TLS key exchange is shown and recorded. Takes `STORAGEFORGE_PROXY_HOST` and `STORAGEFORGE_PROXY_HOPS=1`. Only for a proxy that does overwrite them: the stack's nginx, or your own with the lines in [Post-quantum TLS](#post-quantum-tls) |
| `STORAGEFORGE_AUTH_DOMAIN` | required in compose | The name browsers open the web UI by, with a dot in it. The [sign-in service's](#the-sign-in-service) cookie is for it, and `authelia init` writes its configuration from it at each start |
| `STORAGEFORGE_AUTH_DOMAINS` | none | More names people sign in by, on the same port, separated by commas. Each gets a session cookie and a portal address of its own at the sign-in service, with the same accounts, and is a `server_name` of the proxy; the certificate names them when it is made. Names with a dot, no wildcard, no address, none inside another ([Install](install.md#more-than-one-sign-in-name)) |
| `STORAGEFORGE_TS_DOMAIN` | none | The stack's own full name on its tailnet, `<name>.<tailnet>.ts.net`, as the tailscale container's log says it once it has joined (the installer writes it). People then sign in at `https://<that name>` too. Never the tailnet alone, and not a guess. Answered only on the tailscale container's listener, never the LAN port, and while it is not the node's name the container serves nothing on the tailnet (its log gives the line to put here) |
| `STORAGEFORGE_AUTH_TRUSTED` | nothing (and `STORAGEFORGE_PROXY_HOST`'s addresses, when it is set with `STORAGEFORGE_PROXY_HOPS`) | Addresses and networks (`10.0.0.9 ::1`) the identity headers `Remote-User` and `Remote-Groups` are believed from. Anything else that sends them is refused. A set that holds loopback, or a proxy name that resolves to it, needs `STORAGEFORGE_AUTH_PROXY_SECRET_FILE`: `serve` refuses to start without it ([Security](security.md#the-sign-in-proxy)) |
| `STORAGEFORGE_AUTH_PROXY_SECRET_FILE` | none (the compose stack: `/run/sf-secrets/proxy_auth`, made by `init-secrets`) | A file, mode 0600 or 0400, of 32 random bytes or more as base64 or hex (`openssl rand -base64 48`). With it, identity headers are believed only from a request that also carries `X-SF-Proxy-Auth` with this value, which the proxy sets itself. Read once, at start; never logged |
| `STORAGEFORGE_AUTHELIA_DIR` | `<data>/authelia` (`/app/authelia` in compose) | The sign-in service's configuration, secrets, users file and database (the `sf-authelia` volume) |
| `STORAGEFORGE_AUTHELIA_TLS_DIR` | `<authelia dir>/tls` (`/app/authelia-tls` in compose) | Its internal certificate and key (the `sf-authelia-tls` volume, which the proxy reads the certificate from) |
| `STORAGEFORGE_AUTHELIA_URL` | `https://authelia:9091/authelia` | Where the app reaches the sign-in service for [re-confirmation](security.md#re-confirmation) |
| `STORAGEFORGE_BREAKGLASS_SOCKET` | none (`/run/sf-breakglass/breakglass.sock` in compose) | The Unix socket of the [break-glass](security.md#break-glass) web UI. Unset: none |
| `STORAGEFORGE_SCAN_INTERVAL` | off (`6h` in compose) | Rescan bound hosts this often (`90m`, `6h`, `1d`) |
| `STORAGEFORGE_SCAN_WORKERS` | `4` | Hosts scanned at once; further scan jobs wait for a free worker |
| `STORAGEFORGE_INCLUDE_FSTYPES` | | Comma list of normally skipped filesystem types the server's scans walk (e.g. `overlay`) |
| `STORAGEFORGE_RUNTIME_DIR` | `/run/storageforge`, else `$XDG_RUNTIME_DIR` | tmpfs for agent sockets; its path must be short (Unix socket limit) |
| `STORAGEFORGE_BACKUP_DIR` | `<data>/backups` (`/app/backups`) | Where backups go |
| `STORAGEFORGE_COOKIE_SUFFIX` | none | Added to the session cookie's name, for sites sharing a machine (`docker/sf-site` sets it) |
| `STORAGEFORGE_ARCHIVE_DIR` | none (`./archive` for the compose `admin` service) | Where `reset` puts the old site |
| `STORAGEFORGE_BACKUP_HOUR` | `3` | Local hour for the nightly backup and prune |
| `STORAGEFORGE_BACKUP_KEEP` | `14` | Essentials backups kept |
| `STORAGEFORGE_BACKUP_FULL_KEEP` | `0` | Full backups kept nightly (0: on demand only) |
| `STORAGEFORGE_CONFIG_EXPORT_DIR` | unset | Folder for the nightly host configuration bundle; the newest 14 are kept. Mount storage from another machine here |
| `STORAGEFORGE_CHANGE_DAYS` | `90` | Days of file change history kept |
| `STORAGEFORGE_CHANGE_MAX_ROWS` | `2000000` | Most change rows kept, oldest scans dropped first |
| `STORAGEFORGE_FILLS_UP_DAYS` | `14` | Alert when a mount's 30-day trend fills it within this many days |
| `STORAGEFORGE_LARGE_DELETE` | `10000` | Alert when one scan finds this many files gone |
| `STORAGEFORGE_DISK_WARN_PCT`, `STORAGEFORGE_DISK_CRIT_PCT` | `90`, `95` | How full a filesystem is before it raises an alert |
| `STORAGEFORGE_ACCESS_LOG` | `changes` | `all`, `changes` (writes, 429s and 5xx) or `off` |
| `STORAGEFORGE_UPDATE_URL` | unset | The http(s) address of the git repository releases are tagged in. Set: the server reads its tags every six hours and says when a newer release is there. Unset: it asks nothing. See [Updates](#updates) |
| `STORAGEFORGE_UPDATE_CHANNEL` | `main` | Which branch's releases this installation follows: `main`, `mcp`, `proxy`, `mcp-proxy` or `sf-files`. The installer sets it to the branch it installed. See [Updates](#updates) |
| `STORAGEFORGE_REPORT_CA_FILE` | `/run/sf-secrets/tls_cert` in compose | Certificate deployed jobs trust for an `https` report URL |

### Container and scripts

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `STORAGEFORGE_HTTPS_BIND`, `STORAGEFORGE_HTTPS_PORT` | `0.0.0.0`, `8443` | Where the proxy is published |
| `STORAGEFORGE_PROXY_CONF` | `nginx.conf` | The proxy's configuration: `nginx.conf` offers hybrid post-quantum key exchange first and the classical X25519, P-384 and P-256 after it; `nginx-pq-only.conf` refuses clients without a hybrid. See [Post-quantum TLS](#post-quantum-tls) |
| `STORAGEFORGE_SECRETS_GID` | `1000` | Group that can read `keys/`; `init-secrets.sh` writes it to `.env` when yours differs |
| `STORAGEFORGE_SECRETS_DIR` | `./secrets` | Mounted read-only into the `init-secrets` service; it copies what the secret volumes are missing from here |
| `STORAGEFORGE_KEY_IMPORT_DIR` | `./keys` | Mounted read-only; each file is imported as a key at start |
| `STORAGEFORGE_TLS_NAMES` | | Extra names and addresses for the self-signed certificate; used when it is created |
| `STORAGEFORGE_ALLOW_DISK_RUNTIME` | `0` | Let the entrypoint start when the runtime dir is not tmpfs (not recommended) |
| `STORAGEFORGE_EGRESS_PORTS`, `STORAGEFORGE_BRIDGE` | `22 443`, `br-sforge` | For `docker/egress-firewall.sh`; the bridge name is also used by compose |

## Key enclave

What running with the [key enclave](security.md#key-enclave) changes for whoever operates the stack. Built, not lab-tested.

| To | Do |
| :--- | :--- |
| Turn it on | Add `-f docker-compose.enclave.yml` to every compose command and set `STORAGEFORGE_KVM_GID` to the group of `/dev/kvm` on the Docker host (`stat -c %g /dev/kvm`). The first `up` moves the vault secret to the `sf-vault-secret` volume, which the server's container does not mount, and starts the `starter` service |
| See its state | **Keys → Key enclave**, the **Security** overview, or `GET /api/enclave`. The notification center opens when it is locked, locked down, not answering, or counting things it refused |
| Unlock it after a restart | Nothing: the `starter` service does. After a lock-down, or with no starter, a person types the vault secret on the Keys page |
| Read the vault secret, for safekeeping | `docker compose -f docker-compose.yml -f docker-compose.enclave.yml run --rm --entrypoint cat admin /run/sf-vault/vault_secret` |
| Run a command that needs a key | `docker compose … exec storageforge storageforge-index …` asks the server's enclave and needs no secret. `docker compose … run --rm admin …` holds the secret and starts an enclave of its own for as long as it runs |
| Have the enclave check people itself | **Keys → Key enclave → Enroll your password with the enclave**, or `storageforge-index vault stepup-enroll USER` with the password on stdin. Set `STORAGEFORGE_ENCLAVE_STEPUP=required` in `.env` to insist on it whatever the database shows |
| Limit what a stored secret is released for | `vault secret-add NAME --step STEP --for-host HOST [--sensitive]`, `vault secret-policy NAME` to show or change it, `--none` to take the policy off |
| Add the second lock | `sudo install -d -o 10001 -g 10001 -m 0700 /etc/storageforge`, set `STORAGEFORGE_HOST_SHARE_DIR=/etc/storageforge`, then `docker compose … run --rm admin vault second-lock on`. Write down the recovery share it prints, away from the vault secret, and restart the stack. `vault second-lock off` is the way back |
| Move to another machine with the second lock on | Restore the database, put the vault secret in place, then `vault second-lock recover` with the recovery share on stdin |
| Pin an enclave that something else runs | `storageforge-index vault enclave-pin` shows the pinned key; `--renew` after it restarted |
| Rebuild the image after an upgrade that changes the channel | The server says "this enclave image predates the post-quantum channel: rebuild the image" when the enclave answers with an older protocol than its own (4, the hybrid post-quantum channel `Noise_NXhfs_25519+MLKEM1024_AESGCM_SHA256`). An image from before that channel hangs up on the handshake: the server's start, `vault starter`, the Keys page and the crypto inventory then name the old image, not a network problem. Each probe counts as a bad request in the old image and five lock it down, so replace it rather than retrying. Build it again with `enclave/image/build.sh OUT` (the server's own image does this in its build), sign its new `SHA256SUMS` with `enclave/image/sign.sh OUT KEY` where `STORAGEFORGE_ENCLAVE_SIGNERS` is set, set `STORAGEFORGE_ENCLAVE_IMAGE` to the new digest where it pins one, and restart the stack. The enclave makes a new key as it starts and the server pins it, as on every restart |
| Go back to a stack without it | Take the second lock off if it is on. Copy the vault secret out (above) into `./secrets/vault_secret`, then deploy without the file. Nothing stored has changed format, except secrets that were given a policy: take those off first with `vault secret-policy NAME --none` |

What to keep safe now: the vault secret, as before; the host share file, where the second lock is on, which must not travel with the database or its backups; and the recovery share, on paper, away from both.

## Health

`storageforge-index healthcheck` probes `/healthz`; the image's `HEALTHCHECK` uses it. From inside the container or when signed in, `/healthz` also reports the version, database, vault state, worker and user count.

## Backups

Every night at `STORAGEFORGE_BACKUP_HOUR` (the host's local time; compose mounts `/etc/localtime`), the server writes an **essentials** backup and keeps the newest 14. It also does this at start-up when the newest one is more than a day old.

An essentials backup is a fresh database holding everything a rescan cannot rebuild. It is a few MB.

| In essentials | Left out |
| :--- | :--- |
| encrypted keys and bindings, web users, the hosts list, host designs | the file index, folders, scan history and the graph: the next scans rebuild them |
| change plans, move plans, storage tasks | deploy and job run history |
| settings (report URL, alert channels, planner options) | open alerts: re-checked on the next run |
| deploy access, what is deployed where, deployed jobs with their token hashes (so their reports are still accepted) | web sessions: everyone signs in again |
| confirmed host keys, the audit log | |

`backup.ESSENTIAL` and `backup.REBUILDABLE` name every table, and `tests/test_consistency.py` fails when a migration adds a table to neither. A **full** backup is SQLite's online copy of everything, as large as the database.

On [PostgreSQL](#postgresql) both kinds are `pg_dump` custom archives (`.dump`), which need the PostgreSQL client on the controller (the image built with `EXTRAS=postgres` has it). An essentials dump holds the whole schema with the data of the same tables; a full one holds everything. Without `pg_dump` the **Audit** tab says so and offers neither the buttons nor a copy target.

```bash
docker compose exec storageforge storageforge-index backup            # essentials now
docker compose exec storageforge storageforge-index backup --full     # everything
docker compose exec storageforge storageforge-index backup list
```

`POST /api/backups` makes one over HTTP, up to 6 per hour; the **Audit** tab shows the newest backup and can make one. Set a host and folder there (or `PUT /api/backups/target`) to copy each backup off this machine, using the key bound to that host for deploys; a failed copy raises an alert. A backup that fails (`pg_dump` refused, a full disk) answers with the reason and is recorded in the audit log; the half-written file is deleted, and the nightly pass sweeps any `.part` file older than two hours. To rebuild on another machine, see [Disaster recovery](disaster-recovery.md).

### Restore

Stop the server, restore, start it again:

```bash
docker compose stop storageforge
docker compose run --rm storageforge restore /app/backups/storageforge-essentials-20261027-030000.db --yes
docker compose start storageforge
```

Images built before 2026-10-29 don't recognise `restore` and the other newer subcommands in `docker compose run` (see the [audit](audit-2026-10-29.md#container)). Rebuild the image, or add `--entrypoint storageforge-index` after `--rm`. A restore keeps the current database beside it as `index.db.pre-restore-<time>`. After restoring an essentials backup, rescan to rebuild the index.

A restore refuses while a server runs on the database, and refuses a backup of another site (a backup holds its site's keys, so it goes back on that site or on a blank one).

On PostgreSQL, restore a `.dump` (or its encrypted `.dump.enc` copy) the same way, through the `admin` service of the [overlay](#postgresql):

```bash
docker compose -f docker-compose.yml -f docker-compose.postgres.yml stop storageforge
docker compose -f docker-compose.yml -f docker-compose.postgres.yml run --rm admin restore /app/backups/storageforge-essentials-20261027-030000.dump --yes
docker compose -f docker-compose.yml -f docker-compose.postgres.yml start storageforge
```

It first writes a full dump of what is there to the backup folder as `storageforge-pre-restore-<time>.dump`, then drops StorageForge's tables, views and functions and makes the backup's in one transaction: if anything fails, nothing has changed. Other tables in the same schema are left alone. A `.db` file does not restore into PostgreSQL, nor a `.dump` into SQLite.

Backups live in the `sf-backups` volume on this machine. To keep copies elsewhere, add a Moves **mirror** step from `/var/lib/docker/volumes/storageforge_sf-backups/_data` to another host.

## Starting a new site

One install holds one site, usually one client. `reset` moves this install to a new one. It keeps nothing but the certificate, the session secret and the settings in `.env`, including users, hosts, keys and plans.

```bash
sudo install -d -o 10001 -g 10001 -m 0700 archive
docker compose stop storageforge proxy
docker compose run --rm admin reset --site-name "Acme" --yes
docker compose up -d
```

The command prints a one-time link for the first admin, valid for 3 days. Replace `https://<this machine>` in it with the address you use, including the port.

**The archive** (`./archive/<old site>-<time>/`) holds a full backup, the old backups, `known_hosts` and the old vault secret. On PostgreSQL the full backup is a `pg_dump` archive, and the new site is made in the same database: StorageForge's objects are dropped and made again in one transaction with the new site's first rows, so `STORAGEFORGE_DB` stays as it is and a failure leaves the old site in place. `storageforge-index site archive` writes the same archive and changes nothing. Together those are the old client's SSH keys, so move it off this machine. Only the `admin` service mounts that folder, and without Docker `--archive` must be outside the data and backup folders.

**What `reset` refuses:**

- A server is running on the database.
- Deploys, jobs, schedules or deploy access are still recorded. They would keep running as root with nothing managing them: remove them first, or pass `--abandon-deployed`.
- `./keys` still holds keys. They belong to the old client.
- The current vault secret does not unlock the vault, since the archive would be unreadable.

**What it can't do for you:**

- `left-behind.json` in the archive lists what is still on the old client's machines, including public keys in `authorized_keys`. Remove them there.
- Copies on a backup target host and in `STORAGEFORGE_CONFIG_EXPORT_DIR` stay where they are. A named site's bundles go in their own subfolder of that directory.
- Back up the new vault secret.
- Delete `./secrets/vault_secret` if you have one. It holds the old secret, so after a reset the stack refuses to start until it is gone or matches the new one. The archive has a copy.

Outside Docker, or when the secret comes from `STORAGEFORGE_VAULT_SECRET`, set `STORAGEFORGE_VAULT_NEW_SECRET` for the reset. A secret file this command can write gets the new value. Otherwise it says so, and you switch to it before starting the server.

### Several sites on one machine

Each site made with `docker/sf-site` is its own compose stack, with its own database, vault, secrets, certificate, port and network. A fault in one client's stack can't reach another's machines. Allow up to 2 GB of memory for each busy site.

```bash
docker/sf-site new acme --name "Acme Ltd"
```
```bash
docker/sf-site up acme
```

`new` prints the first admin's link, and picks the next free port from 8444 and the next free bridge (`sf1`, `sf2`...). Sites live in `sites/<short name>/`, and the stack from a plain `docker compose up` appears as `default`.

| Command | What it does |
| :--- | :--- |
| `new NAME --name "Client" [--port P]` | make a site; it only takes keys generated in its vault |
| `list` | every site, its address and state |
| `up`, `down`, `logs NAME` | start, stop, follow its logs |
| `admin NAME COMMAND...` | run a `storageforge-index` command |
| `reset NAME --site-name "Other" --yes` | start a new client on it, as [above](#starting-a-new-site) |
| `archive NAME` | stop it and write its archive to `sites/NAME/archive` |
| `remove NAME` | delete its volumes, once archived, after you type its name |
| `audit` | keys and machines shared between sites; exits 1 if there are any |
| `overview [--html FILE]` | every site's hosts, last scan, open alerts, last backup and state |
| `sync` | tell each site what the others use; `new`, `up` and `remove` do this |

`remove` moves the site's folder to `sites/.removed/`, including its archive, which holds its keys and secret. Move that off the machine.

Run the firewall once per site, naming its bridge from `sites/NAME/site.env`: `sudo STORAGEFORGE_BRIDGE=sf1 docker/egress-firewall.sh`. Each site also has its own **report URL** under **Deploy → Reporting and alerts**, using its own port.

`overview` reads each stack through its `admin` service, so it adds no port, token or server. It only shows counts and times. The HTML file is a snapshot, with links to each site's own sign-in; run it from cron to keep it current.

**How sites are compared.** `sync` gives each stack a read-only list of the fingerprints the others use, naming no sites. An imported key on that list is refused, on any site that allows imports. A key or machine that is already shared raises an alert in that site: `crit` for a key, `warn` for a machine, because a machine can change owners and a cloned VM can share host keys. The list is only as fresh as the last `sync`, so run `audit` from cron if sites change often.

### Keys stay with their site

Sites made by `reset` only take keys generated in their own vault. `vault add` and `vault import-dir` refuse, the `./keys` import does nothing, and no command exports a private key, so one key cannot serve two clients. Put a generated key on a host with **Install** in the web UI, which uses the host's password once.

On an existing install, `vault policy generate-only` turns this on, and lists keys that were imported or whose origin is unknown. `vault policy open` turns it off and is recorded in the audit log. This protects clients from each other inside StorageForge. It does not stop someone with Docker access on this machine.

### Keys added by hand

The vault can't refuse a key someone adds to a host directly, so scans look for them. Each scan reads `authorized_keys` for root and accounts with UID 1000 and up, keeping fingerprints and comments. System accounts aren't read, which leaves out `storageforge-deploy` and its job keys.

```bash
storageforge-index hosts keys [HOST]
```

This marks each key `vault`, `allowed` or `UNKNOWN`, and exits 1 if any is unknown. On a generate-only site, unknown keys also raise a `warn` alert. To accept one, run `hosts allow-key FINGERPRINT --note "whose it is"`; `hosts disallow-key` undoes it, and both go in the audit log.

**The check only covers what the scan user can read.** An account it can't read is listed as such, not as clean, and without extra access that usually includes root and other users. It also doesn't see keys from `AuthorizedKeysFile` paths other than `~/.ssh/authorized_keys` and `authorized_keys2`, or from `AuthorizedKeysCommand`.

### Restoring across sites

`restore` only accepts a backup from the same site, or onto a database with no name, hosts or keys. Backups made before sites existed name no site: they restore with a warning, and are refused on a generate-only site.

## The sign-in service

People sign in at [Authelia](https://www.authelia.com/), which the stack runs as the `authelia` service; see [Accounts and sessions](security.md#accounts-and-sessions) for how the proxy, Authelia and the app fit together. The `storageforge` container writes its files into the `sf-authelia` volume, and everything is done with `storageforge-index authelia` (in Docker, `docker compose exec storageforge storageforge-index authelia …`):

| Command | Does |
| :--- | :--- |
| `authelia init --domain NAME [--port 8443] [--also NAMES] [--tailnet NAME]` | Writes `configuration.yml` (default deny, two factors for every mapped group, one only for a person's own confirmation code at `/account/code`, argon2id passwords, password reset off, the portal under `/authelia`, a session cookie for `NAME`, and one for each name of `--also` on the same port and for the `--tailnet` name on 443, each with its portal on that name), and makes what is missing: the JWT, session and storage-encryption secrets (64 hex characters each, 0600), an empty users file, and the internal TLS certificate. Run again, it keeps the secrets, users and certificate. The container's entrypoint runs it at each start from `STORAGEFORGE_AUTH_DOMAIN`, `STORAGEFORGE_AUTH_DOMAINS`, `STORAGEFORGE_TS_DOMAIN` and `STORAGEFORGE_HTTPS_PORT`. With PostgreSQL it uses a database `authelia` on the same server under a login of its own, `authelia` (no superuser, the database's owner and nothing else's), which it makes with the server's credentials, with a password of its own in `secrets/postgres_password`; an installation where Authelia logged in as the server's role is moved over, and Authelia uses the new login from its next restart. `--no-create-database` if someone else makes the database: then Authelia logs in as the server's role, as before |
| `authelia names [--json]` | The addresses people sign in at: the main name, the extra ones and the tailnet's |
| `authelia user add NAME --role ROLE \| --group GROUP [--email] [--display-name] [--password-stdin \| --password-env VAR]` | Makes an account (a password of 12 characters or more, argon2id) in the group that gives the role |
| `authelia user list [--json]`, `passwd NAME`, `groups NAME --role/--group`, `disable NAME`, `enable NAME`, `remove NAME` | The rest of an account's life. Authelia reads its users file again by itself |
| `authelia groups [--set GROUP=ROLE,… \| --reset] [--json]` | Which group gives which role. Also **Audit → Roles** |
| `authelia migrate [--dry-run] [--json]` | Moves the accounts the web UI had: see below |
| `authelia codes` | The one-time codes the sign-in service sent to confirm a person registering a second factor, from the running server (it mails them to the storageforge container, which keeps them in memory a few minutes); with `STORAGEFORGE_CODECATCH=0`, from the file it writes instead |
| `authelia assets` | Writes the portal's logo and icon again from the name and logo settings (saving them in **Preferences** does it too) |

**White label.** The portal shows the operator's logo and favicon from **Preferences → Name and logo** (served from Authelia's `asset_path`), and the name there as the TOTP issuer and the security-key display name; with no name set, it is the address. An SVG logo cannot be the portal's (Authelia serves a PNG), so the portal then shows none. Authelia writes its own name into its text (a "Powered by" footer and the tab titles) and refuses a translation that leaves it out, so the proxy sends the portal's requests for its text (`/authelia/locales/…`) and its web app manifest to the app, which hands back Authelia's own text with the footer empty and the name made the operator's (`/sign-in/locales/…`, asked of Authelia at most once an hour). The portal's address keeps the path `/authelia/`.

**Its database.** Authelia keeps second-factor registrations and its own sessions in SQLite in the volume (`db.sqlite3`), or in a PostgreSQL database `authelia` beside the app's, with its storage key encrypting the secrets. They are not in the app's backups: back up the `sf-authelia` volume to keep them, or have people register their second factor again after a restore.

**Restarting.** Changes to users take effect by themselves. A changed group mapping or name is written into `configuration.yml` straight away, and takes effect when Authelia starts again: `docker compose restart authelia`.

### Moving to the sign-in service

Running [the installer](install.md#upgrading-to-the-sign-in-service) again over the installation does all of this: it asks for `STORAGEFORGE_AUTH_DOMAIN`, runs `authelia migrate`, restarts the service and lists what is left. By hand:

`authelia migrate` makes an account for each person the web UI had, with their name, the group of their role, and their disabled state:

- **Passwords carry over where the hash can.** argon2id and SHA-512 crypt (`$6$`) hashes are copied as they are, and the person signs in with the password they had. The web UI's own accounts were hashed with scrypt, which Authelia cannot read: those get a hash nothing matches, and the command lists them. Give each a new password with `authelia user passwd NAME` and hand it over; there is no reset by mail.
- **Second factors cannot move.** Security keys registered with the old sign-in were bound to it, and the web UI had no TOTP: everyone registers theirs at the portal at their first sign-in. The command lists whose keys these were.
- **A custom role with no group** is listed; map a group to it (`authelia groups --set …`) and run the command again. Accounts already there are skipped, so running it again is safe.
- **Sign-in history, invite and reset links and session-length choices** do not move; open invite and reset links stop working.

## Certificates

**The web authority.** A fresh install makes a certificate authority of its own for the web UI (the `init-secrets` service, at the
first deploy) and signs the web certificate with it. A device installs the authority once: from Setup, or from
`https://<sign-in name>:<port>/ca`. Its fingerprint (SHA-256) is in the first deploy's log:

```bash
docker compose logs init-secrets | grep -i fingerprint
```

The authority is constrained to exactly the names and addresses this server goes by when it is made: the sign-in names
(`STORAGEFORGE_AUTH_DOMAIN`, `STORAGEFORGE_AUTH_DOMAINS`), `STORAGEFORGE_TLS_NAMES`, the host's short name with its `.local` and `.lan`
forms, its full name, and its addresses. Of its IPv6 addresses only a stable one counts: a temporary (privacy) address, which
changes every day where privacy extensions are on, or a deprecated one is left out for the stable address on the same interface,
or left out altogether when there is none (name it in `STORAGEFORGE_TLS_NAMES` to have it covered). Never `localhost`, a loopback address, a wildcard or the tailnet's name (that one has a
certificate from the tailnet). A device that trusts it trusts it for those names and nothing else, so a stolen authority key can vouch
for no other site. Open the web UI by one of those names: `https://localhost` and `https://127.0.0.1` are not on the certificate.

**The tls-signer service** is the only holder of the authority's key (volume `sf-webca`) and of the web certificate's key (`sf-tls`,
which the proxy reads); the app holds neither. It checks every minute, and reissues the certificate (397 days) when 30 days or less are
left or when a name the authority covers is missing from it. The proxy picks up a new certificate within 30 seconds, without a
restart, and devices need nothing new. An alert opens if the certificate gets within 30 days of its end anyway, and goes critical at 7:
then look at `docker compose logs tls-signer`. What it last did is in `docker compose exec storageforge storageforge-index tls state`.

**A name the authority does not cover** (a sign-in name added to `.env` later) is never signed: the old certificate keeps serving, and
the deploy's log, the signer's log and Setup say so. **Make a new authority** in Setup to cover it: the certificate is reissued at once,
and every device must install the new authority (the old one no longer matches).

**An install from before the authority** keeps its self-signed certificate, byte for byte, until you choose **Switch to an authority**
in Setup: that makes the authority and reissues the certificate; browsers then need the authority installed once. Nothing changes
before that. The same three actions from a shell, for the signer to carry out within seconds:

```bash
docker compose exec storageforge storageforge-index tls request switch          # or: reissue, new-authority
docker compose exec storageforge storageforge-index tls state
```

Hosts that report over `https` trust the authority once there is one, so a reissue changes nothing for them. After a switch or a new
authority, deploy your jobs again, because each one trusts what it was deployed with. SF Files pinned to the old certificate
(`storageforge-files index set --pin`) is given the authority instead: `--cafile` with the authority's certificate.

**Your own certificate**: put `tls_cert` and `tls_key` in `./secrets` and delete the ones in the volume, then deploy:

```bash
docker compose run --rm --no-deps --entrypoint sh init-secrets -c 'rm -f /secrets/proxy/tls_cert /secrets/proxy/tls_key'
docker compose up -d
```

A certificate the authority did not sign is kept as it is: the signer never replaces it unless you ask to switch.

## Post-quantum TLS

The proxy speaks TLS 1.3 only and offers a hybrid post-quantum key exchange first (`X25519MLKEM768`, then the two NIST-curve hybrids), with the classical `X25519`, `secp384r1` and `secp256r1` after them for clients that have none ([TLS](security.md#tls) says why). The hybrids come first as the server's choice, not only the client's: a client that offers a hybrid but sends its first key share for `X25519` is asked for the hybrid one (a HelloRetryRequest) and gets it. Two configurations come with the image:

| `STORAGEFORGE_PROXY_CONF` | Offers | Refuses |
| :--- | :--- | :--- |
| `nginx.conf` (default) | the three hybrids, then `X25519`, `secp384r1` and `secp256r1`, each recorded as classical | TLS 1.2 and older, and TLS 1.3 clients with none of those groups |
| `nginx-pq-only.conf` | the three hybrids only | also every client without one: Chrome and Edge before 131, Firefox before 132, Safari before 26, and `curl`, Python or anything else built on OpenSSL before 3.5 (or another TLS library without ML-KEM) |

Both are checked with `nginx -t` when the image is built. To switch, set the variable in `.env` and run `docker compose up -d proxy`.

**Before you switch to pq-only, check who would be refused:**

- **Your own session.** The sidebar shows the key exchange of the connection you are using: green for post-quantum, amber for classical, grey when it is not known. `GET /api/me` returns the same as `tls`, and each sign-in's audit entry names it.
- **Your hosts.** Hosts post job, scheduler and security reports to the proxy with their own `curl`. The group each host's last report came with is kept per host (`host_tls`), and the [crypto inventory](security.md#crypto-inventory) lists it under TLS, one row per host. A host whose reports still arrive over plain `X25519` has a `curl` with OpenSSL older than 3.5; one whose reports arrive over `secp384r1` or `prime256v1` is most likely in FIPS mode (RHEL's FIPS policy has no `X25519`), and needs OpenSSL 3.5's FIPS provider for `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`. Either one's reports stop when the proxy goes pq-only: update it first, or keep the default. The list is worth something only where the group is known (below): otherwise no host is ever listed, and the inventory's proxy row says *not known*, so check each host with the `openssl s_client` line below instead.
- **Anything else that calls the API**, such as scripts and monitoring. From a machine, `openssl s_client -connect storageforge.lan:8443 -groups X25519MLKEM768 </dev/null` (OpenSSL 3.5 or later) prints `Negotiated TLS1.3 group: X25519MLKEM768` when the proxy and that machine agree on a hybrid.

**When the group is known.** The app believes the two headers the proxy sets only when all of these hold, and otherwise shows "not known":

- `STORAGEFORGE_PROXY_TLS_HEADERS=1`, which says the proxy overwrites the headers whatever a client sent. Without it, a client could send its own, through any proxy that passes them on (Caddy, Traefik, or nginx without the lines below do).
- `STORAGEFORGE_PROXY_HOST` names the proxy, and the request came from it. With no proxy named, the group is never believed, though `X-Forwarded-For` still is.
- `STORAGEFORGE_PROXY_HOPS=1`. With another proxy in front, the group the stack's proxy saw is that of the hop between the two.

Compose sets all three. The stack's own Tailscale sidecar is a second proxy too: it ends the tailnet browser's TLS and opens its own connection to nginx. So nginx serves it on a listener of its own, port 8444, which is not published, and tells the app `relayed` there. A session through the tailnet shows "not known (through the tailnet)". Never point `STORAGEFORGE_TS_UPSTREAM` at the published port 8443: every tailnet session would be credited with the sidecar's own group, post-quantum whatever the browser did. Where the sidecar cannot resolve `proxy` (its log says `lookup proxy ... no such host`), publish 8444 on this host's address in a `docker-compose.override.yml` (`services: { proxy: { ports: ["192.0.2.10:8444:8444"] } }`) and set `STORAGEFORGE_TS_UPSTREAM=https+insecure://192.0.2.10:8444`; a LAN client that comes in on 8444 is shown as not known too, never as more. Where you cannot add that file, set `STORAGEFORGE_PROXY_TLS_HEADERS=0` in `.env` instead, and no session's group is known.

Two guards keep the sidecar's own group off tailnet sessions. The sidecar refuses to start when `STORAGEFORGE_TS_UPSTREAM` points at the published listener (port 8443, or the port `STORAGEFORGE_HTTPS_PORT` publishes on an address other than `proxy`), and its log names the fix; with `STORAGEFORGE_PROXY_TLS_HEADERS=0` it only warns and serves, since then no group is believed anyway. And the app reads any request the proxy met from the StorageForge container's own address, which the sidecar shares, as "not known", whatever listener it came in on. **Upgrading from v0.6.11:** its `.env.example` suggested this host's address on the published port 8443 as `STORAGEFORGE_TS_UPSTREAM`. If your `.env` sets the variable to an address ending in `:8443`, change it to `https+insecure://proxy:8444`, or, where `proxy` does not resolve, publish 8444 in a `docker-compose.override.yml` as above and use `https+insecure://<that address>:8444`; then run `docker compose up -d`. Until then the sidecar does not start, and the tailnet does not reach StorageForge.

Behind your own nginx (the install without Docker), make it set both headers on every request, then set the opt-in with the other two:

```nginx
# in the server block that terminates TLS for StorageForge; ssl_ecdh_curve as in docker/nginx.conf
proxy_set_header X-SF-TLS-Group    $ssl_curve;
proxy_set_header X-SF-TLS-Protocol $ssl_protocol;
```

```bash
STORAGEFORGE_PROXY_HOPS=1 STORAGEFORGE_PROXY_HOST=127.0.0.1 STORAGEFORGE_PROXY_TLS_HEADERS=1
```

With a proxy that cannot set them, leave `STORAGEFORGE_PROXY_TLS_HEADERS` off: the group then shows as "not known", and no host is listed by the group of its reports.

## Retiring a host

1. Remove what you deployed to it, from the **Deploy** tab. Retiring is refused while anything is deployed there or a scan is running.
2. Choose **Retire…** on the host's menu in the topology, or run `storageforge-index hosts remove NAME`. Add `--keep-design` to keep its design and leave it in the group designs.

The host leaves search, the graph, the scheduler and the alerts. What was kept for that host alone goes with it: its security events, readings and ban history, its quarantine list, its waivers and retention policies (one made for every host stays), the map's history of it, and its security settings. Its storage design goes, and it is taken out of every group (map) design, so the planner no longer lists it as a planned host. What the snapshot and backup-job probes found on it goes too, unless another host has the same short name (`nas.lan` and `nas.office` share those). The audit log, deploy history and the versions of its design stay. Retiring can't be undone.

## Retention

After every scan, and every night, StorageForge removes:

- file change history older than `STORAGEFORGE_CHANGE_DAYS`, and the oldest scans' history beyond `STORAGEFORGE_CHANGE_MAX_ROWS` (the newest scan's changes on each host always stay);
- unreadable-folder lists from all but each host's latest scan;
- finished scan jobs older than 90 days.

`storageforge-index prune --vacuum` also shrinks the database file. It rewrites the whole file and locks it while it runs.

## Logs

The app logs to stderr (`docker compose logs storageforge`), rotated by Docker at 10 MB × 5. Scan jobs log as `[job N] …`. The request log follows `STORAGEFORGE_ACCESS_LOG`. The audit log is in the database: **Audit** in the UI, or `storageforge-index audit tail`.

On hosts: `/var/log/storageforge/run.log` (signed runs), `/var/log/storageforge/` (move scripts), `journalctl -u 'sf-job-*'` and `journalctl -u 'sf-task-*'`.

## Upgrading

```bash
git pull
docker compose up -d --build
```

Read the release's *Upgrade notes* first: the one that brings the [sign-in service](#the-sign-in-service) needs `STORAGEFORGE_AUTH_DOMAIN` in `.env` before `up`, and `authelia migrate` after it. Migrations run on start (`storageforge-index migrate`). Most are quick. Schema 12 rewrites `file_records` once: on an 11.9-million-entry index it took about 8 minutes and needed about as much free space as that table; run `prune --vacuum` afterwards to give the space back. The server is unavailable while a migration runs.

## Updates

After a successful build and startup check, `install.sh` and `storageforge-update apply` run
`docker builder prune -f` and print Docker's reclaimed space. This can remove dangling build cache
from other projects on the same builder. Images and volumes stay in place. A cleanup failure only
produces a warning. To keep the cache, set `STORAGEFORGE_PRUNE_BUILD_CACHE=0` in the command's
environment or use `prune_build_cache=no` in the installer answers file. The installer passes this
choice to the Proxmox container and to the timer service it creates with `--auto-update`.

A release is a signed tag in the git repository StorageForge is published in. Each of the five maintained branches has its own series of release tags, its *channel*:

| Channel | Release tags |
| :--- | :--- |
| `main` | `vX.Y.Z`, and `vX.Y.Z.N` for a fix to a release |
| `mcp` | `vX.Y.Z-mcp` (and `vX.Y.Z.N-mcp`) |
| `proxy` | `vX.Y.Z-proxy` |
| `mcp-proxy` | `vX.Y.Z-mcp-proxy` |
| `sf-files` | `vX.Y.Z-sf-files` |

`X.Y.Z` is the version in the code of that branch, so `v0.7.0` and `v0.7.0-mcp` are the same release of the core, the second with the MCP server on top. An installation follows one channel, `STORAGEFORGE_UPDATE_CHANNEL` (`main` when unset; [the installer](install.md#in-one-line) sets it to the branch it installed), and is offered only that channel's releases. Any other tag, such as `v0.7.0-rc1` or `nightly`, is never offered. Two separate things watch for a release.

**The server says when there is one.** Set `STORAGEFORGE_UPDATE_URL` to the repository's http(s) address, for example `https://github.com/Cy3brnetics/StorageForge.git` or a Forgejo on your LAN. The server then asks the repository for its tags a couple of minutes after it starts and every six hours, which is the request `git ls-remote` makes; it sends nothing about your installation. Only the releases of the installation's channel count. The version is shown beside the name at the top of the page, with the newer release when there is one, and a newer release is a notification until it is installed. `GET /api/version` returns the same. With the variable unset the server asks nothing and the header shows only the version. The address cannot hold a user name or password, so the repository must be readable without one.

The server never installs anything. Its container has a read-only root and no access to Docker, and an update that the web application could start would be a way to run code on the Docker host from a browser session.

**The Docker host installs it.** `docker/update/storageforge-update` runs in the git clone the installation was started from:

```bash
docker/update/storageforge-update check     # says which release this is and which is newest; exits 10 when a newer one is there
docker/update/storageforge-update apply     # installs the newest one
```

`apply` fetches the newest release tag of the channel from the clone's remote, checks it out, builds it and starts it. If the new release is not healthy within five minutes (`STORAGEFORGE_UPDATE_WAIT`, in seconds) it checks out the release before and starts that again; the old images are still on the host under their own version. It installs only release tags of its channel newer than the running version: never a branch, a tag with another name, another channel's release, or an older release. It stops without changing anything when files of the clone were edited by hand. It also stops without changing anything, with exit status 3, when the new release's compose files need a setting this installation does not have (a `${NAME:?…}` that `.env`, read through its `COMPOSE_FILE`, and the environment leave empty, such as `STORAGEFORGE_AUTH_DOMAIN` from the release that brings the sign-in service): the release could not start, and going back at every run would not set it. The reason goes to `.git/storageforge-update.refused`, which `check` shows, and to the system log at priority `err` (`journalctl -t storageforge-update`); the next run after the setting is there installs it. [Upgrading to the sign-in service](install.md#upgrading-to-the-sign-in-service)

A release that was started and taken back (it could not be started, or did not become healthy, or ready, in time) is written to `.git/storageforge-update.failed`: its tag on the first line, then the time and why, and to the system log at priority `err`. `apply` does not try that same release again; it says so and installs nothing until a newer release comes, and `check` shows it. Remove the file to have it tried again. A release that could not be built is not written there, since nothing was restarted.

The channel is `STORAGEFORGE_UPDATE_CHANNEL`; when that is unset, it is the branch the clone has checked out, or, when the clone is detached at a release (as it is after each `apply`), that release's channel. A clone where neither tells (a commit of its own, or release tags of two channels on one commit) installs nothing until the variable is set. To move an installation to another channel, set the variable to it: the next `apply` installs that channel's newest release, even one of the same version as the running one, and the installation follows it from then on.

**A snapshot of the Docker host first.** Where the host's [pre-update snapshots](preupdate-snapshots.md) are set up, with the installation's account named in their policy, `apply` takes a snapshot of the host's root before it checks out the new release. `STORAGEFORGE_UPDATE_SNAPSHOT` in the service says what happens without one: `try` (the default) goes on, `required` installs nothing, `off` takes none.

**Automatic updates in one step:** `install.sh --auto-update` (with `--branch` for another channel) writes the service and the timer for the folder it installed, the account that ran it and its channel, with the release key shipped in the repository, and enables the timer. By hand, copy `docker/update/storageforge-update.service` and `.timer` to `/etc/systemd/system`, set the folder, the account and the channel in the service, and `systemctl enable --now storageforge-update.timer`. Use `check` in place of `apply` in the service to be told and install by hand.

**SF Edge's parts** use the same script with `STORAGEFORGE_UPDATE_ROLE`: `edge` (the controller on its own, `docker-compose.edge.yml`), `exit` (`docker/edge-exit/compose.yml` and the files `install.sh --exit` wrote beside it) or `site` (`docker/edge-site/compose.yml`, plus `STORAGEFORGE_UPDATE_COMPOSE_FILES`). `install.sh --edge --auto-update`, `install.sh --exit --auto-update` and the site connector's `install.sh --auto-update` write the units. An exit or a site never installs a release newer than its controller's, which it asks for fresh and signed just before it chooses and again after the build. `STORAGEFORGE_UPDATE_WINDOW` (`HH:MM-HH:MM`; an exit's default is 03:00-05:00) keeps the restart to those hours, also when the build or the controller's answer ends after them: it is the last thing checked before the restart. Within the window an exit or a site waits for its own place, minutes after the start from a checksum of its host name (`STORAGEFORGE_UPDATE_NODE`), never in the last half hour; `STORAGEFORGE_UPDATE_OFFSET` (minutes) sets it by hand. Give each exit its own `--update-window` to keep them further apart. An exit also installs only in its **update turn**, which the controller hands out in its signed release statement, to one exit at a time per release (`storageforge-edge updates set --turns N` for more). An exit that is waiting for its turn asks again every `STORAGEFORGE_UPDATE_LEASE_POLL` seconds (60) for up to `STORAGEFORGE_UPDATE_LEASE_WAIT` (5400). The holder hands the turn on when its release stayed ready. A release that fails on an exit halts its rollout and opens the `update-halted` alert (`storageforge-edge updates resume X.Y.Z` lifts it). A turn whose exit went silent runs out after 60 minutes (`--minutes`). An exit whose controller or running release is older than turns goes by its window alone. [One exit at a time](edge-exit.md#updates) SF Edge's units use `docker/update/storageforge-edge-update.timer`, which waits up to 20 minutes at random rather than 10. A part is kept only when it says it is ready and stays so for `STORAGEFORGE_UPDATE_SETTLE` seconds (180 for an exit or a site, 60 for the controller, 0 for the stack). An exit or a site must also finish a new round of its loop while it settles, and the settling always lasts longer than a round may be old (two and a half pull intervals), so a loop that hangs is taken back. [SF Edge: the exit, Updates](edge-exit.md#updates)

Whoever can push a tag to that remote runs their code on your Docker host, so decide who that is:

- **Sign releases.** Set `STORAGEFORGE_UPDATE_SIGNERS` to an allowed-signers file (the format of `ssh-keygen -Y verify`, one line per key: `name namespaces="git" ssh-ed25519 AAAA…`). [`docker/update/release_signers`](../storageforge-indexer/docker/update/release_signers) holds the owner's release key, which has signed every release since 0.5.4.1, and the installer's units point at it. A release is installed only if its tag is signed by one of those keys, and only if the signed tag names the release it is stored as: a signed old release pushed again under a newer name is refused, and so is another channel's signed release stored under this channel's name, and a tag with no signature at all. The tag signature is SSH (Ed25519) alone, since git has no post-quantum signature for a tag: it is a recorded classical exception in the [crypto inventory](security.md#crypto-inventory), until releases carry a hybrid signature that `apply` checks. **Without a signers file `apply` installs nothing** (since 0.5.10). `STORAGEFORGE_UPDATE_TRUST_REMOTE=1` installs from the remote unchecked, for the one run it is set for; the shipped timer unit sets the signers file and not this. `check` needs neither. The lock that keeps two runs apart is in the clone's `.git` folder.
- **Read the upgrade notes.** An automatic install does not read the changelog. A release that asks for a step by hand says so under *Upgrade notes*; if you want to read first, run `check` on the timer.
- **A migration cannot be taken back by this script.** Going back restarts the old release on the data as the new one left it. Releases that change the database's layout say so, and the nightly backup is what a real return starts from.

**An installation a stack manager runs** (Dockhand, Portainer, Komodo) is updated by that manager, not by this script: two things managing one compose project undo each other. The branches move with every finished change, not only at a release, so point the stack at a release tag of your channel (`refs/tags/v0.7.0`, or `refs/tags/v0.7.0-mcp` and so on, where the manager takes a tag or a ref) and move it to the next tag when the notification says one is out, rather than following a branch with the manager's sync or webhook. Set `STORAGEFORGE_UPDATE_CHANNEL` in the stack's environment, so the server tells you about the right releases. Following a branch is for running what is being developed.

## Updating dependencies

The base images are pinned by digest and Python packages by hash. To move them forward, skipping releases younger than two weeks:

```bash
docker buildx imagetools inspect cgr.dev/chainguard/wolfi-base:latest | sed -n 's/^Digest: *//p'     # new digest for BASE_IMAGE in the Dockerfile
uv pip compile pyproject.toml docker/build-requirements.in --universal --python-version 3.14 --generate-hashes --no-header --exclude-newer "$(date -d '14 days ago' +%F)" -o docker/requirements.lock
uv pip compile pyproject.toml docker/build-requirements.in --extra postgres --universal --python-version 3.14 --generate-hashes --no-header --exclude-newer "$(date -d '14 days ago' +%F)" -o docker/requirements-postgres.lock
uv pip compile pyproject.toml docker/build-requirements.in --extra mcp --universal --python-version 3.14 --generate-hashes --no-header --exclude-newer "$(date -d '14 days ago' +%F)" -c docker/requirements.lock -o docker/requirements-mcp.lock
uv pip compile pyproject.toml docker/build-requirements.in --extra postgres --extra mcp --universal --python-version 3.14 --generate-hashes --no-header --exclude-newer "$(date -d '14 days ago' +%F)" -c docker/requirements-postgres.lock -o docker/requirements-postgres-mcp.lock
```

The two MCP locks are made after the others and constrained by them (`-c`), so an image with the MCP server carries the same versions of everything else.

Then copy the `cffi`, `cryptography` and `pycparser` entries of `docker/requirements.lock`, hashes and all, into `enclave/image/sign-requirements.txt`, what CI's enclave signing step installs; a test fails while the two differ.

The ssh client is built from source in the Dockerfile's `openssh` stage, so vulnerability scanners cannot see its version. Check the [OpenSSH release notes](https://www.openssh.com/releasenotes.html) when you update. To move to a new release, verify the tarball's signature against the OpenSSH release key, then change `OPENSSH_VERSION` and the `--checksum` hash together.

nmap is built from source the same way, in the `nmap` stage, because Wolfi's free repository stops at 7.94. Check the [nmap changelog](https://nmap.org/changelog.html) when you update. To move to a new release, verify `nmap-<version>.tar.bz2.asc` from [nmap.org/dist/sigs](https://nmap.org/dist/sigs/) against the Nmap Project Signing Key (`436D 66AB 9A79 8425 FDA0 E3F8 01AF 9F03 6B93 55D0`), then change `NMAP_VERSION` and the `--checksum` hash together.

The runtime is Wolfi, whose security feed Trivy and Grype both read. A finding with no fix anywhere is decided in the triage note and listed in `.trivyignore` or `.grype.yaml` at the repository root, with the condition for taking it out. Scan with both: `grype --config .grype.yaml storageforge:<version>`.

## PostgreSQL

Build with `--build-arg EXTRAS=postgres` and set `STORAGEFORGE_DB=postgresql://user@host/storageforge`. With PostgreSQL the scanner uses up to 8 writers and `COPY`. The `EXTRAS=postgres` image also has the PostgreSQL client (17), which backups, restore, archive and reset use; its major version must be at least the server's.

With Docker, `docker-compose.postgres.yml` adds a PostgreSQL 16 container and switches the controller to it:

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

Give both files to every `docker compose` command from then on. The overlay builds the image as `storageforge-pg:<version>`, sets `STORAGEFORGE_DB` for the server and the `admin` service, and passes the password as `PGPASSWORD` rather than in the URL. The `admin` service, which has no network otherwise, shares the postgres container's and reaches it on `127.0.0.1`. An existing SQLite stack does not move over by itself: with the overlay it starts an empty site, and its old database stays in `sf-data`.

A server holds a PostgreSQL advisory lock on its database while it runs, as it holds a lock file beside an SQLite database, so restore, archive and reset refuse while it runs, from any machine.

A password in the URL (or in its `?password=`) is handed to `pg_dump`, `pg_restore` and `psql` as `PGPASSWORD`, never on their command line, and a percent-encoded user name (`svc%40corp`) reaches the server decoded once.

## Tests

```bash
pip install -e ".[test]"                          # without Flask, the server tests error instead of running; without test, the random tests skip
python3 tests/run.py all -j 8                     # light, medium and heavy (tests/README.md)
python3 tests/run.py deep -j 8                    # the random tests with many examples
python3 -m unittest discover -s tests -v          # or everything in one process
docker build --target test .
```

`.forgejo/workflows/ci.yml` runs each block of the suite (light, medium, heavy, then the random tests deep) on both databases, plus ruff and shellcheck, a Trivy scan of the image, the [key enclave's image](security.md#key-enclave) (built twice and compared, compared with the hashes the repository records, its dependencies scanned, cross-compiled for arm64, and signed where the run is given the release key) and a [zizmor](https://docs.zizmor.sh) audit of the workflows themselves, on every push. It needs Forgejo Actions and a runner. `.github/workflows/ci.yml` is the same for GitHub.

The workflows follow what zizmor checks for:
- **Actions are pinned to commit SHAs**, with the version in a comment, so a moved or hijacked tag can't run in CI. Dependabot (`.github/dependabot.yml`) raises the bumps on GitHub. Copy them into the Forgejo file, which has no Dependabot.
- **Checkout keeps no token** (`persist-credentials: false`).
- **The token is read-only** (`permissions: {}` for the workflow, `contents: read` per job).

zizmor itself is pinned (1.32.0), so a release with new audits can't fail an unchanged workflow: raise it on purpose. To run it locally: `pipx run zizmor==1.32.0 --offline .github/workflows .forgejo/workflows`.

`tests/test_platform.py` covers the vault, bindings, the audit chain, a real ephemeral `ssh-agent`, the graph and canvas, and the HTTP API with auth and CSP. `tests/test_indexer.py` covers units, patterns, the stream parser, pool math, mount planning, payload parsers, reports and real local scans. `tests/test_tasks.py` covers storage tasks and their scripts.

The same suite runs against PostgreSQL when `STORAGEFORGE_TEST_PG` names a server it may create databases on (each test gets a fresh one, copied from a template that already holds the migrations, and dropped afterwards). The SQLite backup tests are skipped there, and `tests/test_wave_pg.py` runs PostgreSQL backups, restores, archive and reset against that server (it needs `pg_dump`, `pg_restore` and `psql` on the machine running the tests):

```bash
docker run -d --rm --name sf-test-pg --shm-size=256m -e POSTGRES_USER=sf -e POSTGRES_PASSWORD=sftest -p 127.0.0.1:55432:5432 postgres:16-alpine
STORAGEFORGE_TEST_PG=postgresql://sf:sftest@127.0.0.1:55432/postgres python3 -m unittest discover -s tests
```
