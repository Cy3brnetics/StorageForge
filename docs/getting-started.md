**English** | [Deutsch](de/getting-started.md) | [Français](fr/getting-started.md) | [Español](es/getting-started.md) | [Italiano](it/getting-started.md)
# Getting started

StorageForge runs as one container (the app) behind an nginx container (TLS). It can also run straight from Python for development. This page is the short path; [Install and set up](install.md) is the full guide, step by step, with how to check each one worked.

## Requirements

**On the StorageForge machine:** Docker with Compose v2, or Python 3.10+ with the OpenSSH client (`ssh`, `ssh-agent`, `ssh-add`, `ssh-keygen`), version 9.0 or later: StorageForge uses post-quantum key exchange only by default, which needs 8.5 at the least (`sntrup761x25519`; 9.9 for `mlkem768x25519`). RHEL 8, Ubuntu 20.04 and Debian 11 ship older ones, and with those StorageForge connects to nothing until OpenSSH is upgraded.

**On the hosts you scan:** an SSH server and the tools a Linux install already has: `find`, `findmnt`, `lsblk`, `df`. It also uses `zpool`, `sha256sum`, `git`, `docker` or `podman` when present. Nothing is installed for scanning. Deploys add a small runner, described in [Deployments](deployments.md).

## Install with Docker

From `storageforge-indexer/`:

```bash
echo STORAGEFORGE_AUTH_DOMAIN=storageforge.lan >> .env        # the name browsers open it by, with a dot in it
docker compose up -d --build
docker compose exec storageforge storageforge-index authelia user add admin --role admin
```

The first deploy runs the one-shot `init-secrets` service, which creates the vault secret, session secret, a web authority of this server's own and the certificate it signs in Docker volumes, and exits; the `tls-signer` service keeps the authority's key and reissues the certificate from then on (docs/operations.md, Certificates). No step on the host is needed, so a stack manager can deploy the repo as it is. The authority covers exactly the sign-in names, the host's names and its main address, never `localhost`; set `STORAGEFORGE_TLS_NAMES` before the first deploy to add others. Existing secrets in `./secrets` are copied instead of replaced.

Back up the vault secret somewhere else: without it the vault cannot be decrypted, and backups never contain it. `docker compose down -v` deletes it.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

The last command prompts for a password (at least 12 characters). Open `https://storageforge.lan:8443` (the name in `STORAGEFORGE_AUTH_DOMAIN`, in your DNS), accept the certificate once (compare the fingerprint in `docker compose logs init-secrets`), sign in at the portal and register a second factor; `authelia codes` shows the code that confirms it. See [Install](install.md#make-the-first-admin).

![Sign-in page](images/login.jpg)

The proxy listens on every interface so the LAN can reach it. To keep it on this machine only, set `STORAGEFORGE_HTTPS_BIND=127.0.0.1` in `.env`. StorageForge is not meant to face the internet.

## Add a key and scan a host

Keys live in the encrypted vault. You can do this from the **Keys** panel in the web UI, or from the CLI:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

This prints the public key. Then either:

- add it to `~scan/.ssh/authorized_keys` on each host yourself, or
- use **Keys → Install on a host**, which runs `ssh-copy-id` with the host user's password once and checks key login works afterwards.

Bind the key to the hosts it may reach. A binding can name one host, a glob or a CIDR:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

Scans also run from **Scans** in the web UI. Bound hosts are rescanned every 6 hours by default (`STORAGEFORGE_SCAN_INTERVAL`).

To import a key you already have, pipe it in so it is never written to the container's filesystem:

```bash
docker compose exec -T storageforge storageforge-index vault add --name nas --key-file - < ~/.ssh/id_ed25519
```

Or put key files in `./keys/` before starting: the entrypoint imports each one (the file name becomes the key name) from a read-only mount. The container reads them through your group, so make them group-readable (`chmod 0640 keys/*`; run `docker/init-secrets.sh` once to make `keys/` itself `0750`). A key it cannot read is named in the log (`docker compose logs storageforge`).

## Scanning the Docker host itself

Connections from the container to its own host arrive on the `br-sforge` bridge, not from the LAN. A host firewall that only allows SSH from the LAN drops them, and scans fail with "Connection timed out". With ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## Try the demo

`examples/demo/demo.sh` runs everything end to end against a disposable SSH target container, in a separate compose project on its own network. It generates a vault key, binds it, scans the target with checksums, imports the `atlas` example design and prints a sign-in for `https://127.0.0.1:9443`.

```bash
examples/demo/demo.sh
```

## Without Docker

```bash
pip install .                    # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"     # keep it; it unlocks the vault
storageforge-index vault init
storageforge-index serve --listen 127.0.0.1 --port 8080
```

The database defaults to `~/.local/share/storageforge/index.db`. Without `STORAGEFORGE_SESSION_SECRET`, sessions end whenever the server restarts. Plain HTTP is fine on loopback; put a TLS proxy in front for anything else and set `STORAGEFORGE_COOKIE_SECURE=1` and `STORAGEFORGE_PROXY_HOPS=1`. Signing in takes a proxy that asks a sign-in service and sets `Remote-User` and `Remote-Groups`; see [Install](install.md#5-without-docker).

You can scan without the vault too, with a key file on the command line:

```bash
storageforge-index scan --host nas-02 --user backup --key ~/.ssh/nas
storageforge-index scan --local                      # this machine, no SSH
```

> `--host localhost`, `127.0.0.1` or `::1` without `--user` or `--key` also scans this machine without SSH, and ignores `--port`. Use another name or address to reach an SSH server on a loopback port. See the [audit](audit-2026-10-29.md#cli).

## Next

- [Install and set up](install.md) goes on from here: read-only and deploy access, libvirt, the console, alerts, backups, upgrading.
- [Concepts](concepts.md) explains how scans, designs, plans and deploys fit together.
- [Web UI](web-ui.md) walks through the views.
