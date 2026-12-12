# SF Edge on its own: the edge controller without StorageForge

SF Edge (alias SFProxy) is meant to be installed and managed from StorageForge (the [design](superpowers/specs/2026-12-12-sf-edge-design.md),
owner's answer 12). This page is the other way: the edge controller alone, on a machine with Docker and nothing else of StorageForge.
It is on the `proxy` branch. **Built and unit-tested, not lab-tested.**

What you get today (phase 1): the edge controller's page and API over TLS, sign-in through Authelia with a second factor, enrolment
tokens for exits and sites, signed config bundles that nodes pull, plans that are reviewed and confirmed again before they change
anything, a hash-chained audit log, a crypto inventory and encrypted backups. The `sfedge` network, the exit and site containers, the
WAF and the wizard come in later phases.

## What runs

`docker-compose.edge.yml` starts three containers:

| Container | What it does |
| :--- | :--- |
| `proxy` | nginx, the only published port. TLS 1.3 with hybrid post-quantum key exchange first, on a certificate made at the first start. It asks Authelia about every request for the page and its API and passes on who the user is; the nodes' signed API (`/api/v1/`) goes straight through, and no identity header gets through with it |
| `authelia` | the sign-in: its users file, a second factor (an authenticator app or a security key), `default_policy: deny`, the edge domain open to `two_factor` for the mapped groups only. The image is pinned by digest |
| `edge` | the controller (`storageforge-edge`): its database, its hybrid signing key, its audit log. It believes who the user is only from the proxy (`STORAGEFORGE_EDGE_TRUSTED_PROXIES`); a request with identity headers from anywhere else is refused, whatever it asks for |

Every hop between them is TLS 1.3 too, with the same hybrid groups, on an internal certificate made at the first start that only
they trust. Three volumes: the data (database, keys, audit), the certificates, and Authelia's configuration, users and database.

## Install

You need Linux, git, Docker with the Compose plugin, and a name for the edge controller that browsers and nodes can resolve (a DNS
record or a hosts-file line). The sign-in cookie is for that name, so an IP address does not do.

    curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --edge --domain edge.example.net

| Option | Meaning |
| :--- | :--- |
| `--domain NAME` | the name it is reached by. Default: this machine's full host name, when it has a dot |
| `--bind ADDR` | the address the proxy is published on. Default `127.0.0.1`, this machine only; give the LAN address, or `0.0.0.0`, for browsers and nodes elsewhere |
| `--port PORT` | the port. Default `8470` |
| `--branch`, `--ref`, `--dir`, `--no-start` | as for the StorageForge install. `--edge` runs the `proxy` branch unless you name another |

It writes `.env` beside the compose file (0600), builds the images, starts them, waits for the controller's health check, and
prints the address, the certificate's SHA-256 fingerprint and the next steps. Running it again upgrades and keeps every setting,
key and user.

By hand, from `storageforge-indexer/`:

    echo STORAGEFORGE_EDGE_DOMAIN=edge.example.net >> .env
    docker compose -f docker-compose.edge.yml up -d --build

## The first admin

People are Authelia's, not the controller's. The first admin is a user of its users file, in the group mapped to the admin role
(`edge-admins` by default). On the machine it runs on:

    docker compose -f docker-compose.edge.yml exec edge storageforge-edge authelia user add alice --role admin

Until this first user exists the `authelia` container restarts over and over: Authelia refuses an empty users file. That is expected,
and it comes up by itself within a few seconds of the first `user add`.

It asks for the password twice (12 characters or more) and writes an argon2id hash; Authelia reads the file again by itself. Then
open `https://edge.example.net:8470/`, compare the certificate's fingerprint with the one the installer printed
(`storageforge-edge tls show` prints it again), sign in, and register a second factor: every page asks for one. Authelia asks for a
one-time code to confirm it is you before it registers one; with no mail server it writes the code to a file, which this shows:

    docker compose -f docker-compose.edge.yml exec edge storageforge-edge authelia codes

More users the same way: `authelia user add NAME --role operator|viewer` (or `--group G`), `authelia user passwd NAME`,
`authelia user remove NAME`, `authelia user list`. These work with Authelia stopped: they are the break-glass way in, along with the
rest of the command line, which needs no sign-in.

## Roles

A user's Authelia groups give them a role here. The highest mapped role wins; a user in no mapped group is refused.

| Role | Group by default | May |
| :--- | :--- | :--- |
| viewer | `edge-viewers` | see the nodes, bundles, tokens, resources, plans, settings and the crypto inventory |
| operator | `edge-operators` | and the audit log, and plan and apply changes to tokens, nodes and resources |
| admin | `edge-admins` | and the settings: the display name, logo and favicon |

Other groups: `storageforge-edge init --role-groups ops=operator,people=viewer`, then restart `authelia` (its access rule lists the
mapped groups).

## Plans and the re-confirm

Every change made from the page is a plan: made, shown as a diff, then applied. Applying asks you to confirm it is you again with
your second factor, a fresh code from your authenticator app or a touch of your security key. The page hands it to Authelia's own
second-factor check with your Authelia session, and only Authelia's yes applies the plan; a code is taken once. Each step is in the
audit log under `authelia:<username>`, with how it was confirmed. A plan is applied against the state it was made from: when
anything it changes has changed since, or after 24 hours, it is refused as stale and has to be made again.

## White-label

The page, the proxy's own error pages and the sign-in portal show no product's name or logo. With nothing set there is no name at
all: the tab title is the page's name ("Nodes"), and the portal shows a transparent image. To show yours:

    docker compose -f docker-compose.edge.yml exec edge storageforge-edge brand set --display-name "Acme Gate" --logo /path/in/container/logo.png

or from Settings on the page (admins; it is a plan). The logo is a PNG, the favicon a PNG or an ICO, 256 KiB at most. The portal
shows a new logo and name once `authelia` restarts (`docker compose -f docker-compose.edge.yml restart authelia`). The open-source
licences of what it is built on are at `/licences`.

## Certificates

The self-signed certificate is made at the first start for the domain, this machine's name and `STORAGEFORGE_EDGE_TLS_NAMES`.
`storageforge-edge tls show` prints it; `tls use --cert F --key F` takes your own (PEM, the key unencrypted); `tls renew` makes a new
self-signed one. Restart the stack to serve it. Nodes pin the certificate through a statement the controller signs with its hybrid
key, so a new certificate is pinned again only on that signature. `tls check` asks openssl what the proxy negotiates and keeps the
answer for the crypto inventory.

## Backup

    docker compose -f docker-compose.edge.yml exec edge storageforge-edge backup --out /tmp/edge.age
    docker compose -f docker-compose.edge.yml cp edge:/tmp/edge.age .

One age file with the database, the keys, the certificates and Authelia's configuration, users and database (the second factors
people registered). It asks for a passphrase (age's scrypt format: `age -d` opens it too), or takes `--recipient age1pq1…` from
`age-keygen -pq` (ML-KEM-768 with X25519). A classical recipient is refused unless `--allow-classical-recipient`, which the crypto
inventory then lists as an exception. Keep backups off this machine.

To restore, stop the stack and run the restore in a one-off container:

    docker compose -f docker-compose.edge.yml stop
    docker compose -f docker-compose.edge.yml run --rm -v "$PWD/edge.age:/edge.age:ro" edge restore /edge.age
    docker compose -f docker-compose.edge.yml up -d

A backup of another controller (another signing key) is refused over one that is there, unless `--force`; what was there is moved
into `replaced-<time>/` in the data volume, never deleted.

## Settings

| `.env` | Default | Meaning |
| :--- | :--- | :--- |
| `STORAGEFORGE_EDGE_DOMAIN` | none (required) | the name browsers and nodes use |
| `STORAGEFORGE_EDGE_BIND` | `127.0.0.1` | the address the proxy is published on |
| `STORAGEFORGE_EDGE_PORT` | `8470` | its port |
| `STORAGEFORGE_EDGE_TLS_NAMES` | none | other names and addresses for the self-signed certificate |

## What is not done yet

Exits and sites are enrolled with tokens and pull bundles, but there is no exit or site container yet, no `sfedge` network, no
access rules compiled for an exit, and no wizard. Nothing here has run in the lab: the stack has been built and started on one
machine, the sign-in configuration checked by the pinned Authelia's `validate-config`, and the rest unit-tested.
