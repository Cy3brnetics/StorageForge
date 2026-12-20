# SF Edge on its own: the edge controller without StorageForge

SF Edge (alias SFProxy) is meant to be installed and managed from StorageForge (the [design](superpowers/specs/2026-12-12-sf-edge-design.md),
owner's answer 12). This page is the other way: the edge controller alone, on a machine with Docker and nothing else of StorageForge.
It is on the `proxy` branch. **Built and unit-tested, not lab-tested.**

What you get today (phases 1 to 3): the edge controller's page and API over TLS, sign-in through Authelia with a second factor,
enrolment tokens for exits and sites, signed config bundles that nodes pull, plans that are reviewed and confirmed again before they
change anything, a hash-chained audit log, a crypto inventory and encrypted backups; the edge network (WireGuard between exits and
sites, a preshared key on every pair); sites, with the site connector's container; and exits, with their reverse proxy, WAF, access
rules and certificates ([SF Edge: the exit](edge-exit.md)); the sign-in in front of resources; remote devices; and the **Set up
hosts** tab, the wizard's questions answered with files for each host. [SF Edge](edge.md) is the overview.

## What runs

`docker-compose.edge.yml` starts four containers:

| Container | What it does |
| :--- | :--- |
| `proxy` | nginx, the only published port. TLS 1.3 with hybrid post-quantum key exchange first, on a certificate made at the first start. It asks Authelia about every request for the page and its API and passes on who the user is; the nodes' signed API (`/api/v1/`) goes straight through, and no identity header gets through with it |
| `authelia` | the sign-in: its users file, a second factor (an authenticator app or a security key), `default_policy: deny`, the edge domain open to `two_factor` for the mapped groups only. The image is pinned by digest |
| `edge` | the controller (`storageforge-edge`): its database, its hybrid signing key, its audit log. It believes who the user is only from the proxy (`STORAGEFORGE_EDGE_TRUSTED_PROXIES`); a request with identity headers from anywhere else is refused, whatever it asks for. Its nodes' listener (8471) has the nodes' routes only and is reached inside the project only |
| `link` | the controller's link to the edge network (the site connector's image, `link run`): its own WireGuard interface and nftables table in its own network namespace (`NET_ADMIN`). It calls out to every exit and passes the nodes' calls to the controller's API, at its edge network address, on to `edge:8471` as bytes (TLS end to end). It joins with a one-time token the controller writes to the `link` volume. Needs WireGuard in this machine's kernel |

Every hop between them is TLS 1.3 too, with the same hybrid groups, on an internal certificate made at the first start that only
they trust. Volumes: the data (database, keys, audit), the certificates, Authelia's configuration, users and database, and the link's
token, keys (`sf-edge-link-state`) and bundles.

Nodes never call the published port: they enrol and pull over the edge network only ([How nodes reach the edge
controller](edge.md#how-nodes-reach-the-edge-controller)). Only the page is published, for you, on one address of this machine
(127.0.0.1 unless you name its LAN address), and from elsewhere it is reached from a remote device of an exit as
`edge-admin.edge.internal`, which an admin turns on ([the page for devices](edge-devices.md#the-edge-controllers-own-page)).

## Install

You need Linux, git, Docker with the Compose plugin, WireGuard in the kernel (any since 5.6, for the link), and a name for the edge
controller that your browser can resolve (a DNS record or a hosts-file line). The sign-in cookie is for that name, so an IP address
does not do. Nothing has to be forwarded to this machine: it can sit at home behind NAT.

    curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --edge --domain edge.example.net

| Option | Meaning |
| :--- | :--- |
| `--domain NAME` | the name it is reached by. Default: this machine's full host name, when it has a dot |
| `--bind ADDR` | the address the page is published on. Default `127.0.0.1`, this machine only; give the LAN address for a browser elsewhere, or this machine's Tailscale (`100.x`) address for browsers on your tailnet (SF Edge's own stack has no Tailscale container, so this machine's own Tailscale is used). Nodes do not use it. A public address is refused: anything that is not private (RFC 1918), loopback, CGNAT (`100.64.0.0/10`), link-local or an IPv6 ULA, and `0.0.0.0` or `::`, which are every address of the machine |
| `--edge-public` | with `--bind`: publish the page on a public address after all. The installer warns, and the page is then on the internet guarded only by its sign-in, so keep a firewall in front of it. Never the default |
| `--port PORT` | the port. Default `8470` |
| `--admin-user NAME`, `--admin-email EMAIL` | make the first admin (below) once the controller is healthy, with the password from `STORAGEFORGE_ADMIN_PASSWORD` (12 characters or more) on stdin, never on a command line. Without the password, the last steps give the command |
| `--answers FILE` | the answers from a file, with `edge=yes`, `domain`, `bind`, `edge_public`, `port`, `dir`, `branch`, `admin_user`, `admin_email` and `admin_password_file` (a file of yours or root's, mode 0600, that holds the admin's password on its first line; or give it in `STORAGEFORGE_ADMIN_PASSWORD`). The StorageForge stack's keys and the `tailscale` ones are refused with `edge=yes` (see [An answers file](install.md#an-answers-file)) |
| `--branch`, `--ref`, `--dir`, `--no-start` | as for the StorageForge install. `--edge` runs the `proxy` branch unless you name another |

Run with no options in a terminal, the installer asks instead: choose "Edge controller only (standalone)" as the edition, and it asks
for the domain, the address (a public one is refused there; when this machine is on a tailnet, its Tailscale address is offered as a
choice), the port and the first admin (name, email, the password twice), then shows the command that installs the same way.
`--postgres`, `--auto-update`, `--features`, `--display-name`, `--logo`, `--site-name` and the `--tailscale-*` options are the
StorageForge stack's, and `--edge` refuses them.

It writes `.env` beside the compose file (0600), builds the images, starts them, waits for the controller's health check, and
makes the first admin when it was given one, and prints the address, the certificate's SHA-256 fingerprint and the next steps: sign
in, register a second factor, make a backup, enrol an exit (opening 80/tcp, 443/tcp and the edge network's WireGuard port on its
public address, never 22) and the sites. Running it again upgrades and keeps every setting,
key and user: to the newest commit of the `proxy` branch (or the `--branch` named), or with `--ref COMMIT` to that commit (a hash
or tag on one of the repository's branches), for a fix that is not released yet. `--ref` does not go with `--branch`; the next run
without it goes back to the `proxy` branch.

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

**How long a sign-in lasts.** 8 hours at most, and 30 minutes without use. Authelia's "remember me" is off, since a remembered
session would last a month and skip the inactivity limit. An open page asks the controller for its status every 30 seconds, and the
sign-in service counts each of those as use, so the page also watches for input itself: after 5 minutes with no mouse, keyboard
or touch input it stops asking, and after 15 minutes it shows "signing out in 60 s", then signs you out at the sign-in service and
empties itself; reload to sign in again. Input in another tab of the page keeps you signed in, and signing out in one tab empties
the others. `authelia idle --minutes N` sets the 15 minutes (5 to 30); open pages take it when reloaded. Applying a plan asks for
a fresh second factor every time, idle or not.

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
| `STORAGEFORGE_EDGE_DOMAIN` | none (required) | the name browsers use (and nodes enrolled before the edge network) |
| `STORAGEFORGE_EDGE_BIND` | `127.0.0.1` | the address the proxy is published on: this machine, or its LAN address. Not a public one: from elsewhere, use a remote device ([the page for devices](edge-devices.md#the-edge-controllers-own-page)) |
| `STORAGEFORGE_EDGE_MGMT_PUBLIC` | empty | `1` only when you publish the page on a public address on purpose: the controller then keeps the `mgmt-public` warning on its Monitoring tab for as long as it is |
| `STORAGEFORGE_EDGE_PORT` | `8470` | its port |
| `STORAGEFORGE_EDGE_TLS_NAMES` | none | other names and addresses for the self-signed certificate |

## The edge network

Exits and sites meet on a WireGuard network of their own, made when the first node enrols: a range and UDP port apart from the
StorageForge network's, interfaces named `sfe-` and eight hex digits. Each site peers only with the exits its resources are served
from, each exit only with the sites of its own resources, and each trusts the other for its one address. Every pair also shares a
preshared key, made on the controller, sealed to both ends (X25519 with ML-KEM-1024) and then forgotten. The Network tab shows the
members and pairs; from the controller's command line:

    docker compose -f docker-compose.edge.yml exec edge storageforge-edge net show
    docker compose -f docker-compose.edge.yml exec edge storageforge-edge net endpoint exit1 203.0.113.7     # where sites call exit1
    docker compose -f docker-compose.edge.yml exec edge storageforge-edge net endpoint exit1 203.0.113.7 --controller 192.168.1.20
                                                                  # ... and where this controller calls it, when not there
    docker compose -f docker-compose.edge.yml exec edge storageforge-edge net renew-psk                     # new preshared keys

The controller is a member too, through its link: it calls every exit (at its endpoint, or its controller endpoint when the exit is
on this machine or behind the same NAT and the router does not reflect), with a keepalive, and each site reaches it through the exit
it joined through. `net show` prints the controller's address; `docker compose exec link storageforge-edge-site link status` the
link's handshakes.

## Sites

A site is a network your services live on. Add it on the Sites tab (or `storageforge-edge site add home --allow 192.168.1.10:443`):
the plan, once applied, shows a one-time token for its connector. Give a resource its exit (`site exit files exit1`) and a target
on the site (`site target add files home 192.168.1.10 443`); a target must be on the site's allow list.

The connector runs in a container on a machine of the site's network, from the Dockerfile's `edgesite` target and
[docker/edge-site/compose.yml](../storageforge-indexer/docker/edge-site/compose.yml):

    install -m 0600 /dev/null edge-site.token && $EDITOR edge-site.token      # the token, one line
    ./install.sh

Run this from `storageforge-indexer/docker/edge-site` for source installs and upgrades.
For LAN DNS, add `-f compose.dns.yml`. Once the connector reports status, the script
runs `docker builder prune -f` on that host. Set `STORAGEFORGE_PRUNE_BUILD_CACHE=0`
to keep the cache. Generated setup kits use prebuilt images and skip this step.

A site joins through an exit that has joined already (the first by name, or `site add ... --via EXIT` on the command line): add the
exits first. The token names that exit and everything else the connector needs; it is never given this controller's address.

It opens no port. It locks its firewall down first, brings up a first tunnel to its exit keyed from the token, enrols over it, makes
its keys in its own volume, and then pulls its bundles over the edge network: its edge network interface, and `targets.conf`, from
which it makes its nftables table and its nginx (stream). Its firewall lets in WireGuard from its exits and, on the edge interface,
each exit to the ports of its own targets; it lets out WireGuard to the exits, each target `address:port`, the controller's API on the
edge interface only, and DNS. Everything else is dropped, counted and logged at a limited rate
(`docker compose exec site storageforge-edge-site status` shows the counters). Retiring a site (`site retire home`) takes it off its
exits and the controller; it is refused while a resource has its only targets there.

## Exits

An exit serves the resources it is given on the internet, deny by default and behind a WAF, and reaches them only through the site
connectors: [SF Edge: the exit](edge-exit.md) has how to run one, publish a resource, write its access rules and rule lists, and get
its certificates, and put a sign-in in front of a resource.

## Setting up hosts

The **Set up hosts** tab asks what the main controller's wizard asks (which hosts are exits, which are sites with their allow lists,
which exit is a guest behind a Proxmox VE host's one public address) and answers with files instead of a plan of steps, since this
controller has no way into those hosts. It is a plan like any other (`deploy-kit`: reviewed, applied with a fresh second factor,
audited); applying it shows, once:

| For | Files |
| :--- | :--- |
| each exit | `setup.sh` and `compose.yml`: the exit and CrowdSec, with the node's one-time token (24 hours) in a file only root reads |
| each site | `setup.sh` and `compose.yml`: the site connector with its token; the site is added with its allow list when the plan is applied |
| a Proxmox VE host in front of an exit | `nftables.nft`: the forwards of 80, 443 and the WireGuard ports to the guest, never 22, 8006 or 8470, to load with `nft -f` |

Each exit needs its public address (this controller calls it there to enrol it; an exit on this machine or behind the same NAT also
takes a controller endpoint), and a kit with sites needs an exit that has joined: make the exits' kit first, the sites' once one has
joined. No file names this controller's address. Copy each host's files there, run `setup.sh` as root, and delete them once the node
has joined. The tokens are in that one answer
only: never in the plan, its result or the audit log. The first resource is made on the Resources page once its exit has joined.
From the command line: `storageforge-edge kit --answers answers.json --apply`.

## Adopted by StorageForge

A StorageForge main controller (on the `proxy` or `mcp-proxy` branch) can take over an install made this way, with nothing
reinstalled and no node enrolled again:

    docker compose -f docker-compose.edge.yml exec edge storageforge-edge admin token main     # one-time, 24 hours, shown once
    docker compose -f docker-compose.edge.yml exec edge storageforge-edge tls show             # the fingerprint to compare

On the main controller, **Infrastructure → Edge → Adopt** takes the address, the token and the fingerprint (it shows what the edge
controller offers, to compare with `tls show`), and asks for your password. The token is spent at once on the main controller's own
hybrid public key (ML-DSA-87 with Ed25519): from then on every request is signed with it, and `admin list` shows it. Its nodes are
matched to the hosts StorageForge has scanned by name. `admin remove main` ends it.

## Moving the edge controller

The wizard on the main controller does not move the edge controller to another host by itself: the keys nodes trust are in its data
volume. Move it by its backup:

1. Take a backup (the main controller keeps the nightly ones in its backup folder under `edge/`, with the passphrase in its vault as
   `edge-backup-passphrase`) and stop the stack on the old host.
2. Install it on the new host (`install.sh --edge --domain` the same name, `--no-start`) and restore the backup there, as above.
3. Copy the link's keys too: the volume `sf-edge-link-state` (and `sf-edge-link-root`) from the old host to the new one, for
   example with `docker run --rm -v sf-edge-link-state:/v alpine tar -C /v -c .` piped into the same on the new host with `-x`. The
   backup does not hold them, and the exits only answer the link's WireGuard key. Without them, enrol every node again
   (`token new --replace`). Point the domain at the new host and start the stack. Nodes reach it over the edge network as before,
   and check its certificate against the signed statement they already trust.
4. Adopt it again from the main controller: on the new host `admin remove main` (the restored database trusts the old key, and a
   name is trusted once), then `admin token main`, and **Adopt** under Edge, which replaces the old connection. From then on it is an
   adopted install: the wizard adds and removes its nodes and leaves its container alone.
5. Take the old host's stack down for good (`docker compose -p sf-edge down` where the wizard had installed it); its volumes stay
   until you remove them.

## Monitoring and alerts

Exits and sites send their logs and status to the controller, which keeps counts for 14 days and shows them on the Monitoring and
Visitors tabs, and sends alerts to a webhook or an email: [SF Edge: monitoring](edge-monitoring.md).

## What is not done yet

Everything is built. Nothing here has run in the lab: the stack has been built and started on one machine, the sign-in configuration checked by
the pinned Authelia's `validate-config`, the site connector's and the exit's images built and run against a controller container on a
test network, and the rest unit-tested. Management over the edge network (the link, enrolment with no URL, a site through its exit)
has run in Docker with a router container standing for the home NAT, not across a real one. The link's keys are not in the backup.
