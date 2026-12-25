# SF Edge (alias SFProxy): publish local services through an exit node, behind a WAF

Date: 2026-12-12. A new feature, asked for by the owner on 2026-12-12, developed on the `proxy` branch (and `mcp-proxy` with the MCP
server) until the owner merges it into `main`. It ships as it is developed, with no version of its own: version tags are for `main` only (owner's answer 16). Line numbers and
file names are from HEAD `dc9163b`. The worktree has the uncommitted host-users work (migration 097); the edge controller's tables are in its own database (owner's answer 9), so only `access_rules` takes a migration on `main`.

**Status (2026-12-12): every phase built, not lab-tested.** Phase 1 is built on `proxy`, not lab-tested: the edge controller (1a: its database, tokens, signed
bundles and the node's pull loop; 1b: TLS for its page and API, sign-in through Authelia, the page with its plans and re-confirm,
white-label, backup and restore with age, `install.sh --edge`, and its crypto inventory). Phases 2 and 3 are built on `proxy`, not
lab-tested: the `sfedge` network (2) and sites with the site connector's image and the `edge-site` step (3). Phase 4, the exit, is
built on `proxy`, not lab-tested: it has run in containers on one machine (controller, site connector, target, exit and clients on a
throwaway network, and Pebble for certificates), never across the internet. Phases 5 (logging, monitoring, alerts, the Visitors
tab and map) and 6 (the sign-in through each exit's Authelia) are built on `proxy`, not lab-tested: they have run in the same
containers on one machine, with a sign-in through the exit's portal. Phase 6a (remote devices) is built on `proxy`, not
lab-tested: a WireGuard client container has used a generated `.conf` against an exit in containers on one machine, never a real
phone across the internet. Phases 7 (the deploy wizard, the main controller's connection, adoption and the standalone set-up kit)
and 8 (exposure, findings, the crypto inventory, `docs/edge.md` and lab tier 30) are built on `proxy`, not lab-tested: the main
controller's side has run against an edge controller on loopback, the wizard in Chromium, and the `edge-controller` step's script
against a stand-in Docker. **Every phase is built; none is lab-tested.** Lab tier 30 (`tests/lab/tiers_edge.py`) is written for the
owner's hardware and has not run. Where phase 1b departs from what is written below, answers 18 and 19 say
why, and the sections they touch say so; where phases 2 to 8 do, "As built in phases 2 and 3", "As built in phase 4", "As built in
phases 5 and 6", "As built in phase 6a" and "As built in phases 7 and 8" say how. "Deviations and open items", at the end, lists all of
them in one place.

## Intent

The owner's request of 2026-12-12: publish services that sit on local networks the way Pangolin does, but with the **exit node picked
from the hosts StorageForge already manages**, a **new StorageForge network** carrying the traffic, the same shape of **site connector
container** that Pangolin's Newt has, and a **WAF built from stock programs** that are installed from the distribution and configured by
StorageForge, "to minimise workload and improve long term stability and compatibility with future tools".

What Pangolin is made of, and what SF Edge puts in each place:

| Part | Pangolin | SF Edge |
| :--- | :--- | :--- |
| Control and UI | Pangolin server (needed at runtime) | The edge controller, `storageforge-edge`: a container of its own that runs with or without the StorageForge stack, on an exit, a site or beside the main controller. Not needed at runtime either (rule 16) |
| Tunnel termination | Gerbil (WireGuard) | Kernel WireGuard on the exit, on a network of its own (`sfedge`), through the existing `wg-interface` and `wg-peer` steps |
| Reverse proxy | Traefik | nginx, stock packages inside the exit's container (StorageForge's own proxy already, `docker/nginx.conf`) |
| WAF | Traefik plugins and CrowdSec, optional | ModSecurity v3 + OWASP Core Rule Set, stock packages in the exit's container, always on, and CrowdSec with the nftables bouncer (already a Toolbox entry) |
| Login in front of a resource | Badger | Authelia through nginx `auth_request` |
| Access rules | Per-resource rules (IP, CIDR, path, country), allow by default | The same matches plus ASN, method and Authelia groups, ordered, **deny by default** |
| Load balancing | Several targets per resource | nginx `upstream`: several targets on one or more sites, passive health checks, a standby exit |
| Site connector | Newt container (userspace WireGuard) | `storageforge-edge-site` container: stock wireguard-tools, nftables and nginx stream, outbound only |
| Certificates | Traefik's ACME | certbot in the exit's container, renewed by the node's daily run |
| Visitor map and stats | Pangolin's logs, no map | nginx GeoIP2 module in the exit's container, DB-IP Lite databases, counts per address and domain on the Edge page |

### The owner's answers (2026-12-12)

1. **Site connector:** StorageForge's own container, not Pangolin's Newt image. The existing `pangolin-site` step stays for sites
   already on a Pangolin server.
2. **WAF:** the owner gave a requirement rather than an engine: **incoming and outgoing traffic is logged and monitored.** This spec
   takes nginx + ModSecurity + CRS + CrowdSec as the engine (the recommendation that was offered) and makes logging and monitoring in
   both directions a goal of its own (section *Logging and monitoring*).
3. **Login:** forward-auth to **Authelia**, from the Toolbox (the owner confirmed Authelia on 2026-12-12).
4. **Exit nodes:** one per resource. Different resources may use different exits. Moving a resource to another exit is a plan.
   Revised by answer 7: still one *active* exit per resource, with an optional standby.
5. **Access rules, default deny** (later the same day): "block by default, only allow what has rules for". A resource with no rule
   that allows a request serves nobody. This spec applies it at every layer (section *Access rules*), and takes it to mean the WAF
   blocks by default too: `detect` becomes something a person turns on for a while, with an end date.
6. **Site management:** sites are things of their own, listed, checked, paused, moved and removed (section *Sites*).
7. **Load balancing and redundancy:** a resource may have several targets, on one site or several, balanced and health-checked, and
   an exit may have a standby (section *Load balancing and redundancy*).
8. **The same firewall, rules and monitoring on the StorageForge network** (`sfnet`), "so that the storage net can be monitored and
   controlled the same way", with the rollback timer the firewall steps already have (section *SF Net gets the same rules*). That part
   is baseline, so it is built on `main`, and SF Edge builds on it.
9. **A standalone edge controller** (later the same day): "the proxy controller should be able to run as a standalone container
   separate from the SF stack, so it can run on its own and not lose the management interface if SF goes down, so the management can
   tag along with either the exit node, a site or the main SF controller". SF Edge's management is its own container with its own
   web UI, API, database and accounts (section *The edge controller*). Once deployed, it never needs the main controller to run.
10. **An add-on that StorageForge installs** (later the same day): "the proxy is an add on on top of SF so SF will install the proxy and
   will ask the user how it wants to deploy the network, what parts go on what connected boxes". SF Edge is not installed on its own:
   the main controller installs it through a deploy wizard that asks which connected hosts take which part (section *Deploying it:
   the wizard*). Answer 9 still holds at run time: once deployed, the edge controller and its nodes keep working with the main
   controller down.
11. **Default placement and the owner's own deployment** (later the same day): the wizard suggests an exit for the edge controller
   by default. The owner's own setup, which v1 has to cover: **the exit is a guest on a Proxmox VE host with a single public IPv4
   address**, and **the edge controller (the admin panel) lives in the homelab**, on a site (section *An exit behind its hypervisor's
   one public address*).
12. **Two ways to install, one preferred** (later the same day): "SFProxy can install and run without SF, but SF can install and
   manage it, and is the preferred method". This refines answer 10. Installed and managed from StorageForge is the recommended path,
   and the docs lead with it. SF Edge can also be installed and run with no StorageForge at all (section *Installing it without
   StorageForge*), and a StorageForge controller can take over such an install later.

13. **Name** (later the same day): "SFProxy will just be an alias for the edge system, since both fit". The feature is **SF Edge**, and
   **SFProxy** is an accepted second name for it, in docs, the UI's search and the CLI (`storageforge-index proxy …` is an alias of
   `storageforge-index edge …`). Internal names stay as they are: network `sfedge`, steps `edge-*`, image `storageforge-edge`.
14. **Phones and laptops through the exit** (later the same day): "with the exit node there should be a way to connect a phone
   remotely through the WireGuard tunnel, make it not need its own app, any WireGuard or VPN connection, and it will work as an always
   on VPN; it should function as a zero trust VPN / proxy hybrid". Then: "the phone WireGuard connection should connect through the
   proxy network to the services it accesses". Section *Remote devices*, *The path a device's request takes*.
15. **Remote devices in v1** (later the same day): "WireGuard only first, private services only, use edge.internal". v1 has
   WireGuard devices only (IKEv2 is post-1.0); a device reaches private services only, split tunnel, with no internet egress through
   the exit; private names are under `edge.internal`.
16. **Versions and containers** (later the same day): "edge and mcp push as they are developed, version tagging is only relevant to
   main; all exit nodes and site connectors should run as Docker containers". The `proxy`, `mcp` and `mcp-proxy` branches roll
   forward with no version tags; releases are tagged on `main` only. Every exit, like every site connector and the edge controller,
   runs as Docker containers: nothing is installed on an exit host but Docker (section *The exit*).
17. **Logs** (later the same day): "audit bodies off, 14 days retention, DB-IP is fine". Request and response bodies are never
   captured; logs and visitor counts are kept 14 days; the GeoIP databases are DB-IP Lite only.
18. **Authelia is the sign-in for everything** (later the same day; this answers open question 2): the edge controller has no local
   password accounts and no FIDO2 of its own. Its page and human API sit behind Authelia's forward-auth (nginx `auth_request`), and
   it believes the identity headers (`Remote-User`, `Remote-Groups`, `Remote-Name`, `Remote-Email`) only from its trusted proxy;
   the same headers from anywhere else get the request refused. Roles come from Authelia groups through a mapping
   (`edge-admins`, `edge-operators`, `edge-viewers` by default); no mapped group, no access. The compose file runs Authelia (pinned
   by digest) with a generated configuration: file users, SQLite, `default_policy: deny`, `two_factor` for the edge domain, secrets
   made at init, 0600. The break-glass way in is the controller's command line, which needs no sign-in, with
   `storageforge-edge authelia user add|passwd` editing Authelia's users file with argon2id hashes. Enrolment tokens and signed
   bundles are unchanged. Plans keep their review and re-confirm; the re-confirm is a fresh second factor checked by Authelia (see
   *Accounts and the re-confirm* below), and the audit is keyed by the Authelia username.
19. **White-label** (later the same day): StorageForge, SF Edge included, is a white-label product. Once installed, what a browser
   sees of the edge controller (its page, its proxy's error pages, the sign-in portal) shows no product name or logo: the display
   name, logo and favicon are the operator's, set at init or from the page, and served from the controller's settings. With none
   set there is no name at all: no brand slot, the tab title is the page's own name, and the portal's logo is transparent. Third-party
   licences are on a neutral *Open-source licences* page. Product names stay in the CLI, binaries, images, code, the repository's
   docs and logs.

## Goals

- **Installed from StorageForge, by preference** (owner's answers 10 and 12). The main controller installs SF Edge through a wizard
  that asks which connected hosts take which part: the edge controller, the exits, their standbys and the sites. Every answer
  becomes one plan. This is the path the docs and the README lead with.
- **Or installed without StorageForge** (owner's answer 12). One command installs the edge controller alone, and exits and sites join
  it with a token. A main controller can adopt that install later without reinstalling anything.
- **The edge controller keeps running on its own** (owner's answer 9). One container, `storageforge-edge`, with its own web UI, API,
  database, accounts and signing key, placed on an exit, on a site, or beside the main controller. If the main controller is down,
  the Edge management stays up; if the edge controller is down, every resource keeps serving (rule 16), and only changes wait.
- **A second StorageForge network, `sfedge`**, separate from `sfnet` in range, port, interface name and keys. The owner's rule of
  2026-11-16 (roadmap: *the StorageForge network carries only StorageForge-managed connections*) holds: public traffic never goes over
  `sfnet`, and nothing of StorageForge's management goes over `sfedge`.
- **Any managed host can be an exit**, chosen per resource from a list of candidates the controller works out: hosts with an address
  the exposure engine (`exposure.py`) rates `any`, ports 80/tcp, 443/tcp and the edge's WireGuard port free, Docker (or the
  Toolbox's Docker install offered first), and a kernel with WireGuard (Linux 5.6 or later, or the module). Any distribution will do:
  nothing but Docker is installed on the host (owner's answer 16). A host that is not a candidate is listed with the reason. **A guest whose hypervisor holds the public address** is a
  candidate too: a VM or container on a Proxmox VE host with one public IPv4 address, reached through port forwards the plan puts on
  that host (owner's answer 11).
- **Any managed host with a container runtime can be a site**, including a remote node behind the SSH tunnel: the site connector only
  dials out.
- **A resource** is: a domain, an exit (and optionally a standby exit), one or more targets (each a site and an `address:port` on
  that site's network, with a weight), a balancing method, a protocol (`http`, `https`, `tcp`, `udp`), an ordered list of access
  rules, a WAF mode (`block`, or `detect` until a date), a login (`none` or `authelia`), and a rate limit.
- **Deny by default, everywhere** (owner's answer 5). A request no rule allows is refused. A new resource has no allow rule, so it
  serves nobody until one is added, and its page says so in those words.
- **The WAF is always there for HTTP resources.** ModSecurity with CRS at paranoia level 1 and anomaly threshold 5 by default.
  A new resource starts in `block`. `detect` (DetectionOnly) is turned on by a person, for tuning, with an end date of at most 14 days;
  meanwhile the page shows what `block` would have blocked. Past the date it is a finding, and the next plan puts `block` back. Per-resource rule exclusions, including CRS's own exclusion plugins (Nextcloud, WordPress and the rest).
  TCP and UDP resources cannot have a WAF: they are marked *no WAF (not HTTP)* everywhere, with CrowdSec and rate limits only.
- **Traffic in both directions is logged and monitored** (the owner's requirement, below).
- **Post-quantum where it exists** (the PQ directive of 2026-12-03): every exit and site pair shares a WireGuard preshared key, made and
  delivered exactly as `sfnetwork.py` does for `sfnet` (vault, bound to both hosts, on the runner's stdin). Public TLS offers
  `X25519MLKEM768` first, on an exit whose OpenSSL is 3.5 or later. The classical fallback for browsers without it is a listed
  exception in the crypto inventory, as browser certificates already are.
- **What StorageForge makes outlives it (rule 16).** nginx, ModSecurity, certbot, CrowdSec, WireGuard and the site container all run
  from files on their own hosts. With the controller gone for good, every resource keeps serving, renewing its certificate and logging.
- **Exposure and security views know it.** Each resource's target is `any` in exposure, *public through SF Edge at
  `https://domain`, exit X, WAF block/detect, login authelia/none*. A resource in `detect` past its end date, an allow rule that matches everyone, or login `none`
  on a target the catalog marks `holds-credentials`, is a finding.

- **Remote devices connect to an exit with the VPN they already have** (owner's answers 14 and 15): in v1 the official WireGuard
  app, or any client that reads a WireGuard config, with no StorageForge app. A device can be set to always-on. What it reaches is
  decided per device and per person, deny by default, as a zero-trust proxy: it gets the resources it is allowed, never a route into
  a LAN.

## Non-goals

- A Pangolin-compatible server. SF Edge does not speak Newt's protocol, and Newt cannot join `sfedge`.
- More than one exit serving one resource *at once* (owner's answer 4). A standby exit is in scope (answer 7); failing over to it is a
  DNS change, made by a person or, where a DNS provider is connected, by a plan. Nothing fails over without a plan.
- Wildcard certificates and DNS-01. v1 uses HTTP-01 only, so the domain's A or AAAA record must already point at the exit. The plan
  check resolves it and refuses otherwise.
- A WAF for TCP and UDP resources.
- StorageForge accounts as the login for published resources (it would make every resource depend on the controller).
- StorageForge accounts as the login for the edge controller. It has its own accounts, so it never depends on the main controller;
  single sign-on between the two is post-1.0.
- Several edge controllers managing the same exits at once. One edge controller owns a set of exits and sites; moving them to another
  is a backup and restore (below).
- Custom builds of any program (a Caddy with Coraza, an nginx with modules no distribution packages). The exit's image is made of
  stock distribution packages, as every StorageForge image is.
- Anything installed on an exit host besides Docker (owner's answer 16).
- Any change to the signed runner, the enclave or the secure channels (roadmap rule 5).

## Anti-goals (would make it a failure even if it works)

- **An exit that can reach anything on a site's network beyond the declared targets.** If an exit is taken over, the most it reaches is
  `target:port` for the resources that use it, through the site's nginx. It never gets a route into the LAN.
- Public traffic on `sfnet`, or `sfedge` reaching `sfnet`, the exit's own services, or the controller.
- A private key leaving the host that made it: WireGuard keys (made on the exit and in the site container's volume) and TLS keys
  (made by certbot on the exit) included. The one exception is a remote device's key when the operator chooses *make it for me*
  (section *Remote devices*): listed as an exception, shown once, never stored.
- A remote device with a route into a site's LAN. Devices reach resources through the exit's proxy, as the public does, plus the
  private resources their rules allow; they never reach `sfedge`, `sfnet` or a site's network by routing.
- A preshared key, a certificate key, an `Authorization` header, a cookie or a request body in a plan, a log StorageForge reads, an
  audit row or a page.
- A config change that leaves nginx down. Every `edge-route` change is checked with `nginx -t` before the reload, and the previous file
  is put back when the check fails.

## Design

### The edge controller: `storageforge-edge` (owner's answer 9)

**What it is.** A new image, a target `edge` in the existing `Dockerfile` on the same Wolfi base, with its own compose file
`docker-compose.edge.yml` and its own Python package, `storageforge_edge`, in this repository. It holds everything SF Edge manages:
exits, sites, resources, targets, access rules, certificates' state, visitor counts and alerts, in **its own SQLite database** in its
own volume. It has its own web UI (the Edge page, standing alone), its own API, its own sign-in (Authelia beside it, answer 18), its own
audit log (hash-chained, as the main controller's is), and its own hybrid signing key (Ed25519 with ML-DSA-87, as `pqsign` makes for
releases). It shares pure code with the main controller by importing the same modules (`accessrules.py`, `sfnet.py`'s arithmetic,
`pqsign`), never a copy, and never the main controller's database or vault.

**Where it runs.** Wherever the owner wants the management to live, chosen at install and movable later:

| Placement | Good for | Reached at |
| :--- | :--- | :--- |
| Beside the main controller | One place to manage everything | The LAN, as the main controller is |
| On a site | Management stays inside the network it serves | The LAN of that site |
| On an exit | Management survives the loss of every site | The exit's `sfedge` address, through WireGuard only |

It never publishes its management on the internet by itself. Its UI listens on loopback and on its `sfedge` address (built so far:
published on an address the operator chooses, loopback by default, `STORAGEFORGE_EDGE_BIND`; its nodes' API is reached on its `sfedge`
address only, through its link: "As built: management over the edge network"). To reach it from
outside, it is published as one of its own resources, behind Authelia and an access rule, like any other.

**How it changes exits and sites without the main controller.** The main controller changes hosts through SSH and its signed runner.
The edge controller has neither. Instead each exit and site runs a small node component that enrols once and then **pulls**:

- **Enrolment.** The deploy plan asks the edge controller for a one-time token per node (valid 24 hours, never shown in the plan or
  the audit) and hands it to the node on the signed runner's standard input. On an exit the plan installs the node service; on a site
  the site container takes the token. The node makes its WireGuard key and its own signing key in place, and the edge controller pins
  both. Without a main controller the operator does the same by hand: the edge controller shows the token once, and
  `storageforge-edge-node join <controller> <token>` on an exit, or the token in the site container's environment, enrols the node.
- **Config as signed bundles.** Every change is a plan in the edge controller with the same review, re-confirm and audit as in the
  main controller (the re-confirm is a fresh second factor through Authelia, answer 18). Applying it makes one bundle per node (nginx files, `targets.conf`, firewall rules, certificate requests),
  signed with the edge controller's hybrid key, numbered so a replayed or older bundle is refused.
- **Pulled over `sfedge`.** Nodes fetch their bundle over the WireGuard network, never over the internet in the clear. A node
  checks the signature and the number, writes the files, runs `nginx -t`, and swaps them in, keeping the previous set. A change to a
  firewall goes through `storageforge-fwrules` with its rollback timer, confirmed only by the node's next successful pull. A node that
  cannot apply keeps the old config and says why at its next pull.
- **Exits are containers, made of stock programs** (owner's answer 16). The node on an exit runs inside the exit's container, writes
  config for that container's nginx, ModSecurity, CRS, certbot and CrowdSec, and reloads them. Nothing is installed on the exit host
  but Docker, whether the main controller deployed it or not.

**With the main controller.** After the deploy, the main controller treats the edge controller as a platform connection, like Proxmox VE
or Pangolin (`api-connections`): a token that can only do what its role allows, a pinned certificate, read-back of what it holds.
Through it the main controller:

- deploys the edge controller and nodes onto managed hosts with the wizard's plan, and adds or moves parts later the same way;
- shows the Edge page inside its own UI, every change going to the edge controller's API, audited on both sides;
- feeds exposure, the crypto inventory, security findings and alerts from what the edge controller reports;
- keeps a nightly copy of the edge controller's backup, so a lost edge controller can be rebuilt from the main one.

Nothing in the edge controller calls the main controller. Unplug the main controller and the Edge UI, its API, its plans and its nodes
carry on unchanged.

**Accounts and the re-confirm (answer 18, built in phase 1b).** The page and its API are behind a reverse proxy (nginx) that asks
Authelia about every request and passes on who the user is; the nodes' signed API goes through without, and the proxy strips the
identity headers from it. Authelia 4.39's elevated sessions guard its own settings only, and its forward-auth answer carries no time
of authentication, so neither can tell the controller that a person proved who they are a moment ago. The re-confirm before a plan
is applied is therefore a fresh second factor (a TOTP code or a security key's assertion) that the controller hands to Authelia's
own second-factor API with the user's Authelia session cookie; only Authelia's OK applies the plan. Authelia refuses a code used
before and counts failures in its regulation; the controller also counts them (5 a minute, 20 an hour per user) and audits each,
with the method. The password is never typed anywhere but Authelia's portal.

**Backup, restore and moving it.** `storageforge-edge backup` writes its database, signing key and enrolment state into one encrypted
file (age, with a passphrase or a recipient key), the same way the main controller's backups work. Built in phase 1b: the file also
holds the certificates and Authelia's configuration, users and database; a passphrase uses age's scrypt format, written in Python
(`age -d` opens it); recipients must be `age1pq1…` (ML-KEM-768 with X25519, the only post-quantum recipient age has, a recorded
exception to ML-KEM-1024) unless a classical one is allowed and recorded as an exception; a restore refuses another controller's
backup unless forced. Restoring that file on another
host, then pointing the nodes at the new address with one signed bundle from the old controller (or a re-enrolment when the old one is
gone), is how the management moves between a site, an exit and the main controller's host.

### Deploying it: the wizard (owner's answer 10)

SF Edge is switched on from the main controller (Edge → **Set up SF Edge…**), on the `proxy` and `mcp-proxy` branches. The wizard reads
what the main controller already knows about every connected host (its addresses and what exposure rates them, its distribution, free
ports, container runtime, whether it is a remote node behind NAT) and asks, one step at a time:

1. **Where the edge controller goes:** on an exit (the default, owner's answer 11), on a site host, or beside the main controller. Each choice says what
   it means: beside the main controller, both are lost together with that machine; on an exit, the management survives the loss of
   every site; on a site, it stays inside the network it serves.
2. **Which hosts are exits.** Only candidates can be picked (a public address, 80/tcp, 443/tcp and the edge's WireGuard port free, a
   supported distribution); the others are listed greyed with the reason. Optionally a standby for each. A Proxmox VE host with one
   public address is offered two ways in: pick an existing guest on it, or have the plan make one (a Debian 13 LXC container or VM,
   through the existing `qm` and `pct` steps). Either way the wizard shows the port forwards it will add on the Proxmox host.
3. **Which hosts are sites**, and on each, which local addresses and ports may be published (the site's allow list). Hosts with no
   container runtime are offered the Toolbox's Docker or Podman install first.
4. **The first resource**, optional: a domain, an exit, a target, and an access rule, since with none it serves nobody.
5. **Review:** one plan with every step in order, the edge controller's container, each exit's containers, the site
   containers, the `sfedge` keys, the enrolment of each node, and the firewall changes each one makes, checked against the index like
   any plan. Nothing is installed before this plan is applied.

Adding a host later, moving the edge controller, or removing SF Edge runs the same wizard from where things stand. Removing it takes
every node's config, container and firewall table away and keeps the edge controller's last backup in the main controller.

### Installing it without StorageForge (owner's answer 12)

Supported, not preferred: without the main controller there is no scan, no index, no exposure view, no Toolbox and no nightly copy of
the edge controller's backup, and the wizard knows only what each node reports when it joins.

- **The edge controller:** `curl -fsSL …/install.sh | sh -s -- --edge --domain NAME` installs only `storageforge-edge`, with
  `docker-compose.edge.yml` (the controller, Authelia and the proxy), on the machine it runs on. It prints the address of its UI,
  the certificate's fingerprint and the command that makes the first admin in Authelia's users file (answer 18; built in phase 1b,
  [docs/edge-standalone.md](../../edge-standalone.md)).
- **Exits and sites join from its UI.** The edge controller's own wizard asks the same questions as the main controller's, but for
  each host it gives a compose file instead of a plan, with the node's one-time token in it, to start there with
  `docker compose up -d`. A Proxmox VE host's port
  forwards (answer 11) are given as the nftables lines to add, since the edge controller has no access to the Proxmox host.
- **Adopted by StorageForge later.** On the main controller, Edge → **Adopt an existing SF Edge** takes the edge controller's address
  and an admin token, pins its certificate, scans the hosts its nodes run on (they must be reachable over SSH and bound to a vault
  key, like any host), and from then on manages it as if it had deployed it. Nothing is reinstalled, no node re-enrols, and every
  resource keeps serving throughout.

### An exit behind its hypervisor's one public address (owner's answer 11)

The owner's exit is a guest on a Proxmox VE host that has a single public IPv4 address; the guest has a private address on a bridge
of that host. The main controller already knows both: the Proxmox host as a scanned host and a platform connection, the guest as a
workload on it. v1 covers this layout as a first-class case:

- **Port forwards on the Proxmox host.** The plan adds DNAT from the host's public address to the guest for 80/tcp, 443/tcp and the
  edge's WireGuard UDP port, plus the remote devices' WireGuard port, and nothing else, in a table of its own (`storageforge_edge_dnat`) written by `storageforge-fwrules` with
  its rollback timer, so a mistake cannot cut the Proxmox host off. The check refuses when one of those ports is already in use on
  the host itself, and it never touches 8006 (the Proxmox web UI) or 22.
- **The guest's firewall** is the exit's firewall as above. The Proxmox firewall for the guest (`pve-firewall`), when it is on, gets
  the same three ports through the Proxmox API connection.
- **Exposure is read through the forward.** `exposure.py` rates the guest `any` for exactly the forwarded ports, and the path is
  drawn on the infrastructure map: internet → Proxmox host's public address → guest.
- **Certificates.** HTTP-01 works unchanged: the domain points at the Proxmox host's public address, and 80/tcp is forwarded.
- **The edge controller in the homelab.** With the edge controller on a site, the exit's node pulls its bundles from the edge
  controller's `sfedge` address, through the WireGuard tunnel the site keeps open to the exit; the site container's nftables allow the
  exit's `/32` to reach that one API port as well as its resources' ports. Nothing in the homelab is opened to the internet for it.
  If the homelab is offline, the exit keeps serving what it has and keeps its last config; changes wait until the homelab is back.

### The network: `sfedge`

`sfnet.py` is already arithmetic over a plain dict with no database in it, and already has the hub topology. `sfedge` is a second
dict of the same shape, kept under its own setting key (`sfedge`), in `hub` topology:

- **Exits are hubs.** Each exit is trusted for the site addresses of its own resources and nothing more (not the whole range, unlike
  an `sfnet` hub, because two sites never need to reach each other through an exit).
- **Sites are spokes.** A site peers only with the exits its resources use, and trusts each for that exit's `/32`.
- Its own range from `sfnet.CANDIDATES`, never one `sfnet` uses, its own port (`sfnet.new_port()`), and its own interface name,
  `sfe-<8 hex>`. `overlays.INTERFACES` gains `('storageforge-edge', re.compile(r'sfe-[0-9a-f]{8}'))` ahead of the `sfnet` pattern, and
  `overlays.LABELS` gains *the StorageForge edge network*.

`sfnetwork.py`'s functions take the setting key as a parameter instead of the module constant `KEY`, so `edgenet.py` calls them for
`sfedge`, not a copy of them. Directory signing (`directory_payload`) is not used for `sfedge`: exits have fixed public endpoints.

### The site connector: `storageforge-edge-site`

A new target in the existing `Dockerfile`, `edgesite`, beside `sfnet`, built from Wolfi (the same base as the other images, for the 0
CVE line). It contains `wireguard-tools`, `nftables`, `nginx` with the stream module, and an entrypoint. It runs the way the `sfnet` link
does: `read_only`, root with `NET_ADMIN` and no other capability, no published port, a volume for its key.

At first start it makes its WireGuard key in its volume and writes the public half to a state file. A scan of the site host reads that
file (a collector beside the `sfnet` link's), so the controller learns the key the same way it learns an `sfnet` member's. Its config
is two files the plan writes into a second volume, read-only to the container:

- `peers.conf`: the exits, their endpoints and public keys. Preshared keys come by the same vault path as `wg-peer`'s.
- `targets.conf`: per resource, the port it listens on, **on its `sfedge` address only**, the target `address:port` it forwards to,
  and the one exit address allowed to connect.

nftables in the container enforces the boundary, whatever nginx is told:

```
input:   allow udp from the exit endpoints to the WireGuard port; allow from each exit's /32 to its resources' ports; drop+log the rest
output:  allow to the exit endpoints (WireGuard); allow to each declared target address:port; drop+log the rest
```

When the main controller is there, a plan step, `edge-site`, runs it as a Quadlet unit under root's Podman, or a compose service where the host runs Docker. It
follows `t_pangolin_site`'s pattern for files and units (`steps_tunnels.py`): it looks before it acts, a rerun picks up where it
stopped, and `state: absent` removes the unit and the config but keeps the key volume until a second, destructive step.

### As built in phases 2 and 3

Where the code departs from the sections above, and why:

- **`edgenet.py` uses `sfnet.py`'s arithmetic, not `sfnetwork.py`.** `sfnetwork.py` now takes the setting key (`sfnet` or `sfedge`) and
  its tests pass unchanged, but it reads the main controller's database; the edge controller must run without it (answer 9), so its
  network lives in its own settings and only the pure helpers (ranges, addresses, keys' pair names) are shared.
- **Preshared keys are sealed, not sent through the vault.** The edge controller has no vault and no runner. A pair's key is made
  when the pair first exists, sealed at once to each end's hybrid seal key (X25519 + ML-KEM-1024, HKDF-SHA512, AES-256-GCM, sent at
  enrolment) and forgotten: only the sealed copies are kept and put in each end's bundle. A node enrolled without a seal key gets no
  peers until it enrols again. WireGuard itself stays classical, a recorded exception in the crypto inventory, with the key on every pair.
- **`peers.conf` and `targets.conf` are two files of a signed bundle**, not files a plan writes into a volume: `sfedge/net.json` (the
  interface, the peers and their sealed keys) and `targets.conf`. The connector's node applies them with the bundle's check
  (`storageforge-edge-site check`: `nft -c` and `nginx -t` on what they make) and reload, and swaps back on failure.
- **The connector's firewall also lets out the controller's API and DNS**, since it pulls its bundles itself, and before it has any
  `targets.conf` it loads a lockdown table with only those two. Everything it drops is counted (named counters, `storageforge-edge-site
  status`) and logged at 10 a minute.
- **The connector has `SETUID` and `SETGID` besides `NET_ADMIN`**, so that nginx's workers run as `nobody`; nothing is published.
- **The key is made by the connector in its own volume at enrolment** (with a one-time token from the site's plan), not read by a scan.
  The `edge-site` step runs it as a compose service where the host has Docker; Podman Quadlet is not built yet.
- **Sites are added, allowed and retired on the edge controller**, with an allow list of `address:port/protocol` per site: a resource
  can only be given a target its site allows, each target gets a port of its own on the site's edge address (from 20000), and a resource
  names its exit and standby (`resource-exit`). Retiring a site is refused while a resource has its only targets there.

### As built in phase 4

Where the exit departs from the sections below, and why ([docs/edge-exit.md](../../edge-exit.md) is the operator's page):

- **One base, Wolfi, no Debian exception.** Wolfi packages ModSecurity 3.0.17 (with its headers), `modsecurity-config`, the OWASP CRS
  4.31, libmaxminddb, nftables, wireguard-tools and acme.sh, but not the ModSecurity-nginx connector, the GeoIP2 module, certbot,
  lego or CrowdSec (checked 2026-12-12). The connector (v1.0.4) and `ngx_http_geoip2_module` (3.4) are built in as static
  modules into the same nginx source the other images use (stage `nginx-exit`), from release tarballs checked by SHA-256 in the
  Dockerfile. Certificates use **acme.sh** (Wolfi 3.1.8), not certbot. CrowdSec is the upstream image pinned by digest, a recorded
  supply-chain exception, and **the bouncer is the exit's own code**: it polls CrowdSec's local API (shared network namespace) and puts
  the bans into the exit's nftables sets with their time left, so no bouncer program is needed.
- **The exit's container has `CHOWN`, `SETUID` and `SETGID` besides `NET_ADMIN`**: nginx's workers run as `nobody`, and their
  temporary folders on the exit's tmpfs are made theirs.
- **Access rules compile to stock nginx `geo`/`geoip2`/`map` blocks** (`storageforge_edge/compile_nginx.py`): a flag per condition, a
  flag per rule, and one verdict `map` whose regexes are tried in order, so the first rule that matches decides, with `default deny`.
  There is no built-in allow. A deny can close the connection (444) instead of a 403 (`close`, a new field of `accessrules.py`, HTTP
  only). The day is a `map` the exit writes each day, since nginx has no weekday variable. An unknown country or ASN (no database
  yet, or an address DB-IP does not know) makes a country or ASN deny match: it fails closed, and the plan says so.
- **nftables, in the exit's table `inet storageforge_edge_exit`**: 443 and each TCP or UDP resource's port are open only to the union
  of the addresses some allow rule names, or to everyone when an allow names `any`, a country or an ASN (nftables cannot tell those);
  CrowdSec's bans are dropped first; on the edge interface only replies come in, and only the targets' site connectors (and the
  controller) are reached. A rule's own addresses are decided in nginx, not in nftables, so the order of the rules is kept.
- **The WAF's audit log is written by the exit, not by ModSecurity.** ModSecurity's part H holds what each rule matched, which can be
  part of a request body; so it posts each entry (`SecAuditLogType HTTPS`) to a listener of the exit on 127.0.0.1, which keeps the rule
  ids and messages and drops the matched values and the query string. Only transactions a rule matched are kept. Nothing is written
  when the listener is down.
- **Logs** are JSON lines with the resource, the rule that decided and the TLS group, never the query string; a copy in nginx's own
  shape is for CrowdSec. The exit rotates them daily and deletes them after 14 days.
- **Login is not wired yet (phase 6)**: a rule that needs a sign-in (an allow on a resource whose login is Authelia, a
  require-group, or a rule with users or groups) refuses with 403 and is marked so; the Authelia `access_control` for the exit's
  resources is generated in each bundle (default deny, `two_factor` per rule, a deny after each rule with users or groups) and
  checked by the pinned Authelia's `validate-config`, but nothing reads it yet. Authelia's rules cannot express countries, ASNs or
  hours, so they are stricter than nginx's, which decide first.
- **The standby exit** gets the same resources and certificates and is served when DNS is pointed at it; it retries a failed
  certificate every six hours. ~~DNS failover itself is not built (post-1.0).~~ Built since: see "As built: several exits per
  resource".
- **On the main controller**, `edge-route` asks the exit whether it serves a resource (the resource is defined on the edge
  controller), and `edge-cert` asks for its certificate now; the DNS check is the exit's, before it asks the authority. `edge-dnat`
  forwards 80, 443 and the WireGuard port(s) only, never 22 or 8006. The guest made by `pct` or `qm` and the exposure ratings are not
  built yet.

### As built in phases 5 and 6

Where logging, monitoring and the sign-in depart from the sections below ([docs/edge-monitoring.md](../../edge-monitoring.md) and
[docs/edge-exit.md](../../edge-exit.md#the-sign-in) are the operator's pages):

- **Logs are shipped by the node, over its signed requests** (`logship.py`, `POST /api/v1/logs`), not by a log shipper: the same TLS
  connection and hybrid Ed25519 + ML-DSA-87 envelope as its pulls. A batch (at most 2000 lines, 256 KiB) is kept on the node with the
  place in each file it reads to, and sent again unchanged until the controller takes it; the controller takes each batch number
  once, counting it in the same transaction, and refuses a node that sends more than once every 2 seconds. The node sends at most
  every 30 seconds. So a line is counted once, and a node that was away catches up (or skips ahead, counted, past 32 MiB).
- **The query string is never shipped, logged or kept**, not even when a rule matched it (stricter than "Logging and monitoring",
  which kept it in the audit log): the exit already dropped it in phase 4, and the shipper cuts the path at `?` again. Nothing is an
  exception, so nothing is recorded.
- **The exit's drops are read from nftables set counters** (`drops.py`), not from the kernel log, which a container cannot read: the
  dynamic sets keep the last addresses dropped with their counters. The site connector's egress drops are counted the same way.
- **The controller keeps counts, not lines** (`edgevisitors.py`): `edge_visitors`, `edge_traffic` (hourly), `edge_paths` (daily),
  `edge_waf` and `edge_rule_hits`; everything with an address in it, and every count, is pruned after 14 days, hourly. The rule
  hits name no address and are kept, so "matched nothing for 30 days" can be told. Country and ASN are the exit's lookups.
- **The map** is Natural Earth's 1:110m Admin 0 countries (public domain), simplified and projected once (equirectangular,
  1000x500) into `storageforge_edge/static/worldmap.json` (174 countries by ISO A2, Antarctica left out), drawn in the page as SVG.
  No tiles, CDNs or fonts. Natural Earth and DB-IP Lite are in THIRD_PARTY_NOTICES.
- **Bans and never-ban are the controller's own lists** (`ban-set`, `never-ban-set`), sent to every exit in its firewall; the
  never-ban list wins over CrowdSec's decisions and the operator's bans. The host-quarantine reconciliation through `tbfeeds.py` is
  for phase 7, with the main controller's connection.
- **Alerts** (`monitor.py`): node-silent, cert-expiring, tunnel-down, waf-spike, egress-drop, rule-unmatched and no-login-wide, with
  thresholds set by an `alerts-set` plan. The tunnel's default is 300 seconds without a handshake, not 180: WireGuard re-keys every
  two minutes, so 180 would flap. An alert is sent when it opens, each day it stays open, and when it clears, to a webhook (SSRF
  guard, no redirects) and an email (SMTP, STARTTLS), naming no product. The SMTP password and webhook token are files on the
  controller's host (`alerts secret`), not in the database or the backup. Alerts over classical TLS are a recorded exception in the
  crypto inventory (`alerts-out`) once a channel is set.
- **Authelia runs inside the exit's container**, as uid 10005, on 127.0.0.1:9091 over TLS (a self-signed certificate the exit makes),
  not as a container of its own: the binary is copied from the upstream image pinned by digest (a recorded supply-chain exception;
  it is linked against glibc, which Wolfi has). It starts only when the exit has a portal (`login-set`), and its configuration is
  rendered from the set and checked with `authelia validate-config` (as its uid) before the set is taken. Its files are root's, in
  its group, since the exit has no `CAP_DAC_OVERRIDE`: root writes them, Authelia reads them and writes only its own database and codes. The compose file's `authelia` service
  and the `edge-exit` step's are gone.
- **nginx asks it with `auth_request`** only when the access rules' verdict is `login`; allow-no-login and plain allows never reach
  it. A 401 becomes a 302 to the portal. The portal is served by the exit like a resource (its own server block, certificate and WAF,
  with the password field left out of the WAF's targets) on the domain the operator sets; the session cookie is for that domain
  minus its first label, and a resource not under it refuses its sign-in rules (a finding says so).
- **The people who sign in are the controller's resource users** (`edgelogin.py`, `storageforge-edge login user`), apart from its
  admins, and their file is sealed (hybrid ML-KEM-1024) to each exit with a portal. Each exit keeps its own second-factor database,
  so a person registers TOTP or a security key on each exit; the one-time codes for that go to a file on the exit
  (`storageforge-edge-exit login codes`), as the exit has no mail server.
- **Rules into Authelia**: `default_policy: deny`, and one `two_factor` rule per domain for each set of users and groups its rules ask
  for. nginx alone picks the rule; it puts a key made from that rule's people last in the URL it asks Authelia about, and Authelia
  matches on the key only. (Until 2026-12-24 Authelia matched the paths, methods and networks a second time. It reads a path with its
  query string and saw no country in a list, so it could pick another rule than nginx had, and let that rule's people in.)
- **Identity headers**: `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email` from a client are always cleared; a resource
  that opts in (`forward_identity`) gets Authelia's. The access log names the user.
- **White-label**: the portal shows the display name and logo (Authelia's `asset_path`) and no product name; Authelia's own
  "Powered by Authelia" line may remain.

### As built in phase 6a

Where remote devices depart from "Remote devices" below ([docs/edge-devices.md](../../edge-devices.md) is the operator's page):

- **The client network** (`edgedevices.py`, setting `sfclients`): one /20 for every exit, picked from sfnet's candidates and never
  the edge network's (172.29.160.0/20 on a fresh controller), a /24 per exit with the exit at `.1` on `sfc-<8 hex>`, one UDP port
  for all exits. Made when the first device is added. The exit reuses its edge-network WireGuard key on `sfc-*`. Devices are
  IPv4 only.
- **A device** is `edge_devices` (migration 7): name, owner (a sign-in name), home exit, address, public key, whether the key was made
  here, groups, its preshared key sealed to the exit's seal key (X25519 + ML-KEM-1024) with that key's fingerprint, and its last
  handshake and bytes. `device-add` and `device-revoke` are plans of the `change` permission that publish at once. A revoked device's
  row is deleted (the audit keeps who, which key, which address) and its address is held back 14 days. There is no "disabled" state.
- **Make it for me** answers once with the `.conf`, a QR code (the main controller's `qrsvg.py`, so no new dependency) and the file's
  name; the private key is in that answer only. The crypto inventory gains `wireguard-device-keys` (classical exception, a preshared
  key on each), `device-psk` (pq) and `device-key-made-here` (a classical exception once any key was made here).
- **The `.conf`**: `AllowedIPs` is the exit's one client address (every private resource and the DNS are there), `DNS = <exit>,
  edge.internal`, `PersistentKeepalive = 25`, and no comment or name that names a product.
- **`user` is the device's owner, not a sign-in**: a device is a machine identity (the owner's instruction for 6a), so `user: [alex]`
  matches any device of alex's, and a signed-in alex on the internet never matches it. `device` takes a device or `group:<name>`.
  Both compile to nginx `geo` blocks of the exit's device addresses, and are refused on the storage network.
- **Private HTTP** is served on `<client address>:80` and `:443` (`listen ADDR:PORT`, which nginx answers from its wildcard socket
  by the address a connection came to), with `http/_clients.conf` refusing every other name there. Its certificate is the exit's
  self-signed one: no public authority issues `edge.internal`, so port 80 inside the tunnel is the plain way in. `login` cannot work
  there (the sign-in's cookie is for the public domain), so a rule that needs a sign-in answers 403 to a device.
- **Private TCP and UDP** listen on the port's wildcard (nginx's stream module binds `ADDR:PORT` for real, and the address exists
  only once `sfc-*` is up), guarded twice: the firewall opens the port on `sfc-*` only, and a `geo` on the client range closes any
  connection from elsewhere.
- **The firewall** (`compile_nginx.nft_ruleset`, `clients` in `firewall.json`): on `sfc-*`, tcp 53, 80, 443 and the private TCP ports
  and udp 53 and the private UDP ports to the client address, and ping; everything else from a device is dropped (`dropped_devices`);
  a `prerouting` chain at priority raw drops and logs whatever a device sends to any other address (`device_egress`), before routing,
  so not even the exit's other addresses are reached; the exit opens nothing towards `sfc-*`; a packet from the client range on
  another interface is dropped as spoofed.
- **The DNS** is a small resolver in the exit's own Python (`clientdns.py`), not unbound or dnsmasq: A records for its private names,
  NXDOMAIN for the rest of `edge.internal`, and every other question passed to the exit's resolver and back, because the WireGuard
  apps send all DNS to the tunnel's server. Only the client range is answered. Nothing is cached or logged.
- **The home exit's peering** to sites of resources served by other exits is not built: a device reaches the private resources its
  home exit (or standby) serves.
- **Monitoring**: each exit's status carries `devices` (handshake and bytes per key, from `wg show`); `device-unseen` (threshold
  `device_unseen_days`, 90) and `device-egress` are alerts; `edge_device_hits` keeps requests, refusals and bytes per device,
  resource and day for 14 days; the Visitors tab shows a device's name with its address.
- **Steps**: `edge-exit` takes an optional devices' port and publishes it; `edge-dnat` already forwards up to 8 UDP ports, and its
  help says to add the devices' one. Never 22 or 8006.

### As built in phases 7 and 8

Where the wizard, the connection and what the main controller shows depart from the sections above ([docs/edge.md](../../edge.md) is
the operator's page):

- **The connection is a signed admin client, not a platform token** (`storageforge_edge/admin.py`, `storageforge_index/edgeconnection.py`).
  The main controller has a hybrid signing key (ML-DSA-87 with Ed25519, both must verify) whose seeds are in its vault under
  `edge-admin-key`, released only to the `edge:controller` platform; the edge controller trusts its public key by name (`main`), set by
  the deploy (`admin trust main --key-file -`) or by adoption (a one-time `sfa1.` token, 24 hours, spent on that key with a signed
  proof). Every request is a signed envelope with a nonce and the time (the nodes' format, a window of 300 seconds), over TLS with the
  certificate pinned by SHA-256 before anything is sent. No bearer token exists. A changed certificate stops every request and raises
  `security-edge-cert` (critical, cannot be muted) until a security manager accepts the new one with their password.
- **Plans an admin client asks for skip the edge's re-confirm** (`reconfirm='admin-client'`): the re-confirm is a fresh second factor
  through Authelia (answer 18), which a machine cannot give. The main controller's own plan review, password and audit stand in for it,
  and the edge audits each as `admin:main`.
- **The main controller shows status, not the Edge page.** Its Edge view (Infrastructure → Edge) shows the nodes, resources, findings
  and backups the edge controller last reported, and deploys; resources, rules and devices are changed on the edge controller's own
  page. Showing that page inside the main UI with every change through its API is not built.
- **The wizard** (`edgedeploy.py`, `static/edgewizard.js`) is the five steps of "Deploying it: the wizard". Its answers become one
  ordinary plan (`Edge: set up`): `runtime-install` where Docker is missing, `edge-controller` (the compose file of
  `docker-compose.edge.yml` with images instead of builds, project `sf-edge`, `steps_edgectl.py`), the controller's own local nodes'
  tokens made on its host (`node-token`, written to the host's secret folder, never sent), `edge-enrol` in the controller for every
  other node (the token from the controller straight into the vault, released only to that host's `edge-exit` or `edge-site` step),
  each node's step, `edge-dnat` on a Proxmox VE host, and `edge-configure` (the exits' endpoints and the first resource, its target
  and rule). `edge-cert` and `edge-route` are a second plan (`Edge: check the first resource`), since a host's script runs once and the
  certificate needs the resource first. Steps in the controller (`changes.CONTROLLER`) run in the main controller, not on a host.
- **A new Proxmox VE guest is a plan of its own** (`Edge: new guest`, `pve-ct` or `pve-vm` with Debian 13), applied before the wizard
  runs again with the guest scanned. An LXC guest is made privileged, since Docker in an unprivileged container needs nesting the
  `pve-ct` step does not set; a VM avoids that.
- **On an exit, the controller's page is published on the exit's address** (`0.0.0.0:8470` by default, the wizard's "Published
  on"), for the operator, behind Authelia with a second factor. Its nodes no longer use it: since "As built: management over the edge
  network" below they enrol and pull over `sfedge` only, and `edge-dnat` never forwards the controller's port (it had `api_port`
  until then).
- **Moving the edge controller is by backup, restore and adoption**, not a signed bundle pointing nodes at a new address: the wizard
  refuses another host for a deployed controller and says how ([docs/edge-standalone.md](../../edge-standalone.md#moving-the-edge-controller)).
  Nodes find the new host by the same domain name. An adopted install's container is left to whoever installed it: the wizard adds
  and removes its nodes only.
- **Remove** is a plan: one last `edge-backup`, each node's container absent and purged (purge needs destructive steps), the
  forwards absent, the controller absent (volumes kept), and `edge-forget`. The backups stay in the main controller's backup folder.
- **The nightly backup** is pulled by the main controller's nightly run: the edge makes an age file with the passphrase the main
  controller keeps in its vault (`edge-backup-passphrase`, sent in the signed request: age's scrypt format is symmetric, so post-quantum
  as it is), checked against the size and SHA-256 the edge states, kept mode 600 under `backups/edge/`, the last 14.
- **Findings** go to the notification center as an `edge` source: `edge-public` (open to everyone with no sign-in),
  `edge-no-login-paths` (allow-no-login on more than one path), the edge's own alerts mapped (`edge-rule-unmatched` for 30 days,
  `edge-cert` near expiry, `edge-device-unseen`, `edge-tunnel-down`, and the rest), `edge-node-silent` (no pull for an hour, from the
  main controller's reading too), `edge-unreachable`, `edge-backup` and `security-edge-cert`.
- **Exposure**: `/api/exposure` and the map's exposure list the resources published through the edge with their level (`any`,
  `any-login`, `vpn` for devices only, `blocked`). Rating the exit host's own ports through the forward is left to the scan, which
  reads the forward like any listener.
- **Crypto inventory**: `edge-admin-link` (hybrid; `classical-no-pq` when the edge's proxy negotiated no ML-KEM group) and every row of
  the edge's own inventory as `edge:<id>`.
- **The standalone set-up kit** (`standalone.py`, the edge page's **Set up hosts** tab, `storageforge-edge kit`) gives files per host
  instead of a plan: `setup.sh` and `compose.yml` with the node's one-time token, and `nftables.nft` for a Proxmox VE host. The first
  resource is not in it: an exit must enrol before a resource can be given one.
- **White-label**: the new UI names no product; `test_white_label` now also scans for "SF Edge" and "SFProxy" in every page,
  script and string table.
- **The lab tier** is tier 30, the only one on the operator's own hardware (`$SFLAB_STATE/edge-hardware.json`), with Let's Encrypt's
  staging directory; every check is a skip without that file.

### As built: management over the edge network

The design's way, built late (before the release, not lab-tested): every call a node makes to its controller goes over `sfedge`, to
the controller's own address there, and never to an address of the controller's on the internet or the LAN.

- **The controller is a member of `sfedge`** through its **link** (`storageforge_edge/link.py`, the `link` service of
  `docker-compose.edge.yml`, run from the site connector's image as `storageforge-edge-site link run`): a node of kind `controller`,
  named `controller` (a reserved name), with its own address, WireGuard key, seal key and a preshared key per pair sealed like every
  other (`seal.py`). It joins with a token the controller writes for it to a volume only the two mount (`/link/token`, 0640, group
  10003; `bootstrap.link_token`, refreshed every minute while it has not joined), at the controller's **nodes' listener**
  (`serve --nodes-listen 0.0.0.0:8471`, `create_app(nodes_only=True)`: the node routes and nothing else, on the certificate nodes pin),
  which is reachable inside the compose project only.
- **The controller calls out to every exit**, at the exit's public endpoint or, for an exit on the controller's own host or behind the
  same NAT, its **controller endpoint** (`net endpoint EXIT ADDRESS --controller ADDRESS`), with `PersistentKeepalive = 25`. An exit
  has no endpoint for the controller and never calls it: it answers. So the controller works from behind NAT with nothing published
  or forwarded to it. Sites still call their exits.
- **A site reaches the controller through an exit** (its **relay**: the exit it enrolled through, else the first of its exits by
  name). The site's peer for that exit is trusted for the controller's `/32` too; the controller's peer for the exit for the relayed
  sites' `/32`s; the exit forwards only those sites' TCP to the controller's API port and the answers back, on the edge interface
  (`exit/firewall.json`'s `relay` and `controller_net`; the exit container has `net.ipv4.ip_forward=1`, its forward chain drops the rest).
- **The link passes the API on as bytes**: nginx (stream, no TLS of its own) listens at the controller's edge network address, port
  8470, and proxies to `edge:8471`. TLS is end to end, with the certificate the node pinned at enrolment. Its own nftables table
  (`storageforge_edge_link`) lets in only WireGuard from the exits it calls and, on the edge interface only, the API port at its own
  address; out, WireGuard to its exits, the controller beside it and DNS.
- **Enrolment needs no URL** (tokens `sfe2.<secret>.<fingerprint>.<join information>`, `tokens.py`, `bootstrap.py`): once the link
  has joined, every token for an exit or a site carries the node's name, kind and edge network address, the interface and port, and
  the controller's address, API port and WireGuard key; a site's also names the exit it joins through, with its public endpoint and
  key. The node's **bootstrap WireGuard key and preshared key are derived from the token's secret** (HKDF-SHA512); the controller puts
  the node on the network with that public key when the token is made (`edgenet.pre_join`) and seals the bootstrap pair's key to the
  pair's other end (the controller's link for an exit, the exit for a site). The node brings the bootstrap tunnel up, with a firewall
  for it, enrols at `https://<controller's edge address>:8470` and gets its first bundle in the enrolment's answer, which replaces the
  bootstrap key with the one it made and the pair's key with a new one. A token is still single-use, 24 hours, and stored as SHA-256;
  an unused token's place on the network goes when the token does. An exit's token needs its public address (where it is called); a
  site's needs an enrolled exit with one. A controller without a link (one installed by hand before this, and not updated) still
  makes `sfe1` tokens, and its nodes enrol at its URL as before.
- **SF-managed** (`edgedeploy.py`): `edge-controller` deploys the link too and waits for it to join (`link wait`) before it makes any
  token; an exit on the controller's own host gets its token there with its endpoint (and, behind a Proxmox VE host, its guest address
  as the controller endpoint); every other exit's `edge-enrol` carries its endpoint; the exits' hosts run before the sites' tokens are
  asked for, and a site's `edge-enrol` waits (up to 300 seconds) for an exit to have joined. A site on the controller's own host is in
  the second plan. No node step is given the controller's URL.
- **Standalone** (`standalone.py`): the kit's compose files name no URL once the link has joined; each exit needs its public address
  (and may have a controller endpoint), and a kit with sites needs an exit that has joined (the exits' kit first).
- **The firewalls**: every node lets the controller's API out on the edge interface only, to the controller's edge address
  (`edgesites.nft_ruleset(tunnel=...)`, `compile_nginx.nft_ruleset(controller_net, api_only)`); an exit drops the API port on every
  other interface once it has no URL left to fall back to.
- **Migration**: every bundle carries `sfedge/controller.json` once the link has joined. A node enrolled at the URL moves at its next
  bundle (`Node.follow_controller`): it calls the edge address from then on and keeps the URL as a fallback, used only when the edge
  address cannot be reached; the first answer over the edge network drops the fallback for good, and the node reloads its firewall
  without the URL. The controller notes a pull at its own address (`edge_nodes.url_pull_at`) and raises `node-public-url` (and the
  main controller's `edge-node-public-url`) while the link is up; once a node has pulled over the edge network, the controller's own
  address refuses it (403). `tunnel-down` covers the controller's link and each exit too.
- **Management ports are never forwarded** (`composefiles.NEVER`): 22, 8006, 8470 and 8471 are refused by the forwards' writer, the
  plan's check, the step's validation and the host's script, and no node's compose file publishes them. A stored `edge-dnat` plan that
  still asks for `api_port` is refused.

### As built: domains, DNS records and DNS-01 (edge-dns)

The owner's requests of 2026-12-12: internal and external domains with their DNS records managed here; "Pangolin lets you set name
servers like ns1.pangolin.net and it will handle all of the dns records for my domains but I also lose access to the plain records -
this is meant to keep that access"; Let's Encrypt, compatible with Proxmox's PowerDNS plugins. With the owner's rules: white-label
(nameservers are `ns1`/`ns2` of the user's own domain), post-quantum with classical only as visible exceptions (DNSSEC, TSIG, the
providers' TLS), every change a plan (but for scoped API keys, which apply at once and are audited), secrets sealed, and management
never on the internet. The user's guide is [docs/edge-dns.md](../../edge-dns.md). Built, not lab-tested.

- **Data** (`store.py`, migration 10): `edge_domains` (kind external or internal; hosting exits, provider, manual or internal; the
  provider's options and its sealed secret; the nameserver exits in order and an external secondary; DNSSEC and its DS; the wildcard;
  a LAN push and its sealed secret; what was last pushed, drift, the last error), `edge_records` (one row per rrset, with the label
  of what made it, `managed`, and `pinned`), `edge_dns_keys` (a scoped key's SHA-256 and scopes), `edge_dns_tsig` (each nameserver
  exit's TSIG key, sealed to the controller and to the exit), and `edge_resources.zone` (a private resource's internal domain).
- **Records** (`dnsrecords.py`): rrsets checked one by one and as a zone (CNAME and ALIAS rules, targets that are addresses or
  CNAMEs, CAA against the names that get Let's Encrypt certificates); zone files read and written with dnspython; AXFR with an
  optional TSIG key.
- **Hosts** (`dnsproviders.py`): one interface (list, apply, zone, create, delete, metadata, TSIG keys, DNSSEC keys, notify,
  capabilities: minimum TTL, apex NS, ALIAS) over PowerDNS's API, RFC 2136, deSEC, Hetzner DNS, Cloudflare, OVH and Gandi LiveDNS.
  Paged lists are read whole. PowerDNS and RFC 2136 are tested against a real PowerDNS; the others against stand-ins of their
  documented APIs (`tests/dnsfakes.py`).
- **The hidden primary** (`dnsprimary.py`, the `dns` service): the pinned `powerdns/pdns-auth-50` image in the link's network
  namespace, its sqlite database on the `dns` volume (made once from the image's schema), its configuration written by the
  controller's `init` (API key 0600 once; transfers only with a zone's TSIG key or from its ALLOW-AXFR-FROM; NOTIFY only to private
  ranges; no version, no security poll). Its API listens on 127.0.0.1:8081; the link puts TLS 1.3 with the hybrid groups in front
  (8082, a certificate of its own in the link volume, pinned by the controller). The link's nftables table lets 5300 in from the
  nameserver exits on the edge interface and NOTIFY out to them, and 5300 and 8082 on the compose network; port 53 is published on
  `STORAGEFORGE_EDGE_DNS_BIND` (127.0.0.1 by default, a private address at most) for the LAN.
- **Writing** (`edgedns.py`): after every applied plan of these kinds and every 15 minutes (`monitor.tick`), `settle` writes the
  managed records again (`resource:<name>`, `ns`, `glue:<exit>`; a person's record and a pinned one win), makes a TSIG key for each
  nameserver exit (again when the exit has a new seal key; the exits' bundles are made again then), drops the primary's zones that
  are no longer domains here, and pushes every domain: the difference between what is kept here and what the host has, with what
  was last pushed as the base. A host's rrset that differs from that base, or that was never ours, is **drift**: kept, shown and
  alerted (`dns-drift`), never overwritten unless a `dns-sync` plan says overwrite or adopt. A failed write is kept on the domain
  (`dns-sync` alert). The primary's zones get TSIG-ALLOW-AXFR, ALSO-NOTIFY (the exits' edge addresses, port 5300, and an external
  secondary), ALLOW-AXFR-FROM (the external secondary) and SOA-EDIT-API; with DNSSEC, one ECDSA P-256 key and its DS.
- **The exits as nameservers** (`exitdns.py`): `exit/dns.json` (the primary's edge address and port, the TSIG key sealed to the
  exit, the zones and their external secondaries) makes the exit start NSD (Wolfi's `nsd`, in the exit's image) as uid 10006,
  on 5300 (published as 53), as a secondary of those zones only: `request-xfr` with the key, `allow-notify` from the primary's
  address with the same key (PowerDNS signs its NOTIFY with the zone's TSIG-ALLOW-AXFR key), zones on the run tmpfs (the state
  folder is root's alone; a secondary transfers again when it starts), `provide-xfr` and `notify` to an external secondary only, no recursion, no version, no identity, `refuse-any`. The
  exit's firewall opens 5300 to everyone and, on the edge interface, NOTIFY in from the primary and the transfers out to it.
  `edge-exit` (and the kit) publish 53 only when the exit is a nameserver; `edge-dnat` forwards 53 udp and tcp then, and still never
  22, 8006, 8470 or 8471.
- **Certificates**: a wildcard (`wc--all.<domain>`, names the domain and `*.domain`) and private resources' names in an internal
  domain (proved in the external domain above it) are issued by DNS-01: the exit's acme.sh runs its own hook (`dns_sfedge`), which
  calls `storageforge-edge-exit acme-dns add|rm`, a signed request over the edge network (`POST /api/v1/acme-dns`, purpose
  `acme-dns`); the controller takes only `_acme-challenge.<name>` for that exit's own DNS-01 names (`acme:<exit>`, TTL 60) and
  writes it where the domain lives. The exit reports a failed issue or renewal with its reason; the controller raises `cert-failed`.
- **Internal domains**: answered by each exit's client DNS to remote devices (`exit/internal.json`; dnspython, authoritative, CNAMEs
  followed inside the zone), by the hidden primary on the LAN, or pushed to the LAN's own server (`lanpush.py`: Technitium,
  Pi-hole 6, AdGuard Home, OPNsense's Unbound; the secret sealed).
- **The PowerDNS-compatible API** (`pdnsapi.py`): the routes Proxmox VE's SDN PowerDNS plugin and acme.sh's `dns_pdns` call, on the
  page's listener and the nodes' listener (so on the private bind, the edge network through the link, and the client network for
  staff devices), refused from any address that is not private, 120 requests a minute and 10 bad keys a minute per address. Keys
  are scoped (zones, name patterns, types); a request with one rrset outside the scope is refused whole; the controller's managed
  records and a domain's nameservers are refused; what is taken applies at once, audited (`dns-key-change`), labelled `key:<name>`.
- **The page**: a Domains tab (domains, where their DNS lives, nameservers with glue and DS, certificates, resources, state; the zone
  editor with a draft planned whole, pins and overrides, drift with overwrite and adopt, import and export; keys added, shown once,
  revoked). Every text is white-label.
- **The wizards**: a Domains step in the main controller's wizard (a domain on the exits, kept by hand, or internal; never a
  provider's, whose token would pass through its plan), carried by `edge-configure` as `domain-add` plans through the admin API,
  which takes `domain-add` without secrets only. The standalone kit marks an exit as a nameserver.
- **Crypto inventory**: `dns-dnssec`, `dns-tsig` and `dns-provider-tls` (exceptions when in use), `dns-primary-api` (hybrid),
  `dns-keys` (post-quantum); `dns.seal` and the primary's database are in the backup.

### As built: several exits per resource

The owner's request of 2026-12-12: several exits per resource, all active, with DNS following their health, and a device on any exit
reaching every private resource it is allowed. The user's guides are [the exit](../../edge-exit.md#several-exits),
[domains](../../edge-dns.md#records-that-follow-the-exits) and [remote devices](../../edge-devices.md#private-resources). Built, not
lab-tested.

- **Data** (`store.py`, migration 11): `edge_resource_exits` (resource, exit, position, role `active`/`standby`/`drain`, a weight
  kept for display, the role a drain replaced), filled from `exit_host` (active, first) and `standby_host` (standby, second), which
  stay in step for whatever still reads them; `edge_exit_health` (per exit and resource: up or down, since when, a pending change
  and since when, why); `edge_probes` (each prober's last verdict per exit, resource and path, and when it last answered);
  `edge_failover` (each resource's set in its records, its mode and why); `edge_node_traffic` (requests, refusals and bytes per
  exit and hour); `edge_resources.relay_port` (39000 to 39999, unique) and `dns_pinned`.
- **Plans**: `resource-exit` takes `exits` (a list of names or `{exit, role, weight}`, at most 16), or `exit` and `standby` as
  before (the exit active, the standby standby), and `dns_pinned`; `exit-drain` (change) drains or undrains an exit for every
  resource it serves; `failover-set` (settings) sets the TTL, the silence limit, the down and up delays and the probe interval. A
  plan that changes exits follows the records within it (`dns-exits` in the audit, with the plan). `resource-add` refuses ports
  8480 and 39000 to 39999.
- **Every exit listed** gets the resource's nginx, ModSecurity and certificate request (`certs.json` role `exit`, `standby` or
  `drain`) and its access rules; the sites peer with every exit of their resources (any role).
- **Health** (`exithealth.py`): per exit and resource, from *heard* (the last pull or status within 150 s) and from *probes*: each
  exit probes every other exit's public HTTP and TCP resources every 30 s (`exit/probes.json`; `exit.probe_once`), at the public
  address with TLS and the resource's name (`GET /`) and at the edge address; up is any answer but 502, 503 and 504, including the
  rules' 444; a prober's public verdict counts once it has answered in the last 24 hours, else its mesh verdict; with fresh probes,
  more than half down is down; with none, heard decides. The results come back in the exits' status (`controller.take_logs`).
  Since 2026-12-24 the controller is a prober too (`exithealth.witness`, a thread of `serve`), at the public addresses of resources
  on two exits or more whose rules let anyone in, and one prober alone never takes down an exit that is still heard from
  (`exit-disputed` warns instead): with two exits, the word of one was enough to move the other's visitors to itself.
  **Hysteresis**: down after 60 s, up after 180 s, judged every 15 s by a thread of `serve` (`STORAGEFORGE_EDGE_FAILOVER_EVERY`).
  An exit with no health yet counts as up.
- **The records** (`edgedns.managed_for`): `A` and `AAAA` of a public resource hold the healthy active exits' public addresses, else
  the healthy standbys', else the last set (never empty, `exits-all-down` crit). The TTL is `failover.ttl` (60, 60 to 3600) raised
  to the host's least (`effective_ttl`: deSEC 3600, Gandi 300, the others 60). A change is applied at once: `follow` writes the set,
  `settle` writes and pushes only the domains touched, and `monitor.sync` sends the alerts (`dns-failover`, `exit-unhealthy`,
  `exits-all-down`, `dns-pinned-down`). Pinned resources are skipped by `refresh` and by `follow`.
- **The exit mesh** (`edgenet.exit_mesh`, `edges`): every pair of active exits peers, with a sealed preshared key, the endpoint of
  the other and keepalive 25. Over it: HTTP-01 tokens (`compile_nginx.acme_conf` falls back to `@sfe_acme_peers`, the other exits'
  `PEER_ACME_PORT` 8480, which answers the other exits only and never passes a question on); the probes; and the relays. The
  exit's firewall lets the other exits' edge addresses in on 443, the stream ports, 8480 and the relay ports, and the gate opens the
  public ports to their public addresses (for the probes; nginx's rules still decide).
- **Devices across exits** (`edgeexits.relayed_on`, `relays_from`, `compile_nginx.relay_conf`): an exit with remote devices serves
  every private (or both) resource it does not serve itself as a private resource on its client address, with the resource's
  rules, WAF and devices' identities, and its targets are the serving exits' edge addresses at the resource's relay port. The
  serving exit listens on that port (`stream/_relay.conf`, bytes only, `$sfe_verdict relay`, not counted again) for those exits'
  addresses only and passes on to the resource's site targets. Each exit's client DNS answers every private name, and every
  resource name of an internal domain (`exit/internal.json`), with its own client address.
- **The page**: an Exits tab (health, role, health and DNS per resource, traffic over 24 hours, nameserver, drain and undrain, the
  settings); a resource's Exits editor (a role per exit, pin); the Domains tab shows each domain's TTL. `GET /api/exits`. The
  command line: `site exit RESOURCE [EXIT...] [--standby EXIT]... [--drain EXIT]...` (the whole list), `exits [--json]`,
  `exits drain|undrain EXIT`, `exits check`.
- **The wizards**: the main wizard's resource step gives each exit a role (all active by default) and `edge-configure` carries
  `exits` (`name:role`); "Standby of" is gone from both wizards.

### Workers on the exits (edge functions)

The owner's request of 2026-12-12: "yet another feature set for the edge/proxy system: https://github.com/cloudflare/workerd",
"directly useful across the system and make everything more durable", built on `proxy` first and on `main` later. This section is
the `proxy` part: **workers on the exits**. An admin attaches a worker (JavaScript modules and WebAssembly, written to the Workers
API) to an HTTP resource; every exit that serves the resource runs it, in front of the resource's targets. What it is for:
redirects and rewrites, headers added or taken away, a check of its own before a request goes on, maintenance and error pages, A/B
routing, answers cached at the edge. The user's guide is [docs/edge-workers.md](../../edge-workers.md). Every word a browser sees
says *Workers* or *Edge functions*; workerd and its maker are named in code and in the repository's docs only (white-label).

**What upstream says, and what it means here** (read on 2026-12-12 from the repository at tag `v1.20261210.1`):

- workerd's README: "`workerd` is not a hardened sandbox", and "Run possibly-malicious code inside a virtual machine or another
  secure sandbox." A worker's code is the admin's, but it is code that reads what visitors send: it runs in a container of its own
  (below), never in the exit's container, where the keys are.
- The configuration is Cap'n Proto text (`src/workerd/server/workerd.capnp`): services (`worker`, `network`, `external`, `disk`),
  sockets, `globalOutbound` (default the service called `internet`), `durableObjectNamespaces` with `uniqueKey`, and
  `durableObjectStorage = (localDisk = "<a disk service>")`, marked experimental upstream, one SQLite file per object under a
  folder named by the namespace's `uniqueKey`. `tails` names tail workers, which get each request's console lines and exceptions.
  A `network` service with `allow = []` reaches nothing (tried: `fetch()` answers "connecting to example.com:443 is not allowed").
- workerd has **no CPU time limit and no memory limit of its own** (none in the schema). Tried: a worker in a busy loop stops the
  whole process from answering anything. So the limits are the container's and ours (below).
- Releases are GitHub assets with no checksum file; the GitHub API gives each asset's SHA-256, and the downloaded
  `workerd-linux-64.gz` of `v1.20261210.1` has that digest (`8b8b12e0…0c3d`, checked here). The binary is linked against glibc
  (libc, libm, libdl, librt, libpthread), which Wolfi has. **Wolfi does not package workerd** (checked on 2026-12-12 against the
  wolfi-base apk index): it is pinned by version and checksum from the release, a recorded supply-chain exception as CrowdSec's
  image is. Licence: Apache-2.0.
- Outbound TLS: upstream's own words (PR #9009, open on 2026-12-12): "Self-hosted workerd currently offers only classical key
  exchange for outbound TLS." workerd never makes a TLS connection here (below), so that does not reach the PQ directive.

**The containers.** The exit gets a third container, `worker` (image `storageforge-edgeworker`, Dockerfile target `edgeworker`:
the Wolfi base, busybox, and the workerd binary, nothing else; no Python, no package manager):

- uid 10007, read-only root, every capability dropped, `no-new-privileges`, limits on memory (768 MiB for every worker together),
  CPU (1) and pids (256); a tmpfs for `/tmp`; no port published, no environment, no secret.
- its only network is `workers`, a Docker network of its own with `internal: true` (no way out of the host), a /29 shared with the
  exit container and nothing else. Fixed addresses (`10.255.255.250` the exit, `.251` the worker, both settable).
- two volumes: the configuration (written by the exit, read-only here) and the Durable Objects' data (written here; the exit
  snapshots it and writes a restore into a new folder as uid 10007, in a child process of its own). The exit container joins group
  10007 (`group_add`) to gather the log lines and read a snapshot, since it has no `DAC_OVERRIDE`.
- it never sees a secret: no token, no key, no Authelia secret is in its volumes or environment. The exit's state volume is not
  mounted in it.

A small supervisor (busybox `sh`, `docker/edge-worker/run.sh`) runs **one workerd process per attached resource**, each with its own
configuration, so one worker's busy loop or crash stops that resource's worker only. Before it starts one it checks every file's
SHA-256 against the manifest the exit wrote (the exit checked them already against the signed bundle: this is the second look, in
the container that runs them). Each process answers a health socket; one that does not answer three times in a row (about 15 s) is
killed and started again. V8's heap is capped per process (`v8Flags = ["--max-old-space-size=N"]`, the attachment's memory
limit): a worker over it dies, and only it is restarted.

**The path of a request.** Nothing in front of the worker moves:

```
visitor → nftables (bans, CrowdSec, the gate) → nginx: access rules → ModSecurity + CRS → Authelia (when a rule needs it)
        → the worker (workerd, http on the workers network) → env.ORIGIN.fetch() → nginx's origin listener for the resource
        → the resource's targets over the edge network, as before
```

The worker replaces the `proxy_pass` of the resource's location and nothing else; a request it sees has passed every check, and
its answer goes back out through the same nginx (the access log line, the WAF's response phases as the resource has them). Its `env.ORIGIN` is a service binding to an nginx listener on the exit's workers address that only the
worker's address may use, which proxies to the resource's upstream. Of the identity, the worker is told the user and the groups only: `Remote-User` and
`Remote-Groups` are Authelia's answer when the resource forwards the identity, `Remote-Name` and `Remote-Email` are always empty,
and none is ever what the visitor sent. The origin listener passes on the user and groups the worker sends (empty when the resource
forwards no identity), so the targets behind a worker get those two and not the name and email. `Authorization` and `Cookie` reach
it as they reach a target today (they are the visitor's own).

**Outbound: nothing by default.** `globalOutbound` is a `network` service that allows nothing. A worker may reach only the hosts
its definition lists (`outbound`: `host` or `host:port`, HTTPS, at most 16, a name and never an address or an internal name), each
shown in the plan's review. A small router worker of ours is the worker's `globalOutbound`; it holds one service binding per listed
host, so the worker just calls `fetch("https://api.example.net/...")`: a listed host goes to an nginx listener on the exit for it, and nginx makes the TLS connection (TLS 1.3 and 1.2, the hybrid
groups first, `X25519MLKEM768`, the CA bundle, the name checked), and logs it. Anything else is refused inside workerd. So the TLS
to an outside host is nginx's, with the exit's PQ groups; whether a host speaks a hybrid group is up to it. The edge inventory (and
so the main one) has the row `exit-worker-outbound`, a recorded classical exception for the fallback a host without ML-KEM gets.

**Fail open or closed, per resource** (`fail`: `closed` by default). nginx gives the worker the attachment's time limit
(`timeout_ms`, 100 to 30000, default 5000; the entry module races the worker against it, nginx's own timeouts are a second
longer). A refused connection or nginx's timeout (502, 504, caught by an `error_page` first in the location), or an exception the
worker did not catch or the time limit (the entry module answers with `X-Accel-Redirect: @sfe_worker_failed`, a named location;
it takes any `X-Accel-*` header out of the worker's own answers, so only ours reaches nginx) is:

- `closed`: a 503 with a plain page that names nothing ("Not available");
- `open`: the request goes to the resource's targets directly, as it would with no worker (with the WAF again on that path, and
  without the rate limit, which the request passed once).

The worker's own error pages (a 404 it returns, a 500 it makes) pass through as they are: there is no `proxy_intercept_errors`.

**Distribution.** A worker is stored on the controller (`edge_workers`, `edge_worker_versions`): each version's modules, its SHA-256
(over the canonical JSON of its modules), who made it and when. A worker is changed only through a plan (`worker-set`,
`worker-remove`, `worker-attach`, `worker-detach`), with review and re-confirm; the review of `worker-set` shows the unified diff
of every module against the version before, its outbound hosts, its Durable Objects and the resources and exits that run it.
Limits: 1 MiB per worker (all modules), 32 modules, module names `[A-Za-z0-9_.-]`, kinds `esm`, `wasm` (base64 in the
plan), `json`, `text`; one `esm` main module that has a default export; a compatibility date. An attachment runs the worker's
current version; going back is a `worker-set` with an old version's modules (each version's code is shown under Versions).

It reaches the exits in the existing bundle, signed as every bundle is (Ed25519 and ML-DSA-87): `exit/workers.json` (the
attachments on this exit, each with the worker, its version's SHA-256, each module's SHA-256, its limits, its outbound hosts, its
Durable Objects and their home) and `exit/workers/<worker>/<version>/<module>` (the code; wasm as base64). The exit checks each
module against its SHA-256 and the version's SHA-256 before it writes anything to the worker's volume, and refuses the whole set
otherwise. The bundle's limit (8 MiB) bounds how many workers one exit can carry.

**Durable Objects and failover.** A worker declares its Durable Objects (`durable_objects`: binding and class, at most 8). Their
storage is `localDisk` on the worker's data volume, so it survives a restart. With several exits a resource's objects would
otherwise be split, one copy per exit; instead:

- each attached resource's objects have **one home exit**: its first active exit that is up, chosen when the worker is attached
  and **sticky**: it moves only when its home is down (exithealth.py), never back by itself when the old home returns.
- on every other exit of the resource, the entry module replaces each Durable Object binding with one that sends the request to
  the home: the worker on exit B calls `env.ROOM.get(id).fetch(req)`, which goes to B's nginx, over the edge network to the home's
  nginx on port 8482 (open only to the other exits' edge addresses, as the relay ports are), and to a gateway worker in the home's
  workerd process that holds the real binding. Only `fetch()` crosses exits: RPC methods on a stub, `newUniqueId()` and alarms
  work on the home exit only, and a worker that uses them off the home gets an exception (fail open or closed applies).
- the home exit takes a **snapshot** of each namespace's SQLite files every 5 minutes when they changed (SQLite's backup API, as
  uid 10007), packs them (tar, gzip, at most 8 MiB) and sends them to the controller with a signed request (`worker-state`). The
  controller keeps the last one per resource, with its SHA-256 and time.
- when the home moves (or the first home is chosen), the controller makes a new **epoch** and writes the last snapshot's SHA-256
  into the new home's bundle; the new home fetches it with a signed request (`worker-restore`), checks it against the signed
  SHA-256, and unpacks it into a new folder for that epoch, which its workerd then uses. The old folder is left alone (removing it
  is by hand for now: see the open items below).
- **What can be lost: every write since the last snapshot the controller took** (up to 5 minutes, more if the controller was not
  reachable), when the home exit is lost. A home that comes back after the move keeps its folder, but it is no longer the home: its
  writes are not merged, and it forwards to the new home from its next bundle. A request in flight at the move can be served by
  either home. This is failover, not replication.
- a resource with one exit has nothing to forward; its snapshots still let it come back on another exit if it is moved.

**Logs and errors.** A tail worker (ours) in each process gets the console lines and exceptions of every request and writes them,
each line cut to 2 KiB and at most 50 per request, never a request or response body, to a log folder on its data volume.
The exit gathers them into `worker.json` beside its other logs (rotated, 14 days), and ships them in its batches (a new kind,
`worker`, at most 2000 lines a batch as the others); the controller keeps the last 2000 per resource for 14 days, shown per exit.
The supervisor's own restarts are lines there too.

**Test.** The controller's page has no "Test" button: running a worker on the controller would put workerd in the controller's
container (where the controller's keys are), against the isolation rule above, or need the controller to start containers. Left
out; `storageforge-edge worker test` is not built either.

**What it touches.** Tables `edge_workers`, `edge_worker_versions`, `edge_worker_attach` (resource, worker, fail, timeout, memory,
home, epoch), `edge_worker_logs`, `edge_worker_state` (migration 12). Modules: `edgeworkers.py` (the controller's side: checks,
plans, the bundle's part, homes, snapshots), `compile_workers.py` (pure: workerd's configuration, the entry, tail, router and
gateway modules, nginx's listeners), `exitworkers.py` (the exit's side). nginx: the resource's location and `http/_workers.conf`.
The firewall: the workers network's addresses and ports only, and 8482 on the edge interface for the other exits. The page: a
Workers tab. The CLI: `storageforge-edge worker add|list|show|attach|detach|remove|logs`.

**As built, and open items** (2026-12-12, branch `edge-workerd`). Built and tested in containers on one machine, not lab-tested:
tests/test_edge_workers.py (unit) and the heavy block's test_edge_worker_image (the image, a hello-world worker behind the exit's
nginx, a WAF-blocked request that never reaches it). The text above is as built; still open:

- the old epoch folders of Durable Objects are not removed by themselves;
- Durable Objects are not exercised across two exits in any test: the forwarding (`__SFE_DO_HOME`, the gateway, port 8482) is
  checked as configuration only, and so are the snapshot's send and the restore's fetch (their pure halves are unit-tested);
- a home that comes back is not told its folder is stale before its next bundle; a write it took between losing its home and that
  bundle is lost with the rest since the last snapshot;
- workerd's `localDisk` is marked experimental upstream;
- one exit carries at most 200 attachments and 400 outbound hosts (their ports), and its bundle's 8 MiB.

### The exit

**An exit is a set of containers** (owner's answer 16), from a compose file the edge controller writes and the plan, or the operator,
starts. Nothing is installed on the host but Docker. The containers share one network namespace, the exit's own, so the firewall
rules below are the container's, not the host's:

| Container | What runs in it | Image |
| :--- | :--- | :--- |
| `exit` | nginx with the ModSecurity v3 connector, the OWASP CRS and the GeoIP2 module; certbot; WireGuard (`sfe-*`, and `sfc-*` for remote devices); nftables; the node's pull loop | new Dockerfile target `edgeexit` |
| `crowdsec` | the CrowdSec engine and its nftables bouncer, reading the `exit` container's logs from a shared volume, in its network namespace (`network_mode: service:exit`) | the same target, another entrypoint |
| `authelia` | the login, when a resource asks for one | the Toolbox's `authelia` image, pinned by digest |

The `exit` container runs as the `sfnet` container does: `NET_ADMIN` and no other capability, read-only root, its config and
certificates in volumes. The host publishes only 80/tcp, 443/tcp, the edge's WireGuard port and the devices' WireGuard port. The
host's kernel needs WireGuard (Linux 5.6 or later); any distribution with Docker will do.

**The image is stock packages, as every StorageForge image is.** It is built on the Wolfi base with Wolfi's packages where Wolfi has
them (nginx, certbot, wireguard-tools, nftables, CrowdSec). Where Wolfi lacks one (the ModSecurity connector built for that nginx, the
CRS, the GeoIP2 module), the `edgeexit` target is built on `debian:13-slim` pinned by digest with Debian's packages instead, as a
recorded exception to the Wolfi line, with its scan findings listed like the enclave kernel's. Phase 4 checks which packages exist
and picks one base for the whole image, never a mix. Debian 13 has OpenSSL 3.5, so PQ TLS (`X25519MLKEM768`) works in either case.

The new edge steps on the exit. The exit's node applies them from a signed bundle (section *The edge controller*), not the main
controller's runner, so they work the same whether or not the main controller exists:

- **`edge-exit`** (once per exit): the exit's compose file and volumes; `/etc/nginx/storageforge-edge/` inside the container and
  its include line; the shared WAF config (`modsecurity.conf` from the package, `SecRuleEngine` set per resource, CRS `crs-setup.conf` with paranoia level and threshold);
  JSON access and audit logs and their rotation; the ACME webroot; an nftables table `storageforge_edge` (below); CrowdSec acquisition
  for both logs, with the `crowdsecurity/nginx`, `crowdsecurity/modsecurity` and `crowdsecurity/http-cve` collections.
- **`edge-cert`** (per domain): `certbot certonly --webroot` with a deploy hook that reloads nginx. The ACME account email is a
  setting the operator fills in (Let's Encrypt sends expiry warnings there); no address is built into StorageForge. The plan check resolves the domain
  first and refuses when it does not point at the exit.
- **`edge-route`** (per resource): one server file, `/etc/nginx/storageforge-edge/<resource>.conf`. It holds TLS with the PQ group
  list, HSTS, `limit_req`, `modsecurity on` and the resource's rule file, `auth_request` to Authelia when the login is `authelia`, and
  `proxy_pass` to the site's `sfedge` address and port. TCP and UDP resources go in a `stream` file instead. The step checks with
  `nginx -t`, reloads, and restores the previous file if the check fails.

The exit's firewall is the `exit` container's nftables, written by `storageforge-fwrules` (the program the `fw-rule` and `fw-fence`
steps already put on hosts, `steps_infra.py`) inside the container, through the shared rule engine (section *SF Net gets the same
rules*), with its rollback timer: a change is journalled with its undo, and only the node's next successful pull stops the timer.
The host's own firewall is not touched beyond the ports Docker publishes. Its rules, all deny by default:

```
forward:  sfe-* never forwards. The exit proxies, it does not route
output:   on sfe-*, only to the targets' site /32s and ports of this exit's resources; drop+log the rest
input:    80/tcp and 443/tcp from anywhere CrowdSec has not banned; the edge's and the devices' WireGuard ports; on sfe-*, only
          replies to the exit's own connections; drop+log the rest. SSH to the host is the host's business, not the container's
```

### Remote devices: an always-on, zero-trust VPN (owner's answer 14)

A phone, laptop or tablet connects to an exit as a **remote device**, with a VPN it already has, and from then on reaches what its
rules allow, from anywhere, as if it were at home, without the services it uses being on the internet.

**No app of our own.** v1 is WireGuard only (owner's answer 15): the official WireGuard app on iOS, Android, macOS, Windows and Linux,
or any client that reads a WireGuard config. On the exit it is kernel WireGuard on a client interface of its own, `sfc-<8 hex>`, on
its own port. IKEv2 through strongSwan, for the VPN built into the operating systems with no app at all, is post-1.0.

Adding a device gives, once: a QR code and a `.conf` file. The page then forgets the private part.

**Keys.** The WireGuard key is best made on the device itself: the operator pastes the device's public key, and no private key ever
leaves the phone. *Make it for me* is offered for convenience: the edge controller makes the key, shows the QR code once and keeps only
the public half; that device is listed in the crypto inventory as an exception ("private key passed through the edge controller").
Every device also gets a preshared key, made and kept as `sfedge`'s are, for post-quantum protection of the tunnel (the PQ
directive).

**Always on.** The configs are written for it: `PersistentKeepalive = 25`, the exit's address as the DNS server for `edge.internal`,
and a split tunnel: `AllowedIPs` is only the exit's private service range, so the device's other traffic goes out as usual and the
tunnel can stay up all the time at little cost (owner's answer 15: private services only, no internet egress through the exit). The
page shows how to switch on each platform's always-on: Android's *Always-on VPN*, and the WireGuard app's *On-demand* rules on iOS and
macOS.

**The path a device's request takes** (owner's answer 14). A device's connection goes through the proxy network to every service
it reaches, the same path a public visitor's request takes after the exit, never a shortcut around it:

```
phone ──WireGuard (sfc-*)──► exit: nginx (access rules, WAF, login) ──sfedge (WireGuard)──► site connector ──► the service
```

- **Hop by hop, each one checked.** The phone's tunnel ends on the exit. The exit's proxy decides, per device and per person, whether
  the request may go on; only then does it travel over `sfedge` to the site connector, which forwards it to the one declared
  `address:port`, as it does for public requests. Each hop is a WireGuard tunnel of its own, with its own keys and preshared key.
- **The device's home exit.** A device belongs to one exit, the one it connects to. Every resource its rules allow, public or
  private, is served on that exit; when a resource's site does not yet peer with that exit, the plan adds that peering on `sfedge`,
  for that resource's targets only. So a device on exit A reaches a service on a site normally published through exit B, through A,
  without anything being routed between exits.
- **Why not route the phone straight into `sfedge`.** A phone that was a peer on `sfedge` could reach every site address the exit
  can, and a lost phone would be a key to the whole proxy network. Ending its tunnel at the exit's proxy keeps the zero-trust promise:
  the phone reaches services, never networks.

**Zero trust, a VPN and a proxy at once.** A device is an identity, and every request it makes is checked like a visitor's, with
more to go on:

- **The device's traffic is never routed into a site** (it is proxied there, above). On the exit, `sfc-*` reaches only the exit's own proxy addresses for
  private services and its DNS, never the internet, `sfe-*`, `sfnet` or a LAN. The exit's firewall drops and
  logs the rest, deny by default as everywhere else.
- **Private resources.** A resource gets an audience: `public` (as now), `private` (only remote devices, never on the internet), or
  `both`. A private resource is served by the same nginx, WAF, `upstream` and site connector as a public one, on the exit's address
  inside the client network, with a name under `edge.internal` that the exit's DNS answers only to devices (owner's answer 15). So a phone reaches `nextcloud.edge.internal` at full speed with the WAF in front, and the internet sees nothing.
- **Rules know the device and the person.** Access rules gain two matches: `device` (one device, or a device group) and `user`
  (through Authelia, when the resource asks for a login). A rule can say "Alex's phone and laptop may reach Home Assistant and
  Nextcloud, nothing else", and a lost phone is one click away from reaching nothing.
- **TCP and UDP too.** Private TCP and UDP resources (SSH, a game server, SMB to one share) go through nginx `stream` per device
  address, so even non-HTTP services are reached through the proxy, never by routing.
- **No internet egress** through the exit (owner's answer 15). A device's tunnel carries only its traffic to private services and
  their names; it is not a privacy VPN. Full-tunnel egress is post-1.0.

**Revoking.** Removing a device, or disabling it, takes its peer off the exit at the next bundle (seconds). Devices not seen for 90 days are flagged.

**Seen and logged.** Each device's handshakes, bytes and the resources it reached are logged like visitors' (section *Logging and
monitoring*), shown on the device's page and in the Visitors tab with the device's name instead of an address.

**Behind a Proxmox host's one address** (answer 11): the devices' WireGuard port is forwarded too, and listed in the wizard before anything is applied.

### Encrypted DNS for remote devices (DNS over HTTPS and over TLS)

The owner's request of 2026-12-12: "dns over https support for clients on the SF proxy and private DNS server". Each exit answers its
remote devices' DNS over HTTPS (RFC 8484, `https://<name>/dns-query`, GET and POST, `application/dns-message`) and DNS over TLS
(RFC 7858, port 853, which is what Android's *Private DNS* speaks), with the same answers as the client network's plain DNS on 53
(`clientdns.py`). It is off until a plan (`dns-client-set`) turns it on, per exit. The user's guide is the *Encrypted DNS* section
of [docs/edge-devices.md](../../edge-devices.md); certificates and zones are in [docs/edge-dns.md](../../edge-dns.md).

**Who may ask.** By default, only the client network (`sfc-*`): the DoH server listens on the exit's client address only, and the
DoT stream closes any connection from outside the client range. Per exit, an admin may *publish* it on the exit's public address,
so a device asks from wherever it is, tunnel up or not. The mechanism, chosen against the alternatives:

- **A token per device** (`auth token`, the default and the only choice when published): 160 random bits, written as 32 base32
  letters so it is one DNS label. DoH carries it in the path (`/dns-query/<token>`, inside TLS); DoT carries it as the first
  label of the server name (`<token>.dns.<zone>`), because Android's Private DNS takes a host name only and nothing else. This is
  how public encrypted-DNS services identify a profile, and it works in every client named below. The controller makes it once
  (shown with the device's configuration, or later with `dns-client-token`, which replaces the old one), keeps its SHA-256 only,
  and sends the exit the hashes; the exit hashes what it is given and compares it with every hash with `hmac.compare_digest`,
  with no early end. Revoking the device takes its hash away at the next bundle.
- **The tunnel only** (`auth tunnel`): no token; the device is known by its address in the client network. Refused when published:
  a public resolver without a token is an open resolver. The plan, the compiler and the exit each refuse it.
- **Not chosen:** mutual TLS with a client certificate (Android's Private DNS and Apple's DNS settings take none); HTTP basic
  authentication in the URL (Windows and Apple drop it); the source address alone on the public side (a phone's address changes,
  and anyone could ask).
- **The DoT token is not secret on the path.** The server name travels in the clear in the TLS hello (no encrypted hello yet), so
  on a published exit an observer of the device's traffic can read it. DoH's is inside TLS. Recorded in the crypto inventory, and
  the reason the default is the tunnel only.

**How it is served.** nginx terminates DoH, with the hybrid groups first as everywhere else, and passes the question to the exit's
own listener on 127.0.0.1 with the client's address and which side it came in on (`X-Real-IP`, `X-Sfe-Via client|public`). nginx's
stream module reads the DoT server name (`ssl_preread`, now built into the exit's nginx), checks its shape and the client range,
and passes the connection on with the PROXY protocol to the exit's listener, which terminates TLS itself and reads the token from
the name. Python terminating DoT is deliberate: nginx's stream cannot speak DNS, and terminating TLS there would need a second hop
and a second place the token is seen. nginx writes **no access log** for either (the path and the name hold tokens) and logs
errors at `crit` only there (its error lines quote the request line). A request rate per address (50/s) and a size limit (4 KiB)
apply.

**The same answers.** The exit's listener asks the client network's resolver the same question in the same way: `edge.internal`
and the internal zones from the exit's own names, `dns.<zone>` and `<token>.dns.<zone>` as the exit's client address, everything
else forwarded. Forwarding can now use **DNS over TLS upstreams** (`--upstream address#name`, up to three, the certificate checked
against the name): when set, plain forwarding is not used for those names.

**Certificates.** `dns.<zone>` and `*.dns.<zone>` (the wildcard for the DoT token label):

- **From the ACME account over DNS-01** when the zone is an external domain whose DNS the exits can change, or an internal domain
  under one (`home.example.org` under `example.org`): the same path as `edge-dns`'s certificates. Every device trusts it.
- **Otherwise, the exit's own authority**: ECDSA P-384, made on the exit and never leaving it, critical name constraint to
  `dns.<zone>`, path length 0, ten years; the leaf 397 days, renewed 30 days before its end. The device's profile carries the
  authority. Its name constraint means a device that installs it trusts nothing else because of it. Android does not trust a
  user-installed authority for Private DNS, so on Android only the ACME certificate works (the page says so).

**Firewall and ports.** `tcp 853` on the client interface's address; on the public address only while published (`dns_public` in
`firewall.json`), and then the exit's port-443 gate is off, since a device asks from any address. The `edge-exit` and `edge-dnat`
steps publish and forward 853 only when asked. A resource may not take tcp 853, or the name `dns` while an exit uses
`dns.edge.internal`. Turning it on, publishing it, and a new token are plans: review, the re-confirm, the audit (which never holds
a token). On the exit the rules come with the bundle, checked (`nft -c`) before it is applied, as every bundle's are; the
`edge-dnat` step's forward of 853 on a Proxmox host has the rollback timer its other forwards have.

**Device setup**, shown once with the device and with a new token: the DoH URL, the DoT host, a QR code of the DoH URL, an
**unsigned** Apple profile (`com.apple.dnsSettings.managed`, with `SupplementalMatchDomains` for `edge.internal` and the internal
zones when not published, so the device's other names stay with its own DNS, plus the authority when the certificate is the
exit's own). It is unsigned because signing needs a certificate the device trusts for code signing, which the controller does not
have: iOS and macOS show it as *Not Verified* and install it after the user confirms. Android Private DNS, Windows 11
(`Add-DnsClientDohServerAddress`, then the adapter's DNS settings) and systemd-resolved (wg-quick `PostUp` lines) get lines to copy.

**Logging.** Counts only by default: per device and day, queries, NXDOMAIN, refused and SERVFAIL. Names only if an admin turns them
on per exit (`log_names`), and turning them off deletes the names already kept on the controller. Never an address or a token. The
exit keeps `dns.json` 1 to 14 days (`keep_days`, default 7); the controller takes it like the other logs and shows the counts in
Monitoring and the names to those who may read the audit.

**Not done:** published DoT with the token out of the server name (needs an encrypted hello); a signed profile; DNS over QUIC;
the device's own DNS for every name when not published (the profile's split domains keep the device's other names with its own
DNS, by design).

### Access rules (deny by default)

A resource has an ordered list of rules. The first rule that matches decides; when none matches, the request is refused (HTTP: `403`
with a plain page, or the connection closed with nginx's `444` when the rule says so; TCP and UDP: the connection is dropped).

| Matches on | HTTP | TCP, UDP |
| :--- | :--- | :--- |
| Source address or CIDR, or a named address list | yes | yes |
| Country and ASN (from the exit's GeoIP) | yes | yes |
| CrowdSec decision (banned, or on a blocklist it follows) | yes | yes |
| Path prefix or regular expression, method, `Host` | yes | no |
| Authelia user or group (once logged in) | yes | no |
| Time of day and day of week, in the exit's time zone | yes | yes |

| Action | What it does |
| :--- | :--- |
| `allow` | On to the WAF, then the login if the resource has one, then the targets |
| `allow-no-login` | As `allow`, without the login: for a health URL or a webhook. A finding when it matches more than one path |
| `require-group` | On to the login, and only these Authelia groups get through |
| `deny` | Refused, and logged as a rule hit |

**Rule lists** are named and shared: *home addresses*, *the office*, *EU only*, *monitoring probes*. A resource's rule can name a list,
so changing the list changes every resource that uses it, through one plan. **There is no built-in rule that allows everyone**: a
resource meant for the whole internet needs an explicit `allow` with source `any`, and the page marks it *public to everyone*.

How the rules become configuration, with stock programs only:

- Address, CIDR and CrowdSec decisions: nftables sets through `storageforge-fwrules`, so a denied address never reaches nginx, and
  nginx `geo` blocks for the per-resource part.
- Country, ASN, path, method and `Host`: nginx `geoip2`, `geo` and `map` blocks, generated per resource. Each rule becomes a flag, and a
  final `map` over the flags, written in rule order, picks the first rule that matched; its `default` is deny.
- Users and groups: Authelia's own `access_control` rules for the resource's domain, generated with `default_policy: deny`.
- Every generated file is checked (`nginx -t`, `authelia validate-config`) before it is loaded, and a unit test runs a table of
  requests against each generated rule set in a real nginx in a container, so the first-match and default-deny behaviour is proved,
  not assumed.

Sites follow the same rule: a site connector forwards only to the targets of resources it serves, and its nftables drops and logs the
rest. On the exit, the firewall drops and logs what no rule allows.

### Sites

A site is a thing of its own, not a field of a resource. **Infrastructure → Edge → Sites** lists each with: its host, the connector's
state (*online* from a handshake in the last 3 minutes, *offline*, *paused*, *pending*), the connector's image version, its exits and
the handshake age to each, the resources and targets it serves, traffic in and out over 24 hours, and egress drops.

| Action | What the plan does |
| :--- | :--- |
| Add | Deploys the connector on a managed host with a container runtime; pending until a scan reads its public key |
| Pause | Stops the connector; its resources' targets there are marked down and the exit stops sending to them |
| Resume | Starts it again |
| Rotate key | The `sfnet` rotation in two halves: the connector makes a second key, every exit learns both, the old one comes off |
| Update | Moves the connector to the image version this StorageForge release pins |
| Move | Puts the connector on another host of the same network and moves its targets with it |
| Remove | Takes the connector off its exits and its host; refused while a resource has its only target there |

A site also has its own **target allow list**: the `address:port` pairs on its network that resources may name. A resource cannot be
given a target its site does not allow, so a person who manages resources cannot point the exit at anything on a site's network.

### Load balancing and redundancy

- **Several targets per resource**, on one site or several, each with a weight. nginx `upstream` with `round_robin` (the default),
  `least_conn` or `ip_hash` (sticky by client address); `hash` on a cookie for HTTP. Stock nginx has passive health checks only:
  `max_fails` and `fail_timeout` per target, so a target that keeps failing is skipped for a while. That is what v1 uses, plus the
  monitoring below, because active checks are an nginx Plus feature, not one the distribution ships.
- **Site redundancy:** targets on two sites keep a resource up when one site's connector, host or uplink is down. The Sites page
  shows, per resource, how many sites it can lose.
- **A target marked `backup`** gets traffic only when every other target is down (nginx's own `backup` flag).
- **Several exits per resource** (built: "As built: several exits per resource"), each active, standby or drain; DNS spreads
  visitors across the healthy active exits and follows their health. What follows was the plan for one standby exit.
- **A standby exit** per resource: the same route, certificate request and rules are deployed to it, and it holds the site peers, so
  it can serve the moment DNS points at it. Its certificate comes from HTTP-01 too, which works only once DNS points at it; until then
  the standby is *ready except for the certificate*, and the page says so. Failover is changing the DNS record: by a person, or by a plan
  where a DNS provider is connected (post-1.0 for the connection itself).
- **Redundancy view:** per resource, its targets and their state, its sites, its exit and standby, and a single line saying what one
  failure would take it down (*the exit*, *site X*, *nothing*).
- Alerts: a target marked down by nginx, a resource with no healthy target, a resource whose standby has drifted from its exit.

### SF Net gets the same rules (owner's answer 8, built on `main`)

The rule engine, the firewall writer and the monitoring are not SF Edge's alone. They are built on `main` as `accessrules.py`, for the
StorageForge network (`sfnet`, the storage and management network), and SF Edge uses them on `proxy`:

- **Default deny on `sf0`:** an `sfnet` member takes on its StorageForge interface only what the rules allow. The rules StorageForge
  needs for itself are generated and named as such: SSH from the controller, the agent's receiver port, the console. Storage traffic is
  allowed per rule: *NFS from these members to that one*, *SMB from the office list*, a `fw-fence` in all but name.
- **Written by `storageforge-fwrules`**, always with a rollback timer, because a wrong rule on `sf0` can cut the controller off. The
  plan check refuses a change to `sf0` rules without one.
- **Monitored the same way:** per member and per rule, packet and byte counters, and every drop logged with a rate limit (`nft` `log`
  with `limit`), read by scans and the agent's log plugin like the edge logs. **Infrastructure → StorageForge network** gains a
  **Traffic** tab: who talks to whom and on which port, what was dropped and from where, and rules that matched nothing for 30 days.
- The same page for rules on both networks: one rule editor, one list of rule lists, the same first-match order and default deny.

### Logging and monitoring (the owner's requirement)

**Incoming**, on the exit:

- nginx access log, one JSON line per request: time, resource, client address, method, host, path without its query string, status,
  bytes in and out, upstream time, TLS protocol and group (the `pqtls.py` names), ModSecurity transaction id, and whether the WAF
  blocked it or would have. Neither `Authorization`, `Cookie` nor the query string is logged; the query string is kept only when a rule
  matched it, in the audit log.
- ModSecurity audit log, JSON, `RelevantOnly`, parts `A H Z`: who, when, which rules matched, and the matched fragment. Never request or
  response bodies (owner's answer 17), not even for tuning. ModSecurity v3 cannot mask headers, which is why part `B` (request headers) is left out.
- CrowdSec reads both logs and bans through the nftables bouncer. Its bans are reconciled with the host quarantine by the existing
  feed (`tbfeeds.py`), so a never-quarantine address is not dropped.

**Outgoing:**

- Responses: CRS's response rules (950-959: SQL errors, stack traces, directory listings, source code) run in both modes and are logged,
  so a backend leaking data shows up even when nothing blocks it. Bytes out per resource are in the access log.
- Egress from the site container: every packet its nftables drops on output is logged and counted. It is the signal for a backend, or
  the container, trying to reach something it was never given.
- Egress from the exit on `sfe-*`: the same, for an exit trying to reach anything but its own resources' ports.

**Visitors: addresses, countries, and a map** (the owner's addition of 2026-12-12). Every request is tied to its client address,
the resource's domain, the country and the network (ASN) it comes from:

- The lookup happens **on the exit**, in nginx, with the GeoIP2 module in the exit's container and
  `.mmdb` country and ASN databases. Country code and ASN go into each JSON access-log line, so the logs are whole without the
  controller (rule 16), and a resource can allow or deny countries in nginx (`geoip2` map, per resource, off by default).
- The databases are **DB-IP Lite** (country and ASN, CC BY 4.0, monthly, no account) fetched by the node's daily run inside
  the exit's container over HTTPS into a volume, and swapped in only when the new file opens (`mmdblookup`). DB-IP Lite is the only source (owner's answer
  17). The page credits DB-IP, as its licence asks.
- On the controller, the access-log lines are counted into `edge_visitors` (below): per address and resource, the first and last time
  seen, requests, WAF matches, blocks, bytes, country and ASN. Counts, not the lines themselves.
- The Edge page gets a **Visitors** tab: a world map shaded by requests per country (an inline SVG of Natural Earth's public-domain
  country outlines, vendored; no map service is called); a table of addresses with their country, ASN, how many times each connected to
  which domain, blocks, first and last seen, and whether CrowdSec has banned it; filters by domain, country and time; and per country,
  which domains it reached. An address links to its CrowdSec decisions and to *ban*, *never ban* (the quarantine's never-quarantine
  list) and *block this country on this resource*, each of which is a change plan.
- Visitor rows are kept for the same retention as the logs, 14 days (owner's answer 17), then deleted. Addresses are personal data in most
  jurisdictions; `docs/edge.md` says what is kept and for how long.

**Into StorageForge.** The logs stay on their hosts, rotated there (14 days, owner's answer 17), and keep being written with the controller gone.
StorageForge reads them as it reads other host logs (`hostlogs.py`, the agent's log plugin where an agent runs), with new log rules
(`logrules.py`). An **Edge** page under Infrastructure, beside the StorageForge network page, shows per resource: state; DNS; certificate
expiry; the exit-to-site handshake age; requests, WAF matches and blocks over 24 hours and 7 days; the top source addresses; CrowdSec
bans; egress drops. New alerts: a certificate within 14 days of expiry, a handshake older than 3 minutes, a WAF block spike, any egress
drop, a resource in `detect` for over 14 days, and ModSecurity turned off on the exit.

### Data

`access_lists` and `access_rules` come on `main` (the next free migration there), for `sfnet`'s rules. The edge's own tables, and
`sfedge`'s settings, live in **the edge controller's own SQLite database**, not the main controller's: the edge controller has to run
without it. The main controller keeps only its connection to the edge controller. The tables:

```
edge_resources(name PK, domain UNIQUE, exit_host, standby_host, protocol, balance, waf_mode, detect_until, paranoia, login,
               rate_limit, exclusions_json, state, created_at, created_by, updated_at, updated_by)
edge_targets(resource, site, address, port, weight, backup, PRIMARY KEY (resource, site, address, port))
edge_sites(name PK, host UNIQUE, state, image, allowed_targets_json, created_at, created_by, updated_at, updated_by)
access_lists(name PK, entries_json, updated_at, updated_by)                -- on main: shared by sfnet and edge rules
access_rules(scope, position, match_json, action, comment, PRIMARY KEY (scope, position))   -- on main: scope is 'sfnet' or
                                                                           -- 'edge:<resource>'; no row matching means deny
edge_devices(name PK, owner, wg_public, key_made_here, groups_json, state,
             last_handshake, created_at, created_by)            -- remote devices; never a private key
edge_visitors(resource, address, country, asn, asn_name, first_seen, last_seen, requests, waf_matches, blocked, bytes_in,
              bytes_out, PRIMARY KEY (resource, address))      -- counted from the exits' access logs, pruned at the retention
```

Every change goes through a plan in the edge controller, with review, re-entered password and audit. Nothing reaches a node outside
a signed bundle. The edge controller adds `edge_nodes(name PK, kind, host, wg_public, sign_public, last_pull, bundle_serial, state)`
and `edge_audit` (hash-chained).

### Code

| New | What |
| :--- | :--- |
| `edgevisitors.py` | access-log lines counted into `edge_visitors`, pruning, the per-country and per-address views |
| `static/worldmap.svg` | Natural Earth country outlines (public domain), simplified |
| `accessrules.py` (on `main`) | rules and rule lists, first-match with default deny, compiled to `storageforge-fwrules` sets and rules, to nginx `geo`/`geoip2`/`map` blocks and to Authelia `access_control`; counters and drop logs read back |
| `edgesites.py` | sites: add, pause, resume, rotate, update, move, remove; target allow lists |
| `edgenet.py` | `sfedge` through `sfnetwork.py`'s functions with the setting key passed; exit candidates; resources; `plan()` |
| `steps_edge.py` | `edge-exit`, `edge-cert`, `edge-route` as the node applies them from a bundle; `edge-site` and the edge controller's deploy as main-controller plan steps |
| `routes_edge.py`, `static/edgeview.js` | the Edge page and its API |
| `Dockerfile` target `edgeexit`, `docker/edge-exit/` | the exit's image: nginx, ModSecurity, CRS, GeoIP2, certbot, WireGuard, nftables, CrowdSec, the node |
| `Dockerfile` target `edgesite`, `docker/edge-site/` | the site connector |
| `docs/edge.md` | the operator's page |
| `storageforge_edge/` | the edge controller: its app, database, accounts, audit, plans, bundles, enrolment, backup |
| `Dockerfile` target `edge`, `docker-compose.edge.yml` | the edge controller's image and the compose file the deploy puts on its host |
| `static/edgewizard.js`, `edgedeploy.py` | the main controller's deploy wizard and the plan it makes |
| `install.sh --edge`, the edge controller's own wizard and the compose files it gives | installing without StorageForge, and adopting such an install |
| `storageforge-edge-node` | the node service on exits, and the pull loop in the site container |
| `edgeconnection.py` | the main controller's platform connection to an edge controller |

Changed: `sfnetwork.py` (the setting key as a parameter), `overlays.py` (interface pattern and label), `exposure.py` (edge resources),
`cryptoinventory.py` (edge PSK pairs, TLS group per exit, exceptions), `logrules.py`, `alerts.py`, `cli.py` (`storageforge-index edge …`).

### Build order

Each phase is its own commits, with unit tests on both databases, and each is *built, not lab-tested* until the lab tier runs.

0. On `main`: `accessrules.py`, its tables, default deny on `sf0` through `storageforge-fwrules` with the rollback timer, the
   Traffic tab. Tests: first match and default deny over a table of packets in nft's check mode; the rules StorageForge needs for
   itself are always generated; a change to `sf0` rules without a rollback timer is refused. Then `main` is merged into `proxy`.
1. The edge controller: the `edge` image, `docker-compose.edge.yml`, its database, accounts, audit and an empty Edge page;
   enrolment tokens; signed bundles and the node's pull loop. **Built, not lab-tested** in two slices: 1a (database, tokens, bundles,
   pull loop) and 1b (TLS, Authelia sign-in and roles, the page with plans and re-confirm, white-label, backup with age,
   `install.sh --edge`, the crypto inventory). Accounts are Authelia's (answer 18), so they are not the edge controller's own. Tests: once started, it runs with the main controller stopped and
   never reads the main controller's database; a bundle with a bad signature, an older number or for another node is refused; a node keeps its old config when a
   bundle fails `nginx -t`.
2. `sfedge` network: `sfnetwork.py` generalised, `edgenet.py` in the edge controller's own schema, interface naming, CLI. Tests: separate range and port
   from `sfnet`; a site trusts only its exits' `/32`; an exit trusts only its resources' sites. **Built, not lab-tested** (2026-12-12).
3. Site connector image, `edge-site` step and site management. Tests: nftables rules from `targets.conf`; key made in place, never in a plan.
   **Built, not lab-tested** (2026-12-12): the image was built and run against a controller container on a throwaway Docker network
   (enrol, pull, WireGuard, nftables, nginx), but not against a real exit or across the internet.
4. Exit: the `edgeexit` image and its compose file, `edge-exit`, `edge-cert`, `edge-route`, access rules compiled to nginx, several targets and `upstream`,
   the standby exit. Tests: generated nginx passes `nginx -t` in a container; a failed
   check restores the previous file; refused when DNS does not point at the exit.
   An exit that is a guest on a Proxmox VE host with one public address (answer 11): the DNAT table on the host, with its rollback
   timer, and the guest made by `pct` or `qm` when asked. Tests: only 80, 443 and the WireGuard port are forwarded; 8006 and 22 are
   refused; exposure rates the guest `any` for exactly those ports.
   **Built, not lab-tested** (2026-12-12), but for the guest made by `pct` or `qm` and the exposure ratings: compiled rules served by
   the image's nginx to clients at addresses of their own (first match, default deny, close, the WAF), Pebble issuing a certificate
   through the exit, and an end-to-end run with the controller, a site connector, a target and the exit, all in containers on one
   machine. See "As built in phase 4".
5. Logging, monitoring, alerts, the Edge page; GeoIP on the exit (module, databases, timer), `edge_visitors`, the Visitors tab and map.
   Tests: a log line with a country and ASN is counted once; rows past the retention are deleted; a ban from the table is a plan.
   **Built, not lab-tested** (2026-12-12): logs shipped and counted from an exit in containers on one machine. See "As built in
   phases 5 and 6". The main controller's view of it is phase 7.
6. Login: Authelia via `auth_request`, its portal published as a resource on the same exit.
   **Built, not lab-tested** (2026-12-12): Authelia's configuration passes `validate-config` in the image, and a sign-in through the
   portal was run in containers (redirect, password and TOTP, a wrong group refused, a spoofed `Remote-User` cleared).
6a. Remote devices: the `sfc-*` client network, device keys (pasted, or made once), QR and config downloads, private resources and
   the exit's DNS for them, `device` and `user` rule matches; WireGuard only (answer 15). Tests: a device's traffic cannot reach
   `sfe-*`, `sfnet` or a site LAN in nft's check mode; a private resource is not served on the public address; a revoked device's
   peer is gone from the next bundle; a device's traffic to the internet through the exit is dropped; no private key is stored for a device made with *make it for me*.
   **Built, not lab-tested** (2026-12-12): nft's check and a real load in namespaces of the tests' own, with a device's packets to
   the internet dropped and counted; a WireGuard client container with a generated `.conf` resolving and reaching a private resource
   through exit, site and target, dropped when it routes more into the tunnel, and cut off once revoked. See "As built in phase 6a".
7. The deploy wizard and the main controller's connection to the edge controller: placement, exits, sites, enrolment, the Edge page
   inside its UI, and the nightly copy of the edge controller's backup. Tests: a host that is not a candidate cannot be picked as an
   exit; the wizard's plan installs nothing before it is applied; no enrolment token appears in a plan, a script or the audit log.
   Then installing without StorageForge (`install.sh --edge`, the edge controller's own wizard, the compose files it gives for exits and sites) and adopting such an install. Tests: an install made without StorageForge is adopted with no node re-enrolled and no
   resource interrupted.
   **Built, not lab-tested** (2026-12-12): the main controller's side against an edge controller on loopback (adoption, the pinned
   and signed requests, the backup pull, findings), the wizard's five steps in Chromium to one saved plan, the plans for several
   answers (a Proxmox VE exit in a guest, a new Debian 13 LXC, greyed candidates with their reasons, removal), and the
   `edge-controller` step's script against a stand-in Docker. See "As built in phases 7 and 8".
8. Exposure, security findings, crypto inventory, `docs/edge.md`, and a lab tier: an exit VM with a public-like address, a site VM,
   a target, an exit as a guest behind a Proxmox host's one address, CRS's own regression payloads against `detect` and `block`, the exit taken over (it must not reach the LAN), and the
   main controller stopped (the Edge UI keeps working), then the edge controller stopped too (everything keeps serving).
   **Built, not lab-tested** (2026-12-12): exposure, findings and inventory rows unit-tested; `docs/edge.md`; lab tier 30 written for
   the owner's hardware (a Proxmox VE exit with one public address, a site, a phone, Let's Encrypt staging), not run. CRS's regression
   payloads are not in it yet.

9. Domains, DNS records and DNS-01 (edge-dns): domains and records with plans (`edgedns.py`, `dnsrecords.py`); DNS hosts behind
   one interface (`dnsproviders.py`); the hidden primary (`dnsprimary.py`, the `dns` service) and the exits as NSD secondaries
   (`exitdns.py`), with TSIG and NOTIFY over the edge network; DNS-01 through the controller; internal domains on the exits and the
   LAN (`lanpush.py`); the PowerDNS-compatible API with scoped keys (`pdnsapi.py`); the Domains page; the wizards' domains; the
   inventory rows. Tests: a scoped key outside its scope is refused; import and export round-trip; drift is never overwritten
   unasked; no secret in a plan, the audit log or the page; the real PowerDNS and the exit's NSD transferring and following a NOTIFY;
   acme.sh's `dns_pdns` against the API with Pebble. **Built, not lab-tested** (2026-12-12). See "As built: domains, DNS records and
   DNS-01 (edge-dns)".
10. Several exits per resource: roles (active, standby, drain), migration of the exit and standby, health from pulls and probes
   with hysteresis, the records that follow it (never empty, the providers' least TTL, pinning, audited and alerted without a plan),
   the exit mesh (peers, HTTP-01 tokens, probes), devices across exits through relays, the Exits view, the wizards. Tests: the
   migration; roles and drain; the set with its hysteresis and never empty; the TTL limits; pinning; the audit and the alerts; the
   peers' configuration; each exit's DNS answering every private name; a device's rules at its own exit; Chromium for the editor;
   two exits, a site and the real PowerDNS in Docker (an exit stopped leaves the answer, a device on one exit reaches a resource the
   other serves). **Built, not lab-tested** (2026-12-12). See "As built: several exits per resource".

## Deviations and open items

Every place the code departs from this spec, from the "As built" sections and answers 18 and 19, and everything left open, in one list.

**Deviations**

1. Accounts are Authelia's (answer 18): no local accounts or FIDO2 on the edge controller; the re-confirm is a fresh second factor
   checked by Authelia. The UI is white-label (answer 19).
2. Backups: a recipient must be `age1pq1…` (ML-KEM-768 with X25519, age's only post-quantum recipient), a recorded exception to
   ML-KEM-1024; a passphrase uses age's scrypt format.
3. `edgenet.py` uses `sfnet.py`'s arithmetic, not `sfnetwork.py`, which reads the main controller's database.
4. Preshared keys are sealed to each end's hybrid seal key and forgotten, not sent through a vault the edge does not have.
5. `peers.conf` and `targets.conf` are files of a signed bundle, not files a plan writes.
6. The site connector also lets out the controller's API and DNS, and has `SETUID` and `SETGID`; its key is made in its own volume at
   enrolment.
7. ~~Nodes enrol and pull at the controller's URL, not over `sfedge`.~~ Closed: they enrol and pull over `sfedge` ("As built:
   management over the edge network"). What remains of it: a controller with no link (installed by hand before, and not updated)
   makes `sfe1` tokens and its nodes use its URL; the controller's link reaches the controller beside it over the compose network.
8. Sites have allow lists of `address:port/protocol`; each target gets a port of its own on the site's edge address.
9. The exit is Wolfi with the ModSecurity-nginx connector and the GeoIP2 module built in as static modules from checked tarballs (no
   Debian exception); certificates use acme.sh, not certbot; CrowdSec is the upstream image pinned by digest (a supply-chain
   exception) and the bouncer is the exit's own code.
10. The exit's container has `CHOWN`, `SETUID` and `SETGID` besides `NET_ADMIN`.
11. Access rules compile to nginx `geo`/`geoip2`/`map` blocks; a deny can close the connection (444); an unknown country or ASN fails
    closed.
12. The WAF's audit log is written by the exit from ModSecurity's HTTPS audit log type, dropping matched values and query strings.
13. Logs are shipped by the node over its signed requests, not by a log shipper; the query string is never shipped or kept, not even
    in the audit log; drops are read from nftables set counters, not the kernel log; the controller keeps counts, not lines.
14. The tunnel-down alert's default is 300 seconds, not 180.
15. Authelia runs inside the exit's container (a binary copied from the pinned upstream image), not as a container of its own; each
    exit keeps its own second-factor database.
16. A sign-in rule may match on what Authelia cannot see (a country, an hour): Authelia is told which people nginx's rule asks for.
17. Remote devices: one /20 client network for every exit, IPv4 only; `user` is the device's owner, not a sign-in; private HTTP uses
    the exit's self-signed certificate; the DNS is the exit's own small resolver; a revoked device's row is deleted, with no
    "disabled" state.
18. The main controller connects as a signed hybrid admin client, with no bearer token; plans it asks for skip the edge's
    Authelia re-confirm.
19. The main controller shows the edge's status, findings and backups, not the Edge page; changes are made on the edge's own page.
20. ~~On an exit, the controller is published on the exit's address and `edge-dnat` can forward its port.~~ Closed: `edge-dnat`
    never forwards it, and its nodes never use it. ~~What remains: the page is still published on the address the wizard chose,
    `0.0.0.0` by default for a controller on an exit.~~ Closed too: the page is published on the host's LAN address, or 127.0.0.1
    when it has none, in every placement. A public address, or every address of a host with a public one, is a crit in the plan's
    check and refused by the wizard unless the operator ticks "I want my management page on the internet", which makes it a
    warning and a standing finding on both sides (`mgmt-public`, `edge-mgmt-public`). On an exit's host a table of its own
    (`inet storageforge_edge_ui`) refuses the port to all but the bind's network, the edge network and the client network. From
    away, people reach it as `edge-admin.edge.internal:8443` from a remote device (admin, operator or viewer owners only, turned on
    by `admin-page-set`), through the exit and the edge network. Built, not lab-tested.
21. Moving the controller is backup, restore and adoption by the same domain name, not a signed bundle; the wizard refuses another host.
22. A new Proxmox VE guest is a plan of its own before the wizard runs again; an LXC guest is privileged for Docker.
23. `edge-cert` and `edge-route` are a second plan after the first.
24. The standalone kit leaves the first resource out.
25. Edge alert levels are mapped to the main controller's (the edge's note becomes info).
26. The management design's own departures: the controller is on `sfedge` through a sidecar (`link`, the site connector's image),
    not in its own container's namespace; it calls the exits, which the network section had no member for; a site reaches the
    controller through one exit (its relay), which forwards that traffic only; tokens carry the join information (`sfe2`) and the
    bootstrap keys are derived from the token's secret; a site's token can only be made once an exit has joined. ~~With the
    controller on an exit guest behind a Proxmox VE host, its page and the main controller's admin link use the guest's own address
    (a VPN, the LAN, or a name that resolves to it where the main controller runs).~~ Closed: the main controller reaches the edge
    controller at the private address its page is published on when its host shares that network; otherwise its host is a
    WireGuard device of the exit on the edge controller's host (`edge-admin-device`, `edge-admin-link`, keys in its vault), and its
    requests go to the exit's client address and over the edge network to the edge controller's proxy, still signed (hybrid) and
    checked against the pinned certificate. This needs an exit on the edge controller's host; for a controller on a site host or
    beside the main controller, the LAN address is the way. It is three plans instead of one, as a plan's script is written once.
    Built, not lab-tested.

27. edge-dns: the hidden primary is PowerDNS in its own container (the pinned upstream image, Debian-based, a recorded
    supply-chain exception as CrowdSec's is), not in the controller's image: Wolfi packages no PowerDNS Authoritative. The exits' secondary
    is NSD from Wolfi, not PowerDNS.
28. edge-dns: an exit's NSD keeps its zones on the run tmpfs, not in the exit's state volume (root's alone, 0700, and NSD runs
    as uid 10006): a restarted exit answers for its zones only once it has transferred them again, normally within a second.
29. edge-dns: a domain at a DNS provider, and a LAN push, are added on the edge controller's page only, never through the main
    controller's wizard, so their secrets never pass through a plan there. The wizard's domains are on the exits, by hand or internal.
30. edge-dns: the standalone kit cannot add a domain on the exits (its exits have not joined when the kit is made): it marks an
    exit as a nameserver, and the domain is added on the Domains page afterwards.
31. edge-dns: the PowerDNS-compatible API is served on the page's listener and the nodes' listener, not on a port of its own; it
    refuses every address that is not private, whatever forwards it. Its keys are the edge's own (SHA-256 kept), not Authelia's.
32. edge-dns: the hidden primary answers the LAN for internal domains on 53 of a private address of the controller's host; it does
    not filter by the asker's address itself (the address it is published on is what keeps it off the internet).
33. ~~edge-dns: a domain's resource records are the exit's public address only; the standby exit's address is not added (DNS failover
    stays post-1.0).~~ Closed: the records hold every healthy active exit, else the healthy standbys ("As built: several exits per
    resource").
34. Several exits: a device's request for a resource its exit does not serve goes through the serving exit (device → its exit → the
    edge network → the serving exit's relay port → the site), not through a "home exit" peering with the resource's sites: sites
    peer only with their resources' exits. The rules, the WAF and the device's identity are applied at the device's own exit; the
    serving exit passes bytes on. The firewall opens the relay ports to every other exit; nginx narrows each port to the exits that
    pass that resource on. A compromised exit could reach a relayed resource's targets as far as its relay port goes.
35. Several exits: health has no probe from the controller: the controller's API and the link are in other network namespaces than
    the exits' public path. It uses the exits' own pulls and status and the other exits' probes (public path and edge network). A
    UDP resource is not probed; heard decides for it.
36. Several exits: the exits' weights are kept and shown, not used: DNS has no weights, and each resolver picks among the addresses.
37. Several exits: a pin is per resource (`dns_pinned`), and it holds the records against plans as well as health.
38. Several exits: with a sign-in, each exit has its own portal, second-factor database and sessions: a visitor moved to another exit
    signs in again there. Sticky sessions are within an exit only (`ip_hash`, as built); none are added across exits.
39. Several exits: an exit with no health row yet counts as up, and after a long controller outage every exit looks down until it is
    heard again: the records keep their last set then (never empty), with a critical alert.

**Open items**

1. Open question 1 (does "block by default" cover the WAF, so a new resource's WAF blocks from the start) is still the owner's.
2. ~~**The edge controller in the homelab with exits on the internet**~~: built ("As built: management over the edge network"):
   the controller calls out to the exits, nothing is forwarded to it. Not lab-tested: lab tier 30 has checks for it that have not run.
3. Hairpin, what remains: management no longer needs it (an exit beside the controller is called at its controller endpoint, the
   guest's own address when the wizard plans it). A browser or a visitor in the LAN reaching a resource at the exit's public address
   behind a Proxmox VE host still depends on the host's NAT reflection, which `edge-dnat` does not add. A site and the controller
   behind the same NAT as their exit need its controller endpoint set by hand (`net endpoint EXIT ADDRESS --controller ADDRESS`) when
   the router does not reflect.
4. The images must be pullable from a registry (`storageforge-edge/edgeproxy:<version>` by default, or the `edge.images` setting);
   no registry is published yet.
5. Podman Quadlet for the site connector and the exit (Docker only).
6. ~~The home exit's peering to sites of resources on other exits, for devices.~~ Closed another way: the device's exit passes the
   resource on to the exit that serves it, over the exit mesh (deviation 34).
7. ~~DNS failover to the standby exit (post-1.0), and the standby's certificates are retried every six hours.~~ Closed: the records
   follow the exits' health, on the exits and at the providers ("As built: several exits per resource"). A standby still retries a
   failed certificate every six hours.
8. The host-quarantine reconciliation through `tbfeeds.py` (set for phase 7 in "As built in phases 5 and 6") is not built.
9. Sign-in rules for the first resource are not offered by the wizard; they are set on the edge page.
10. CRS's own regression payloads against `detect` and `block` are not in the lab tier.
11. `pve-firewall` for the guest through the Proxmox API connection is not wired; the operator opens the ports if it filters.
12. Nothing is lab-tested. Lab tier 30 is written for real hardware and has not run; see its docstring for what it covers and leaves
    out (a standby exit, adoption, the controller in the homelab, a VM made by `pve-vm`).
13. Management over the edge network is not live-tested: a Docker smoke test (`test_edge_exit_smoke.ManagementOverTheEdgeNetwork`)
    runs it with a router container in between; real NAT, a Proxmox VE host and a real internet path have not. A lost enrolment
    answer (the link switched the node's key and the node did not get its bundle) leaves the node unable to enrol again with the
    same token: make a new one. So does a first bundle that fails to apply (its bootstrap tunnel is gone by then, and the node has
    nothing else to reach the controller with); the node says so in its log and in `last_failed`.
14. The page off the internet (deviations 20 and 26) has run in network namespaces on one machine (the guard with the kernel's nft,
    refused and reached from a second namespace) and against an edge controller in the test process (the page for staff devices,
    the main controller's requests through a byte relay standing in for the exit and the edge network); not in Docker end to end,
    and not on hardware. Lab tier 30 has checks for it that have not run.
15. edge-dns is not live-tested: the hidden primary and an exit's NSD ran in Docker on one machine, acme.sh's `dns_pdns` against
    the API with Pebble too; the exit's own DNS-01 hook through the controller has not run end to end, and nor have Proxmox VE's
    SDN plugin itself, a registrar, a real provider (deSEC, Hetzner, Cloudflare, OVH, Gandi: stand-ins only) or a real LAN server
    (Technitium, Pi-hole, AdGuard Home, OPNsense: stand-ins only). Lab tier 30 has `edge-dns-*` checks that have not run.
16. edge-dns: DNSSEC key rollover is not automated (one key per zone, made once); turning DNSSEC off removes the key, and the DS
    at the registrar has to go first.
17. edge-dns: IPv6 glue and an exit with only an IPv6 address are written as `AAAA`, but untested beyond unit tests.
18. Several exits are not live-tested: two exits, a site and the hidden primary have run in Docker on one machine
    (`test_edge_exit_smoke.SeveralExits`); never two exits on the internet, never a provider's real API following health, never
    a real resolver's cache. Lab tier 30 has `edge-multi-*` checks for a second exit, failover and a device across exits, which have
    not run.

## Open questions for the owner

1. **"Block by default" and the WAF.** This spec reads it as covering the WAF too: a new resource's WAF blocks from the start, and
   `detect` is a time-limited tuning mode. Or did you mean access only, with new resources' WAF starting in `detect` as first written?
2. ~~**Edge controller logins.** Its own accounts (this spec), or also Authelia in front of its UI from day one?~~ Answered on
   2026-12-12: Authelia for everything, no local accounts (answer 18).

## Post-1.0

IKEv2 devices through strongSwan (no app at all); full-tunnel internet egress for devices; a private zone other than `edge.internal`; single sign-on between the main controller and the edge controller; ~~DNS failover through a DNS provider connection~~ and ~~several active exits~~ (both built: "As built: several exits per resource"; DNS-01 and wildcard certificates are built, edge-dns); weighted DNS across exits; Authentik,
Keycloak or Pomerium as the login; the WAF's rule updates as a scheduled plan.
