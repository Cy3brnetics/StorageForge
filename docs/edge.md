# SF Edge: publish local services through an exit, behind a WAF

SF Edge (alias SFProxy) publishes services that live on local networks, the way Pangolin does, through an **exit** picked from the
hosts StorageForge already manages. Exits and sites meet on a WireGuard network of their own; the exit serves each resource behind
nginx with ModSecurity and the OWASP Core Rule Set, with access rules that deny by default, and can put a sign-in (Authelia) in front
of it. It is an add-on on the `proxy` and `mcp-proxy` branches, installed from StorageForge through a wizard, or on its own. The
[design](superpowers/specs/2026-12-12-sf-edge-design.md) has the reasoning and every deviation. **Every phase is built and tested on
one machine, not lab-tested**: nothing has run across the internet yet.

```
visitor ──https──► exit: nginx, WAF, access rules, sign-in ──sfedge (WireGuard)──► site connector ──► the service
phone ──WireGuard──┘          ▲
                              │ sfedge: the controller calls out to every exit; nodes enrol and pull over it only
                       edge controller + its link: plans, signed bundles, logs, alerts ◄── main controller (status, findings, backup)
```

| Part | What it is | Page |
| :--- | :--- | :--- |
| The edge controller | Its own container, database and page (sign-in through Authelia), with or without StorageForge. It plans every change, signs each node's config, keeps counts and sends alerts. Its **link** puts it on the edge network and calls out to every exit, so it can sit at home behind NAT with nothing forwarded to it. Not needed at runtime: exits and sites keep serving what they have | [SF Edge on its own](edge-standalone.md) |
| Exits | A container per exit: nginx with the WAF, certificates over ACME, CrowdSec, the sign-in, the client network for devices. On a host with a public address, or a guest behind a Proxmox VE host's one address | [SF Edge: the exit](edge-exit.md) |
| Sites | A container per local network: outbound only, it lets each exit reach only the targets on the site's allow list | [SF Edge on its own, Sites](edge-standalone.md#sites) |
| Monitoring | Logs and status shipped from each node, counts for 14 days, the Visitors tab and map, alerts by webhook and email | [SF Edge: monitoring](edge-monitoring.md) |
| Domains | External and internal domains with every record kept and editable: the exits as nameservers (a hidden primary), a DNS provider, or by hand; DNS-01 and wildcard certificates; a PowerDNS-compatible API for Proxmox VE and ACME clients | [SF Edge: domains and DNS](edge-dns.md) |
| Remote devices | Phones and laptops on an always-on WireGuard tunnel to an exit, reaching private resources and nothing else | [SF Edge: remote devices](edge-devices.md) |

## Setting it up from StorageForge

**Infrastructure → Edge → Set up…** opens the wizard. It reads what StorageForge already knows about every scanned host and asks, one
step at a time:

- **Placement**: where the edge controller runs. On an exit (the default: the management survives the loss of every site), on a site
  host (it stays inside the network it serves), or beside the main controller (both are lost together with that machine). Its page
  is published on the host's LAN address, or on 127.0.0.1 when it has none: never on the internet unless you tick **I want my
  management page on the internet** (see [Its own page](#its-own-page-not-on-the-internet)). **This controller runs on** names the
  host StorageForge itself runs on, so the wizard can tell whether it reaches that address. When it cannot (a host with no LAN
  address, such as an exit with a public address only), StorageForge reaches the edge controller over the edge network, and then
  this host has to be named, and be another host than the edge controller's: the step asks for it there and then, with the same
  rule Save the plan applies (the candidates list says, for each host, whether it is needed and which hosts work).
- **Your sign-in**: the first admin of the edge controller's own sign-in service: a name (lower-case letters, digits, `.`, `_`, `-`),
  an email, and a password typed twice (12 characters or more, one line). The password goes into the vault only, released to the
  edge controller's step on its host only: never into the plan, its script, a log or the audit log. Once the edge controller is
  healthy, its step makes that user with the password on standard input (`authelia user add NAME --role admin --password-stdin`),
  and takes the password out of the vault and off the host once the user exists. A user of that name that is there already is left
  as it is, so applying the plan again changes nothing. There is no such step for an adopted edge controller (its users are whoever
  installed it's), nor in **Add hosts…** and **Move…** once the edge controller runs.
- **Exits**: only hosts that can be one are selectable; the others are greyed with the reason (not scanned, its network not read,
  no public IPv4, 80/tcp, 443/tcp or the edge network's port in use, an unsupported distribution, an appliance, no way to install
  Docker). Each exit lists its public addresses; when its host has more than one IPv4 address, you pick the one the exit is reached
  at (the first, when none is picked, as plans saved before did). That address is the one everything names: the exit's enrolment,
  the address the edge controller gives sites and DNS for it, its nameserver glue, the forwards of a Proxmox VE host. An address the
  host does not have, an IPv6 address (listed for information: exits are reached over IPv4) and one address for two exits are
  refused. A panel lists every public address of every host and what it is for: used by an exit, free, or why its host cannot be
  an exit. Each exit can take remote devices on a port of its own; a resource can be on several exits, each with a role. A Proxmox
  VE host offers two ways in: an existing guest behind it, or a new Debian 13 LXC container or VM made by the plan; its public
  address is picked among the host's, and the step shows the forwards it will add on the Proxmox host.
- **Sites**: each with its allow list (`address:port`, `/udp` for UDP). A host with no container runtime gets the Toolbox's Docker
  install in the same plan. A site on the edge controller's own host is set up by the last plan, once an exit has joined: a site
  enrols through one.
- **Domains**: each domain external (its nameservers are exits, or its DNS is kept by hand) or internal (private networks only).
- **The first resource**, optional: its name, domain, its exits with a role each (active, standby, drain or not on it; every exit
  active by default: it is in DNS at each healthy one), a target on a site, and a first rule (none, open to everyone, or from some
  addresses). With no rule it serves nobody. See [several exits](edge-exit.md#several-exits).
- **Review**: what the plan will do, then **Save the plan**.

The answers become ordinary plans, checked against the index like any plan and installing nothing until it is
applied: the edge controller's container (with Docker first when the host has none), the enrolment of each node in the controller
with a one-time token that goes from the controller into the vault and onto its host, never into the plan, its script or the audit
log; each exit's container, then each site's (a site joins through an exit, so its token waits for one); the forwards on a Proxmox VE
host (80, 443, the edge network's port and the devices' port, never 22, 8006 or the controller's port, under a rollback timer); and
the first resource. When StorageForge reaches the edge controller over the edge network (below), two plans come first:
**Edge: set up the edge controller** (its container, the exit on its host and StorageForge's own device there) and **Edge: this
controller's tunnel to it** (on StorageForge's host); then **Edge: set up** with the rest. The wizard lists them in the order to apply
them. The edge controller's step waits for its link to join the edge network before it makes any token, so no node is
ever given the controller's address. A second plan (**Edge: the rest, once the exits have joined**) asks the exit for its
certificate, checks that it serves the resource, and sets up a site on the controller's own host. A new Proxmox VE guest takes a plan of its
own first: apply it, add the guest as a host and scan it, then run the wizard again and pick it.

### Finish setup

After **Save the plan**, the wizard shows a **Finish setup** list, and the Edge tab keeps showing it until everything on it is done.
Each item follows what StorageForge sees, by itself, while it is on screen:

- **The plans, in the order to apply them**: not applied, running, done or failed, each with **Open in Changes**. Plans are applied
  in Changes, as any plan is; the list never applies one. A plan saved again with other tasks is a plan to apply again.
- **The exits join**: from the nodes the edge controller last reported.
- **At the registrar**, for each domain whose nameservers are exits: its NS records and their glue with the exits' real addresses
  (`ns1.<domain>` is the first nameserver exit's address, and so on; one exit is `ns1` and `ns2` both, with a warning that it is
  one server), each with a copy button; and its DS records once the edge controller reports them (after DNSSEC is turned on for
  the domain on its page).
- **DNS records to add by hand**, for a resource whose domain's DNS is kept by hand (its name to its active exits' addresses),
  the edge controller's name on the LAN when its page is published on a LAN address, and what the edge controller reports it
  cannot write itself: an exit's sign-in portal on a domain whose DNS is not kept there or is kept by hand. A record that appears
  after the item was marked done asks again.
- **The edge controller's page**: its address, the SHA-256 of its certificate to compare with what the browser shows, the first
  admin to sign in as, and the second factor to register. The one-time code that registration asks for is written on the edge
  controller's host, and the edge controller's admin API does not hand it out: read it there with
  `docker compose -p sf-edge -f /etc/storageforge-edge/compose.yml exec edge storageforge-edge authelia codes`
  ([The first admin](edge-standalone.md#the-first-admin)).
- **Edge: the rest, once the exits have joined**: the last plan. It waits until the plans before it are applied and every exit has
  joined: applied earlier, its certificate and route steps fail.
- **The first resource answers**: **Check now** asks `https://<its domain>/` once from StorageForge (any answer below 500 counts: a
  sign-in page is the resource answering). A network that does not loop its own public addresses back gives no answer from inside
  it: check from outside too.

What StorageForge cannot see (the registrar, DNS kept elsewhere, the page and the second factor) you mark done yourself, once it no
longer waits on a plan; a done item keeps its records under **Details**. A later save (**Add hosts…**, **Move…**) keeps those marks
for the items it leaves as they were, and clears the others. Items whose data is not there yet say what they wait for. The list is the edge plans' own: removing the edge takes it away.

**Add hosts…**, **Move…** and **Remove…** use the same wizard from where things stand. Remove takes every node's container (its keys
too, when destructive steps are allowed), the Proxmox forwards and the edge controller away, after one last backup, which stays on the
main controller. Moving the edge controller to another host is refused until its backup is restored there by hand
([Moving the edge controller](edge-standalone.md#moving-the-edge-controller)).

## How nodes reach the edge controller

Over the edge network only. The controller's **link** (a small container beside it, from the site connector's image) is a member of
the edge network with an address of its own, and calls out to every exit, at its public address, with a keepalive. Exits answer; they
never call the controller and never learn any other address of it. A site reaches the controller through the exit it joined through,
which forwards only that site's calls to the controller's API. So the controller can run at home, behind NAT, with nothing published
or forwarded to it; only its page is published, for you, on the address you chose, behind the sign-in.

- **Enrolment needs no address of the controller.** A token carries what the node needs: its own place on the edge network, the
  controller's address and key there, and for a site the exit it joins through. The node's first tunnel is keyed from the token; it
  enrols over that tunnel and takes its own keys at once. A token is still one-time and good for 24 hours. An exit's token needs its
  public address (where the controller calls it), and a site's an exit that has joined, so exits come first; the wizard plans them in
  that order.
- **An exit beside the controller** (on the same host, or a guest behind the same Proxmox VE host) is called at its address as the
  controller's host reaches it, its **controller endpoint**, which the wizard sets to the guest's address. By hand:
  `storageforge-edge net endpoint EXIT PUBLIC-ADDRESS --controller PRIVATE-ADDRESS`.
- **The management ports are never forwarded**: the Proxmox VE forwards refuse 22, 8006 and the controller's 8470 and 8471 whatever a
  plan asks, and no exit or site publishes them. Each node's firewall lets the controller's API out on the edge interface only.
  With the controller on an exit guest behind a Proxmox VE host, its page is published on the guest's own address, not the host's
  public address.
- **Nodes enrolled before** at the controller's URL move to its edge address with their next bundle, keep the URL only until a call
  over the edge network went through, and are refused at the URL after that. A node still pulling at the URL raises the
  `node-public-url` alert (in StorageForge: `edge-node-public-url`). A controller without a link (installed by hand before, not
  updated) still gives URL tokens and works as before.
- **What remains of hairpin NAT**: none of it is needed for management. A browser in the LAN reaching a resource at the exit's public
  address behind a Proxmox VE host still needs the host's NAT reflection, which the forwards do not add.

## Using the edge admin page

**Overview** shows hosts, services, open alerts and pending changes. Select a host’s **Details** to check its last report
or review removal. The sidebar groups pages by task. On a phone, use the menu at the top left. The arrow keys move through
the sidebar and expand or collapse groups. Browser Back and Forward return to previous pages.

**Simple** opens by default. Use **Advanced** at the bottom of the sidebar for access lists, edge functions, network settings,
relays, enrolment tokens, audit history and crypto details. It also shows extra controls on everyday pages, including failover
timers on Exits and API keys on Domains. Your account menu remembers mode and theme in this browser. Switching modes leaves
your permissions unchanged.

To publish something, choose **Add a resource** (or **Add subdomain** beside a domain) and give two things: the subdomain, and the
address it runs at, as `192.168.1.10:8096`. One review and one second factor apply all of it, or none of it:

| Set up for you | How it is chosen | To choose it yourself |
| :--- | :--- | :--- |
| DNS record | written where the domain's DNS lives; for a domain kept by hand, the review shows the record to add | Domains, Records |
| Certificate | the exits get and renew it | HTTPS and sign-in setup, below |
| Exits | those of the newest resource on the same domain, else every exit that is not drained | *Change what is automatic* |
| Site and its allow list | the site that knows the address or its network, else the only site; the address is added to its allow list | *Change what is automatic* |
| HTTP or HTTPS to the service | HTTPS on 443, 4443, 5001, 8006, 8007, 8443, 9443 and 10443, else HTTP; `http://`, `https://`, `tcp://` or `udp://` in front of the address decides | *Change what is automatic* |
| Sign-in portal | `auth.<domain>` on the first exit without one, `auth-<exit>.<domain>` on the next; needs an admin the first time | HTTPS and sign-in setup, below |

**Who gets in** starts at *Anyone who signs in*, or at the sign-in rule of the domain's newest resource. It never starts at
*Everyone*. An exit has one portal, for one domain: on a second domain, the sign-in choices are offered only when an exit can serve
them. An internal domain, or `edge.internal`, makes the resource **VPN only**: nothing is on the internet, and every VPN device
reaches it unless you name whose.

**Move…** on a resource points it at another address in one step. In advanced mode, *Add a resource with every option, step by step*
makes the resource alone, as before; exits, targets and rules are then plans of their own. On the command line:
`storageforge-edge plan new service-publish --set subdomain=photos --set domain=example.org --set target=192.168.1.10:8096
--set access=authenticated`.

For a public HTTP or HTTPS service, choose an **HTTPS access profile** in the step-by-step form or open **Resources → Rules**.
**Public with auth** requires an Authelia sign-in. Choose **selected groups** to require membership in at least one
listed group. **Public with PIN / password** requires an arbitrary per-resource PIN or password (4 to 128 characters,
stored only as a salted `scrypt` hash and verified by the exit's loopback PIN gate behind a signed `HttpOnly` cookie
with brute-force lockout). **Public · no sign-in** allows anonymous access from any address. Applying a profile replaces
the saved rules and login setting together. Use the custom rule editor (and **Set PIN / password…** on any HTTP/HTTPS
service) to keep existing exceptions such as `allow-no-login` health paths.

Under **Access → Policy & defaults**, administrators can configure layered rules and routing permissions enforced
across the edge network:

- **Master rule-set**: global rules evaluated before every resource across all exits and sites.
- **Resource defaults**: default WAF mode, paranoia, rate limit, load balancing, HTTPS profile and default rules
  inherited by newly added services.
- **Entrance / exit node rules & routing permissions**: per-exit rules evaluated on every request entering that exit,
  plus optional allowlist restrictions so an exit can only route to the sites and services it has permission for.
- **Site node rules & egress permissions**: per-site rules evaluated before traffic leaves the edge network to a local
  target (with time windows and blanket denies also enforced directly in the site connector's firewall), plus optional
  allowlist restrictions for which exits and services may reach that site.

Before a request hits a service, the edge network evaluates all active layers (Master → Entrance/exit node → Site node →
Service) and drops the request if it breaks any one of them. Unpermitted exit/site pairs are refused at plan time and
excluded from WireGuard links, exit upstreams and site firewalls.

- **Groups add up.** When the master rules require one group and a service another, a visitor must be in both. The sign-in
  rules of one layer must name the same users and groups.
- **Sign-in and a PIN do not combine.** If a layer sends a request to the sign-in and the service asks for a PIN, it is
  refused (403), and the service's Rules page says so.
- **Remote devices** whose exit passes them on to another exit are held to both exits' rules and permissions.
- **TCP and UDP services** take the default rules only when all of them fit and the default has no sign-in or PIN.
  Otherwise they start with no rules, which denies everyone.
- **Clearing a PIN** leaves the service's other rules as they are. The review shows who gets in without it.

Under **HTTPS and sign-in setup**, point public DNS at the active exits. Allow TCP 80 for HTTP-01 validation and TCP 443
for HTTPS. The exit redirects ordinary HTTP requests and automatically obtains and renews certificates, even with
an HTTP target. Let’s Encrypt is the default. An administrator can change the ACME account or authority for **all exits**.
For sign-in, set a portal on each exit, including standbys, with a domain covering the service (for example,
auth.example.org for files.example.org). Add resource users with `login user add`. An exit without a matching portal
refuses authenticated requests. **More** holds tuning, sign-in and removal actions.

The **Changes** button in the header lists pending plans. The sidebar’s **Changes** page includes recent decisions.
Closing a review leaves the plan pending until someone applies or discards it. Applying requires a second factor.
Save any one-time keys, profiles or host files before closing the panel. They cannot be reopened from history.

## Its own page: not on the internet

The edge controller's page (and the admin API behind the same proxy) is published on one address of its host, and the deploy never
picks every address or a public one:

| Placement | Published on, by default | How StorageForge reaches it |
| --- | --- | --- |
| On an exit with a LAN address too | that LAN address | at that address, when StorageForge's host is on that network |
| On an exit with a public address only | 127.0.0.1 | over the edge network, as a device of that exit (below) |
| On a site host | its LAN address | at that address |
| Beside StorageForge | its LAN address | at that address |

A public address, or 0.0.0.0 or :: on a host that has a public one (or whose network has not been read), is a critical item in the
plan's check and the wizard refuses it, unless you tick **I want my management page on the internet**. With it the check warns, and
both sides keep a standing warning while it stays that way: `mgmt-public` on the edge controller's Alerts & traffic page and
`edge-mgmt-public` in StorageForge's notification center.

**On an exit's host**, the exit is on the internet: a table of its own (`inet storageforge_edge_ui`, loaded before Docker's
forwarding and again at boot) refuses the page's port to everything but the network it is published on, the edge network and the
remote devices. Nothing else on the host changes.

**From elsewhere**, people reach the page from a remote device of an exit: turn on **This page from devices** under Remote devices on
the edge controller's page, and every device of a person with the admin, operator or viewer role there reaches it as
`https://edge-admin.edge.internal:8443/`, through the exit and over the edge network, behind the same sign-in with its second factor.
Devices of anyone else are refused at the exit. See [Remote devices](edge-devices.md#the-edge-controllers-own-page).

**StorageForge** reaches it at the address it is published on when its own host shares that network. When it cannot (an exit on the
internet, StorageForge at home), its host becomes a WireGuard device of the exit on the edge controller's host: the key pair and
preshared key are made into StorageForge's vault, the edge-admin-device step adds the device on the edge controller (the preshared
key on standard input, sealed there to the exit), and the edge-admin-link step brings up `sfeadm0` on StorageForge's host with one
address and one allowed address, the exit's client address. Its requests go there, as bytes over the edge network to the edge
controller's proxy, still signed with its hybrid key and still checked against the pinned certificate. That device reaches the
page whether or not it is turned on for people, and nothing else.

## The Edge view in StorageForge

The view shows what the edge controller last reported: its nodes and when each last pulled, its resources and who can reach them,
its alerts, and the backups the main controller keeps. Changes to resources, rules and devices are made on the edge controller's own
page; the main controller reads and deploys.

- **The connection.** The main controller pins the edge controller's certificate by its SHA-256 and signs every request with a
  hybrid key (ML-DSA-87 with Ed25519, both must verify) kept in its vault. There is no bearer token. A changed certificate stops every
  request and raises a critical finding until a security manager accepts the new one with their password.
- **Findings** in the notification center: a resource open to everyone with no sign-in, a resource with more than one path that
  skips the sign-in, a rule that matched nothing for 30 days, a certificate near its expiry, a node that has not pulled for an hour,
  a node still pulling at the controller's URL instead of over the edge network, a device not seen, the edge controller's page
  published on the internet, the edge controller unreachable, and a failed backup.
- **Exposure.** The exposure view lists each resource published through the edge, with who can reach it (anyone, anyone after a
  sign-in, devices only, or nobody), and the infrastructure map draws it on the exit.
- **The crypto inventory** gets a row for the link to the edge controller and the edge's own rows.
- **The nightly backup.** Each night the main controller asks for the edge controller's backup (encrypted with age's scrypt
  passphrase format, the passphrase in the vault), checks its size and hash, and keeps the last 14 in its backup folder, mode 600.

**Adopt** takes an edge controller installed on its own: its address, an admin token from `storageforge-edge admin token main` on
its host, and its certificate's fingerprint, confirmed by eye. Its nodes are matched to scanned hosts by name. Nothing is reinstalled,
no node enrols again, and every resource keeps serving.

## On its own

Without StorageForge, `install.sh --edge` installs the edge controller alone, and its **Set up hosts** tab asks the same questions as
the wizard but gives files instead of a plan: for each host a `setup.sh` and `compose.yml` with its one-time token, and for a Proxmox
VE host the nftables lines for its forwards. See [SF Edge on its own](edge-standalone.md#setting-up-hosts).

An edge controller or exit installed with `install.sh` (`--edge`, `--exit`) is upgraded by running it again the same way. For a fix
that is not released yet, add `--ref COMMIT`, a commit or tag on one of the repository's branches, instead of `--branch`
([install.sh's options](install.md#every-option), [the exit](edge-exit.md#with-installsh)).

## A resource's protocol

A resource's protocol is what the exit speaks **to its targets**: `https` when a target serves TLS itself, `http` when it serves
plain HTTP, `tcp` or `udp` for a stream on a port of its own. It is not what visitors use: they reach an HTTP resource over HTTPS
with the exit's certificate either way. A `resource-change` plan changes it between `http` and `https`, or between `tcp` and `udp`,
and keeps the resource's exits, targets and rules. Between an HTTP resource and a TCP or UDP one the plan is refused: remove the
resource and add it again ([publishing a resource](edge-exit.md#publishing-a-resource)).

## Post-quantum

Everything the edge owns is hybrid or post-quantum where a standard allows it: TLS 1.3 with X25519MLKEM768 first, ML-DSA-87 with
Ed25519 on every signature, ML-KEM-1024 sealing for preshared keys and the sign-in's users file. WireGuard itself, a certificate from
a public authority, alerts over SMTP and webhooks, the devices' keys and the upstream images pinned by digest are classical, each a
recorded, visible exception in the crypto inventory with what would change it.

## Several exits

A resource can be on several exits at once, all active: its DNS records hold every healthy active exit's address, else its healthy
standbys, and are never left empty; health is judged from the exits' pulls and their probes of each other, with hysteresis, and moves
the records at once, audited and alerted, without a plan ([the exit](edge-exit.md#several-exits),
[domains](edge-dns.md#records-that-follow-the-exits)). The exits peer with each other on the edge network, so a remote device on any
exit reaches every private resource it is allowed ([remote devices](edge-devices.md#private-resources)). Built, not lab-tested.

## Relay paths

If a site cannot reach one of its exits but another exit reaches both, the traffic goes through that exit, which copies the sealed
WireGuard packets on and holds no key. This is phase 3 of the
[ring, relay and lockdown design](superpowers/specs/2026-12-12-ring-relay-lockdown-design.md); the storage network measures its
paths the same way but does not switch them yet ([relay paths there](infrastructure-map.md#relay-paths-measured-nothing-switched-yet)).
One hop only, ciphertext only, and no pair's AllowedIPs change.

- **The path probe.** Every exit, site connector and the controller's link runs `storageforge-path`, the storage network's bash
  probe, as a child of its own process, once its bundle has the edge network. Its configuration comes from the bundle's `net.json`
  and the signed `sfedge/paths.json` (below): the peers it steers for are those whose harder-to-reach end it is (a site for its
  exits, the link for the exits, of two exits the first by name). Every 2 seconds it pings each over the edge interface and reads
  `wg show`. A path is down after 3 unanswered pings with no bytes coming in, up again at one answer. It writes `path.json` in the
  node's run folder, which the node sends with its status.
- **Switching.** Only the caller moves, and only the endpoint: `wg set <iface> peer <key> endpoint <relay>:<port>`. The other end's
  WireGuard follows the packets on its own. When the direct path is down (3 missed probes, about 6 seconds) the probe walks the
  candidates the controller signed for that peer, first to last, and skips one whose own leg it knows to be down (for 300 seconds
  after it saw it down). After the switch it tries the direct path again after 60, 120, 300 and then every 900 seconds: when the
  peer is an exit and its address has answered a ping here before, it first pings that address outside the tunnel and does not try
  when it gets no answer (a ping filtered on the way, or an exit over its limit of 10 a second from each source, says nothing, so an
  address that never answered is tried anyway, and so is every address at the last step of the wait); then it points the peer at
  its direct endpoint for up to 3 probes. If the tunnel answers, the pair stays direct for at least 180 seconds; if not, the relay
  is put back and the wait steps on. When every relay is down too (the peer itself is off, most likely) the pair goes back direct
  and rests there for the same wait before it tries a relay again, one step longer each time, so a peer that is off costs a switch
  every 15 minutes at most. A pair whose first candidate changes is moved to it, a peer the file no longer lists goes back direct,
  and the relay endpoint is set again every round. A new bundle's `wg setconf` would forget every endpoint WireGuard learnt (the
  far end of a relayed pair has roamed to the relay's address); the node puts back each peer's learnt endpoint whose configured one
  did not change. The last 20 switches are in `path.json`, and the controller's minute loop audits them (`path-switch`), one row
  per pair and minute with how many there were and the last five.
- **The signed files.** The controller signs, for every node, `sfedge/paths.json` (the pairs it calls, each with its direct
  endpoint and its candidates, and the pairs it is called on), and for each relay `exit/relay-udp.json` or `site/relay-udp.json`
  (its ports: which callee address and port each forwards to, for which pair). Each is signed with the controller's hybrid key,
  ML-DSA-87 and Ed25519, both checked, over the payload, which names the node, the kind, a sequence and when it was made and
  expires (14 days; made again when less than 7 are left). A node acts only on a file that verifies for its own name and kind. A
  paths file that does not keeps the last good one, for the probe and for the firewall's egress alike (one copy, in the node's run
  folder); a relay file that does not forwards nothing; an expired one is still used and reported as stale. A relay's target is
  always the callee's own listen endpoint from the edge network's directory, never an address learned from traffic, and only a
  public one of the relay's own address family, unless the relay and the callee are given the same failure domain.
- **Relaying on an exit.** An exit with ports in its relay file DNATs UDP arriving on its public side at each port to the
  callee's endpoint, and masquerades it, so the callee answers the exit (an exit behind Docker's publish or a 1:1 NAT has no fixed
  address of its own to put there). Nothing from the edge interface, the remote devices' interface or the worker container is
  relayed. The forward chain first drops a source the operator or CrowdSec banned, then passes only a connection it DNATed itself,
  to the callee address and port that port was given, at most 25000 datagrams a second (burst 5000) from each source address and
  50000 (burst 10000) from all of them, and its answers; everything else is dropped. A UDP resource cannot take a port of
  41000-41999.
- **Relay ports published.** An exit relays only on ports that reach it. The `edge-exit` step's compose file publishes the first
  16 (`41000-41015/udp`, the step's *Relay ports published*, 0 to 1000) and tells the exit (`STORAGEFORGE_EDGE_RELAY_PORTS`),
  which reports it with its status; the controller gives an exit relay ports among those only, and none to an exit that publishes
  none or has not said, so no caller is pointed at a port nothing reaches. `docker/edge-exit/compose.yml` does the same, and the
  `edge-dnat` step forwards as many (its *Relay ports to forward*). Each published port costs two small `docker-proxy` processes
  with Docker's default userland proxy (none with `"userland-proxy": false` in the daemon's configuration), which is why the
  default is 16: about as many pairs as one exit carries in a small edge network. A relay whose ports are all given carries no
  more pairs.
- **Who may relay.** Exits that publish relay ports, unless the setting `ring` says `exits_eligible: false` or an exit is set
  `relay: false`. A site only
  when the operator gives it an endpoint others can reach and sets `relay: true`; it then also needs IP forwarding on its host. The
  link never relays. A site and the link let their WireGuard out to their candidates' 41000-41999 and no further.
- **The plan.** The **Relays** page (`GET /api/net/paths`, `view`) shows each node's probe and its signed file (made, in use,
  stale or refused, how many peers it steers and how many ports it forwards), the matrix, every pair's relay and candidates, the
  ports staged, and the last switches. Its form makes a `ring-policy` plan (`settings` permission): `exits_eligible`, the policy
  (timers and the most candidates per pair) and, per node, `relay`, its failure domain and a site's relay endpoint. The plan also
  stages the relay ports ahead of need, for every pair a relay could carry, and keeps those already given, so a switch never waits
  for a plan; the controller's minute loop publishes the files again when the staged ports change or a file is due.

Tested with unit tests: the switching state machine run in Python and in bash against the same vectors, the probe against stand-in
`ping` and `wg` (switch, the walk past a dead leg, trial-return passing and failing, the ping that says nothing, a peer that is
off, a withdrawn path, a rerank), the files' signing and every refusal, the relay and egress rules checked with `nft -c`, the
learnt endpoints put back, the plan (published ports, private targets), the publish and the page. In Docker
(`test_edge_relay_docker`, with `STORAGEFORGE_TEST_RING_DOCKER=1`), a site and three exits in the exit's image with the kernel's
WireGuard: the site's probe switches to the first relay when the direct path is dropped, walks past a relay whose leg is down to the
next, and goes back direct after the trial wait, the tunnel working at each step and no AllowedIPs changed; its configuration is
written there as a node would write it, not through the controller, a bundle or a signed file. Not run between real hosts, with
the controller's link, or in the KVM lab.

## A site's LAN DNS

A site connector can also answer its own LAN's DNS, plain and encrypted, on the LAN address of its machine only: local resources
with their LAN target, other names over DNS over TLS to upstreams, an outside source only with a token. Off until a plan turns it on
([a site's LAN DNS](edge-site-dns.md)). Built, not lab-tested.

## Not lab-tested

Every phase has run in containers on one machine (controller, site connector, target, exit, clients, Pebble for certificates, a
WireGuard client for devices), and the main controller's side against an edge controller on loopback and a Chromium run of the
wizard. Lab tier 30 (`tests/lab/tiers_edge.py`, [KVM lab](kvm-lab.md)) is written for real hardware, a Proxmox VE exit with one
public address, a site, a phone and Let's Encrypt's staging directory, and has not run; it has checks for the controller at home
behind NAT, managing that exit over the edge network. Management over the edge network has run in Docker only, with a router
container standing for the home NAT. Keeping the edge controller's page off the internet (its default address, the guard of its port
on an exit's host, the page for devices of its staff, and StorageForge over the edge network) is built and tested in this machine's
network namespaces and against an edge controller in the test process, not on hardware and not end to end in Docker. The open items are at the end of the
[design](superpowers/specs/2026-12-12-sf-edge-design.md#deviations-and-open-items).
