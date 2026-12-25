# SF Edge: the exit

The exit is the internet-facing part of SF Edge (alias SFProxy): a reverse proxy with a WAF that serves the resources the edge
controller gives it, deny by default, and reaches the services only through the site connectors over the edge network's WireGuard.
It is on the `proxy` branch (phases 4 and 6 of the [design](superpowers/specs/2026-12-12-sf-edge-design.md#as-built-in-phase-4)); what
it ships to the controller, and the alerts, are in [SF Edge: monitoring](edge-monitoring.md).
**Built and tested in containers on one machine, not lab-tested:** no real internet path, public DNS or public ACME authority yet.

## What runs

[docker/edge-exit/compose.yml](../storageforge-indexer/docker/edge-exit/compose.yml), or the `edge-exit` plan step on a host
StorageForge manages, starts:

| Container | What it does | Image |
| :--- | :--- | :--- |
| `exit` | nginx 1.31 (built from the same checked source as every StorageForge nginx) with the ModSecurity v3 connector and the GeoIP2 module; ModSecurity 3.0.17 and the OWASP CRS 4.31 as Wolfi packages; acme.sh for certificates; WireGuard; nftables; the node that pulls signed bundles and ships its logs; the CrowdSec bouncer (in Python, into the exit's own nftables sets); Authelia 4.39.28 for the sign-in, started only when the exit has a portal | the Dockerfile's `edgeexit` target, Wolfi throughout; the `authelia` binary is copied from the upstream image pinned by digest, a recorded supply-chain exception |
| `crowdsec` | the CrowdSec engine, reading the exit's access and error logs, in the exit's network namespace | `crowdsecurity/crowdsec:v1.8.3`, pinned by digest: a recorded supply-chain exception, as Wolfi does not package CrowdSec |

The exit publishes 80/tcp, 443/tcp, the edge network's WireGuard port and its first 16 [relay ports](edge.md#relay-paths)
(41000-41015/udp: sealed WireGuard packets of other nodes, passed on for the pairs the controller signed), and nothing else; never
the edge controller's API. The step's *Relay ports published* sets how many (0 for none); the exit tells the controller, which
gives it relay ports among those only. It runs as root inside its container with
every capability dropped but `NET_ADMIN` (its WireGuard interface and its own nftables table, in its own network namespace),
`SETUID` and `SETGID` (nginx's workers run as `nobody`, Authelia as uid 10005, NSD as uid 10006) and `CHOWN` (their temporary
folders, and the group of what NSD and nginx's workers read: NSD's configuration and zone folders, the error pages); its root file
system is read-only.

## Install

1. On the edge controller, make a token for the exit with its public address (Tokens: an exit, or
   `storageforge-edge token new --kind exit --name exit1 --endpoint 203.0.113.7`; an exit on the controller's own machine or behind
   the same NAT also takes `--controller-endpoint` with the address the controller reaches it at). It is shown once.
2. On the exit's machine (Docker with the compose plugin, WireGuard and nf_tables in the kernel):

        install -m 0600 /dev/null ./edge-exit.token && $EDITOR ./edge-exit.token
        key=$(openssl rand -hex 32)
        printf 'STORAGEFORGE_EDGE_CROWDSEC_KEY=%s\n' "$key" >> .env && chmod 0600 .env
        ( umask 077; printf '%s' "$key" > crowdsec-bouncer.key )
        STORAGEFORGE_EDGE_WG_PORT=53311 docker compose -f compose.yml up -d

   The WireGuard port is the edge network's (the Network tab, or `net show`). The controller calls the exit on that port, with the
   key the token makes, and the exit enrols over that tunnel: it is never given the controller's address, and it reaches the
   controller over the edge network only. Its WireGuard port has to reach it from the controller's machine, as from the sites.

The exit's container forwards (`net.ipv4.ip_forward`) for one thing only: the sites that joined through it reach the controller's API
through it, on the edge interface, and the controller answers them that way; its firewall's forward chain drops everything else.
(A controller whose link has not joined its edge network makes the older kind of token: then also set `STORAGEFORGE_EDGE_URL`, and
give the exit its public address afterwards, Network: Endpoint.)

From StorageForge, the `edge-exit` step does step 2 on a managed host: the token comes from the vault
(`storageforge-index vault send-secret`), lands in a file only root reads and never on a command line, and CrowdSec's key is made on
the host once. `edge-exit` with state absent stops it and keeps its volumes (its keys and certificates); `edge-exit-purge` removes them.

**Behind a Proxmox VE host with one public address**, the `edge-dnat` step forwards 80, 443 and the WireGuard port(s) to the exit's
guest as the nftables table `ip storageforge_edge_dnat`, through `storageforge-fwrules`, always with a rollback timer. Port 22 and 8006
are never forwarded: the plan is refused when saved, by its check, by the table's writer, by the script on the host and by
`storageforge-fwrules`. The edge controller's ports (8470 and 8471) are never forwarded either, even when the controller runs in the
same guest (the wizard's default placement, on an exit): its nodes reach it over the edge network, and its link calls that exit at the
guest's own address. A plan saved before this that still asks for `api_port` is refused. The guest's default gateway has to be the
host, and a Proxmox VE firewall that filters forwarded traffic has to let these ports through. TCP and UDP resources on other ports
are not forwarded by it.

### With install.sh

`install.sh --exit` does step 2 on the machine it runs on, from the `proxy` branch:

    install -m 0600 /dev/null ./edge-exit.token && $EDITOR ./edge-exit.token
    sh install.sh --exit --exit-token-file ./edge-exit.token --exit-wg-port 53311 [--exit-devices-port 53312] [--exit-nameserver]

It writes the token to `secrets/edge-exit.token` (0600, never on a command line), `docker/edge-exit/.env` (0600) with the WireGuard
port, the token file and a CrowdSec key made once, that key also as `secrets/edge-exit.crowdsec-key` (0600) named by a
`compose.secrets.yml` (Docker Compose 5 takes no secret but a file for a read-only service, and `compose.yml` gives it from the
environment), for `--exit-devices-port` a `compose.devices.yml` that publishes that port too, and for `--exit-nameserver` (an exit
that is a nameserver of a domain the exits host, [SF Edge: domains and DNS](edge-dns.md)) a `compose.nameserver.yml` that publishes
53/udp and 53/tcp to the exit's NSD on 5300; then it builds and starts the exit and checks it stays running. The ports are refused
when they are a management port (22, 8006, 8470, 8471), below 1024, or among the relay ports (41000-41015), and `--exit` takes none
of the StorageForge stack's options. A re-run needs neither the token nor the ports: it keeps the ones it has, and keeps a
nameserver's 53 until it runs with `--no-exit-nameserver`. The answers keys are `exit=yes`, `exit_token_file`, `exit_wg_port`,
`exit_devices_port` and `exit_nameserver` (`yes` or `no`). The wizard has no exit edition: give the options.

**On a Proxmox VE host**, run as root, it makes an LXC container for the exit (`sf-exit`, 2048 MB; [On a Proxmox VE
host](install.md#on-a-proxmox-ve-host)) and installs it there, and sets the host's firewall up for it:

- When the host's own address (the default route's interface) is public, the container goes behind a bridge of its own
  (`--lxc-private` is the default; `lxc_private=no` in the answers, `--lxc-bridge` or `--lxc-ip` says otherwise), and the host
  forwards 80/tcp, 443/tcp, the WireGuard port(s), the relay ports 41000-41015/udp and, with `--exit-nameserver`, 53/udp and 53/tcp
  from its public address to the container, in the table `ip storageforge_edge_dnat` at `/etc/storageforge/firewall/edgednat.nft`,
  word for word as the `edge-dnat` step writes it, so that step can take it over later. 22, 8006, 8470 and 8471 are never forwarded:
  they stay the host's. The bridge's forward chain accepts those forwarded ports and drops anything else from outside to the
  container. Both tables are checked with `nft -c` before they are loaded, and `storageforge-lxc-firewall.service` loads them at
  each boot.
- When the host's address is private (behind a router), the container is on `vmbr0` with an address of its own, and the installer
  says which ports to forward to it on the router: the host does not forward them, as the answers would leave by another way.
- When the Proxmox VE firewall is on (the datacenter's or the container's), IN rules for those ports are added to the container's
  `/etc/pve/firewall/ID.fw`, marked `# storageforge-lxc: the SF Edge exit`. The firewall itself is never turned on or off.

The token goes into the container as a file of mode 0600 and is removed after the run. A re-run uses the same container and the
recorded ports (a nameserver's 53 among them, until `--no-exit-nameserver`) and changes nothing on the host when nothing has to
change. The installer writes both tables whole at each run, so 53 added to them by hand is gone after a re-run: give
`--exit-nameserver` instead. The `edge-dnat` step can take the forwards over, but the bridge's forward chain stays the
installer's: an exit the step marks a nameserver needs `--exit-nameserver` here too. To undo the host's part by hand: `nft delete
table ip storageforge_edge_dnat`, then remove `edgednat.nft` and the marked lines of the container's firewall file, and the rest as
in [On a Proxmox VE host](install.md#on-a-proxmox-ve-host).

**Upgrading.** Run the same command again (`sh install.sh --exit`, on the Proxmox VE host when the exit is in its container): it
fetches the repository, checks out the newest commit of the `proxy` branch (or the `--branch` named), builds the exit again and
starts it. For a fix that is not released yet, add `--ref COMMIT`: a commit hash, full or short, or a tag, that is on one of the
repository's branches. It is checked out as it is, and on a Proxmox VE host passed on to the run in the container. `--ref` does not
go with `--branch`. The next run without it goes back to the `proxy` branch.

## Publishing a resource

The short way is **Add a resource** on the edge controller's page: a subdomain and an address, in one plan
([the edge admin page](edge.md#using-the-edge-admin-page)). It does the steps below together. One by one, on the edge controller
(Resources, advanced mode): add the resource (its name, domain and the protocol to its targets; a TCP or UDP one has a port
of its own), give it one exit or several, each with a role (`Exits…`, below), give it targets on its sites (Sites → Targets, with a
weight, or as a backup that is only used when the others are down), and write its access rules (`Rules…`). Each is a plan, reviewed
as a diff and applied only after a fresh second factor; each one that changes what an exit serves publishes a new signed bundle to
it, which the exit checks with `nft -c` and `nginx -t` before it takes it, keeping the old set when the check fails.

An exit does not try a bundle that failed its check again; it says why in its report (the node's state on the Nodes view) and waits
for the next serial. When the edge controller starts, it compiles every node's files again with its own code and publishes a bundle
to each node whose files differ from its last one, so a fix in how the configuration is written reaches the exits after an upgrade,
even one that keeps the same version number. A start that changes nothing publishes nothing; one that does is in the audit log
(`net-publish`, `at: start`, with the version). When that fails (a locked database, say), the controller serves all the same, says
why in its log, and tries again every minute until it has worked.

A resource's protocol is what the exit speaks **to its targets**, not what visitors use: visitors reach an HTTP resource over HTTPS
with the exit's certificate whichever it is. `https` is for a target that serves TLS itself (on 443, say), `http` for one that serves
plain HTTP (an nginx on port 80, say). The exit does not check a target's certificate: the WireGuard tunnel, with its preshared key,
is what carries trust there. `resource-change` with `protocol` (Tune… on the page, or `storageforge-edge plan new resource-change
--set name=NAME --set protocol=http`) changes it between `http` and `https`, or between `tcp` and `udp`, and keeps the resource's
exits, targets and rules; between `tcp` and `udp` each target has to be on its site's allow list for the new protocol (`/udp`), its
port free for it, and its rules have to hold. Between an HTTP resource and a TCP or UDP one the plan is refused: they are served
differently (a domain on 443 with a WAF and sign-in, or a port of its own), so remove the resource and add it again. A forward to
the exit made by hand for a TCP or UDP resource's port (a router, a host's forwards, a published container port) is for one
protocol: change it too.

## Several exits

A resource can be on any number of exits (up to 16), each with a role:

| Role | Configured | In its DNS records |
| :--- | :--- | :--- |
| **active** | yes: its nginx, certificate, WAF and access rules | while the exit is healthy |
| **standby** | yes, the same | only when no active exit of it is healthy |
| **drain** | yes, the same | never: kept ready, out of DNS |

Every exit a resource lists gets the same resource, with the same rules, so a visitor gets the same answer from each. Load is spread
across exits by DNS: the resource's `A` and `AAAA` records hold every healthy active exit's address, and resolvers and browsers
pick among them. Within an exit, the targets are balanced as before (round robin, least connections or by client address, with
weights and backups). Balancing by client address keeps a visitor on one target within an exit only; there is no stickiness across
exits, and each exit has its own sign-in portal and sessions. How the records follow the exits' health, their TTL and pinning are on
[SF Edge: domains](edge-dns.md#records-that-follow-the-exits).

**Health.** The controller judges each exit, per resource, from what it already hears and from the other exits:

- **Heard**: the exit's last pull or status. Not heard from for 150 seconds is down.
- **Probes**: every other exit probes each public HTTP or TCP resource of this exit every 30 seconds, through its public address, as
  a visitor comes (TLS with the resource's name, then `GET /`), and over the edge network. Any answer but 502, 503 or 504 is up,
  and so is a connection the resource's rules close: the exit's proxy, certificate and firewall answered. A refused or timed-out
  connection, a failed handshake, or a 502, 503 or 504 (its targets do not answer from that exit) is down. A prober's public probe
  counts once it has worked at least once in the last day; until then its probe over the edge network stands in. When fresh probes
  exist, the exit is down when more than half of the probers say so. With no probe (one exit, a UDP resource), heard decides.
- **The controller's own probe**: for a resource on two exits or more that anyone may reach, the controller probes each exit's
  public address too, as often, and counts as one more prober. It needs a way out to the exits' public addresses.
- **One exit's word is not enough**: an exit that still reports to the controller is not down because a single prober says so.
  Otherwise, with two exits, one that was broken into could report the other down and take all its visitors. When the controller
  cannot check for itself (no way out, or rules that let only some addresses in), the exit stays in the records and an alert says
  that only one prober finds it down: open the resource through that exit yourself, and drain it if it does not work.
- **Hysteresis**: an exit has to look down for 60 seconds before it is down, and up for 180 seconds before it is up again; a blip
  shorter than that moves nothing. The controller looks every 15 seconds. All of these are on the Exits tab (admins).

**The Exits tab** lists each exit with its health, its role and health per resource and whether it is in DNS now, its requests,
refusals and bytes over the last 24 hours, and whether it is a nameserver. **Drain** takes an exit out of DNS for every resource it
serves and keeps it configured (each resource remembers the role it had); **Undrain** gives the roles back. Both are plans. A
resource whose only exits are drained keeps the records it had.

**Between the exits.** The exits peer with each other on the edge network, each pair with its own preshared key, sealed to both
ends. Over it, an exit asked for a certificate token it does not hold (the authority asked another exit's address) fetches it from
the others, on port 8480, which answers the other exits only; the probes run over it too, and so do the private resources an exit
passes on to another for its remote devices ([remote devices](edge-devices.md#private-resources)).

From the controller's host:

    storageforge-edge site exit files exit1 exit2 --standby exit3     # files on exit1 and exit2, exit3 standby (the whole list)
    storageforge-edge exits                                           # health, roles, in DNS or not
    storageforge-edge exits drain exit2                               # and undrain

## Access rules

A resource's rules are tried in order: **the first that matches decides, and when none matches the answer is deny.** There is no
built-in rule that allows everyone: an allow from `any` has to be written, and is marked *public to everyone*. A rule matches on any
of: where it comes from (addresses, networks, ranges, `@list`), country, network (ASN), path (prefix, exact or regular expression),
method, host name, days and hours, and users and groups (after the sign-in). Its outcome is allow, allow with no sign-in,
allow these groups after sign-in, or deny (a 403, or the connection closed with no answer).

| Finding | When |
| :--- | :--- |
| public to everyone | an allow from `any` |
| no sign-in on every path | an allow-no-login that does not narrow the path |
| shadowed | a rule after one that matches everything |
| serves nobody | no rule allows anyone |
| needs a sign-in, no portal | a rule needs a sign-in and the resource's exit has no sign-in portal: it refuses (403) until it has one |
| the sign-in cannot tell | two policy layers' sign-in rules cannot be asked for together: the exit leaves the resource out of its set |
| not under the portal | the resource's domain is not under the portal's cookie domain: its sign-in rules refuse (403) |
| fails closed | a deny by country or ASN: an address the GeoIP databases do not know is denied by it too |

**Rule lists** (the Rule lists tab) hold addresses, networks, ranges, `country:XX` and `asn:N`. A rule names one as `@name`; changing
a list changes every resource that names it, in one plan. A list a rule names cannot be removed.

**How they are enforced.** Each rule becomes nginx `geo` and `map` blocks, one flag per condition; one `map` picks the first rule
whose flags all match, with `default deny`. Countries and networks come from DB-IP Lite's free databases, which the exit fetches
itself each month (no account; `STORAGEFORGE_EDGE_EXIT_GEOIP=off` turns it off). In front of nginx, the exit's nftables table lets
443 (and each TCP or UDP resource's port) in only from the addresses some rule could allow, or from everyone when any rule allows
`any`, a country or a network; CrowdSec's bans are dropped before anything else. The exit keeps those bans in its state volume and
loads them with its firewall, so they hold after a restart before CrowdSec answers; CrowdSec's whole list then replaces them. When
CrowdSec cannot give that list (its database fails), the bans held are kept, each until it ends. An exit that has never heard from
CrowdSec, or whose saved list is damaged (it says so), serves without them until CrowdSec answers.

From the controller's command line, as plans:

    storageforge-edge plan new rules-set --set resource=files --set 'rules=[{"action":"allow","match":{"source":["@office"]}}]'
    storageforge-edge plan new list-set --set name=office --set 'entries=["203.0.113.0/24","country:DE"]'
    storageforge-edge plan new acme-set --set email=ops@example.net

## The WAF

ModSecurity v3 with the OWASP CRS **blocks from the start**; detect (log only) is for tuning, for at most 14 days, after which the
exit puts blocking back by itself. Per resource: the paranoia level (1 to 4), CRS rule ids to leave out, and a rate limit per address
(20 requests a second by default). TCP and UDP resources have no WAF.

**No request or response body is ever logged.** The audit log keeps parts A, H and Z only, and ModSecurity does not write it itself:
it posts each entry to the exit (127.0.0.1), which keeps who, when, the method, host and path, the status, and each rule's id and
message, and drops what the rule matched (which can be part of a body) and the query string. The access logs (`access.json`, and
`access.log` in nginx's own shape for CrowdSec) never hold the query string, a cookie or an Authorization header. Logs are kept 14
days. nginx's error log keeps its usual request line for a request the WAF blocked, so a blocked request's query string is there.

## The sign-in

A resource whose login is Authelia, a rule with `require-group`, or a rule naming users or groups needs a sign-in. Each exit runs its
own Authelia (inside the exit's container, on 127.0.0.1 over TLS, as its own user), and nginx asks it about each request with
`auth_request`; `allow-no-login` rules skip it. Without a sign-in, a visitor is sent to the portal and back.

1. Give the exit a portal: a domain that points at the exit, under which the resources that need a sign-in sit (Settings: Sign-in in
   front of resources, or `plan new login-set --set exit=exit1 --set portal=auth.example.net`). The session cookie is for the portal's
   domain minus its first label (`example.net` here), so `files.example.net` can share it and `files.example.org` cannot (a finding
   says so). The exit gets a certificate for the portal like any resource's, and the portal has the WAF in front of it (with the
   password field left out of its targets). When an external domain on the Domains page holds the portal's name, the controller
   writes its `A` or `AAAA` record to the exit's public address (labelled `portal:<exit>`) and moves or removes it with the portal;
   the plan shows it. When the domain's DNS is not kept here, or is kept by hand, the plan says so and the record is listed under
   *DNS records to add by hand* on the Domains page (and in the wizard's Finish setup list): add it where the DNS lives.
2. Add the people who sign in, on the controller (they are not the controller's admins):

        storageforge-edge login user add alice --group staff --email alice@example.net    # asks for the password
        storageforge-edge login user list | passwd alice | remove alice

   The users file is sealed (hybrid ML-KEM-1024) to each exit that has a portal, and sent with its next set; each change publishes.
3. Write the rules: `{"action": "require-group", "groups": ["staff"]}`, or an allow with `"users"` or `"groups"`. nginx picks
   the rule, and tells the exit's Authelia which users and groups that rule asks for; Authelia's `access_control` holds only those sets
   of people (`two_factor` for each, `default_policy: deny`) and never judges a path, address or country itself. So a rule may match by
   country, list or hour whatever sign-in rules follow it.

Signing in takes a password and a second factor (TOTP or a security key), registered per exit on its portal. Registering asks for a
one-time code Authelia sends by mail; there is no mail server on the exit, so it is written to a file the operator reads:

    docker compose -f compose.yml exec exit storageforge-edge-exit login codes
    docker compose -f compose.yml exec exit storageforge-edge-exit login totp alice    # or make a TOTP secret for someone here

**How long a portal sign-in lasts.** 8 hours at most, and 1 hour without use. The portal offers "remember me" (the owner's decision
of 2026-12-21): a visitor who ticks it stays signed in for a month, and a remembered session skips the 1-hour inactivity limit and the
8-hour limit until that month is up. Signing out on the portal ends it sooner. The edge controller's own sign-in has no "remember me"
([Standalone controller](edge-standalone.md)).

**Identity to targets.** `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email` from a visitor are always removed. A resource
can opt in (Resources: Identity, or `plan new resource-change --set name=files --set forward_identity=true`) to pass the signed-in person's to its targets;
otherwise they get none. The access log names the user.

**Opening the portal gets nobody banned.** A page load of Authelia's portal fetches dozens of scripts at once, so the exit serves the
portal in three parts, each behind the portal's own rules:

| Paths | WAF | Rate limit per address | Refusals seen by CrowdSec |
| :--- | :--- | :--- | :--- |
| the sign-in endpoints: `/api/firstfactor`, `/api/secondfactor/…`, `/api/reset-password…` | on | 10 a second, burst 20 (`sfp_signin`) | yes: a visitor who keeps guessing is banned |
| the portal's own files: `/static/`, `/locales/`, `/favicon.ico`, `/logo.png`, `/manifest.json`, `/robots.txt` (GET and HEAD only, no body) | off | 100 a second, burst 200 (`sfp_assets`) | no: not in the error log, and not in CrowdSec's `access.log` (only in `access.json`) |
| the rest: the page and the API it reads its state with | on | 20 a second, burst 40 (`sfp_portal`) | no 429: those are not in the error log |

Until the fix for issue #24, the strict sign-in rate covered every path, so most of a page load got 429s. The CRS also refused two
scripts with `PasswordVisibility` in their names (403). CrowdSec read those as an attack (`crowdsecurity/nginx-req-limit-exceeded`)
and banned the visitor for 4 hours.

### When CrowdSec bans you

A CrowdSec ban is dropped in the exit's firewall, before nginx, **on every port of the exit**: the resources, the portal and,
when the exit is a nameserver, **DNS on port 53** (`--exit-nameserver`). Everyone behind that address
then gets no answer from the exit for the domains it hosts. If the exit is the only nameserver that answers them, those domains stop
resolving for that address until the ban ends (4 hours by default).

Put the addresses you administer from on the **never-ban** list before the first lock-out. Use Visitors → Never ban, or
`storageforge-edge plan new never-ban-set --set 'entries=[{"address":"203.0.113.7","comment":"office"}]'` (admins only). The exits
never put CrowdSec's bans of those addresses or networks into their firewall, and an operator's ban cannot name them. The same plan
**lifts a ban already in place**: with its next set, the exit loads its firewall again without the bans on the never-ban list. If
you want the address to be bannable again later, take it off the list afterwards. CrowdSec keeps its own record of the decision
until it ends, but the exit does not apply it.

With a shell on the exit, the ban can also be deleted in CrowdSec itself. The exit drops it from the firewall within 10 seconds:

    docker compose -f compose.yml exec crowdsec cscli decisions list
    docker compose -f compose.yml exec crowdsec cscli decisions delete --ip 203.0.113.7

The portal shows the display name and logo set under Settings, and no product name. Authelia's own small "Powered by Authelia" line
may still be shown.

## Certificates

The exit gets each of its domains' certificates from an ACME authority over HTTP-01 through its own port 80 (acme.sh), with a key
made on the exit, and renews them 30 days before the end; until then it serves a self-signed one. Before asking, it checks that the
domain resolves to its public address, and does not ask when it does not. Let's Encrypt is the default; the account email and
another directory are set under Settings (admins). The `edge-cert` step asks for one at once; `edge-route` asks the exit whether it
serves a resource. Every exit of a resource asks for its certificate. The domain may point at another exit of the resource (its
records hold every healthy active exit): the authority then asks that exit for the token, which fetches it from the exit that asked.
A standby exit retries a failed certificate every six hours instead of every hour.

## Post-quantum

Visitors are offered `X25519MLKEM768` first, then the NIST curves with ML-KEM, then classical groups; a test client (curl with
OpenSSL 3.5 or later) gets the hybrid group. The public certificates are classical (ECDSA P-384): no public authority issues a
post-quantum one and no browser would accept it, a recorded exception in the crypto inventory, as is the classical fallback for
older browsers. To a target that speaks HTTPS, the exit offers the hybrid groups too.

## Logs and status

    docker compose -f compose.yml exec exit storageforge-edge-exit status        # the node, the firewall's counters, the certificates
    docker compose -f compose.yml exec exit storageforge-edge-exit route files   # whether a resource is served, and its certificate
    docker compose -f compose.yml exec exit storageforge-edge-exit cert list

The logs are in the `edge-exit-logs` volume: `access.json` (one JSON line per request, with the rule that decided), `access.log`,
`stream.json`, `error.log`, `modsec_audit.json` and `acme.log`. The exit also ships them to the edge controller, which keeps 14
days of them: see [SF Edge: monitoring](edge-monitoring.md).

## Updates

An exit, a site connector and a controller on its own update themselves with the same signed-release updater as the
StorageForge stack ([Operations, Updates](operations.md#updates)): each hour it looks for a newer release tag of the branch
installed, installs it only when it is signed by a key in `docker/update/release_signers`, and goes back to the release before,
from the images still on the machine, when the new one is not ready.

    sh install.sh --edge --auto-update                                    # the controller: storageforge-edge-update.timer
    sh install.sh --exit --auto-update [--update-window 03:00-05:00]      # an exit: storageforge-exit-update.timer
    ./install.sh --auto-update [--update-window HH:MM-HH:MM] [-f compose.dns.yml]   # a site, in docker/edge-site: storageforge-site-update.timer

**The controller first.** The controller compiles its nodes' bundles, so a node never takes a release newer than the one its
controller runs. The updater on the node's machine asks the node (`docker compose exec exit storageforge-edge-exit release
--controller`, or `site storageforge-edge-site` on a site), and the node asks the controller then and there: the answer counts
only when it is signed by the controller's pinned key, names this node and this question, and is at most two minutes old.
Nothing is kept from an earlier answer, so a controller that went back to an older release holds its nodes at that one. It is
asked when the updater chooses a release and again after the build. A controller that cannot be reached, or is older
than 0.6.16 and cannot say, means nothing is installed. Update the controller by hand or let its timer do it; its exits and
sites follow within the hour (an exit in its window).

**An exit's quiet window.** An exit serves the public, and installing restarts it, so it installs only between the times of
`--update-window` (03:00 to 05:00 by default, this machine's clock; a window may run past midnight). Outside it the updater says
the release waits and changes nothing. The window is checked again after the build, as the last thing before the restart
(after the controller has answered, since that question can take a while): a build or an answer that ran past the window is
not started, and the next window starts it. `STORAGEFORGE_UPDATE_WINDOW` in the service sets it for any part.

**Each exit at its own time.** Exits on the same window are not all restarted at its start. Each takes its own place in the
window, a number of minutes after its start that comes from a checksum of the machine's host name (or
`STORAGEFORGE_UPDATE_NODE`), anywhere but the window's last half hour, which the build and the settling need: between 03:00
and 04:30 in the default window. A run before that place waits for it (it says how long), so a release that passes `ready` but is
broken in service does not reach every exit in the same minutes. `STORAGEFORGE_UPDATE_OFFSET` (minutes) sets the place by hand
(`0`: the window's start; for a run by hand, `STORAGEFORGE_UPDATE_OFFSET=0 storageforge-update apply`). Exits with the same host
name take the same place. **To keep exits well apart, give each its own window**, so that one has settled, and you can see it
working, before the next starts:

    sh install.sh --exit --auto-update --update-window 02:00-04:00        # exit A
    sh install.sh --exit --auto-update --update-window 04:00-06:00        # exit B

SF Edge's timers also wait up to 20 minutes at random (the stack's 10), so the nodes do not all ask their controller and the
remote at once.

**One exit at a time: the update turn.** Before an exit installs a release, it asks its controller for the turn to install it
(`storageforge-edge-exit release --controller --lease X.Y.Z`). The answer is part of the same signed release statement as the
controller's release (the pinned controller key, this exit, this question, at most two minutes old), so no node can make a turn
up, and an answer cannot be used twice. The controller gives one exit at a time the turn for a release:

- **Granted.** The exit installs. It renews the turn just before its restart, and once the release stayed ready for the whole
  settling it tells the controller the release is healthy (`--healthy`). Then the next exit may take the turn. The turn is the
  release without its channel's suffix (`0.6.17`), and a newer release starts with no holder.
- **Wait.** Another exit holds the turn. The updater asks again every minute (`STORAGEFORGE_UPDATE_LEASE_POLL`, seconds) while
  its window is open, for at most 90 minutes (`STORAGEFORGE_UPDATE_LEASE_WAIT`), then installs nothing until its next run.
- **Halted.** An exit installed the release, it did not become ready, and the exit went back. That exit reports it (`--failed`
  with the reason), the rollout of that release stops there, and the other exits stay on the release they run. The controller
  opens the `update-halted` alert (critical), which names the exit and the reason. Ship a fixed release (a newer release has no
  halt), or once the cause is fixed elsewhere, resume it: `storageforge-edge updates resume X.Y.Z`.
- **The turn runs out.** A turn lasts 60 minutes, renewed just before the restart. An exit whose host died mid-update says
  nothing, so its turn runs out and the next exit may take it. The `update-turn-expired` alert names that exit until it runs the
  release (or a newer one).

An exit whose build failed, or whose window closed or controller went back during the build, gives the turn back unused
(`--give-back`): nothing was restarted, so nothing is halted.

`storageforge-edge updates show` lists the turns and the halts, and `storageforge-edge updates set --turns N --minutes M` lets
N exits install at once (1 to 100) or changes how long a turn lasts (10 to 720 minutes). Set `--minutes` longer than the slowest
exit's build plus about ten minutes for the settling: a turn that runs out during the build is not renewed if another exit has
taken it, and the exit then installs nothing this run.

The turn comes on top of the window and the place in it. A single exit always gets it at once. A site and the controller take no
turn. An exit whose controller is older than turns (it refuses the question), or whose own running release is (its command has
no `--lease`), goes by its window and its place in it, as before. An updater older than turns never asks, and the controller
answers it as it always did.

**A release taken back is not tried again.** When a release was started and did not become ready (or could not be started), the
updater takes it back and writes its tag, the time and why to `.git/storageforge-update.failed` in the clone, and to the system
log (`journalctl -t storageforge-update`). It does not install that same release again every hour of every window. It installs the
next newer release when one comes, and `storageforge-update check` shows what failed. To have it tried again, remove the file.
A release that could not be built is not written there: nothing was restarted, and the cause (a download) is often gone by the
next run.

**Ready, not only running.** After the restart the updater waits for the new release to be ready, then for it to stay ready
for `STORAGEFORGE_UPDATE_SETTLE` seconds (three minutes for an exit or a site, one for the controller). If it isn't, the
release before comes back. The controller must pass its health check. An exit is asked with `storageforge-edge-exit ready`: its loop has run under the new release, it took the set
in use and the newest bundle, nginx answers on port 80, ModSecurity blocks a test request, CrowdSec's bouncer works, and when
the exit is a nameserver (`--exit-nameserver`) NSD answers with authority on port 5300 for a domain it serves. For ModSecurity,
the exit writes a server of its own into every set it renders (`http/_ready.conf`, on 127.0.0.1:9475 only): a request with the
header `X-SFE-Ready: waf` is refused by its one ModSecurity rule with 403, which nginx without ModSecurity, or with its engine off,
does not give. For CrowdSec, the bouncer's key must be there, the firewall must have the `crowdsec_v4` and `crowdsec_v6` sets, and
CrowdSec must have answered the bouncer since the exit started, within the last minute. CrowdSec installs its collections when it
starts, so a new release can take a minute or two to be ready; the updater waits up to five (`STORAGEFORGE_UPDATE_WAIT`). A site is asked with `storageforge-edge-site ready`: its loop took the bundle,
the controller answered its last pull, and an exit has shaken hands on its edge network interface in the last five minutes.
A loop that hangs is not ready: its last round may be at most two and a half pull intervals old (150 seconds at the default
`STORAGEFORGE_EDGE_PULL_EVERY` of 60), `ready` says when that round was, and the updater settles for longer than that, whatever
`STORAGEFORGE_UPDATE_SETTLE` says, and wants a newer round meanwhile. So a loop that finishes one round under the new release
and then hangs goes stale before the settling ends, and the release before comes back.

**A node that is down cannot update itself.** The updater asks the running exit or site which release its controller runs
(`docker compose exec`). When the node's container is not running, it cannot ask, and installs nothing: not even the release that
would fix it. That is on purpose: without the node there is no signed answer from the controller, and nothing newer than this
release is taken without one. Bring the node back with the release it has, or install the newer one by hand (`sh install.sh
--exit` again, or the site connector's `install.sh`), and the timer goes on from there.

**Behind.** Every node says its release in its status. The controller's Monitoring tab shows it beside each exit and site, and
the `node-behind` alert opens for one that runs an older release than the controller.

To stop it: `systemctl disable --now storageforge-exit-update.timer` (or `-edge-`, `-site-`).

## What is not done yet

Every part is built: remote devices are on [their page](edge-devices.md), and the deploy wizard (which can make the guest with `pct`
or `qm`), the main controller's Edge view and the exposure ratings are on [SF Edge](edge.md). The exit has been built and run in containers on one machine with a controller, a site connector, a target and
clients on a throwaway Docker network (including a sign-in through its portal), and with Pebble (Let's Encrypt's test authority) for
certificates; nothing has run across the internet. Its enrolment over the edge network, called by a controller behind a router container
that lets nothing start from the exit's side, has run in Docker the same way. Several exits (two exits and a site, a resource on
both, the hidden primary following their health, a device on one exit reaching a resource the other serves) have run in Docker on
one machine (`test_edge_exit_smoke.SeveralExits`); never two exits on the internet.
