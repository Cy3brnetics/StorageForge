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

The exit publishes 80/tcp, 443/tcp and the edge network's WireGuard port, and nothing else; never the edge controller's API. It runs as root inside its container with
every capability dropped but `NET_ADMIN` (its WireGuard interface and its own nftables table, in its own network namespace),
`SETUID` and `SETGID` (nginx's workers run as `nobody`, Authelia as uid 10005) and `CHOWN` (their temporary folders); its root file
system is read-only.

## Install

1. On the edge controller, make a token for the exit with its public address (Tokens: an exit, or
   `storageforge-edge token new --kind exit --name exit1 --endpoint 203.0.113.7`; an exit on the controller's own machine or behind
   the same NAT also takes `--controller-endpoint` with the address the controller reaches it at). It is shown once.
2. On the exit's machine (Docker with the compose plugin, WireGuard and nf_tables in the kernel):

        install -m 0600 /dev/null ./edge-exit.token && $EDITOR ./edge-exit.token
        printf 'STORAGEFORGE_EDGE_CROWDSEC_KEY=%s\n' "$(openssl rand -hex 32)" >> .env && chmod 0600 .env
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

## Publishing a resource

On the edge controller (Resources): add the resource (its name, domain and protocol; a TCP or UDP one has a port of its own), give it
an exit and optionally a standby exit (`Exit…`), give it targets on its sites (Sites → Targets, with a weight, or as a backup that is
only used when the others are down), and write its access rules (`Rules…`). Each is a plan, reviewed as a diff and applied only after
a fresh second factor; each one that changes what an exit serves publishes a new signed bundle to it, which the exit checks with
`nft -c` and `nginx -t` before it takes it, keeping the old set when the check fails.

`https` as a resource's protocol means the target speaks HTTPS; visitors always reach the exit over HTTPS. The exit does not check a
target's certificate: the WireGuard tunnel, with its preshared key, is what carries trust there.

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
| the sign-in cannot tell | a rule that needs a sign-in and also matches on a country, network, day, hour, host or CrowdSec comes before a sign-in rule for other people: the sign-in cannot see those, so the exit leaves the resource out of its set |
| not under the portal | the resource's domain is not under the portal's cookie domain: its sign-in rules refuse (403) |
| fails closed | a deny by country or ASN: an address the GeoIP databases do not know is denied by it too |

**Rule lists** (the Rule lists tab) hold addresses, networks, ranges, `country:XX` and `asn:N`. A rule names one as `@name`; changing
a list changes every resource that names it, in one plan. A list a rule names cannot be removed.

**How they are enforced.** Each rule becomes nginx `geo` and `map` blocks, one flag per condition; one `map` picks the first rule
whose flags all match, with `default deny`. Countries and networks come from DB-IP Lite's free databases, which the exit fetches
itself each month (no account; `STORAGEFORGE_EDGE_EXIT_GEOIP=off` turns it off). In front of nginx, the exit's nftables table lets
443 (and each TCP or UDP resource's port) in only from the addresses some rule could allow, or from everyone when any rule allows
`any`, a country or a network; CrowdSec's bans are dropped before anything else.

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
   password field left out of its targets).
2. Add the people who sign in, on the controller (they are not the controller's admins):

        storageforge-edge login user add alice --group staff --email alice@example.net    # asks for the password
        storageforge-edge login user list | passwd alice | remove alice

   The users file is sealed (hybrid ML-KEM-1024) to each exit that has a portal, and sent with its next set; each change publishes.
3. Write the rules: `{"action": "require-group", "groups": ["staff"]}`, or an allow with `"users"` or `"groups"`. They become the
   portal's `access_control` with `default_policy: deny`, `two_factor` for each rule and a deny after each rule naming people.

Signing in takes a password and a second factor (TOTP or a security key), registered per exit on its portal. Registering asks for a
one-time code Authelia sends by mail; there is no mail server on the exit, so it is written to a file the operator reads:

    docker compose -f compose.yml exec exit storageforge-edge-exit login codes
    docker compose -f compose.yml exec exit storageforge-edge-exit login totp alice    # or make a TOTP secret for someone here

**Identity to targets.** `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email` from a visitor are always removed. A resource
can opt in (Resources: Identity, or `plan new resource-change --set name=files --set forward_identity=true`) to pass the signed-in person's to its targets;
otherwise they get none. The access log names the user.

The portal shows the display name and logo set under Settings, and no product name. Authelia's own small "Powered by Authelia" line
may still be shown.

## Certificates

The exit gets each of its domains' certificates from an ACME authority over HTTP-01 through its own port 80 (acme.sh), with a key
made on the exit, and renews them 30 days before the end; until then it serves a self-signed one. Before asking, it checks that the
domain resolves to its public address, and does not ask when it does not. Let's Encrypt is the default; the account email and
another directory are set under Settings (admins). The `edge-cert` step asks for one at once; `edge-route` asks the exit whether it
serves a resource. A standby exit gets the same domains and retries a failed certificate every six hours instead of every hour.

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

## What is not done yet

Every part is built: remote devices are on [their page](edge-devices.md), and the deploy wizard (which can make the guest with `pct`
or `qm`), the main controller's Edge view and the exposure ratings are on [SF Edge](edge.md). The exit has been built and run in containers on one machine with a controller, a site connector, a target and
clients on a throwaway Docker network (including a sign-in through its portal), and with Pebble (Let's Encrypt's test authority) for
certificates; nothing has run across the internet. Its enrolment over the edge network, called by a controller behind a router container
that lets nothing start from the exit's side, has run in Docker the same way.
