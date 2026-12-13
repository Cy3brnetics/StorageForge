# SF Edge: encrypted DNS for a site's LAN

On the `proxy` branch. Built, tested in unit tests and in the site connector's image in Docker on one machine; not lab-tested.

A site connector can answer its own LAN's DNS: plain DNS on 53, DNS over TLS on 853 and DNS over HTTPS on 8853, on the LAN address
of the machine it runs on. It is the same resolver and the same DoT and DoH listeners an exit gives remote devices
([remote devices](edge-devices.md#encrypted-dns)), run inside the connector, which terminates TLS itself. It is off until a plan turns
it on, per site; a site without it publishes nothing, as before. Design: section 1 of
[the ring and relay lockdown](superpowers/specs/2026-12-12-ring-relay-lockdown-design.md).

## What it answers

- `<resource>.edge.internal`, and the internal domains' records of resources with a target on this site (or its pair), answer with
  that target's LAN address: the LAN reaches its own services directly, not out through an exit and back. Another site's private
  resource is NXDOMAIN here. A person's own records in an internal domain are answered as they are.
- `<site>.dns.<zone>` answers with the address it is published on.
- Every other name goes to the upstreams set, over DNS over TLS (`address#name`, as `9.9.9.9#dns.quad9.net`). Only with
  `fallback_plain` does it go to the connector's own resolver in the clear: every other name when no upstream is set, and with
  upstreams, a question none of them answered. With neither, the plan is refused.
- Remote devices keep their exit's resolver. The site never answers the storage network's names.

## Who it answers

The LAN ranges set (`lan_ranges`: private IPv4 ranges only, RFC 1918). IPv4 only, for `listen`, the ranges and the token sources
alike: the connector's network and listeners are IPv4, so a question over IPv6 would reach it from Docker's own address and never
be answered; the plan, the connector and the `edge-site` step refuse IPv6 until that changes. A range that meets the edge network,
the remote devices' client network, or a Docker network of the connector (Docker's default bridge, and those the connector
reports) is refused: a source Docker proxied would fall inside it, and the resolver would be open. The connector checks the same
against its own networks before it takes a set.

Outside the LAN, only with `any_with_token`, only from the sources listed (`token_sources`: networks of at most a /8, never every
address), only over DoT and DoH, and only with a token of the site's: 160 random bits, made with the plan
`dns-site-client`, shown once, kept as SHA-256, compared in constant time against every hash. The token is in the DoH path
(`/dns-query/<token>`) or the first label of the DoT name (`<token>.<site>.dns.<zone>`). Plain DNS on 53 is the LAN's only.

The connector's firewall lets the LAN ranges in on the LAN side only (never from the edge interface), 50 a second per source with
the rest dropped and counted (`dns_limited`), and lets DoT out to the upstreams only. UDP is metered on every question, before the
rule that lets established flows through (a client asking from one port is an established flow after its first answer); TCP on each
new connection.

The listeners bound themselves too, so one LAN host cannot use up the container's threads (its pids limit is 160 with DNS on): at
most 16 plain DNS connections over TCP at once, each closed after 1000 questions or 120 seconds however slowly it sends, 32
questions passed upstream at once, and 24 connections each for DoT and DoH. Past those a connection is closed, or a question gets
SERVFAIL, as it comes; when no thread can be had at all, that one is dropped and the listener goes on.

## Turning it on

1. On the edge controller, the Sites page's "Encrypted DNS for a site's LAN", or a plan from the command line:

        storageforge-edge plan new dns-site-set --set site=home --set on=true --set listen=192.168.1.2 \
            --set lan_ranges=192.168.1.0/24 --set upstream=9.9.9.9#dns.quad9.net --apply

   `listen` is the LAN address of the connector's machine; `doh_port` is 8853 by default (so a reverse proxy on that machine keeps
   443). Settings permission; re-confirmed and audited like every plan.
2. On the connector's machine, start it with the override file as well:

        STORAGEFORGE_EDGE_SITE_DNS_BIND=192.168.1.2 docker compose -f compose.yml -f compose.dns.yml up -d

   It publishes 53 (udp, tcp), 853 and the DoH port on that address only. From StorageForge, the `edge-site` step's `dns_bind` and
   `doh_port` write the same into its compose file, and its confirmation says which ports it publishes; its check refuses an address
   that is not a private IPv4 one, and says when another listener held one of the ports there at the host's last reading
   (systemd-resolved's stub on 127.0.0.53 is not on the address; listeners on the address itself holding 853 and 53 are taken for
   the connector's own, so changing `doh_port` is not refused). The step keeps the compose file it replaces until the new one runs:
   when `docker compose up -d` fails or the connector does not stay running (a port taken since the reading), it puts the previous
   file back and starts it again, so a connector that ran keeps running. Without the override the connector publishes nothing.
3. Point DHCP's DNS servers at that address (and the pair's), with the LAN's own resolver last. `storageforge-edge site-dns setup
   SITE` prints what to set, the DoH URL and DoT name, and the lines for Apple (a profile), Android, Windows and Linux; none of them
   names the product.

`storageforge-edge site-dns show` lists each site's setting and the counts.

## The certificate

When the zone is a domain the exits can prove over DNS-01, the certificate is a real one: the connector makes its own key (ECDSA
P-384) and a request for `<site>.dns.<zone>` and `*.<site>.dns.<zone>`, and sends the request with its status. The controller checks
the request and hands it to one exit of the site (the first active exit, by name, the site is linked to). That exit's acme.sh has it
signed over DNS-01 (`--sign-csr`; the controller writes the TXT record, as for the exits' own names) and sends the chain back with its
status. The controller keeps the chain only when it is for the request's key and names, and the site gets it in its bundle. The
connector checks it again before serving it. The key never leaves the connector.

The connector's status is not trusted for more than that. The controller takes a new request (a new key) at most once a day, and the
exit has a site's request signed at most once a day too, so a connector that keeps changing its key spends neither the republishing
nor the ACME authority's limits. The exit sends a chain back only until the controller holds it (certs.json says which it holds), and
at most 32 KiB of them in one status, so an exit signing for many sites does not outgrow its status. The requests go to the exit in
certs.json's `site_csrs`, never with its own `domains`: an exit from before this would take a site's name for one of its own.

Otherwise, and until that certificate comes, the connector's own authority signs it: ECDSA P-384, name-constrained to
`<site>.dns.<zone>` with every IP address excluded, checked and pinned by the controller as an exit's is (`ca_reset` on
`dns-site-set` takes a new one). LAN devices install it. The certificate names the site's name only, never an address; clients find
the address by the name.

TLS 1.2 and 1.3; the connector prefers SecP384r1MLKEM1024, then the other hybrid groups, then classical ones for clients without a
hybrid group (a recorded exception in the crypto inventory, `site-dns-tls`). A client offering X25519MLKEM768 first and
SecP384r1MLKEM1024 after it is moved to ML-KEM-1024. The image's Python (3.14) cannot set the groups on a TLS context, so the image
sets them for the connector's process in `docker/edge-site/openssl.cnf` (`OPENSSL_CONF`), the same list as `exitdoh.DIRECT_GROUPS`.

## Without the controller

The connector keeps the last set and answers from it with the controller away. After `valid_days` (7 by default) without hearing
from the controller, its status and its log say stale; it still answers. It never returns SERVFAIL for being stale. When the
controller last answered is kept in the state volume, so a restart counts from then, not from when the set last changed.

## Logs

Counts per day (questions, NXDOMAIN, refused, failed), plain DNS on 53 as well as DoT and DoH (a LAN asker is `lan`, a token's
client its label), shipped as kind `dns` with the connector's other logs and kept as the site's. They stay out of the remote
devices' views (Monitoring, `/api/dns-names`, `dns-client names`); `/api/dns-names?kind=site` and `site-dns show` have them.
Names asked are kept only with `log_names` on, and deleted when it is turned off. Kept 1 to 14 days. Never a token or a source
address.

## An HA pair

Two connectors on one LAN, two sites each naming the other as `pair`, answer the same names: each also answers the resources whose
target is on the other. DHCP hands out both addresses, so plain DNS fails over. Encrypted DNS does not: each connector has its own
name, certificate and tokens, so a device sent to the other's address with this one's name would fail the TLS check. The setup of
each names that connector only (its profile lists its own address), and says so; set a device up from one or the other. A pair is
supported, not required.

## Tested, and not

`test_edge_sitedns` (light, with the nft check and the compose files in the medium block) covers the plans and their refusals, the
split horizon, who is answered, the firewall, the listeners on loopback, the authority's constraint, the certificate from an exit with
a stand-in acme.sh and its limits, stale across a restart, the listeners' bounds, plain DNS counted, ML-KEM-1024 agreed under the
image's openssl.cnf, the step putting its previous compose file back, and white-label. `test_edge_site_dns_image` (heavy) runs the
connector's image with a router container standing in for Docker's published ports: kdig over 53, kdig +tls, openssl offering
X25519MLKEM768 first and getting SecP384r1MLKEM1024, curl `--doh-url` on 8853, an outside client dropped by nftables and answered
with a token once opted in, stale and still answering, no listener but on the container's own address as `site.run` finds it, and
the counts shipped as `dns`. Not tested: acme.sh `--sign-csr` against a real or Pebble authority, a real phone or
laptop, the HA pair on hardware.
