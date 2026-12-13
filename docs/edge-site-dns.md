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
  `fallback_plain` does it go to the connector's own resolver in the clear; with neither, the plan is refused.
- Remote devices keep their exit's resolver. The site never answers the storage network's names.

## Who it answers

The LAN ranges set (`lan_ranges`: private ranges only, RFC 1918 or ULA). A range that meets the edge network, the remote devices'
client network, or a Docker network of the connector (Docker's default bridge, and those the connector reports) is refused: a
source Docker proxied would fall inside it, and the resolver would be open. The connector checks the same against its own networks
before it takes a set.

Outside the LAN, only with `any_with_token`, only from the sources listed (`token_sources`: networks of at most a /8, or /16 for
IPv6, never every address), only over DoT and DoH, and only with a token of the site's: 160 random bits, made with the plan
`dns-site-client`, shown once, kept as SHA-256, compared in constant time against every hash. The token is in the DoH path
(`/dns-query/<token>`) or the first label of the DoT name (`<token>.<site>.dns.<zone>`). Plain DNS on 53 is the LAN's only.

The connector's firewall lets the LAN ranges in on the LAN side only (never from the edge interface), 50 questions a second per
source with the rest dropped and counted (`dns_limited`), and lets DoT out to the upstreams only.

## Turning it on

1. On the edge controller, the Sites page's "Encrypted DNS for a site's LAN", or a plan from the command line:

        storageforge-edge plan new dns-site-set --set site=home --set on=true --set listen=192.168.1.2 \
            --set lan_ranges=192.168.1.0/24 --set upstream=9.9.9.9#dns.quad9.net --apply

   `listen` is the LAN address of the connector's machine; `doh_port` is 8853 by default (so a reverse proxy on that machine keeps
   443). Settings permission; re-confirmed and audited like every plan.
2. On the connector's machine, start it with the override file as well:

        STORAGEFORGE_EDGE_SITE_DNS_BIND=192.168.1.2 docker compose -f compose.yml -f compose.dns.yml up -d

   It publishes 53 (udp, tcp), 853 and the DoH port on that address only. From StorageForge, the `edge-site` step's `dns_bind` and
   `doh_port` write the same into its compose file; its check refuses an address that is not a private one, and says when another
   listener holds one of the ports there (systemd-resolved's stub on 127.0.0.53 is not on the address). Without the override the
   connector publishes nothing.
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

Otherwise, and until that certificate comes, the connector's own authority signs it: ECDSA P-384, name-constrained to
`<site>.dns.<zone>` with every IP address excluded, checked and pinned by the controller as an exit's is (`ca_reset` on
`dns-site-set` takes a new one). LAN devices install it. The certificate names the site's name only, never an address; clients find
the address by the name.

TLS 1.2 and 1.3; the connector offers SecP384r1MLKEM1024 first, then the other hybrid groups, then classical ones for clients
without a hybrid group (a recorded exception in the crypto inventory, `site-dns-tls`).

## Without the controller

The connector keeps the last set and answers from it with the controller away. After `valid_days` (7 by default) without hearing
from the controller, its status and its log say stale; it still answers. It never returns SERVFAIL for being stale.

## Logs

Counts per day (questions, NXDOMAIN, refused, failed), shipped as kind `dns` with the connector's other logs and kept as the site's.
Names asked are kept only with `log_names` on, and deleted when it is turned off. Kept 1 to 14 days. Never a token or a source
address.

## An HA pair

Two connectors on one LAN, two sites each naming the other as `pair`, answer the same names: each also answers the resources whose
target is on the other. DHCP hands out both addresses. A pair is supported, not required.

## Tested, and not

`test_edge_sitedns` (light, with the nft check and the compose files in the medium block) covers the plans and their refusals, the
split horizon, who is answered, the firewall, the listeners on loopback, the authority's constraint, the certificate from an exit with
a stand-in acme.sh, stale, and white-label. `test_edge_site_dns_image` (heavy) runs the connector's image with a router container
standing in for Docker's published ports: kdig over 53, kdig +tls and openssl with SecP384r1MLKEM1024 only, curl `--doh-url` on 8853,
an outside client dropped by nftables and answered with a token once opted in, stale and still answering, no listener but on the
bind address, and the counts shipped as `dns`. Not tested: acme.sh `--sign-csr` against a real or Pebble authority, a real phone or
laptop, the HA pair on hardware.
