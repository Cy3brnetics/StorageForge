# SF Edge: domains, DNS records and DNS-01 certificates

On the `proxy` branch. **Built, not lab-tested**: everything below has run on one machine, against a real PowerDNS and NSD in
containers and against stand-ins of the providers' APIs, never against a registrar, a real provider or Let's Encrypt. See
[what is tested and how](#what-is-tested-and-how).

The edge controller keeps every record of every domain you give it, as plain records you can read, edit, import and export, wherever
the domain's DNS lives. Pangolin can take over a domain's DNS when you point it at its nameservers, and you lose the plain records
when you do. Here you keep them: the exits can be the domain's nameservers, or the records can live at a DNS provider, and either
way the Domains page shows and edits every record.

- [Domains](#domains): external and internal
- [Where a domain's DNS lives](#where-a-domains-dns-lives): the exits, a provider, or by hand
- [At the registrar](#at-the-registrar): nameservers, glue and DS records
- [The records](#the-records): the zone editor, managed records, drift, import and export
- [Certificates](#certificates): HTTP-01 and DNS-01, wildcards, internal names
- [Internal names on the LAN](#internal-names-on-the-lan)
- [Proxmox VE and ACME clients](#proxmox-ve-and-acme-clients): the PowerDNS-compatible API and scoped keys
- [Post-quantum](#post-quantum), [What is tested and how](#what-is-tested-and-how)

Every change is a plan, as everywhere on the edge controller: made, reviewed as a diff (a removal is shown as one), applied once you
confirm it is you with your second factor, and audited. The one exception is a scoped API key's change (below), which applies at
once and is still audited and labelled with the key's name.

## Domains

**External**: on the internet. A resource picks its domain by its name: `files.example.org` belongs to `example.org` when that is a
domain here, and the controller writes the resource's record there (an `A` or `AAAA` to its exit's public address).

**Internal**: private networks only, answered to remote devices by their exit and on the LAN by the controller (or the LAN's own DNS
server, below), never on the internet. A private resource can take a name in one (Resources: *Internal domain*) beside its
`<name>.edge.internal`, which keeps working as before. `edge.internal` itself is not a domain you add: it stays the devices' own
name space.

The Domains page lists each domain with its kind, where its DNS lives, its nameservers, its certificates, the resources on it, and
whether the last write succeeded.

## Where a domain's DNS lives

### The exits are its nameservers

The controller runs a **hidden primary**: PowerDNS Authoritative 5.0 (the pinned upstream image), in its link's network namespace,
never published to the internet. The exits you pick are the domain's public nameservers, `ns1.<domain>`, `ns2.<domain>` and so on,
named after your domain, never after this product. Each exit runs NSD as a secondary: it transfers the zone from the hidden primary
over the edge network, signed with its own TSIG key, when the primary sends it a NOTIFY (signed with that key too: an unsigned one is refused) and at
the SOA's refresh. It keeps the zones on its run tmpfs, so a restarted exit transfers them again before it answers. A change you
apply reaches the exits in seconds.

- Each exit that is a nameserver publishes port 53 (udp and tcp), to its NSD on 5300 inside the container. On an exit behind a
  Proxmox VE host, the host forwards 53 to the guest too (the `edge-dnat` step's *The exit is a nameserver*); 22, 8006, 8470 and 8471
  are never forwarded. An exit installed with `install.sh --exit` needs `--exit-nameserver` (answers key `exit_nameserver=yes`) for
  this: it publishes 53 on the exit and, on a Proxmox VE host, forwards it in the host's tables and lets it through the private
  bridge and the Proxmox VE firewall when that is on ([With install.sh](edge-exit.md#with-installsh)). A re-run keeps it.
- The primary answers transfers only with an exit's TSIG key, and sends NOTIFY only to the exits' edge network addresses (and an
  external secondary, below). Its API listens on `127.0.0.1` only, behind the link's TLS for the controller.
- **Two nameservers.** Registries ask for at least two names. With one exit, that exit is both `ns1.<domain>` and `ns2.<domain>`
  (two names, two glue records, one address), and the plan warns that this is one server: while it is down, nothing answers for
  the domain. Some registries refuse two nameservers at one address. A second exit added later takes `ns2.<domain>`: change the
  glue of `ns2` at the registrar to its address then. Going back to one exit keeps `ns2.<domain>`, on the exit left, so the names
  at the registrar stay. A plan that changes a domain's exits lists what to change at the registrar: each name that moves to
  another exit with its new address, each new name, each name gone. An **external secondary** is a further nameserver elsewhere that transfers the zone from the exits (its
  name and address on the domain; it may transfer from each exit without a key, from its own address only, and each exit
  notifies it).
- **The SOA** of each zone on the hidden primary names `ns1.<domain>` as its primary and `hostmaster.<domain>` as its mailbox,
  with a serial of the date (`YYYYMMDDnn`) that goes up with each change, so the exits transfer the zone again. The controller
  writes it when it makes the zone, and the primary's own configuration gives the same (`default-soa-content`). A zone made
  before that, with PowerDNS's default primary name `a.misconfigured.dns.server.invalid`, is put right at the next write of the
  domain (any applied change, or the controller's settle every 15 minutes), its serial raised and the exits notified.
- **DNSSEC** is optional per domain, signed by the hidden primary with the [algorithm the domain chose](#the-dnssec-algorithm)
  (ECDSA P-256, algorithm 13, unless you choose another). The page shows the DS records to give the registrar. The primary makes new signatures each Thursday (00:00 UTC), good for three weeks from the Thursday before, and the
  serial it serves goes up with them (PowerDNS's `SOA-EDIT` `INCEPTION-INCREMENT`), so the exits transfer the zone again within
  three hours, the SOA's refresh, while the old signatures still have a week left. The controller sets this on each zone the exits
  serve, also on one made before it did. Every 15 minutes it asks each exit, at its public address (TCP port 53, so the controller's
  host has to be let out to it), until when its signatures are good: less than 5 days raises the critical alert `dns-signatures`. An
  exit that does not answer raises none here. DNSSEC is classical, a recorded exception in the crypto inventory: there is no
  post-quantum algorithm a resolver validates.

#### The DNSSEC algorithm

Chosen per domain when DNSSEC is turned on (`dnssec_algorithm` in a `domain-add` or `domain-change` plan, or the list on the form):

| Number | Algorithm | When |
| :--- | :--- | :--- |
| 13 | ECDSA P-256 | the default: every resolver that checks DNSSEC has to know it |
| 14 | ECDSA P-384 | a larger curve; signatures are half as long again |
| 15 | Ed25519 | small and fast; some older resolvers do not know it and treat the domain as unsigned |

Ask first whether your registrar takes DS records of 14 or 15: not all do. RSA and the SHA-1 algorithms are not offered. A domain
signed before there was a choice stays on 13, with the key and the DS it has.

**The algorithm stays while the domain is signed.** A plan that changes it is refused: with the old DS still at the registrar and
only a new key in the zone, every resolver that checks DNSSEC would refuse the domain. The rollover that keeps a domain signed
throughout (both keys signing, the DS swapped, then the old key removed: RFC 6781, section 4.1.4) is not built. Until it is, change
the algorithm by way of an unsigned domain. It stays reachable, but its answers are not protected by DNSSEC in between:

1. At the registrar, take the domain's DS records away.
2. Wait until the parent zone no longer gives them (`dig DS example.org`) and their TTL has passed since then (often a day).
3. On the Domains page, **Change…** the domain and turn DNSSEC off. Wait until each exit serves it unsigned
   (`dig DNSKEY example.org @<the exit's address>` gives no answer): three hours at most.
4. **Change…** it again, turn DNSSEC on and give the new algorithm. Wait until each exit gives the new DNSKEY, then for the longest
   TTL in the zone, so no resolver still holds an unsigned answer.
5. Give the registrar the new DS records the page shows.

Doing step 3 before step 2 is over makes the domain unreachable for everyone whose resolver checks DNSSEC.

### At a DNS provider

The controller writes the records through the provider's API. The token is typed once, sealed on the controller (X25519 +
ML-KEM-1024) and never shown again: not in the plan, the audit log, the logs or the page.

| Provider | What it needs | Tested against |
| :--- | :--- | :--- |
| deSEC | a token | a stand-in of its API |
| Hetzner DNS | an API token | a stand-in of its API |
| Cloudflare | an API token with Zone:DNS:Edit for the zone | a stand-in of its API |
| OVH | endpoint (`ovh-eu`, `ovh-ca`, `ovh-us`), application key; application secret and consumer key | a stand-in of its API |
| Gandi LiveDNS | a personal access token | a stand-in of its API |
| RFC 2136 (BIND, Knot, PowerDNS with dnsupdate) | server, port, TSIG key name and algorithm (`hmac-sha256`, `-384`, `-512`); the TSIG secret | a real PowerDNS in a container |
| PowerDNS (its HTTP API) | URL, server id (`localhost`), optionally a CA file; the API key | a real PowerDNS in a container |

A provider's minimum TTL is respected (deSEC's 3600: a record asked for with less is written with 3600). A provider that cannot hold
the apex `NS` (most) keeps its own; `ALIAS` records are written only where the provider has them.

A domain at a provider is added on the edge controller's page, never through StorageForge's wizard: its token would otherwise pass
through a plan there.

### By hand

The controller keeps the records and exports them as a zone file; you load it where the domain's DNS lives. Nothing is written
anywhere.

## At the registrar

For a domain the exits serve, set at the registrar:

| What | Value |
| :--- | :--- |
| Nameservers | `ns1.<domain>`, `ns2.<domain>`, ... (and the external secondary's own name, if there is one) |
| Glue | `ns1.<domain>` = the first exit's public address, `ns2.<domain>` = the second's, ...; with one exit, `ns1` and `ns2` both = its address |
| DS (with DNSSEC on) | the lines the Domains page shows for the domain, after the first write |

The Domains page shows all three for each domain (*Records...*, at the top). The glue records are also in the zone itself, labelled
as the controller's.

## The records

**The zone editor** (*Records...* on a domain): every record, of the types `A`, `AAAA`, `CNAME`, `ALIAS`, `MX`, `TXT`, `CAA`,
`SRV`, `NS`, `PTR`, `SSHFP`, `TLSA`, `HTTPS` and `SVCB` (the SOA is the host's; `DS` and the DNSSEC records are the signer's).
Changes go into a draft, and the draft is planned whole: one diff, one confirmation. Each set is checked before it is planned, and
the zone as a whole too: a value of the wrong form, a name outside the zone, a `CNAME` at the apex or beside other records, an
`ALIAS` beside addresses, an `MX`, `NS` or `SRV` that names an address or a `CNAME` are refused; an `MX` or `SRV` naming a host of
the zone that has no address, and a `CAA` that leaves out Let's Encrypt for a name that gets its certificate from it, are warnings
in the plan.

**Managed records** are the ones the controller makes: a resource's record (`resource:<name>`), the nameservers and their glue
(`ns`, `glue:<exit>`), an exit's sign-in portal (`portal:<exit>`, [The sign-in](edge-exit.md#the-sign-in)), the remote devices'
published DNS name (`device-dns:<exit>`), a DNS-01 proof (`acme:<exit>`) or a key's change (`key:<name>`). Each is labelled with what made it. **Pin** one
and the controller stops changing it; **override** one (edit it) and it becomes yours, and the controller leaves it. Yours always
win over the controller's. The nameservers and glue of a domain the exits serve are changed with the domain only.

**Drift.** The controller remembers what it last wrote. When the records where the DNS lives differ from that (someone changed them
at the provider), the domain shows them as changed there, an alert says so, and nothing is overwritten: you choose to **overwrite**
(write what is kept here) or **adopt** (keep what is there), each a plan. Records there that were never the controller's are shown
the same way. The check runs after every change and every 15 minutes.

**Import**: from a zone file (pasted or a file), a zone transfer (AXFR) from a server you name (with a TSIG key if it asks), or, for
a domain at a provider, the provider as it has the records now. **Replace** removes your records that are not in the import (the
plan shows each). For a domain the exits serve, the imported apex `NS` are not taken.

**Export**: the zone file, with an SOA, every record, and the managed ones commented with their label.

## Records that follow the exits

A resource on several exits ([SF Edge: the exit](edge-exit.md#several-exits)) has its `A` and `AAAA` records (`resource:<name>`) made
from its exits' health, wherever the domain's DNS lives: on the exits as nameservers (the hidden primary) or at a provider.

- **What they hold**: the public address of every healthy **active** exit, by its family (`A` for IPv4, `AAAA` for IPv6). With no
  active exit healthy, every healthy **standby**. A drained exit never.
- **Never empty**: when no exit of the resource is healthy (or every one is drained), the records keep the last set they had, and a
  critical alert says so (*Every exit of … is down*). A resource with no address at all is worse than one with a dead one.
- **At once, without a plan**: a change of health moves the records as soon as the hysteresis has held (down after 60 seconds, up
  again after 180), and the domain is written within seconds. This is the one change to records that does not go through plan review,
  as a scoped API key's does not: it is a reaction to health, not a decision. Each one is in the audit log (`dns-failover`, by
  `system`, with the exits before and after, the ones down and why, and the words *without a plan*) and raises an alert, sent as
  every alert is (*The records of … follow its healthy exits*, and *Exit … is unhealthy*). A plan that changes a resource's exits
  changes its records within that plan (`dns-exits` in the audit log, with the plan's number).
- **TTL**: 60 seconds by default (*How the records follow the exits*, on the Exits tab: 60 to 3600), so resolvers move on within a
  minute of the change. A host's own least is respected: the Domains tab shows what each domain takes.

  | Where the DNS lives | Least TTL it takes |
  | :--- | :--- |
  | the exits (the hidden primary), PowerDNS, RFC 2136, Hetzner, Cloudflare, OVH | 60 s |
  | Gandi LiveDNS | 300 s |
  | deSEC | 3600 s (its own floor: failover through deSEC takes up to an hour to reach resolvers) |

- **Pinning**: *pin its DNS records* in a resource's Exits editor leaves its records exactly as they are, whatever the exits'
  health or a plan does, until it is unpinned. An alert says so when a pinned record holds a down exit. A single record can still be
  pinned or overridden in the zone editor, as before, and yours always win.

## Certificates

**HTTP-01** stays what it was: each resource's certificate, on its exit.

**DNS-01** for what HTTP-01 cannot do:

- **A wildcard**, `*.<domain>` with the domain itself, when the domain says so (*A wildcard certificate*). The resources under it
  use it, and no longer get one each.
- **Internal names**: a private resource's name in an internal domain gets a real certificate when an external domain here is
  above the internal one (`home.example.org` under `example.org`); without one it is self-signed.
- **The remote devices' encrypted DNS**, `dns.<zone>` and `*.dns.<zone>` (the wildcard carries each device's DoT token as a
  label), the same way, when its zone is an external domain here or an internal one under one. Otherwise the exit makes an
  authority of its own, name-constrained to `dns.<zone>`, and the devices' profile carries it (Android does not take it: see
  [encrypted DNS](edge-devices.md#encrypted-dns)).

The exit's acme.sh proves the name with a hook of its own: it asks the controller, over the edge network with a signed request, to
put the `_acme-challenge` TXT in place and to take it away. The controller takes only those names, for that exit's own DNS-01
certificates, labelled `acme:<exit>`, with TTL 60, and writes them where the domain's DNS lives (the hidden primary, or the
provider). Renewal is acme.sh's, 30 days ahead. A failed issue or renewal raises an alert (`cert-failed`) with acme.sh's reason.

## Internal names on the LAN

Remote devices ask their exit, which answers the internal domains from the records the controller sends it: in the tunnel on
port 53, and, when an admin turns it on, over HTTPS and TLS ([encrypted DNS](edge-devices.md#encrypted-dns)) with the same answers.

On the LAN there are two ways:

- **The controller answers**: the hidden primary holds the internal domains too, and the link publishes port 53 on the address you
  set (`STORAGEFORGE_EDGE_DNS_BIND`, `127.0.0.1` unless you give a private address of the host; the edge-controller step's *Where the LAN
  asks it for internal names*). It is never published on a public address. Point your LAN's DNS server's conditional forwarder for
  the internal domain at it.
- **Pushed to the LAN's own DNS server**: the controller writes the internal domain's records into Technitium DNS Server (its API
  token; `A`, `AAAA`, `CNAME`, `TXT` in a primary zone of the domain), Pi-hole 6 (its app password; `A`, `AAAA` as local DNS records,
  `CNAME`), AdGuard Home (user and password; `A`, `AAAA`, `CNAME` as DNS rewrites) or OPNsense's Unbound (API key and secret; `A`
  and `AAAA` as host overrides with the description *internal domain*, then reconfigure). The secret is sealed like a provider's
  token. Every name inside the internal domain on that server is taken as the controller's: one it does not have is removed there.
  Names outside the domain are left alone.

## Proxmox VE and ACME clients

The edge controller answers the **PowerDNS API** for the domains it keeps, on its own page's address (private: its LAN address or
`127.0.0.1`), on the edge network, and from remote devices of its staff when its page is on for them. It refuses any other address,
even through a forward. A key reaches only what it is given: zones, name patterns and record types. Its changes apply at once,
without a plan, are audited, and are labelled with the key's name. Keys are added (shown once) and revoked on the Domains page; only
a hash is kept.

What it answers: `GET /api/v1/servers`, `/servers/localhost`, `/servers/localhost/zones` (and `?zone=`),
`/servers/localhost/zones/<zone>` (with `?rrsets=false`), `PATCH` of a zone's rrsets (`REPLACE`, `DELETE`), and `PUT .../notify`
and `.../rectify`. A request with one rrset outside the key's scope is refused whole (403); the nameservers and glue of a domain
the exits serve, and records the controller manages, are refused too (409).

The page's certificate is self-signed unless you gave it yours: Proxmox needs to trust it. Either give the edge controller a
certificate from your own authority that Proxmox trusts, or copy its certificate (`tls show` on its command line prints it) to
`/usr/local/share/ca-certificates/edge.crt` on every Proxmox VE node and run `update-ca-certificates`.

### Proxmox VE's SDN DNS

A key with the forward zone (names `*`, or the pattern your VMs' names follow, types `A` and `AAAA`) and, for reverse DNS, the
`in-addr.arpa` zone you add here as an external domain kept by hand (names `*`, type `PTR`).

*Datacenter → SDN → Options → DNS → Add → PowerDNS*:

| Field | Value |
| :--- | :--- |
| ID | `edge` |
| URL | `https://<the edge controller's address>:8470/api/v1/servers/localhost` |
| API Key | the key, as shown once |
| TTL | `300` (or empty) |
| Reverse Maskv6 | `64` |
| Fingerprint | the page certificate's SHA-256 (`tls show`), if Proxmox does not trust it by its authority |

Then on the zone (*SDN → Zones → Edit → Advanced*): **DNS Server** `edge`, **Reverse DNS Server** `edge`, **DNS Zone** the forward
domain (`vm.example.org`).

### Proxmox VE's ACME (and any acme.sh)

A key with the zone, names `_acme-challenge.*` and `_acme-challenge`, type `TXT`.

*Datacenter → ACME → Challenge Plugins → Add*: **Plugin ID** `edge`, **DNS API** *PowerDNS (pdns)*, **API Data**:

```
PDNS_Url=https://<the edge controller's address>:8470
PDNS_ServerId=localhost
PDNS_Token=<the key>
PDNS_Ttl=60
```

The same four variables work for acme.sh's `dns_pdns` anywhere else.

## Post-quantum

Hybrid where a standard allows it, a recorded exception in the crypto inventory where it does not:

| Row | What | Status |
| :--- | :--- | :--- |
| `dns-dnssec` | DNSSEC signatures, ECDSA P-256, or P-384 or Ed25519 where a domain chose it | classical exception, when a domain has it on |
| `dns-tsig` | zone transfers and NOTIFY between the hidden primary and the exits: TSIG HMAC-SHA256, inside WireGuard with a preshared key; each exit's key sealed to it with X25519 + ML-KEM-1024 | exception (DNS has nothing else; HMAC itself is symmetric) |
| `dns-provider-tls` | the providers' APIs: TLS with X25519MLKEM768 offered first; the provider chooses. OVH's request signature is SHA-1 of its own scheme | classical exception, when a provider is in use |
| `dns-primary-api` | the controller to the hidden primary's API: the link's TLS 1.3, hybrid groups first, the certificate pinned | hybrid |
| `dns-keys` | the PowerDNS-compatible API's keys: random 256-bit, kept as SHA-256, over the page's TLS | post-quantum |
| `device-dns-tls` | the devices' DNS over HTTPS and over TLS: hybrid groups first, then X25519, P-384, P-256 for resolvers without one | classical exception, for those resolvers |
| `device-dns-tokens` | the devices' DNS tokens: random 160-bit, kept as SHA-256, compared in constant time; a DoT token is in the clear in the TLS hello | post-quantum |
| `device-dns-ca` | an exit's own authority for that name: ECDSA P-384, name-constrained | classical exception, when an exit uses it |
| `device-dns-upstream` | an exit to its DNS-over-TLS upstream: hybrid offered first, the upstream chooses | classical exception, when one is set |

Provider tokens, LAN servers' secrets and TSIG keys are sealed with the controller's `dns.seal` (X25519 + ML-KEM-1024) and never
appear in plans, logs or the page after they are typed. The edge controller's backup carries `dns.seal` and the hidden primary's
database.

## What is tested and how

| What | How |
| :--- | :--- |
| Records, validation, zone files, AXFR import | unit tests (`test_edge_dnsrecords.py`) |
| Plans, managed records, pins and overrides, drift, import and export, the hidden primary's zones, their SOA and its repair, its serial at each signing, the alert on signatures running out, one exit as `ns1` and `ns2`, TSIG and NOTIFY, the exits' files, DNS-01 proofs, the scoped API and its refusals, the LAN pushes, the wizard's domains | unit and route tests against stand-ins (`test_edge_dns.py`, `test_edge_dnsproviders.py`) |
| Each DNSSEC algorithm offered signing a domain, its answers validated from the DS shown; a domain unsigned and signed again with another | the pinned PowerDNS image in Docker, dnspython as the validator (`test_edge_dns_live.Signing`) |
| deSEC, Hetzner, Cloudflare, OVH, Gandi, Technitium, Pi-hole, AdGuard Home, OPNsense | **stand-ins of their APIs only**, written from their documentation: never the real services |
| PowerDNS as the hidden primary and an exit's NSD transferring with its TSIG key, following a NOTIFY, refusing a transfer without a key | the pinned PowerDNS image and the exit's image in Docker (`test_edge_dns_live.HiddenPrimary`) |
| acme.sh's own `dns_pdns` against the PowerDNS-compatible API, with Pebble validating the TXT at the hidden primary; a change outside a key's scope refused | the exit's image, the pinned PowerDNS and Pebble images in Docker (`test_edge_dns_live.AcmeDnsPdns`) |
| The Domains page and its zone editor | Chromium (`test_edge_domains_browser.py`) |
| Records that follow the exits: the set, the hysteresis, never empty, the TTL and each provider's least, pinning, the audit and the alerts | unit tests against stand-ins (`test_edge_multiexit.py`) |
| An exit stopped leaving the hidden primary's answer, and coming back | two exits, a site and the pinned PowerDNS image in Docker (`test_edge_exit_smoke.SeveralExits`) |
| The devices' encrypted DNS: nginx's and the stream's configuration, tokens, the refusals, the firewall's rules, the profile, the plans and logs | unit tests (`test_edge_devicedns.py`) |
| DoH and DoT through the exit's nginx to its listeners, with and without a token, from inside and outside the client range, the hybrid group | the exit's image in Docker (`test_edge_doh_image.EncryptedDns`) |
| The exit's DNS-01 hook through the controller, Proxmox VE's SDN plugin itself, a registrar, a real provider, Let's Encrypt, a real phone's encrypted DNS | **not run**: lab tier 30 has checks for the exit's DNS-01 hook, the exit as a nameserver from the internet, a scoped key (`edge-dns-*`) and the devices' encrypted DNS (`edge-device-dns`), and has not run |
