# SF Edge: remote devices

Phones, tablets and laptops that reach private services from anywhere, always on, with the WireGuard app they already have: an
always-on, zero-trust VPN with no app of its own. It is on the `proxy` branch (phase 6a of the
[design](superpowers/specs/2026-12-12-sf-edge-design.md#as-built-in-phase-6a)). **Built and tested in containers on one machine,
not lab-tested.**

## What a device gets

A device belongs to a person (their sign-in name) and to one exit, its home exit. It is known by its WireGuard key: that is its
identity (a machine identity, not a sign-in). It reaches what the access rules allow it, and nothing else:

```
phone ──WireGuard (sfc-*)──► exit: nginx (access rules, WAF) ──sfedge (WireGuard)──► site connector ──► the service
```

- **Services, never networks.** The tunnel ends at the exit's proxy. The exit's firewall lets a device reach only the exit's own
  client address (its DNS, its private HTTP servers, and the ports of private TCP and UDP resources). Whatever else a device sends,
  to the internet, a LAN or the edge network, is dropped, counted (`device_egress`) and logged (`edge-exit device egress:`), whatever
  the device's own configuration says.
- **A split tunnel.** The `.conf` sends only the exit's one client address into the tunnel. The rest of the device's traffic goes its
  usual way, so the tunnel can stay on all the time. There is no internet egress through the exit (that is post-1.0).
- **A preshared key on every device.** WireGuard's handshake is classical; the preshared key is what protects a recording against a
  quantum computer. It is made when the device is added, shown once in its `.conf`, and kept only sealed to its exit.

## Adding a device

Devices tab, **Add a device**: its name (`alex-phone`), the person, the exit, optionally groups (`family`), and then one of:

- **The device's public key (best).** In the WireGuard app, add an empty tunnel ("Create from scratch"): the app makes a key pair and
  shows the public key. Paste it here. The private key never leaves the device. Once the plan is applied, the page shows the lines
  to add to that tunnel (Address, DNS and the `[Peer]`); its `PrivateKey` line stays as the app made it.
- **Make it for me.** The controller makes the key pair and shows the whole `.conf` and its QR code once: scan it with the app. The
  private key is never stored, on the controller or anywhere else; it is in that one answer only. The crypto inventory records each
  such device as an exception (`device-key-made-here`).

Either way it is a plan (`device-add`): reviewed as a diff, applied with your second factor, audited (owner, exit, address, public
key, where the key was made; never a private or preshared key), and published at once, so the exit has the device a few seconds later.

From the host: `storageforge-edge plan new device-add --set name=alex-phone --set owner=alex --set exit=exit1 --set make=true --apply`
prints the `.conf` once.

## Private resources

A resource has an audience: **public** (the internet, as before), **private** (remote devices only, never on the internet) or
**both**. A private resource is called `<name>.edge.internal`; it has no public domain and no public certificate.

- **HTTP**: the exit serves it on its client address only, on port 80 (inside the tunnel, which encrypts it) and on 443 with a
  certificate the exit makes itself. No public authority issues one for `edge.internal`, so a browser warns on `https://`: use
  `http://nas.edge.internal`, or accept the exit's certificate once.
- **TCP and UDP**: on its port, reached by devices only. The exit's firewall opens it on the client interface alone, and nginx
  closes any connection that is not from the client network.
- **DNS**: the exit answers `edge.internal` on its client address (port 53, UDP and TCP): each private resource's name with that
  address, NXDOMAIN for any other name under `edge.internal`. The `.conf` sets that DNS and the search domain `edge.internal`, so
  `nas` alone works too. The WireGuard apps send every DNS question to the tunnel's DNS, so the exit passes the others on to its own
  resolver and back (nothing is cached or logged): that is the only traffic of a device that leaves the exit.
- **Whichever exit serves it**: a device on any exit reaches every private resource its rules allow, wherever it is served. Its own
  exit's DNS answers every private name (and every name of an internal domain) with that exit's own client address. A resource its
  exit does not serve is passed on: device → its exit's proxy → the edge network → the serving exit's relay port for that resource →
  the site → the target. The access rules, the WAF and the device's identity are applied at the device's own exit, where it
  terminates (that exit knows its devices; the serving exit does not); the serving exit passes bytes through to the resource's
  targets and lets only the other exits' edge addresses in on that port. A resource that is passed on is logged once, at the
  device's exit.

## The edge controller's own page

The edge controller's page is not on the internet ([Its own page](edge.md#its-own-page-not-on-the-internet)). From away, its admins
reach it from their devices: **This page from devices** under Remote devices (a plan, `admin-page-set`, settings permission) turns it
on, and each exit with devices then serves `https://edge-admin.edge.internal:8443/` on its client address.

- **Who gets in**: the devices whose owner is a sign-in name of the edge controller with the admin, operator or viewer role. A
  device of anyone else, or of someone removed from the sign-in service, is refused at the exit (nginx closes the connection) at
  the next publish, which adding or removing a sign-in name, or a role, makes. The page asks for the sign-in with its second
  factor as on the LAN.
- **The way**: the exit passes the connection on as bytes, over the edge network, to the edge controller's link, which hands it to
  the edge controller's proxy. TLS is the edge controller's own, end to end; the exit sees nothing inside. The exit's firewall opens
  port 8443 on the client interface only, and the link takes it only from the exits that serve the page.
- **The certificate** is the edge controller's own, with `edge-admin.edge.internal` among its names: a browser warns once, as for
  any private resource. Its sign-in cookie is for that name too.
- **The name and port are taken**: no resource may be called `edge-admin`, and no private TCP resource may use port 8443.
- **StorageForge's own device**: when StorageForge reaches the edge controller over the edge network, its host is a device of the
  exit on the edge controller's host, named `admin-main`, which reaches the page whether or not it is turned on for people. It is
  listed with its owner `main` and taken out when that admin client is removed (`storageforge-edge admin remove main`).

## Access rules for devices

Two matches, for HTTP and TCP/UDP resources alike, on SF Edge only (a rule on the storage network that names them is refused):

| Match | Matches |
| :--- | :--- |
| `device: ['alex-phone', 'group:family']` | these devices, or any device in the group |
| `user: ['alex']` | any device of these people |

They compile to the addresses of the exit's devices, which WireGuard ties to each device's key. Deny by default as everywhere: a
private resource with no rule reaches no device. A rule with `device` or `user` and no `source` never matches a visitor from the
internet.

## Revoking

**Revoke…** on the Devices tab is a plan too (`device-revoke`). Applied, it publishes at once: the exit's next bundle no longer has the
device's peer, so its handshakes fail and it reaches nothing. Its address is not given to another device for 14 days, so the counts
that name it are not misread.

## Always on

The page shows it per platform; in short:

| Platform | How |
| :--- | :--- |
| iPhone, iPad | WireGuard app: the tunnel, Edit, **On-Demand Activation** for Cellular and Wi-Fi |
| Android | Settings, Network, VPN: WireGuard's gear, **Always-on VPN** (leave "Block connections without VPN" off) |
| Windows | WireGuard app: activate once, it starts with Windows; or `wireguard /installtunnelservice C:\path\device.conf` |
| macOS | WireGuard app: Edit the tunnel, **On-Demand** for Ethernet and Wi-Fi; Launch at login |
| Linux | `/etc/wireguard/device.conf` and `systemctl enable --now wg-quick@device`, or `nmcli connection import type wireguard file device.conf` |

## Seen and logged

- **Handshakes**: each exit sends each device's latest handshake and bytes with its status; the Devices tab shows how long ago.
- **Not seen**: a device with no handshake for 90 days (an alert setting, `device_unseen_days`, 1 to 365) opens the alert
  `device-unseen`: a lost phone is still trusted until it is revoked.
- **Refused egress**: `device-egress` opens when an exit dropped something a device sent past the proxy.
- **What it reached**: requests, refusals and bytes per device, resource and day, for 14 days (the Devices tab); the Visitors tab
  names the device instead of its address.

## Encrypted DNS

A device can ask its exit's DNS over HTTPS (`https://dns.edge.internal/dns-query/…`) or over TLS (port 853, what Android calls
*Private DNS*) and get the same answers as the tunnel's plain DNS: `edge.internal`, your internal zones, and everything else
forwarded. It is off until you turn it on for an exit. The
[design](superpowers/specs/2026-12-12-sf-edge-design.md#encrypted-dns-for-remote-devices-dns-over-https-and-over-tls) explains
the choices.

**Turning it on.** Devices tab, **Encrypted DNS**, the exit's **Settings…**, or from the host:

```
storageforge-edge dns-client set exit1 --on --apply
storageforge-edge dns-client set exit1 --zone home.example.org --upstream 9.9.9.9#dns.quad9.net --apply
storageforge-edge dns-client show
```

It is a plan (`dns-client-set`): reviewed, applied with your second factor, audited, published at once. The settings:

| Setting | What it does |
| :--- | :--- |
| **zone** | The name is `dns.<zone>`: `edge.internal` (the default) or one of your internal domains. Under a domain the exits can prove over DNS-01 it gets a public certificate; otherwise the exit's own authority signs it (below). |
| **auth** | `token` (the default): each device has a token of its own in its URL and host name. `tunnel`: no token, the device is known by its tunnel address; only on the client network. |
| **publish** | Off by default: only devices in the tunnel can ask. On: the exit's public address answers too, on 443 and 853, to devices with a token only (on 853 the bare `dns.<zone>`, with no token in front, is closed from outside before anything else happens). Refused with `auth tunnel` (that would be an open resolver). The firewall then lets anyone reach 443, where your resources stay behind their own rules; every other port keeps its address limits. Under a zone with a public certificate, the controller keeps the `A`/`AAAA` records for `dns.<zone>` and `*.dns.<zone>` pointing at the exit; one exit publishes per zone. |
| **log names** | Off by default: counts only. On: the names asked, per device. Turning it off deletes the names kept. |
| **keep days** | How long the exit keeps its DNS log, 1 to 14 (default 7). |
| **upstream** | Up to three DNS-over-TLS resolvers, as `address#name`, for the names that are not yours. Empty: the exit's own resolver, as before. |

**Refused.** Turning it on while a TCP resource on that exit (or relayed to its devices) uses 853; a resource or record named `dns`
in a zone an exit's DNS answers for, while it does; resources on 9471 to 9473, which the exit uses itself.

**The exit's own authority.** It is limited to `dns.<zone>` and excludes every IP address, so it can sign nothing else a device
would trust. The controller checks that before it puts the authority in a profile (one certificate, a CA with path length 0,
certificate signing only, that limit, critical), and **pins** the first one it accepts from each exit (SHA-256, shown on the
setting). If the exit reports another one later, the controller refuses it and the page says so, since a changed authority
on a public host is what a taken-over exit would do. If you rebuilt the exit or know why it changed, tick **forget the pinned
authority** (`storageforge-edge dns-client set EXIT --reset-ca`): the next one is checked and pinned, and each device needs the
new profile. Moving the zone to one with a public certificate makes the exit ask for one at its next check.

**Limits.** On 853, 16 connections at a time per address (nginx) and 64 at once in all (the exit); a device's token is checked on
every question, so one taken away ends an open connection.

**Tokens.** A device added while it is on gets its token with its configuration, shown once. A device added before, or one whose
token was seen by someone, gets a new one with **New DNS token…** (`storageforge-edge dns-client token alex-phone --apply`); the
old one stops working at once. The controller keeps a hash only. Revoking the device takes its token away. A token in a DoT host
name is sent in the clear when the device connects (the TLS hello has no encryption for the name yet): on the client network
that is inside the tunnel; on a published exit, someone watching the device's network can read it. DoH keeps it inside TLS.

**Setting up a device.** The page shows, once: the DoH URL, the DoT host, a QR code of the DoH URL, and the steps for each
platform.

- **iPhone, iPad, Mac:** download the profile (`.mobileconfig`) and install it (Settings, *Profile Downloaded*). It is **not
  signed**: signing needs a code-signing certificate the device already trusts, which the controller does not have, so the device
  shows it as *Not Verified* and asks you to confirm. Check what it lists before you do: one DNS setting and, when the certificate
  is the exit's own, one authority named for that exit's DNS only. Not published, it sends only `edge.internal` and your
  internal zones to the exit, and the device's other names to its usual DNS. With the exit's own authority, also turn it on in
  Settings, General, About, *Certificate Trust Settings*.
- **Android 9 and later:** Settings, Network, *Private DNS*, *Private DNS provider hostname*: the DoT host. Android uses its
  system authorities only for Private DNS, so this needs the public certificate (a zone under a domain the exits prove over
  DNS-01); with the exit's own authority it fails, and the page says so. Not published, Private DNS fails when the tunnel is
  down, and Android then resolves nothing: keep *Always-on VPN* on, or leave Private DNS off (the plain DNS inside the tunnel is
  encrypted by WireGuard already).
- **Windows 11:** in an administrator PowerShell, `Add-DnsClientDohServerAddress` with the line the page shows, then Settings,
  Network, the adapter, *DNS server assignment*: the address, *DNS over HTTPS: On (manual template)*, the URL.
- **Linux with systemd-resolved:** the `PostUp` lines the page shows, in the device's WireGuard `.conf` (DNS over TLS to the exit
  for `edge.internal` and your zones on that link).

**Seen and logged.** Monitoring, *Encrypted DNS of remote devices*: per device and day, the questions, NXDOMAIN, refused and
failed. Names only where an admin turned them on, for those who may read the audit (`storageforge-edge dns-client names`). Never
an address or a token: nginx writes no access log for these requests.

**Ports.** 853 is open on the exit's client address. Published, it is open on the public address too: with the repository's
compose file uncomment `853:853/tcp`; the `edge-exit` step publishes it and the `edge-dnat` step forwards it when asked.

**Tested:** the configuration, the tokens, the refusals, the firewall's rules, the profile's content and the plans in unit tests;
the exit's image answering DoH and DoT with a token, refusing without one and from outside the client network, with a hybrid
group, in Docker on one machine (`test_edge_doh_image`). **Not tested:** a real iPhone, Android phone, Windows or Linux client;
a certificate from a real ACME account; a published exit across the internet; nft loading these rules on a real exit.

## The exit's side

- **The client network** is one range for every exit (a /20 from the same candidates as the edge network's, never the edge
  network's own), a /24 of it per exit, the exit at `.1` on an interface of its own, `sfc-<8 hex>`, with its own UDP port (shown
  on the Devices tab). The exit uses its existing WireGuard key there too.
- **Publish the devices' port.** The `edge-exit` step takes it as *Remote devices' WireGuard port*; with the repository's compose
  file, uncomment the line under `ports:`; behind a Proxmox VE host's one address, add it to the `edge-dnat` step's WireGuard ports.
  It is never 22 or 8006.
- **Reload** brings the client interface to the bundle's `clients.json` (0600; each preshared key sealed to the exit) with
  `wg syncconf`, so devices that stay keep their sessions, before the firewall and nginx. If it cannot, the previous set stays.

## Not done yet

- A resource passed on to another exit (above) has run in Docker on one machine only (`test_edge_exit_smoke.SeveralExits`), not
  across the internet.
- `user` is the person a device belongs to, not a sign-in through Authelia: a device is a machine identity.
- IPv4 only on the client network. Disabling a device (rather than revoking it) is not there.
- Encrypted DNS: the DoT token is in the clear in the TLS hello on a published exit; the Apple profile is unsigned; no DNS over
  QUIC.
- The page for devices is served by the exits that have devices; a person whose device is on another exit than the edge
  controller's uses that exit, as for any private resource.
- Built, not lab-tested: it has run in containers on one machine (a WireGuard client container, the exit, a site connector and a
  target), never with a real phone across the internet.
