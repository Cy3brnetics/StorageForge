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
- The page for devices is served by the exits that have devices; a person whose device is on another exit than the edge
  controller's uses that exit, as for any private resource.
- Built, not lab-tested: it has run in containers on one machine (a WireGuard client container, the exit, a site connector and a
  target), never with a real phone across the internet.
