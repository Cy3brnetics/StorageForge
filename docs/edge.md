# SF Edge: publish local services through an exit, behind a WAF

SF Edge (alias SFProxy) publishes services that live on local networks, the way Pangolin does, through an **exit** picked from the
hosts StorageForge already manages. Exits and sites meet on a WireGuard network of their own; the exit serves each resource behind
nginx with ModSecurity and the OWASP Core Rule Set, with access rules that deny by default, and can put a sign-in (Authelia) in front
of it. It is an add-on on the `proxy` and `mcp-proxy` branches, installed from StorageForge through a wizard, or on its own. The
[design](superpowers/specs/2026-12-12-sf-edge-design.md) has the reasoning and every deviation. **Every phase is built and tested on
one machine, not lab-tested**: nothing has run across the internet yet.

```
visitor ──https──► exit: nginx, WAF, access rules, sign-in ──sfedge (WireGuard)──► site connector ──► the service
phone ──WireGuard──┘                                     ▲
                       edge controller: plans, signed bundles, logs, alerts ◄── main controller (status, findings, backup)
```

| Part | What it is | Page |
| :--- | :--- | :--- |
| The edge controller | Its own container, database and page (sign-in through Authelia), with or without StorageForge. It plans every change, signs each node's config, keeps counts and sends alerts. Not needed at runtime: exits and sites keep serving what they have | [SF Edge on its own](edge-standalone.md) |
| Exits | A container per exit: nginx with the WAF, certificates over ACME, CrowdSec, the sign-in, the client network for devices. On a host with a public address, or a guest behind a Proxmox VE host's one address | [SF Edge: the exit](edge-exit.md) |
| Sites | A container per local network: outbound only, it lets each exit reach only the targets on the site's allow list | [SF Edge on its own, Sites](edge-standalone.md#sites) |
| Monitoring | Logs and status shipped from each node, counts for 14 days, the Visitors tab and map, alerts by webhook and email | [SF Edge: monitoring](edge-monitoring.md) |
| Remote devices | Phones and laptops on an always-on WireGuard tunnel to an exit, reaching private resources and nothing else | [SF Edge: remote devices](edge-devices.md) |

## Setting it up from StorageForge

**Infrastructure → Edge → Set up…** opens the wizard. It reads what StorageForge already knows about every scanned host and asks, one
step at a time:

1. **Placement**: where the edge controller runs. On an exit (the default: the management survives the loss of every site), on a site
   host (it stays inside the network it serves), or beside the main controller (both are lost together with that machine).
2. **Exits**: only hosts that can be one are selectable; the others are greyed with the reason (not scanned, its network not read,
   no public IPv4, 80/tcp, 443/tcp or the edge network's port in use, an unsupported distribution, an appliance, no way to install
   Docker). Each exit can be the standby of another and can
   take remote devices on a port of its own. A Proxmox VE host with one public address offers two ways in: an existing guest behind
   it, or a new Debian 13 LXC container or VM made by the plan; the step shows the forwards it will add on the Proxmox host.
3. **Sites**: each with its allow list (`address:port`, `/udp` for UDP). A host with no container runtime gets the Toolbox's Docker
   install in the same plan.
4. **The first resource**, optional: its name, domain, exit, a target on a site, and a first rule (none, open to everyone, or from
   some addresses). With no rule it serves nobody.
5. **Review**: what the plan will do, then **Save the plan**.

The answers become one ordinary plan (**Edge: set up**), checked against the index like any plan and installing nothing until it is
applied: the edge controller's container (with Docker first when the host has none), the enrolment of each node in the controller
with a one-time token that goes from the controller into the vault and onto its host, never into the plan, its script or the audit
log; each exit's and site's container; the forwards on a Proxmox VE host (80, 443, the edge network's port and the devices' port,
never 22 or 8006, under a rollback timer); and the first resource. A second plan (**Edge: check the first resource**) asks the exit
for its certificate and checks that it serves the resource, once the first one has run. A new Proxmox VE guest takes a plan of its
own first: apply it, add the guest as a host and scan it, then run the wizard again and pick it.

**Add hosts…**, **Move…** and **Remove…** use the same wizard from where things stand. Remove takes every node's container (its keys
too, when destructive steps are allowed), the Proxmox forwards and the edge controller away, after one last backup, which stays on the
main controller. Moving the edge controller to another host is refused until its backup is restored there by hand
([Moving the edge controller](edge-standalone.md#moving-the-edge-controller)).

## The Edge view in StorageForge

The view shows what the edge controller last reported: its nodes and when each last pulled, its resources and who can reach them,
its alerts, and the backups the main controller keeps. Changes to resources, rules and devices are made on the edge controller's own
page; the main controller reads and deploys.

- **The connection.** The main controller pins the edge controller's certificate by its SHA-256 and signs every request with a
  hybrid key (ML-DSA-87 with Ed25519, both must verify) kept in its vault. There is no bearer token. A changed certificate stops every
  request and raises a critical finding until a security manager accepts the new one with their password.
- **Findings** in the notification center: a resource open to everyone with no sign-in, a resource with more than one path that
  skips the sign-in, a rule that matched nothing for 30 days, a certificate near its expiry, a node that has not pulled for an hour,
  a device not seen, the edge controller unreachable, and a failed backup.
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

## Post-quantum

Everything the edge owns is hybrid or post-quantum where a standard allows it: TLS 1.3 with X25519MLKEM768 first, ML-DSA-87 with
Ed25519 on every signature, ML-KEM-1024 sealing for preshared keys and the sign-in's users file. WireGuard itself, a certificate from
a public authority, alerts over SMTP and webhooks, the devices' keys and the upstream images pinned by digest are classical, each a
recorded, visible exception in the crypto inventory with what would change it.

## Not lab-tested

Every phase has run in containers on one machine (controller, site connector, target, exit, clients, Pebble for certificates, a
WireGuard client for devices), and the main controller's side against an edge controller on loopback and a Chromium run of the
wizard. Lab tier 30 (`tests/lab/tiers_edge.py`, [KVM lab](kvm-lab.md)) is written for real hardware, a Proxmox VE exit with one
public address, a site, a phone and Let's Encrypt's staging directory, and has not run. The open items are at the end of the
[design](superpowers/specs/2026-12-12-sf-edge-design.md#deviations-and-open-items).
