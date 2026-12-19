**English** | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md) | [Italiano](README.it.md)
# StorageForge

**Four branches, one codebase.** Every branch is `main` plus the features in its row:

| Branch | What is different | State |
| :--- | :--- | :--- |
| [`main`](https://github.com/Cy3brnetics/StorageForge/tree/main) | The baseline: storage, network, backups, workloads and security. Everything below builds on it. | Mostly stable |
| [`mcp`](https://github.com/Cy3brnetics/StorageForge/tree/mcp) | Adds an [MCP server](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md): AI assistants and other MCP clients can read the index, ask for scans and get report-only plan scripts. They can't change anything on a host. | Built and unit-tested |
| [`proxy`](https://github.com/Cy3brnetics/StorageForge/tree/proxy) | Adds SF Edge (also called SFProxy): publish services from your local networks through an exit node you pick from your own hosts, with access rules that deny by default, Authelia logins, request filtering, and a map of who connects from where. | Every phase built and unit-tested, not lab-tested; [overview](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/edge.md), [the spec](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
| [`mcp-proxy`](https://github.com/Cy3brnetics/StorageForge/tree/mcp-proxy) | Both: the MCP server and SF Edge. | Follows `mcp` and `proxy` |

Not sure? Use `main`, or the latest release. The [installer](#install) takes `--branch mcp`, `proxy` or `mcp-proxy`.

**The self-hosted control plane for homelabs and small businesses.** See, plan and change your Linux servers from one place: their storage, network, backups and workloads, from a controller that runs on your own hardware.

StorageForge connects to your machines over SSH, keeps an index of what each one holds, and turns every change into a plan you read before it runs: shares, pools, backups, firewall rules, WireGuard networks, containers and VMs. A host needs nothing installed to be scanned. What StorageForge sets up belongs to the host: it keeps working when the controller is switched off, and still works if the controller is gone for good.

![Topology view](docs/images/topology.jpg)

## At a glance

**How it works**

1. **Scan.** It connects to your Linux hosts over SSH and reads what is there with ordinary commands. Nothing is installed on a host to scan it.
2. **See.** Everything lands in one searchable index: files, disks, pools, shares, backups, networks, containers and VMs, drawn as a map.
3. **Plan.** Each change is a plan, checked against that index, that you read before anything runs.
4. **Apply.** The plan becomes a script that runs on the host and only reports until you tell it to act. What it sets up is ordinary configuration that keeps working without StorageForge.

**What it can replace**

For many homelabs and small sites, StorageForge can take the place of:

- the wiki page, spreadsheet or hand-drawn diagram of which disk, share and backup lives where;
- hand-written `rsync` and cron backup scripts, and the checks nobody wrote for them;
- logging in to each server to find a file, a duplicate folder or what filled a disk;
- editing `/etc/exports`, `smb.conf` and `/etc/fstab` by hand, or a separate web panel on each server for its storage and shares;
- per-host firewall scripts and WireGuard config files kept in sync by hand;
- a patchwork of scripts that alert on full disks, failing drives and failed jobs;
- a different dashboard for each of Docker, Podman, libvirt, Incus and Proxmox VE just to see what runs where.

It doesn't replace the tools underneath. It drives them: NFS, Samba, systemd, nftables, WireGuard, restic, Borg, ZFS, btrfs and the rest stay the ones doing the work.

## What it stands for

**Freedom and control over your own machines and data.** That is the aim of every project from the same author, and StorageForge's main goal follows from it: to be as universal as possible, and tied to no one system. It works with what you already run, across Linux distributions (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), filesystems and volume managers (btrfs, ZFS, LVM, mdadm, LUKS, XFS), hypervisors and storage appliances (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker and Podman, and network gear (RouterOS, OpenWrt, OPNsense, Cisco IOS). Where it can't yet, the docs say so. Nothing it sets up depends on StorageForge itself either: stop using it, and everything keeps running as ordinary configuration of the tools underneath. The one exception is a backup job you set to have its key released at each run, by your own choice.

**Fork it and make it yours.** StorageForge is meant as a good building block, not a finished product to take or leave as it is. Fork it, cut it down, change it or build on it to fit what you need: the Apache licence lets you, with no one to ask. Changes worth sharing are welcome back (see [Contributing](CONTRIBUTING.md)), but there is no obligation.

## Who it's for

- **Homelabs that have grown past one box:** a NAS, a hypervisor, some containers, a VPS or two, and a setup that lives in shell history and one person's memory.
- **Small businesses with one or two people doing IT,** who need to know which data has only one copy, who can reach what, and what changed, without an enterprise suite or a cloud subscription.

## Your infrastructure stays yours

- **Self-hosted, with no account to make.** StorageForge runs as a Docker Compose stack on a machine you own, and there is no StorageForge cloud service to sign up to. Its index of your hosts stays in its own database, on that machine, and it contacts nothing outside your network on its own: the release check and every alert channel are off until you set them up.
- **Ordinary tools, ordinary results.** A share it makes is an NFS or Samba share, a schedule is a systemd timer, a firewall rule is an nftables rule, a backup is a restic, Borg or Kopia repository. Stop using StorageForge and there is nothing to migrate away from.
- **Open source under the [Apache License 2.0](LICENSE).** Read it, audit it, change it and run it. Everything this README describes is in the open-source code.
- **Post-quantum key exchange on the channels it controls,** hybrid X25519 with ML-KEM-1024 (NIST FIPS 203), and Ed25519 signatures paired with ML-DSA-87 (FIPS 204). Where a third-party protocol has no post-quantum option yet, the crypto inventory lists it as an exception instead of hiding it. See [Security](docs/security.md).
- **Data protection is easier when the data never leaves.** Keeping your index and logs on premises helps you meet obligations such as the GDPR, but no tool makes you compliant by itself, and StorageForge doesn't claim to.

## What it is, and what it isn't

StorageForge brings no storage stack of its own. It logs in over SSH and drives the tools your machines already have: `rsync`, `zfs`, `btrfs`, LVM, mdadm, NFS, Samba, systemd, `nft` and the rest. A share it makes is an ordinary NFS or Samba share, a schedule is an ordinary systemd timer, and a copy is an ordinary `rsync` or snapshot send. What it adds is the automation: it knows what every host holds, checks a plan against that before anything runs, and writes the script for you, so you don't have to remember the commands or the order.

It also takes over what you already have, so it can be edited from one place:

- **Disk layouts:** a scanned host opens in the planner as a design built from what is there, including its disks, pools, subvolumes, LVM, mdadm and mounts.
- **NFS and Samba shares** the scan found can be edited. On apply, the old line in `/etc/exports` or `smb.conf` is commented out after a backup, and StorageForge's own file serves the share from then on.
- **rsnapshot and snapper jobs** can be imported. They keep their own config and timers, and StorageForge can run, pause, restore from them and change their retention.
- **Containers and VMs** can be captured as compose, a Quadlet unit, libvirt XML or Incus YAML, and later readings are compared with the capture.
- **Docker engine settings:** the keys you change are merged into the host's existing `daemon.json`, and the old file is kept.

So it carries the same risks as running those commands yourself, and needs the same care. Every script shows what it would do before it does anything, so read that before you apply. Keep backups, and a way into each machine besides SSH, as you would anyway. Run it on your LAN behind its TLS proxy rather than on the internet.

It is released under the [Apache License, version 2.0](LICENSE), with no warranty of any kind, and nobody who wrote it is liable for what it does to your machines or data (sections 7 and 8 of the licence). Releases up to and including 0.6.11 were released under the WTFPL, version 2, and stay available under it. A good part of the code was written with AI assistance, and some features haven't been through the lab yet (see [How it is tested](#how-it-is-tested)).

## Why a control plane

Storage and networks on a handful of machines tend to live in shell history, an old wiki page and one person's memory. The questions that matter are hard to answer from there: which data has only one copy, which containers use this folder, will this copy fit, who can reach this share, and what happens if this disk is missing when the job runs?

Monitoring tools show how full a disk is. Backup tools copy what you point them at. Configuration tools apply what you describe, but they don't know what is on the disk. StorageForge joins those up: it keeps a searchable record of what every host holds, and checks each plan against that record before anything runs.

StorageForge is developed actively and in the open. It is young: read [Where it stands](#where-it-stands) before you trust it with data you can't lose.

## Features

**949 features are built**, and 35 more are planned. [What StorageForge can do](docs/capabilities.md) lists every one of them as one tree. In short:

- **Files:** an index of every host over SSH, searched by name, size, age, host or folder from the web UI or the CLI; what changed between scans, duplicate folders, cold data, capacity trends and host logs; Git, Docker and Podman inventory; folder steps (create, move, trash, permissions, secure delete, archive).
- **Storage:** disks and partitions, formatting, SMART health and secure wipe; mounts and `/etc/fstab`; btrfs, ZFS, LVM, mdadm and LUKS, from creating a pool to replacing a disk; a RAID calculator; a planner that designs a whole host and exports Bash, Ansible, systemd and blueprint files.
- **Shares and remote storage:** NFS, SMB, SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs and GlusterFS, server and clients in one deploy and fenced to their clients; any rclone remote mounted on a host, with rclone crypt.
- **Backups and copies:** copy, mirror, rotating, rsnapshot, Git archive and verify jobs; btrfs and ZFS snapshot sends between hosts; restic, Borg, Kopia and Proxmox Backup Server; scheduled VM backups and restore tests; existing rsnapshot and snapper jobs imported; a 3-2-1 protection grid and last-copy warnings; nightly backups of StorageForge itself.
- **Snapshots:** btrfs, ZFS, LVM and VM snapshots, quiesced container stacks, holds, retention policies and a preview before rollback.
- **Workloads:** every container and VM on one page, across Docker, Podman, LXC, Incus, libvirt and Proxmox VE; create, change, start, stop, snapshot, adopt and remove, each as a checked plan; VMs from cloud images, ISOs or physical disks; runtimes installed for you; exports to Terraform, OpenTofu, Puppet and Ansible.
- **Hosts and rebuilds:** saved host configurations with diffs and reinstall scripts; cloning and migrating between physical machines and VMs; a second system beside the first; system updates on apt, dnf, zypper and pacman hosts; disaster recovery for the controller itself.
- **Network:** bridges, VLANs, bonds, routes and addresses; firewall rules for nftables, iptables, firewalld and ufw with a rollback timer; private networks (StorageForge's own WireGuard network, WireGuard, Tailscale, Headscale, NetBird, ZeroTier, Nebula, OpenZiti, Netmaker, OpenVPN, strongSwan); tunnels (Cloudflare Tunnel, Pangolin, frp, ngrok); network devices (RouterOS, OpenWrt, OPNsense, Cisco IOS) through one language with a rollback on the device; an infrastructure map that answers who can reach a port, what is exposed and what changed.
- **Security:** a security center with a hardening baseline, integrity and detection checks and evidence bundles; hardening steps for the kernel, SSH, SELinux and AppArmor; an SSH certificate authority; roles, FIDO2 keys and re-authentication; a hash-chained audit log; an optional key enclave VM; image scanning with Trivy, Grype and OpenSCAP; an audited web console.
- **Ransomware defense:** decoy files, a host-side brake, retention holds, quarantine and airgap steps, blast-radius and clean-room views, playbooks and a timeline. See [Ransomware defense](docs/ransomware-defense.md).
- **Secrets and keys:** an encrypted SSH key vault (Argon2id, AES-256-GCM), a secret store that delivers secrets to hosts on standard input, pinned host keys, and API tokens checked for expiry.
- **Monitoring and alerts:** a notification center fed by jobs, drift, scans, mounts, disks, pools, backups, certificates and devices; channels for ntfy, Gotify, webhooks, PagerDuty and SMS; log rules and anomalies; SMART, CPU, memory, I/O, scrubs and RAID rebuilds.
- **Change plans and deploys:** staged, checked steps that become Bash or Ansible; a signed runner on each host; a scheduler with windows, jitter and concurrency limits; drift detection on everything deployed; remote nodes behind NAT through a tunnel.
- **Edge (on the `proxy` branch):** publish local services through an exit you pick from your own hosts, or a guest behind a Proxmox VE host's one public address: nginx with ModSecurity and the OWASP CRS, access rules that deny by default, Authelia sign-ins, certificates over ACME (HTTP-01 or DNS-01), your domains and DNS records with exits as nameservers, CrowdSec, phones and laptops on an always-on WireGuard tunnel, a visitors map and alerts; set up from a six-step wizard as one plan, or on its own and adopted later. Not lab-tested. See [SF Edge](docs/edge.md).
- **Toolbox:** a signed catalog of tools to install and remove on hosts, such as WireGuard, Caddy, Prometheus, Grafana, Uptime Kuma and Wazuh, each with its exposure and risk shown first. See [Toolbox](docs/toolbox.md).
- **Integrations:** Proxmox VE, Proxmox Backup Server, TrueNAS, Xen Orchestra, Portainer, Dockhand, Komodo and Pangolin through their APIs; exports to NetBox, Grafana, Obsidian canvas and Markdown reports.
- **Agent (optional):** a small Rust agent that dials out to the controller for file-change watching and signed plugins, and never listens. See [Agent](docs/agent.md).
- **AI assistants (this branch):** an optional [MCP server](docs/mcp.md) gives any MCP client read access to the whole index, scans and report-only plan scripts, as a StorageForge account with its role, and nothing that changes a host.
- **Interfaces:** a web UI with a command palette, keyboard shortcuts and deep links, and WCAG AA contrast in its light and dark themes (see [Accessibility](ACCESSIBILITY.md)); a full CLI; an API with the same permissions as the UI.

## How it works, step by step

1. **Scan.** A bound vault key connects over SSH and runs ordinary commands that read: `find`, `findmnt`, `lsblk`, `df`, `ip`, `ss`, `journalctl`, `zpool`, `git`, `docker` and the package manager's queries. It also reads files such as `/etc/fstab`, the Samba configuration and each account's `authorized_keys`. A scan installs nothing, and the only thing it leaves behind is a short-lived temp folder in `/tmp`, which it removes.
2. **Look.** Topology, search and the inventory panels answer from the index, without connecting to a host.
3. **Design.** Mark tiers, protection, exports and links. Your intent survives rescans.
4. **Plan.** Stage changes, moves, shares or a task. Each one is checked against the index as you edit.
5. **Act.** Download the script and run it yourself, or deploy it through the runner on the host, which runs only scripts StorageForge signed. Run with no options, a script only reports `ok`, `missing` or `conflict`. It changes something only when you pass its mode flag (`--apply`, or `--run`, `--install` or `--cutover` for moves and tasks).
6. **Rescan.** The next scan shows the result, and flags drift if something deployed was changed by hand.

The rules every feature follows are in [Concepts](docs/concepts.md#the-rules).

## What it leaves on your hosts

Everything StorageForge puts on a host works without it. Generated scripts and units carry their own helpers and call nothing on the controller that they need in order to run.

- **Schedules, storage tasks and jobs** (copies, mirrors, rsnapshot, git mirrors, snapshot sends, their checks and rotations) run from systemd timers on the host, or cron where there is no systemd. The controller never starts them. A run reports back to the controller if it can; if it can't, the script says so, keeps the record on the host for the next scan, and carries on.
- **Shares, mounts, firewall rules, private networks, tunnels and the ransomware decoy watcher** are ordinary services and configuration, and they come back after a reboot by themselves.
- **Installed scripts can be read and run by hand.** Without flags they only report, so you can see what one would do with nothing else running.

Some things do need the controller, or something you keep yourself:

- New deploys and changes, scans, alerts and the web views.
- **LUKS and rclone crypt keys live in the controller's vault.** Keep an offline copy of each: without one, a host can't reopen an encrypted pool after a reboot if the controller is gone.
- SSH CA host certificates (90 days) and Nebula certificates (two years by default) are renewed from the controller.
- On a private network where the controller itself is the hub, hosts stop reaching each other through it when it is gone.
- Retention holds are released through the controller. Without it, root on the host has to release them by hand.

Removing deploy access (`storageforge-index deploy setup-script --remove`, run as root) takes away StorageForge's account, runner and sudo rule and leaves data, shares and timers in place. A job or snapshot send that logs in to that host from another one uses that account, so move or remove those first. Each kind of thing StorageForge installs (schedules, tasks, jobs, the decoy watcher, the agent, scan access) has its own uninstall.

## What it can open on a host, and what it can't

StorageForge never opens a port or loosens a firewall by itself. Every opening comes from something a person designed and applied, and the plan says what it will open before it runs. The only firewall changes it makes without someone applying them are blocks: the ransomware brake, once you have armed it.

- **Scanning** opens no port, changes no firewall rule and adds nothing. It sees only what the scan account can read.
- **Read-only scan access** (optional, set up once as root) adds no sudoers rule. It adds a group, copies of `find` and `sha256sum` that can read every file and write nothing, a key the host signs its scan results with, and an hourly root job that collects SMART and btrfs health.
- **Deploy access** (optional) opens no port and doesn't touch the firewall or `sshd_config`. It adds one system account with no password, whose SSH key can only start the runner, and a sudoers file that lets that account run two things as root: the runner, and the fixed set of actions jobs use to serve each other. The runner checks on the host that each script was signed by this controller, for this host, in the last ten minutes, and has never run before. A stolen deploy key alone runs nothing.
- **The sudo password** you type to set up access goes to that one SSH session and is never stored, logged or audited. It is only sent to a host whose key a person has compared and confirmed. You can run the setup script as root yourself instead.
- **Things that open ports when you apply them:** shares, Toolbox tools, private networks and tunnels. Applying a share also opens its port in the host's firewall: with ufw only to the clients you list, but with firewalld, or with no addresses listed, to any source. S3, WebDAV and rclone serve listen on every interface, and so do Toolbox tools whose job is serving the network (WireGuard, OpenVPN, Samba, NFS, Caddy, Traefik and a few others). Most other tools listen on loopback. A tunnel can publish a service without opening any port, so a firewall reading won't show it.
- **Firewall and SSH rules** change only through a plan step. An allow rule with no source means "from anywhere". On routers and other network devices every change first plants a rollback timer on the device itself, which undoes the change unless it is confirmed, even if StorageForge is gone. On Linux hosts that timer is optional.
- **The agent** is off on every host until someone switches it on. It never listens: it dials out to the controller and adds a firewall rule that limits it to reaching the controller. Through that connection the controller can send only plugins you have approved, never commands.
- **The controller** publishes one port, 8443, HTTPS only, on every interface unless you set `STORAGEFORGE_HTTPS_BIND=127.0.0.1`. Without signing in, someone can reach only the sign-in portal, a health check and report endpoints that each need their own token. Remote nodes (port 2222), the agent receiver (7843) and netconsole are separate add-ons, off unless you start them.

The one thing to keep in mind: once a host has deploy access, whoever controls StorageForge and holds the `hosts.command` permission can run their own commands there as root. That is no more than the root SSH access you gave it, but it makes the controller worth protecting. The rest of the protection:

- **SSH keys are encrypted at rest.** A key derived from the vault secret with Argon2id wraps a separate AES-256-GCM key for each SSH key. A key is decrypted into locked memory only when a task needs it, handed to an ssh-agent that lives only for that task, and wiped after. With the optional [key enclave](docs/secrets.md), a small VM with no network or disk, the vault key and SSH keys stay inside the VM and signatures are made there. RSA keys and keys you import pass through the controller once, on the way in.
- **Backups never hold the vault secret.** Keep it somewhere else. Turn on the [second lock](docs/security.md) and the secret alone opens nothing.
- **Plan secrets** (auth keys, passwords, tokens) stay in the vault until a plan is applied. They reach the host on the signed run's standard input and land in memory under `/run/storageforge/secrets`. They never appear in a plan, a script, an export, run output or the audit log.
- **Every action checks a permission.** Roles are sets of permissions, with four built in. Running commands on hosts and other sensitive actions ask for your password again after five minutes. A FIDO2 key can sign you in and confirm emergency actions. Sessions last 30 minutes by default, and failed sign-ins are rate-limited. Roles apply to the web UI and the API. The CLI on the server has full access.
- **Host keys:** StorageForge keeps its own `known_hosts` and ignores `~/.ssh/config`. It saves a host's key the first time it scans that host, and a changed key fails after that. Before it sends a password or opens the console, a person has to confirm the fingerprint.
- **The audit log is append-only and hash-chained,** and `storageforge-index audit verify` checks it. Without the enclave, entries cut off the end of the log aren't detected. With it, they are.

[Security](docs/security.md) has the full picture.

## How it is tested

- **Unit suite:** about 4,710 tests in three blocks. *Light* is pure Python and the API. *Medium* runs the generated Bash scripts against stand-in tools, the scheduler, nft and iptables in check mode, and the real Rust enclave and agent. *Heavy* uses Chromium through Playwright, a real sshd, Docker, the kernel firewall and WireGuard. Property tests run in every light run, and again with 2,000 examples and a fresh seed in a *deep* run.
- **Both databases, every release:** every release from 0.6.4 on runs light, medium and heavy on SQLite and on PostgreSQL 16. Each PostgreSQL run applies every migration to a fresh database. Upgrading an existing 0.5.x PostgreSQL database has not been tested.
- **CI** (GitHub and Forgejo) runs every block on both databases, ruff and shellcheck, zizmor over the workflows, a check that the browser planner and `capacity.py` agree, the Rust tests of the agent and wire crates, and a build of the key enclave image twice to check it is reproducible. The image scan job (Trivy and Grype) is red on known issues in the enclave kernel and the base image, which are waiting on a decision.
- **Every feature is mapped to its tests:** `tests/feature_map.py` lists each feature with its unit tests and lab checks, and a test fails if a feature, route or command has none.
- **The [KVM lab](docs/kvm-lab.md)** scans, deploys, sends between hosts and breaks things on throwaway VMs across Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux and Alpine, with btrfs, ZFS, LVM, mdadm, LUKS and XFS, plus Proxmox VE, TrueNAS, XCP-ng, RouterOS, OpenWrt and OPNsense. It works mostly through the API, and one check loads every page of the web UI. The last full run, on 2026-11-17 for 0.5.3, passed 589 checks, failed none and skipped 2.
- **Not lab-tested yet:** no 0.6.x release has been through the lab. Most of what 0.6.0 added is built and unit-tested only, including the Workloads page, the platform connections, the Toolbox, the agent, the SSH CA, private-network steps and much of the security, network and migration work. The [changelog](CHANGELOG.md) says which. Alpine can be scanned, but deploys are refused because it has no bash or systemd.
- **What no test checks yet:** a test checks that scripts carry the shared kit whole, and the job, send and scheduler tests run the real host programs with no controller. No test yet cuts the controller off mid-run, or checks every generated script for self-containment.

## Install

**You need** a Linux machine with Docker and Compose v2 that can reach your hosts over SSH, and hosts with an SSH server. Nothing has to be installed on a host to scan it. [Install and set up](docs/install.md) is the full guide: settings, certificates, first admin, read-only and deploy access, the optional parts, upgrading and removing.

**One line.** On the machine that will run StorageForge:

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
```

It clones the repository, checks out the latest release, builds and starts the stack, waits until it is healthy and prints the next steps. It never installs Docker for you. In a terminal it first asks where to install, which branch, the database, the network, a display name and logo, the name people sign in at and the first admin, automatic updates and which features to turn on, then shows the command that installs the same way with no questions. Add `-s -- --branch mcp` (or `proxy`, `mcp-proxy`, `main`) after `sh` to run a branch, `--postgres` for PostgreSQL, `--localhost` to keep the web UI on this machine, `--auth-domain NAME` for the name browsers open it by (such as `sf.home.lan`; the default is this machine's full name), `--auto-update` to install each new signed release of that branch from then on, and `--help` for the rest. Run it again to upgrade. To read it first: `curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh -o install.sh && less install.sh && sh install.sh`.

**Or by hand, step by step:**

**1. Start it.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
echo STORAGEFORGE_AUTH_DOMAIN=storageforge.lan >> .env   # the name browsers open it by (main and later)
docker compose up -d --build
```

`v0.6.11` is the latest release. Check out `main` instead for what has been added since, or `mcp`, `proxy` or `mcp-proxy` for those features (see [Where it stands](#where-it-stands)).

**2. Keep the vault secret somewhere else.** Without it, the vault's SSH keys can't be read, and backups never hold it.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Make the first admin from an invite link, then sign in.**

```bash
docker compose exec storageforge storageforge-index setup invite admin --role admin --email you@example.org --qr
```

It prints a one-time link, `https://storageforge.lan:8443/invite/…` (the name in `STORAGEFORGE_AUTH_DOMAIN`), and its QR code for a phone. The installer makes this link for you when you name the admin and give no password, and otherwise prints this command in its last steps; if the link is lost or runs out, `setup invite admin --renew --qr` gives a new one. Open the link: the page has you install this server's own web authority, which signs its certificate (compare its fingerprint with `docker compose exec storageforge storageforge-index tls state` first), choose a password, then sign in at the portal and add a second factor. The one-time code the portal asks for to confirm it is you is shown on the invite page. The **Setup** page then opens: invite more people in bulk, and connect your servers in bulk. (`authelia user add` makes an account with a password instead; its code is at `/account/code`.)

**4. Scan a host.** On the host, make an account `scan` with no password. Then generate a key in the vault and put its public half in `~scan/.ssh/authorized_keys` there, or use **Keys → Install on a host**. Then:

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

**5. Optionally,** give the host read-only scan access (**Access**) so scans can see every file. **When you want it to change things,** set up deploy access (**Deploy → Set up…**). Each asks for a sudo password once, for that session only.

To try it without touching a real host, `examples/demo/demo.sh` runs the whole flow against a disposable SSH target. Without Docker, see [Install and set up → Without Docker](docs/install.md#5-without-docker).

## Where it stands

- **`main` is mostly stable** (the owner, 2026-12-12). It is the baseline: storage and the basics. Fixes land there first, and it is what to run if you follow a branch rather than a release. "Mostly" means what the [changelog](CHANGELOG.md) marks *built, not lab-tested* still hasn't met a real machine in the lab (see [How it is tested](#how-it-is-tested)).
- Version 0.6.11 (2026-11-27) is the latest release; `main` has more since, listed under *Unreleased* in the [changelog](CHANGELOG.md). Each branch has its own signed release tags: `vX.Y.Z` on `main`, and `vX.Y.Z-mcp`, `vX.Y.Z-proxy` and `vX.Y.Z-mcp-proxy` on the others, all of the same version, so an installation of any branch can update itself ([Updates](docs/operations.md#updates)).
- Four branches are maintained, on GitHub and on the project's Forgejo:

  The four branches are described at the [top of this page](#storageforge).

  `main` is merged into the other three as it moves, and `mcp-proxy` takes `mcp` and `proxy` as they move. A feature graduates into `main` only when the owner says so.
- It is meant for a LAN behind its TLS proxy. Don't publish it on the internet. The one port that may face it is the optional [tunnel for remote nodes](docs/remote-nodes.md).
- 0.6.2 onwards follow the [0.7.0 roadmap](roadmap-0.7.0.md): the backend is being consolidated so each job is done in one place, with fixes along the way. What has not met a real device or service is listed in the [changelog](CHANGELOG.md), [roadmap.md](roadmap.md) and [progress.md](progress.md).

## Find your way around

| Where | What |
| :--- | :--- |
| [docs/](docs/README.md) | All documentation, starting with [install and set up](docs/install.md), [getting started](docs/getting-started.md), [concepts](docs/concepts.md) and [what StorageForge can do](docs/capabilities.md) |
| [storageforge-indexer/](storageforge-indexer/README.md) | The code |
| [CHANGELOG.md](CHANGELOG.md) | What changed |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Working on it |
| `notebook/` | Audit findings and the roadmap, as an Obsidian vault |

## Support this project

StorageForge is free and built in spare time. If it helps you, you can chip in on [Ko-fi](https://ko-fi.com/gabemurk).

Donations pay for:

- test hardware: used disks, an HBA and a spare machine the tests can wipe
- hosting: throwaway VMs for testing on several distros
- AI tokens and credits for reviewing the scripts that change storage
- time to work on it

Have spare disks, an HBA or other hardware to give? Open an issue to offer it. Free help counts too: run `scan` on an unusual layout and report anything it gets wrong.
