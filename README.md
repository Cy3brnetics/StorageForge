**English** | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md) | [Italiano](README.it.md)
# StorageForge

**The self-hosted control plane for homelabs and small businesses.** See, plan and change your Linux servers from one place: their storage, network, backups and workloads, from a controller that runs on your own hardware.

StorageForge connects to your machines over SSH, keeps an index of what each one holds, and turns every change into a plan you read before it runs: shares, pools, backups, firewall rules, WireGuard networks, containers and VMs. A host needs nothing installed to be scanned. What StorageForge sets up belongs to the host: it keeps working when the controller is switched off, and still works if the controller is gone for good.

![Topology view](docs/images/topology.jpg)

## What it stands for

**Freedom and control over your own machines and data.** That is the aim of every project from the same author, and StorageForge's main goal follows from it: to be as universal as possible, and tied to no one system. It works with what you already run, across Linux distributions (Debian, Ubuntu, Fedora, openSUSE, Arch, Rocky Linux, AlmaLinux), filesystems and volume managers (btrfs, ZFS, LVM, mdadm, LUKS, XFS), hypervisors and storage appliances (Proxmox VE, TrueNAS, XCP-ng, libvirt, Incus), Docker and Podman, and network gear (RouterOS, OpenWrt, OPNsense, Cisco IOS). Where it can't yet, the docs say so. Nothing it sets up depends on StorageForge itself either: stop using it, and everything keeps running as ordinary configuration of the tools underneath. The one exception is a backup job you set to have its key released at each run, by your own choice.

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

## What it does

- **Finds files on every host.** Search by name, size, age, host or folder from the web UI or the CLI, and see what changed between scans, duplicate folders and cold data.
- **Maps the storage.** Disks, pools, datasets, mounts, links, shares and the copies between them, as an editable topology and a graph, with 3-2-1 protection health on each. It reads btrfs, ZFS, LVM, mdadm and LUKS layouts.
- **Designs hosts.** The planner covers devices, mounts, links, RAID capacity and protection, and exports Bash, Ansible, systemd and blueprint files.
- **Plans changes.** Folders, btrfs, ZFS and LVM tasks, mounts and drives, in order, like a playbook for storage.
- **Moves and protects data.** Copies, cutovers, mirrors, rsnapshot, git mirrors and snapshot sends. Existing rsnapshot and snapper jobs can be imported.
- **Deploys shares**, for the server and each client: NFS and SMB, and SFTP, S3, WebDAV, rclone serve, iSCSI, NVMe over TCP, NBD, virtiofs and GlusterFS. It also mounts any rclone remote on a host, with rclone crypt if asked. See [Network filesystems](docs/network-filesystems.md).
- **Builds storage tasks from blocks**, with guards such as "require mounted", then runs them by hand or on a timer.
- **Shows Docker, Podman and Git inventory:** which containers use a folder, which repositories have unpushed work or only one copy.
- **Shows every container and VM** on the [Workloads page](docs/workloads-page.md), as one tree of hosts, runtimes and workloads. Actions and the new-workload wizard end in checked change plans, and Proxmox VE guests are made with `qm` and `pct`. A Docker runtime's engine settings can be edited the same way.
- **Maps the network and the infrastructure:** networks, firewalls, listeners and who can reach what, [network devices](docs/network-devices.md) changed through one language with a rollback on the device, and [platform connections](docs/api-connections.md) for Proxmox VE, TrueNAS and others.
- **Installs tools and rebuilds hosts:** a signed [Toolbox](docs/toolbox.md) catalog of tools such as WireGuard, and [cloning or migrating a host](docs/host-migration.md) between machines and VMs.
- **Helps detect and limit ransomware, and watches security:** decoys, retention holds, a host-side brake, logs and an optional [agent](docs/agent.md). See [Ransomware defense](docs/ransomware-defense.md).
- **Raises alerts** for failed jobs, drift, disk and pool health, and a broken `/etc/fstab`, and sends them to your alert channels (ntfy, Gotify, webhook, SMS).
- **Writes reports:** Markdown architecture reports and Obsidian `.canvas` exports.
- **Answers AI assistants:** an optional [MCP server](docs/mcp.md) gives any MCP client read access to the whole index, scans and report-only plan scripts, as a StorageForge account with its role, and nothing that changes a host.

[What StorageForge can do](docs/capabilities.md) lists all of it as one tree.

## How it works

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
- **The controller** publishes one port, 8443, HTTPS only, on every interface unless you set `STORAGEFORGE_HTTPS_BIND=127.0.0.1`. Without signing in, someone can reach only the sign-in and invite pages, a health check and report endpoints that each need their own token. Remote nodes (port 2222), the agent receiver (7843) and netconsole are separate add-ons, off unless you start them.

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

**1. Start it.**

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11
docker compose up -d --build
```

`v0.6.11` is the latest release. Check out `main` instead for what has been added since, or `mcp`, `proxy` or `mcp-proxy` for those features (see [Where it stands](#where-it-stands)).

**2. Keep the vault secret somewhere else.** Without it, the vault's SSH keys can't be read, and backups never hold it.

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

**3. Make the first admin, then sign in.**

```bash
docker compose exec storageforge storageforge-index user add admin
```

Open `https://<this machine>:8443`. The certificate is self-signed: before you accept it, compare its fingerprint with `docker compose logs init-secrets`.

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
- Version 0.6.11 (2026-11-27) is the latest release; `main` has more since, listed under *Unreleased* in the [changelog](CHANGELOG.md). Releases are tagged `vX.Y.Z`.
- Four branches are maintained, on GitHub and on the project's Forgejo:

  | Branch | What it is | State |
  | :--- | :--- | :--- |
  | `main` | The baseline: storage and the basics | Mostly stable |
  | `mcp` | `main` plus the [MCP server](https://github.com/Cy3brnetics/StorageForge/blob/mcp/docs/mcp.md): AI assistants and other MCP clients read the index, ask for scans and get report-only plan scripts, and change nothing on a host | Built and unit-tested, not lab-tested |
  | `proxy` | `main` plus SF Edge: publish services on local networks through an exit node chosen from your hosts, over a StorageForge network of its own, behind a WAF made of stock distribution packages (nginx, ModSecurity with the OWASP Core Rule Set, CrowdSec), with Authelia for logins and a map of who connects from where | Being designed: [the spec](https://github.com/Cy3brnetics/StorageForge/blob/proxy/docs/superpowers/specs/2026-12-12-sf-edge-design.md) |
  | `mcp-proxy` | Both of the above | Follows `mcp` and `proxy` |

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
