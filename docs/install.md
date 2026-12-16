**English** | [Deutsch](de/install.md) | [Français](fr/install.md) | [Español](es/install.md) | [Italiano](it/install.md)
# Install and set up

This guide takes a fresh machine to a working StorageForge, then brings hosts in step by step. It covers:

- installing it and signing in for the first time;
- scanning a first host, then giving it read-only access and deploy access;
- the optional parts: libvirt hosts, the web console, Tailscale keys, alerts, backups and remote nodes;
- running it without Docker, upgrading it, and removing it.

Each step says how to check that it worked. [Getting started](getting-started.md) is the short version of the same path.

StorageForge is meant for a LAN, behind its own TLS proxy. Do not publish it on the internet. The one part that may face it is the optional [tunnel for remote nodes](remote-nodes.md).

## 1. What you need

### The StorageForge machine

Any Linux machine that stays on: a small server, a VM or a NAS that runs containers.

| Needed | Notes |
| :--- | :--- |
| Docker Engine with Compose v2 | `docker compose version` prints v2.x |
| CPU, memory and disk | The index grows with the number of files scanned, and backups of it sit beside it. Large indexes (millions of files) want more memory and a fast disk; see [PostgreSQL](#postgresql) |
| Git | To fetch the code and to upgrade |
| A fixed address or DNS name | Hosts report back to it, and its certificate names it |

It needs to reach each host on its SSH port. The web UI is served on port 8443.

### The hosts to scan

Each host needs:

- **Linux, with an SSH server and a login with a key.** Nothing is installed to scan: it uses `find`, `findmnt`, `lsblk` and `df`, and `zpool`, `btrfs`, `lvs`, `git`, `docker` or `podman` when present.
- **To be changed by plans and deploys:** `bash`, `sudo`, `flock`, systemd, and OpenSSH 8.1 or later. Alpine can be scanned but not deployed to, because it has no bash or systemd.

[Target hosts](target-hosts.md) lists what each kind of step needs.

## 2. Install

### In one line

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh
```

[`install.sh`](../install.sh) does what the rest of this section describes by hand: it clones the repository (into `/opt/storageforge` as root, `~/storageforge` otherwise), checks out the latest release of `main`, writes the settings you ask for into `.env` (with `STORAGEFORGE_UPDATE_CHANNEL`, the branch whose releases it follows), builds and starts the stack, waits until `storageforge-index healthcheck` passes and prints how to back up the vault secret, make the first admin and check the certificate. It checks for Git, Docker and Compose v2 but never installs them. On a Proxmox VE host it installs into an LXC container of its own instead, where it does install Docker: [On a Proxmox VE host](#on-a-proxmox-ve-host). Run it again to upgrade to the newest release, or the newest commit of a branch.

#### It asks, or it is told

**Run with no options in a terminal, it asks.** That includes `curl … | sh`, which reads your answers from the terminal (`/dev/tty`), not from the pipe. Each question has its answer already chosen, so Enter keeps it. Nothing is cloned, written or started until you confirm at the end. Ctrl+C, or Escape in a dialog, stops it with nothing changed.

| Step | What it asks | Option |
| :--- | :--- | :--- |
| Install location | The folder, `~/storageforge` or `/opt/storageforge` as root. It checks you may write there and that there is room: about 1 GiB for the folder, and 5 GiB where Docker keeps its images. A folder that already holds an installation is offered as an upgrade, with its settings as the answers. A folder of something else is refused. | `--dir` |
| Branch | `main`'s latest release (the default), `main`'s newest commit, `mcp` (an MCP server for AI assistants), `proxy` (SF Edge), `mcp-proxy` (both) or `sf-files` (a file browser and editor) | `--branch`, `--ref` |
| Database | SQLite or PostgreSQL. Not asked on an upgrade: an installation keeps its database. | `--postgres` |
| Network | The port, and whether the web UI is published on every address or only on this machine, for a reverse proxy | `--port`, `--localhost` |
| Tailscale | Whether the stack joins your tailnet ([Tailscale](#tailscale)): no (the default), or an auth key, typed without being shown, and the name on the tailnet (`storageforge` by default). Not asked of an installation that joined before: its node is kept. Once it has joined, people sign in at its tailnet address too ([More than one sign-in name](#more-than-one-sign-in-name)) | `--tailscale-authkey-file`, `STORAGEFORGE_TS_AUTHKEY`, `--tailscale-hostname`, `--no-tailscale` |
| Display name and logo | Optional, the white label: the name every page shows, and an SVG or PNG logo. Set with `site init`. | `--display-name`, `--logo`, `--site-name` |
| Sign-in | First the **sign-in name**: the name browsers open the web UI by, with a dot in it, such as `sf.home.lan`. People sign in at `https://<name>:<port>`, so your DNS, or the hosts file of each computer you browse from, must point it at this machine. The answer already chosen is this machine's full name (`hostname -f`) when it has a dot; without one you type a name. It is asked on an upgrade too, with the name `.env` has. It goes into `.env` as `STORAGEFORGE_AUTH_DOMAIN` and into `STORAGEFORGE_TLS_NAMES`, the certificate's names. Then **more sign-in names**, optional: other names people open the web UI by, on the same port, separated by commas (`STORAGEFORGE_AUTH_DOMAINS`; [More than one sign-in name](#more-than-one-sign-in-name)). The name on your tailnet is not typed: it is added once the stack has joined. Then, for a new installation, the first admin's name and email, and the password, typed twice and never shown. Leave the name empty to make the admin yourself afterwards. | `--auth-domain`, `--auth-domains`, `--admin-user`, `--admin-email`, `STORAGEFORGE_ADMIN_PASSWORD` |
| Automatic updates | On or off | `--auto-update` |
| Features | Which parts of the web UI to turn on: all but Agent and Storage network to start with, which need setting up on the hosts. [Feature switches](web-ui.md#feature-switches) | `--features` |

**The summary** lists every answer and the command that installs the same way with no questions, for example:

```bash
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --non-interactive --dir /home/me/storageforge --localhost --port 9443 --auth-domain sf.home.lan --display-name 'Acme Lab' --admin-user alice --admin-email alice@example.org --features backups,moves,schedule,planner,workloads,toolbox,network,hostlogs
```

The password is never part of it: give it in `STORAGEFORGE_ADMIN_PASSWORD`. Nor is a Tailscale key typed at the questions: give it with `--tailscale-authkey-file FILE` or in `STORAGEFORGE_TS_AUTHKEY`. After the summary it offers to write the answers to a file for `--answers` (below), with no password or key in it.

**How it asks.** In a dialog with `whiptail`, or `dialog` when there is no `whiptail`: arrow keys move, Space ticks a feature, Tab reaches the buttons. With neither, or with `--plain`, it asks plain numbered questions, one line each, that any terminal and a screen reader can follow. Type a number, or several numbers for the features. It never installs a dialog program for you.

**With any option, it asks nothing,** and runs exactly as a script expects. `--non-interactive` does the same with no options. `--interactive` asks even with options, and takes them as the answers already chosen.

#### Every option

| Option | What it does |
| :--- | :--- |
| `--branch NAME` | Run `main`, `mcp`, `proxy`, `mcp-proxy` or `sf-files` instead of the latest release |
| `--ref REF` | Run this tag or commit instead of the latest release, such as a fix that is not released yet: a commit hash (full or short) or a tag on one of the repository's branches, checked out as it is. Not with `--branch`. With `--edge` or `--exit` it runs instead of the `proxy` branch, and the next run without it goes back to that branch. On a Proxmox VE host it is passed on to the run in the container. A commit, unlike a release tag, does not name its branch, so the StorageForge stack's update channel (`STORAGEFORGE_UPDATE_CHANNEL`) is then `main`: once the fix is released, run the installer again without `--ref` (with `--branch` for another branch than `main`) |
| `--dir DIR` | Clone into this folder |
| `--postgres` | Use PostgreSQL: makes a `POSTGRES_PASSWORD` and sets `COMPOSE_FILE` in `.env`, so later `docker compose` commands take both files |
| `--localhost` | Publish the web UI on 127.0.0.1 only (`STORAGEFORGE_HTTPS_BIND`) |
| `--port PORT` | Publish the web UI on this port (`STORAGEFORGE_HTTPS_PORT`) |
| `--auth-domain NAME` | The name browsers open the web UI by, with a dot in it (`STORAGEFORGE_AUTH_DOMAIN`): people sign in at `https://NAME:PORT`. Also added to `STORAGEFORGE_TLS_NAMES`. Without it: the name `.env` already has, else this machine's full name when it has a dot. A version that signs in at the sign-in service does not start without one, so without any the installer stops before starting anything and asks for this option. An address is refused: the sign-in cookie is for a name |
| `--auth-domains LIST` | More names people sign in by, on the same port, separated by commas (`STORAGEFORGE_AUTH_DOMAINS`): `nas.example.org,forge.office.example`. Each is checked as `--auth-domain` is; a name that is the sign-in name itself, one inside another (`a.sf.home.lan` beside `sf.home.lan`) or a whole tailnet (`tail1234.ts.net`) stops the installer before it starts anything, and so do names already in `.env` that clash with a new `--auth-domain`. A name repeated in the list counts once. `none` takes away the names set before; without the option they are kept. The name on your tailnet is not given here: the installer reads it from the stack once it has joined, and takes it out of this list if it was typed here too. [More than one sign-in name](#more-than-one-sign-in-name) |
| `--no-start` | Clone and configure, but don't build or start |
| `--auto-update` | Also install the `storageforge-update` service and an hourly timer, which install each newer signed release of this installation's branch (`main`, or the `--branch` you name). It needs systemd and an account that reaches Docker without `sudo`, and writes to `/etc/systemd/system` (through `sudo` when you are not root). With `--no-start` the timer is written but not enabled. [Updates](operations.md#updates) |
| `--features LIST` | The features to turn on, separated by commas, or `all` or `none`; the rest are off. Default: all on. The names are `backups` (needs `moves`), `moves`, `schedule`, `planner`, `workloads`, `toolbox` (needs `workloads`), `network`, `sfnet`, `hostlogs` and `agent`. Written to `.env` as `STORAGEFORGE_FEATURES`, the default until an admin saves **Admin → Features**, and set in the running app with `storageforge-index features set` |
| `--display-name NAME` | The name the web UI shows, at most 64 characters (white label). Set with `site init` on a site that has no name yet; an existing site keeps its own, changed in **Preferences → Name and logo** |
| `--logo FILE` | An SVG or PNG logo, at most 256 KiB, on this machine |
| `--site-name NAME` | The site's own name for `site init`. Default: the display name |
| `--admin-user NAME` | Make the first admin with this name. The password comes from `STORAGEFORGE_ADMIN_PASSWORD`, 12 characters or more, and goes to the app on stdin, never on a command line. Without it, the last steps give an invite link (and its QR code) where the admin chooses the password; on a version from before invites, they say how to make the admin yourself |
| `--admin-email EMAIL` | The first admin's email, in the sign-in service. Optional |
| `--interactive` | Ask, even with options, which become the answers already chosen. It needs a terminal |
| `--non-interactive` | Ask nothing, even in a terminal |
| `--plain` | Ask plain numbered questions, not in a dialog |
| `--tailscale-authkey-file FILE` | Join your tailnet with the auth key in `FILE`, a file of yours or root's that no one else may read (mode 0600). Or put the key in `STORAGEFORGE_TS_AUTHKEY`. The installer copies it to `DIR/secrets/ts-authkey` (0600, in a folder of 0700), makes that file root's (with `sudo` when you are not root: the `tailscale` container reads it as root with no capabilities), and writes `STORAGEFORGE_TS_AUTHKEY_FILE` to `.env`, never the key. Then it waits up to two minutes for the node to join and serve the web UI, and the last steps give its address on the tailnet |
| `--tailscale-hostname NAME` | The name on the tailnet (`STORAGEFORGE_TS_HOSTNAME`, default `storageforge`): letters, digits and hyphens. With a key; alone it only renames an installation that joined before, and a new one stops, as a name joins nothing |
| `--no-tailscale` | Do not join a tailnet, and do not ask. An installation that joined one stays on it, and the summary says so: to leave, see [Tailscale](#tailscale) |
| `--answers FILE` | Take the answers from `FILE` (or `STORAGEFORGE_INSTALL_ANSWERS`): see [An answers file](#an-answers-file). Options given as well win over it |

#### An answers file

For an install you repeat, or one done by a script such as cloud-init, put the answers in a file, one `KEY=VALUE` a line:

```ini
# /root/storageforge.answers
dir=/opt/storageforge
branch=release
postgres=no
localhost=no
port=8443
auth_domain=sf.home.lan
auth_domains=nas.example.org
display_name=Acme Lab
admin_user=alice
admin_email=alice@example.org
admin_password_file=/root/sf-admin-password
features=backups,moves,schedule,planner,workloads,toolbox,network,hostlogs
auto_update=yes
tailscale=yes
tailscale_hostname=storageforge
tailscale_authkey_file=/root/ts-authkey
```

```bash
install -m 0600 /dev/null /root/ts-authkey && $EDITOR /root/ts-authkey          # the key, one line
curl -fsSL https://raw.githubusercontent.com/Cy3brnetics/StorageForge/main/install.sh | sh -s -- --answers /root/storageforge.answers --non-interactive
```

The keys are `dir`, `branch` (`release`, `main`, `mcp`, `proxy`, `mcp-proxy` or `sf-files`), `ref`, `postgres`, `localhost`, `port`, `auth_domain`, `auth_domains`, `display_name`, `logo`, `site_name`, `admin_user`, `admin_email`, `admin_password_file`, `features`, `auto_update`, `tailscale`, `tailscale_hostname` and `tailscale_authkey_file`; `yes` and `no` (or `true`, `false`, `on`, `off`, `1`, `0`) for the switches. Each value is checked as its option is.

- The file is read as text, never run as a script. Blank lines and lines starting with `#` are skipped, and a value may be put in quotes, which are not part of it. An unknown key, a key given twice or a value its option would refuse stops the installer before it changes anything, with the file and line.
- No password or key goes in it. A key such as `admin_password` or a value that looks like a Tailscale key is refused. `admin_password_file` and `tailscale_authkey_file` name files that hold one, on their first line; each must be yours or root's, and no one else may read or write it (mode 0600). `STORAGEFORGE_ADMIN_PASSWORD` and `STORAGEFORGE_TS_AUTHKEY` win over them, and `--tailscale-authkey-file` given as an option wins over `STORAGEFORGE_TS_AUTHKEY`. An option about Tailscale (`--tailscale-authkey-file`, `--tailscale-hostname`) wins over `tailscale=no` in the file.
- In a terminal, it asks the questions with the file's answers already chosen, as `--interactive` does. With `--non-interactive`, or with no terminal, it installs straight through.
- `edge=yes`, `domain`, `bind` and `edge_public` install SF Edge's controller alone ([SF Edge on its own](edge-standalone.md)), with `dir`, `branch`, `port`, `admin_user`, `admin_email` and `admin_password_file`; the StorageForge stack's keys and the `tailscale` ones are refused with it.
- `exit=yes`, `exit_token_file`, `exit_wg_port`, `exit_devices_port` and `exit_nameserver` install an SF Edge exit ([With install.sh](edge-exit.md#with-installsh)); the StorageForge stack's keys and the `tailscale` ones are refused with it.

Options go after `sh -s --`, for example `curl -fsSL …/install.sh | sh -s -- --branch mcp --localhost`. To read the script before it runs, download it first: `curl -fsSL …/install.sh -o install.sh && less install.sh && sh install.sh`. Then go on at [Back up the vault secret now](#back-up-the-vault-secret-now).

**The first admin and sign-in.** When the version installed signs in at the sign-in service (its `docker-compose.yml` needs `STORAGEFORGE_AUTH_DOMAIN`), the installer makes the admin there and nowhere else, with the password on stdin:

```bash
printf '%s\n' "$PW" | docker compose exec -T storageforge storageforge-index authelia user add NAME --role admin --email ADDR --password-stdin
```

It does not run `authelia init`: the container's entrypoint does at each start, before the app is healthy. The last steps say to open `https://<sign-in name>:<port>`, sign in and register a second factor (an authenticator app or a security key); the one-time code that confirms it is you is shown at `https://<sign-in name>:<port>/account/code`, and `authelia codes` reads it at the shell as a fallback. A release from before the sign-in service (0.6.11 and older) still gets a local account with `user add`.

**Without a password** (no `STORAGEFORGE_ADMIN_PASSWORD`, or an empty one at the question), the installer makes the admin from an invite link instead, at the same point, so the sign-in service still finds an account when it first starts:

```bash
docker compose exec -T storageforge storageforge-index setup invite NAME --role admin --email ADDR --qr
```

That is an account that cannot sign in until a password is set through the link. The last steps print the link, `https://<sign-in name>:<port>/invite/<token>`, with its QR code for a phone, and the web authority's fingerprint and download address (`tls state`, `/ca`). The link works once, for 7 days, and is shown only there. On it the admin installs the authority, chooses a password, then signs in and adds a second factor: the confirmation code the portal asks for is shown on the invite page, with nothing to read at the shell. The steps also give the command for a new link, should this one be lost or run out before it is used (the old one then stops working):

```bash
docker compose exec storageforge storageforge-index setup invite NAME --renew --qr
```

It works only for an account an invite made whose person has not set a password yet; it refuses any other account. If no link can be made, the steps say instead: with an account of that name already there from an invite, that `--renew` command; on a release from before invites, `authelia user add` as above. Without `--admin-user` at all, the last steps give the `setup invite admin --role admin --qr` command to run.

**An upgrade into the sign-in service** (run the installer again over an installation from before it) does the rest of [Moving to the sign-in service](operations.md#moving-to-the-sign-in-service) for you: it asks for the sign-in name (or takes `--auth-domain`, `.env`'s or the machine's), writes it, starts the new release, runs `authelia migrate` and then `docker compose restart authelia`. The last steps list the accounts that moved, those whose passwords could not carry over (the web UI kept scrypt hashes, which the sign-in service cannot read) with the command that gives each a new one, `authelia user passwd NAME`, and any not moved for want of a group. Security keys registered with the old sign-in cannot move: everyone registers a second factor again at their first sign-in. The certificate was made before and does not name the sign-in name, so they also show how to make a new one. It moves them whenever the sign-in service has no accounts yet, so a run that stopped half way is caught up by the next; an upgrade where it has some moves nothing.

### On a Proxmox VE host

Run as root on a Proxmox VE host, the installer puts StorageForge in a new LXC container instead of on the host. With questions, the first one is *This is a Proxmox VE host: into a new LXC container, or on the host itself?*, with the container chosen already; without questions the container is the default, and `--no-lxc` (answers key `lxc=no`) installs on the host as before. A host counts as Proxmox VE when `/etc/pve` is mounted and `pveversion` and `pct` are there, and the installer is not itself in a container. An installation already on the host (in the `--dir`, `/opt/storageforge` by default) is always updated where it is and never moved; giving it `--lxc` options then stops with a message.

What it does on the host, in order, saying each change as it makes it:

1. Loads the kernel modules Docker, WireGuard and nftables need in the container, which cannot load one itself (`wireguard`, `nf_tables`, `nft_chain_nat`, `nft_compat`, `xt_conntrack`, `xt_MASQUERADE`, `xt_addrtype`, `overlay`, and `tun` with Tailscale), now and at boot from `/etc/modules-load.d/storageforge.conf`.
2. With `--lxc-private` only: a private bridge, below.
3. Makes the container once: unprivileged, `features nesting=1,keyctl=1` so Docker runs in it, `onboot 1`, 2 cores, 4096 MB of memory, a 16 GB disk, host name `storageforge`, on `vmbr0` with DHCP, with the next free ID (`pvesh get /cluster/nextid`), from the newest `debian-13-standard` template (else 12) of `pveam available`, downloaded to a storage that holds templates. Its disk goes on `local-lvm`, else `local-zfs`, else the first active storage for containers. It is tagged `storageforge` and recorded in `/etc/storageforge-lxc/storageforge.conf`. With Tailscale it also gets `/dev/net/tun` (the `lxc.cgroup2.devices.allow: c 10:200 rwm` and `lxc.mount.entry` lines in `/etc/pve/lxc/<id>.conf`).
4. Installs `curl`, `git` and Docker with its compose plugin in the container, from Docker's Debian repository. The container needs the internet for that.
5. Pushes itself into the container (`pct push`, mode 0600, in `/root/.storageforge-install`) with every secret as a file of mode 0600, never on a command line: the admin's password and the Tailscale key, named in an answers file it pushes too. A logo and a local repository (a git bundle in `STORAGEFORGE_REPO`) go in the same way. Then it runs itself there with `pct exec`, with the same answers, `--non-interactive` and `--no-lxc`, so the run inside never makes a container of its own; its output is shown as it comes. The secrets are removed from that folder after the run, whether it worked or not.
6. Ends with the container's ID and address, and `pct enter <id>`: the commands the last steps print are run inside the container. It lists what it changed on the host, which `/etc/storageforge-lxc/host-changes` keeps too.

On the `proxy` branch, `--edge` puts SF Edge's controller in a container `sf-edge` (2048 MB), its page on the container's address, and `--exit` puts an exit in a container `sf-exit` (2048 MB), behind a private bridge when the host's address is public, with the host forwarding the exit's ports to it ([SF Edge: the exit](edge-exit.md#with-installsh)).

Run it again and it installs into the container it made, which is an upgrade there; it never makes a second one, and changes nothing on the host that is already as it should be. A container recorded but since removed is made again; a guest with the ID asked for that the installer did not make is never taken.

| Option | Answers key | Default |
| :--- | :--- | :--- |
| `--lxc` | `lxc=yes` | asked, or yes without questions |
| `--no-lxc` | `lxc=no` | |
| `--lxc-id N` | `lxc_id` | the next free ID |
| `--lxc-storage NAME` | `lxc_storage` | `local-lvm`, `local-zfs`, the first one |
| `--lxc-bridge NAME` | `lxc_bridge` | `vmbr0` |
| `--lxc-ip CIDR` | `lxc_ip` | DHCP |
| `--lxc-gw ADDR` | `lxc_gw` | none (with `--lxc-ip`) |
| `--lxc-cores N` | `lxc_cores` | 2 |
| `--lxc-memory MB` | `lxc_memory` | 4096 |
| `--lxc-disk GB` | `lxc_disk` | 16 |
| `--lxc-hostname NAME` | `lxc_hostname` | `storageforge` |
| `--lxc-private` | `lxc_private=yes` | no |
| `--lxc-private-net CIDR` | `lxc_private_net` | `10.89.0.1/24` |

The settings take effect when the container is made; a re-run says so and leaves an existing container as it is (`pct set` changes it).

**A private bridge** (`--lxc-private`) is for a host with one public address, which the container cannot share. The installer makes `vmbrN`, the first free `N` from 1, with `10.89.0.1/24` (`--lxc-private-net`) and no port, in `/etc/network/interfaces.d/storageforge`, adds `source /etc/network/interfaces.d/*` to `/etc/network/interfaces` when it has no such line, and applies it with `ifreload -a`. The container gets `10.89.0.2/24` (or `--lxc-ip` on that network) with this host as its gateway. The table `ip storageforge_lxc` masquerades the network out of the interface of the default route and, in its forward chain, lets replies and forwarded traffic in from there and drops anything else that would reach the bridge from outside; it is checked with `nft -c` before it is loaded, saved in `/etc/storageforge-lxc/lxc.nft` and loaded at each boot by `storageforge-lxc-firewall.service`, which touches no other table and so leaves `pve-firewall` alone. IPv4 forwarding is turned on, now and in `/etc/sysctl.d/90-storageforge-lxc.conf`. `vmbr0` and the host's own addresses are never changed. The web UI is then reached through the host, for example `ssh -L 8443:10.89.0.2:8443 root@<host>`.

**To remove it:** `pct destroy <id>`, then what `/etc/storageforge-lxc/host-changes` lists: `systemctl disable storageforge-lxc-firewall.service` and remove it, `/usr/local/sbin/storageforge-lxc-firewall`, `nft delete table ip storageforge_lxc`, `/etc/network/interfaces.d/storageforge` (then `ifreload -a`), `/etc/sysctl.d/90-storageforge-lxc.conf`, `/etc/modules-load.d/storageforge.conf` and `/etc/storageforge-lxc`. The installer has no uninstall of its own.

### Get the code

```bash
git clone https://github.com/Cy3brnetics/StorageForge.git
cd StorageForge/storageforge-indexer
git checkout v0.6.11                                           # a release; main is the latest
```

### Choose settings before the first start

Put settings in a file `.env` beside `docker-compose.yml`. One is required, the others are optional. Those worth deciding now:

```bash
# .env
STORAGEFORGE_AUTH_DOMAIN=storageforge.lan              # required: the name browsers open the web UI by, with a dot in it
# STORAGEFORGE_AUTH_DOMAINS=nas.example.org            # more names people sign in by, separated by commas
STORAGEFORGE_TLS_NAMES=storageforge.lan,10.0.20.10     # extra names and addresses for the web authority and its certificate
STORAGEFORGE_HTTPS_PORT=8443                           # the port the web UI is published on
# STORAGEFORGE_HTTPS_BIND=127.0.0.1                    # only this machine, for a reverse proxy in front
# STORAGEFORGE_PROXY_CONF=nginx-pq-only.conf           # refuse browsers and hosts without post-quantum key exchange
STORAGEFORGE_SCAN_INTERVAL=6h                          # rescan bound hosts this often (90m, 6h, 1d)
```

- **The proxy offers a post-quantum key exchange first** and still takes plain X25519 from older browsers and hosts, and P-384 or P-256 from FIPS-mode hosts that have no X25519, each recorded as classical. `nginx-pq-only.conf` refuses those; [Post-quantum TLS](operations.md#post-quantum-tls) says which clients that leaves out and how to check yours first.
- **`STORAGEFORGE_AUTH_DOMAIN` is required.** People sign in at the stack's sign-in service, and its cookie is for this name, so the web UI is opened by it, not by an address: put it in your DNS (or each browser machine's hosts file) and in `STORAGEFORGE_TLS_NAMES`. It needs a dot (`forge.home.arpa`, `storageforge.lan`). The stack does not start without it. For other names beside it, and the name on your tailnet, see [More than one sign-in name](#more-than-one-sign-in-name).
- **The certificate is made on the first start.** It names the machine's hostname and main address, plus `STORAGEFORGE_TLS_NAMES`, so set that first. To use your own certificate instead, see [Certificates](operations.md#certificates).
- **Every other setting** is in [Operations → Configuration](operations.md#configuration).

### Start it

```bash
docker compose up -d --build
docker compose ps
```

The first start runs the one-shot `init-secrets` service, then exits. It makes three things, each in a Docker volume:

- the vault secret, which unlocks the encrypted key vault;
- the session secret;
- the web authority and the certificate it signs (an install from before keeps its self-signed certificate until you switch: docs/operations.md, Certificates).

The `storageforge` service then writes the sign-in service's configuration, secrets and internal certificate (`authelia init`, at each start), and the `authelia` service starts once it is healthy.

Nothing is needed on the host for this, so a stack manager such as Portainer or Dockge can deploy the folder as it is.

**From a Git stack in Dockhand or Komodo** (or Portainer), point the stack at the repository and set:

| Field | Value |
|---|---|
| Repository | `https://github.com/Cy3brnetics/StorageForge` |
| Branch | a release tag of the branch you want to run (`refs/tags/v0.7.0`, `refs/tags/v0.7.0-mcp`…) where the tool takes a tag, or the branch itself (`main`, `mcp`, `proxy`, `mcp-proxy`, `sf-files`) to run what is being developed |
| Compose file path | `storageforge-indexer/docker-compose.yml` |
| Context directory | `./storageforge-indexer/` |
| Build images on deploy | on (`--build`): the images are built from the repository, not pulled |

- **Settings** go in the stack's environment variables, not a `.env` file: the tool has only the repository. [`.env.example`](../storageforge-indexer/.env.example) lists every one.
- **Scheduled sync and webhooks** redeploy on each push to the branch, so leave them off on `main` unless you want every commit; a migration runs on each new version.
- **The `docker compose exec …` commands below** run from the Docker host as `docker exec storageforge-storageforge-1 …` (`-it` where it prompts), or from the tool's terminal for the `storageforge` container. The stack names its project `storageforge`; if the tool names it after the stack instead, use that name.

**It worked if** `docker compose ps` shows `storageforge` and `proxy` running and healthy, `authelia` running, and `init-secrets` exited 0. To ask the app itself:

```bash
docker compose exec storageforge storageforge-index healthcheck
```

### Back up the vault secret now

Without the vault secret, the vault and every SSH key in it are lost. Backups never contain it, and `docker compose down -v` deletes it. Copy it somewhere that is not this machine, such as a password manager:

```bash
docker compose exec storageforge cat /run/sf-secrets/vault_secret
```

### Make the first admin

Accounts are the sign-in service's. Make the first one, in the group that gives `admin`, from an invite link:

```bash
docker compose exec storageforge storageforge-index setup invite admin --role admin --email you@example.org --qr
```

It prints a one-time link (and with `--qr` its QR code, for a phone): open it, and the page walks you through trusting the web authority, choosing a password and adding a second factor. The link works once, for 7 days (`--days`, 1 hour to 30 days); it is shown only now, and only its hash is kept. Lost it, or it ran out? `setup invite admin --renew --qr` gives a new one and ends the old one; it works only while the account is still an unused invite. Or make the account with a password straight away:

```bash
docker compose exec storageforge storageforge-index authelia user add admin --role admin --email you@example.org
# prompts for a password, 12 characters or more; --password-stdin reads it from a pipe instead
```

The sign-in service reads its users file again by itself. To name the site and set the vault to take only keys generated in it, also run `docker compose exec storageforge storageforge-index site init --name home`; see [Starting a new site](operations.md#starting-a-new-site).

### Sign in

Open the invite link, or `https://<STORAGEFORGE_AUTH_DOMAIN>:8443`. The browser warns about the certificate until the device trusts this server's web authority: install it once from the invite page, from **Setup**, or from `https://<STORAGEFORGE_AUTH_DOMAIN>:8443/ca` ([Certificates](operations.md#certificates)). Before you trust it, compare its fingerprint with the one the stack has:

```bash
docker compose exec storageforge storageforge-index tls state      # ca_fingerprint
docker compose logs init-secrets | grep -i fingerprint              # the same, from the first deploy
```

You are sent to the sign-in portal. Sign in as `admin`, then register a second factor when it asks: an authenticator app (TOTP) or a security key. There is no mail server: the sign-in service mails the one-time code that confirms it is you to the storageforge container itself, on the compose network, which keeps it in memory for a few minutes. With an invite link the code is shown on its page. For an account made with `authelia user add`, open `https://<STORAGEFORGE_AUTH_DOMAIN>:8443/account/code` in another tab, or ask the running server:

```bash
docker compose exec storageforge storageforge-index authelia codes
```

At the first admin's first sign-in the **Setup** page opens (later: **Admin → Setup**): the web authority, people in bulk by invite link (paste `name, email, role` lines; each gets a link to copy, show as a QR code or print), and servers in bulk. Each step can be skipped and come back to. From the shell, `setup invite NAME --role viewer` makes one invite, or `authelia user add NAME --role viewer` (or `--group GROUP`) an account with a password, each with the role they need. Which group gives which role is in **Audit → Roles**. See [The sign-in service](operations.md#the-sign-in-service) and [Administration](features/administration.md#accounts-and-sign-in).

## 3. Your first host

These steps are for one host, `nas-02` at `10.0.20.5`. They work the same for a fleet: bind a key to a network instead of one address.

### Make a scan account on the host

On the host, as root. The account needs no password and no sudo:

```bash
useradd --system --create-home --shell /bin/bash scan
install -d -m 0700 -o scan -g scan ~scan/.ssh
```

### Make a key in the vault and put it on the host

```bash
docker compose exec storageforge storageforge-index vault generate --name fleet
```

This prints the public key. Then either:

- **Append it to the host's `~scan/.ssh/authorized_keys`** (mode 0600, owned by `scan`).
- **Use Keys → Install on a host** in the web UI. It asks for that account's password once, confirms the host key with you first, installs the key, and checks that the key logs in.

### Bind it and scan

A binding says which hosts a key may reach, as which login. It can name one host, a glob or a CIDR:

```bash
docker compose exec storageforge storageforge-index vault bind --key fleet --host 10.0.20.0/24 --user scan
docker compose exec storageforge storageforge-index scan --host 10.0.20.5
```

The first scan pins the host's SSH key. A key that changes later is refused until a person confirms it.

**It worked if:**

- The scan ends with `ok` and a file count.
- The host appears in **Topology**, with its disks, filesystems and mounts.
- Searching for a file name you know on it finds it.

Bound hosts are rescanned every `STORAGEFORGE_SCAN_INTERVAL`. You can also scan from **Scans** in the web UI.

### Give it read-only scan access

A plain account sees only what it may read, so folders of other users show as unreadable. Read-only scan access lets the scan read everything without being root, and makes the key the host signs its scans with. It gives the scan account copies of `find` and `sha256sum` that can read any file and nothing more. Either:

- **Access → Set up read-only access** in the web UI. It asks you to confirm the host key, then takes a sudo password for that one session: the scan account's, or an admin's.
- **By hand,** from a machine where you can sudo on the host:

```bash
docker compose exec -T storageforge storageforge-index access script --host 10.0.20.5 | ssh admin@10.0.20.5 sudo sh
```

The script needs `setcap` (`libcap2-bin` on Debian and Ubuntu, `libcap` on Fedora and RHEL).

**It worked if** the next scan finds no unreadable folders, and `storageforge-index access signing` shows the host's last scan as signed. See [Scanning](scanning-and-search.md#unreadable-folders-and-read-only-access).

### Give it deploy access

Until now StorageForge only reads. To let it run plans, jobs, shares and tasks on the host, set up deploy access once. This makes:

- a `storageforge-deploy` account with no password;
- a runner, `storageforge-run`, which runs only scripts StorageForge signed in the last ten minutes, once each;
- a sudoers rule for that runner and nothing else.

Either:

- **Deploy → Set up…** in the web UI, with a sudo password for that one session. StorageForge then binds its deploy key and proves that a signed run works.
- **By hand:**

```bash
docker compose exec storageforge storageforge-index deploy setup-script > setup.sh
scp setup.sh admin@10.0.20.5: && ssh -t admin@10.0.20.5 sudo bash setup.sh
```

Then press **I ran it: test** in the Deploy panel.

**It worked if** the host shows `ready` under **Deploy**. Every deploy reports first, and changes only when you apply it. See [Deployments](deployments.md#setting-up-deploy-access).

### Scanning the Docker host itself

Connections from the container to the machine it runs on come in on the `br-sforge` bridge, not from the LAN. A firewall that allows SSH only from the LAN drops them, and those scans time out. With ufw:

```bash
sudo ufw allow in on br-sforge to any port 22 proto tcp
```

## 4. Optional parts

### libvirt hosts and VMs

A host running libvirt with deploy access is measured every 6 hours, or with **Infrastructure → Measure now**. Its VMs, snapshots, networks and pools then show under **Infrastructure → Workloads**. From there you can:

- take a snapshot of a VM, change it, copy it to another libvirt host, or create one from a cloud image;
- change the host's networks and pools.

Each of these is a plan step. See [VMs on libvirt](vms.md).

For snapshots that freeze a VM's filesystems first, install `qemu-guest-agent` in the guest. VMs made by **Create a VM here…** do this when **Install the guest agent** is ticked.

### The web console

A terminal in the browser on a host or VM: over SSH by LAN or Tailscale, or a VM's serial console.

1. **Bind a key for it,** apart from the scan key, as the account the terminal opens:

```bash
docker compose exec storageforge storageforge-index vault bind --key ops --host 10.0.20.5 --user admin --actions console
```

2. **Give `console.open` only to those who need it.** Admins have it. Each session asks for the password again.
3. **To keep recordings,** turn recording on in the console page's admin panel. It is off until then, and opening and closing each session is in the audit log either way.

See [Console](console.md).

### More than one sign-in name

People sign in by one name, `STORAGEFORGE_AUTH_DOMAIN`, unless you give more. There are two ways to:

- **`STORAGEFORGE_AUTH_DOMAINS`**: other names for this machine, on the same port, separated by commas, such as `nas.example.org,forge.office.example`. The installer's `--auth-domains` and its *More sign-in names* question write it.
- **`STORAGEFORGE_TS_DOMAIN`**: the stack's own full name on your tailnet, `<name>.<tailnet>.ts.net`, where [the tailscale container](#tailscale) serves the web UI on port 443. The installer writes it for you once the stack has joined. By hand, the container's log says the line to add:

  ```bash
  docker compose logs tailscale | grep STORAGEFORGE_TS_DOMAIN     # tailscale: STORAGEFORGE_TS_DOMAIN=storageforge.tail1234.ts.net
  echo STORAGEFORGE_TS_DOMAIN=storageforge.tail1234.ts.net >> .env
  docker compose up -d
  ```

  It is the name the tailnet gave the node, which is not always the one you asked for (a second `storageforge` on a tailnet is `storageforge-1`), so it is read, never worked out. The proxy answers this name only on the listener the tailscale container reaches (8444, not published), never on the LAN port, and the container does not serve the web UI on the tailnet at all while `.env` names another node: renamed in the admin console, or joined again as `storageforge-1`, the old name may be another machine's by now, and a sign-in by it must not reach this stack. The log says so, with the line to put in `.env`; the installer puts it there on its next run. A rename while the container runs is noticed within seconds, and serving starts again once `.env` matches.

What each name gets, and what holds for all of them:

- **Its own address, portal and session.** `https://<name>:<port>` for the LAN names, `https://<name>` for the tailnet's. A browser that is not signed in is sent to the portal on the name it came by. Signing in at one name does not sign you in at another: the sign-in cookie is for that one name. The accounts, passwords and second factors are the same everywhere, except a security key (WebAuthn), which browsers tie to the name it was registered at: register it at each name you use it at, or use an authenticator app.
- **A name is a name with a dot in it**: no address, no wildcard (`*.home.lan`). No name may be inside another (`a.sf.home.lan` beside `sf.home.lan`), as the outer one's cookie would be sent to both. A tailnet name is one machine's full name, never the tailnet itself (`tail1234.ts.net`), whose cookie every machine on the tailnet would be sent. At most 16 names, each up to 253 characters. A name that breaks a rule stops the deploy at `init-secrets`, with the reason in its log, before anything starts.
- **The certificate** the stack makes names `STORAGEFORGE_AUTH_DOMAIN` and `STORAGEFORGE_AUTH_DOMAINS`. A certificate made before a name was added does not name it, and `docker compose logs init-secrets` says so at each deploy: [make a new one](operations.md#certificates), or accept the browser's warning for that name. The tailnet's name is served with Tailscale's certificate, which browsers trust.
- **Any other name, and any address, signs nobody in.** A page opened by one is sent to `https://<STORAGEFORGE_AUTH_DOMAIN>:<port>`, and the API there answers 421. What hosts post with their own token (job, schedule and security reports), the health check and the signed network directory still answer by any address.
- **A change takes a deploy**: `docker compose up -d` after editing `.env` makes the server, the sign-in service and the proxy again with the new names. `docker compose exec storageforge storageforge-index authelia names` lists the addresses people sign in at.

The details of what is checked are in [Security](security.md#the-sign-in-proxy).

### Tailscale

**The stack on your tailnet.** Give the stack a Tailscale auth key and it joins your tailnet itself: the web UI is then also served at `https://storageforge.<your-tailnet>.ts.net` with a certificate browsers trust, and StorageForge reaches hosts by their Tailscale (100.x) address over the tailnet, while LAN hosts stay on the LAN. The Docker host does not need Tailscale.

1. In the Tailscale admin console, turn on MagicDNS and HTTPS certificates, and make an auth key (reusable is not needed: the node is kept in the `sf-tailscale` volume after the first start; tag it if your ACLs use tags).
2. Give the stack the key. With a deploy tool that only has the repository (Dockhand, Portainer, Komodo), set `STORAGEFORGE_TS_AUTHKEY=tskey-auth-…` in the stack's environment, deploy once, then remove it and deploy again: the node is kept in the `sf-tailscale` volume, and `docker inspect` shows the key for as long as it is set. Where compose runs on the Docker host, a file only root can read is better:

   ```bash
   sudo install -m 0600 /dev/stdin /etc/storageforge/ts-authkey <<<'tskey-auth-…'
   echo 'STORAGEFORGE_TS_AUTHKEY_FILE=/etc/storageforge/ts-authkey' >> .env
   docker compose up -d
   ```

   `STORAGEFORGE_TS_HOSTNAME` changes the name (default `storageforge`).
3. `docker compose logs tailscale` says where the UI is, or why not. Without a key the container joins nothing and waits.

The installer does steps 2 and 3 for you: the Tailscale question, or `--tailscale-authkey-file FILE` ([Every option](#every-option)). It keeps the key in `DIR/secrets/ts-authkey`, root's and mode 0600, and prints the address on the tailnet once the node has joined. You can delete that file, and the `STORAGEFORGE_TS_AUTHKEY_FILE` line, once it has: the node is in the volume. **People sign in at the tailnet address too**, once the stack knows its name there: the installer reads the name the node reports, writes it to `.env` as `STORAGEFORGE_TS_DOMAIN`, starts the stack again once to take it, and prints both addresses in its last steps. By hand, it is one line from the container's log: [More than one sign-in name](#more-than-one-sign-in-name). Until then a browser at the `ts.net` address is sent to the LAN name. The session there is its own: a sign-in on the LAN does not carry over to the `ts.net` name, nor the other way.

What it does and does not do:

- It runs in a `tailscale` container that shares the server's network, as the remote-node tunnel does. Only that container holds `NET_ADMIN`; the server keeps none. It takes no subnet routes, no exit node and no tailnet DNS, so a host on the LAN is reached the LAN way and compose's own names keep working. Add tailnet hosts by their 100.x address: tailnet names are not resolved inside the stack.
- From the tailnet only the web UI comes in. A chain on `tailscale0` drops everything else, such as the server's own plain-HTTP port. Who may open the UI at all is your tailnet's ACLs, then StorageForge's sign-in.
- The UI is still served on the LAN at port 8443. `STORAGEFORGE_HTTPS_BIND=127.0.0.1` keeps it to this machine and the tailnet.
- People who come in over the tailnet are logged and rate-limited under the server's own address, since the tailnet connection reaches the proxy from inside the stack. Sign-in limits per account still apply.
- With `docker/egress-firewall.sh`, tailnet traffic leaves over UDP: add `41641/udp 3478/udp` to `STORAGEFORGE_EGRESS_PORTS` for direct connections, or it falls back to Tailscale's relays over 443.
- To leave the tailnet, remove the node in the admin console, take the `STORAGEFORGE_TS_DOMAIN` line out of `.env`, then `docker compose down` and `docker volume rm storageforge_sf-tailscale`.

**Joining managed hosts to a tailnet.** To join hosts to a tailnet with a plan step, keep the auth key in the vault rather than in a plan:

```bash
docker compose exec -T storageforge storageforge-index vault secret-add tailscale-key < key.txt     # one line: the auth key
```

Then add a **Join a tailnet** step to a plan. See [Secrets for plan steps](security.md#secrets-for-plan-steps).

### Alerts

Under **Deploy → Reporting and alerts**, set:

- **Report URL:** the address hosts use to report job runs back, such as `https://storageforge.lan:8443`.
- **Alert channel:** ntfy, Gotify or a webhook.

Then press **Test**. See [Reporting, alerts and drift](deployments.md#reporting-alerts-and-drift).

### Backups of StorageForge itself

A backup of the essentials runs nightly at 03:00 into the `backups` volume, and the newest 14 are kept. Copy them off the machine, together with the vault secret you saved. Restoring is in [Operations → Backups](operations.md#backups), and a full rebuild elsewhere in [Disaster recovery](disaster-recovery.md).

### Remote nodes

For hosts StorageForge cannot reach directly, such as one behind NAT, a node there connects out through a tunnel. See [Remote nodes](remote-nodes.md).

### PostgreSQL

SQLite is the default and suits most sites. For very large indexes, build with `--build-arg EXTRAS=postgres` and set `STORAGEFORGE_DB=postgresql://user@host/storageforge`. With Docker, the overlay does both and adds a PostgreSQL container:

```bash
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

Give both files to every `docker compose` command afterwards. See [Operations → PostgreSQL](operations.md#postgresql).

## 5. Without Docker

For development, or a machine without Docker. You need Python 3.10 or later and the OpenSSH client, **9.0 or later**. Every SSH connection StorageForge opens uses [post-quantum key exchange](security.md#post-quantum-key-exchange): 8.5 is the floor (it has `sntrup761x25519`), 9.9 adds `mlkem768x25519`, and RHEL 8 (8.0), Ubuntu 20.04 (8.2) and Debian 11 (8.4) have neither. Under the default `strict` policy an older client refuses every connection, to every host, and `serve` says so in one warning when it starts. Upgrade OpenSSH there, or use the Docker image, which has 10.6p1.

```bash
cd StorageForge/storageforge-indexer
python3 -m venv .venv && . .venv/bin/activate
pip install .                                                   # or: pip install '.[postgres]'
export STORAGEFORGE_VAULT_SECRET="$(openssl rand -base64 48)"   # keep it: it unlocks the vault
export STORAGEFORGE_SESSION_SECRET="$(openssl rand -base64 48)"
storageforge-index vault init
storageforge-index serve --listen 127.0.0.1 --port 8080
```

- **Signing in** takes a proxy in front that asks a sign-in service and sets `Remote-User` and `Remote-Groups` itself, as the stack's nginx and Authelia do (`docker/nginx-http.conf`; `storageforge-index authelia init` writes an Authelia configuration you can use), and sends the proxy's secret: see [The proxy in front, and its secret](#the-proxy-in-front-and-its-secret) below. With nothing in front, nobody is signed in, and `serve` says so when it starts; `storageforge-index breakglass` with `STORAGEFORGE_BREAKGLASS_SOCKET` set gives an admin session over a Unix socket.

- **The database** is `~/.local/share/storageforge/index.db`.
- **The session secret:** without `STORAGEFORGE_SESSION_SECRET`, everyone is signed out at each restart.
- **Plain HTTP** is fine on loopback only. For anything else, put a TLS proxy in front and set `STORAGEFORGE_COOKIE_SECURE=1`, `STORAGEFORGE_PROXY_HOPS=1` and `STORAGEFORGE_PROXY_HOST` to the proxy's address (`127.0.0.1` when it runs on the same machine, which needs the proxy's secret below), so nothing else can claim a client address.
- **The TLS key exchange of each session** (the sidebar's post-quantum badge, the sign-in audit, the hosts listed by the group of their reports) is known only when your proxy sets `X-SF-TLS-Group` and `X-SF-TLS-Protocol` itself and you set `STORAGEFORGE_PROXY_TLS_HEADERS=1`. For nginx that is two `proxy_set_header` lines, in [Post-quantum TLS](operations.md#post-quantum-tls). Without them it shows as "not known", which is what you want from a proxy that passes a client's own headers on.

### The proxy in front, and its secret

The app believes who is signed in (`Remote-User`, `Remote-Groups`) only from a proxy it trusts, and **trusts none by default**. On one machine the proxy reaches the app over loopback, which every other program there can use too, so the proxy also proves itself with a secret it sends in `X-SF-Proxy-Auth`. Without the secret, `serve` refuses to trust loopback and says so when it starts ([Security](security.md#the-sign-in-proxy)).

Make the secret once, as the account that runs StorageForge, and give the proxy the line that sends it:

```bash
install -d -m 0700 ~/.config/storageforge
openssl rand -base64 48 | tr -d '\n' > ~/.config/storageforge/proxy_auth && chmod 0600 ~/.config/storageforge/proxy_auth
# nginx: one line it includes (root reads it; nobody else may)
printf 'proxy_set_header X-SF-Proxy-Auth "%s";\n' "$(cat ~/.config/storageforge/proxy_auth)" \
  | sudo install -m 0600 -o root -g root /dev/stdin /etc/nginx/storageforge-proxy-auth.conf
# Caddy, instead: a snippet it imports (the caddy user reads it)
printf '(sf_proxy_auth) {\n\theader_up X-SF-Proxy-Auth "%s"\n}\n' "$(cat ~/.config/storageforge/proxy_auth)" \
  | sudo install -m 0640 -o root -g caddy /dev/stdin /etc/caddy/storageforge-proxy-auth.caddy
```

Then start the app with the proxy named and the secret:

```bash
export STORAGEFORGE_PROXY_HOST=127.0.0.1 STORAGEFORGE_PROXY_HOPS=1 STORAGEFORGE_COOKIE_SECURE=1
export STORAGEFORGE_AUTH_PROXY_SECRET_FILE=~/.config/storageforge/proxy_auth
storageforge-index serve --listen 127.0.0.1 --port 8080
```

In both examples Authelia runs on this machine at `https://127.0.0.1:9091`, with the configuration `storageforge-index authelia init --domain sf.home.lan` writes (its portal under `/authelia`, TLS with the certificate in `authelia/tls/authelia.crt`), and the web UI is `https://sf.home.lan`. **nginx** (with `auth_request`, as in `docker/nginx-http.conf`):

```nginx
server {
    listen 443 ssl;
    server_name sf.home.lan;
    ssl_certificate     /etc/ssl/sf.home.lan.crt;
    ssl_certificate_key /etc/ssl/sf.home.lan.key;
    ssl_protocols TLSv1.3;

    location = /_authz {                 # Authelia says who the browser is
        internal;
        proxy_pass https://127.0.0.1:9091/authelia/api/authz/auth-request;
        proxy_ssl_trusted_certificate /var/lib/storageforge/authelia/tls/authelia.crt;
        proxy_ssl_verify on;
        proxy_ssl_name authelia;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-Method $request_method;
        proxy_set_header X-Original-URL https://$http_host$request_uri;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-SF-Proxy-Auth "";
    }
    location /authelia {                 # the portal
        proxy_pass https://127.0.0.1:9091;
        proxy_ssl_trusted_certificate /var/lib/storageforge/authelia/tls/authelia.crt;
        proxy_ssl_verify on;
        proxy_ssl_name authelia;
        proxy_set_header Host $http_host;
        proxy_set_header X-Original-URL https://$http_host$request_uri;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-SF-Proxy-Auth "";
    }
    # what hosts post with their own token, the health check and the signed directory: no sign-in, no identity
    location ~ ^/(api/(jobs/report|jobs/state|scheduler/report|security/report)|healthz|sfnet/directory\.json)$ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Remote-User "";
        proxy_set_header Remote-Groups "";
        proxy_set_header Remote-Name "";
        proxy_set_header Remote-Email "";
        include /etc/nginx/storageforge-proxy-auth.conf;
    }
    location / {                         # everything else: signed in, or sent to the portal
        auth_request /_authz;
        auth_request_set $sf_user $upstream_http_remote_user;
        auth_request_set $sf_groups $upstream_http_remote_groups;
        auth_request_set $sf_name $upstream_http_remote_name;
        auth_request_set $sf_email $upstream_http_remote_email;
        auth_request_set $sf_signin $upstream_http_location;
        error_page 401 =302 $sf_signin;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Remote-User $sf_user;
        proxy_set_header Remote-Groups $sf_groups;
        proxy_set_header Remote-Name $sf_name;
        proxy_set_header Remote-Email $sf_email;
        include /etc/nginx/storageforge-proxy-auth.conf;
        proxy_read_timeout 35m;
        proxy_buffering off;
    }
}
```

**Caddy** (2.6 or later, whose `forward_auth` removes a client's own copy of each header it copies):

```caddyfile
import /etc/caddy/storageforge-proxy-auth.caddy

sf.home.lan {
    @open path /healthz /sfnet/directory.json /api/jobs/report /api/jobs/state /api/scheduler/report /api/security/report
    handle /authelia* {
        reverse_proxy https://127.0.0.1:9091 {
            header_up -X-SF-Proxy-Auth
            transport http {
                tls_trusted_ca_certs /var/lib/storageforge/authelia/tls/authelia.crt
                tls_server_name authelia
            }
        }
    }
    handle @open {
        reverse_proxy 127.0.0.1:8080 {
            header_up -Remote-User
            header_up -Remote-Groups
            header_up -Remote-Name
            header_up -Remote-Email
            import sf_proxy_auth
        }
    }
    handle {
        forward_auth https://127.0.0.1:9091 {
            uri /authelia/api/authz/forward-auth
            copy_headers Remote-User Remote-Groups Remote-Name Remote-Email
            header_up -X-SF-Proxy-Auth
            transport http {
                tls_trusted_ca_certs /var/lib/storageforge/authelia/tls/authelia.crt
                tls_server_name authelia
            }
        }
        reverse_proxy 127.0.0.1:8080 {
            import sf_proxy_auth
        }
    }
}
```

`header_up` and `proxy_set_header` replace whatever the client sent in `X-SF-Proxy-Auth`, so only the proxy's value reaches the app. Change the paths to yours: `/var/lib/storageforge/authelia` is the folder `STORAGEFORGE_AUTHELIA_DIR` names.

**Or a Unix socket** instead of loopback, when the proxy is the only one that should reach the app at all: `serve --listen unix:/run/storageforge-web/web.sock` makes the socket 0660, and whoever can open it is believed as the proxy, with no secret needed (set one as well if you like). Make its folder the app account's, in the proxy's group, and closed to everyone else: `sudo install -d -m 2750 -o $USER -g www-data /run/storageforge-web` (the setgid bit gives the socket that group; `/run` is emptied at boot, so make it then too, for example with the systemd-tmpfiles line `d /run/storageforge-web 2750 storageforge www-data -`). Then `proxy_pass http://unix:/run/storageforge-web/web.sock;` in nginx, or `reverse_proxy unix//run/storageforge-web/web.sock` in Caddy.

## 6. Upgrade

```bash
cd StorageForge/storageforge-indexer
git fetch --tags && git checkout v0.6.11          # the release you want
docker compose up -d --build
```

- **Before an upgrade,** read its *Upgrade notes* in the [changelog](../CHANGELOG.md). Some ask you to run a host's access script again.
- **A fix that is not released yet:** run the installer again with `--ref COMMIT` (a commit or tag on one of the repository's branches; not with `--branch`), or check that commit out above instead of a release. The same goes for SF Edge: `install.sh --edge --ref COMMIT` for the edge controller, `install.sh --exit --ref COMMIT` for an exit ([the exit](edge-exit.md#with-installsh)).
- **The upgrade to the sign-in service** is easiest with the installer: run it again (below). By hand, see [Upgrading to the sign-in service](#upgrading-to-the-sign-in-service).
- **Migrations** run on start, and the web UI is unavailable while they run.
- **To be told about releases, or have them installed,** see [Updates](operations.md#updates).
- **Images** are tagged by version, so `--build` makes the new ones.

### Upgrading to the sign-in service

From the release that brings the sign-in service, the stack does not start without `STORAGEFORGE_AUTH_DOMAIN`, and the web UI's own accounts have to move into it.

**With the installer:** run it again, as you installed (`curl -fsSL …/install.sh | sh`, or with your options and `--auth-domain NAME`). It asks for the sign-in name, writes it, starts the new release, moves the accounts (`authelia migrate`), restarts the sign-in service and lists what you still have to do, as [above](#it-asks-or-it-is-told).

**By hand,** in the installation's `storageforge-indexer` folder:

```bash
echo STORAGEFORGE_AUTH_DOMAIN=sf.home.lan >> .env              # the name browsers will open it by, with a dot; also in your DNS
git fetch --tags && git checkout vX.Y.Z && docker compose up -d --build
docker compose exec storageforge storageforge-index authelia migrate --dry-run
docker compose exec storageforge storageforge-index authelia migrate
docker compose restart authelia
docker compose exec storageforge storageforge-index authelia user passwd NAME   # for each account migrate lists as not carried over
```

Then open `https://sf.home.lan:8443`, sign in and register a second factor; the one-time code is at `https://sf.home.lan:8443/account/code` (or `docker compose exec storageforge storageforge-index authelia codes`). Add the name to `STORAGEFORGE_TLS_NAMES` and make a new certificate ([Certificates](operations.md#certificates)) for browsers to stop warning about the name.

**With automatic updates on** (`--auto-update`), set `STORAGEFORGE_AUTH_DOMAIN` in `.env` before the release arrives, then move the accounts as above once it is installed: an automatic update does not move them. Without the setting:

- `storageforge-update` from this release on refuses a release whose compose files need a setting `.env` does not have: it checks out nothing, exits with status 3, writes the reason to `.git/storageforge-update.refused` (shown by `storageforge-update check`) and to the system log at priority `err` (`journalctl -t storageforge-update`), and the running release keeps running. It installs the release at the next run after the setting is there.
- The `storageforge-update` of an older release does not know this. Compose refuses the new release while reading its files, before any container is changed, with a message naming `STORAGEFORGE_AUTH_DOMAIN`; the script then checks out the release before and starts it again, and tries again at the next timer. Set the name, or turn the timer off (`systemctl disable --now storageforge-update.timer`) and upgrade with the installer.

## 7. Remove

- **From each host,** remove deploy access first: **Deploy → Remove**, or run the `--remove` script. Then remove read-only access (`access script --remove`) and the scan account.
- **From the StorageForge machine:**

```bash
docker compose down        # keeps the volumes: the index, the vault and its secret
docker compose down -v     # also deletes them, with no way back
```

## When something does not work

[Troubleshooting](troubleshooting.md) covers:

- starting up: a locked vault, the certificate warning, keys not imported;
- scanning: a host key mismatch, unreadable folders, the delete guard;
- plans and deploys: the password asked again, a plan already running.

`docker compose logs storageforge` shows the server's own log. The host's side of every deploy is in `/var/log/storageforge/` on that host.
