# Roadmap part A: 1.0.x to 1.5.0, integrations you can change

From 1.0.x to 1.5.0, StorageForge has one theme: **everything it knows about other people's software becomes data that an admin can read, understand and change.** That means how to write a WireGuard config, which NFS export options exist, which packages a distro calls what, how to parse `zpool status`, which SSH key exchanges count as post-quantum, and where the Proxmox API keeps a field. Today that knowledge is written into the code, and a new upstream release means a new StorageForge release. After 1.5.0 it lives in versioned **integration profiles**, shown and edited in the admin UI. A profile update reaches installs without a code release, an admin can adapt StorageForge to a stack it was never shipped for, and every command and file StorageForge puts on a host can be traced to the profile lines that made it.

This is part A of two. [Part B](roadmap-2.0.0.md) (1.5.x to 2.0.0) is the clean-room rewrite in Rust. Part A prepares for it: the profiles become the data both editions read, and 1.5.0 ends with a spec sheet for every feature and a conformance suite that the rewrite is built against. [The head maintainer's brief](HEAD_MAINTAINER.md) says how both are kept from 2.0.0.

Written on 2026-12-13 from an audit of `origin/main` at `becfd131` (0.6.13 and after). The owner's direction that day: find everything that might change in future (WireGuard and NFS configs were the examples), make it alterable in the admin UI to match future software stacks and technologies, and so give admins more control over their systems and a better understanding of them. Python is the stable prototype; the Rust edition is the permanent one (the owner, 2026-12-13).

**Before part A:** the owner patches the bugs the audit found ([bug log](docs/bug-log-2026-12-13-integrations-audit.md)), and 1.0.0 is released. What goes between 0.7.0 and 1.0.0 is not on this page.

## How to read this

An item is `XP` and a number. A **Status** cell is the ledger: whoever finishes an item writes the commit that finished it. A **(B)** after an item marks a security boundary (section 5): it is a major checkpoint before it merges. There are no time estimates on this page, by the owner's choice. The [appendix](#appendix-the-inventory) is the inventory the audit made: about 160 places where the code holds knowledge of a third-party tool. Each one names the version that moves it into a profile.

## 1. What the audit found

The audit read the networking, storage, backup, crypto, OS, runtime, platform API and Toolbox code. In short:

1. **Tool knowledge lives in Bash strings inside Python.** Command lines, config file text and output parsers are raw strings, filled in by 141 `@NAME@` replacements across 44 files and by f-strings. There is no template engine. A changed flag needs a code release.
2. **Output parsers seldom check the tool's version.** Where they handle two versions, they guess from the shape (Headscale's two key spellings, Nebula's list-or-object output, RouterOS `:serialize` falling back to `terse`). Only cloudflared, NetBird and NVMe check `--help` for the flag they need. Text output is parsed where JSON exists (`zpool status` has `-j` from OpenZFS 2.3, as do `smartctl -j` and the backup tools' `--json`).
3. **One concept has many copies.** The post-quantum KEX list sits in Python, in generated shell, in a static `sshd_config` and in the crypto inventory. TLS groups are in five places, privileged groups in four, package maps in five (`NEEDS`, `PKG_ADD`, `CIFS_KERNEL`, ClamAV's names, `pkglist`). Systemd units are written inline in about 25 modules. NTS servers appear three times.
4. **Values already deployed freeze.** A script on a host keeps the algorithm list or command it was generated with. Nothing in it says which version of that knowledge it carries.
5. **Policy is code.** Certificate lifetimes, key sizes, the WebAuthn algorithm, the KDF parameters, sudoers lines, legacy cipher sets, export option allow-lists: none can be overridden.
6. **The settings are scattered.** About 60 setting keys in 37 modules, in a key-to-JSON table with no schema, no history and no central list, plus 86 `STORAGEFORGE_*` environment variables read ad hoc.

What already exists, and what part A builds on:

| Mechanism | Where | What part A takes from it |
| :--- | :--- | :--- |
| **Cloud-init templates**: immutable versions with sha256, author and note, plans pinning `NAME@VERSION:SHA`, root-reaching parts behind `hosts.command` | `cloudinit_store.py`, migration 078 | The version store and the pinning, almost as they are |
| **Toolbox catalog**: data never code, signed manifest with a serial that can't roll back, operator-signed custom entries, signatures checked on every read, risk labels | `toolbox.py`, `catalog/` | Profile packs, signing, signers, risk labels. Its gap: `catalog/release_signers` holds no key yet |
| **Share drivers**: a declared field schema and a written driver interface | `netshares.py` | The field schema for profile inputs |
| **Backup tools**: one table both the Python and the generated `bk_*` Bash come from, with version floors as data | `backuptools.py` | The shape of a tool profile; it is the first module that is nearly one already |
| **Network transports**: per-platform pager, prompt and cipher data | `nettransport.py` `PROFILES` | The shape of a device profile |
| **Feature switches** and **branding** | `features.py`, `branding.py` (Admin → Features) | The admin UI pattern for server-wide choices, and the settings registry's first users |
| **Design versions**, **host config captures** | `design_versions.py`, `hostconfig.py` | Diff and restore in the UI |
| **Signed deploys**, the hash-chained audit log, named permissions with risk | `deploy.py`, `vault.py`, `permissions.py` | Unchanged: every profile change is audited and permissioned, and what reaches a host is still a signed deploy |

## 2. Integration profiles

A **profile** is a versioned, signed or authored document that says how StorageForge works with one outside thing at one range of its versions. It holds knowledge, never logic: **the step decides what to do, the profile says how this tool at this version does it.** Looking before acting, reporting first, the rollback and the three locks on destructive steps stay in code, where they are tested once for every tool.

### 2.1 Families

| Family | Describes | Examples |
| :--- | :--- | :--- |
| **tool** | A program on a host, at a version range | `wireguard-tools`, `nfs-utils`, Samba, targetcli, nvme-cli, OpenZFS, restic, Borg 1.x, Borg 2, Kopia, rclone, chrony, nftables, ufw, firewalld, Tailscale, NetBird, Nebula, cloudflared, smartmontools, ClamAV |
| **os** | A distribution family and release range | Debian 12/13, Ubuntu 24.04+, RHEL-like 9/10, openSUSE Leap 16, Arch, Alpine, Proxmox VE, TrueNAS SCALE: package manager, init system, paths, privileged groups, kernel module packages, `sshd_config.d` support |
| **policy** | A security policy, with floors | SSH key exchange and host key algorithms, TLS groups and suites, certificate lifetimes, key sizes, KDF parameters, password and session rules, WebAuthn algorithms, legacy cipher sets for old devices |
| **api** | A platform API, at a version range | Proxmox VE, Backup Server, Datacenter Manager, TrueNAS, Xen Orchestra, Portainer, Komodo, Dockhand, Pangolin; on `proxy`, the DNS providers and the PowerDNS-compatible API |
| **device** | A network device's dialect | RouterOS 6 and 7, OpenWrt fw3 and fw4, OPNsense, pfSense, Cisco IOS; new ones such as IOS-XE and NX-OS come as profiles |
| **image** | An OS image or installer the VM and OS-install steps fetch | The cloud image and ISO catalogs, with URLs, checksum sources and osinfo ids |
| **channel** | A notification channel | ntfy, Gotify, webhook, PagerDuty, SMS; new ones such as Matrix or email come as profiles |

The Toolbox catalog stays as it is: an entry says how to install and run a program. A tool profile says how StorageForge drives that program once it is there. An entry may name the profile that drives it.

### 2.2 What a profile holds

| Part | Holds | Rules |
| :--- | :--- | :--- |
| **Header** | id, family, `applies_to` (the upstream version range, or distro and release), revision, `source` (the upstream document and the date it was read), lab status (*lab-tested* with the tier, or *not lab-tested*) | A released revision never changes; a change is a new revision |
| **detect** | How to tell the version: a probe (an argv) and a parse rule | Read during scans, never by a separate connection |
| **packages** | The package names per package manager, and fallbacks (EPEL, backports) | Replaces `NEEDS`, `PKG_ADD`'s fallbacks, `CIFS_KERNEL`, and the per-module tables |
| **commands** | Named argv templates (`create_export`, `reload`, `status_json`) | Always an argv list, never a shell string. Each placeholder is typed |
| **files** | Config file templates (`exports.d` line, `smb.conf` share, `wg-quick` interface, Nebula `config.yml`, a systemd unit) | Written in Jinja, within StorageForge's subset (2.3), escaped by the file's syntax |
| **parsers** | How to read the tool's output: JSON path, key and value, table columns, a section splitter (`@@section`), or a regular expression with named groups | Regular expressions run with a time limit, in a linear-time engine. A parser returns a typed record, or a named error |
| **defaults** | Ports, paths, MTU, timeouts, retention, ranges | Each with a type and the range an admin may set it to |
| **explain** | One or two plain sentences for each command and file: what it does on the host, and why | Shown in the UI next to everything the profile makes (2.5) |
| **tests** | Golden cases: recorded tool output in, expected record out; inputs in, expected file or argv out | A profile can't be saved or shipped unless its tests pass |

Each field of the schema is marked by the schema, never by the profile's author, as **plain** or **boundary**. Boundary fields are the ones that give access, hold keys or decide crypto: KEX lists, certificate lifetimes, sudoers lines, privileged groups, firewall table priorities and default policies, export options such as `no_root_squash` and `sec=`, CHAP and DH-CHAP settings, LUKS ciphers, the agent's runtime commands.

### 2.3 Templates people already know

Profiles use languages admins already know, never one of StorageForge's own (the owner, 2026-12-13: "so users don't have to relearn what they already know", and later: "it doesn't have to be Ansible, it can be any of them, just not a 100% custom one"). The rule is the requirement, and the choice below follows from it: any established, documented language with its own users qualifies, and Jinja is picked over the others for one reason, that both editions can render it byte for byte with maintained engines. If that stops being true, another established language replaces it (decision A-D1), never a homegrown one.

**The documents are YAML**, as Ansible playbooks and the Toolbox catalog are. **The file templates are Jinja**, the template language of Ansible (and of Salt and many others): `{{ value }}`, `{% if %}`, `{% for %}`, filters with `|`. An admin who has written an Ansible template can read and edit a profile's templates on sight.

Why Jinja and not Terraform's templates. Terraform's `templatefile` syntax (`${ }`, `%{ if }`) is HCL's, and HCL has no maintained template evaluator for Python. Jinja has an evaluator on both sides that two editions can render byte for byte with: **Jinja2** in Python, already in StorageForge's dependencies through Flask, and **MiniJinja** in Rust, written by Jinja2's own author to be compatible with it. Terraform users are met elsewhere: the Terraform and Puppet exports StorageForge already makes read their values from the same profiles, and an operator can bring a value from a Terraform variable file into a profile's inputs (XP-97).

What StorageForge adds to Jinja, and what it takes away:

1. **A defined subset** (XP-04), listed in the contract: the statements (`if`, `elif`, `else`, `for`, `set`, comments, whitespace control), the tests, and a short list of filters, with every case in it covered by a golden test that both engines must pass. Templates are checked when saved, and one that uses anything outside the subset is refused with the line and the reason.
2. **No reach outside the profile.** Neither engine gets a loader, so `include`, `import` and `extends` have nothing to load. The values given to a template are plain data (text, numbers, booleans, lists, maps) built from typed, checked inputs, never program objects. That leaves Jinja's sandbox nothing to guard, as well as running inside it (Jinja2's `SandboxedEnvironment` in Python, MiniJinja's empty environment in Rust).
3. **Escaping by the file's syntax, always.** Each file template declares its syntax (`shell-word`, `ini`, `exports`, `smb`, `nft`, `yaml`, `systemd`, `xml`). Every `{{ }}` output passes through that syntax's escaper on the way out (Jinja2's `finalize` and MiniJinja's formatter do this in each engine), so a template author can't forget it. A raw output exists only in shipped profiles, and only in a boundary field. Every value has also passed the identifier rules of [concepts rule 6](docs/concepts.md#the-rules) before it gets there.
4. **Filters for the work,** added through Jinja's own filter mechanism, as Ansible adds its own, so the language stays Jinja: `shell_quote`, `ini_value`, `nft_set`, `cidr`, `octal`, `bool_word` (`yes`/`no`, `true`/`false`, `1`/`0`), and the escapers by name, implemented once per engine and tested together.

Parsers are written the way Ansible users already know them too: JSON paths where the tool has JSON output, named capture groups otherwise.

### 2.4 Principles

1. **What lands on a host stays whole** ([concepts rule 16](docs/concepts.md#the-rules)). Profiles are rendered on the controller into the same self-contained scripts as today. A host never fetches a profile. Every generated script records each profile it used as `id@revision:sha` in its header.
2. **Plans pin profiles** as cloud-init steps pin templates. The plan hash includes the pins, so a deployed plan still means what it meant. A newer profile shows on the deployed thing as *profile update available*, with the diff of what would change on the host. It is never redeployed silently.
3. **Resolution is visible.** A host's scan gives its OS and tool versions. StorageForge matches each to a profile by `applies_to`, and the admin can pin a profile for a site, a host or a plan. When nothing matches, a boundary profile is refused with the reason. For a plain profile, the admin may choose the nearest, labelled *not lab-tested for this version*. StorageForge never guesses silently.
4. **Three sources.** *Shipped* profiles are release-signed and read-only. *Operator* profiles are copies an admin made and edited, recorded with author and note. *Imported* profiles are signed by a key in the profile signers list, like Toolbox signers. A shipped update never overwrites an operator's profile: it is offered as a three-way diff.
5. **Boundary fields have floors.** A shipped policy profile carries the floor (the PQ directive's hybrids, the shortest key, the weakest cipher allowed). An operator can go above a floor freely. Going below one needs `integrations.boundary`, step-up, and a written reason, and it becomes a recorded exception in the crypto inventory and the security page, as the PQ exceptions are today.
6. **Behaviour is unchanged by default.** A shipped profile that replaces code reproduces today's output byte for byte, proved by a golden test of the generated scripts before and after. The only exception is a fix that is its own commit with its own changelog line.
7. **Everything is audited and permissioned.** New permissions: `integrations.view`, `integrations.manage` (plain fields, medium risk) and `integrations.boundary` (high risk, can lead to root). Every save, pin, import and pack update is an audit row.
8. **One format for both editions.** The profile format, the Jinja subset and the golden tests are specified in the contract (part B, section 4). The Python engine is their first implementation, and the Rust edition's is the second.

### 2.5 In the admin UI

A new section, **Admin → Integrations**, gated per permission like the others:

- **Compatibility**: hosts against tools, with the version each scan found, the profile matched, and whether it is lab-tested. Unmatched and pinned cells stand out. This is the page that answers "what is StorageForge assuming about my machines".
- **Profiles**: each family and its profiles, with source, revision, lab status, where used (hosts, plans, deployed jobs) and *update available*.
- **Profile page**: the explain view first (every command and file in plain words), then the fields as a form built from the schema, the raw document, the history with diffs, and **Test**, which runs the golden tests and any sample output the admin pastes.
- **Preview on a host**: render what the profile would write and run on a chosen host, from that host's last scan, without connecting to it. It shows the diff against what is there now when StorageForge deployed it.
- **Updates**: the profile packs received, what each changes, and which deployed things it would touch. Applying one makes a plan, never a deploy.
- **System settings**: the settings registry (XP-05), one page for what today is scattered over the Deploy, Console, Admin and Security pages and environment variables, with history.

On each plan step, a **Why** link names the profile and lines each command and file came from.

## 3. Rules for the release

1. **The owner's bug log is patched first,** and 1.0.0 is released.
2. **Each item passes its own tests, the profile golden tests and the light block before its commit,** and each version passes light, medium and heavy on SQLite and PostgreSQL before its tag.
3. **A move from code to a profile changes no output** (principle 6). Its commit includes the before and after comparison of the generated scripts it touches.
4. **A fix is its own commit,** apart from the move that exposed it, with a test that failed before it.
5. **Old names stay where tests or other modules use them,** as a one-line alias, until nothing reads them.
6. **Each version's lab run covers the families it moved,** since generated scripts change their source even when their text doesn't. Nothing is *lab-tested* without it.
7. **Each version writes the spec sheets for the features it touched**, to the template in [part B, section 3](roadmap-2.0.0.md#3-the-spec-sheet), so that 1.5.0's handover is a finish, not a start.
8. **Base work goes to `main`** and merges out. Profiles for SF Edge's integrations (nginx and ModSecurity, CRS, Authelia, acme.sh, the DNS providers, workerd) go to `proxy`, and the MCP server's to `mcp`.
9. The version, the changelog heading and the tags come last. Signing the tags and pushing a release are the owner's.

## 4. Versions and checkpoints

Checkpoints are as in [roadmap.md](roadmap.md#versions-and-checkpoints): a minor checkpoint is a commit, a major checkpoint stops and tells the owner. The order goes from the engine, to the families everything else stands on (the OS), to the network and the storage, with policy and APIs last, when the engine has carried every plain family.

| Version | Theme | Minor checkpoints, a commit each | Major checkpoints |
| :--- | :--- | :--- | :--- |
| **1.0.x** | Groundwork, no behaviour change | XP-01 to XP-06 | The format (XP-03, XP-04) and the decisions in section 6, before 1.1.0 starts |
| **1.1.0** | The engine, the Integrations page, and the first two profiles: WireGuard and NFS | XP-10 to XP-21 | The profile store and the signing of profile packs (B) · the lab run of WireGuard and NFS · the release |
| **1.2.0** | Hosts: operating systems, packages, init, users, runtimes, VMs | XP-30 to XP-41 | Sudoers and privileged groups (B) · the agent's runtime knowledge (B) · the lab run of every distro in the lab · the release |
| **1.3.0** | Networks: the StorageForge network, overlays, tunnels, firewalls, time and DNS, network devices | XP-50 to XP-64 | The sf0 and overlay key steps (B) · the firewall writers (B) · the network lab tiers · the release |
| **1.4.0** | Storage and data: shares, pools, block, backup, scanning | XP-70 to XP-85 | iSCSI and NVMe-oF auth, LUKS, SFTP chroots (B) · the share, pool and backup lab tiers · the release |
| **1.5.0** | Policy, platform APIs, channels, and the handover to part B | XP-90 to XP-105 | Every policy profile and its floors (B) · the API connection kind (B) · the handover (XP-100 to XP-105) · the full audit and lab · the release, which starts part B's feature freeze |

## 1.0.x: Groundwork

No user sees a difference, apart from the fixes in the bug log.

| Item | What | Status |
| :--- | :--- | :--- |
| **XP-01** | One source for each duplicated concept, still in code: the PQ KEX list (`pqpolicy`, the job-script copy, `docker/tunnel/sshd_config` generated at build from the same list, the inventory), TLS groups (`pqtls`, `tlspeers`, `cryptoinventory`, both nginx files generated from one table), privileged groups (one list with a reason per group, used by `authkeys`, `sfagent`, host users and the agent through its manifest), the package maps (`NEEDS`, `PKG_ADD`, `CIFS_KERNEL`, ClamAV, `pkglist`, `access`, `steps_infra`), the NTS servers, the snapshot name format (`shares.py` and `tasks.py`), the rsnapshot config (B-05), `zpool create` in Bash and Ansible | open |
| **XP-02** | One systemd unit and timer builder, replacing the inline `[Unit]` text in about 25 modules, with the hardening directives in one place. Output byte for byte the same | open |
| **XP-03** | The profile format, as a spec in `docs/superpowers/specs/`: the families, the parts, plain and boundary fields, resolution, pinning, the three sources, packs and their signing, with the decisions in section 6 asked | open |
| **XP-04** | The Jinja subset, as a spec (2.3): the statements, tests and filters allowed, the escapers for each file syntax, the errors on save, and a conformance list of cases both Jinja2 and MiniJinja must render byte for byte. Includes a check that Jinja2 and MiniJinja agree on every case before the subset is fixed | open |
| **XP-05** | The settings inventory: every settings key and `STORAGEFORGE_*` variable, its type, default, range, who reads it, and whether it belongs in the settings registry, a profile, or stays an install-time variable | open |
| **XP-06** | The version stamp: every generated script, unit and job conf records the StorageForge version and, from 1.1.0, its profile pins in its header, so a scan can tell what a host is carrying | open |

## 1.1.0: The engine and the first two profiles

| Item | What | Status |
| :--- | :--- | :--- |
| **XP-10** | The profile store: profiles and their immutable versions (sha256, author, note, source), soft delete, limits, modelled on `cloudinit_store`. Migrations for SQLite and PostgreSQL (B) | open |
| **XP-11** | The schema checker: each family's JSON Schema, plain and boundary fields, types and ranges. A profile that fails is refused with the field and the reason | open |
| **XP-12** | Jinja2 set up to the subset (XP-04): no loader, plain data, the escaping `finalize`, the filters, the save-time check. The parser engine (JSON path, key and value, columns, sections, time-limited regular expressions), with the golden test runner | open |
| **XP-13** | Resolution: from a host's scan to a profile per family, with site, host and plan pins, the refusal for boundary profiles, the labelled nearest match for plain ones | open |
| **XP-14** | Plan pins: steps that use a profile pin `id@revision:sha`, the plan hash includes it, and *profile update available* on deployed plans, with the host-side diff | open |
| **XP-15** | Profile packs: a signed, serial-numbered bundle of shipped profiles, verified on every read, never rolled back, as the Toolbox catalog is. The release key's public half goes into the signers file of both the catalog and the packs (B) | open |
| **XP-16** | Permissions `integrations.view`, `integrations.manage`, `integrations.boundary`, the step-up on boundary saves, and the audit rows | open |
| **XP-17** | **Admin → Integrations**: Compatibility, Profiles, the profile page (explain, form, raw, history, Test), Preview on a host, Updates (2.5) | open |
| **XP-18** | **Admin → System settings**: the settings registry from XP-05, typed, validated, with history, and the existing settings cards moved there with links left where they were. Feature switches and branding join it | open |
| **XP-19** | **The WireGuard profile** (`wireguard-tools`, wg-quick): the interface and peer file text, `wg` commands, the `wg show` parsers, the PSK hook, packages, defaults (port, MTU, keepalive, key directory). `steps_infra.py`'s `wg-*` steps and `sfcontroller`'s LINK read it. Byte-for-byte output | open |
| **XP-20** | **The NFS profile** (`nfs-utils` / `nfs-kernel-server`): export option allow-list and presets, the `exports.d` line, `exportfs` commands, unit names, ports, the client fstab options, NFS versions. `shares.py`'s NFS parts read it. Byte-for-byte output | open |
| **XP-21** | The Why link on plan steps, for the steps XP-19 and XP-20 moved | open |

## 1.2.0: Hosts

| Item | What | Status |
| :--- | :--- | :--- |
| **XP-30** | OS profiles for every distro in the lab and the ones `pkglist` knows: package manager and its flags, exit codes and refresh commands (`updates.py`), init system, the paths that differ (`sudoers.d`, `sysctl.d`, `sshd_config.d` and whether `Include` works, `chrony` conf dirs, `mdadm.conf`, OVMF firmware), the nologin path, the UID floor | open |
| **XP-31** | Package names move from the code tables (XP-01's single source) into tool profiles, with apk added where Alpine is reached (B-08) | open |
| **XP-32** | Sudoers lines and privileged groups as boundary fields of the OS profiles, with the reason for each (B) | open |
| **XP-33** | Systemd units from XP-02 rendered from a `systemd` profile, and an `openrc` profile for the steps that already support OpenRC | open |
| **XP-34** | Host users' account tools (`useradd`, `usermod`, `chpasswd`, `smbpasswd`, `pdbedit`) as a tool profile, with the tdbsam assumption stated | open |
| **XP-35** | Container runtimes: Docker and Podman `--format` strings, compose file names, socket paths, the daemon.json keys and driver lists (`steps_dockerd`), Docker's repository and key fingerprints (`steps_runtime`, a boundary field) | open |
| **XP-36** | LXC, Incus and Proxmox `pct` and `qm`: config key parsers, disk bus names, NIC models | open |
| **XP-37** | The agent's runtime detection and its nft table and chain names, given to it in its signed manifest from the OS and runtime profiles, instead of compiled in. Needs an agent release and its re-signed image (B) | open |
| **XP-38** | Image profiles: the cloud image and ISO catalogs (`steps_vm.IMAGES`, `steps_vmiso`), with each image's checksum source, so a new Debian or Ubuntu release is a pack update | open |
| **XP-39** | The cloud-init schema snapshot (`cloudinit_keys.py`) as a dated profile, so it follows cloud-init releases | open |
| **XP-40** | SELinux and AppArmor names (`steps_mac.py`) in the OS profiles | open |
| **XP-41** | The Why link for every step 1.2.0 moved | open |

## 1.3.0: Networks

| Item | What | Status |
| :--- | :--- | :--- |
| **XP-50** | The StorageForge network's defaults as a profile: interface name, port, port range, keepalive, candidate IPv4 and ULA ranges, the CGNAT rule, NAT probe tools and STUN servers (editable, so a site can use its own) | open |
| **XP-51** | The LINK script and the roaming directory pull: the directory format version and the link version read from the profile, and IPv6 accepted (B-06) (B) | open |
| **XP-52** | Tailscale: install source (a pinned signed repository in place of an unpinned install script piped to `sh`, decision A-D7), `up` flags per client version, `status --json` fields, service names (B for the auth key handling) | open |
| **XP-53** | Headscale, NetBird, ZeroTier: CLI words and flags per version (B-09), JSON field maps, status words | open |
| **XP-54** | Nebula: the config template, the certificate format with a v2 profile beside v1, port and paths (B: the CA) | open |
| **XP-55** | strongSwan, OpenZiti, and the overlay interface-name rules, so a new client's interfaces are named, not guessed | open |
| **XP-56** | cloudflared and newt: flags, token files, config shape, the secret-word list for redaction | open |
| **XP-57** | Firewall writers: nftables, iptables (legacy and nft), ufw, firewalld as tool profiles. Backend detection order, table names and priorities, rollback timer, and the parsers of each one's output (B) | open |
| **XP-58** | The controller's egress firewall gets an nftables path beside `DOCKER-USER`, chosen by profile (B-10) (B) | open |
| **XP-59** | Time and DNS: chrony and NTS servers and conf dirs, the resolved stub followed (B-07) | open |
| **XP-60** | SNMP and LLDP: `snmpwalk` and `lldpctl` as tool profiles, credentials through a config file (B-01) | open |
| **XP-61** | Network device profiles: RouterOS 6 and 7, OpenWrt fw3 and fw4, OPNsense, pfSense, Cisco IOS. Transport (pager, prompt, legacy ciphers as a boundary field), read commands, parsers, rollback method, refusal words. The transpiler's ten targets read their attribute tables from the profiles (B: writing to devices) | open |
| **XP-62** | Host network config readers (netplan, networkd, NetworkManager, ifupdown) and `ip -j` / `ss` / `bridge` as tool profiles | open |
| **XP-63** | On `proxy`: SF Edge's nginx with ModSecurity and CRS, Authelia, acme.sh, the DNS providers, the PowerDNS-compatible API and workerd, as profiles | open |
| **XP-64** | The Why link for every step 1.3.0 moved | open |

## 1.4.0: Storage and data

| Item | What | Status |
| :--- | :--- | :--- |
| **XP-70** | NFS, completed: `nfs.conf`, turning v3 off on a server, NFS over TLS (`xprtsec=`) as a new option where the version allows it | open |
| **XP-71** | Samba: the `smb.conf` share template, the VFS chain, shadow copy settings, `server smb encrypt`, min protocol and signing as policy fields, the credentials file, unit names and ports | open |
| **XP-72** | iSCSI (targetcli, open-iscsi) and NVMe-oF (nvmet configfs, nvme-cli): command grammar, output parsers, kernel and tool version gates as data, IQN and NQN prefixes (decision A-D6), CHAP and DH-CHAP and TLS settings (B) | open |
| **XP-73** | NBD, GlusterFS (with upstream's maintenance status in its header), virtiofs, WebDAV, SFTP (the chroot drop-in, B), S3 and rclone (backends, cache modes, version gates, PQ key exchange) | open |
| **XP-74** | The block-share format step (`blkid` exit codes, `mkfs` flags per filesystem): as data, while the three locks stay in code | open |
| **XP-75** | OpenZFS: `zpool status -j` parsed where the version has it, the text parser kept as the older profile; `zpool create` defaults | open |
| **XP-76** | btrfs, mdadm, LVM, LUKS (cipher, PBKDF and sector size as boundary fields, B), wipe methods (B-02 decided), `mkfs` flags | open |
| **XP-77** | Snapshot tools: rsnapshot (one template, B-05), snapper, their discovery | open |
| **XP-78** | Backup tools: `backuptools.py`'s tables become the restic, Borg 1.x and Kopia profiles, with their version floors | open |
| **XP-79** | **A Borg 2 profile** beside Borg 1.x, the first new version a profile brings without new code in the step: Borg 2's commands and repository format, refused today | open |
| **XP-80** | Discovery and takeover of backups made by hand (borgmatic, resticprofile, autorestic, Kopia policies): the config field allow-lists and redaction words as data (B: redaction) | open |
| **XP-81** | The scan's `find` format gets a version field, and the filesystem type lists (pseudo, network, FUSE) become a profile | open |
| **XP-82** | Disk health: `smartctl` device types (B-11), the attributes and thresholds as fields | open |
| **XP-83** | ClamAV and YARA: package and unit names, flags, output parsers, signature age | open |
| **XP-84** | Job schedule and timer defaults (`RandomizedDelaySec`, `Nice`, IO class, the check calendar) as settings | open |
| **XP-85** | The Why link for every step 1.4.0 moved | open |

## 1.5.0: Policy, APIs, channels, and the handover

| Item | What | Status |
| :--- | :--- | :--- |
| **XP-90** | **SSH policy**: KEX, host key and cipher lists, the version gates of the `ssh-pq-kex` step, the legacy device set, the remedy text, the CA's and certificates' lifetimes and key types. Floors from the PQ directive (B) | open |
| **XP-91** | **TLS policy**: groups and suites for the controller's nginx (both config files rendered from it), outbound TLS (`tlspeers`), the platform API floor (B) | open |
| **XP-92** | **Key and password policy**: key types and sizes, KDF parameters (new vaults; old ones keep theirs), password length, session limits, WebAuthn algorithms (EdDSA added beside ES256), secret generators (B) | open |
| **XP-93** | The crypto inventory reads the policy profiles, and every operator choice below a floor is listed there as an exception | open |
| **XP-94** | **Platform API profiles**: auth scheme, prefix, endpoints and field maps per API version, the permission guide and the privilege names per version (`apiguide`), so a new Proxmox, TrueNAS or Xen Orchestra release is a pack update (B) | open |
| **XP-95** | Notification channels as profiles: request shape, auth, secret fields; Matrix and SMTP as the first two added without new code | open |
| **XP-96** | The Toolbox's code-side schema (`PMS` with apk, the Quadlet template) read from profiles | open |
| **XP-97** | Import and export of operator profiles, signed, between installs (decision A-D5). Values for a profile's inputs taken from an Ansible variables file or a Terraform `.tfvars` file, so an existing inventory can fill them | open |
| **XP-98** | The Why link everywhere, and the Compatibility page complete for every family | open |
| **XP-100** | **Handover: the contract repository** made, with the profile format, the Jinja subset, every shipped profile and its golden tests (part B, section 4) | open |
| **XP-101** | **Handover: a spec sheet for every feature**, finishing what rule 7 wrote in each version. `docs/capabilities.md` is the checklist, and `docs/features/` gains the missing pages (Toolbox, agent, enclave, platform APIs, network devices, post-quantum, workloads, cloud-init) | open |
| **XP-102** | **Handover: the API contract**, an OpenAPI description of every route, its permission and its errors, checked against the running server in CI | open |
| **XP-103** | **Handover: the data contracts**: every stored format a second edition must read to import an install (tables, plan and design formats, the audit chain, the vault's sealed formats through the enclave), and every wire format (the agent's, the enclave's, the sfnet directory's, signatures) | open |
| **XP-104** | **Handover: the conformance suite**, written from the spec sheets, run green against the Python edition on all four branches, in CI and in the lab | open |
| **XP-105** | The 1.5.0 audit to the audit rules, its fix round, the full suites on both databases, the full lab, and the release. Part B's feature freeze starts here | open |

## 5. Security boundaries

Everything marked (B) stops and tells the owner before it merges, as a security boundary did in every roadmap before this one. In short: the profile store and packs (whoever can change a profile can change what runs as root on every host), sudoers and privileged groups, the agent's manifest, key steps for sf0 and the overlays, firewall writers, device writes, storage authentication, LUKS, the SFTP chroot, every policy profile, and the API connection kind.

Two lines part A doesn't cross:

1. **A profile can't add a step.** It fills in how an existing step does its work. A new kind of thing on a host is still code, reviewed as code.
2. **A profile can't reach the controller.** Templates get no loader and only plain data, and rendered output goes only into the signed script for the host.

## 6. Decisions for the owner

| # | Question | Recommendation |
| :--- | :--- | :--- |
| **A-D1** | The template language | Decided by the owner, 2026-12-13: any existing language people know, never a custom one. Jinja (Ansible's, Salt's), in a defined subset, with YAML documents (2.3), chosen because both editions have a maintained engine for it. Terraform's HCL templates looked at and not chosen: no Python evaluator. Reopen only if Jinja loses that property, and replace it with another established language |
| **A-D2** | May an operator change boundary fields at all | Yes, above the shipped floors freely; below them only with `integrations.boundary`, step-up, a reason, and a visible recorded exception |
| **A-D3** | A host whose tool version no profile covers | Refuse for boundary profiles; for plain ones, offer the nearest, labelled *not lab-tested for this version* |
| **A-D4** | Profile packs between releases | Offered to the admin as an update with its diff; applied automatically only for plain profiles, and only when the admin turns that on |
| **A-D5** | Sharing operator profiles between installs | Signed export and import in 1.5.0. No public marketplace |
| **A-D6** | Identity prefixes (the iSCSI IQN with its `2026-11` date, the NVMe NQN, `storageforge-*` unit names, `sf-` tags) | Editable for new installs only; an existing install keeps its own, since cleanup and takeover find things by them |
| **A-D7** | Tailscale's install on a host (today `tailscale.com/install.sh` fetched with `curl` and piped to `sh`) | Move to the distro packages from Tailscale's signed repository with its key pinned in the profile, like Docker's |
| **A-D8** | Where SF Edge's own integration profiles live | On `proxy`, in the same store, shown in the same page |

## Appendix: the inventory

What the audit found, grouped by profile, with the version that moves it. Paths are under `storageforge-indexer/storageforge_index/` unless they start with `storageforge-indexer/`. Line numbers are as of `becfd131` and drift. **B** marks a boundary field.

### Networks (1.3.0 unless shown)

| Profile | What is in code today | Where | B |
| :--- | :--- | :--- | :--- |
| wireguard-tools (1.1.0) | wg-quick interface text, `wg genkey` under umask, `wg-quick@` units with a fallback, the PSK hook working around wg-quick's `#` and `save`, `wg show` text parsers, `wg-quick save`, key rotation files, the package list without apk | `steps_infra.py:335-344, 639-830`, `inframeasure.py:131-142` | B |
| sfnet | `sf0`, port 51903, range 52000-59999, keepalive 25, candidate IPv4 and ULA ranges, the range rule, the LINK script's IPv4-only checks (B-06), directory format 1, NAT probe tools and STUN servers | `sfnet.py:37-126, 520-580`, `sfcontroller.py:51, 204-335`, `sfnetwork.py` (`NAT_PROBE_SH`) | B |
| hub forwarding | `sysctl.d/90-storageforge-*`, table `inet storageforge_hub` | `steps_infra.py:849-880` | B |
| tailscale | `install.sh` fetched with `curl` and piped to `sh`, unpinned, `tailscale up` flags, `BackendState` read with sed, service names, `status --json` fields | `steps_tailscale.py:27-71`, `overlays.py:145-184` | B |
| headscale | `preauthkeys create --user NAME` (B-09), two JSON spellings, `docker exec` wrapping | `overlaykeys.py:32-35, 372-421`, `overlays.py` | B |
| netbird, zerotier | status regexes, `--setup-key-file` gate, JSON fields with two schemas, status words, install hints | `steps_overlay.py:63-160`, `overlays.py:188-240` | B |
| nebula | v1 certificates only, `/etc/nebula`, port 4242, the whole `config.yml` (MTU 1300, relays, punchy, firewall), the unit, `nebula-cert print -json` in two shapes | `nebulaca.py:9-253, 370-390`, `steps_overlay.py:171-230`, `overlays.py:266-283` | B |
| overlay names | interface-name patterns for eight clients, CGNAT | `overlays.py:24-35` | |
| strongswan, openziti | `swanctl` text parsers, `swanctl.conf` template, identity path | `overlays.py:368-434, 577-590`, `steps_overlay.py:234` | |
| cloudflared, newt | `--token-file` gate, token path, newt's JSON config, redaction words | `steps_tunnels.py:14-150`, `tunnels.py:17-30` | B |
| agent tunnel | Noise protocol name, prologue, port 7843, beat, state format | `agenttunnel.py:41-56`, `agent/src/tunnel.rs`, `wire/src/noise.rs` | Stays code: it is our own protocol, versioned by its prologue |
| firewalls | backend order, `storageforge_rules` at -150 and `storageforge_shares` at -190, rich rules, `ufw insert 1`, `DOCKER-USER` with `--ctorigdstport`, the rollback timer, the parsers of `nft -j`, `iptables-save`, `ufw status verbose`, `firewall-cmd --list-all-zones` | `steps_infra.py:52-200`, `firewall.py:22-440`, `inframeasure.py:34-49`, `secscripts.py:45-88, 451-490` | B |
| agent firewall | `sfagent0`, `inet storageforge_agent`, `SF_AGENT_*` chains (1.2.0, XP-37) | `agent/src/runtime.rs:163-300` | B |
| egress firewall | iptables into `DOCKER-USER` only (B-10), `br-sforge`, the `ufw allow in on br-sforge` hint | `storageforge-indexer/docker/egress-firewall.sh`, `keyinstall.py:156` | B |
| routeros | menu paths with wifi and wireless, `:serialize` with `terse` fallback, `latest-version`, backup-and-scheduler rollback with `dont-encrypt=yes`, refusal words | `routeros.py:18-370`, `netdevice.py:496-540` | B |
| openwrt, opnsense, pfsense | `ubus` and `uci`, fw4 and fw3, `config.xml` paths, reload commands, `ifconfig` and `pfctl` parsers | `openwrt.py`, `pfsense.py`, `netdevice.py:594-641` | B |
| cisco | IOS commands only, error and secret regexes, version regex | `cisco.py:15-386` | |
| transports | pager and prompt regexes, `terminal length 0`, the legacy algorithm set | `nettransport.py:35-68` | B |
| transpiler | ten emitters: RouterOS attributes, `uci batch`, fw4 zones, networkd, `nmcli` | `rostranspiler.py` | B |
| host network | `ip -j`, `bridge -j`, `ss`, `lldpctl -f json`, `resolv.conf` (B-07), netplan, networkd, NetworkManager, ifupdown paths | `netfacts.py:20-211`, `netconfig.py:24-42`, `infragraph.py:114-116` | |
| chrony | conf dirs, `server … iburst nts`, NTS servers in three places, status parsing | `steps_infra.py:623-635, 1569`, `secplus.py:421`, `secscripts.py:161-163, 691-694` | B |
| snmp | `snmpwalk` flags, community `public` default, secrets on argv (B-01) | `snmp.py:16-199` | B |
| devices | platforms, default ports, read intervals | `netdevice.py:29-95` | |

### Storage and data (1.4.0 unless shown)

| Profile | What is in code today | Where | B |
| :--- | :--- | :--- | :--- |
| nfs (1.1.0, completed 1.4.0) | default options and presets (one with `no_root_squash`), option allow-list without `xprtsec=`, v3 as a boolean, `exports.d` path, `exportfs`, unit names, ports, `fsid=` for FUSE, takeover editing `/etc/exports` | `shares.py:34-42, 264-276, 632, 856-862, 1310-1402` | B |
| samba | the share template and VFS chain, `recycle:*`, `shadow:*`, snapdirs, the `include` line, minimal `[global]`, `testparm`, `samba_share_t`, unit names and ports, `smb encrypt`, the client fstab and credentials file | `shares.py:54-171, 1427-1550`, `tasks.py:978` | B |
| host users (1.2.0) | `smbpasswd`, `pdbedit` (tdbsam), `usermod -L -e 1`, `chpasswd`, UID floor, nologin path | `hostusers.py` | B |
| scriptkit packages (1.2.0) | `NEEDS` without apk (B-08), `PKG_ADD` flags and EPEL list, `CIFS_KERNEL`, `findmnt --verify` parser | `scriptkit.py:514-657` | B |
| iscsi | IQN prefix, targetcli grammar and tree parsers, TPG attributes, CHAP by pipe, initiator name regexes, the client unit | `share_iscsi.py:25-271` | B |
| nvme-of | NQN prefix, nvmet configfs layout, kernel 5.0 / 6.0 / 6.7 gates in text, nvme-cli 2.10 gate, TLS and DH-CHAP, port 4420, the unit | `share_nvme.py:25-302` | B |
| block shares | blank check by `blkid -p` exit code, `mkfs.ext4 -q` or `mkfs.xfs -q` | `blockshares.py:11-25` | B (destructive) |
| nbd, gluster, virtiofs | nbd-server INI, port 10809, IP allow-list; Gluster ports, brick range, `force` retry on an error string; libvirt XML, virtiofsd paths | `share_nbd.py`, `share_gluster.py`, `share_virtiofs.py` | B for NBD |
| webdav, sftp, s3, rclone | `rclone serve webdav`, port 8088; the SFTP chroot drop-in and `Include` need, sshfs options; bucket and key regexes, port 9000; rclone backends, cache modes, mount flags, `rclone obscure`; version gates 1.61 and Go 1.24 | `share_webdav.py`, `share_sftp.py`, `share_s3.py`, `rclone.py`, `share_rclone.py` | B |
| zfs | `ashift=12`, placeholder properties, `zpool status -P` read by indentation, `zpool create` in Bash and Ansible | `changes.py:136, 1863-1871, 2187-2192`, `steps_pools.py:41-92` | B (destructive) |
| btrfs, mdadm, luks, mkfs, wipe | `mdadm --detail` text, metadata 1.2, `mdadm.conf` location; `luksFormat --type luks2` with no cipher or PBKDF choice; `mkfs` flags; `nvme-sanitize` running `nvme format -s 1` (B-02), `shred` passes, `sgdisk --zap-all` | `steps_pools.py:135-269`, `steps_md.py:16-64`, `changes.py:1423-1430`, `steps_storage.py:21-141` | B (destructive) |
| snapshots | rsnapshot keys and two templates (B-05), snapper configs and timers | `snapfind.py:37-61`, `snapjobs.py`, `jobscript.py:785-790`, `moves.py:1567-1575` | |
| restic, borg, kopia | backends and their credential names, retention flags, compression lists, ID regexes, the Borg archive name, floors (restic 0.14, Borg 1.2 and not 2, Kopia pinned exactly), address grammars, the full command words, the text parsers | `backuptools.py:34-830` | B |
| backup schedules | schedule words, the check calendar, timer and service templates | `backupjobs.py:31-32`, `jobs.py:54, 435-440` | |
| backup discovery | borgmatic, resticprofile, autorestic and Kopia field allow-lists, search paths, the redaction regex, adoption templates, the takeover marker | `backfind.py`, `backadopt.py`, `backtakeover.py` | B (redaction) |
| controller backup | file prefixes, timestamp format, AES-GCM | `backup.py` | B, stays code |
| scan | `FIND_FORMAT` with no version field, filesystem type lists, default excludes, private `find` and `sha256sum` copies, `lsblk` and `findmnt` columns, uutils differences | `stream.py:12`, `remote.py:31-415` | B (the capability copies) |
| sync | `FICLONE` per architecture, sha256 or blake3 | `syncindex.py:19-55` | |
| smartmontools | `smartctl -j -a` without `-d` (B-11), bad attributes, thresholds, `btrfs scrub` text | `health.py:12-124` | |
| clamav, yara | paths, schedule, package and unit names, `clamscan` text parsing, the `freshclam.conf` patch, signature age; the YARA invocation | `clamav.py`, `secplus.py:1335-1416` | B |

### Hosts (1.2.0)

| Profile | What is in code today | Where | B |
| :--- | :--- | :--- | :--- |
| package managers | managers and their install, simulate, refresh, list and upgrade commands, zypper exit codes, `--force-confold` | `pkglist.py:25-285`, `updates.py:28-136`, `access.py:61-66`, `steps_infra.py:585-598` | |
| docker repositories | apt and rpm key fingerprints, repository layout, RHEL-like ids, per-distro choices | `steps_runtime.py:28-206` | B |
| images | cloud images and ISOs with URLs and checksum sources, `LIKE_ARCH`, `NO_NETPLAN`, OVMF paths | `steps_vm.py:31-117, 451`, `steps_vmiso.py:26-70`, `steps_osinstall.py:52` | B (integrity) |
| cloud-init | the schema key snapshot, refused headers and key lists | `cloudinit_keys.py:13-17`, `cloudinit_extra.py:27-46` | B |
| sudoers and groups | `sudoers.d` drop-ins, `NOPASSWD` lines, `useradd --system`, four privileged-group lists (B-03) | `deploy.py:243-264`, `sfagent.py:71, 158-239`, `moves.py:1394`, `authkeys.py:22`, `agent/src/host.rs:20-22` | B |
| systemd units | inline unit and timer text in about 25 modules | `scheduler.py:1232`, `moves.py`, `share_*.py`, `secplus.py`, `steps_tunnels.py` | Partly |
| mac | SELinux types, `semanage` package, AppArmor abstractions | `steps_mac.py:30-42` | B |
| runtimes | Docker and Podman `--format` strings, compose names, label and daemon.json allow-lists, sockets, log and storage drivers, the runtime list, LXC keys, PVE disk buses, NIC models, VM defaults, the agent's compiled detection | `runtimes/docker.py`, `runtimes/guests.py`, `steps_dockerd.py`, `steps_runtime.py`, `steps_kvm.py:778-779`, `steps_vm.py:108-117`, `agent/src/runtime.rs:44-84` | Partly |
| self-update | update URL, interval, tag regex | `selfupdate.py:26-32` | |

### Policy, APIs, Toolbox and build (1.5.0)

| Profile | What is in code today | Where | B |
| :--- | :--- | :--- | :--- |
| ssh | PQ and classical KEX lists, OpenSSH version text in remedies, the job-script copy, the tunnel image's `sshd_config`, the `ssh-pq-kex` step's version gates and drop-in, legacy device algorithms | `pqpolicy.py:30-48, 680-725`, `nettransport.py:43-46`, `storageforge-indexer/docker/tunnel/sshd_config`, `steps_pqssh.py` | B |
| tls | IANA group table, client groups and hybrids, nginx curves and suites, HSTS, the platform API's TLS 1.2 floor | `pqtls.py:31-42`, `tlspeers.py:45-51`, `storageforge-indexer/docker/nginx*.conf`, `apiconn.py:433-442` | B |
| keys and certificates | SSH CA and certificate lifetimes, CA key types with `ssh-rsa`, generated key sizes, scan-sign keys, the self-signed P-256 certificate for 825 days, Nebula CA lifetime | `sshca.py:29-107`, `sshcerts.py:31-165`, `vault.py:706`, `access.py:42-93`, `scansign.py:51-58`, `storageforge-indexer/docker/init-secrets.sh:33` | B |
| passwords and sign-in | Argon2id t=3 m=64 MiB p=4 (kept per vault), the enclave's own KDF compiled in, password length 12, session limits, WebAuthn ES256 only, secret generators | `vault.py:48`, `enclave/src/main.rs:99-100`, `users.py:18-20`, `webauthn.py`, `secretstore.py:47-55` | B |
| our own formats | Noise names and prologues, the ML-DSA-87 signature format, the shell verifiers' OpenSSL 3.5 gate | `enclave.py`, `wire/src/noise.rs`, `pqsign.py` | Stays code: our own protocols, versioned by their own fields |
| platform APIs | the `KINDS` table (ports, auth headers, prefixes), the permission guide with fetched dates and per-version privilege names, TrueNAS v25.10 methods and roles, XO `/rest/v0`, Portainer, Pangolin, Komodo, Dockhand paths and token formats, PVE, PBS and PDM endpoints, timeouts and rates | `apiconn.py:42-91, 300-301`, `apiguide.py:17-96`, `api*.py` | B |
| channels | the five channels in an if-chain | `alerts.py:258-273` | |
| toolbox | `PMS` without apk, `CAPS`, `ENTRY_STEPS`, the Quadlet template, bundles; the empty `release_signers` | `toolbox.py:48-99, 1097-1117`, `tbbundles.py`, `catalog/release_signers` | B |
| build pins | base and build images by digest, OpenSSH, nmap, nginx, the enclave kernel, Firecracker, Tailscale by checksum, `postgres:16-alpine` without a digest (B-04), own images by version tag, Python and Rust dependency floors | `storageforge-indexer/Dockerfile`, `docker-compose*.yml`, `pyproject.toml`, `Cargo.toml` | B, stays in the build |
