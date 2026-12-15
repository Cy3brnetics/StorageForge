# CLI reference

```text
storageforge-index [--db PATH_OR_URL] <command> …
```

`--db` defaults to `$STORAGEFORGE_DB`, else `~/.local/share/storageforge/index.db`. Migrations are applied automatically. In Docker, prefix commands with `docker compose exec storageforge` (add `-T` when piping stdin).

Sizes accept `100MB` (decimal), `100MiB` or `100M` (binary). Ages accept `90m`, `36h`, `7d`, `2w`, `1y`. Every command takes `--help`.

## Index and search

### `scan`

Index one or more hosts. Key authentication only; it never prompts.

```bash
storageforge-index scan --host nas-02                                   # key from the vault binding
storageforge-index scan --host 10.0.20.5 --user root --key ~/.ssh/id_ed25519
storageforge-index scan --local                                         # this machine, no SSH
storageforge-index scan --host nas-02 --dry-run                         # mount plan and find commands only
```

| Option | Default | |
| :--- | :--- | :--- |
| `--host H` | required | repeat for several hosts |
| `--user`, `--key`, `--port` | vault binding, 22 | without `--key` the vault binding is used |
| `--ssh-option OPT` | | extra `ssh -o`, again for more. `ProxyJump` and `ProxyCommand` are refused, and one in `~/.ssh/config` is turned off: a hop would not keep to the [key exchange policy](security.md#post-quantum-key-exchange) |
| `--local` | | scan this machine without SSH |
| `--path P` | every eligible mount | index only this subtree (repeatable) |
| `--exclude-path P`, `--exclude-name GLOB` | | repeatable |
| `--no-default-excludes` | | walk `.git`, `node_modules`, `/proc` and the rest too |
| `--include-network`, `--include-tmpfs`, `--include-fstype FS` | | walk normally skipped mounts |
| `--parallel N` | 4 | concurrent `find` streams |
| `--batch-size N` | 20000 | rows per batch |
| `--checksum`, `--checksum-min-size SIZE` | off, 1 MiB | sha256 of size-collision candidates |
| `--max-delete-ratio R` | 0.5 | refuse a diff deleting more than this share of a mount |
| `--no-nice` | | don't use `nice`/`ionice` |
| `--json` | | print a JSON summary per host |

> `--host localhost`, `127.0.0.1` or `::1` without `--user`/`--key` scans this machine locally and ignores `--port`.

### `search`

```bash
storageforge-index search [PATTERN] [options]
```

| Option | |
| :--- | :--- |
| `PATTERN`, `--name` | shell-style name pattern |
| `--host H` | repeatable |
| `--size-gt`/`--min-size`, `--size-lt`/`--max-size` | size bounds |
| `--type f\|d\|l` | file, directory or symlink |
| `--ext E` | extensions, comma separated, repeatable |
| `--under DIR`, `--path-contains TEXT` | folder filters |
| `--newer-than AGE`, `--older-than AGE` | modification time |
| `--sort path\|name\|size\|mtime\|host`, `--desc`, `--limit N` (100) | |
| `--format table\|json\|paths` | |

### Other index commands

| Command | Does |
| :--- | :--- |
| `changes --host H [--scan ID] [--limit N] [--format table\|json]` | files added, modified or deleted in a scan (default the latest) |
| `dupes [--host H] [--min-size SIZE] [--limit N]` | identical files found by `--checksum` scans. `reclaim` counts second copies on the same host only; a group on several hosts says "a copy on another host, a possible backup" |
| `folders [--host H] [--min-files N] [--min-size SIZE] [--include-system]` | duplicate folders by names, sizes and layout, with the same two classes |
| `hosts` | indexed hosts |
| `hosts packages HOST [--against HOST] [--script [-o FILE]] [--json]` | the packages a host was given on purpose, from its last scan: list them, compare two hosts (exit 1 if they differ), or write a script that installs them on another machine with the same package manager (reports unless `--apply`) |
| `hosts rekey NAME [--port P]` | forget a host's pinned SSH host keys after a reinstall; scan it right after |
| `hosts paths HOST [list\|add ADDRESS[:PORT]\|remove PATH\|order PATH…\|test PATH] [--port P] [--json]` | the addresses a host is reached at, in the order they are tried, with when each last worked and failed ([host paths](security.md#host-paths)). `add` keeps a path unused until `test` logs in there and finds the pinned key; `order` may name the host's own address too, and with no path goes back to the default order; `add` and `test` are refused while the host requires the StorageForge network |
| `access status [--host H]` | folders the latest scans could not read |
| `access script [--host H \| --user U] [--remove]` | the read-only scan access setup script; pipe it to `ssh admin@host sudo sh` |
| `access signing [--require on\|off] [--forget ADDRESS]` | signed scan payloads: each host's last scan (signed, partly, unsigned), the pinned keys (each with its ML-DSA-87 key, or why it has none), and whether unsigned payloads are refused |
| `hostlogs [--host H] [--unit U] [--level L] [--grep TEXT] [--since T] [--until T] [--limit N] [--format text\|csv\|json] [-o FILE]` | search hosts' journal lines as scans collected them; `--level warning` means warning or worse. Scan a host to get newer lines |
| `hostlogs --status [--host H]` | how the last pickup from each host went |
| `git [--host H]` | repositories, copies and archive state |
| `docker [--host H] [--path P]` | stacks, containers and folders; with `--path`, which containers use that folder |

## Plans

| Command | Does |
| :--- | :--- |
| `plan list` | change plans |
| `vm images` | the cloud images a VM can start from, each checked against its publisher's checksum |
| `vm specs`; `vm spec NAME --set FIELD=VALUE... [--key VAULTKEY] [--note TEXT]`; `vm spec-remove NAME` | VM specs: `small`, `server`, `desktop` and `test-copy` are built in, and yours sit beside them |
| `cloudinit list [--removed]`; `cloudinit show NAME [--version N] [--json]`; `cloudinit compare NAME A B` | cloud-init templates: *Login only* (what each system wrote before templates) first, then yours with the saved plans that use each; one version's body; two versions in sentences |
| `cloudinit save NAME FILE [--note TEXT]`; `cloudinit remove NAME [--version N]` | save FILE (the template's fields as JSON or YAML) as the next version, which is never changed afterwards; remove a template, whose versions stay for the plans that pin them, or delete one version no saved plan names. Both are audited, with the name, version and hash only |
| `cloudinit render NAME[@N] --for vm-create\|os-install\|pve-snippet\|pve-native\|incus\|xo\|truenas\|tf-libvirt [--vm VMNAME] [--set PARAM=VALUE...] [--out DIR]` | the files a VM step would deliver, with the values made on the host (`@@SF:...@@`) left as markers. `login-only` renders *Login only*. Nothing is saved and the vault is not opened. [Cloud-init templates](cloud-init-templates.md) |
| `vm create --host KVM --name N [--spec S] [--image I] [--key VAULTKEY] [--set FIELD=VALUE...] [--plan NAME]` | save a change plan that creates a VM on a scanned libvirt host, and show its check. Then `plan script` and run it, as for any plan |
| `vm copy NAME --from KVM --to KVM [--as N] [--pool P] [--network NET] [--live] [--start] [--keep-macs] [--plan NAME]` | save the change plan that copies a VM as it is to another libvirt host (or beside itself, with `--as`): a signed send of each disk, then the VM defined there from the reading. Deploy it from StorageForge |
| `vm clone SOURCE --host KVM [--name N] [--test] [--skip PKGS] [--spec S] [--image I] [--key VAULTKEY] [--template NAME]` | save the change plan for a new VM to copy a host onto: the image for its distro, a data disk per data filesystem. `--test` puts it on the isolated network. `--template` names a cloud-init template for its first boot (the short form of `--set cloudinit=NAME`). Then `clone` |
| `clone SOURCE --to TARGET [--files none\|structure\|all\|FOLDERS] [--map /dev/SRC=/dev/DEV]... [--migrate] [--skip PKGS] [--no-packages] [--no-accounts] [--no-shares] [--no-snapshots] [--no-services] [--dry-run] [--cutover]` | save the plans that copy a scanned host onto another: packages, accounts, share files, the services it enables, the layout of its data disks (partitions, btrfs, ZFS, LVM, mdadm) and user files, with snapshots before and after. `--map` takes a source disk, or a mount on one disk (`/srv/data=/dev/vdb`). Prints the data at risk; exit 1 if a check is critical. `--cutover` saves the [cutover](host-migration.md) plans instead and prints them in the order to run them |
| `plan types` | change task types and their fields |
| `plan check ID` | check a change plan against the index |
| `plan script ID [-o FILE]`, `plan ansible ID [-o FILE]`, `plan terraform\|opentofu\|puppet ID [-o FILE]` | the Bash script, Ansible playbook, or Terraform/OpenTofu/Puppet workload export (pass a directory to `-o` to use the generated filename) |
| `plan import FILE [--id ID]` | save a plan from JSON (`{"name", "tasks": [...]}`) |
| `moves list`, `moves check ID` | move plans |
| `moves script ID [-o FILE]` | the Bash script (made executable) |
| `moves import FILE [--id ID]` | save a plan from JSON (`{"name", "steps": [...]}`) |
| `shares check HOST`, `shares script HOST [-o FILE]` | check or write a host's share deploy script |
| `deploy status` | deploy access, jobs with their last runs, drift |
| `deploy setup-script [--remove]` | the deploy setup script, to run as root |
| `deploy alerts` | evaluate alerts now and notify; exits 1 while any are open |
| `jobs list [--host H] [--format table\|json]` | every deployed or imported job, its tool, state and last run |
| `jobs snapshots JOB` | a backup job's own snapshots, newest first (a signed run on its host). See [Backup jobs](backup-jobs.md#the-command-line-and-the-api) |
| `jobs found [--host H]` | restic, Borg and Kopia backups scans found, redacted on the host, and which are imported |
| `jobs import HOST KEY [--tool T]` | track a backup `jobs found` lists, leaving it as it is |
| `jobs take-over JOB --key-secret NAME` or `--key-file PATH` | a Moves plan whose backup steps take an imported backup over when deployed; `--source`, `--repository` and `--credential NAME=SECRET` as the web form has them |
| `jobs give-back JOB` | what a job took over runs again as its host set it up |
| `jobs restore-test JOB --scratch DIR [--name N] [--sample N] [--schedule none\|daily\|weekly]` | a change plan with a restore test of a backup job, with its own key and settings |

Storage tasks:

| Command | What it does |
|---|---|
| `hosts remove NAME [--keep-design]` | retire a host; refused while anything is deployed there |
| `user add NAME [--role R]`, `user role NAME ROLE` | an account and what it may do: viewer, operator or admin |
| `tasks list`, `tasks check ID` | storage tasks; `check` exits 1 on a critical finding |
| `tasks script ID [-o FILE]` | the Bash script (made executable) |
| `tasks import FILE [--id ID]` | save a task from JSON (`{"name", "host", "blocks": [...]}`) |

## Designs, graph and reports

| Command | Does |
| :--- | :--- |
| `blueprint FILE` | store a blueprint for its host; it is overlaid on scans |
| `graph build [--host H]` | rebuild the graph |
| `graph import --blueprint F [--df F] [--zpool-status F] [--lsblk F] [--fstab F] [--hostname H]` | build a host's graph from saved payloads, without scanning |
| `graph stats` | node counts by kind and health |
| `canvas [--host H] [-o FILE]` | Obsidian JSON Canvas |
| `export-markdown [--host H] [--blueprint F] [-o FILE]` | architecture report from the index, optionally overlaid with blueprints |
| `report [--blueprint F] [--lsblk F] [--fstab F] [--df F] [--zpool-status F] [--hostname H] [-o FILE]` | the same report from saved payloads, with no index and no SSH |

Both report commands also take `--title`, `--as-of YYYY-MM-DD`, `--kwh-price`, `--currency` and `--idle-share` (default 0.75).

## Vault and audit

| Command | Does |
| :--- | :--- |
| `vault init` | create the vault, or check the secret unlocks it |
| `vault status` | check the secret |
| `vault generate --name N [--type ed25519] [--comment C]` | create an ed25519 key and print its public half |
| `vault add --name N --key-file F\|- [--passphrase-env VAR]` | import a private key |
| `vault import-dir DIR` | import every key file in a folder (name = file stem) |
| `vault bind ... --actions console` | a key for the web console, as that login ([Console](console.md)) |
| `vault secret-add NAME [--lines]` | store a secret a plan step reads on a host, such as a Tailscale auth key: one line on stdin, or with `--lines` up to 32 lines and 4096 bytes, such as an rclone remote's config lines. A secret of that name is replaced. A name that a device credential or an API connection's token holds is refused |
| `vault secret-generate NAME [--kind password\|token\|hex\|pin\|wireguard] [--length N] [--step S] [--for-host H] [--platform P] [--sensitive]` | make a secret for plan steps and print it once, to stdout alone. [Secrets for plan steps](secrets.md) |
| `vault secret-list` | the secrets plan steps use, how each was made and where it was delivered: never a value |
| `vault secret-rotate NAME [--apply] [--given [--lines]]` | a new value sent to every host the secret was delivered to, or to none: a dry run without `--apply`. `--given`: the new value of a secret you gave, on stdin; `--lines` for one of several lines |
| `vault secret-remove NAME` | remove a secret and the record of where it went |
| `vault credential-add NAME [--username U] [--enable]` | store a login for a network device that takes no key: the password on the first line of stdin, and with `--enable` the enable password (Cisco) or SNMPv3 privacy passphrase on the second. For SNMP, `--username` is the SNMPv3 user; without one the password is the v2c community. Nothing prints it. Storing under the same name again replaces it; a name that a secret for plan steps or an API connection's token holds is refused. [Network devices](network-devices.md#with-a-password) |
| `vault credential-list` | the stored device credentials: name, user and when each was stored, never a password. Secrets for plan steps and API tokens are not listed |
| `vault credential-remove NAME` | remove a device credential. A secret for plan steps or an API token of that name is refused: remove those with `vault secret-remove` or under Keys |
| `vault send-secret NAME --host HOST [--user U] [--key FILE] [--ssh-option OPT]...` | write it to `/run/storageforge/secrets/NAME` on the host over SSH (mode 600, in memory, gone at reboot). [Secrets for plan steps](security.md#secrets-for-plan-steps) |
| `vault headscale-key NAME --host SERVER (--hs-user ID \| --tags tag:x) [--expiration 1h] [--reusable] [--ephemeral] [--container C]` | make a pre-auth key on a Headscale server over SSH and store it as the secret `NAME` for the `tailscale` step. It is never printed. A secret of that name is replaced and keeps its policy, and a name that a device credential or an API connection's token holds is refused before a key is made. `--container` when Headscale runs in Docker. Takes `--user`, `--key` and `--ssh-option` as `send-secret` does |
| `vault nebula-ca NAME [--days 730] [--networks 10.9.0.0/24,...] [--groups a,b] [--unsafe NET,...]` | make a Nebula certificate authority with optional CIDR, group and `unsafe_networks` constraints. Its key is made in the vault and stays there; its certificate is printed |
| `vault nebula-ca-rotate NAME [--days 730] [--promote \| --cancel] [--force]` | rotate a Nebula CA with an overlap: stage a second CA (`nebula-ca-NAME.next`) so `ca.crt` carries both, `--promote` once host certs are re-issued to retire the old CA key, or `--cancel` to drop the staged CA |
| `vault nebula-ca-delete NAME [--force]` | delete a Nebula CA and remove its vault key(s); refuses while saved change plans or active host certificates still reference it unless `--force` |
| `vault nebula-issue CA --host HOST --address 10.9.0.5/24 [--name N] [--groups a,b] [--behind NET,...] [--days N]` | a Nebula host certificate: the host makes its own key in `/etc/nebula`, the CA signs in the vault, and the certificate is written back over SSH. Takes `--user`, `--key` and `--ssh-option` |
| `vault nebula-revoke CA NAME`, `vault nebula-list` | revoke every running certificate of a name; list the CAs (including constraints and staged rotation state) and what each issued. [Joining a private network](infrastructure-map.md#joining-a-private-network) |
| `vault list`, `vault pubkey --name N`, `vault remove --name N` | |
| `vault bind --key K --host H --user U [--port P] [--actions scan,checksum,console] [--priority N]` | allow a key to reach a host, glob or CIDR. Also in the web UI: **Keys → Bindings** |
| `vault unbind --id ID`, `vault bindings` | |
| `vault resolve --host H [--action A]` | which key and user a host would use |
| `vault policy [generate-only\|open]` | show or set whether imported keys are refused |
| `vault rotate-secret` | rewrap everything under `$STORAGEFORGE_VAULT_NEW_SECRET` |
| `rotate [--apply] [--key K]...` | change every key it holds, for when one may have leaked: see [If a key may have leaked](security.md#if-a-key-may-have-leaked). Without `--apply` it only says what it would do |
| `audit tail [--limit N] [--format table\|json]` | newest entries |
| `audit verify` | check the HMAC chain |

## Post-quantum SSH key exchange

| Command | Does |
| :--- | :--- |
| `crypto [status]` | the policy, the key exchange this controller's ssh offers, and each host's and device's state from its last probe; exit 1 when one is refused |
| `crypto ssh-policy [strict\|prefer]` | show or set the policy. `strict` (the default): post-quantum key exchange only, except to a host or device with an exception. `prefer`: post-quantum first, then classical, for every host |
| `crypto exceptions [list]` | every exception, with who granted it, when, until when and why, and a line under one whose address machines without an exception share (a script that reaches it by that address alone then stays post-quantum only; a job, move plan, task or share names the host and uses the exception), and a line under an address exception stored in an old spelling (a port in it, a trailing dot, an inet_aton form), which matches nothing: it says it has no effect and what to do, grant it again to the one form it names (which replaces it) or remove it, or, where a known host or device is reached at that form, remove it and grant that machine an exception by name; and a line under an address exception in its one form where a known host or device is reached too: at that machine's port, and in scripts that run on hosts, the machine's own exception decides, while the address's still decides StorageForge's own ssh to every other port (and a known host's next scan makes it that host's) |
| `crypto exceptions add HOST --reason TEXT [--days N] [--device\|--address]` | allow classical key exchange to one host (or network device, with `--device`), after post-quantum, under the strict policy. `--address`: HOST is the IP or DNS name of a host not scanned yet; refused for an address a known host or device is reached at, and it becomes the host's exception at its first scan. The reason is required; without `--days` it does not expire. Granting again replaces it |
| `crypto exceptions remove HOST [--device\|--address]` | remove it; exit 1 when there was none |
| `crypto probe HOST... [--device]`, `crypto probe --all` | read each SSH server's key exchange offer now, without logging in, and store it; exit 1 when one is refused or could not be read |
| `crypto acknowledge HOST --destination NAME`, `crypto acknowledge HOST --legacy` | you checked HOST, and what is installed there no longer allows classical key exchange to NAME (or nothing an earlier version installed there still runs ssh with OpenSSH's default key exchange): drops only what is stale on it now from its records, never a destination still allowed, as **Acknowledge** in the crypto inventory does; exit 1 when nothing there is stale. See [Post-quantum key exchange](security.md#post-quantum-key-exchange) |
| `crypto inventory [--json]` | the crypto inventory: every use of public-key crypto and the symmetric crypto beside it, each `pq`, `hybrid`, `classical-exception`, `classical-no-pq` or `needs-action`, the counts first and the fix under each row that needs action. `--json` prints what `GET /api/crypto/inventory` gives. It reads what is recorded and opens no connection to a host. See [Crypto inventory](security.md#crypto-inventory) |

A changed policy, a granted or removed exception, an acknowledgment and a probe are in the audit log under the shell's user. A refusal exits 2. See [Post-quantum key exchange](security.md#post-quantum-key-exchange).

## Platform connections

| Command | Does |
| :--- | :--- |
| `platforms list [--json]` | each platform API connection, its state and the write actions turned on for it |
| `platforms actions NAME` | the actions a connection has, and the ones its platform offers |
| `platforms actions NAME [--set A,B] [--add A]... [--remove A]...` | turn actions on or off (`--set ''` makes it read-only). An action the platform does not offer is refused. Each change is audited as `platform.actions`, as in the web UI, and a newly turned-on action prints what the token needs for it on the platform. A platform's plan steps (`api-pve-snapshot` and the rest) need their action turned on. Adding a connection, accepting its certificate and replacing its token stay in the web UI. [API connections](api-connections.md) |

## The agent

| Command | Does |
| :--- | :--- |
| `agent list` | every host with its agent's state, mode, runtime and pinned key |
| `agent on HOST`, `agent off HOST` | allow the agent on a host, or switch it off again (refused while one is enrolled) |
| `agent install HOST [--install-podman] [--accept-new-key] [--after-wipe]` | set it up through deploy access and enroll it; waits for the install and exits 1 unless it ends `running`. `--after-wipe` is needed where the agent was wiped |
| `agent setup-again HOST [--line LINE\|-]` | [set an enrolled agent up again](agent.md#setting-an-enrolled-agent-up-again) in place, keeping its identity: the new `storageforge-agentctl`, the controller's ML-DSA-87 key pinned there, its plugins applied again. Says what became of the manifest on the host (signed again, set aside, none). On a monitoring-only host, `--line` gives the line its setup printed when run there by hand (`-` reads stdin). Exit 1 when it ended with a warning (the agent's ML-DSA-87 key not pinned yet, a manifest set aside, a plugin left out), 2 when refused |
| `agent start\|stop\|restart HOST` | through `storageforge-agentctl`. A warning when an agent enrolled with no manifest started: it runs nothing until its Plugins are saved |
| `agent status HOST` | running, and whether its key is the pinned one; exit 1 when not |
| `agent check HOST` | the check from outside, now; exit 1 when it found anything (the agent is then wiped) or could not check |
| `agent remove HOST` | forget its key here, then take it off the host; exit 1 when something was left there |

A refusal exits 2. Each is in the audit log. See [The agent](agent.md#switching-it-on-for-a-host).

## Remote nodes

```bash
storageforge-index remote add NAME [--endpoint HOST:PORT] > node.sh   # holds its private key: delete it after use
storageforge-index remote list
storageforge-index remote adopt NAME
storageforge-index remote revoke NAME
```

See [Remote nodes](remote-nodes.md).

## Accounts

| Command | Does |
| :--- | :--- |
| `user add NAME [--password-env VAR]` | create an account; prompts twice, or reads one line from stdin |
| `user passwd NAME [--password-env VAR]` | change a password and end its sessions |
| `user disable NAME`, `user enable NAME` | block or allow sign-in (disable ends sessions) |
| `user signout NAME` | end every web session of an account |
| `user remove NAME`, `user list` | |
| `setup invite NAME --role ROLE [--email ADDR] [--days N] [--qr]`, `setup invite NAME --renew [--days N] [--qr]` | a new person's account, locked until they set a password through the one-time link it prints (1 hour to 30 days, default 7; shown only now); `--qr` prints the link's QR code too, in the terminal. `--renew`: a new link for a person whose invite is unused (lost or run out), the old one ending; refused for any account an invite did not make or whose person set a password. With the sign-in service; see [Install](install.md#make-the-first-admin) |

## Task scheduler

| Command | Does |
| :--- | :--- |
| `schedule list [--host H] [--type T] [--paused] [--json]` | list scheduled tasks |
| `schedule add --name N --host H --cron EXPR --type T --ref REF [--config JSON] [--paused]` | create a schedule for any task, change, move, shares, scan or command |
| `schedule get ID` | print JSON configuration and details of a schedule |
| `schedule pause ID`, `schedule resume ID` | pause or resume scheduled runs |
| `schedule remove ID` | remove a schedule |
| `schedule token ID` | generate or rotate bearer authentication token |
| `schedule run ID [--local] [--json]` | run a schedule now on its host, as the web's Run now does: it deploys over signed SSH (key deliveries first, stopping at the first failure), installs the timer, runs the task once and records the install; exits 1 when any host failed. `--local` runs the generated task script on this machine instead and verifies its report |
| `schedule verify ID [--run-id R] [--json]` | re-verify a schedule or specific run against the index |
| `schedule runs [--id ID] [--host H] [--limit N] [--json]` | view execution history and server verification reports |
| `schedule cron ID` | print `/etc/cron.d/` entry for native cron execution |
| `schedule install-script ID [--report-url URL]` | generate full client installation script |

## Toolbox

| Command | Does |
| :--- | :--- |
| `toolbox catalog [--json]` | list official and custom catalog entries |
| `toolbox show TOOL [--json]` | show one catalog entry (and its `ssh-keygen -Y sign` command for custom entries) |
| `toolbox custom-add FILE [--signature SIGFILE]` | save a custom entry YAML, verifying the optional operator `.sig` file as exact bytes (no stripping, capped at 16 KiB) |
| `toolbox sign TOOL SIGFILE` | attach an operator `.sig` file to an existing custom entry |
| `toolbox catalog-update DIR` | verify and install a release-signed official catalog update (`catalog.json`, `catalog.json.sig` and entry `.yaml` files) |
| `toolbox override get HOST TOOL` | print the per-host override YAML for a tool |
| `toolbox override set HOST TOOL [FILE] [--clear]` | save or clear the per-host override YAML |
| `toolbox updates [--json]` | list staged tools with newer catalog revisions or trust changes |
| `toolbox stage HOST TOOL [install\|remove] [--method M] [--exposure E] [--bind A] [--allow-from C] [--input K=V]... [--accept-unsigned] [--with-data]` | save a change plan to install or remove a tool on a host |

## StorageForge network (SFNet)

| Command | Does |
| :--- | :--- |
| `sfnet [status]` | members and what readings confirm; exit 1 if a member shows an unexpected key |
| `sfnet link` | print the controller link program |
| `sfnet directory sign [--hours 24] [--public]` | sign the SFNet directory with the deploy signing key and its ML-DSA-87 twin (unlocks vault); `--public` publishes at `/sfnet/directory.json` |
| `sfnet directory [show] [--json]` | show the cached signed SFNet directory |
| `sfnet directory script [--url URL] [--mirror URL]... [--require-pq]` | print the dual-pinned roaming-peer pull script |
| `operator-device [list] [--json]` | operator devices on the storage network: each device, its two paths and the handshake each hub last read |
| `operator-device add NAME --hub-b MEMBER [--hub-a MEMBER] (--public-key KEY \| --make-key) [--user NAME]` | enrol a device for an account that holds `sfnet.devices`: two addresses, path A through hub A (default: the member the controller runs on) and path B through hub B; `--make-key` makes its key here, a recorded classical exception (unlocks the vault) |
| `operator-device plan --rollback N` | save the device plan: the access hubs' and loaded members' rules under an N-minute rollback timer, then the network's steps (unlocks the vault) |
| `operator-device profile ID a\|b` | print a path's wg-quick profile, with that pair's preshared key (unlocks the vault) |
| `operator-device revoke ID` | take a device off its hubs at the next device plan |

## Server and maintenance

| Command | Does |
| :--- | :--- |
| `serve [--listen ADDR] [--port P] [--scan-interval AGE] [--parallel N]` | the web UI and API (waitress, 8 threads) |
| `migrate` | apply database migrations |
| `healthcheck [--url URL]` | probe `/healthz`; used by the image's `HEALTHCHECK` |
| `config list [HOST]` | saved host configurations: the newest of each host, or every version of one |
| `config diff OLD NEW` | what changed between two versions |
| `config script [HOST] [--id N] [-o FILE]` | write a host's reinstall script ([details](disaster-recovery.md#rebuild-a-host-after-reinstalling-it)) |
| `config export [HOST] [--id N] -o FILE` | a `.tar.gz` of scripts, records and config files |
| `backup [create] [--full] [--keep N] [--dir D]` | write a backup (essentials by default) |
| `backup list [--dir D]` | backups on disk |
| `restore FILE --yes` | replace the database with a backup from this site; stop the server first |
| `hosts keys [HOST]` | keys in `authorized_keys` from the last scan, against the vault; exit 1 if any is unknown |
| `hosts allow-key FP [--note N]`, `hosts disallow-key FP` | accept a key that isn't in the vault, or undo that |
| `site [show]`, `site rename NAME` | which client this database belongs to |
| `site init --name NAME [--display-name NAME] [--logo FILE] [--favicon FILE]` | name a new site, refuse imported keys, print the first admin's link; optionally the name, logo and tab icon the web UI shows ([white label](web-ui.md#your-own-name-and-logo)) |
| `features [list] [--json]`, `features set LIST`, `features on NAME...`, `features off NAME...` | the parts of the web UI that are on for everyone ([feature switches](web-ui.md#feature-switches)): `set` takes the names to turn on, separated by commas, or `all` or `none`; each change is audited as `settings.features` |
| `site status` | name, hosts, last scan, open alerts and last backup, tab-separated |
| `site fingerprints` | its key and host key fingerprints, to compare sites |
| `site archive [--archive D]` | write the archive `reset` makes, changing nothing; stop the server first |
| `reset --site-name NAME [--archive D] [--abandon-deployed] --yes` | archive this site and start a new one ([details](operations.md#starting-a-new-site)) |
| `prune [--days N] [--max-rows N] [--vacuum]` | drop old change history and job rows; `--vacuum` shrinks the file |

## Exit codes

`0` success, `1` a scan or check failed (or alerts are open, for `deploy alerts`), `2` a vault error, `130` interrupted.
