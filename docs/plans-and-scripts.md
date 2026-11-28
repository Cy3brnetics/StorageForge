# Plans and scripts

StorageForge never changes a host while you plan. Each plan type is saved in the database, checked against the index, and turned into a Bash script. You run the script yourself or [deploy](deployments.md) it. All four types follow the rules in [Concepts](concepts.md#the-rules): report first, idempotent steps, nothing deleted, and `--host` to run elsewhere.

| Type | Scope | Where | Script | Changes things with | CLI |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [Staged changes](#staged-changes) | Folders, btrfs, mounts, drives on any hosts | Topology, **Changes** | `changes-<plan>.sh`, or an Ansible playbook | `--apply` (+ `--destructive`) | `plan` |
| [Data moves](#data-moves) | Copies between folders on any hosts | **Moves** | `<plan>.sh` | `--run`, `--verify`, `--cutover`, `--install` | `moves` |
| [Shares](#nfs-and-smb-shares) | NFS and SMB exports of one server and its clients | Topology, share wizard | `shares-<host>.sh` | `--apply` | `shares` |
| [Storage tasks](#storage-tasks) | A block program on one host, by hand or on a timer | **Tasks** view | `task-<name>.sh` | `--run`, `--install`, `--uninstall` | `tasks` |

Every script prints in the same words: `ok` (already so), `missing` (would change), `conflict` (blocked) and `->` for each action taken. `--help` prints the script's header.

## Staged changes

[Change plans](change-plans.md) says how a plan is reported and applied, and covers the steps that install a runtime or need a secret ([Secrets for plan steps](secrets.md)).

Change plans work like an Ansible playbook for storage: an ordered list of tasks, each on one host. Stage them from the topology (every box has **Plan a change**, and **Browse folders** on a mount lists folders with their indexed sizes) or in the **Changes** panel.

![Changes panel after Check](images/changes.jpg)

| Group | Tasks |
| :--- | :--- |
| Files and folders | create folder, rename or move (same filesystem), move to trash, symlink, owner and permissions, compress into lossless archive (`zstd-ultra`, `xz-extreme`, `7z-ultra`, `zstd-high`, with optional remote compression host CPU offload), extract archive |
| btrfs | create subvolume (optionally no copy-on-write), snapshot, turn a folder into a subvolume, add, replace or remove a pool device, convert profile (balance), reclaim free space, grow to fill a device, restore a subvolume from a snapshot, turn on quotas, scrub |
| ZFS | create a pool, add a vdev to one, replace a disk, attach a disk (make or widen a mirror), create a dataset with properties, snapshot, send a snapshot to another host, scrub |
| mdadm | create an array, add a disk, replace a disk, grow an array onto more devices or into larger ones |
| LUKS | encrypt a device, open it, close it, add a key |
| LVM | create a volume group, add a device to one, create a logical volume, grow one with its filesystem, snapshot one |
| Mounts | add a mount (fstab), change mount options, unmount |
| Drives | partition a disk (GPT, one partition), format, set the filesystem label |

`GET /api/changes/types` (or `storageforge-index plan types`) lists every task type and its fields; the UI builds its forms from it.

**Check** goes through the plan in order, so later tasks see what earlier ones create. It flags:

- a missing source, or a destination that already exists;
- a rename that crosses filesystems (use Moves);
- btrfs tasks on another filesystem;
- formatting a mounted device, a pool member or the OS disk;
- profiles that need more devices than the pool has;
- mounts over folders that already hold files;
- running containers using the path;
- tasks that undo each other;
- trash tasks that between them leave no copy, or the only copy on another host (below).

### What the trash tasks of a plan leave behind

A plan made from the duplicates views trashes copies and counts on one being kept. **Check** looks at all the `trash` tasks of a plan together, against every copy the index knows: files with the same checksum, and folders with the same file names and sizes in the same layout, also when they are inside a folder the plan trashes.

| Finding | Level | When |
| :--- | :--- | :--- |
| **the last copy** | critical | two or more tasks between them move every copy of a file or folder to the trash. The line is on the task that takes the last one, and names the copies and the other tasks |
| **the copy on HOST would be the only one left** | warning | the content is on more than one host now and would be on one host afterwards. A copy on another host may be its backup |

One task that trashes a folder holding both copies of something says nothing: that is a folder being trashed, not a cleanup. Trashing one of two copies on the same host says nothing either. A copy already in `.storageforge-trash`, or on a mount that is gone, is not counted as a copy. Folders are compared from 3 files and 1 MiB up, as the duplicates views do by default, and a plan's 2,000 largest folders are looked up: when there are more, the task says so.

Both findings are in the header of the generated script, under "What StorageForge flagged". The check answers from the last scans, so scan again first when files have moved since.

```bash
./changes-plan.sh                               # report
sudo ./changes-plan.sh --apply                  # make the changes in order; stops at the first failure
sudo ./changes-plan.sh --apply --destructive    # also partition, format and add devices to pools
sudo ./changes-plan.sh --apply --task 3         # one task only
./changes-plan.sh --host rocks@10.42.0.3 --apply
```

fstab is backed up before each edit and restored if `findmnt --verify` rejects the result. Trash goes to the host's one trash, `.storageforge-trash/<date>/<the whole path>` on the local drive with the most free space when the script runs (`SF_TRASH_HOME=/somewhere` picks it instead). On that drive it is a rename. From another drive every byte is copied there and the original removed only once the copy is whole; the task stops when the trash would be left with less than 1 GiB free, and refuses a folder with another filesystem mounted inside it. A folder turned into a subvolume is copied with reflinks and its original goes to the trash of its own filesystem, so it is never copied again.

Drive tasks have three locks: the device typed twice in the plan, `--destructive` on the command line, and a refusal to touch anything mounted, swapped on, or part of RAID, LVM or LUKS.

### Pools that exist, and LUKS

Built, not lab-tested (the [lab checks](kvm-lab.md) of tier 26 are written and have not run).

| Step | Does | Stops when |
| :--- | :--- | :--- |
| `zfs-add` | `zpool add` a vdev of the layout you give, as data, log, cache or spare, with the pool's own sector size | the pool's data vdevs have another layout or width: a mirror of two takes a mirror of two, a raidz1 of three a raidz1 of three. `zpool add` refuses a mismatched layout unless forced, and the step never forces it, so a stray disk never makes a mirror pool depend on a disk with no copy. A draid pool is left to a person |
| `zfs-replace` | `zpool replace`, then says how far the resilver is; a rerun reports it until it is done | the old disk is not in the pool, or is a cache or spare device, or the new one is smaller |
| `zfs-attach` | `zpool attach`: a single disk becomes a 2-way mirror, or a mirror gets one more side | the disk is in a raidz: attach does not widen one here |
| `md-add` | `mdadm --add`: a spare for a working array, or the disk a degraded one rebuilds onto | the disk has failed in the array: take it out first |
| `md-replace` | `mdadm --add` and `--replace --with`, so the array stays redundant while it copies. A rerun once it is done takes the old disk out | the old disk is not a working member: then `md-add` puts the new one in its place |
| `md-grow` | adds the devices and `mdadm --grow --raid-devices`, then says how far the reshape is; with `max`, grows into larger devices once no reshape runs. An `ARRAY` line in `mdadm.conf` that counts the devices is brought up to date | the level is not raid1, 4, 5, 6 or 10, or the array is degraded, recovering or resyncing. With no devices, type the array's name in the confirm field |
| `luks-format` | `cryptsetup luksFormat --type luks2`, then opens it if asked, and lists it in `/etc/crypttab` as `noauto`, or `nofail` to be asked for at boot | the device is in use or holds a filesystem you did not tick to overwrite. A LUKS device is not formatted again |
| `luks-open`, `luks-close` | `cryptsetup open` with the key, or `close` | close: something is mounted from it, or LVM or another mapping is on it |
| `luks-add-key` | `cryptsetup luksAddKey`: the new key in a free slot, the old keys stay | the key it has does not open the device. A key that opens it already is nothing to do |

Every step that writes to a device takes the three locks above. A LUKS key is a vault secret (`vault secret-add`), sent to the host with `vault send-secret` into `/run/storageforge/secrets`, which is memory. cryptsetup reads it on stdin, and `luks-add-key` gives it the new key as a file in that same memory, so a key is never on a command line, in a plan, in the script or in a log. The step refuses a key file that is not in memory, and removes the file once it has used it: the vault keeps the key, and the next step that needs it needs it sent again.

The Ansible tasks of these steps run the same functions as the script, and those that write to a device run only with `-e storageforge_destructive=true`.

**Ansible playbook** (`changes-<plan>.yml`) writes the same tasks with standard modules (`ansible.builtin.file`, `ansible.posix.mount`, `community.general.parted` and `filesystem`, `command` for btrfs). The inventory lines from the last scans are at the top. Drive tasks, and the tasks of every other step marked destructive, run only with `-e storageforge_destructive=true`. A send to another host stops the playbook with the reason, since a playbook has no signature and no key: deploy that plan from StorageForge.

### Sending snapshots

Use the **btrfs** and **ZFS** send tasks for a one-off copy, and the **Send** blocks in a [storage task](#storage-tasks) to repeat it. Both run on the sending host and copy only the changes when given, or when they find, an earlier snapshot both sides share. The "btrfs replication" and "ZFS replication" templates snapshot, send and prune on a timer.

| | Change task | Storage task block |
| :--- | :--- | :--- |
| Which snapshot | The one you name | The newest with the prefix |
| Earlier snapshot | The one you name | The newest both sides have |
| A receive that was cut off, so never finished | Reported, you delete it | Removed and sent again |
| Old copies on the receiver | Left alone | Pruned to **Keep there** |

ZFS sends use `zfs receive -u -x mountpoint -x sharenfs -x sharesmb -o setuid=off -o devices=off -o canmount=noauto`, so nothing is mounted over a folder on the receiver, now or at its next boot, nothing is exported by the stream's own settings, and the copy honours no setuid file or device node (mount it by hand to look at it), and never `-F`, so an existing dataset is never overwritten. Raw sends keep an encrypted dataset encrypted, and the receiver does not need its key.

Keep the last snapshot you sent on the sender until the next send finishes, or the next one is a full copy.

A send to another host needs that host [enrolled](deployments.md#setting-up-deploy-access): each side is a signed run, with a key between them that can do nothing else, and no root key between the hosts. Until it is enrolled the check says `crit` with the steps, and a deploy is refused. There is no other way there, so a script you download and an Ansible playbook hold no key, and stop and say so. Each deploy brings a new key, and the [receiving host keeps its own record](security.md#sends-between-hosts). A send on one host needs none of this: leave the host empty.

Names cross hosts as plain words: a snapshot sent to another host starts with a letter, digit or `_`, and holds only those and `. : + -`. **Keep there** goes in the signed run on the receiver, so changing it takes a deploy. The sender cannot ask for fewer.

A failed receive fails the send: the sender's exit code, its output and the receiver's record all say so, with what the tool said. What it left is removed, and nothing is pruned.

LVM has no equivalent. To copy an LVM snapshot, mount it and use a Moves step.

### Firewalls, networks and hardening

These steps come from the [map](infrastructure-map.md#planning-from-it) and from Security, and work the same as any other: report first, Apply through a signed run. Bonds, addresses, routes and DHCP are written in whatever keeps the host's network: see [networks](infrastructure-map.md#networks-in-the-hosts-own-files). `storageforge-fwrules`, shown in full in the script, writes each firewall rule in whichever firewall the host runs. nftables and iptables forget their rules at a reboot unless told otherwise, so it keeps them and a unit puts them back. firewalld and ufw keep their own. A step with a rollback timer undoes itself unless StorageForge can still reach the host to stop the timer.

## Data moves

A move plan is a list of steps. Each takes one folder on a scanned host to a folder on another (or the same) host:

| Method | What happens |
| :--- | :--- |
| copy | rsync the folder across; the source is left alone |
| move | copy, `--verify`, then `--cutover` renames the source to `<name>.migrated-<date>`; on the same host a symlink is left at the old path |
| mirror | a copy kept in sync by a systemd timer (`--install`), optionally deleting files gone from the source |
| rsnapshot | rotating hard-linked snapshots on a timer, keeping hourly, daily, weekly and monthly counts |
| git | a `git clone --mirror` archive of a repository, refreshed by `--run` or a timer; `--verify` checks every branch and tag matches |
| archive | lossless ultra-compressed archive (`.tar.zst` via `zstd --ultra -22 --long=27` or `.tar.xz` via `xz -9 -e`, plus `.sha256` sidecar), with compression CPU assigned to the **sender** (`source`), **receiver** (`destination`), or a **remote compression agent** (`worker`, including same-host archives so weak or busy hosts spend near-zero CPU/RAM); regular `copy`, `move` and `mirror` steps also support lossless wire compression (`compress`: `zstd` or `max`) |
| backup | snapshots of the folder in a restic, Borg or Kopia repository: a folder of the same host, a folder of another StorageForge host, or a storage service such as S3 with credentials from the vault, with a retention. A backup step is deployed as a job, its repository key kept on the host in a root-only file or, when the step says so, released at each run and never kept there. The downloadable script lists a backup step and runs nothing for it, since its repository key comes from the vault |

![Moves panel](images/moves.jpg)

Pick folders with a browser that shows indexed sizes, or start from **Move from here…**, **Copy to another disk**, the Cleanup panel's **Move…** or the Git panel's **Archive to…**. **Keep these two in sync…** on a pair of folder copies across hosts saves a plan with one mirror step between them ([keeping a pair in sync](scanning-and-search.md#keeping-a-pair-in-sync)). Step options include excludes, checksum comparison, bandwidth limit, schedule, retention, and whether to use `sudo rsync` on the source. Two more come from [copying a host](host-migration.md#copying-a-host-onto-another), and can be set in a plan's JSON: `dirs_only` copies folders with their owners and modes and no files, and `keep_replaced` keeps a file the copy would overwrite as `<name>.sf-replaced-<date>`.

**Check** answers from the index: how much each step transfers and roughly how long it takes, free space on each destination mount summed across steps, planned mounts that aren't mounted yet, destinations that would land on the root filesystem, overlapping source and destination, folders the scan couldn't read, files already at the destination, and running containers using either side.

For a backup step, **Check** reads the tool's version from the host's last infrastructure reading (restic 0.14 or newer, Borg 1.2 to 1.4, Kopia as the Toolbox pins it) and, when it is missing or too old, offers a button that saves the Toolbox's install as a change plan; nothing installs a backup tool by itself. It also checks the repository host (scanned, set up for deploys, rclone or the same Borg there), the repository folder (free space against the folder's size, and a warning when the repository is on the source's own filesystem), and that the repository key and each credential are in the vault with a policy that allows the step `backup` on that host. **Retention is deleting**: any keep count is a warning that names what it deletes at each run, and all counts at 0 keep every snapshot. A key released at each run instead of kept on the host is a warning every time: backups then stop while StorageForge is down or its vault is locked. With it, a schedule more often than every 6 hours is a warning too, since every run releases the key and each credential from the vault and each release is written into the audit log, a secret marked sensitive is refused, and a note says whom scheduled runs act as. Borg cannot use a storage service, and Kopia cannot keep an append-only repository: both are refused with the reason.

**Deploying a backup step** puts a job on the host that holds the folder, run by its timer under `storageforge-job` like a mirror job. An apply releases the repository key from the vault for that host and the step `backup`, sends it on the signed runner's standard input, never in the script, and the script copies it into `/etc/storageforge/jobs/ID.repokey`, readable by root only, so the timer keeps running with StorageForge gone, and then removes the copy the delivery left under `/run/storageforge/secrets`, so one copy stays on the host (an apply again without it keeps the job's file as it is). The key is on no command line: restic reads that file through `RESTIC_PASSWORD_FILE`, Borg through `BORG_PASSCOMMAND`, and Kopia gets it in its own environment. For a storage service (restic: S3, B2, Azure, Google Cloud Storage, Swift, a REST server or an rclone remote; Kopia: S3, B2, Azure, Google Cloud Storage, WebDAV or an rclone remote), each credential the step names is a vault secret, released and sent the same way, and only the names the backend takes are allowed (`AWS_ACCESS_KEY_ID`, `B2_ACCOUNT_KEY` and so on; never `PATH` or `LD_PRELOAD`). The script writes them into the job's own root-only files: `/etc/storageforge/jobs/ID.env`, one `NAME=value` line per credential, which `storageforge-job` reads line by line, never runs, and gives to the tool's environment only; `ID.gcs.json` for a Google service account's key, as it is; and `ID.rclone.conf` for an rclone remote, the remote named in the address followed by the secret's config lines, which need a `type =` line. A credential of several lines that is not a file is refused, and the copies under `/run/storageforge/secrets` go as the key's do. A file the job no longer takes is removed. An rclone remote needs rclone on the host, which the deploy installs. The apply then makes the repository when none is there and never over one: a repository the key does not open is a conflict, and nothing is changed. Each run backs up, then applies the retention to the job's own snapshots only; a check runs on its own timer, as a verify. The job's **Dry run** says what the next backup would read and lists each snapshot the retention would delete, and the plan's dry run lists the same for a job already deployed. Deploying a plan whose backup step deletes snapshots by its retention needs `deploy.destructive`, as a lower rsnapshot count does. Rotating the vault secret does not change the repository's password; that is done with the tool. On the Jobs page, **Snapshots…** lists the job's own snapshots (restic by its short id), a snapshot opens as a folder to browse, and **Restore** puts a file or folder back beside the original as `<path>.restored-<time>`, a new folder: the tool restores into it, device nodes, pipes and sockets are removed and setuid and setgid cleared before it opens, and nothing is ever overwritten. A Borg job browses only its own archives. **Check the repository now** starts the job's check. Not lab-tested yet.

**A key released at each run** (the step's second key choice). The repository key never stays on the host, and neither do the credentials of a storage service: StorageForge starts every run itself, so **backups stop while StorageForge is down or its vault is locked**, and start again when it is back. Keep a copy of the key somewhere else: without it nobody can read these backups, StorageForge included. The deploy writes the job's conf and its services but no timer, removes a key or credential file an earlier deploy of the job left there, and its job test makes the repository when none is there, with the key released for that alone. The schedule is `hourly`, `daily`, `weekly`, `monthly` or a five-field cron expression such as `30 2 * * *`, read in UTC; a systemd calendar time is refused, since StorageForge has to read it. Each minute StorageForge starts the runs that are due as a signed run of `storageforge-job run ID --key-stdin`, whose standard input carries the key and the credentials, released by the vault for that host and the step `backup` at that moment. `storageforge-job` reads them into variables, never into a file: restic reads the key from a pipe (`RESTIC_PASSWORD_FILE=/dev/fd/3`), Borg from a descriptor (`BORG_PASSPHRASE_FD`), Kopia in its environment, and a Google service account's key or an rclone remote's lines go into a folder of that run under `/run/storageforge/jobs`, in memory, with Kopia's connection, and are removed when the run ends, whether it worked or not. A time that passed while StorageForge was down runs once when it is back, not once for each missed time; meanwhile the job turns stale and raises its alert, which says why. The check runs on its own times (Saturdays at 04:00 for weekly, the 15th for monthly), started the same way. A scheduled run acts as the person who last deployed the plan, recorded as `schedule:NAME`; when that account is removed, disabled or loses `deploy.apply`, or when the key or a credential is marked sensitive (a person's step-up at each release, which a scheduled run cannot give), the job does not start, and a failed run says why and raises `job-failed`. A deploy run from the CLI acts as the CLI. A run that cannot reach its host is a failed run too. **Run now**, **Check the repository now** and **Dry run** on the Jobs page release the key the same way, for the person who asked; the plan's own dry run releases none and says to run the job's dry run to see what the retention would delete. The Jobs page shows such a job with a badge, *runs only while StorageForge is up*, and the same sentence in full. One minute's pass releases at most 60 secrets, inside what the key enclave allows. Each release is recorded as `run-repokey` (the key, never rotated) or `run` (a credential, which a rotation does not send to the host, since its next run takes the new value), at most once per host and day. Not lab-tested yet: Borg's `BORG_PASSPHRASE_FD`, and every run from StorageForge on a real host.

**A repository on another StorageForge host.** The job still runs on the host that holds the folder. It reaches the repository host with an SSH key of its own (`/etc/storageforge/jobs/ID.key`, made fresh on each apply), checks that host against the host key StorageForge pinned when it scanned it (`ID.hostkey`; a host with no pinned key is refused until it is scanned), and tries the step's routes in order, as a mirror job does. On the repository host the apply writes `/etc/storageforge/serve/ID.conf` and a line for the job's key in `storageforge-deploy`'s `authorized_keys`, with the same forced command as every job key. Whatever the job's side asks for, that command starts one server, chosen by the conf, which `storageforge-job` reads line by line and never runs: `rclone serve restic --stdio` in the repository folder for restic, `rclone serve sftp --stdio` there for Kopia, and `borg serve` kept to that folder (`--restrict-to-path` and `--restrict-to-repository`) for Borg. The key reaches nothing else on that host: no shell, no other folder, no other verb. `sshd_config` and sudoers are not changed. The deploy installs rclone on the repository host for restic and Kopia; Borg there comes from the Toolbox, of the same major version as on the job's host, and the check offers it. The repository folder is made, readable by root only, the first time the job reaches it. The job's key is new on each apply and the repository host allows it in at the end of its own part, so the job's own part does not make the repository: the job test after every host's part does, through the repository host, and then opens it. So two hosts that each hold the other's repository work in one apply.

**Append-only** (restic and Borg, a repository on another host only, off by default): the job's key can add to the repository but not delete from it, so a host that is taken over cannot delete its own backups either. Its retention then runs on the repository host, as a second job, `ID-retain`, which applies the step's retention to that job's snapshots only, each night at 05:30 (after a weekly or monthly backup, on its day), and gives the space back. That job holds the repository key too, in its own root-only `ID-retain.repokey`, delivered to the repository host as the job's is, so the key's policy has to allow that host; the check says so. A step that keeps every snapshot needs no such job and sends no key there. Kopia cannot be append-only here.

```bash
./plan.sh                  # report: sources, destination mounts, free space, SSH and sudo
./plan.sh --dry-run        # what rsync would transfer
sudo ./plan.sh --run       # copy; resumable, safe to rerun
sudo ./plan.sh --verify    # compare (add --checksum to read every byte)
sudo ./plan.sh --cutover   # finish move steps after a clean verify
sudo ./plan.sh --install   # mirror, rsnapshot and git timers
sudo ./plan.sh --run --step 2
./plan.sh --host rocks@10.42.0.3 --run
```

Each step runs on its destination host and pulls from the source over SSH with `rsync -aHAX --numeric-ids`. A step stops if its destination mount isn't mounted, so nothing lands on the root filesystem. Runs are logged to `/var/log/storageforge/`.

Only rsync's sending (read-only) side needs root on the source, so allow just that:

```bash
echo 'rocks ALL=(root) NOPASSWD: /usr/bin/rsync --server --sender *' | sudo tee /etc/sudoers.d/storageforge-rsync
```

Timers run as root without your SSH agent, so for scheduled steps root on the destination needs its own key on the source; `--install` checks this. [Deployed jobs](deployments.md#deployed-jobs) avoid that by giving each job its own key, limited to its own folder.

## NFS and SMB shares

Shares you add to a host's design can be deployed; shares a scan found are only reported. **+ Export**, or **Share this…** on a mount point, opens the share wizard:

1. **Folder:** browse the server's file system from the index. Each folder shows the disk or network mount it lives on, mounts below it, and shares already there.
2. **Access:** NFS (one rule per client or subnet, with presets, one-click subnets of scanned hosts, and `crossmnt` when filesystems are mounted inside) or SMB (users and read-only).
3. **Clients:** where each client mounts it, picked by browsing that client's own file system.
4. **Review:** what will happen, then **Save and deploy** (a read-only report first), or **Save only**.

Each step is checked as you go: system and pseudo paths, re-exporting a network mount, folders not in the index, duplicate names and paths, nested exports, filesystems inside the share, and per client a mount point that already holds a disk or share, sits inside a network mount, is a system folder, or would hide files. NFS shares must name their clients.

`sudo ./shares-<host>.sh --apply` on the server:

- installs the NFS server or Samba if missing (apt, dnf, zypper or pacman);
- writes its own `/etc/exports.d/storageforge.exports` and `/etc/samba/storageforge.conf`, and adds one include line to `smb.conf` after a backup;
- checks the config with `testparm`, labels SMB folders `samba_share_t` when SELinux is enforcing, opens firewalld or ufw for the listed clients, and starts the services;
- reports Samba accounts that still need `smbpasswd -a`.

On each client it installs the mount helper, keeps SMB credentials in a 0600 file (asking once), appends an fstab line with `_netdev,nofail,x-systemd.automount` after a backup, and mounts the share. Existing fstab lines are never changed; a different line for the same mount point is a conflict to fix by hand. After adding a line it runs `findmnt --verify`: an error the new line brought puts fstab back as it was and prints why. Errors that were there before (an unplugged USB disk's line, say) are printed and left alone, and no longer block the share. `--only server` or `--only clients` limits a run.

**Shares** on the topology toolbar (or **Manage shares…** on a host's menu) lists every share on the hosts in view: its folder, who may use it, who mounts it, its state and any check problems. Edit or remove designed shares from there; removing a deployed share takes it down at the next deploy.

**Taking over a share the host already had.** A share the scan found in the host's own `/etc/exports`, `/etc/exports.d` or `smb.conf` has **Edit (take over)** there, and **Edit…** on its box in the topology. The share wizard opens with it filled in: each NFS client with its own options, and the Samba settings a design can hold (comment, browseable, guest, read and write lists, masks, force user and group, inherit, hosts deny, encryption, max connections). Settings it cannot hold are named in the wizard, to add back by hand. Saving puts it in the design. Deploying then comments out its lines in the host's file, after a backup (`# taken over by StorageForge <stamp>: …`), and writes it into StorageForge's own file, so it is never shared twice; the report run shows those lines first. A copy of the section in another file `smb.conf` includes is a conflict, since StorageForge edits only `smb.conf`. Until a share is taken over, a new share of the same folder or name is refused.

## Storage tasks

Tasks are small programs built from blocks in the **Tasks** view. They run on one host, by hand or on a systemd timer.

![Tasks view](images/tasks.jpg)

| Group | Blocks |
| :--- | :--- |
| Guards | Require mounted, Require free space, Require host up |
| Control | If (mounted, exists, free below, weekday, day of month, host up, command succeeds) with then/else, Try with a fallback, Stop |
| Copy | Copy with rsync (copy or mirror; one side may be another host), Rotating backup (dated hard-linked folders, keep N), Verify copy |
| Snapshots | btrfs snapshot, Prune btrfs snapshots, Send btrfs snapshots, ZFS snapshot, Prune ZFS snapshots, Send ZFS snapshots |
| Services | Docker compose stop/start/restart, systemd unit stop/start/restart |
| Other | Make folder, btrfs scrub, btrfs reclaim space, Run command, Wait, Log |

"If the task fails" blocks run after a failure. Templates cover nightly mirrors, btrfs and ZFS snapshot rotations, rotating backups, stop-snapshot-start and a weekend scrub. Schedules are by hand, hourly, daily at 02:30, every 6 hours, Sundays at 03:00, monthly, or any systemd calendar time.

Every block is checked against the index while you edit: paths, btrfs and ZFS targets, overlapping copies and free space at the destination. A copy onto a data disk with no guard is flagged (if that disk is missing, the copy fills the system disk), as is a mirror whose source disk could be unmounted (it would empty the copy). Both come with a one-click **Add Require mounted** fix.

```bash
./task-nightly-archive.sh               # read-only: checks the guards, prints each command it would run
sudo ./task-nightly-archive.sh --run
sudo ./task-nightly-archive.sh --install     # /usr/local/lib/storageforge/tasks + sf-task-<name>.service (+ .timer)
sudo ./task-nightly-archive.sh --uninstall
```

Runs take a lock, so they never overlap, and leave `/var/lib/storageforge/tasks/<name>.last`. **Deploy** does the same from the web UI: Dry run, Install, Run now or Uninstall. A task moved to another host is uninstalled from the old one, and a task installed on a host cannot be deleted until it is uninstalled.

## Unified task scheduler

The unified scheduler runs any task StorageForge can do on target client hosts on a cron schedule, fired by a systemd timer, or by cron where the host has no systemd, and checked on the server. Hosts need bash and the usual tools, not Python. With no flags the install script only reports:

- **Supported operations:** Storage tasks (`task`), staged change plans (`change`), data move plans (`move`), NFS/SMB share configurations (`shares`), or arbitrary shell commands (`command`, which needs the `hosts.command` permission). What a schedule runs must be meant for its host. Scans run from the server: set the host's own scan interval.
- **Scheduling & execution control:** Standard 5-field cron expressions, timezone awareness, allowed time windows (`HH:MM-HH:MM`), concurrency policies (`skip`, `queue`, `replace`), execution timeouts, random jitter, nice/ionice scheduling priorities, environment variables (not ones that change what runs, such as `PATH` or `LD_PRELOAD`), a user to run a command as, and retries with backoff. With cron, the runner wakes every minute and applies the schedule's expression and timezone. Pausing updates the host; the Deploy tab shows it as pending if the host can't be reached.
- **Runner:** `/usr/local/lib/storageforge/scheduler/run-<id>.sh`, one bash script per schedule. It takes the lock, runs the task, records `/var/lib/storageforge/scheduler/<id>/runs.jsonl` (readable, no output) and `last.out` (root only), and posts bearer-authenticated reports to `/api/scheduler/report` if a report URL is set (Deploy tab). Without one, or with a script downloaded by hand, which carries no token, runs arrive with the next scan.
- **What a run's status means:** `reported`: the host says it finished, and nothing has checked. `verified`: mount, free space and path rules passed against a scan newer than the run; the next scan of the host makes this check. `verify_failed`: an output pattern or one of those rules failed. `failed`: the task's exit code was not 0. Policies `report_only` and `none` stop at `reported`.
- **Alerts:** a schedule whose latest run is `failed` or `verify_failed` opens one alert, which is pushed to the alert channels routed for crit, is critical so it cannot be muted or snoozed (the schedule's "Alert on ..." choices below decide whether it opens), and resolves when a later run goes well. It opens only for what the schedule's "Alert on execution failure" (exit code not 0) and "Alert on server verification failure" choices ask for. A schedule with no good run for twice its period plus an hour opens a warning alert either way.
- **Management:** Configured via the Web UI **Schedule** panel, REST API (`/api/scheduler/*`), CLI (`storageforge-index schedule`), and deployed over SSH with signed deploy access. Missing reports are automatically picked up during subsequent host scans.

## From a planner design

The [planner's Export view](planner.md#export) turns a design into change-plan tasks (`POST /api/planner/changes`) and stages them here, so a design reaches a host through the same checks, report-first script and deploy as any other change plan. Drive tasks staged this way need the device typed again before the plan can be saved. Pools, ZFS datasets, mdadm and LVM have no task type yet and are listed as "by hand".

From Cleanup → Duplicates, expand a set of identical files on different hosts and choose **Keep these two in sync**. Select the source, the destination filename, and the schedule. The same plan can be prepared with `storageforge-index copies sync --file nas:/data/report.pdf pc:/archive/report-copy.pdf --keep-replaced`. Review it in Moves and deploy it to start the timer. A single-file mirror updates only the named copy. If the source disappears, the destination is retained.
