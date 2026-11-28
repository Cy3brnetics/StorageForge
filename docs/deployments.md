# Deployments

Every plan can be downloaded as a script. **Deploy** runs the same script on the hosts from the web UI instead: a read-only report first, then apply. It works through a small runner on each host that runs only scripts StorageForge signed, for that host, in the last 10 minutes.

![Deploy panel](images/deploy.jpg)

The full design and its reasoning are in [deployments-design.md](../deployments-design.md).

## How a deploy reaches a host

```text
 vault: storageforge-signing (ed25519) ──SSHSIG──► request = header (host, machine, issued, nonce, args) + script + signature
 vault: storageforge-deploy  (ed25519) ──ssh────► storageforge-deploy@host
     authorized_keys: restrict,command="sudo -n /usr/local/sbin/storageforge-run"
     sudoers:         storageforge-run, and storageforge-job --serve *   (nothing else)
     storageforge-run checks, in order:
       the signature verifies (ssh-keygen -Y verify, namespace storageforge-deploy)
       host is this machine's short name, and machine is its /etc/machine-id
       issued less than 10 minutes ago (and not more than 5 in the future)
       the nonce was never used (claimed atomically)
       args match a strict character set
     then: bash <script> <args> as root; output and exit code come back over ssh
```

The deploy key alone runs nothing: every request needs a fresh signature from the signing key, which never leaves the vault. Every signed script also brings an older `storageforge-run` up to date, so hosts set up earlier get new checks without rerunning the setup. Refused requests exit with code 97 and are logged to `/var/log/storageforge/run.log` on the host.

Hosts need OpenSSH 8.1 or later for `ssh-keygen -Y`.

## Setting up deploy access

Once per host, either:

- **Deploy → Set up…** in the web UI, with a sudo password typed into the request: the scan user's own, or an admin account's. The password is used for that one SSH session and never stored. If the account has passwordless sudo, sudo never checks it, so anything you type works: the result then warns you, and says when that means the scan key has full root on the host. Afterwards StorageForge binds the deploy key to the host and proves a signed run works.
- **By hand:** download the setup script (`POST /api/deploy/setup-script`, or `storageforge-index deploy setup-script`), run it as root on the host, then press **I ran it: test** so StorageForge binds the key and tests a signed run.

The setup creates the `storageforge-deploy` system user (no password, root-owned `authorized_keys`), `/etc/sudoers.d/storageforge-deploy` (checked with `visudo -cf`), `/usr/local/sbin/storageforge-run`, and `/etc/storageforge/allowed_signers`. The removal script (`--remove`, or **Remove** in the UI) undoes all of it.

## Running a deploy

`POST /api/deploy/start` with a kind and a reference:

| Kind | Ref | Hosts, in order | Report | Apply |
| :--- | :--- | :--- | :--- | :--- |
| `shares` | server host | the server, then each client (including clients the last deploy had and the design dropped, so their mounts are removed) | `shares-<host>.sh` | `--apply` |
| `jobs` | move plan id | source hosts first (serve config and keys), then the hosts that run the jobs | job configs that would change | install jobs and timers; `remove: true` deploys an empty plan, removing its jobs |
| `changes` | change plan id | each host in the plan, and the receiving and sending hosts of its [sends](#sends-between-hosts) | `changes-<plan>.sh` | `--apply`, plus `--destructive` when asked |
| `tasks` | task id | the task's host (and its previous host, to uninstall), and those of its sends | dry run | `--install`; `run: true` runs once; `remove: true` uninstalls |
| `schedules` | schedule id | the scheduled task's host, and those of its sends | dry run (`--report`) | install client runner, config, cron file; `run: true` runs once; `remove: true` uninstalls |
| `updates` | `all`, or one host | every host set up for deploys, side by side | refresh the package lists and list what would be installed | install it with the host's package manager |

Scans record each host's package manager (apt, dnf, yum, zypper or pacman) and whether it has the NFS server (`exportfs`), Samba (`smbd`), the client mount helpers (`mount.nfs`, `mount.cifs`), `rsync` and `rsnapshot`. The share check uses this to say what a deploy would install, such as `the deploy installs nfs-kernel-server with apt-get`. A host that lacks a program and has no known package manager is a critical problem: install the program by hand and rescan. When the deploy runs, the script looks again on the host itself, and installs what is missing at that moment with the package manager it finds. A failed install is a conflict that shows the package manager's last lines and fails that host.

Move plan jobs work the same way for `rsync` (on the host that runs the job and, when the source is elsewhere, on the source) and `rsnapshot` (on the host that runs the job). The plan check says what a deploy would install. On dnf and yum, rsnapshot comes from EPEL, which must already be enabled.

The report runs first on every host. Apply stops at the first host that fails. Every host involved must have deploy access, or the request is refused with the list of hosts to set up. Each run is recorded in `deploy_runs` (output capped at 256 KiB) and in the audit log; the UI polls `GET /api/deploy/groups/<id>` while it runs.

**Smooth execution:**
- **Cancel:** A running deploy can be cancelled (`POST /api/deploy/groups/<id>/cancel`). Upcoming queued hosts will not start; **Force stop** additionally terminates SSH processes for any currently running scripts.
- **Retry:** If a deploy fails, is cancelled, or finishes incompletely, **Retry failed hosts** (`POST /api/deploy/groups/<id>/retry`) re-runs only the unfinished hosts with fresh keys. A send's hosts get theirs together.
- **Stale dry run protection:** Applying from a report checks that the plan has not changed since the dry run was inspected (`report_group`). If modified, Apply refuses with code 409 so changes are reviewed before running.
- **Scan confirmation & log capture:** Scans read completion records written by the runner (`/var/lib/storageforge/run/runs.jsonl`) and storage tasks (`/var/lib/storageforge/tasks/`). A scan matches nonces to confirm actual execution results on the host. If a script or scheduled task failed, a signed read-only log fetch runs automatically over deploy access (once per problem) to retrieve journal and runner logs.

## System updates

**Deploy > System updates** updates hosts' operating system packages. **Update all hosts** installs every pending update on every host set up for deploys, and **Check for updates** only reports them. Each host also has its own **Update** button. Starting one needs `deploy.apply` (`deploy.report` for a check) and a password typed in the last 5 minutes, like any other deploy.

| Manager | Update | How it is counted |
| :--- | :--- | :--- |
| apt | `upgrade --with-new-pkgs`; `dist-upgrade` on Proxmox | simulated run |
| dnf, yum | `upgrade` | `check-update` |
| zypper | `update`; `dist-upgrade` on Tumbleweed | `list-updates` |
| pacman | `-Syu` | `checkupdates`, from pacman-contrib. Without it the count is unknown, because `-Sy` alone risks a partial upgrade |

What it does differently from other deploys, and what to expect:

- **One host failing stops none of the others.** Up to 16 hosts run at once. **Retry failed hosts** runs only the ones that did not finish.
- **It never reboots.** Hosts waiting for a reboot are marked in the list.
- **Local config files are kept.** On apt, an upgrade keeps your version of a changed config file. Other managers keep theirs or save the new one beside it, as they do by default.
- **Services can restart.** Package scripts restart their own services, so a Docker or Samba update interrupts what is using them. Updating the host StorageForge itself runs on can restart StorageForge and end the run's tracking, so update that host separately.
- **Running jobs are not waited for.** Pause or finish a long backup on a host before updating it.
- **Losing the connection does not stop the package manager.** It runs detached on the host, so Cancel, Force stop and network failures leave it to finish. The run then shows as stopped: **Check for updates** shows where the host ended up.
- **Appliances are left out.** TrueNAS, XCP-ng and XenServer are listed as unable to update and skipped. Proxmox is updated, and a host with its paid repository on fails at the refresh, with what to change.

Nothing new is stored: the list reads each host's last `updates` run from `deploy_runs`.

## Existing rsnapshot and snapper jobs

Jobs set up by hand don't need redeploying. Each scan looks for them read-only:

- **rsnapshot:** `/etc/rsnapshot*.conf`, `/etc/rsnapshot.d/`, any file under `/etc` or `/usr/local/etc` with a `snapshot_root` line, and any `-c` path named by cron or a systemd unit. Then its cron lines, timers, snapshot folders and last log line.
- **snapper:** `/etc/snapper/configs/*`, its snapshots and the snapper timers.

**Deploy > Existing snapshot jobs** lists what was found. **Look as root** runs the same search as a signed, read-only script, for what the scan account can't read: root's crontab, `/root`, a config or snapshot folder with mode 0700. Snapshot folders with no config found are listed too, so they can prompt that look.

**Import** adds a tracked job with an `x-` id and changes nothing on the host. The job keeps its own config and schedule.

| Action | rsnapshot | snapper |
| :--- | :--- | :--- |
| Run now | `rsnapshot <lowest level>` in a transient unit, refused if its mount is gone | `snapper create -c timeline` |
| Dry run | `configtest`, then `-t` | shows the config and snapshot list |
| Pause, resume | timers; exact cron lines commented with `#sf-paused `; x bit on `cron.daily` scripts | `TIMELINE_CREATE` |
| Retention | counts on `retain` lines, undone if `configtest` fails (old copy in `<config>.sf-bak`) | `TIMELINE_LIMIT_*`, `NUMBER_LIMIT` |
| Restore | `cp -a` to `<original>.restored-<time>`, local sources only | the same, from `.snapshots/<n>/snapshot` |
| Forget | stops tracking; nothing changes on the host | the same |

These jobs can't report runs, so state comes from what they leave. A new snapshot counts as a good run and an error in the rsnapshot log as a failed one. A job with no schedule found is never counted as late, and one whose snapshots can't be seen shows `unseen`. If a scan can't see a job's snapshots and the host has deploy access, the scan also runs the signed look. Without deploy access, a job can be imported but not managed.

Before running a config as root, the script refuses one not owned by root or writable by group or others, because `cmd_preexec` in it would run as root. A lower retention count deletes the oldest snapshots at the next rotation or cleanup, so it needs `deploy.destructive`.

**New snapshot job** picks the tool from the folder's filesystem:

| Filesystem | Tool |
| :--- | :--- |
| btrfs | snapper: the config is created here, on a subvolume |
| ext4, xfs, f2fs and others with hard links | rsnapshot: plan a step in Moves |
| zfs | neither: a ZFS snapshot task or sanoid |
| vfat, exfat, cifs | neither: no hard links, so each snapshot would be a full copy |

## Existing restic, Borg and Kopia backups

Each scan also looks, read-only, for backups made with restic, Borg or Kopia that StorageForge did not deploy:

- cron lines (`/etc/crontab`, `/etc/cron.d`, the `cron.hourly` to `cron.monthly` scripts, and crontabs) and systemd services, with their timers and the environment files they name, that run `restic`, `resticprofile`, `autorestic`, `borg`, `borgmatic` or `kopia`;
- borgmatic configs (`/etc/borgmatic/config.yaml`, `/etc/borgmatic.d/`, root's `~/.config/borgmatic`), resticprofile profiles (`/etc/resticprofile/profiles.*` and root's `~/.config/resticprofile`) and Kopia connection files (root's `~/.config/kopia/*.config`).

**No secret leaves the host.** The search redacts on the host, before anything is printed. A cron, unit or environment line keeps its command, and every `NAME=value` whose name is not a place or a switch (`RESTIC_REPOSITORY`, `BORG_REPO`, `KOPIA_CONFIG_PATH` and a few more) becomes `NAME=<hidden>`, as does the value of every option whose name holds `pass`, `secret`, `token`, `key`, `credential` or `auth`, what `echo`, `printf`, a here-string or a crontab's `%` feed the command, and a URL's password. A config gives only its tool's own fields (repositories, sources, `keep_*`, the storage type, bucket and path), and for a key that holds a secret only that it is set. What was found, and only that, is kept in the host's inventory.

`GET /api/deploy/backupjobs` lists what was found on every host, and `POST /api/deploy/backupjobs/probe` (`deploy.report`) runs the same search as root, as a signed, read-only script, for what the scan account can't read: root's crontab, a config with mode 0600. The Jobs page lists them under the rsnapshot and snapper jobs found, with **Look as root** and **Import**.

### Importing one

**Import** (`POST /api/deploy/backupjobs/import` with `{"host", "key"}`, the key the list gives, `deploy.apply`) tracks it as a job, `x-bk-` and a number, and changes nothing on the host: its cron line, timer and config keep running it, and StorageForge never puts `storageforge-job` in its place. It shows on the Jobs page with its tool, sources, retention and schedule, and turns stale and raises the job alerts as other jobs do. **Forget** stops tracking it and leaves the host as it is.

What it can do depends on how the host runs it:

- **borgmatic, resticprofile, or Kopia with a saved password** (`repository.config.kopia-password` beside the connection file): these open the repository with the host's own setup, so StorageForge can list its **Snapshots**, browse one and **Restore** a file or folder beside the original (`<path>.restored-<time>`, in a new folder cleaned of device nodes, pipes, sockets and setuid bits before it opens, never over anything), and a **Dry run** shows what the next backup would read and what retention would delete. A newer snapshot is a good run: after a scan, at most once an hour, one signed read-only run lists the snapshots of each such backup on the host, and listing them on the Jobs page counts too. **Run now** runs `borgmatic create`, `resticprofile backup` or `kopia snapshot create --all`, or starts the unit that runs it. A config that anybody but root can write is refused before anything runs as root, since borgmatic and resticprofile run hooks from it.
- **restic, Borg or Kopia run by hand from a cron line or a unit**: its password is in the line or the unit, which the scan only saw hidden, so StorageForge never opens that repository: no snapshots, browse, restore or dry run, and its runs are not read. **Run now** starts its unit (a cron line is refused), and the job warns that whoever can read that file can read the secret. Take it over to have the rest.

**Pause** and **Resume** work for each: a cron line becomes `#sf-paused <line>` and back, a timer is disabled with `--now` and enabled again, a service is disabled, and a `cron.daily`-style script loses its execute bit. The scan saw a cron line with its secrets hidden, so the pause script redacts each line of the file again on the host, with the scan's own program, and changes the line whose redaction matches; the real line never leaves the host. **Log** shows the journal of its units and of the runs StorageForge started, never cron's own log, which can hold a command's password.

**Retention** is the only thing changed in place (`POST /api/deploy/jobs/<id>/retention`, `deploy.destructive`, since a lower count deletes snapshots at its next prune): borgmatic's `keep_*` and resticprofile's `keep-*` counts that the config already sets, one line each, keeping its indent and comment. The config is first copied to `CONFIG.sf-bak`; a count it sets more than once (several profiles or sections in one file) is refused, and when borgmatic or resticprofile refuses the changed file it is put back as it was. What the tool says of the config is not shown, since a schema error can quote a passphrase. For Kopia, the counts are set in the repository's global policy, after the old policy is saved beside the connection file as `repository.config.sf-policy-<time>.json`; a folder with a policy of its own keeps it. Anything else is changed by taking the backup over. **Not lab-tested** (BK-12).

**Take over** (`POST /api/deploy/backupjobs/take-over`, `deploy.apply` and `plans.edit`, since it writes a plan) turns an imported backup into a new Moves plan, "… taken over from HOST", with a backup step for each folder it backs up, filled from what was found: the tool, the repository (a folder of the host, a folder of another scanned host over SSH, or a storage service restic or Kopia reaches), the retention counts a backup step keeps, its schedule and, for borgmatic, its exclude patterns. The response says what was left out, such as a repository under a login's home folder. Give the folders when the scan saw none (a Kopia connection names none, a cron line's are not read), and the backend's credentials as vault secrets. The repository key is either a vault secret you add first with `vault secret-add`, or the host's own password file, named by its path (`key_file`): that file stays where it is, StorageForge never reads or copies it, and the deploy only checks that it is a file of root's that nobody else can read or write. A key in the host's own file is for a backup taken over only, is never released at each run and cannot go with append-only. StorageForge never reads a secret off a host.

Nothing changes on the host until the plan is deployed. Then, after the new jobs of the host are set up and before their timers are switched on, and only when nothing before it in the host's script went wrong, the apply copies the old config to `CONFIG.sf-takeover-<time>` (the config itself stays where it is, as it is), comments out each cron line that ran it as `#sf-taken-over <line>` (found by redacting each line again on the host, as pausing does), takes the execute bit off a `cron.daily`-style script, and disables its timer with `--now` (the unit file stays). Nothing is deleted. While the new jobs are paused it is left running. The repository is the same, so its snapshots stay; the new jobs' retention looks only at their own snapshots. Each new job records what it took over, and a copy of the plan cannot take the same backup over a second time.

Removing the new job from its plan does **not** bring the old backup back: it may be stale by then. **Give back** (`POST /api/deploy/jobs/<id>/give-back`, `deploy.apply`), on the new job or on the imported backup, does: its cron lines are uncommented, its script gets its execute bit and its timer is enabled again, and from then on the plan's applies leave it alone. The new job keeps running as its plan says until its step is removed. Take over and give back are audited with the job id, never a value. **Not lab-tested** (BK-13).

Kopia repositories in the index (a folder holding `kopia.repository.f`) fill the backup cell of the 3-2-1 matrix as restic and Borg folders do: for the host's other rows, never as off site.

A backup job, deployed or imported, fills the backup cell of the folder it backs up, with its repository (`restic nas01:/mnt/backup/photos`, `borg backup01:/srv/backup/photos`, `restic s3:bucket/prefix`) and its last good run. It counts as off site only where it is one: a repository on another StorageForge host when that host is marked off site, or a storage service whose step keeps **Counts as off site** (on by default; untick it for a store on the same network, such as a MinIO here). A folder of the same host never counts, and neither does a repository an imported backup names. A repository a backup job writes is not shown again as a detected backup of the host's other rows. The command line has the same lists and actions as the Jobs page under `storageforge-index jobs` (`backup` is the database backup).

A restore test can test a backup job: **`POST /api/deploy/jobs/<id>/restore-test`** (`plans.edit`) or `storageforge-index jobs restore-test JOB --scratch DIR` saves a change plan with a `restore-test` step that names the job (`job`) instead of a repository and a key. Deployed from Changes, it runs on the job's host and restores the job's newest snapshot of its folder, whole, into a scratch folder with the job's own key file, credentials, repository host and routes (`storageforge-job restore-latest`), then compares the SHA-256 of the files that did not change since. No second copy of the key is made. A job whose key is released at each run, an imported backup and the retention job of an append-only repository cannot be tested this way, since none leaves a key on the host. Restore tests take Kopia too: a Kopia repository named in the step is a folder, opened with a connection file of the run's own in the scratch folder. **Not lab-tested** (BK-14).

## Deployed jobs

Deploying a move plan turns each step into a job with the id `p<plan>-<step>`. A job runs on its destination host and pulls from its source through `storageforge-job`, a static program the deploy installs.

**On the destination (the host that runs the job):**

| File | Purpose |
| :--- | :--- |
| `/usr/local/sbin/storageforge-job` | runs, verifies, cuts over, lists and packs snapshots, and restores from a backup job's repository |
| `/etc/storageforge/jobs/<id>.conf` | the job's settings |
| `/etc/storageforge/jobs/<id>.key` (0600) | the job's own SSH key for the source |
| `/etc/storageforge/jobs/<id>.token` (0600) | the token it reports with |
| `sf-job-<id>.service` and `.timer` | the run, scheduled for mirror, rsnapshot and git steps (and per level for rsnapshot) |
| `sf-job-<id>-verify.timer` | optional weekly or monthly checksum verify |
| `/var/lib/storageforge/jobs/<id>/runs.jsonl` | one line per run |

**On the source:** `/etc/storageforge/serve/<id>.conf` (allowed root, pre/post commands, snapshot mode) and a forced-command line for the job's key in `storageforge-deploy`'s `authorized_keys`. Through it the key can only run `pre`, `post`, `snap`, `unsnap`, `ping`, `rsync --server --sender` and `git-upload-pack` for paths under the job's root. It refuses `--remove-source-files`.

**On the repository host of a backup job** (a repository on another StorageForge host): `/etc/storageforge/serve/<id>.conf`, which names the tool, the repository folder and whether it is append-only, and a forced-command line for the job's key. The conf is read line by line and never run. Through the key, whatever it asks for, `storageforge-job --serve` starts exactly one server in that folder: `rclone serve restic --stdio` (restic), `rclone serve sftp --stdio` (Kopia) or `borg serve --restrict-to-path --restrict-to-repository` (Borg), each with append-only where the step asks for it. With append-only and a retention, the repository host also runs the job's retention as a job of its own, `<id>-retain`. See [Plans and scripts](plans-and-scripts.md#data-moves).

Keys and tokens are made fresh on every apply and travel only inside the signed request. StorageForge keeps the public key and the token's SHA-256. Each deploy only touches its own plan's jobs (the `p<plan>-` prefix) and removes those the plan no longer has. A plan with deployed jobs cannot be deleted until they are removed.

**One run:**

1. A run outside its window (for example `01:00-06:00`) exits as skipped; a run is stopped at the end of its window and the next one resumes.
2. Day or night bandwidth limit, by start time.
3. `pre` on the source (stop a stack, dump a database).
4. On btrfs, a read-only snapshot of the source subvolume; `post` runs straight after it, so a stopped stack is only down for the snapshot.
5. The transfer: rsync for copy, move and mirror; `rsnapshot <level>` for rsnapshot; `git remote update` for git.
6. Snapshot removed, `post` if it has not run yet (a trap runs it even when the transfer fails).
7. The result goes to `runs.jsonl` and to `<report URL>/api/jobs/report` with the job token.

Copies do not carry SELinux labels, since a label belongs to the host holding the file. After restoring onto an SELinux host, run `restorecon -R <restored folder>`.

**Actions** on a deployed job: Run, Dry run, Verify (`rsync --checksum` dry run listing differing files), Pause, Resume, Cutover (move steps, after a clean verify), Log (journal), and for rsnapshot jobs Snapshots, browse a folder in one, and Restore. A restore goes back to the source as `<path>.restored-<time>` and never overwrites anything. Across hosts it is a tar stream from a signed `pack` run into a signed `unpack` run.

## Sync engine

Options on a move step, under **When deployed as a job**. All are off by default, and a job with none of them connects as it did before.

**Routes.** A step can list up to 4 addresses for its source, each `lan` or `mesh`, with an optional interface (`mesh 100.64.0.20 tailscale0`). This works with any overlay that gives the host an interface and an address: ZeroTier, NetBird or Tailscale.

- Each run takes the first route that answers, in the listed order. A route whose interface does not exist is skipped.
- All traffic is inside SSH on every route, so the LAN path is encrypted too, and the overlay adds its own tunnel.
- Every route must present the same host key: the one StorageForge pinned when it scanned the source. Without a pin, the first connection is trusted. Rescan before deploying to get one. A different machine holding the LAN address on another network fails this check and the job moves to the mesh. Jobs without routes check the pinned key too, so after a source is reinstalled and rekeyed, deploying again gives them the new one.
- **A bandwidth limit applies only on a `mesh` route.** The `lan` route runs unthrottled.
- **When a route drops mid-run:** SSH notices within about 30 seconds, the job looks for a route up to 5 times and rsync resumes from `--partial-dir`. rsnapshot and git runs pick a route at the start and do not move during a run: they fail and the next run tries again, because retrying rsnapshot would rotate twice. A running transfer does not move back when the LAN returns; the next run uses it.
- OpenSSH on the runner needs `BindInterface` if a route names an interface. The deploy report checks this.

**Dedup before transfer** (copy, move and mirror; needs `python3` on both hosts):

1. An rsync dry run lists what would be copied, so excludes and rsync's own checks apply. If nothing changed, nothing is hashed.
2. Only files of at least the minimum size (1 MiB) with a same-sized file at the destination are hashed on the source, through the job key's `hashes` command.
3. The local candidate is read and hashed again. Where it matches, the file is made with a reflink, then a hard link if allowed, then a local copy, and rsync finishes its owner, mode and attributes.

Same-host jobs first try a reflink straight from the source. Each host keeps its index in `/var/lib/storageforge/index/<job>*.db` (SQLite, root only): path, size, mtime, inode and hash.

The pool is only that job's own destination. Sharing a pool across jobs would let a taken-over source name another job's hash and read that file back through a restore. Paths from the source are opened below the job's folders and through no symlink. If any of this fails, rsync copies the file as usual.

Hard links are off by default because two names then share one inode: editing either one on the destination changes both. They are used only where the owner, mode and mtime already agree. Jobs never use `--inplace`, because writing into a shared file would change every name for it.

**Snapshot streams** (mirror steps; btrfs or ZFS on both sides). The source must be the root of a subvolume or dataset, because only a whole one can be sent and a job key may read no more than its folder. The run refuses anything else. A stream takes no excludes.

| | btrfs | ZFS |
| :--- | :--- | :--- |
| On the destination | `<dst>/.storageforge-stream/<snapshot>`, with `<dst>/latest` linking to the newest | child dataset `<dataset>/sf-<job>`, not mounted (`receive -u`, never `-F`) |
| Verified by | the source's subvolume UUID against the copy's Received UUID | the snapshot's `guid` on both sides |
| Incremental when | both sides still have the last snapshot; otherwise it sends in full | both sides still have it; otherwise the run stops, since a full receive would need that dataset gone |

Older sync snapshots are removed only after the new copy verifies, and a failed attempt's copy is removed straight away. Removing a job removes its snapshots on the source and leaves the received copy. A limit on a stream needs `pv` on the runner; without it the run says so and sends unlimited.

**Room check.** Before a run, and again with rsync's estimate of what it will send, the job checks free space plus a reserve (default 1 GiB). On btrfs it also checks metadata room, on ZFS that the pool is under 90% full, and elsewhere that inodes remain. Otherwise the run stops with exit 6, before copying anything. An rsync estimate takes a full dry run, and an incremental btrfs send has no estimate, so it uses twice the size of the last one.

**duperemove.** Weekly or monthly on the job's destination, inside its run window, holding the volume lock alone. Also available as **Run duperemove now**. What it frees and how much is shared go to the job's run history and the `space_metrics` table of its index.

**The volume lock.** Each job opens `.storage.lock` at its destination mount (`/var/lib/storageforge/locks/` for the root filesystem) and holds an advisory `flock` until it ends. Copies, mirrors and verifies share it. rsnapshot, git and duperemove take it alone. A job that waits an hour exits 75. StorageForge itself makes no git auto-commits, so put your own under the same lock:

```bash
storageforge-job with-lock /srv/data -- git -C /srv/data/repo commit -am auto
```

**State events.** One JSON line per state on stdout (so also in the journal), in `/var/lib/storageforge/jobs/<id>/state.json`, and to `POST /api/jobs/state` at most every 30 seconds, shown on the job's row in the Deploy tab:

```json
{"event":"sync","job":"p1-s1","run":"…","state":"transferring","percent":42,"speed":"38.20MB/s","dedup_ratio":0.31,"route":"mesh","node":"100.64.0.20","at":1793486873}
```

States are `starting`, `route`, `transferring`, `streaming`, `failover`, `finished` and `failed`. Progress goes up to 100% for rsync transfers only; a stream shows `streaming` with no percentage.

## Sends between hosts

A btrfs or ZFS send to another host, from a [change plan, a task or a schedule](plans-and-scripts.md#sending-snapshots), runs as signed runs on both hosts. **Both hosts need deploy access**: until the receiver has it, the check says `crit` with the steps and `POST /api/deploy/start` answers 409, with a `denied` audit row. There is no unsigned way there, and no root key is needed between the hosts.

```text
 a report    receiver: report, what is there and what it would hold    sender: report    the plan's script, reading the receiver if it has a key yet
 an apply    1. receiver: /etc/storageforge/receive/<id>.conf, a forced-command line for this send's new key, storageforge-job if it is older
             2. sender: /etc/storageforge/sends/<id>.key and .hostkey (the receiver's key, as StorageForge pinned it), then a test of the key
             3. sender: the plan's or task's own script, which sends over that key
             4. a plan, or Run now of a task not installed: a signed --remove on both hosts, which also prints the receiver's record
```

Each is a run of its own, in order, with the kind `sends`, under the host it ran on. With no flags each script only reports. A deploy of a plan or task touches only its own sends: `r<owner>-` in the id, with `c<plan>`, `t<task>` or `s<schedule>` for the owner, and it removes those it no longer has, on hosts it no longer uses. **Retry failed hosts** runs both hosts' `sends` runs again, whichever host failed, because the key is new on every apply.

| | Change plan, Run now of a task not installed | Installed task, schedule |
| :--- | :--- | :--- |
| When it fires | With a person there, through a deploy | On a timer, with nobody there |
| The key | Removed after the run, and ended by an expiry 12 hours out if that removal never runs. The next apply on that host takes off what expired | Stays until **Uninstall**, which removes it from both hosts |

A run that holds a send gets up to 6 hours, as a restore does, where other deploys get 30 minutes.

**What can't receive.** A host that cannot be enrolled cannot be a receiver. TrueNAS, XCP-ng and XenServer refuse deploy access, so sending to one needs a Moves step or the appliance's own replication. A [remote node](remote-nodes.md) is reached only through its tunnel, so another host cannot send to its `127.77.x.y` address, and the check says so.

**After an upgrade.** A plan or task that sends to another host needs its receiver enrolled, and then one deploy, to get its key. A task or schedule installed by an earlier version keeps its old script, which logs in with root's key, until you deploy it again. Remove the root key from the receiver's `authorized_keys` once you have.

[Security](security.md#sends-between-hosts) has the verbs, the record and what a stolen key can still do.

## Reporting, alerts and drift

**Report URL.** Set it under **Deploy → Reporting and alerts** to the address hosts can reach StorageForge at. For an `https` URL with the self-signed certificate, jobs trust the certificate in `STORAGEFORGE_REPORT_CA_FILE` (compose sets it). Scans also read the last runs from `runs.jsonl`, so history fills in even when a report could not be sent.

**Alerts** are evaluated every 5 minutes and right after a job reports:

- a job failed;
- a job is stale (no good run for twice its schedule period plus an hour);
- a scheduled task failed or failed server verification;
- a schedule is stale (no verified run for twice its period plus an hour);
- a verify found differences;
- drift on a host;
- a deploy failed.

Besides failed, late and differing jobs and drift, alerts cover what scans and the server already know:

- a host's latest scan failed;
- a mount seen in the last 30 days is gone (after that it counts as removed on purpose);
- a filesystem is over `STORAGEFORGE_DISK_WARN_PCT` or `STORAGEFORGE_DISK_CRIT_PCT` full, from the last scan (network shares and RAM disks don't count);
- a pool is not healthy, or reports device errors;
- the nightly backup failed, or the newest is over 3 days old;
- the HTTPS certificate ends within 30 days;
- `/etc/fstab` has lines that `findmnt --verify` rejects, read at each scan. The alert names the mount points and, for a line required at boot whose disk or folder is missing, says it can stop the host starting. Unmounting that mount point as a plan step comments the line out, and changing its mount options can add `nofail`.

**Log rules** raise an alert from what a host logs. A rule names the lines it means (host, unit, program, lowest level, text) and how many of them in how long; lines are matched as each scan brings them in, and a rule over its threshold is one alert per rule and host, however many lines there were, which resolves when the count falls back under. A pattern is text with `*` for anything and `|` between alternatives, and is never a regular expression. **Program** is who journald saw write the line where the line has that, so a rule about `sshd` is not set off by `logger -t sshd`. The count goes by when a line arrived, so a host's clock cannot hold a rule open or shut, and a line over the host's rate is counted though it is not stored.

| Built-in rule | Raises | Wants |
| :--- | :--- | :--- |
| Out of memory: a process was killed | critical | 1 line in an hour |
| Disk or controller I/O errors | critical | 1 in an hour |
| Filesystem errors (ext4, XFS, btrfs) | critical | 1 in an hour |
| A ZFS pool or an md array is degraded | critical | 1 in an hour |
| An NFS or SMB server is not responding | warning | 1 in 30 minutes |
| Services failing, programs crashing, no space left on a device | warning | 3 in an hour |
| A burst of failed SSH logins, a burst of failed sudo logins | warning | 20 and 5 in 10 minutes; **off** until turned on |
| The kernel panicked or locked up (a panic, a soft or hard lockup, an RCU stall) | critical | 1 in a day; mostly what [netconsole](#kernel-messages-over-netconsole) brings |

Whether a built-in rule is on, its threshold, window and level are yours and are kept across upgrades; its text is StorageForge's. Your own rules are made under **Rules** in the Logs panel, or through `/api/hostlogs/rules`, and take `hostlogs.rules`, which operators have. Rules see what scans collect, so a line is matched when the next scan reads it, not when it is written.

**Anomalies** are what a host logs against what it usually logs (built, not lab-tested). They are worked out from the counts per host, unit, level and 5 minutes that are kept for 400 days, and each is one notification per host:

| Kind | What | Level |
| :--- | :--- | :--- |
| `log-volume` | The last hour against the same hour of the week over the last two to four weeks. A unit is loud when it logged more than the median of those weeks by four times their spread, by the median itself, and by at least 50 lines, so a unit that usually logs two lines and logs nine says nothing. The notification names the loudest units | warning |
| `log-new-kind` | Lines of a kind the host never logged before. The kind of a line is its text with the numbers, hex, addresses and paths blanked, together with the program that wrote it, so `job 7 ran in 31 ms` is the same kind as `job 1 ran in 20 ms`. Said for a day after the first one came, with the worst of them; a host keeps at most 5,000 kinds, so a flood of new kinds is one notification and says how many were not kept | information, or a warning when a new kind came at err or worse |
| `log-silence` | A host that usually logs in this part of the week and has sent nothing new for 30 minutes, which is how a lockup shows. Measured from when its last new line arrived, by the controller's clock, so a host with its clock wrong does not look silent | critical when its agent pushes its lines (they come as they are written), a warning when they come with scans |
| `log-unit-silence` | Units that logged in this part of the week in every one of the weeks before and have been quiet for two hours while their host goes on logging | warning |

Nothing is said until it can be: volume and silence wait for two whole weeks of counts for the host, and new kinds start a week after a host's first line, since before that every kind is new. Lines that came with a scan more than six hours ago, or a scan that failed, say nothing about now. The same hour of the week is seven times 24 hours back, so for a week after a change to or from summer time it is an hour off. Critical cannot be snoozed or muted; the rest can.

#### Kernel messages over netconsole

netconsole is the kernel sending its own messages over UDP, from the network driver, so they still come when nothing else on the host can say anything: a panic, an oops or a hard hang reaches the controller (built, not lab-tested). Three things make it work:

1. **The controller listens.** From `storageforge-indexer`, enable the receiver with `docker compose -f docker-compose.yml -f docker-compose.netconsole.yml up -d`. In `.env`, set `STORAGEFORGE_NETCONSOLE_BIND` to the controller’s address on the network the sending hosts use. The default bind is `127.0.0.1`. Set `STORAGEFORGE_NETCONSOLE_PORT` to change the published UDP port from 6666. For a deployment outside Compose, set `STORAGEFORGE_NETCONSOLE_LISTEN` to the desired address and port. The receiver is a socket and a thread of its own; **Logs, Netconsole** says whether it listens and how many packets it dropped.
2. **The controller knows the host.** Under **Logs, Netconsole**, give the host's address and the port it sends from (6665 unless you change it). A packet is taken only when its source address and port are exactly one host's; anything else is counted and dropped. Adding, changing and removing one takes `hostlogs.rules`, the password typed in the last minutes, and is audited.
3. **The host sends.** The **netconsole** plan step (group Monitoring) writes `/etc/modprobe.d/storageforge-netconsole.conf` and `/etc/modules-load.d/storageforge-netconsole.conf`, so it starts at boot, and loads netconsole now, or adds a target of its own in configfs when netconsole is loaded already. The interface, the host's own address and the MAC address of the next hop come from the host's route to the controller, since netconsole does no routing of its own. It asks for the extended format, which carries each message's level. Plain packets with a kernel priority prefix also retain their level. The way back is the same step with **stop**: the target is turned off, both files go, and netconsole is unloaded if the step loaded it.

Each source is held to 50 packets a second with 1,000 saved up, a packet to 2,048 bytes, and its lines go through the host's own rate and the scrubbing of secrets as every line does. They are stored as the host's, marked **came over netconsole: UDP, not signed**, at the time they arrived (the kernel's own stamp counts from boot), and the log rules match them: the kernel rules, and the panic rule above. They are a second copy of kernel lines the journal also holds when the host lives to write them, so they are not counted into the baselines. netconsole sends what is more urgent than the host's console log level (the step says what it is), and panics and oopses always. What it cannot prove is in [Security](security.md#netconsole-and-pstore).

**pstore.** A kernel that panics writes the end of its log where it survives a reboot (EFI variables, reserved RAM or the firmware's ERST). Each scan lists `/sys/fs/pstore` and `/var/lib/systemd/pstore` and reads the newest records where the scan user may: the files are root's, so a scan user that is not root says how many there are and that it cannot read them. What is read is stored as the host's lines, marked **read from pstore**, the last 300 lines of each record. A crash record written in the last three days is one warning, `log-pstore`, with the record's most urgent line when it could be read. It is history, so it raises no log rule.

**The notification center** ranks every open alert in one list: critical, then warning, then information, the newest first within a level, one row per host and kind with a count, so a flood is one row. Each can be **acknowledged** with a note, which says who is on it and removes nothing. **A critical notification, drift and a security finding cannot be snoozed or muted:** they leave the list when they are resolved. Anything else can be snoozed for up to 30 days, or muted by host and kind; a snoozed or muted notification is listed apart and is not pushed, and a snooze ends if the notification becomes critical. Acknowledging, snoozing and muting take `notifications.manage`, which operators have, and go in the audit log. The history keeps every opening, resolving and who did what, after the alert itself has opened again. Each kind of check (jobs, schedules, the agents, security, the platform connections and the rest) is asked on its own: if one fails with an error, the others still open, resolve and push their alerts, the error goes to the controller's log, and the alerts the failing check had opened stay open as they were until it answers again, since its problems are unknown, not gone. One exception: after the controller restarts, while a check that has not answered since the start keeps failing, the controller cannot tell which alerts were that check's, so an alert of another check whose problem cleared while the controller was down is not resolved either; it resolves once the failing check answers once.

**A prepared fix.** A notification may offer one, and only where it can be taken back. So far that is one kind: a service that keeps failing (the built-in *Services failing* log rule) offers **Restart it**, as long as the line names the unit and it is not SSH, the network or the firewall. Preparing it saves a change plan with one `unit-state` step and opens it in Changes: read its report, then deploy it with your password, as any plan. **Prepare the way back** saves the plan that stops the unit again, which is how it was found, and can still be made after the notification resolved. Changing the host, service or action in the prepared plan invalidates its rollback. Nothing is ever applied from the center itself, and preparing takes `plans.edit`. A stale job run now and a scan run again cannot be taken back, and a full disk is never cleared for you, so those carry no fix. It is the **Notify** panel, the count in every page's header, and `/api/notifications`.

Open alerts show in the Deploy panel. Each opening and resolving can also go to ntfy (URL, topic, optional token), Gotify (URL, token) or a webhook. Alert URLs may not point at loopback, link-local or multicast addresses, redirects are not followed, a stored token is dropped when its server changes, and the test button reports only HTTP status codes. Private LAN addresses are allowed, since a self-hosted ntfy is the usual setup.

**Drift** has two kinds:

- **pending:** the plan or design changed since its last deploy (shown, not alerted);
- **changed on the host:** apply runs record checksums of the files they wrote, StorageForge's own fstab lines and the timers they own. Each scan checks them; anything changed by hand is drift.

## CLI

```bash
storageforge-index deploy status                 # hosts, jobs with their last runs, drift
storageforge-index deploy setup-script [--remove] > setup.sh
storageforge-index deploy alerts                 # evaluate and notify now; exit 1 while any are open
```
