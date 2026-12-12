# Backup jobs: restic, Borg and Kopia

A backup job keeps snapshots of a folder in a restic, Borg or Kopia repository, on a schedule, with a retention. You add it as a **backup** step to a Moves plan: a folder on a host, a tool, a repository and a retention. Deploying the plan puts a job on the host that holds the folder, run by a systemd timer under `storageforge-job` as mirror, rsnapshot and git jobs are. From the Jobs page you list its snapshots, browse one and restore a file or folder beside the original. Backups set up by hand (cron lines or timers, borgmatic, resticprofile, Kopia) are found by scans, and can be imported as they are or taken over.

**Since 0.6.11: built and unit-tested, not lab-tested.** No tool command on this page has yet run against a real restic, Borg or Kopia in the KVM lab; the generated scripts run in the test harness with the tools stubbed. That run is part of 0.7.0's lab run (BK-15 of the [0.7.0 roadmap](../roadmap-0.7.0.md)). See [What is not lab-tested](#what-is-not-lab-tested).

What is here:

- [Tools and repositories](#tools-and-repositories): what each tool can reach, and the versions a job runs.
- [The step](#the-step) and its [checks](#checks).
- [The repository key](#the-repository-key): kept on the host in a root-only file, or released at each run.
- [Storage service credentials](#storage-service-credentials), [a repository on another StorageForge host](#a-repository-on-another-storageforge-host) and [append-only](#append-only).
- [A run, its dry run and retention](#a-run-its-dry-run-and-retention), and [snapshots, browse and restore](#snapshots-browse-and-restore) from the Jobs page.
- [Backups StorageForge did not deploy](#backups-storageforge-did-not-deploy): finding, [importing one](#importing-one), [taking one over](#taking-one-over) and giving it back.
- [Restore tests](#restore-tests), [the 3-2-1 matrix, alerts and the Toolbox](#the-3-2-1-matrix-alerts-and-the-toolbox), [who may do what](#who-may-do-what), [the command line and the API](#the-command-line-and-the-api).

## Tools and repositories

One job model serves all three tools: a step names the tool, and the job runs that tool's words for init, backup, retention, check, snapshot listing, browse and restore.

| Tool | A folder on this host | A folder on another StorageForge host | A storage service, with credentials from the vault |
| :-- | :-- | :-- | :-- |
| restic | yes | yes, through `rclone serve restic --stdio` on that host | S3, B2, Azure, Google Cloud Storage, Swift, a REST server, an rclone remote |
| Borg | yes | yes, through `borg serve` on that host | **no**: Borg 1.x reaches a folder or `borg serve` over SSH only. Use restic or Kopia for a storage service |
| Kopia | yes | yes, through `rclone serve sftp --stdio` on that host | S3 (also MinIO and Garage), B2, Azure, Google Cloud Storage, WebDAV, an rclone remote |

A folder on the same host dies with that host: keep another copy elsewhere.

| Tool | Versions a job runs |
| :-- | :-- |
| restic | 0.14 or newer; 0.17 or newer for a REST server with a user name and password, since older versions take them only in the URL |
| Borg | 1.2 to 1.4, the same major version on the repository host. Borg 2 is refused: its command line and repository format differ |
| Kopia | what the Toolbox pins (0.19.0) |

The step check reads the version from the host's last infrastructure reading. A missing or too old tool is a crit with a button that saves the Toolbox's install as a change plan ([Toolbox](toolbox.md)). Nothing installs a backup tool by itself, since versions matter and the Toolbox records what it installed. rclone, which a repository host or an rclone remote needs, is installed by the deploy, as the share drivers install it.

**Each job's snapshots are its own.** restic tags them `sf-job:ID` and sets `--host` to the scanned host's name; Borg names archives `sf-ID.<time>`; Kopia's user and host are `sf-ID@HOST`. Retention only ever looks at the job's own snapshots, so two steps can share one repository without forgetting each other's. Borg serialises them with its lock, and the check warns that two Borg jobs on one repository wait for each other. Each job keeps its own cache and state under `/var/cache/storageforge` and `/var/lib/storageforge`, never in root's home.

**A repository is made once, never over anything.** Before it makes one, the job looks: no repository (make it, in an apply only), a repository the key opens (fine), or a repository the key does not open, which is a conflict that changes nothing. A run that finds its repository gone fails: only an apply makes one.

## The step

A backup step is a Moves step with the method `backup` ([Data moves](plans-and-scripts.md#data-moves)). The Moves page has a form for it: the tool, the repository as three cards (*This host*, *Another StorageForge host*, *A storage service*, one greyed with its reason where the tool cannot reach it), the repository key as a vault secret, the key mode with its warning in full, retention as six counts with a sentence that says what is deleted, and the schedule, window, bandwidth and hooks every job has. The plan holds the names of vault secrets, never a value. A plan saved before 0.6.11 keeps its plan hash.

| Option | What it holds |
| :-- | :-- |
| `tool` | `restic`, `borg` or `kopia` |
| `repo_kind` | `local` (a folder of the host backed up, not the folder itself nor inside it), `host` (a folder of another scanned host) or `backend` (a storage service) |
| `backend`, `backend_where` | For a storage service: which one, and its plain address (bucket and prefix, endpoint, container, REST URL, rclone remote and path). A password in a URL is refused: put it in the vault |
| `credentials` | At most 8 pairs of a variable the backend takes and a vault secret (see [Storage service credentials](#storage-service-credentials)) |
| `key_secret` | The vault secret that is the repository password. Required, except for a backup taken over with the host's own password file (`key_file`) |
| `key_mode` | `file` (the default) or `run` (see [The repository key](#the-repository-key)) |
| `keep` | `last`, `hourly`, `daily`, `weekly`, `monthly`, `yearly`, each 0 to 9999. All at 0 keeps every snapshot |
| `prune` | `with-retention` (the default: space is given back after each retention) or `weekly` |
| `check`, `check_data` | `none`, `weekly` (the default, Saturdays at 04:00) or `monthly` (the 15th), and the share of data the check reads, 0 to 100 percent |
| `compression` | restic `auto`, `max`, `off`; Borg `lz4`, `zstd,3`, `zstd,10`, `none`; Kopia `none`, `zstd`, `s2-default` |
| `append_only` | restic and Borg, a repository on another host only (see [Append-only](#append-only)) |
| `offsite` | For a storage service: whether it counts as off site in the 3-2-1 matrix (on by default; untick it for a store on this network, such as a MinIO here) |
| `one_fs`, `excludes`, `schedule`, `window`, `bwlimit`, `bwlimit_night`, `night`, `pre`, `post`, `snapshot` | As the other methods have them (`bwlimit` / `bwlimit_night` apply to restic and Borg only; Kopia has no upload bandwidth-limit flag) |

The downloadable script of a Moves plan lists a backup step and runs nothing for it: "backup steps need their repository key from the vault: deploy the plan from StorageForge".

### Checks

**Check** on the Moves page, and the jobs deploy's report, say for each backup step:

- the tool on the host: installed and of a version above, or a crit with the Toolbox's install as a button;
- for a repository on another host: that host scanned, set up for deploys, with a pinned host key, rclone or the same major Borg there;
- for a folder repository: free space against the folder's size (a warning under 1.2 times for a first backup), and a warning when the repository is on the source's own filesystem, since it dies with it;
- the repository key and each credential in the vault, with a policy that allows the step `backup` on that host; a policy that does not is a crit before the deploy, not a refused release during it;
- **retention as deleting**: any keep count is a warning that names what it deletes at each run ("deletes snapshots of /srv/photos older than the 7 daily, 4 weekly and 12 monthly it keeps, at each run: retention is deleting"), with "and gives their space back" when it prunes; all counts at 0 is a note that the repository only grows;
- a key released at each run: a warning every time, in the words below; a schedule more often than every 6 hours is a warning too, a sensitive key or credential is a crit, and a note says whom scheduled runs act as;
- for a storage service, a note that an object lock or bucket versioning protects the repository from a host that was taken over, which StorageForge does not set;
- Borg with a storage service, and Kopia with append-only, are refused with the reason.

## The repository key

Without the repository key nobody can read a backup, StorageForge included. The vault and its backups keep it. **Keep an offline copy too**, somewhere that does not depend on the host or on StorageForge, as for [rclone crypt](network-filesystems.md#keep-the-crypt-secret-safe).

The key mode is chosen per step.

### Kept on the host (the default)

An apply releases the repository key from the vault for that host and the step `backup` and sends it on the signed runner's standard input, never in the plan, the script, the job's row or any output. The script copies it into `/etc/storageforge/jobs/ID.repokey`, readable by root only, and then removes the copy the delivery left under `/run/storageforge/secrets`, so one copy stays on the host. An apply again without the key keeps the job's file as it is. The key is on no command line: restic reads that file through `RESTIC_PASSWORD_FILE`, Borg through `BORG_PASSCOMMAND`, and Kopia gets it in its own environment, since it has no password-file option.

The file outlives the controller: a timer that fires with StorageForge gone finds it and runs, and the run's line waits in `runs.jsonl` for the next scan. A person on the host can run `storageforge-job` by hand too. This keeps a secret on disk, which [Concepts](concepts.md#the-rules) rule 12 does not otherwise allow; the owner chose it for repository keys, as restore tests already did.

### Released at each run

> Released at each run: the repository key never stays on the host. StorageForge starts every backup of this job itself, so **backups stop while StorageForge is down or its vault is locked**, and start again when it is back. Keep a copy of the key somewhere else: without it nobody can read these backups, StorageForge included.

The step form, the check, the job's row on the Jobs page (a badge, *runs only while the controller is up*) and this page say so every time. It is the one exception to [Concepts](concepts.md#the-rules) rule 16, and the owner's choice.

The repository key never stays on the host, and neither do the credentials of a storage service. The deploy writes the job's conf and its services but no timer, removes a key or credential file an earlier deploy of the job left there, and its job test makes the repository when none is there, with the key released for that alone. The schedule is `hourly`, `daily`, `weekly`, `monthly` or a five-field cron expression such as `30 2 * * *`, read in UTC; a systemd calendar time is refused, since StorageForge has to read it.

Each minute StorageForge starts the runs that are due as a signed run of `storageforge-job run ID --key-stdin`, whose standard input carries the key and the credentials, released by the vault for that host and the step `backup` at that moment. `storageforge-job` reads them into variables, never into a file: restic reads the key from a pipe (`RESTIC_PASSWORD_FILE=/dev/fd/3`), Borg from a descriptor (`BORG_PASSPHRASE_FD`), Kopia in its environment, and a Google service account's key or an rclone remote's lines go into a folder of that run under `/run/storageforge/jobs`, in memory, with Kopia's connection, and are removed when the run ends, whether it worked or not.

- A time that passed while StorageForge was down runs once when it is back, not once for each missed time; meanwhile the job turns stale and raises its alert, which says why.
- The check runs on its own times (Saturdays at 04:00 for weekly, the 15th for monthly), started the same way.
- A scheduled run acts as the person who last deployed the plan, recorded as `schedule:NAME`. When that account is removed, disabled or loses `deploy.apply`, or when the key or a credential is marked sensitive (a person's step-up at each release, which a scheduled run cannot give), the job does not start, and a failed run says why and raises `job-failed`. A deploy from the CLI acts as the CLI. A run that cannot reach its host is a failed run too.
- **Run now**, **Check the repository now**, **Dry run**, **Snapshots…**, browse and **Restore** on the Jobs page release the key the same way, for the person who asked. The plan's own dry run releases none, and says to run the job's dry run to see what the retention would delete.
- One minute's pass releases at most 60 secrets. Every release is written into the audit log and counted by the key enclave, which is why a schedule more often than every 6 hours is a warning.
- The SSH job key of a repository on another host is still on the host in this mode. It can write to and delete from the encrypted repository, but cannot read what is in it.

### Rotation

**A repository key is never rotated.** A new value in the vault cannot change the password the repository accepts. A secret a `backup` or `restore-test` step uses as its repository key is recorded as `plan-repokey` (`run-repokey` for a key released at each run), and `vault secret-rotate` refuses it before anything is sent, with the tool commands that change a repository's password: `restic key passwd`, `borg key change-passphrase`, `kopia repository change-password`. See [Secrets](secrets.md#rotating).

A storage credential can be rotated: see the next section.

## Storage service credentials

Each credential a step names is a vault secret under a variable the backend takes; any other name, such as `PATH`, `LD_PRELOAD` or `BORG_RSH`, is refused.

| Backend | restic | Kopia |
| :-- | :-- | :-- |
| S3 | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | the same three |
| B2 | `B2_ACCOUNT_ID`, `B2_ACCOUNT_KEY` | `B2_KEY_ID`, `B2_KEY` |
| Azure | `AZURE_ACCOUNT_NAME`, `AZURE_ACCOUNT_KEY`, `AZURE_ACCOUNT_SAS` | `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_KEY`, `AZURE_STORAGE_SAS_TOKEN` |
| Google Cloud Storage | `GOOGLE_APPLICATION_CREDENTIALS` (a file) | the same |
| Swift | `OS_USERNAME`, `OS_PASSWORD`, `OS_APPLICATION_CREDENTIAL_ID`, `OS_APPLICATION_CREDENTIAL_SECRET` | |
| REST server | `RESTIC_REST_USERNAME`, `RESTIC_REST_PASSWORD` | |
| WebDAV | | `KOPIA_WEBDAV_USERNAME`, `KOPIA_WEBDAV_PASSWORD` |
| rclone remote | `RCLONE_CONFIG_SECRET` (a file) | the same |

An apply releases them with the repository key and sends them the same way, recorded as `plan`, so they can be rotated. The script writes them into the job's own files, readable by root only:

| File | What |
| :-- | :-- |
| `/etc/storageforge/jobs/ID.env` | One `NAME=value` line per credential. `storageforge-job` reads it line by line, never runs it, and gives only the allowed names to the tool's environment only. A credential of several lines that is not a file is refused |
| `/etc/storageforge/jobs/ID.gcs.json` | A Google service account's key, as it is |
| `/etc/storageforge/jobs/ID.rclone.conf` | An rclone remote: the remote named in the address, then the secret's config lines, which need a `type =` line. A secret of several lines is made with `vault secret-add NAME --lines` ([Network filesystems](network-filesystems.md#mount-an-rclone-remote)) |
| `/etc/storageforge/jobs/ID.kopia/repository.config` | Kopia's connection file, which holds the storage credentials too |

Their copies under `/run/storageforge/secrets` go as the key's do, and a file the job no longer takes is removed at the next apply.

**Rotating a credential reaches the job.** The job reads its own files, not `/run/storageforge/secrets`, where a rotation writes. So on that host `vault secret-rotate` and **Rotate** on the Secrets page stage the new value for the job, and after the switch a third signed run, `reload-secrets`, writes it into the job's files: its own line of `ID.env`, keeping the others, or `ID.gcs.json` or `ID.rclone.conf` whole. A Kopia job's connection file goes, so the next run connects with the new value. When a job cannot take it, the result names its host with "apply its Moves plan again". A credential released at each run is not sent by a rotation at all: the next run takes the new value from the vault.

## A repository on another StorageForge host

The job still runs on the host that holds the folder. It reaches the repository host with an SSH key of its own (`/etc/storageforge/jobs/ID.key`, made fresh on each apply), checks that host against the host key StorageForge pinned when it scanned it (`ID.hostkey`; a host with no pinned key is refused until it is scanned), and tries the step's routes in order, as a mirror job does ([Sync engine](deployments.md#sync-engine)).

On the repository host the apply writes `/etc/storageforge/serve/ID.conf` and a line for the job's key in `storageforge-deploy`'s `authorized_keys`, with the same forced command as every job key. Whatever the job's side asks for, that command starts one server, chosen by the conf, which `storageforge-job` reads line by line and never runs:

| Tool | The server the key starts |
| :-- | :-- |
| restic | `rclone serve restic --stdio` in the repository folder |
| Kopia | `rclone serve sftp --stdio` in the repository folder |
| Borg | `borg serve --restrict-to-path --restrict-to-repository`, kept to that folder |

The key reaches nothing else on that host: no shell, no other folder, no other verb. `sshd_config` and sudoers are not changed: OpenSSH's own SFTP server cannot be kept inside one folder without a `ChrootDirectory` in `sshd_config`, so rclone serves it instead. The repository folder is made, readable by root only, the first time the job reaches it. The forced command logs what it was asked with `logger`.

The job's key is new on each apply and the repository host allows it in at the end of its own part, so the job's own part does not make the repository: the job test, after every host's part, does, through the repository host, and then opens it. So two hosts that each hold the other's repository work in one apply.

### Append-only

With append-only (restic and Borg, a repository on another host only, off by default), the job's key can add to the repository but not delete from it, so a host that is taken over is meant not to be able to delete its own backups either, as long as the repository host itself is not taken over too. Its retention then runs on the repository host, as a second job, `ID-retain`, which applies the step's retention to that job's snapshots only, each night at 05:30 (Mondays for a weekly step, the 1st for a monthly one), and gives the space back. That job holds the repository key too, in its own root-only `ID-retain.repokey`, delivered to the repository host as the job's is, so the key's policy has to allow that host; the check says so, and that restic or Borg has to be there. Its key is always kept on the host, whatever the step chose. A step that keeps every snapshot needs no such job and sends no key there. Kopia cannot be append-only here: `rclone serve sftp` has no such mode.

## A run, its dry run and retention

One run of a backup job: the window, the bandwidth limit by start time, `pre`, a btrfs snapshot where the step asks for one (backed up at the folder's own path, in a mount namespace of the run, so browse and restore find files where they were), the backup, the retention on the job's own snapshots, `post`, and the run's line ([Deployed jobs](deployments.md#deployed-jobs)). The line says what the run added and read, and how many snapshots its retention deleted.

| Step | restic | Borg | Kopia |
| :-- | :-- | :-- | :-- |
| Backup | `backup --tag sf-job:ID --host H` | `create ::sf-ID.<time>` | `snapshot create` |
| Retention | `forget --tag sf-job:ID --host H --keep-…`, with `--prune` | `prune --glob-archives 'sf-ID.*' --keep-…`, then `compact` | the policy on the folder (`policy set --keep-…`), which Kopia applies after each snapshot |
| Check | `check [--read-data-subset N%]` | `check [--verify-data]` | `snapshot verify [--verify-files-percent N]` |

Space is given back repository-wide (restic `prune`, Borg `compact`, Kopia maintenance) under the tool's own lock; `prune: weekly` does it at the first run after a week. Kopia's full maintenance has one owner, the job that made the repository; the others note it and go on.

**Retention is deleting.** It forgets snapshots, so the step check, the plan's dry run and the job's dry run each list it as deleting, and **deploying a plan whose backup step has a retention needs `deploy.destructive`**, as a lower rsnapshot count does. A step that keeps every snapshot needs `deploy.apply` only.

- **The job's Dry run** says what the next backup would read (restic `backup --dry-run`, Borg `create --dry-run --list`, Kopia `snapshot estimate`) and lists each snapshot the retention would delete, as `missing` lines: "would delete snapshot 3f2a9c1e of 2026-10-02". It changes nothing.
- **The plan's dry run** prints the same for a job already deployed whose conf on the host is the one the plan would write, with the key already there, and for a new job says what an apply would make. A Kopia dry run may rewrite the job's own Kopia config file, since connecting is how Kopia looks, and the report says so.
- The check runs on its own timer, as a verify; **Check the repository now** on the Jobs page starts it.

When a job is removed from its plan, its conf, units, key files and caches go with it. Its repository never does.

## Snapshots, browse and restore

On the Jobs page, a backup job's panel works as an rsnapshot job's does:

- **Snapshots…** lists the job's own snapshots, newest first, read from what the tool prints (restic by its short id).
- A snapshot opens as a folder to browse, one level at a time, at most 2000 entries; Borg's listing is cut to the folder's direct children. Each tool's snapshot id is checked, and a Borg job opens only its own archives (`sf-ID.`).
- **Restore** runs `storageforge-job restore` on the host that holds the folder. The tool restores the file or folder into a new folder beside the original, `<path>.restored-<time>`; device nodes, pipes and sockets are removed and setuid and setgid cleared before the folder opens, as a restore from an rsnapshot job is cleaned. Nothing is overwritten, and a restore that fails leaves nothing behind.
- **Check the repository now** is the action `check`.

The retention job of an append-only repository has none of these: the job it serves has them.

## Backups StorageForge did not deploy

Each scan also looks, read-only, for backups made with restic, Borg or Kopia that StorageForge did not deploy:

- cron lines (`/etc/crontab`, `/etc/cron.d`, the `cron.hourly` to `cron.monthly` scripts, and crontabs) and systemd services, with their timers and the environment files they name, that run `restic`, `resticprofile`, `autorestic`, `borg`, `borgmatic` or `kopia`;
- borgmatic configs (`/etc/borgmatic/config.yaml`, `/etc/borgmatic.d/`, root's `~/.config/borgmatic`), resticprofile profiles (`/etc/resticprofile/profiles.*` and root's `~/.config/resticprofile`) and Kopia connection files (root's `~/.config/kopia/*.config`);
- Kopia repositories in the index (a folder holding `kopia.repository.f`), which fill the backup cell of the 3-2-1 matrix as restic and Borg folders do: for the host's other rows, never as off site.

**No secret leaves the host.** The search redacts on the host, before anything is printed. A cron, unit or environment line keeps its command, and every `NAME=value` whose name is not a place or a switch (`RESTIC_REPOSITORY`, `BORG_REPO`, `KOPIA_CONFIG_PATH` and a few more) becomes `NAME=<hidden>`, as does the value of every option whose name holds `pass`, `secret`, `token`, `key`, `credential` or `auth`, what `echo`, `printf`, a here-string or a crontab's `%` feed the command, and a URL's password. A config gives only its tool's own fields (repositories, sources, `keep_*`, the storage type, bucket and path), and for a key that holds a secret only that it is set. What was found, and only that, is kept in the host's inventory.

The Jobs page lists them under the rsnapshot and snapper jobs found ([Deployments](deployments.md#existing-restic-borg-and-kopia-backups)), with **Look as root**, which runs the same search as root, as a signed, read-only script, for what the scan account can't read (root's crontab, a config with mode 0600), and **Import**.

### Importing one

**Import** tracks it as a job, `x-bk-` and a number, and changes nothing on the host: its cron line, timer and config keep running it, and StorageForge never puts `storageforge-job` in its place. It shows on the Jobs page with its tool, sources, retention and schedule, and turns stale and raises the job alerts as other jobs do. **Forget** stops tracking it and leaves the host as it is.

What it can do depends on how the host runs it:

- **borgmatic, resticprofile, or Kopia with a saved password** (`repository.config.kopia-password` beside the connection file): these open the repository with the host's own setup, so StorageForge can list its **Snapshots**, browse one and **Restore** a file or folder beside the original, cleaned and never over anything as above, and a **Dry run** shows what the next backup would read and what retention would delete. A newer snapshot is a good run: after a scan, at most once an hour, one signed read-only run lists the snapshots of each such backup on the host, and listing them on the Jobs page counts too. **Run now** runs `borgmatic create`, `resticprofile backup` or `kopia snapshot create --all`, or starts the unit that runs it. A config that anybody but root can write is refused before anything runs as root, since borgmatic and resticprofile run hooks from it.
- **restic, Borg or Kopia run by hand from a cron line or a unit**: its password is in the line or the unit, which the scan only saw hidden, so StorageForge never opens that repository: no snapshots, browse, restore or dry run, and its runs are not read. **Run now** starts its unit (a cron line is refused), and the job warns that whoever can read that file can read the secret. Take it over to have the rest.

**Pause** and **Resume** work for each: a cron line becomes `#sf-paused <line>` and back, a timer is disabled with `--now` and enabled again, a service is disabled, and a `cron.daily`-style script loses its execute bit. The scan saw a cron line with its secrets hidden, so the pause script redacts each line of the file again on the host, with the scan's own program, and changes the line whose redaction matches; the real line never leaves the host. **Log** shows the journal of its units and of the runs StorageForge started, never cron's own log, which can hold a command's password.

**Retention** is the only thing changed in place (`deploy.destructive`, since a lower count deletes snapshots at its next prune): borgmatic's `keep_*` and resticprofile's `keep-*` counts that the config already sets, one line each, keeping its indent and comment. The config is first copied to `CONFIG.sf-bak`; a count it sets more than once (several profiles or sections in one file) is refused, and when borgmatic or resticprofile refuses the changed file it is put back as it was. What the tool says of the config is not shown, since a schema error can quote a passphrase. For Kopia, the counts are set in the repository's global policy, after the old policy is saved beside the connection file as `repository.config.sf-policy-<time>.json`; a folder with a policy of its own keeps it. Anything else is changed by taking the backup over.

### Taking one over

**Take over…** on an imported backup turns it into a new Moves plan, "… taken over from HOST", with a backup step for each folder it backs up, filled from what was found: the tool, the repository (a folder of the host, a folder of another scanned host over SSH, or a storage service restic or Kopia reaches), the retention counts a backup step keeps, its schedule, compression, `one_fs`, check settings and (for restic and Borg) exclude patterns. Any old SSH options are not carried over: taken-over jobs follow StorageForge's key exchange policy. The response says what was left out, such as a repository under a login's home folder. Give the folders when the scan saw none (a Kopia connection names none, a cron line's are not read), and the backend's credentials as vault secrets.

The repository key is either a vault secret you add first with `vault secret-add`, or the host's own password file, named by its path (`key_file`): that file stays where it is, StorageForge never reads or copies it, and the deploy only checks with `stat` that it is a file of root's that nobody else can read or write. A key in the host's own file is for a backup taken over only, is never released at each run and cannot go with append-only. StorageForge never reads a secret off a host.

Nothing changes on the host until the plan is deployed. Then, after the new jobs of the host are set up and before their timers are switched on, and only when nothing before it in the host's script went wrong, the apply copies the old config to `CONFIG.sf-takeover-<time>` (the config itself stays where it is, as it is), comments out each cron line that ran it as `#sf-taken-over <line>` (found by redacting each line again on the host, as pausing does), takes the execute bit off a `cron.daily`-style script, and disables its timer with `--now` (the unit file stays). **Nothing is deleted.** While the new jobs are paused it is left running. The repository is the same, so its snapshots stay; the new jobs' retention looks only at their own snapshots. Each new job records what it took over, and a copy of the plan cannot take the same backup over a second time.

Removing the new job from its plan does **not** bring the old backup back: it may be stale by then. **Give back**, on the new job or on the imported backup, does: its cron lines are uncommented, its script gets its execute bit and its timer is enabled again, and from then on the plan's applies leave it alone. The new job keeps running as its plan says until its step is removed. Take over and give back are audited with the job id, never a value.

## Restore tests

A backup nobody restored is not known to work. A `restore-test` step restores the newest snapshot into a scratch folder and compares the SHA-256 of the files that did not change since. It is saved as a change plan from a backup tool's panel in the [Toolbox](toolbox.md#adapters-and-gui-levels), from the API or from the CLI, and runs once or again daily or weekly on its host.

- **Testing a backup job.** `POST /api/deploy/jobs/<id>/restore-test` or `storageforge-index jobs restore-test JOB --scratch DIR` saves a change plan whose `restore-test` step names the job (`job`) instead of a repository and a key. Deployed from Changes, it runs on the job's host with the job's own key file, credentials, repository host and routes (`storageforge-job restore-latest`), restoring the job's newest snapshot of its folder, whole, into the scratch folder, outside the folder and never over anything, cleaned as a restore is. No second copy of the key is made. It needs the job deployed on that host and says so when it is not. A job whose key is released at each run, an imported backup and the retention job of an append-only repository cannot be tested this way, since none leaves a key on the host. The Jobs page has no button for it yet.
- **Testing a repository.** Without `job`, the step names the tool, the repository and the vault secret of its key. restic and Borg take a repository they reach without storage credentials, since the step has no way to give them; Kopia takes a folder repository, connected with a connection file of the run's own inside the scratch folder. The key arrives on stdin in an apply and is kept, root only, for the step's timer, recorded as `plan-repokey` so it is never rotated.

A step saved before 0.6.11 keeps its plan hash and its script line.

## The 3-2-1 matrix, alerts and the Toolbox

**The 3-2-1 matrix.** A backup job, deployed or imported, fills the backup cell of the folder it backs up, with its repository (`restic nas01:/mnt/backup/photos`, `borg backup01:/srv/backup/photos`, `restic s3:bucket/prefix`) and its last good run. It counts as off site only where it is one: a repository on another StorageForge host when that host is marked off site, or a storage service whose step keeps **Counts as off site**. A folder of the same host never counts, and neither does a repository an imported backup names. A repository a backup job writes is not shown again as a detected backup of the host's other rows.

**Alerts.** A backup job turns stale like a mirror (`job-stale`), a failed run raises `job-failed`, and a failed repository check raises the verify alert as "The repository check failed". A job whose key is released at each run that could not start because StorageForge was down shows as stale, with the reason in the alert.

**The Toolbox.** restic and Borg come from the distribution's packages and Kopia as the pinned binary. Each of the three has a backup tool's panel: its restore tests with their last verdict, the action that stages a new one, and the host's backup jobs of that tool with their state. A failed restore test or a job that failed or is late makes the tool's health down or warn. See [Toolbox](toolbox.md#adapters-and-gui-levels).

**Copies of a host.** A test copy of a host runs none of its jobs, since a copied backup job would write into the real host's repository ([Cloning and migrating hosts](host-migration.md#test-mode-a-copy-that-must-not-act-like-the-original)).

## Who may do what

| What | Needs |
| :-- | :-- |
| Making or editing a backup step | `plans.edit`, as any Moves step |
| Deploying a plan | `deploy.apply`; `deploy.destructive` too when a backup step has a retention; `hosts.command` when it has pre or post commands |
| Snapshots, browse, dry run, log | `deploy.report` |
| Restore, changing an imported backup's retention | `deploy.destructive` |
| Run, check, pause, resume | `deploy.apply` |
| Looking again as root | `deploy.report` |
| Import, give back | `deploy.apply` |
| Take over | `deploy.apply` and `plans.edit`, since it writes a plan |
| Saving a restore test of a job | `plans.edit`; deploying it asks again |

Every route that runs on a host asks for a fresh password ([Concepts](concepts.md#the-rules), rule 13).

## The command line and the API

`storageforge-index jobs` does what the Jobs page does, with the same audit rows (`storageforge-index backup` is the database backup):

```bash
storageforge-index jobs list [--host H] [--format table|json]
storageforge-index jobs snapshots JOB
storageforge-index jobs found [--host H]                       # redacted on the host
storageforge-index jobs import HOST KEY [--tool T]
storageforge-index jobs take-over JOB --key-secret NAME        # or --key-file PATH; --source, --repository, --credential NAME=SECRET
storageforge-index jobs give-back JOB
storageforge-index jobs restore-test JOB --scratch DIR [--name N] [--sample N] [--schedule none|daily|weekly]
```

Backup steps are made like other Moves steps, on the Moves page or with `moves import FILE`. The routes are in the [API reference](api-reference.md): `GET /api/deploy/backupjobs`, `POST /api/deploy/backupjobs/probe`, `/import` and `/take-over`, and on a job `POST /api/deploy/jobs/<id>/check`, `/give-back`, `/restore-test`, beside the actions, browse, restore and retention every job has.

## What stays when StorageForge is gone

A job whose key is kept on the host keeps running: its timer, its conf, its key and credential files and `storageforge-job` are all on the host, and nothing in them calls the controller. Its run lines wait in `/var/lib/storageforge/jobs/ID/runs.jsonl`. `storageforge-job snapshots ID` and `storageforge-job restore ID …` work by hand. A repository on another host keeps being served through the job key's forced command. A job whose key is released at each run stops, by choice. A backup taken over stays taken over: give it back first, or uncomment its `#sf-taken-over` lines and enable its timer by hand.

## What is not lab-tested

Everything on this page is tested against recorded tool output and stand-in tools: `storageforge-job` runs in the test harness with fake `restic`, `borg`, `kopia`, `rclone` and `ssh`, and the tests search every plan, script, output, run line, audit row, inventory and probe output for each test secret. Not yet run, and planned for 0.7.0's lab run:

- Each tool on Debian 12 and Rocky Linux (from EPEL): a folder repository, a repository on another lab host, and for restic and Kopia an S3 backend served by StorageForge's own S3 share. Back up, change files, back up, retention with its dry run first, check, browse, restore beside the original.
- The forced command, tried from the job's host with the job key: a shell, `rclone serve` on another folder, `borg serve` on another path, `sftp` to `/etc`. Each should be refused or kept to the folder.
- restic through an `ssh` forced command as its rclone, and Kopia's `--external` SFTP with the server's root as its path.
- Append-only: the job's host cannot delete, the retention job on the repository host can.
- A key kept on the host with StorageForge stopped: the timer runs, the line waits in `runs.jsonl`, and a scan picks it up after.
- A key released at each run: a run started by StorageForge on a real host; with StorageForge stopped none runs and the job turns stale; one run when it is back. Borg's `BORG_PASSPHRASE_FD`.
- Kopia's `--no-persist-credentials`, which of Kopia's flags read their credential from the environment, `kopia snapshot expire` without `--delete` only listing, Kopia applying retention after a snapshot, and its repository marker `kopia.repository.f`.
- restic `ls` listing one level, and restic 0.17's REST variables.
- Borg listing a large archive, for how long a browse takes.
- Adoption on a host set up by hand with a borgmatic config and timer, a resticprofile profile, a restic cron line with a password in it, and Kopia on cron: found, redacted, imported, its retention changed, taken over (config backed up, line commented, timer off) and given back.
- A restore test of a backup job, and a Kopia restore test.
