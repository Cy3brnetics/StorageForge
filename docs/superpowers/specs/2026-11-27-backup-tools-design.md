# Backup jobs: restic, Borg and Kopia, one job model

Date: 2026-11-27. The spec for [roadmap-0.7.0.md](../../../roadmap-0.7.0.md), section 0.6.11, items BK-01 to BK-16. Line numbers are
from HEAD `85ce7d2`, as committed. Where a file has uncommitted changes in the worktree (`cli.py`, `docs/host-migration.md`), the
numbers are HEAD's.

## Intent

The owner's addition of 2026-11-27: StorageForge installs restic, Borg and Kopia from the Toolbox, finds their repositories in a scan,
and restore-tests restic and Borg repositories, but it makes no backup with them. 0.6.11 adds a backup job for all three.

A person adds a **backup** step to a Moves plan: a folder on a host, a tool, a repository and a retention. The deploy puts a job on the
host that holds the folder. A systemd timer runs it under the static `storageforge-job` program, as mirror, rsnapshot and git jobs run
today. From the Jobs list the person lists the snapshots, browses one, and restores a file or a folder beside the original. Backups
already set up by hand (cron or timers, borgmatic, resticprofile, Kopia) are found and can be imported, or taken over.

The owner's decisions, which this spec takes as given (all four are in *The owner's answers*):

- One job model with an adapter per tool, not three features.
- Three kinds of repository: a folder on the same host, another StorageForge host through a job key that reaches only that tool's
  server inside one folder, and any backend the tool speaks with its credentials named from the vault.
- Its own version, 0.6.11, after cloud-init's 0.6.10 and before 0.7.0.
- The repository key is set per job: a root-only file from the vault by default, or released at each run and never kept on the host.

The feature freeze is at 0.8.0, so 0.6.11 may add features. What this spec leaves out goes on the post-1.0 list at the end.

## Goals

- One new Moves method, `backup`, with a `tool` option. A backup step becomes a job in the `jobs` table like every other method, with
  its settings in `spec_json`. No existing column, table or stored format changes.
- One adapter per tool, on the controller (the words of each command) and in `storageforge-job` (the Bash that runs them), for init,
  backup, retention (forget and prune), check, snapshot listing, browse and restore.
- Every target kind each tool can reach, and a check that says plainly where a tool cannot.
- The repository key and backend credentials come from the vault, on the signed runner's stdin, and are never in a plan, a script, an
  export, the audit log or run output.
- A deployed job, its timer and its key file keep running with the controller gone. The only exception is the key released at each
  run, which the owner chose and which the UI and docs name every time.
- Retention is deleting. The step check, the plan's dry run and the job's dry run each list it as deleting, and say what it would
  remove.
- Restore tests, Protection, the Toolbox, the Jobs page, alerts and adoption all know the new jobs.

## Non-goals

- A repository server of StorageForge's own (a rest-server, a Kopia repository server, an S3 store). A host kind repository is served
  per job over SSH, and a backend is the person's.
- Backing up a database, a VM disk or a container volume as such. A backup step backs up a folder. Pre and post commands (stop a stack,
  dump a database) are there, as for mirror jobs.
- Changing a repository's password from StorageForge (open question 7). 0.6.11 refuses to rotate a repository key.
- Moving a repository from one place or tool to another (`restic copy`, `borg transfer`, `kopia repository sync-to`).
- Borg 2. Its command line and its repository format differ from 1.x (open question 3).
- An Ansible export. Moves plans have none today, only the downloadable Bash script (`moves.py:683`).
- Any change to the signed runner, the enclave or the secure channels (roadmap rule 5).

## Anti-goals (would make it a failure even if it works)

- A repository key, a backend credential or a password on a command line, in a plan, a script, an export, `deploy_runs` output, a
  scan's inventory, a log line or an audit row.
- A job key on the repository host that can reach anything but that tool's server inside that one folder.
- Retention that deletes snapshots without the dry run saying so first.
- A deployed job that stops working because the controller is down, unless the person chose the key released at each run.
- Taking over an existing backup that deletes or overwrites its config.
- A repository initialised over one that is already there.
- Three copies of the job machinery, one per tool.

## What exists (HEAD `85ce7d2`)

### Jobs today

- **Methods.** `METHODS = ('copy', 'move', 'mirror', 'rsnapshot', 'git', 'archive')` (`moves.py:32`). `normalize` refuses any other
  (`moves.py:195-196`) and needs a source and a destination host for every step (`moves.py:198-200`). Options for one method only are
  added only when switched on, so "a plan that uses none of them fingerprints as it did before they existed" (`moves.py:126-127`,
  `:254-258`).
- **The model.** A job runs on its destination host and pulls from its source (`jobs.py:1-14`). `specs()` turns each step into a dict
  with `runner` (the destination) and `source` (`jobs.py:109-157`). `deploy_items` stores it as `spec_json` in `jobs`, with the job
  key's public half and the token's SHA-256 (`jobs.py:533-543`). The `jobs` table is generic: `method TEXT`, `spec_json TEXT`
  (`migrations/sqlite/010_deployments.sql:41-55`).
- **What a deploy writes.** On the runner: `/etc/storageforge/jobs/ID.conf` (shell assignments, each value `shlex.quote`d,
  `jobs.py:183-205`), `.token`, `.key`, `.hostkey`, and `sf-job-ID.service/.timer` (`jobs.py:230-273`). On the source:
  `/etc/storageforge/serve/ID.conf` (`jobs.py:208-220`). Secrets go through `secret_file` at mode 0600 (`jobs.py:296-299`), and the job
  key and token are made fresh on every apply and travel inside the signed script (`jobs.py:493-509`, docstring `jobs.py:9-10`).
- **The job key and its forced command.** The source's `storageforge-deploy` account gets one line per job:
  `restrict,command="sudo -n storageforge-job --serve ID \"$SSH_ORIGINAL_COMMAND\""` (`jobs.py:471`). The sudoers rule allows only
  `storageforge-run` and `storageforge-job --serve *` (`deploy.py:5-6`, setup script `deploy.py:213-223`). `serve()` maps the command
  to a fixed set of verbs and refuses the rest (`jobscript.py:164-260`, `*) die "not allowed"` at `:259`). rsync runs in daemon mode
  chrooted into the job's root (`jobscript.py:218-246`).
- **Two ways to read a conf.** `serve_load` sources the serve conf (`jobscript.py:59-64`). The receiving side of a send,
  `scriptkit.RECEIVE_KIT`, reads its conf line by line and never runs it, "so nothing in the conf can be a command"
  (`scriptkit.py:133-150`).
- **Order.** Hosts that serve go first (phase 0), runners after, then a `job-test` item runs `storageforge-job test` on each runner
  with a remote source (`jobs.py:528-567`).
- **Stale files.** A job the plan no longer has loses its conf, units and `.key .token .hostkey .compress.key .compress.hostkey`
  (`jobs.py:305-319`). The checksum file of managed files skips mode 0600 files (`jobs.py:345`).
- **Actions.** `ACTIONS` covers run, dryrun, verify, pause, resume, cutover, log, snapshots and dedupe (`jobs.py:571-582`). The
  verify unit `sf-job-ID-verify.service` exists for every method but git (`jobs.py:263-267`).
- **Browse and restore (rsnapshot).** `browse` runs `storageforge-job ls ID SNAP REL` (`jobs.py:614-622`); the snapshot name must match
  `[a-z]+\.\d+` (`jobs.py:625-629`). `restore` puts the copy beside the original as `<path>.restored-<time>` (`jobs.py:632-642`). On
  one host `pack | unpack` runs in one signed script; across hosts the pack streams into the source's unpack (`jobs.py:645-671`).
  `unpack` extracts into a new 0700 folder, then removes device nodes, pipes and sockets and clears setuid and setgid, before it opens
  the folder up (`jobscript.py:917-937`).
- **Runs.** Each run writes a line to `/var/lib/storageforge/jobs/ID/runs.jsonl` and posts it with the job token
  (`jobscript.py:611-639`); a scan reads the file when the post failed (`jobs.py:724-734`). `overview()` gives each job a state: ok,
  failed, stale, never-ran, paused, missing (`jobs.py:746-790`). Stale needs a schedule, and only `SCHEDULED = ('mirror', 'rsnapshot',
  'git')` have one (`jobs.py:40`, `:762`).
- **Alerts.** `_job_problems` raises `job-failed` (crit), `job-stale` (warn) and `verify` (warn) from `overview()` (`alerts.py:553-568`).
  Drift compares the timers a job should have with what the host has (`alerts.py:317-330`).
- **Routes.** `/api/deploy/jobs/<id>/<verb>` with the verb list at `server.py:2523`; browse and restore and retention beside it.
  Permissions: dryrun, log, snapshots, browse need `deploy.report`; restore and cutover `deploy.destructive`; run, verify, pause,
  resume `deploy.apply`; retention and edit `deploy.destructive` "(a lower count deletes snapshots)" (`permissions.py:220-225`).
  A jobs deploy needs `deploy.apply`, and `hosts.command` when the plan holds pre or post commands (`server.py:2344-2354`,
  `:2377-2389`). A mirror with delete needs no `deploy.destructive` today.
- **The downloadable script.** A Moves plan also has a standalone Bash script with `--run`, `--verify` and `--install`
  (`moves.py:683-733`). There is no Ansible export of Moves plans: `ansible` appears in change-plan step modules only.

### Adoption today (`snapjobs.py`)

- An imported job "stays what it is: the host's config, cron lines and timers keep running it, and StorageForge never swaps them for
  storageforge-job". It gets a `jobs` row with `plan_id` NULL and `spec['imported']` true (`snapjobs.py:1-8`).
- `SNAPFIND` runs in every scan as the scan user, inside the inventory script (`remote.py:436`), and as root through a signed,
  read-only probe (`snapjobs.py:164-174`). It tags every line it prints, "so a line of a config can't pass for one of ours"
  (`snapfind.py:11-13`).
- The job id is `x-rs-…` or `x-sn-…`, a UUID5 of host, tool and config (`snapjobs.py:69-70`). A run is "a snapshot newer than the last
  one seen" (`snapjobs.py:244-256`).
- Pause swaps a cron line for `#sf-paused <line>` and back (`snapfind.py:56`, `snapjobs.py:369-385`), or disables a timer.
- Retention and edit change the config in place, back it up as `CONFIG.sf-bak` and put it back if the tool refuses it
  (`snapjobs.py:517-551`, `:613`).
- `forget` only drops the row (`snapjobs.py:319-325`).

### Restic, Borg and Kopia today

- **Toolbox.** `catalog/restic.yaml` and `catalog/borg.yaml` install the distribution package; their adapter is `BackupTool`
  (`tbadapters_c.py:93-130`, registered at `:205`), which shows the restore tests. `catalog/kopia.yaml` installs a pinned 0.19.0 binary
  checked by two SHA-256 sums, to `/usr/local/bin/kopia` (`toolbox.py:1182`); its adapter is a plain `CliTool` (`tbadapters_c.py:205`)
  and its risk list lacks `holds-credentials`.
- **Detection.** Protection finds restic (`keys` beside `snapshots`, `index`, `data`, `config`) and Borg (`hints.1` beside `config`,
  `data`, `README`) folders in the index, and lets them fill the backup cell of the host's other rows, never as off site
  (`protection.py:102-142`, `:190-197`). Kopia repositories are not detected. `steps_services.OUTWARD` lists restic, borg, borgmatic
  and kopia so a test copy of a host leaves them off (`steps_services.py:37-41`).
- **Restore tests.** `restore-test` takes `tool` (restic or Borg only, `steps_restoretest.py:29`), `repo` and `secret`. The secret
  arrives on stdin in an apply and is copied to `/var/lib/storageforge-tools/restore-tests/NAME.key`, 0600, for the timer
  (`steps_restoretest.py:125-150`). restic reads it through `RESTIC_PASSWORD_FILE`, Borg through `BORG_PASSCOMMAND="cat $key"`
  (`:57-68`). It has no way to give backend credentials, so it cannot reach an S3 or B2 repository.
- **Install from a check.** `scriptkit.package_check` says a deploy installs a missing package (`scriptkit.py:494-507`), from `NEEDS`
  (`scriptkit.py:442-472`), which has rsnapshot and rclone but no restic, Borg or Kopia. The Toolbox stages an install as a change plan
  (`toolbox.stage`, `toolbox.py:1300`).

### Secrets

- `plan_secrets` collects a change plan's secrets per host (`secretstore.py:216-240`). `stream()` releases each for one host and one
  step and records the delivery with `how` `plan` or `plan-hash` (`secretstore.py:308-353`). On the host `sf_secrets_in` writes each to
  `/run/storageforge/secrets/NAME` under umask 077 (`secretstore.py:368-391`). Jobs deploys do not carry stdin secrets today.
- A step secret is one line of at most 4096 characters: `vault secret-add` refuses anything else (`cli.py:1464`), and so does rotation
  of a given secret (`secretstore.py:472`).
- **Rotation** stages the new value in `/run/storageforge/secrets/NAME.next` on every host the secret went to, then moves it over
  `NAME` (`secretstore.py:393-420`, `:426-449`). It touches nothing else on the host.
- **Release** with the enclave checks the policy, "takes a step-up for a secret marked sensitive, limits how often one secret
  leaves, and writes the release into the audit log" (`vault.py:737-760`). A release without a step-up for a sensitive secret raises
  `StepUpNeeded`, and repeated ones raise the `security-enclave-stepup-missing` alert (`enclave.py:540`).

### rclone remotes

- `rclone.py` keeps a remote's sensitive settings in a vault secret "holding rclone config lines", written with the plain options into
  `/etc/storageforge/rclone/NAME.conf`, root only (`rclone.py:1-20`, `rc_config` at `:64-97`). `SECRET_KEYS` lists the option names
  refused in plain options (`rclone.py:44-45`).
- **Found while writing this spec:** the docs tell people to put three lines (`client_id`, `client_secret`, `token`) in one secret with
  `vault secret-add < gdrive.txt` (`docs/network-filesystems.md:18`, `:44-52`), and `vault secret-add` refuses a value with a line
  break (`cli.py:1464`). The documented Drive setup cannot be done. See BK-02 and open question 16.

### The controller and time

- The unified scheduler's rule: "The host runs them; the controller never starts them" (`scheduler.py:1-3`). It can compute the next
  time of a cron expression (`scheduler.next_run`, `scheduler.py:134`). Nothing computes the next time of a systemd `OnCalendar`
  expression; `jobs.period` only finds the longest gap, for staleness (`jobs.py:84-106`).
- A 60-second pass already does work on hosts from the controller: security timelocks, infrastructure readings, devices, network
  scans, agents and API reads (`server.py:399-409`).

### Clones

- A test copy of a host turns StorageForge jobs off, "A copied backup job writes over the real host's backup target"
  (`docs/host-migration.md:160-164`). A migration copy keeps them.

## Tools and targets

### What each tool can reach

| Tool | A folder on this host | Another StorageForge host | A backend with vault credentials |
| :-- | :-- | :-- | :-- |
| restic | `--repo /path` | The `rclone:` backend over the job key: restic runs `ssh … storageforge-deploy@HOST`, whose forced command serves `rclone serve restic --stdio [--append-only] ROOT` | `s3:`, `b2:`, `azure:`, `gs:`, `swift:`, `rest:` and `rclone:REMOTE:path` |
| Borg | `/path` | `ssh://storageforge-deploy@HOST:PORT/ROOT` with `BORG_RSH` set to the job key; the forced command serves `borg serve --restrict-to-repository ROOT [--append-only]` | **Not possible.** Borg 1.x reaches local paths and `ssh://` only. Refused, with the reason |
| Kopia | `repository create filesystem --path /path` | The `sftp` backend with `--external` (Kopia runs `ssh` itself) over the job key; the forced command serves `rclone serve sftp --stdio ROOT` | `s3` (also MinIO and Garage), `b2`, `azure`, `gcs`, `webdav`, and `rclone` (Kopia starts rclone itself) |

Facts behind the table, and what changes the owner's assumptions:

- **Borg cannot use a backend.** Borg 1.x speaks to a local path or to `borg serve` over SSH. Borg 2 adds other stores, but it is a
  different command line and repository format, and it is not what distributions ship (Debian 12 ships 1.2.4 and Ubuntu 24.04 1.2.8, which the lab confirms). The
  check refuses a Borg step with a backend: "Borg reaches a folder or another host over SSH only: use restic or Kopia for S3, B2 or a
  REST server, or a StorageForge host as the repository".
- **SFTP cannot be confined by a forced command alone.** OpenSSH's `sftp-server` has no option to stay inside a folder; that needs a
  `ChrootDirectory` in `sshd_config`, which StorageForge does not edit. So the repository host does not run `sftp-server`. It runs
  rclone, installed from the distribution (`NEEDS['rclone']`, `scriptkit.py:464`):
  - `rclone serve restic --stdio ROOT` for restic. It speaks restic's REST protocol over the SSH channel, serves only `ROOT`, and has
    `--append-only` (checked with `rclone serve restic --help` on rclone 1.76).
  - `rclone serve sftp --stdio ROOT` for Kopia, which needs SFTP. Its help gives the forced-command form
    `restrict,command="rclone serve sftp --stdio ./photos"`. It has no append-only mode.
  - This is not SFTP for restic, though the owner's answer says "over SFTP". The result is the same (one folder, over SSH, through the
    job key), with append-only possible. Open question 2.
- **A forced command ignores what the client asks for.** For a repository job the serve conf names exactly one server, and `serve`
  starts that server whatever `$SSH_ORIGINAL_COMMAND` says. Kopia's `--external` asks for the `sftp` subsystem; with a forced command,
  OpenSSH runs the forced command and puts the subsystem's configured program in `SSH_ORIGINAL_COMMAND`, which differs between
  distributions. Ignoring it avoids depending on that.
- **Append-only** is possible for restic (`rclone serve restic --append-only`) and Borg (`borg serve --append-only`) on the host kind
  only. A job whose key is append-only cannot prune from the source host: retention then runs on the repository host (BK-08). Kopia
  over `rclone serve sftp` cannot be append-only. A backend's own object lock or versioning is the person's to set; the check mentions
  it.
- **rest-server credentials.** restic reads `RESTIC_REST_USERNAME` and `RESTIC_REST_PASSWORD` from the environment from 0.17 on (the
  lab confirms the version). Before that the only way is the URL, which would put the password in `RESTIC_REPOSITORY`; such a step is
  refused on an older restic.

### Versions

The check reads the version from the host's last infrastructure reading (`tbadapters_c.py:27-36` already reads `restic version`,
`borg --version` and `kopia --version`).

| Tool | Accepted | Why |
| :-- | :-- | :-- |
| restic | 0.14 or newer; 0.17 or newer for `rest:` with credentials | Repository format 2 with compression, `backup --dry-run`, the `rclone.program` option |
| Borg | 1.2.0 to 1.4.x, the same major version on the repository host | `borg compact`, `--glob-archives`; Borg 2 is refused |
| Kopia | What the Toolbox pins (0.19.0 today) | The one the lab proves |

### Repositories

- A step names its repository inline: tool, kind, and the folder, host and folder, or backend address. Two steps that name the same
  tool and place share one repository. restic and Kopia handle several writers. Borg serialises them with its lock (`--lock-wait`), and
  the check warns that two Borg jobs on one repository wait for each other and rebuild each other's cache. Open question 13.
- Each job's snapshots are its own: restic tags them `sf-job:ID` and sets `--host` to the scanned host name; Borg names archives
  `sf-ID.{now}`; Kopia sets its user and host to `sf-ID@HOST`, and its sources are paths. Retention only ever looks at the job's
  own snapshots, so two jobs sharing a repository never forget each other's. (BK-03 changed two things here: a dash after the id would
  let the glob `sf-p1-*` of job `p1` match the archives of job `p1-s1`, and no job id holds a dot; and two jobs backing up the same
  folder of one host into one Kopia repository would share one source, so the job id is in Kopia's user name.)
- Space is given back repository-wide (restic `prune`, Borg `compact`, Kopia maintenance). Whichever job runs retention does it, under
  the tool's exclusive lock. Kopia's full maintenance has one owner; the job that first initialised the repository sets itself as the
  owner, and the others skip full maintenance with an info line.
- **Init** runs once, never over anything. The job looks first (`restic cat config`, `borg info`, `kopia repository status` after
  connect). Three answers: no repository (init it, in an apply only), a repository this key opens (ok), a repository this key does not
  open (conflict: "a repository is there and the vault key RESTIC-PHOTOS does not open it: nothing was changed"). Borg uses
  `repokey-blake2`, so the passphrase alone opens the repository; restic and Kopia always keep their keys in the repository.

## The step

### Fields

A new method `backup` in `moves.METHODS`. Its options are kept only for this method, so every saved plan normalises as before and keeps
its `plan_hash` (`jobs.plan_hash`, `jobs.py:488-490`).

| Option | Shape | Check |
| :-- | :-- | :-- |
| `tool` | `restic`, `borg` or `kopia` | |
| `repo_kind` | `local`, `host` or `backend` | Borg with `backend` is refused |
| `dst.host`, `dst.path` | For `local`: the source host and a folder. For `host`: another scanned host and a folder | `_path`; for `local` the folder is not inside the source, and not the source |
| `backend` | For restic: `s3`, `b2`, `azure`, `gs`, `swift`, `rest`, `rclone`. For Kopia: `s3`, `b2`, `azure`, `gcs`, `webdav`, `rclone` | |
| `backend_where` | The plain address: bucket and prefix, endpoint, region, container, REST URL without credentials, rclone remote and path | New `BACKEND_WHERE` regex: no space, quote, `@` in a URL's authority, or leading dash; a `rest:` URL with `user:pass@` is refused with "put the password in the vault" |
| `credentials` | At most 8 pairs `{env, secret}` | `env` from the allowed list of the backend (below); `secret` a vault name (`secretstore.NAME`) |
| `key_secret` | The vault secret that is the repository password | `secretstore.NAME`, required |
| `key_mode` | `file` (default) or `run` | See *The repository key* |
| `keep` | `last`, `hourly`, `daily`, `weekly`, `monthly`, `yearly`, each 0 to 9999; all 0 means keep everything | |
| `prune` | `with-retention` (default) or `weekly` | When the space is given back |
| `check` | `none`, `weekly` (default) or `monthly`, and `check_data` 0 to 100 percent (default 0) | |
| `append_only` | Host kind, restic or Borg only | Open question 4 |
| `offsite` | For the backend kind: does it count as off site (default yes) | Open question 15 |
| `compression` | restic: `auto`, `max`, `off`. Borg: `lz4`, `zstd,3`, `zstd,10`, `none`. Kopia: `none`, `zstd`, `s2-default` | A fixed list per tool |
| `one_fs`, `excludes`, `schedule`, `window`, `bwlimit`, `bwlimit_night`, `night`, `pre`, `post`, `snapshot` | As the other methods have them | The same checks (`moves.py:205-237`) |

`src.host` and `src.path` are the folder to back up. For the backend kind, `dst` holds only `{host: SRC_HOST}`: `normalize` gets a branch
for `method == 'backup'` before it asks for a destination path (`moves.py:198-200`), so the other methods keep their check word for word.

The allowed credential names, so no step can set `LD_PRELOAD`, `PATH` or `BORG_RSH` through the environment:

| Backend | restic | Kopia |
| :-- | :-- | :-- |
| `s3` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | the same three |
| `b2` | `B2_ACCOUNT_ID`, `B2_ACCOUNT_KEY` | `B2_KEY_ID`, `B2_KEY` |
| `azure` | `AZURE_ACCOUNT_NAME`, `AZURE_ACCOUNT_KEY`, `AZURE_ACCOUNT_SAS` | `AZURE_STORAGE_ACCOUNT`, `AZURE_STORAGE_KEY`, `AZURE_STORAGE_SAS_TOKEN` |
| `gs` / `gcs` | `GOOGLE_APPLICATION_CREDENTIALS` (a file, below) | `GOOGLE_APPLICATION_CREDENTIALS` (passed as `--credentials-file`) |
| `swift` | `OS_USERNAME`, `OS_PASSWORD`, `OS_APPLICATION_CREDENTIAL_ID`, `OS_APPLICATION_CREDENTIAL_SECRET` | |
| `rest` | `RESTIC_REST_USERNAME`, `RESTIC_REST_PASSWORD` | |
| `webdav` | | `KOPIA_WEBDAV_USERNAME`, `KOPIA_WEBDAV_PASSWORD` (passed as flags' values from the file, never as words: see below) |
| `rclone` | `RCLONE_CONFIG_SECRET` (an rclone config line set, below) | the same |

Which Kopia flags read an environment variable is not proven for every backend. Where one does not, `storageforge-job` gives the value
to Kopia once, at `repository connect`, from the root-only file, through `--access-key=@FILE`-style reading if Kopia has it, and
otherwise refuses that backend for Kopia. The lab decides (BK-15). A value is never put in an argv.

`GOOGLE_APPLICATION_CREDENTIALS` is a file: the secret (a service account's JSON, minified to one line) is written to
`/etc/storageforge/jobs/ID.gcs.json`, 0600, and the variable names that path. `RCLONE_CONFIG_SECRET` is rclone config lines for the
remote, written with the plain options into `/etc/storageforge/jobs/ID.rclone.conf`, 0600, by a copy of `rclone.rc_config` carried
whole in `storageforge-job` (roadmap rule 2): a single-line secret holds one `key = value`, so an rclone remote with two secret options
needs BK-02.

### Check

The step check runs in `moves.check` (`moves.py:369`) and in the jobs deploy's report. Each line names the host.

- The tool on the runner: installed and of an accepted version, or **crit with an offer**: "restic is not installed on nas01: Install
  it from the Toolbox". The offer is a `fix` item, `{toolbox: TOOL, host: HOST}`, which the Moves page turns into a button that calls
  `toolbox.stage` (`toolbox.py:1300`) and opens the staged change plan, as the task editor's `fix` items do (`tasks.py:385`, `:416`).
  The deploy never installs a backup tool by itself (open question 5).
- The repository host for the host kind: scanned, set up for deploys, reachable from the runner (the jobs' `routes` apply), rclone
  there for restic and Kopia (`package_check`, which says the deploy installs it), or Borg of the same major version there, with the
  same Toolbox offer.
- A Borg step with the backend kind: crit, with the reason above. A Kopia step with `append_only`: crit.
- The repository folder for the local and host kinds: not inside the source; free space at the last scan against the source's size
  (warn under 1.2 times for a first backup); on the same filesystem as the source: warn, "a repository on the source's own disk dies
  with it"; a mount point that is not mounted now: the unit's `RequiresMountsFor` (`jobs.py:233`) and a warn.
- The vault: `key_secret` and each credential exist (`secretstore.secret_ok`, `secretstore.py:57-63`, plus a lookup); a policy that
  does not name this host and step kind is a crit before deploy, not a refused release during it.
- **Retention, as deleting.** When any `keep` value is set: warn, "deletes snapshots of /srv/photos older than the 7 daily, 4 weekly and
  12 monthly it keeps, at each run: retention is deleting". With `prune` it adds "and gives their space back". With all `keep` at 0:
  note, "keeps every snapshot: the repository only grows".
- Kopia: "Kopia applies its retention after each snapshot", since Kopia does that by itself (the lab confirms).
- The key mode `run`: warn, every time, in the words of *The repository key*. A `run` job whose secret is marked sensitive: crit,
  "a sensitive secret needs a person's step-up at each release, and a scheduled run has nobody to give it".
- Backend kind: note, "an object lock or bucket versioning on the backend protects the repository from a host that was taken over;
  StorageForge does not set it".

## The repository key and credentials

### Mode `file` (the default)

The same as restore tests today. In an apply, the deploy streams the job's secrets on the signed runner's stdin, as change plans do
(`changes.py:1127`, `secretstore.items_data`), released for the runner host and the step kind `backup`. The host script reads them
with `sf_secrets_in` (carried whole, rule 2) into `/run/storageforge/secrets/NAME`, then copies each into the job's own files, 0600,
root:root, only when the content differs (`cmp`), as `t_restore_test` does (`steps_restoretest.py:142-148`):

| File | What |
| :-- | :-- |
| `/etc/storageforge/jobs/ID.repokey` | The repository password, one line |
| `/etc/storageforge/jobs/ID.env` | `NAME=value` lines, the backend credentials. Read line by line and never sourced; only names on the allowed list are exported, and only into the tool's process |
| `/etc/storageforge/jobs/ID.gcs.json`, `ID.rclone.conf` | When the backend needs a file |
| `/etc/storageforge/jobs/ID.kopia/repository.config` | Kopia's connection file. It holds the storage credentials in plain JSON, so it is a secret file too |

How each tool reads the password, never from a command line:

- restic: `RESTIC_PASSWORD_FILE=/etc/storageforge/jobs/ID.repokey`.
- Borg: `BORG_PASSCOMMAND="cat /etc/storageforge/jobs/ID.repokey"`, as the restore test does.
- Kopia: it has no password-file option. `storageforge-job` reads the file and sets `KOPIA_PASSWORD` in the environment of the `kopia`
  process only (an assignment before the command, not an argv word). Kopia connects with `--no-persist-credentials`, so it writes no
  password file of its own (the lab confirms the flag).

The files outlive the controller: a timer that fires with StorageForge gone finds them and runs. The run's report post fails, and the
line waits in `runs.jsonl` for the next scan (`jobscript.py:619-639`). A person on the host can also run `storageforge-job snapshots
ID` or `storageforge-job restore ID …` by hand.

This keeps a secret on disk, which [Concepts](../../concepts.md#the-rules) rule 12 ("Secrets never touch disk in plaintext") does not
allow. The owner chose it for repository keys, as the restore tests already do; the docs say so beside rule 12.

### Mode `run` (released at each run)

The key is never stored on the host. The owner's exception to rule 16, named as such.

- **No host timer.** The deploy writes the job's conf and service, but no `.timer`, no `.repokey` and no credential files.
- **The controller starts each run.** A new `backupjobs.tick(db)` in the 60-second pass (`server.py:399-409`) finds `run` jobs that are
  due and starts each as a deploy task (`deploy.start_task`, `deploy.py:624`), so a long backup never holds the pass. One run per job
  at a time; the host's `flock` (`jobscript.py:662-663`) guards it too.
- **The schedule** of a `run` job is `hourly`, `daily`, `weekly`, `monthly` or a five-field cron expression, which the controller
  evaluates with `scheduler.next_run` (`scheduler.py:134`). A free systemd `OnCalendar` text is refused for a `run` job, because
  nothing on the controller can evaluate it (open question 8).
- **The run** is a signed script, `exec storageforge-job run ID --key-stdin`, with the job's secrets on its stdin
  (`deploy.run(..., data=…)`, `deploy.py:422-428`). `storageforge-job` reads the `SF-SECRETS 1` payload into variables, never into a
  file, and hands them over without a command line:
  - restic: `RESTIC_PASSWORD_FILE=/dev/fd/3` with `3< <(printf '%s\n' "$key")`, a pipe (`printf` is a builtin, so no argv).
  - Borg: `BORG_PASSPHRASE_FD=3` the same way (the lab confirms it on Borg 1.2).
  - Kopia: `KOPIA_PASSWORD` in its environment, as in mode `file`. Its connection file goes in `/run/storageforge/kopia/ID/` (memory)
    and is removed when the run ends.
  - Credentials: exported into the tool's environment only; the GCS and rclone files go under `/run/storageforge/jobs/ID/` and are
    removed at the end, whether the run worked or not.
- **When the controller is down, backups stop.** When it comes back, a job whose time passed runs once, not once per missed time, as a
  timer with `Persistent=true` does (open question 9). Meanwhile the job turns stale and the `job-stale` alert fires as for any job.
- **When the vault is locked** or the release is refused (policy, rate limit), the run fails with the reason, and `job-failed` fires.
- **Every action that opens the repository releases the key again**: dry run, check, snapshots, browse, restore. Each is a release the
  enclave writes up and counts toward its rate limit.
- The SSH job key of a host kind job is still on the runner in this mode. It can write to and delete from the encrypted repository on
  the repository host, but it cannot read what is in it.

What the UI and docs say, every time the mode is chosen or shown (the step form, the check, the job's row on the Jobs page, the docs):

> Released at each run: the repository key never stays on nas01. StorageForge starts every backup of this job itself, so **backups stop
> while StorageForge is down or its vault is locked**, and start again when it is back. Keep a copy of the key somewhere else: without
> it nobody can read these backups, StorageForge included.

### Losing the key

Without the repository key nobody can read a backup, StorageForge included. The vault's backups keep it. The docs say to keep an
offline copy too, as for rclone crypt (`rclone.py:12-13`).

### Delivery records and rotation

- Each delivery is recorded in `secret_deliveries` with a new `how`: `plan-repokey` for a repository key and `plan` for a credential.
  `run` mode records `run-repokey` per release, at most once per host and day, so the table does not grow with every backup.
- **A repository key is not rotated.** Replacing the vault value cannot change the password the repository accepts, and rotation only
  writes `/run/storageforge/secrets/NAME` (`secretstore.py:393-420`), not the job's `.repokey`. `rotate_plan` lists a `plan-repokey` or
  `run-repokey` delivery with `sends: false` and the reason: "a repository key is changed with its tool (restic key passwd, borg key
  change-passphrase, kopia repository change-password), not by a new value in the vault". BK-01 does this for restore tests first,
  where the same fault exists today.
- **Credentials can be rotated.** A credential's new value reaches `/run/storageforge/secrets/NAME`, which the job does not read. So for
  a credential delivered to a job, rotation adds a third phase on that host: `storageforge-job reload-secrets ID`, which copies the
  committed value into `ID.env` or the backend file. Without BK-07's phase the docs say "apply the plan again after rotating a backend
  credential".

### Where secrets never go

- The plan, `spec_json`, the conf: names of secrets only.
- The script: no value. Values only on stdin, as for change plans.
- `deploy_runs` output, run lines, the audit log: the tests search each of them for every test value, as the secret store tests do
  (`secretstore.py:14-16`).
- The scan inventory and the adoption probe: see *Adoption*, which redacts on the host.

## On the hosts

### storageforge-job

The static program grows; nothing in it calls the controller. Old confs keep working, since a deploy replaces the program on every host
of a plan (`jobs.py:425`), and a host's other plans' jobs use the same copy.

- `load` (`jobscript.py:262-273`) gains the backup keys with defaults: `TOOL`, `REPO_KIND`, `REPO`, `REPO_HOST`, `REPO_PORT`,
  `BACKEND`, `KEEP_*`, `PRUNE`, `CHECK_DATA`, `COMPRESSION`, `KEY_MODE`, `APPEND_ONLY`.
- `run_job` gets a `backup)` branch, after the window, pre commands and the btrfs snapshot it shares with the other methods
  (`jobscript.py:659-700`). For a backup the runner is the source, so `hook` runs locally (`SRC_LOCAL=1`).
- New verbs on the runner: `init ID`, `snapshots ID` (JSON lines), `ls ID SNAP REL`, `restore ID SNAP REL TARGET`, `forget ID
  [--dry-run]`, `reload-secrets ID`. `verify ID` runs the tool's check for a backup job. `dryrun ID` runs the backup's dry run and the
  retention's dry run (below).
- One function per tool and verb: `bk_restic_backup`, `bk_borg_backup`, `bk_kopia_backup` and so on, built in the controller from one
  adapter module (BK-03) and inlined into `JOB_SCRIPT` the way `RECEIVE_KIT` and `COMPRESS_KIT` are (`jobscript.py:962`).
- Per job, separate caches and state: `RESTIC_CACHE_DIR=/var/cache/storageforge/restic/ID`, `BORG_BASE_DIR=/var/lib/storageforge/borg/ID`,
  Kopia's `--config-file` and `--cache-directory` per job. Nothing goes in root's home.
- Bandwidth: `bwlimit` and `bwlimit_night` become restic `--limit-upload`, Borg `--upload-ratelimit` and Kopia's upload limit, with the
  same day and night logic the rsync jobs use (`jobscript.py:338-344`).
- The run report keeps its format (`jobscript.py:615-616`): `bytes` is the data the run added to the repository and `files` the files it
  read, from each tool's JSON summary where it has one.
- As built in BK-05: a backup of a btrfs snapshot runs in a mount namespace of its own (`unshare --mount --propagation private`), where
  the snapshot is bound over the folder, so the repository keeps the folder's own path and browse and restore find it there; the bind
  ends with the namespace. `prune: weekly` gives space back at the first run after a week (a state file, no extra timer). Kopia's full
  maintenance runs at most weekly, and a job that is not the repository's owner notes it and goes on. The plan's dry run opens the
  repository only for a job whose conf on the host is the one the plan would write, with the key already there; otherwise it says what
  an apply would do. A repository that a run finds gone fails the run: only an apply makes one.
- As built in BK-06: the deploy script writes the credential files (`bk_creds_in`, `bk_cred_file`), not `storageforge-job`, as it writes
  the key file; BK-07's `reload-secrets` can carry the same functions. The step has no plain rclone options, so `ID.rclone.conf` is
  `[REMOTE]` (the remote of the address) followed by the secret's lines without their own section headers, and needs a `type =`
  line; it is not a copy of `rclone.rc_config`. A credential that goes into the env file must be one line. The credentials' copies
  under `/run/storageforge/secrets` are removed with the key's (the owner's BK-05 decision), and a credential file the job no longer
  takes is removed at the next apply.
- As built in BK-07: `reload-secrets` is a phase of `secretstore.rotate`, not a `storageforge-job` verb. It is a signed script of its own
  (`jobs.reload_script`), built from the jobs table's specs and carrying `BACKUP_FUNCS`, so it works with any `storageforge-job` already
  on the host. Since the deploy removed the credential's `/run` copy, the stage phase takes `held` for such a host and stages the value
  anyway; after the commit, `bk_cred_line` rewrites only that credential's line of `ID.env` (the others' `/run` copies are gone, so the
  whole file cannot be written again), `bk_cred_file` writes a file credential whole, and the `/run` copy goes again unless it was there
  before the rotation. A Kopia job's `ID.kopia/repository.config` is removed, since Kopia keeps the storage credentials there, and the
  next run connects. A job that cannot take the value does not undo the rotation: the result names its host and says to apply the plan.
- As built in BK-08: Borg's server is `borg serve --restrict-to-path ROOT --restrict-to-repository ROOT`, both, since the owner's answer
  names the first and this design the second, which is the stricter. Kopia's `--path` is `/`, not the folder, because `rclone serve sftp`
  has the folder as its root (BK-03's words had the folder, which would have nested the repository inside itself). A job's routes are
  tried in order with an ssh to the repository host that the forced command answers by starting its server, which ends with no input:
  only ssh's own exit 255 means the route failed. The route's address goes to ssh as `-o HostName=`, so the words that name the repository
  keep the scanned address and Borg never takes it for a moved repository. Kopia keeps the ssh words it was given at connect in its config
  file, so they hold none of the route's: its `--ssh-command` is `ID.kopia/ssh`, a program `storageforge-job` writes, which adds the
  route the run chose (`BK_ADDR`, `BK_IFACE`, `BK_VIA` in its environment) at each call, and a Kopia job fails over as restic and Borg do. A repository host with no pinned host key is refused at deploy
  and in the check. The host that runs a host kind job does not make the repository in its own script: its key is new on each apply and the
  repository host allows it in only at the end of its script, so the job test (phase 2, after every host's script) runs `init` and
  then `test`, and a retention job's test comes after that (phase 3). Two hosts that each hold the other's repository work in one
  apply. The forced command logs what it was asked with `logger` when it runs as root.
- As built in BK-08, append-only: the retention job `ID-retain` is made only for a step with a retention. It is a local job on the
  repository folder whose conf names the job it serves (`RETAIN_OF`), so its tag, archive prefix and host name are that job's; it never
  backs up, makes no repository (the job's runner does, through the server; its apply only looks) and has no serve conf, pre or post
  commands, snapshot or check timer. Its timer is 05:30 each day, on Mondays for a weekly step and the 1st for a monthly one, not "after"
  the backup's own timer, which systemd cannot express for a free calendar text. The append-only job's run, retention and plan dry run say
  that retention runs on the repository host, and its `forget` refuses.

- As built in BK-09: `backupjobs.py` holds the tick, the scripts and the rules. The conf of a `run` job names its credentials' vault secrets
  (`RUN_CREDS`, and `RUN_RCLONE_REMOTE`), which a `file` job's conf does not; `--key-stdin` is taken by `run`, `verify`, `dryrun`, `init`,
  `forget` and `test`, and the payload is read in `load`, before any pre command, whose stdin is then `/dev/null`. The backup's own process
  (and its mount namespace) gets the payload again on its stdin. The run's folder in memory is `/run/storageforge/jobs/ID.PID`, one per run,
  so a dry run beside a run never removes the run's files, and Kopia's connection is `ID.kopia` inside it, not `/run/storageforge/kopia/ID/`.
  The check is started by the tick too, at `jobs.VERIFY_CAL`'s times as cron, since a `run` job has no check timer either. The job test of an
  apply runs `init ID --key-stdin` (which opens the repository when one is there) in place of `test`, with the key released for it. The
  controller itself refuses a sensitive secret for a scheduled run, since a vault without the enclave asks for no step-up. A deployer from
  the CLI is always allowed (no account to lose). A run that never reached its host is recorded as a failed run (rc 3), as are the starts
  the rules refuse, so `job-failed` fires once per due time, not once a minute. The retention job of an append-only repository is always
  `file`, as this design says. Times are UTC, as the scheduler's.

### Retention, dry run and the run

| Step of a run | restic | Borg | Kopia |
| :-- | :-- | :-- | :-- |
| Backup | `backup --tag sf-job:ID --host H [--one-file-system] [--exclude-file F] PATH` | `create --one-file-system --exclude-from F ::sf-ID.{now} PATH` | `snapshot create PATH` |
| Retention | `forget --tag sf-job:ID --host H --keep-… [--prune]` | `prune --glob-archives 'sf-ID.*' --keep-…`, then `compact` | The policy on PATH (`policy set --keep-…`), applied by Kopia after each snapshot |
| Check | `check [--read-data-subset N%]` | `check [--verify-data]` | `snapshot verify [--verify-files-percent N]` |

- **The job's dry run** (`dryrun` action) shows what the next run would read (restic `backup --dry-run`, Borg `create --dry-run --list`,
  Kopia `snapshot estimate`) and **what retention would delete**, as `missing` lines: "would delete snapshot 3f2a9c1e of 2026-10-02
  (keeps 7 daily, 4 weekly)". From restic `forget --dry-run --json`, Borg `prune --dry-run --list`, and for Kopia `snapshot expire`
  without `--delete`, which only lists (the lab confirms). It changes nothing.
- **The plan's dry run** (the jobs deploy's report) prints the same retention lines for every backup job already deployed whose
  repository the runner can open, and for a new job "would create a restic repository at /srv/backup/photos". In mode `run` the dry run
  of the plan does not open the repository (no key is released for a report) and says "retention is checked at each run: run the job's
  dry run to see what it would delete".
- **Kopia's policy** lives in the repository, so the apply sets it (`policy set PATH --keep-…`), and the report compares it with the
  step and says what would change.
- A run with retention puts the count it deleted in its run line: "snapshot 9b1c… saved, 2 snapshots deleted by retention".

### The repository host

A host kind job has a serve conf on the repository host, `/etc/storageforge/serve/ID.conf`, and its key line in `storageforge-deploy`'s
`authorized_keys` with the same forced command as every job (`jobs.py:471`):

```
# StorageForge: what job p12-s1 may do here (its key's forced command)
REPO_TOOL=restic
REPO_ROOT=/srv/backup/photos
APPEND_ONLY=0
```

- `serve()` reads these keys line by line and never sources them, as `recv_load` does (`scriptkit.py:133-150`), the better behaviour
  of the two existing readers (roadmap rule 1). The other serve keys keep their reader.
- With `REPO_TOOL` set, `serve` ignores `$SSH_ORIGINAL_COMMAND` (logged, cut to 80 characters) and `exec`s exactly one server, chosen
  by the conf:
  - `restic`: `rclone serve restic --stdio [--append-only] "$REPO_ROOT"`.
  - `borg`: `borg serve --restrict-to-repository "$REPO_ROOT" [--append-only] --umask=077`.
  - `kopia`: `rclone serve sftp --stdio "$REPO_ROOT"`.
- `REPO_ROOT` must be absolute, without `..`, and an existing folder or one `init` may make; `serve` makes it 0700 root:root on first
  use. The server runs as root through the existing sudoers rule. No sudoers or sshd change.
- A repository host job has no other verb: no `ping`, no rsync, no hooks. The runner's `test` checks reach by opening the repository.
- The runner's side uses the pinned host key of the repository host (`jobs.pinned_key`, `jobs.py:160-163`), `IdentitiesOnly`,
  `StrictHostKeyChecking=yes`, and the job's routes. restic gets `-o rclone.program="ssh … storageforge-deploy@HOST"`, Borg
  `BORG_RSH="ssh …"`, Kopia `--external --ssh-command=ssh --ssh-args="…"`. Every word is a fixed option or a path StorageForge made.
- In the jobs deploy, the repository host is a backend host and goes first (phase 0), as sources do now (`jobs.py:526-530`).

### Append-only (BK-08)

With `append_only`, the source's key cannot delete. Retention then runs on the repository host: the deploy writes a second job there,
`ID-retain`, a local job with the same `keep`, its own timer after the backup's, and the repository key in its own `.repokey` (mode
`file` only). The check says it: "append-only: nas01 cannot delete its own backups, so a host that is taken over cannot either;
retention runs on backup01, which holds the repository key too". Borg in append-only keeps what `prune` removes until a `compact` from
a key that is not append-only, which is the retain job. Open question 4.

## Restores, browsing and snapshots from the Jobs page

- **Snapshots** (`snapshots` action) lists the job's own snapshots, newest first, with time, id and size where the tool gives one. The
  controller parses each tool's JSON; the host only prints it.
- **Browse** takes a snapshot id with a per-tool regex (restic `[0-9a-f]{8,64}`, Borg `sf-ID.YYYY-MM-DDTHH:MM:SS` (`backuptools.SNAPSHOT_ID`), Kopia
  `k?[0-9a-f]{16,64}`) instead of `[a-z]+\.\d+` (`jobs.py:625-629`), and the same `rel` rule. It lists one folder's children, at most
  2000, in the shape `snapjobs.parse_entries` gives, from `backuptools.parse_listing`, which reads restic's `ls --json`, Kopia's `ls -l`
  and the lines `storageforge-job` prints for Borg (type, size, ISO time, name). restic `ls` and Kopia `ls` list
  one level; Borg `list` lists a whole subtree, so `storageforge-job` keeps only the direct children and stops at 2000 (the lab
  measures a large archive).
- **Restore** runs on the runner, which is the source: `storageforge-job restore ID SNAP REL TARGET`. `TARGET` is
  `<original>.restored-<time>` beside the original, as today (`jobs.py:632-642`). The tool restores into a new 0700 folder, then the
  same clean-up as `unpack` runs (device nodes, pipes and sockets removed, setuid and setgid cleared, `jobscript.py:924-933`), then the
  folder opens. Nothing is overwritten. The route and its permission (`deploy.destructive`) stay.
- In mode `run`, each of these is a signed run with the key on stdin.
- As built in BK-10: the tool restores into a folder of its own inside the new target (restic and Borg put the whole path there), and what
  was asked for then takes its own name in the target, `<original>.restored-<time>/<name>`, as an rsnapshot restore leaves it; that
  folder goes, with whatever a restore that failed wrote, and the target goes too when nothing arrived. The clean-up is one function,
  `restore_clean`, which `unpack` now calls as well. A Borg job opens only its own archives (`sf-ID.`), checked in the controller and
  on the host. The retention job of an append-only repository has no snapshots, browse or restore of its own: the job it serves has. The
  verb `check` starts the same verify service (or, in mode `run`, the same released check) as `verify` does for a backup job, and is
  refused for other methods. `snapshots`, `ls` and `restore` take `--key-stdin` as the verbs of BK-09 do.

## Adoption

### Finding

A new `BACKFIND`, beside `SNAPFIND`, in every scan's inventory and in a signed read-only probe as root (`snapjobs.probe`'s pattern,
`snapjobs.py:164-174`). It looks for:

- cron lines and systemd units whose command runs `restic`, `borg`, `borgmatic`, `resticprofile`, `autorestic` or `kopia`;
- borgmatic configs (`/etc/borgmatic/config.yaml`, `/etc/borgmatic.d/*.yaml`, root's `~/.config/borgmatic`);
- resticprofile profiles (`/etc/resticprofile/profiles.*`, root's `~/.config/resticprofile`);
- Kopia connection files (root's `~/.config/kopia/*.config`) and a `kopia server` unit;
- Kopia repository folders in the index (`kopia.repository.f`, the lab confirms the name), which Protection then detects beside
  restic's and Borg's (`protection.py:114`).

**It redacts on the host.** A cron line may hold `RESTIC_PASSWORD=…` inline, and a Kopia connection file holds S3 keys. BACKFIND never
prints a value: for a config it prints only named fields (repository, sources, `keep_*`, the tool's storage type, bucket and path), and
"passphrase: set" or "passcommand: set" for the rest. A cron or unit line is printed with every `NAME=value` whose name is not on a
short safe list replaced by `NAME=<hidden>`, and every `--password…`, `--passphrase…`, `--access-key…`, `--secret…` argument's value
likewise. Tests feed it lines with secrets in each position and search the output.

### Import (track)

As snapjobs does, with the same promise: the host's config, cron lines and timers keep running it. A `jobs` row with `plan_id` NULL,
`method` `backup`, `spec['imported']` true, the tool and the place it found, and id `x-bk-<uuid5>` (`snapjobs.job_key`'s pattern). Its
runs come from what it leaves: a newer snapshot in the repository is a good run, read by the probe when it can open the repository
with the host's own setup (borgmatic's passcommand, resticprofile's password file, the environment file a unit names), and never
otherwise.

Actions on an imported job: run (the tool's own command, through the host's own config: `borgmatic create`, `resticprofile backup`, the
unit), dry run, pause and resume (the cron line becomes `#sf-paused …`, the unit is disabled, as `snapjobs._schedule_lines` does),
log, snapshots, and browse and restore where the host's own setup opens the repository. Editing in place is retention only (borgmatic's
`keep_*`, resticprofile's `keep-*`, a Kopia policy), with the backup and the put-back of `snapjobs.retention` (`snapjobs.py:517-551`).
Open question 11.

As built in BK-12 (`backadopt.py`): the import takes `{host, key}`, the key BACKFIND gives each backup, since a config path names neither one
resticprofile profile of several nor a restic run from a cron line; `tool` may come too and must match. "Opens with the host's own setup"
means borgmatic, resticprofile, or a Kopia connection file with `.kopia-password` beside it; a backup run by hand from a cron line or a
unit keeps its password where the scan only saw it hidden, so it is never opened: run (its unit only), pause, resume and log. The probe
that reads runs is a signed read-only run after a scan, at most hourly per host, listing the snapshots of each such job; listing them
from the Jobs page counts too. A cron line is paused by redacting each line of its file again on the host, with BACKFIND's `REDACT`
carried whole, and changing the line whose redaction matches, since the line itself may hold a password. Retention changes one line per
count the config already sets; a count set more than once in a file (several profiles) is refused rather than guessed. Kopia's
retention is its global policy, the old one saved beside the connection file first. Browse and restore paths are from the snapshot's
root (`/` for restic and Borg); a Kopia restore needs the snapshot's folder, which listing its snapshots records. What a validator says
of a config is not shown, since a schema error can quote a passphrase. None of these tool commands is lab-tested.

### Take over

"Take over" turns an imported job into a backup step in a new Moves plan, "taken over from HOST", filled from what was found. The
person names the vault secret for the repository key, which they add with `vault secret-add`: StorageForge never reads a secret off a
host. Open question 10 offers keeping the host's existing password file instead.

On apply, before the new job's timer is enabled, the host script, for that one old job:

- copies the config file to `CONFIG.sf-takeover-<date>` (borgmatic, resticprofile, a Kopia connection file left alone);
- comments out its cron line as `#sf-taken-over <line>`, or disables its timer (`systemctl disable --now`; the unit file stays);
- records what it did in the new job's `spec_json` (`took_over`), so it can be given back.

Nothing is deleted. The repository is the same one, so its snapshots stay and the new job's retention looks only at the new job's own
snapshots (tags and prefixes differ), until the person chooses otherwise. **Give back** on the Jobs page uncomments the line or enables
the timer again; removing the new job from its plan does not (open question 12).

As built in BK-13 (`backtakeover.py`): take over makes one backup step per folder the backup names (or the folders the person gives, since a
Kopia connection and a cron line name none), each carrying `takeover` (the imported job's id) and, for the host's own password file, `key_file`
(a path; `key_secret` is then empty, the key mode is `file`, and append-only is refused, since the retention job on the repository host would
need the key). Both options are kept only when set, so every other step keeps its plan hash. The imported row keeps what was taken over and
into which plan (`taken_over`, with the record of its config and the cron lines, scripts and units the scan saw, redacted), and the deploy
acts on that record, not on anything a plan names, so a plan can only take over a backup someone took over into it, and a copy of the plan
cannot. The take-over runs once per host script, after every job that takes it over and before the timers, only when nothing before it in the
script went wrong (`PROBLEMS`) and not while those jobs are paused; it is idempotent (one config backup, a line already commented is left).
Give back is recorded on the imported row and on every job that took it over, so later applies leave the old backup alone; it is offered on the
imported row too, since a job removed from its plan is no longer listed. The host's own password file is checked on the host (a regular file of
root's, mode without group or other bits) with `stat`, never read, and a `.repokey` an earlier deploy of the job left is removed. The cron lines
are found with BACKFIND's `REDACT` carried whole, under the name `TO_RED`, since `R` is the colour of the deploy script's helpers.

## Tie-ins

- **Protection.** `_facts_from_jobs` (`protection.py:33-58`) handles `backup`: the backup cell of the row holding the source, target
  `restic backup01:/srv/backup/photos` or `restic s3:bucket/prefix`, last good run, `enc` `repokey`. Off site: the host kind when the
  repository host is in `hosts.offsite` (`protection.py:20-26`), the backend kind when the step's `offsite` says so, the local kind
  never. A local folder repository is a backup on the same host, not an off-host copy. `_facts_detected` skips a repository a backup job
  owns, as it skips tracked rsnapshot roots (`protection.py:110-118`), and detects Kopia.
- **Alerts.** `SCHEDULED` gains `backup`, so a backup job turns stale like a mirror. `job-failed` and `job-stale` follow. A check that
  fails is a run of kind `verify`, so the existing `verify` alert covers it (`alerts.py:565-567`). A `run` job that could not start
  because the controller was down shows as stale, with "key released at each run: StorageForge was down" in the message.
- **Restore tests.** `restore-test` gets a field `job` (added, so old plans keep their hash). With it, tool, repository, key and
  credentials come from that backup job, and the test runs on its runner with the job's own files: no second copy of the key. Kopia joins
  `TOOLS`. The Jobs page offers "Add a restore test", which stages it as the Toolbox action does (`tbadapters_c.py:112-127`).
- **Toolbox.** Kopia's adapter becomes a `BackupTool`, and its catalog entry gains `holds-credentials`. `BackupTool.status` lists the
  host's backup jobs of that tool with their state beside the restore tests.
- **Jobs page.** Backup jobs show tool, repository, key mode (with the warning for `run`), retention, last run, snapshots, browse,
  restore, check now, and for an imported job import, take over and give back.
- **Clones.** A test copy already turns StorageForge jobs off (`docs/host-migration.md:164`). A migration copy takes the job, its key
  file and its repository with it; the docs say a restic job keeps its `--host` name, so the new machine continues the same snapshots.
- **The downloadable Moves script** reports a backup step and does not run or install it: "backup steps need their repository key from
  the vault: deploy the plan from StorageForge" (open question 14).

- As built in BK-14: a backend job's spec carries the step's off-site tick (`offsite`), and `jobs.backup_repository` says where any backup
  job keeps its repository for Protection; a job deployed before BK-14 into a storage service counts as off site, the tick's default. An
  imported backup fills the backup cell of its folders too, never as off site and with `enc` unknown, and the retention job of an
  append-only repository fills none. The restore test's `job` is an added field, so a test saved before keeps its plan hash and its
  script line; its repository and key are then empty, and the host's `storageforge-job restore-latest JOB SCRATCH` restores the newest
  snapshot of the job's folder, whole, into the test's scratch folder (outside the folder, never over anything, cleaned as a restore is),
  since `restore` puts a copy only inside the job's folder. The test therefore needs the job deployed on its host, and says so when it is
  not. Refused: a job whose key is released at each run, an imported backup and a retention job. A Kopia restore test without a job takes
  a folder repository, connected with a config file inside the scratch folder; it finds the newest snapshot root made of the folder on
  that host. The Toolbox panels list the jobs as tiles, and keep them as `jobs` beside the tiles. The CLI's `jobs import` takes the key
  `jobs found` shows, as the route does since BK-12, not a tool and a config. The Jobs page's **Add a restore test** button is not built
  (it would need its browser test, which this step's builder could not run): the route and the CLI are there for it.

## Checks summary

| Where | What |
| :-- | :-- |
| Step check (controller, from the index) | Tool and version, the Toolbox offer, target kind allowed, repository host ready, folders, vault names and policies, retention as deleting, append-only, `run` mode warnings |
| Jobs deploy report (on the hosts) | Tool present, repository state (absent, opens, does not open), retention lines for deployed jobs, Kopia policy differences, key files present |
| `job-test` after apply | The repository opens with the delivered key, through the job key for the host kind |
| Job dry run | What the backup would read, what retention would delete |
| Each run | Window, mount, lock, pre, snapshot, backup, retention, report |

## Permissions

- Making or editing a backup step: `plans.edit`, as any Moves step (`permissions.py:201`).
- Deploying a plan: `deploy.apply`, and `hosts.command` when it has pre or post commands, as today.
- **Deploying a plan whose backup step has retention, or changing a deployed job's retention, needs `deploy.destructive`.** Retention
  deletes snapshots, as a lower rsnapshot count does, which already needs it (`permissions.py:224`). `need_for_deploy` gets a
  `destructive` predicate per deployable (`server.py:2377-2389`). Open question 6.
- Snapshots, browse, dry run, log: `deploy.report`. Restore: `deploy.destructive`. Run, check, pause, resume: `deploy.apply`.
- Import and give back: `deploy.apply`. Take over: `deploy.apply` and `plans.edit`, since it writes a plan.
- The key mode `run`, and a `run` job's scheduled starts, act as the person who last deployed it: `deploy_runs.actor` is
  `schedule:<that person>`, and if that account is removed or loses `deploy.apply`, the job stops with an alert rather than run as
  nobody.
- Every route that runs on a host keeps `password_confirmed` (Concepts rule 13).

## API, CLI and UI

### API

Existing routes take backup jobs: `GET /api/jobs`, `GET /api/deploy/jobs/<id>`, `POST /api/deploy/jobs/<id>/<verb>` (verbs add
`check`, which starts the verify service), `/browse`, `/restore`, `/forget`, `/retention`. New:

| Route | What | Permission |
| :-- | :-- | :-- |
| `GET /api/deploy/backupjobs` | Backups found on hosts, imported or not, redacted | `deploy.view` |
| `POST /api/deploy/backupjobs/probe` | `{host}`: look again as root, signed, read-only | `deploy.report` |
| `POST /api/deploy/backupjobs/import` | `{host, tool, config}`: track it | `deploy.apply` |
| `POST /api/deploy/backupjobs/take-over` | `{job, key_secret, …}`: make the plan step; returns the plan id | `deploy.apply`, `plans.edit` |
| `POST /api/deploy/jobs/<id>/give-back` | Uncomment, re-enable | `deploy.apply` |
| `POST /api/deploy/jobs/<id>/restore-test` | Stage a restore test of this job | `plans.edit` |

The route tables (`tests/test_route_rules.py`, `tests/test_roles.py`) and the route index in `server.py`'s docstring
(`server.py:114-124`) get the new routes. Take over and give back are audited with the job id, never a value.

### CLI

`storageforge-index backup` is taken: it is the database backup (`cli.py:2252`). The new group is `jobs`:

```
storageforge-index jobs list [--host H] [--format table|json]
storageforge-index jobs snapshots JOB
storageforge-index jobs found [--host H]                 (redacted)
storageforge-index jobs import HOST TOOL CONFIG
storageforge-index jobs take-over JOB --key-secret NAME
storageforge-index jobs give-back JOB
```

Backup steps are made like other Moves steps (`moves import FILE`, `cli.py:2194-2205`). The CLI goes through the same functions and
audits as the web does.

### The Moves page

`METHOD_HELP` (`static/moves.js:7`) gets `backup`. The step form shows tool, then the repository kind as three cards (This host · Another
StorageForge host · A storage service), each card greyed with its reason where the tool cannot do it ("Borg reaches a folder or another
host over SSH only"). Then the backend's plain fields, the credential pairs as "Variable ▾ / vault secret ▾", the repository key as a
vault secret select with *Make one* (the Secrets page's generator), the key mode as two radios with the warning above in full under
the second, retention as six number boxes with a live sentence ("keeps the last 7 daily, 4 weekly, 12 monthly: older ones are
deleted"), check, and the shared schedule, window, bandwidth and hooks. The check's `fix` items show as buttons.

### The Jobs page

In the Deploy tab (`static/deployview.js`): the job panel's Snapshots, Browse and Restore work for backup jobs as for rsnapshot
(`deployview.js:520-555`). The row shows the key mode, and a `run` job carries a badge "runs only while StorageForge is up". The found
list gets a Backups section beside rsnapshot and snapper, with Import, Take over and Give back.

## Migration

None. The `jobs` table holds the new method in `method` and its settings in `spec_json`; adoption probes go in settings and the scan's
`inventory_json`, as snapjobs' do. If the builder finds a table is needed after all (for `run` jobs' next times, say), it is a new table
with the next free number (078 is the newest, `078_cloudinit_templates.sql`) in both `migrations/sqlite` and `migrations/postgres`.

Plans saved before 0.6.11 normalise to the same steps, keep their `plan_hash`, and give the same host scripts apart from the generated
date line and the bigger `storageforge-job`, whose old verbs behave as before. The first commit's tests assert both.

## Tests and the lab

Nothing runs on the owner's workstation while this is designed. When it is built: each item passes its own tests and the light block
(rule 6), at most `-j 6`, one run at a time.

### Unit tests

- **BK-01:** a restore test's secret delivery is recorded as `plan-repokey`; `rotate_plan` lists it with `sends: false` and the reason;
  `rotate` sends nothing to that host. Written first, they fail on HEAD.
- **BK-03:** the adapter: each tool's words for each verb and kind; Borg with a backend refused; every word shlex-safe; property tests
  (hypothesis) over paths, excludes and backend addresses with quotes, `$( )`, backticks, line breaks, NUL and leading dashes: the
  script passes `bash -n` and shellcheck, and no value is outside a quoted word.
- **BK-04:** old plans: same `plan_hash`, same host script text apart from the date and `storageforge-job`. `normalize` of a backup step
  for each kind. Each check line above, including the `fix` offer and the retention warning.
- **BK-05 to BK-07:** `storageforge-job` with fake `restic`, `borg`, `kopia`, `rclone` and `ssh` on `PATH` (the jobs tests' harness,
  `STORAGEFORGE_JOB_ETC` and `STORAGEFORGE_JOB_VAR`, `jobscript.py:34-35`): init only when absent, never over a repository the key does not
  open; the backup, retention and check words; the dry run lists deletions and changes nothing; the run line; the env file read line by
  line, a name off the allowed list ignored; the repository host's `serve` starts exactly the conf's server whatever the command, refuses
  a `REPO_ROOT` with `..`, and never sources the conf; stale files removed with the job, the repository never.
- **Secrets, everywhere:** a test key and test credentials never appear in the plan, `spec_json`, the script, `deploy_runs` output, run
  lines, the audit log, the inventory or the probe output (the secret store tests' search). Mode `file` writes 0600 files; mode `run`
  writes none, and its pipe and `/run` files are gone after a run that failed.
- **BK-09:** the tick starts a due `run` job once, not twice; a missed time runs once on return; a cron schedule's next time; a locked
  vault fails the run with the reason; a sensitive secret is a crit in the check.
- **BK-10:** browse and restore for each tool against recorded tool output: the id regexes, 2000 entries, Borg's subtree cut to
  children, the restore's clean-up of setuid and device nodes.
- **BK-11 to BK-13:** BACKFIND's redaction: a cron line with `RESTIC_PASSWORD=x`, `--password x`, `BORG_PASSPHRASE='x'`, a borgmatic
  `encryption_passphrase`, a Kopia config with keys; none of the values in the output. Import, the actions, retention in place with
  put-back on refusal, take over's backup and comment, give back, nothing deleted.
- **BK-14:** Protection's cells for each kind and the off-site rule; the stale and verify alerts; restore-test with `job`; Kopia as
  `BackupTool`.
- Routes: the table entries, permissions including `deploy.destructive` for retention, audit rows without values. On SQLite, and on
  PostgreSQL where `STORAGEFORGE_TEST_PG` is set.

### The lab (BK-15)

Run with 0.7.0's lab run (rule 7), as a systemd user unit, with `SFLAB_DIR=sflab-run`, and no lab script edited mid-run. 0.6.11 ships
as *built and unit-tested*.

- For each tool, on `sf-bookworm` (Debian 12, whose packaged restic is expected to be 0.14 and Borg 1.2) and `sf-rocky` (EPEL): a local repository, a host kind repository
  on `sf-ubuntu`, and for restic and Kopia an S3 backend served by StorageForge's own S3 share (`share_s3.py`, rclone serve s3) on
  another lab host. Back up, change files, back up, retention with a dry run first, check, browse, restore beside the original.
- The forced command: from the source with the job key, try a shell, `rclone serve` on another folder, `borg serve` on another path,
  `sftp` to `/etc`. Each is refused or confined.
- Append-only: the source cannot delete; the retain job on the repository host can.
- Mode `file` with the controller stopped: the timer runs, the line waits in `runs.jsonl`, a scan picks it up after.
- Mode `run`: a backup runs from the controller; with the controller stopped none runs and the job turns stale; on return one run.
- Adoption on a host set up by hand with a borgmatic config and timer, a resticprofile profile, a restic cron line with an inline
  password, and Kopia on cron: found, redacted, imported, taken over (config backed up, line commented, timer off), given back.
- The tool facts this spec marks for the lab: `rclone.program` through a forced command, `BORG_PASSPHRASE_FD`, Kopia's
  `--no-persist-credentials`, which Kopia flags read the environment, `kopia snapshot expire` without `--delete` only listing, Kopia
  applying retention after a snapshot, `kopia.repository.f`, restic `ls` listing one level, restic 0.17's REST variables.

PostgreSQL light and medium run on the local container before the tag.

## Commit order

Each line is one commit that passes its own tests and the light block, with its own changelog line, so the tree is releasable after
each. Nothing a user can reach does anything new before BK-05.

1. **BK-01, Fix** (rule 3, its own commit, its test written first). A restore test's repository key is recorded as `plan-repokey`, and
   `vault secret-rotate` sends nothing for it, with the reason. Today it reports success while the restore test's timer keeps the old
   key and the repository accepts only the old password. Changelog: "Rotating a vault secret no longer sends a new value to a restore
   test's repository key, which only its tool can change". Tell the owner: a security-relevant drift.
2. **BK-02, Fix, only if the owner agrees** (open question 16). `vault secret-add --lines` accepts up to 32 lines and 4096 bytes, for
   rclone config secrets, so the documented Drive setup works; or the docs change to one secret per line. Its own test first.
3. **BK-03, Feature.** `backuptools.py`: the adapter per tool (words, version floors, target matrix, credential names, retention and
   check mapping, snapshot id regexes, output parsers), and the Bash adapter functions for `storageforge-job`. Pure, nothing calls it.
4. **BK-04, Feature.** The `backup` method in `moves.normalize`, the step check with the Toolbox `fix` offer and the retention
   warning, and the Moves page form. A plan with a backup step can be saved and checked; the jobs deploy refuses it with "backup jobs
   come with BK-05".
5. **BK-05, Feature. Major checkpoint, before merge: the repository key.** The local kind end to end: `jobs.specs`, conf, units, the
   deploy with secrets on stdin into root-only files (mode `file`), init, run, retention, check, dry run, `job-test`, stale files, the
   `deploy.destructive` gate for retention, `SCHEDULED` and the alerts. Bash follows by construction.
6. **BK-06, Feature.** The backend kind: restic's backends and Kopia's, the allowed credential names, the env file, the GCS and rclone
   files, Borg refused.
7. **BK-07, Feature.** Credential rotation's `reload-secrets` phase for hosts a job holds a credential on.
8. **BK-08, Feature. Major checkpoint, before merge.** The host kind: the repository serve conf read line by line, the three forced
   servers, rclone and Borg on the repository host, the job key, routes and pinned host key; then append-only with the retain job, if
   the owner keeps it (open question 4).
9. **BK-09, Feature. Major checkpoint, before merge.** Key mode `run`: no host timer, the controller's tick, the key on stdin into a
   pipe, the schedule rules, the warnings in the check, the UI and the docs.
10. **BK-10, Feature.** Snapshots, browse and restore from the Jobs page for each tool; `check` as an action.
11. **BK-11, Feature.** BACKFIND with its redaction, in scans and the root probe; Kopia repository detection.
12. **BK-12, Feature.** Import (track) and the imported job's actions, retention in place.
13. **BK-13, Feature.** Take over and give back.
14. **BK-14, Feature.** Protection, the restore test's `job` field and Kopia restore tests, Kopia's `BackupTool`, the Toolbox panel's
    job list, the CLI group `jobs`, the route tables.
15. **BK-15** with 0.7.0's lab run. Its results are a major checkpoint.
16. **BK-16.** `docs/backup-jobs.md`, Concepts rule 12's note on repository keys, the Moves, Jobs, Toolbox, restore test and network
    filesystem pages, and the changelog with every *not lab-tested* label.

Then the version, the changelog heading and the tag (rule 8). Tell the owner it is ready to sign.

## Risks

1. **The source host deletes its own backups.** With a full-access job key, a host that is taken over can forget and prune every
   snapshot of its own. Append-only (BK-08) and a backend's object lock are the answers; the check says so.
2. **A key on disk.** Mode `file` keeps the repository key in a root-only file, against rule 12. Root on that host can read it; root on
   that host can read the data anyway. The owner chose it.
3. **Mode `run` stops backups silently from the host's side.** Nothing on the host knows a backup was due. The stale alert, the badge,
   the check and the docs carry it.
4. **Unattended releases.** Mode `run` releases a key without a person. A secret marked sensitive cannot be released that way (crit),
   and an hourly job meets the enclave's rate limit sooner: the check warns for schedules more often than every 6 hours (the lab measures
   the limit).
5. **Initialising over a repository.** The look-first rule and the "does not open" conflict prevent it; the tests cover a wrong key.
6. **Secrets in found configs.** Hand-made backups put passwords in cron lines. BACKFIND redacts on the host, before anything is
   printed, and its tests search for every value.
7. **Retention across shared repositories.** A wrong tag, prefix or path would let one job forget another's snapshots. The per-job
   filters are in the adapter's tests, and the dry run shows every deletion.
8. **The Kopia password in an environment.** Kopia has no password file option. `/proc/PID/environ` is readable by root only.
9. **Borg's subtree listing.** Browsing a large archive reads its whole subtree. Bounded at 2000 entries shown; the lab measures time.
10. **Tool versions differ by distribution.** Debian 12's restic 0.14 lacks newer flags. The version table and the check.
11. **The forced command's subsystem.** Kopia asks for the `sftp` subsystem; ignoring `SSH_ORIGINAL_COMMAND` removes the dependence.
12. **A bigger `storageforge-job`** reaches every host on its next deploy. Its old verbs keep their tests.
13. **Rotation confusion.** People expect "rotate" to change a repository password. The refusal's reason says how.
14. **Losing the vault loses the backups**, for every job, more so in mode `run`. The docs' offline copy note.

## The owner's answers (2026-11-27)

Binding, as given:

1. **Tools: restic, Borg and Kopia, all three.** One job model with a per-tool adapter (init, backup, forget and prune with keep-*
   retention, check, snapshot listing, restore, browse), not three separate features.
2. **Repository targets, all three kinds:** a folder on the same host; another StorageForge host over SFTP (Borg: `borg serve` over
   SSH), through a job key whose forced command allows only that tool's server inside the repository folder; any tool backend (S3,
   B2, rest-server, rclone and so on) with credentials named from the vault.
3. **Version:** its own, 0.6.11, after cloud-init's 0.6.10 and before 0.7.0. The feature freeze is at 0.8.0.
4. **The repository key on the host is set per job:** (a) by default a root-only file delivered from the vault, as the restore tests
   do, so scheduled runs work with the controller gone; (b) released at each run, never stored on the host: the controller runs the job
   and passes the key on the runner's stdin, so scheduled runs need the controller and stop when it is down, and the UI and docs say so.

Where this spec found that a part of answer 2 cannot be done as asked, it says so in *Tools and targets* and asks below (questions 2
and 3).

**The owner's answers to the questions below (2026-11-27):**

5. **Question 2, a repository on another host:** rclone over SSH, as designed. The repository host runs `rclone serve restic --stdio`
   (Kopia: `rclone serve sftp --stdio`) under the job key's forced command, kept to the repository folder, and Borg uses
   `borg serve --restrict-to-path`. The deploy installs rclone there, and `sshd_config` is not edited.
6. **Question 4, append-only:** included, off by default, built last within BK-08 so it can be dropped without touching the rest.
7. **Question 10, the key of a taken-over job:** the vault by default, or the host's existing root-only password file named by path,
   left in place and never read by the controller.
8. **Question 16, multi-line secrets:** allowed (BK-02), `vault secret-add --lines`, up to 32 lines and 4096 bytes, with delivery
   unchanged.

The other questions take their recommended answers unless the owner says otherwise before the item they touch is built.

## Questions for the owner

Each with the spec's recommended answer.

1. **One method or three?** A Moves method `backup` with a `tool` option, or `restic`, `borg` and `kopia` as three methods.
   *Recommended: one method, `backup`.* One check, one form, one row type; the tool is an option like `transport` is.
2. **The host kind is not SFTP for restic.** SFTP cannot be confined to a folder by a forced command without editing `sshd_config`.
   The spec serves restic with `rclone serve restic --stdio` (append-only possible) and Kopia with `rclone serve sftp --stdio`, which
   needs rclone on the repository host. *Recommended: yes, as designed.* The alternative, a `ChrootDirectory` block in `sshd_config`
   per repository, edits the SSH server of the repository host.
3. **Borg cannot reach a backend.** Borg 1.x has no S3, B2 or REST backend. *Recommended: refuse it in 0.6.11 with the reason, and put
   Borg 2 on the post-1.0 list.*
4. **Append-only repositories (BK-08's second half).** It protects backups from a source host that is taken over, at the cost of a
   second copy of the repository key on the repository host, where retention then runs. Kopia cannot do it here. *Recommended: include
   it, off by default, as the last part of BK-08, so it can be dropped without touching the rest.*
5. **Who installs the tool?** *Recommended: the check offers the Toolbox install for all three, and the deploy never installs a backup
   tool itself* (unlike rsnapshot, `scriptkit.py:507`), because versions matter and the Toolbox records what it installed. rclone on a
   repository host is installed by the deploy, as the share drivers do.
6. **Retention needs `deploy.destructive` to deploy.** *Recommended: yes*, as changing an imported job's retention already does
   (`permissions.py:224`). A backup step with all `keep` at 0 needs only `deploy.apply`.
7. **Changing a repository's password.** *Recommended: refuse rotation of repository keys in 0.6.11, with the tool command in the
   reason, and put a "Change repository key" action on the post-1.0 list.* It needs both keys at once on the host and a two-phase change
   per tool.
8. **Schedules of `run` jobs.** *Recommended: hourly, daily, weekly, monthly or a five-field cron expression, which the controller can
   evaluate; no free `OnCalendar`.*
9. **Missed `run` jobs.** *Recommended: one catch-up run when the controller is back, not one per missed time.*
10. **Taking over and the key.** StorageForge never reads a secret off a host, so taking over needs the person to put the key in the
    vault. An alternative for taken-over jobs only: keep using the host's existing root-only password file in place, named by path,
    never read by the controller. *Recommended: offer both; the vault is the default.* The file in place outlives the controller as well
    as mode `file` does.
11. **Editing an imported job in place.** *Recommended: retention only, with backup and put-back; everything else by taking it over.*
    borgmatic and resticprofile files are the person's, and rewriting them beyond one field risks their comments and layout.
12. **Giving back.** *Recommended: removing a taken-over job from its plan does not re-enable the old one (it may be stale); "Give back"
    on the Jobs page does, on purpose.*
13. **Several steps, one repository.** *Recommended: allowed for all three, with retention filtered per job, and a warn for Borg.*
14. **The downloadable Moves script.** *Recommended: it reports backup steps and does not run them: the key needs the vault.* Running
    them with keys from `vault send-secret` goes on the post-1.0 list.
15. **Off site for backends.** *Recommended: a per-step "counts as off site" tick, on by default for the backend kind.* A MinIO on the
    same LAN is a backend that is not off site.
16. **Multi-line vault secrets (found on the way).** The rclone docs tell people to store three config lines in one secret, and `vault
    secret-add` refuses a line break (`docs/network-filesystems.md:44-52`, `cli.py:1464`). *Recommended: BK-02, `vault secret-add
    --lines` for up to 32 lines and 4096 bytes, delivery unchanged (the payload is already base64).* Otherwise the docs change and an
    rclone remote with two secret options cannot be made.
17. **Version floors.** *Recommended: restic 0.14 or newer (0.17 for REST with credentials), Borg 1.2 to 1.4, Kopia as the Toolbox
    pins.*
18. **Kopia's password in its environment.** Kopia reads `KOPIA_PASSWORD` and has no password file option. *Recommended: accept it, in
    the `kopia` process's environment only.*
19. **Who acts for a `run` job's scheduled starts?** *Recommended: the person who last deployed it, recorded as `schedule:<name>`, and
    the job stops with an alert when that person can no longer deploy.*
20. **The tag.** *Recommended: tag 0.6.11 after BK-16, without an early partial tag; if the owner drops BK-08's append-only, BK-12
    or BK-13, the tag follows without them and they go on the post-1.0 list.*

## Post-1.0 list

New features this spec leaves out. The freeze is at 0.8.0, so none of these lands before 1.0 unless the owner moves it into 0.6.11.

- Borg 2 and its stores.
- "Change repository key" from StorageForge.
- Copying or moving a repository (`restic copy`, `borg transfer`, `kopia repository sync-to`).
- Running backup steps from the downloadable Moves script with keys from `vault send-secret`.
- A repository server of StorageForge's own (rest-server, Kopia repository server) on a lab-proven host.
- Adopting autorestic, Duplicati, Duplicacy and other tools `OUTWARD` lists (`steps_services.py:37-38`).
- Mounting a snapshot (`restic mount`, `borg mount`, `kopia mount`) for browsing large archives.

## Left to the builder

- The adapter module's layout, and whether the Bash adapters are one heredoc per tool or one shared function table.
- The Moves form's styling within `tokens.css` and `components.css`, and the cards' wording within the reasons given here.
- The exact JSON fields each tool's parser reads, from recorded output of the lab's versions.
- How `storageforge-job` keeps only Borg's direct children in a listing.
- Whether `run` jobs keep their next time in memory, in `job_state`, or in a new table (see *Migration*).
- Splitting `jobscript.py` if the backup verbs grow it past the size of the other modules, so long as the host still gets one static
  `storageforge-job`.
