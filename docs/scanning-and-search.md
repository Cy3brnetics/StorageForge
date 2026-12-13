# Scanning and search

## What a scan does

A scan connects once, with one multiplexed SSH session (`ControlMaster`), and runs only read-only commands. Every command goes through `sh -c`, so fish or csh login shells don't matter.

```text
 target host (no agent)                          StorageForge
 ──────────────────────                          ────────────
 ssh ControlMaster (one TCP session, multiplexed)
   ├─ inventory: hostname, machine-id, os-release, lsblk -J, findmnt -J, df, zpool status, /sys/fs/btrfs,
   │             package manager, installed NFS, SMB, rsync and rsnapshot programs
   ├─ find /       -xdev -prune(other mounts, excludes) -printf NUL-records ─► reader 1 ─┐ 20k-row batches
   ├─ find /home   …                                                         ─► reader 2 ─┤ bounded queues
   └─ find /mnt/x  …                                                         ─► reader N ─┘ (back-pressure)
                                                                                            │ routed by mount
                                                      writer pool ◄─────────────────────────┘
                                                      SQLite: 1 writer · PostgreSQL: up to 8
                                                        stage → diff against the index → apply + FTS + change log
                                                        → commit (one transaction per mount)
   ├─ optional: sha256sum of size-collision candidates (--checksum)
   ├─ git: one call reading every repository found
   ├─ docker/podman: containers, volumes, compose files
   └─ deployed files: checksums, StorageForge fstab lines and job timers (for drift)
```

After the walk, the host's graph is rebuilt from the index plus its saved design.

### Which mounts are walked

| Mount | Default |
| :--- | :--- |
| Local filesystems | walked, one `find` per mount, up to `--parallel` (4) at a time |
| `proc`, `sysfs`, `devtmpfs`, `cgroup*`, `overlay`, `squashfs`, `autofs` and similar | skipped; `/proc`, `/sys`, `/dev` and `/run` are pruned by path too |
| `tmpfs` | skipped unless `--include-tmpfs` |
| NFS, SMB, rclone, sshfs | skipped unless `--include-network` (index them on their own host); automount points are never triggered |
| Bind mounts | a mount sharing a `maj:min` whose root nests inside a planned mount is recorded as `bind-alias` and not walked twice |
| Anything else | `--include-fstype overlay` (or `STORAGEFORGE_INCLUDE_FSTYPES` for the server) walks a normally skipped type |

When the topology lists a host's disks, ZFS volumes (`zd*`, such as a Proxmox VE node's VM disks), Ceph RBD images (`rbd*`), loop, RAM and similar virtual devices are not counted as disks: a ZFS volume is already inside its pool.

On btrfs a walk also enters subvolumes nested inside the mount, which `-xdev` alone would lose. It skips read-only ones (snapshots), ones with their own mount (those get their own walk) and Docker, Podman and Timeshift's subvolume trees. A writable snapshot elsewhere can't be told apart and is indexed: exclude it by path.

`.git` contents, `node_modules`, `.Trash*`, `__pycache__`, `.snapshots` and `.zfs` are pruned by name. Add your own with `--exclude-name` and `--exclude-path`, or drop the defaults with `--no-default-excludes`.

### Guardrails

| Risk | How it is handled |
| :--- | :--- |
| Symlink loops | `find -P` never follows symlinks; loops are recorded as links and flagged in reports (ELOOP) |
| Partial or failed walks | SSH exit 255, a truncated record stream, or `find` exiting 1 with no output aborts that mount's diff, so nothing is deleted |
| Mass deletion | If more than `--max-delete-ratio` (default 50%) of a mount's 1,000+ entries vanish, the diff is refused and the index is left as it was |
| Subtree scans | `--path /srv/data` diffs only that subtree; deletions are scoped to it |
| Load on the target | `find` and `sha256sum` run under `nice -n 10` and `ionice -c3` when available (`--no-nice` turns it off) |
| A host claiming another's name | A host is pinned to the SSH host keys verified at its address. A different machine reporting an indexed name is refused and audited; the real host's data is untouched. After reinstalling a host: `storageforge-index hosts rekey <name>`, then scan it |
| One address down | A scan at another address that proves the same pinned keys adds it as one of the host's [paths](security.md#host-paths). When the first path cannot be connected to, the next is tried, and the scan's log says so. A host key or login refusal is never retried elsewhere |

### Incremental sync

Rows are keyed by `(dir_id, filename)`; a `dir_id` is one folder on one mount. After a walk is staged, three set operations run in one transaction:

1. **Deleted:** indexed rows in scope that the walk didn't see. They are logged to `file_changes`, removed from FTS and deleted.
2. **Modified:** same key, different size, mtime, mode, owner, symlink target or type. The checksum is cleared when content may have changed.
3. **Added:** new keys, with `first_seen_scan_id` set.

Added entries are logged only after a mount's first scan, so a first index doesn't write a million-row change log. A later scan adding more than 50,000 entries to one mount counts them without listing them. Directory mtime changes update the row without being logged. Empty folders are removed from `directories`.

`storageforge-index changes --host H` lists what the last scan added, modified and deleted.

### Checksums and duplicates

`scan --checksum` hashes only files whose size collides with another file (at least `--checksum-min-size`, 1 MiB). `dupes` then lists identical files. The **Cleanup** panel and `folders` find likely duplicate *folders* from the index alone, by matching file names, sizes and subfolder layout; renamed copies still match.

#### Copies on the same host, and copies on another host

They are two classes, everywhere duplicates are listed or counted (the web UI, the API, `dupes`, `folders` and the report):

| Where the copies are | What it is | Counted as reclaimable | Offered for the trash |
| :--- | :--- | :--- | :--- |
| Two or more on one host | a duplicate on that host | yes: every copy but one on that host | yes, as before |
| One on each of several hosts | *a copy on another host: a possible backup* | no | no: the duplicates views give it no **Trash** button and say why |

A set with two copies on one host and a third on another is both: the second copy on the first host counts as reclaimable, and the copy on the other host does not. The figure "also on another host" says how much is held that way, apart from what could be freed. In the API a group has `scope` (`same host` or `across hosts`), `hosts`, `reclaimable` (within hosts only) and `elsewhere` (the bytes held on other hosts).

A copy on another host can still be put in the trash on purpose, from the folder's own menu or the picked-cards bar. The [plan check](plans-and-scripts.md#what-the-trash-tasks-of-a-plan-leave-behind) then warns that the copy on the other host would be the only one left.

#### Keeping a pair in sync

A folder and its copy on another host can be kept the same from then on. **Keep these two in sync…** is on each pair under **Cleanup → Duplicates → Copies on other hosts**, and on a whole-folder copy across hosts in the file map. It asks three things:

- which side is the **source**. The side whose newest file changed last is offered;
- how often it runs: every hour, day or week;
- whether to also delete at the destination what is gone from the source. This is off unless you tick it.

It then saves a [Moves plan](plans-and-scripts.md#data-moves) with one `mirror` step and opens it in **Moves**. This is the same sync engine as any mirror step: a job on the destination host that pulls from the source on a timer. Nothing is copied until you check that plan and deploy it there, with your password. The sync is one way: a file that differs at the destination is replaced by the one from the source, and nothing else there is removed.

Once the plan is deployed:

- the pair is listed under **Kept in sync**, with the state of its job (in sync at its last run, waiting for its first run, the last run failed, behind, paused) and when it last ran;
- it is no longer listed as a duplicate, in the Cleanup panel, the file map, `/api/folders/duplicates` or `folders`. The same holds for a folder inside a synced one, for the identical files inside it, and for a mirror between two disks of one host. A file the sync left at the destination after it was removed at the source is still a duplicate of whatever else holds it;
- it fills the sync and backup cells of the [protection matrix](planner.md) for the dataset holding the source, as every deployed mirror job does;
- a run that fails is a critical notification, and a sync with no good run for two periods is a warning (`job-failed`, `job-stale`).

The [plan check](plans-and-scripts.md#what-the-trash-tasks-of-a-plan-leave-behind) still counts the destination as a copy, so trashing the source of a sync warns that the copy on the other host would be the only one left. Any deployed mirror job makes its two folders a kept pair, also one whose plan was written by hand in Moves.

#### Suggestions

**Cleanup → Duplicates → Copies on other hosts** lists the folders that have a copy on another host and that nothing keeps in sync, largest first. Each has two answers:

- **Keep these two in sync…**, as above. Until its plan is deployed the pair stays in the list, marked as prepared, with **Open the plan**;
- **Not a backup of each other**. The set is moved to a list of that name below and is not suggested again. **Suggest again** there takes it back. The folders stay listed as copies on other hosts in the duplicates views. It is the set as it is that is set aside: when a third copy turns up, it is a new set and a new question.

While any is left to answer there is one notification for information, `copies-not-synced`, with how many and the largest. It is low priority: it can be snoozed, or muted by kind, like any notification that is not critical, and it goes by itself when every pair is kept in sync or set aside. The list is made from the comparison of folders across the whole fleet at its defaults (3 files and 1 MiB), which the server makes again after each scan.

## ClamAV

Scans install nothing on a host. ClamAV is the exception, and only on hosts you deploy it to from the **Malware** tab: **Dry run** shows what it would do, **Deploy** installs it.

| What | How |
| :--- | :--- |
| Installed | The `clamav` package and its signature updater, the `storageforge-clamav` account, `sf-clamav.timer` |
| What it scans | The host's indexed mounts, or the folders you give, daily, weekly or monthly. It does not cross filesystems, and skips `.snapshots` and `.zfs` |
| How it runs | Unprivileged with read-only access to files (`CAP_DAC_READ_SEARCH`), no network, lowest CPU and disk priority, first in line if memory runs out |
| What it costs | Reads every file, and about 1 GiB of memory during a scan. A deploy refuses hosts under 2 GiB |
| Network | The host's signature updater must reach `database.clamav.net` |

A scan only reports. StorageForge reads the result on the next scan of the host, or at once with **Collect**. Detections raise a critical alert per signature per host. Alerts also fire when a scan fails, stops reporting, or its signatures are over 7 days old. `clamav status` and `clamav list` show the same from the CLI.

**Quarantine** runs ClamAV on the file again, refuses if it is no longer detected, then moves it to `/var/lib/storageforge/quarantine/<id>/` with no permissions. System paths such as `/usr` and `/etc` need a further confirmation. It does not stop a running process, and hard links to the file stay. **Restore** puts the file back with its mode and owner, refuses to overwrite anything, and ignores the detection from then on. **Not malware: ignore** silences a false positive. All of these need `deploy.destructive` and a recent password, and are audited. Nothing is deleted: empty quarantine by hand.

ClamAV is one engine. It misses things, especially new malware, so no detections does not prove a host is clean.

## Scheduling

The server rescans every host that has a `scan` binding when its last scan job is older than `STORAGEFORGE_SCAN_INTERVAL` (default `6h` in compose), checking every 10 minutes. A restart does not trigger a burst of scans, and a failing host is retried once per interval. A host is always queued under its indexed hostname, whether it was named by IP, alias or hostname, and duplicate requests collapse into the queued job. A host can have its own interval and quiet hours (the host's menu in the topology, or `PUT /api/hosts/<name>/schedule`); it then scans on those even when no global interval is set. Up to `STORAGEFORGE_SCAN_WORKERS` hosts (default 4) scan at once, and further jobs wait for a free worker. With SQLite they walk side by side but apply their results to the index one at a time.

## Unreadable folders and read-only access

Scans run as an ordinary user, so `find` cannot open folders such as `/root`, `/etc/ssl/private` or another user's home. Each scan records the folders it could not read. The **Access** panel lists them per host, and topology host headings show an "N unreadable" badge.

![Access panel](images/access.jpg)

Read-only scan access fixes this without scanning as root. It gives the scan user private copies of `find` and `sha256sum` that carry `CAP_DAC_READ_SEARCH`, the approach restic documents for backup users. The copies live in `/usr/local/lib/storageforge`, owned by root and executable only by the `storageforge-scan` group. They can list and checksum every file; they cannot write, change ownership or run anything as root, and programs they start do not inherit the capability. Scans use them when present and fall back to the plain tools.

The setup also makes the key the host signs its scan payloads with, `scan-sign` in the same folder, readable only by that group, and prints its public half for StorageForge to pin. Where the host's openssl is 3.5 or later it makes an ML-DSA-87 key beside it, `scan-sign-mldsa87`, and every payload is then signed with both: post-quantum, and required from then on. With an older openssl the setup says so and the host signs with Ed25519 alone until its openssl is upgraded and the setup run again; the crypto inventory lists it until then. A scan checks every payload's signature before it uses any of it: see [signed scan payloads](security.md#signed-scan-payloads). Hosts set up before this need the setup run again to sign; until then their scans are used and shown as unsigned.

Three ways to set it up:

- **Access → Set up read-only access.** StorageForge runs the script once over SSH with sudo, using either the scan user's sudo password (connecting with its vault key) or an admin account's password. The password goes only to that one session.
- **By hand:** `storageforge-index access script --host nas-02 | ssh admin@nas-02 sudo sh`
- **Remove it:** the same, with `--remove`.

The script needs `setcap` (`libcap2-bin` on Debian, `libcap` on RHEL). Inside Docker or LXC the capability must be in the container's bounding set; if it is not, the script says so and leaves nothing behind.

## Git repositories

Scans skip what is inside `.git` but record the `.git` entry itself, which marks a working copy. Bare repositories are folders holding `HEAD`, `config`, `objects/` and `refs/`. After the walk, one SSH call asks the host's git about each repository, read-only, with a 20 s timeout each: branch, last and first commit, branch and tag counts, remotes, uncommitted changes, and ahead/behind its upstream.

Repositories with the same first commit hold the same history, so copies are matched whatever they are called. The **Git** panel gives each one a state:

| State | Meaning |
| :--- | :--- |
| uncommitted | The working copy has uncommitted changes |
| unpushed | It has commits its upstream doesn't have |
| behind | Another copy has newer commits |
| single copy | No other scanned machine has this history |
| copied | Another scanned machine has this history |
| archived | A bare copy exists on another machine |

**Archive to…** adds a `git` step to a move plan (see [Data moves](plans-and-scripts.md#data-moves)).

**Git sync** (fetch, pull, push or sync) runs on the host as the repository's owner, through the signed runner. git reaches an SSH remote through a wrapper of the run's own, given as `GIT_SSH_COMMAND`, with the key exchange the policy allows for the remote's host ([Post-quantum key exchange](security.md#post-quantum-key-exchange)). It overrides the repository's or its owner's `core.sshCommand` and `GIT_SSH` on purpose, and the run says so when the repository sets one.

## Docker and compose stacks

After the walk, each scan asks the host's engine what is there. It tries Docker, then Podman, directly or through `sudo -n`. It records every container's name, image, state, compose labels and mounts; every volume and its size; and the engine's data directory. It then reads the compose files the index found and keeps only services, images, container names and volume definitions. Environment sections, `.env` files and passwords in volume options are never stored.

| State | Meaning |
| :--- | :--- |
| running | Every container in the stack is running |
| partly running | Some of its containers are running |
| stopped | Its containers exist but none is running |
| stored | A compose file on disk that nothing was deployed from |

Managers that run in a container (Dockhand, Portainer, Komodo, Dockge) record stack folders as they see them inside their own container. Those paths are translated to host paths through the manager's mounts.

Mount boxes in the topology show how many containers use them, and the Moves and Changes checks warn when a step touches a folder a running container uses, naming the stacks to stop first. Task checks warn too, naming the containers. On the CLI: `storageforge-index docker [--host H] [--path P]`.

## Search

Search runs across every indexed host from the header box, the **Search** panel, `GET /api/search` or `storageforge-index search`. Patterns are shell globs, matched case-insensitively.

```bash
storageforge-index search "*.cr2" --host node-01 --size-gt 100MB
storageforge-index search "IMG_2019*" --under /mnt/storage_array/photos --sort size --desc
storageforge-index search "*invoice*2024*" --type f --newer-than 90d --format json
```

Each pattern takes the cheapest index that can answer it:

| Pattern | SQLite | PostgreSQL |
| :--- | :--- | :--- |
| `*.cr2` | `extension = 'cr2'` (B-tree, with size from the same index) | same |
| `*.tar.gz` | as `*raw*2019*`: only the part after the last dot is stored as the extension | same |
| `report.pdf` | `filename = … COLLATE NOCASE` | `lower(filename) = lower(…)` |
| `IMG_2019*` | `filename LIKE 'IMG_2019%'` (B-tree prefix range) | `filename ~* '^IMG_2019.*$'` (trigram GIN) |
| `*raw*2019*` | FTS5 trigram for candidates, then exact `GLOB` | `filename ~* …` (trigram GIN) |
| `--under /mnt/x` | `directories.path` B-tree range | `directories.path LIKE '/mnt/x/%'` (`text_pattern_ops`) |
| `--path-contains x` | scans `directories.path` (one row per folder) | trigram GIN |

Sizes accept `100MB` (decimal), `100MiB` or `100M` (binary, as `df` and `find` print them). Ages accept `90m`, `36h`, `7d`, `2w` and `1y`. The web search returns at most 500 results.

## Measured performance

From a local scan (no SSH hop) of `/usr` with a warm page cache: 1,172,684 entries, 23.3 GiB, SQLite 3.54, Python 3.14, NVMe.

| Step | Time |
| :--- | ---: |
| Walk and parse | 5.2 s (225k entries/s) |
| First index, total | 18.0 s |
| Rescan with no changes | 8.3 s |
| `search "*.so"` (7,604 hits) | 26 ms |
| `search "*python3*config*"` (trigram) | 3 ms |
| `search --path-contains …` (no match) | 78 ms |
| Index size | 459 MiB (≈ 410 bytes per entry) |

On an index of 11.9 million entries, storing each folder once (schema 12) took the database from 7.7 GB to 3.3 GB, `search --under /mnt` from 23 s to 27 ms, and an `IMG_2019*` search from 330 ms to 18 ms. Over SSH, throughput is usually bound by the remote disk walk and the link.
