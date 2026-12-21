# Pre-update snapshots

A snapshot of a host's whole root filesystem, taken right before its packages change, so that an update that breaks the host can be rolled back. It works on every root filesystem the scan can read: ZFS, btrfs, LVM, and plain ext4 or xfs. Code: [`preupdate.py`](../storageforge-indexer/storageforge_index/preupdate.py). Issue #22.

Part 1 (below) is built: the snapshots, the hooks, retention, the records, the restore steps and the Health line. Part 2, [automatic rollback](#part-2-automatic-rollback-design-not-built), is a design that is not built yet.

## Where to find it

Host menu in the topology, **Pre-update snapshots…**. The dialog shows the backend the root filesystem calls for, the policy, the Health line, every snapshot taken, and **Restore steps…** for each one kept. The **System updates** list on the Deploy page shows each host's newest snapshot and whether the way back to it was proven.

## Backends

The last scan's root mount picks the backend. A policy can name one, but only one that suits the root.

| Root | Backend | What it takes | Atomic |
| :--- | :--- | :--- | :--- |
| ZFS (`rpool/ROOT/pve-1`) | `zfs` | `zfs snapshot <root dataset>@sf-preupdate-<time>`. Guest storage in other datasets is not in it. | Yes |
| btrfs with a snapper config for `/` | `snapper` | A snapper `pre` snapshot, and its `post` snapshot when the update ends. | Yes |
| btrfs without one | `btrfs` | A read-only snapshot of the root subvolume in `/.sf-preupdate/`. | Yes |
| ext4 or xfs on an LVM LV | `lvm` | A thin snapshot of the root LV. A classic (thick) LV gets a snapshot sized at 20% of the LV, which becomes useless if it fills, and slows writes while it exists. | Yes |
| ext4, xfs and others with hard links | `rsync` | A file-level copy of `/` (and of `/boot` when it is a mount of its own) into a folder you choose, hard-linked to the copy before it so unchanged files take no room. | **No** |

**A file-level copy is not atomic.** A file that changes while it is copied can be caught half way, so the copy is taken before the package manager changes anything, and the services you list under *quiesce* are stopped while it runs and started again after it. It always leaves out `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/var/tmp`, `/mnt`, `/media`, caches of downloaded packages, and guest and container storage (`/var/lib/vz/images`, `/var/lib/libvirt/images`, `/var/lib/docker`, ...), plus the paths you add. The folder must keep owners and hard links: not FAT, exFAT or SMB. Put it on another disk than the root where you can. A copy to another host is not built yet.

Nothing is offered where it cannot work: inside a container, whatever its root is on (ZFS, LVM-thin or a directory: the scan asks `systemd-detect-virt -c`; its root is the host's storage, so snapshot it there), on TrueNAS, XCP-ng and XenServer (they keep boot environments of their own), and on image-based systems such as rpm-ostree, bootc and transactional-update, which already keep the previous image to boot back into.

## When one is taken

| Before | How |
| :--- | :--- |
| `apt`, `apt-get`, `aptitude`, unattended-upgrades | `DPkg::Pre-Invoke` in `/etc/apt/apt.conf.d/80storageforge-preupdate`. apt calls it before each dpkg run, and one snapshot covers the whole apt run. |
| The Proxmox web UI's **Upgrade** | It runs apt, so the APT hook covers it. |
| `pacman` | A `PreTransaction` hook in `/etc/pacman.d/hooks/`, given the package names. |
| **System updates** on the Deploy page | `updates.py` calls the tool before installing, with every package manager, dnf and zypper included. |
| `storageforge-update apply` | Before a new release is checked out (below). The record names the release it came before. |
| **Snapshot now** | A deploy with the option `run`. |

A snapshot taken in the last ten minutes covers the next trigger too, so System updates followed by its apt run make one snapshot, not two. The ten minutes count from when the snapshot was taken (the time it records), not from when the update ended.

Each snapshot is named `sf-preupdate-<UTC time>`. When a snapshot of that name is there already (the clock stepped back onto an earlier second, or the state folder was lost), the run takes none, records *failed*, and leaves the one that is there alone. What a failed snapshot leaves is removed only when its name was free before the run; for LVM, only an LV with the `storageforge-preupdate` tag is ever removed.

### The deadline

The package manager waits while the hook runs, so every run has a deadline: the policy's *give up after* (30 minutes unless set, 1 to 600). Waiting for another run's lock, the size checks, stopping the *quiesce* services, the snapshot or the copy, and the retention after it all count against it, and each command is stopped when it runs out. Then what the snapshot left is removed (a ZFS snapshot, an LV, a btrfs subvolume, or the unfinished copy, which is renamed at once and deleted in the background, or before the hook returns when the copies are on the root filesystem), the stopped services are started again, and the run is recorded as failed (*timed out*). Without *stop the update* the update goes on; with it, the update stops.

The deadline is not a hard limit on the whole run: the cleanup comes after it, and each part has a limit of its own instead. A command that ran out gets 10 seconds to stop before it is killed, removing what the snapshot left takes up to 3 minutes (a ZFS snapshot, an LV or a btrfs subvolume; the unfinished copy is only renamed), and each *quiesce* service gets up to 2 minutes to start again, after which it is left queued in systemd. So the package manager can wait up to about *give up after* + 3 minutes + 2 minutes per quiesced service. Services are started again even when that is late, because a service left stopped is worse than a slower update.

**Snapshot now** is not held to it: it has the deploy run's six hours, which is the way to take the first copy of a large root.

### A pre-update hook that is already there

A host may already have one: a hand-made `DPkg::Pre-Invoke` in `/etc/apt/apt.conf.d/` that takes a ZFS snapshot, snap-pac or timeshift-autosnap on Arch. Both would run, and each would take its own snapshot. The scan finds them (an apt.conf file with `Pre-Invoke`, or a pacman `PreTransaction` hook, that names a snapshot tool) and the dialog and the dry run warn about each. With the policy's **Replace the other pre-update hooks** on, the deploy disables them: a file is renamed to `NAME.disabled`, which apt and pacman skip, and a hook a package owns (in `/usr/share/libalpm/hooks/`) is masked by a link to `/dev/null` of the same name in `/etc/pacman.d/hooks/`. Only the hooks the dry run showed (the last scan's) are disabled: one found at apply time that the dry run did not show is reported and left alone, and a new scan makes the dry run stale, so run it again. A file is never renamed over an existing `NAME.disabled`: that hook is left as it was and the deploy reports a conflict, so move one of the two by hand. Each change is noted in `/var/lib/storageforge/preupdate/replaced` after it was made, with what was done (`rename` or `mask`), and **Remove…** undoes each line by that: it renames the file back or removes the link. A line it can't undo (the original was written again meanwhile, so both files exist, or the `.disabled` file or the link is gone or was changed) is reported as a conflict and stays in the file, and the rest is put back; fix those by hand and run **Remove…** again.

### StorageForge's own updates

`storageforge-update apply` runs `sf-preupdate pre storageforge --release <tag>` before it installs a release, through `sudo -n` when it does not run as root. It does so in every role it updates (the stack, and on the `proxy` branches SF Edge's controller, exits and sites), only once a release is going in: after the quiet window, the controller's release, the signature and the settings have allowed it, just before the checkout and the build. The policy's *account* (`sudo_user`, such as `storageforge`) gets one sudoers line in `/etc/sudoers.d/storageforge-preupdate` that allows only `sf-preupdate pre storageforge --release *`. sudo can't pin every argument, so the tool checks again when it runs through sudo: only `pre storageforge --release R`, with `--require` at most, and never `--deadline`.

Whoever has that account must not be able to take away the way back, so a run started by `storageforge-update` never applies the retention (the next run root starts does, such as the next apt run), and it takes one snapshot per release: asking again before a release that already has one takes none. `STORAGEFORGE_UPDATE_SNAPSHOT` in the service decides what happens when no snapshot can be taken:

- `try` (the default): take one when the host's pre-update snapshots are set up, and go on without one otherwise.
- `required`: install nothing without one.
- `off`: take none.

## Policy

| Setting | Default | |
| :--- | :--- | :--- |
| Backend | auto | The one the scan picked, or one you name |
| Keep the newest | 3 | Retention after each new snapshot |
| And none older than | 30 days | The newest is always kept |
| Size guard | 15% | Skip, record and alert when less would be free: the pool's free space for ZFS, the thin pool's data and metadata for LVM, the volume group's free space left once a classic LV's snapshot has its share, the filesystem's for btrfs and for the copy. A first copy also needs room for all of `/`. Every copy is estimated first with rsync's dry run (unchanged files are hard links and cost nothing), and is skipped when what it adds would leave less free: a copy never starts to fill the disk. A size that cannot be read is a skip, never a zero |
| Stop the update when no snapshot can be taken | off | On: the APT hook fails, the pacman hook aborts, System updates and `storageforge-update` stop. Off: the update goes on, and an alert says why there was no snapshot |
| Hooks | apt, pacman, updater | Only the ones the host's package manager uses are installed. *updater* is the sudoers line for `storageforge-update` |
| Give up after | 30 minutes | [The deadline](#the-deadline) of a hook run; the cleanup after it takes a few minutes more |
| Replace the other pre-update hooks | off | Disable [a hook that is already there](#a-pre-update-hook-that-is-already-there) |

Saving the policy changes nothing on the host. **Deploy (dry run first)…** shows what would be written, and its apply writes it, as every deploy does: the dry run's digest must still match. Retention removes snapshots by itself, so the apply takes the `deploy.destructive` permission, as a backup job with retention does. **Remove…** takes the tool, the config and the hooks off. The snapshots already taken stay, and so does their record.

## Records and the Health line

Each event (taken, skipped, failed, post, verified, removed) is a line in `/var/lib/storageforge/preupdate/records.jsonl` on the host, which every scan reads. A record holds the host, the time, the backend, what started it, the packages to be changed (or the apt command), the release it came before, and the kernel that was running. The controller keeps them in `preupdate_snapshots`, and the rows stay after retention removes the snapshot.

The Health line shows the newest kept snapshot and how far its way back is proven:

- **Verified:** `sf-preupdate verify` (**Verify newest**) opened the snapshot read-only, found a root that could boot (`/etc/os-release`, `/etc/fstab`, an init, kernel modules), and found that up to 60 files unchanged since it was taken read back the same. It does not boot it.
- **Restore tested:** a person rolled back to it, in a drill, on a copy or for real, and marked it so (**Restore steps…**, **Mark restore as tested…**, with the `deploy.destructive` permission and a fresh second factor; audited).

An alert opens when the newest attempt on a host failed or was skipped, or when a verify of the newest snapshot failed.

## Restore steps

Nothing rolls a host back by itself. **Restore steps…** gives the exact commands for the snapshot, for a person at a console. Every value in them is quoted, and they are only made from a snapshot name its backend makes for that snapshot's id (checked when the scan reads the record; a record with any other name is kept as *failed*):

- **ZFS:** three ways, each keeping the broken root to look at except the last.
  - *By renaming, from a rescue system* (first, since it needs no boot change): the broken root is renamed to `<root>-broken-<date>`, a clone of the snapshot takes the root's own name and is promoted. `bootfs`, `root=ZFS=` on every kernel command line, GRUB's config and proxmox-boot-tool's all stay right.
  - *By a clone, from the running system*: the clone is mounted at `/mnt`, and the kernel command line is changed to name it in both roots, the running one (which writes the boot entries now) and the clone's own (which writes them from its first boot on, at the next kernel update). On Proxmox that is `/etc/kernel/cmdline` (systemd-boot) and `GRUB_CMDLINE_LINUX` in `/etc/default/grub` (GRUB through proxmox-boot-tool), then `proxmox-boot-tool kernel pin` of the kernel the snapshot ran and `proxmox-boot-tool refresh`. Elsewhere it is `GRUB_CMDLINE_LINUX`, then `update-grub`: Debian's GRUB writes `root=ZFS=` from the root that is mounted, not from `bootfs`, and the `root=` in `GRUB_CMDLINE_LINUX` comes later on the line, so it wins.
  - *In place*: `zfs rollback -r` from a rescue system.
- **snapper:** `snapper undochange pre..post` while the system still runs, or `snapper --ambit classic rollback` and a reboot when it does not.
- **btrfs:** from a rescue system, keep the broken subvolume under a new name and snapshot the saved one into its place.
- **LVM:** `lvconvert --merge` and a reboot. Before each snapshot the tool checks that the LV is the device mounted at `/` (the same major:minor), not only an LV of that name.
- **File-level copy:** from a rescue system, `rsync --delete` the copy back, then refresh the boot loader from a chroot. This is the weakest way back: slow, and the copy was not atomic. See below.

### Putting a file-level copy back

Each copy records its layout, in its record and beside it (`<copy>.layout.json`): the exact exclusions it was taken with (the fixed list, the policy's *excludes*, the folder the copies are in, and every other filesystem mounted below `/`, such as `/home` or an EFI partition in `/boot`), and the devices and UUIDs of the root, of `/boot` when it is its own, and of the filesystem the copy is on. The restore steps are made from it:

- The restore excludes exactly what the copy left out, so `--delete` takes off only what the update added. Guest storage, the paths the policy left out, the copies themselves and other filesystems are never touched. A dry run that lists what would be deleted comes first.
- The rescue system mounts the root at `/mnt` by its UUID. A copy on the root's own filesystem is read from `/mnt/<folder>`; a copy on another filesystem is mounted read-only at `/copy` by its UUID and read from there, at its path within that filesystem.
- A `/boot` of its own is put back by a second rsync, leaving the EFI partition mounted in it alone.
- A copy that recorded no layout (taken by an earlier version) is put back without `--delete`.

**The boot side.** Kernels on an EFI partition (systemd-boot, `proxmox-boot-tool`, many Arch-based systems) are in no root snapshot. The steps say which kernel the snapshot ran, and how to boot it or reinstall it, so the rolled back root does not start a kernel whose modules it lacks.

## On the host

| Path | |
| :--- | :--- |
| `/usr/local/sbin/sf-preupdate` | `pre TRIGGER`, `post TRIGGER`, `verify [ID]`, `prune`, `status`. It only ever removes snapshots listed in its state folder |
| `/etc/storageforge/preupdate.conf` | Written by the deploy. Read only when root owns it and nobody else can write it |
| `/var/lib/storageforge/preupdate/` | `records.jsonl` (the scan reads it), `snaps/` (one line per snapshot kept) and `replaced` (the other hooks a deploy disabled) |
| `/var/lib/storageforge/managed/preupdate.sha256` | Drift: a file changed by hand is reported |

## Part 2: automatic rollback (design, not built)

Asked for in the issue's comment. It is not built, because a mistake in it reboots hosts into the wrong root, and it cannot be tested without real boot loaders. This is the design for the next piece of work.

1. **Health check after the update**, with a deadline (default 15 minutes after the boot that follows the update): the host booted, the network is up, SSH answers, the critical services and guests the policy lists run, and StorageForge (where it runs there) is healthy. Pass: the snapshot is marked good and kept for N days. Fail: roll back.
2. **Boot counting,** for a host that does not boot far enough to act:
   - systemd-boot (Proxmox UEFI): the new entry gets boot assessment tries (`+3`), and `boot-complete.target` is reached only when the health check passes. When the tries run out, systemd-boot starts the fallback entry.
   - GRUB: `grub-reboot` into the new entry once, with the fallback entry as the default.
   - A watchdog (`RuntimeWatchdogSec` in systemd), so a hang reboots into the next try.
3. **A fallback boot entry per filesystem,** made before the update:
   - ZFS: a clone of the snapshot as a fallback root, with an entry (kernel and initrd kept on the ESP) pointing `root=ZFS=` at it.
   - btrfs: a writable snapper snapshot as the fallback subvolume, with an entry using `rootflags=subvol=`.
   - LVM: an entry for the snapshot LV, and `lvconvert --merge` once it is chosen.
   - File-level copy: a small rescue initramfs entry that rsyncs the copy back. Slow, the weakest path, offered but labelled so.
4. **Safety rails:** at most one automatic rollback per update (no loop); never while guests write to the same dataset; the bad state is kept to look at; an alert says what failed. Remote hosts need the fallback entry tested before it is relied on, with the provider's rescue system as the last resort.
5. **Drill:** a button that boots the fallback entry once and comes back, so the way back is proven before it is needed. A drill that worked sets *restore tested*.

Each of these is a deploy step with a dry run, and the boot entries are checked by a drill before automatic rollback is switched on for a host.
