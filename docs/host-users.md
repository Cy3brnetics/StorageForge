# Host users

**Admin → Host Users** keeps one list of Linux accounts, with their Samba passwords, the same on every host set up for deploys. You can add, change and remove an account, give one account a new password, or press one button to give **every** account a new password and download them as a CSV.

Each change is a signed deploy, the same as any other (**Admin → Connections → Signed deploy access** sets a host up). The page follows it host by host, and the run is also listed under Deploy.

## What an account has

| Field | Meaning |
| :--- | :--- |
| Username | Lower case letters, digits, `_` and `-`, up to 32. System names (`root`, `daemon`, `nobody` …) and StorageForge's own accounts are refused. |
| UID | The same on every host, so files on shared folders belong to the same person everywhere. Left blank, it is the next free one from 3000. |
| Groups | Supplementary groups, made on a host where they are missing. `sfshare` is made with GID 2900, as **Fix perms** on Shares makes it. |
| Hosts | The hosts it belongs on. Blank means every host set up for deploys, including ones set up later, from the next sync. |
| Shell | `/bin/bash`, `/bin/sh`, `/usr/bin/zsh`, `/usr/bin/fish` or `/usr/sbin/nologin`. |
| Samba | Also an SMB account (`smbpasswd`) with the same password, where Samba is installed. |
| Locked | No sign-in by password or SSH key (`usermod -L -e 1`). Its Samba account is disabled too. |

## Passwords

- **No password is kept.** It is sent to each host on the signed runner's standard input, then piped into `chpasswd` and `smbpasswd`, so it never appears on a command line. It is not stored in the database, the deploy script, the run output or the audit log. The audit row only says that a password was *generated* or *given*.
- A password StorageForge makes is 20 letters and digits (about 110 bits). Characters people misread, like `I l 1 O 0 o`, are left out.
- **Add account** and **New password** (with the box left blank) make one. **New passwords for everyone → CSV** makes a new one for every account in the list. The CSV downloads at once, and the page keeps it, for **Download again**, only until you hide it or leave the section. If the file is lost, change the passwords again.
- A password you type yourself applies to one account and is not echoed back.
- CSV columns: `username, password, full_name, uid, samba, hosts, changed_at`. A cell that would start a spreadsheet formula is written as text.

A host that fails keeps its old passwords while the others change. The run shows which host failed. Fix it, then use **New password** again for the accounts on it.

## What StorageForge will and will not touch

- It **removes only accounts it made.** It marks each one in `/var/lib/storageforge/hostusers/NAME`, together with the groups and the Samba entry it added. An account that already existed on a host is looked after (groups, shell, full name, password, lock) but never deleted. Removing it from the list leaves it on that host, and the run says so.
- It never touches a **system account** (UID under 1000). A host where the UID is **already taken** by someone else reports a conflict and skips that account. A host where the account exists with a **different UID** keeps it, and the run notes it, because renumbering would orphan the account's files.
- Taking a group out of the list removes the account from that group only if StorageForge put it there.
- **Remove** takes the account off the hosts it is on, and deletes its home folder only if you tick that. Ticking it needs `deploy.destructive`. A removed account stays under *Removed*, and every sync still takes it off hosts, for example one that was down, until you press **Forget**.

## Permissions

| Action | Needs |
| :--- | :--- |
| See the list, use the page | `hostusers.manage` (high risk: admins have it, operators do not) |
| Add, change, remove, set passwords, **Sync to hosts** | also `deploy.apply` |
| **Dry run** | also `deploy.report` |
| A privileged group (`sudo`, `wheel`, `docker`, `lxd`, `libvirt`, `disk`, `adm` …): putting an account in one, or changing, unlocking or setting the password of an account already in one | also `hosts.command`, because it is root by another name |
| Delete a home folder | also `deploy.destructive` |

Every change asks for your password if you haven't typed it in the last five minutes, and is written to the audit log as `hostusers.add`, `.update`, `.remove`, `.forget`, `.sync` or `.passwords`.

## API

`GET /api/hostusers` · `POST /api/hostusers` · `PUT|DELETE /api/hostusers/<name>` · `POST /api/hostusers/<name>/forget` · `POST /api/hostusers/sync` (`{"mode": "report"|"apply"}`) · `POST /api/hostusers/passwords` (`{"users": [...]}` optional, `{"password": "..."}` for exactly one account). An answer that set new generated passwords carries `csv` and `filename`.

## Not lab-tested

The sync script is tested in bash against stand-in `useradd`, `usermod`, `chpasswd`, `smbpasswd` and the rest (`tests/test_hostusers.py`). It has not yet run on a real Debian, RHEL or Alpine host in the KVM lab. Two things to check there: how `passwd -S` reports a lock on each distribution, and `userdel -r` on a home folder that is a mount point.
