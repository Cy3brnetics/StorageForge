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
| Locked | No sign-in by password or SSH key (`usermod -L -e 1`). Its Samba account is disabled too. Each sync checks all three (the password lock, the account's expiry and the Samba *disabled* flag) and puts back whichever has drifted. |

## Passwords

- **No password is kept.** It is sent to each host on the signed runner's standard input, then piped into `chpasswd` and `smbpasswd`, so it never appears on a command line. It is not stored in the database, the deploy script, the run output or the audit log. The audit row only says that a password was *generated* or *given*.
- A password StorageForge makes is 20 letters and digits (about 110 bits). Characters people misread, like `I l 1 O 0 o`, are left out.
- **Add account** and **New password** (with the box left blank) make one. **New passwords for everyone → CSV** makes a new one for every account in the list. The CSV downloads at once, and the page keeps it, for **Download again**, only until you hide it or leave the section. If the file is lost, change the passwords again.
- A password you type yourself applies to one account and is not echoed back.
- CSV columns: `username, password, full_name, uid, samba, hosts, changed_at`. A cell that would start a spreadsheet formula is written as text.

A host that fails keeps its old passwords while the others change. The run shows which host failed. Fix it, then use **New password** again for the accounts on it.

## What StorageForge will and will not touch

- It **removes only accounts it made.** It keeps a file per account in `/var/lib/storageforge/hostusers/NAME` listing what it did there. Only its own `useradd` writes the `created UID` line, and an account is deleted only when that line is there *and* the account still has that UID. Adding a group to an account, locking it or setting its password never makes the account StorageForge's to delete. An account that already existed on a host is looked after (groups, shell, full name, password, lock) but never deleted. Removing it from the list leaves it on that host, and the run says so. So does an account of that name that was deleted and made again by hand with another UID.
- It never touches a **system account** (UID under 1000). A host where the UID is **already taken** by someone else reports a conflict and skips that account. A host where the account exists with a **different UID** also reports a conflict and changes nothing of it (shell, groups, password, lock), because files on shared folders would look like someone else's, and renumbering would orphan its files. Give the list that UID, or renumber the account by hand.
- **Privilege is judged on the host, on the account as asked for.** Before a host changes anything, it works out what the account would be once the sync is done: its name, the UID in the list, its primary group (for an account still to be made, the group named after it, whether that group is there already or `useradd` would make it), the groups it is in now and the groups the list adds. That is checked against the privileged groups, every rule in `/etc/sudoers` and `/etc/sudoers.d` (by name, `#UID`, `%group`, `%#GID`), every rule in `/etc/doas.conf` and `/etc/doas.d` (by name, UID, `:group`, `:GID`, read with a doas parser of its own), and the polkit rules and local authority files (`unix-user:`, `unix-group:`, or a quoted user or group name in a `.rules` file). For an account already there, `sudo -l -U` must also list nothing. Unless whoever last saved the account, or set its password, had `hosts.command`, the account is made or changed only if all of that shows it unprivileged. Anything that cannot be checked counts as privileged: a rule file it cannot read, a doas line it cannot parse, an include of a file it does not check, a netgroup or non-Unix group in sudoers, sudo rules from LDAP or sssd (`sudoers:` in `/etc/nsswitch.conf` naming anything but `files`), or a rule naming a GID no group has yet while the sync would make a group. Otherwise that host reports a conflict and skips the account: it is not made, nothing of it is changed and no password is set. Someone with `hosts.command` saving the account again lets the next sync go ahead. The list of privileged groups the web page checks is only a first gate: it cannot see a host's own sudo groups, which is why the host decides.
- **Samba.** `smbpasswd -a` also changes a Samba account that is already there. Only an entry StorageForge's `smbpasswd -a` made is recorded as its own, so turning Samba off removes only that, never a Samba account that was there before.
- Taking a group out of the list removes the account from that group only if StorageForge put it there. Unlocking undoes only a lock StorageForge made.
- **Remove** takes the account off the hosts it is on, and deletes its home folder only if you tick that. Ticking it needs `deploy.destructive`. A removed account stays under *Removed*, and every sync still takes it off hosts, for example one that was down, until you press **Forget**.

## Permissions

| Action | Needs |
| :--- | :--- |
| See the list, use the page | `hostusers.manage` (high risk: admins have it, operators do not) |
| Add, change, remove, set passwords, **Sync to hosts** | also `deploy.apply` |
| **Dry run** | also `deploy.report` |
| A privileged group (`sudo`, `wheel`, `docker`, `lxd`, `libvirt`, `disk`, `adm` …) in the list: putting an account in one, or changing, unlocking or setting the password of an account already in one | also `hosts.command`, because it is root by another name |
| Making or changing an account that is, or would be, privileged **on a host** (a name, UID or group a sudo, doas or polkit rule names; taking over an existing name, any change, a new password) | also `hosts.command`. Without it, the host reports a conflict and skips that account (see above). |
| Delete a home folder | also `deploy.destructive` |

Every change asks for your password if you haven't typed it in the last five minutes, and is written to the audit log as `hostusers.add`, `.update`, `.remove`, `.forget`, `.sync` or `.passwords`.

## API

`GET /api/hostusers` · `POST /api/hostusers` · `PUT|DELETE /api/hostusers/<name>` · `POST /api/hostusers/<name>/forget` · `POST /api/hostusers/sync` (`{"mode": "report"|"apply"}`) · `POST /api/hostusers/passwords` (`{"users": [...]}` optional, `{"password": "..."}` for exactly one account). An answer that set new generated passwords carries `csv` and `filename`.

## Not lab-tested

The sync script is tested in bash against stand-in `useradd`, `usermod`, `chpasswd`, `smbpasswd`, `sudo -l` and the rest (`tests/test_hostusers.py`), always unprivileged: run as root, the tests run it as `nobody`, and its marks and sudoers files are the test's own. It has not yet run on a real Debian, RHEL or Alpine host in the KVM lab. Things to check there: how `passwd -S` reports a lock on each distribution, `getent shadow` and `pdbedit -L -v` output, the sudoers, doas and polkit check (including `sudo -l -U` as root, and the polkit files of each distribution, which should name only groups that are privileged already), and `userdel -r` on a home folder that is a mount point.
