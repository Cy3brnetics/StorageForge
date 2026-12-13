# SF Files

**Built, not lab-tested** (phase 1, 2026-12-12, on `main`). It has run only in unit tests here, against an index and
hosts in memory, a real local scan read through the controller's routes, and its host helper in bash on this machine through a
stand-in `ssh`. It has not reached a real host, and the container has not been built. The design, with every open question, is
[docs/superpowers/specs/2026-12-12-sf-files-design.md](superpowers/specs/2026-12-12-sf-files-design.md).

SF Files is one library of every file on every host StorageForge manages, in a container of its own with its own address and
Authelia sign-in. Phase 1 is a **read-only explorer**:

- **Browsing is the index first.** A folder appears at once from StorageForge's file index, read through the main controller.
- **Then the folder in view is checked on its host.** That one folder (never below it) is listed live over SSH and compared with the
  index: entries are marked *new since the scan*, *gone since the scan* (struck through) or *changed*, and the status line says when
  the index last saw it. A host that does not answer leaves the index's view with *could not check*; a folder with more than 10 000
  entries is checked up to there and marked as such.
- **Search is StorageForge's** network-wide search, filtered by your access rules. SF Files never crawls.
- **A file is opened from its host, one at a time**: text in the editor engine's read-only view (highlighting for shell, YAML, JSON,
  TOML, INI, nginx, systemd, Dockerfile, compose, Python, JavaScript, Markdown, SQL and HCL; Ctrl+F finds, Ctrl+G goes to a line),
  images, audio and video in the browser's own viewers (sandboxed), anything else as hex; and download. A PDF is a download only for now.

**Saving a file (phase 2, the guarded write path).** An editor or an admin, where a rule allows `write`, saves one file at a time
(`POST /api/write`). The host's helper checks the file is still the one whose SHA-256 was loaded and refuses the save otherwise
(the page gets the hash it has now); it writes a temporary file in the same folder, flushes it, gives it the old file's owner and
mode, copies the old file to `<root>/.storageforge-trash/<date>/<its whole path>`, and renames the new one over it in one step. A file
StorageForge manages (its deploys wrote it) is warned about first: a change there is drift. Writing over someone else's change
needs a fresh second factor, which SF Files cannot ask for yet, so it is refused. Every save is in the audit log with both digests. A save that is not text (not UTF-8, or holding a NUL byte) is virus-scanned first, as an upload is, and
quarantined instead of saved when it is not clean; `storageforge-files scan-saves all` scans every save.
Otherwise the rules of a read hold: the roots, the deny list, no symlinks, no hard link to another owner's file.

**Editing (phase 2).** An editor or an admin opens a text file and presses **Edit**: the editor engine of our own takes over the view
(several carets with Alt+click, Ctrl+Alt+Up/Down, Ctrl+D and Ctrl+Shift+L; undo and redo grouped as VS Code groups them; find and
replace, with regular expressions, case and their groups; typing through a hidden text box, so screen readers and IME composition
work). **Save…** (Ctrl+S) shows what changes as a diff first, then saves through the guarded write path, in the encoding, line
endings and byte order mark the file came with; a file someone else changed meanwhile is not overwritten.

**Uploads (phase 2).** An upload is received into the container's staging volume, scanned by the stack's own ClamAV (`clamd`, its signatures kept new by `freshclam`,
in a `scanner` container of its own under another user, holding nothing of SF Files', reached only through a socket), and copied to its host through the same guarded write path only when the scan
says it is clean. Anything flagged, or that cannot be scanned (the scanner down, signatures older than 7 days, an encrypted archive,
a file over the scanner's limits), goes to quarantine and never reaches a host; the person who uploaded it and admins see it with
its verdict (`/api/quarantine`), and may delete it; releasing one waits for the second factor. Limits: 2000 MiB a file, the scanner's own limit
(`STORAGEFORGE_FILES_SCAN_MOST_MB` sets both), 10 GiB staged and quarantined per person, 100 GiB in all, never past 90 % of the staging
disk; parts no upload owns are removed after a day, quarantined files after 30 days, each removal in the audit log. The scanner container needs 2 GiB of memory for clamd's signatures,
and outbound HTTPS to ClamAV's mirror (`STORAGEFORGE_FILES_CLAMAV_MIRROR` names another) on a network of its own. There is no terminal, by the owner's decision, and Office documents are only
files (download and hex).

## Running it

```sh
STORAGEFORGE_FILES_DOMAIN=files.example.net docker compose -f docker-compose.files.yml up -d --build
docker compose -f docker-compose.files.yml exec files storageforge-files authelia user add alice --role admin
```

The proxy is published on `127.0.0.1:8480` unless `STORAGEFORGE_FILES_BIND` and `STORAGEFORGE_FILES_PORT` say otherwise. It brings its
own nginx and Authelia and needs nothing else of StorageForge's stacks. To reach it from elsewhere, publish it on a LAN or VPN
address; where SF Edge is installed (the `proxy` branch), it can be an edge resource behind an exit instead.

**Sign-in and roles.** Authelia's groups give the role: `files-viewers` (browse, search, view, download), `files-editors` (the same
for now; writing comes later), `files-admins` (and the audit log, what verifies found, and the settings). Identity headers are believed
only from `STORAGEFORGE_FILES_PROXY_HOST` (`proxy` in compose) and explicitly trusted addresses or networks in
`STORAGEFORGE_FILES_TRUSTED_PROXIES`. Move a proxy name out of that list into `STORAGEFORGE_FILES_PROXY_HOST`.
Loopback is the default only when neither variable is set. The same headers from anywhere else get the request refused.

**Access rules: nothing until you allow it.** The first rule that matches decides; none matching is no.

```sh
storageforge-files rule add --action allow --who group:files-viewers --hosts nas --paths /srv/media --ops read
storageforge-files rule add --action deny --who user:bob --hosts '*' --paths /srv/media/private --ops read --at 0
storageforge-files rule list
```

Paths match by whole components (`/srv/media` never covers `/srv/media-old`). The folders above an allowed path show only the way
down to it.

**The index.** On the main controller, an admin makes a read token for this SF Files, scoped to the hosts and paths it may read
(`POST /api/files-index/tokens {"name", "hosts", "paths", "days"}`, password confirmed, audited; the token is shown once). Then:

```sh
storageforge-files index set --url https://controller.lan:8443 --token-file token.txt --pin <the controller certificate's SHA-256>
storageforge-files index test
```

The controller answers only within the token's scope (`/api/files-index/v1/hosts|listing|search|duplicates`), and SF Files filters
again by each person's rules. **Correcting the index** (the owner's answer 12): give the token `"write_back": true` and,
after a check finds a folder differs from the index, SF Files sends that folder's live listing back
(`POST /api/files-index/v1/refresh`). The controller corrects that one folder only: new entries added, changed files updated, gone
files removed when the listing was complete; a gone folder waits for a scan. Each correction is in the host's file events, labelled
*checked by SF Files* with who and when, and in the controller's audit log. The status line says whether the index was corrected. With the controller down, browsing from the index and search are unavailable; checking a folder live
and opening a file still work on any host that answers.

**Hosts.** SF Files reaches a host over SSH as an account that can run only its helper, with a certificate from its own CA that lasts
five minutes and names the person in its key id (which the host's sshd logs). The host key is pinned; the key exchange follows the
post-quantum policy (`strict` by default).

```sh
storageforge-files host add nas --address 192.0.2.10 --host-key 'ssh-ed25519 AAAA...'
storageforge-files host-script --root /srv --root /mnt/media > files-access.sh     # read it, then run it on nas as root
```

For saves, install `flock` (util-linux) and Python 3 (standard library only) on the host alongside Bash, GNU coreutils and findutils.
The helper uses Linux directory file descriptors for atomic replacement. Without these dependencies saves fail closed.
Replacements require readable extended attributes: the helper keeps user attributes, POSIX access ACLs and SELinux labels,
and refuses file capabilities, setuid/setgid files and other unrecognized metadata rather than copying privileges.

The script makes the `sf-files` account, its one `authorized_keys` line (this CA, for this account, only the helper), the helper at
`/usr/local/libexec/storageforge-files-helper`, one sudoers line (checked with `visudo -cf`) and `/etc/storageforge-files/roots`.
`--remove` writes the script that takes it all away. The helper serves only paths under its roots, never through a symlink, never
`/proc`, `/sys`, `/dev`, `/run`, shadow and sudoers files, SSH keys or StorageForge's own folders, and it has no operation that writes.

**The audit log.** Every read of a file's bytes (view or download) is one entry: who, host, path, size, offset and length, never
content. `storageforge-files audit verify` checks the chain.

## Accessibility

The page follows [ACCESSIBILITY.md](../ACCESSIBILITY.md): a skip link, every control a button or link in reading order, the folder
as a table, status words with signs (✓, !, ✕, +, ?) rather than colour alone, results and check outcomes announced in a polite live
region, and the text and hex views as focusable read-only text boxes. `/` focuses search, Alt+Up or Backspace goes up a folder, Escape
closes a file. It has not been tried with a screen reader.

## What comes next

The write path and the code editor, the other editors, the image editor, the FTP client, and the download manager with staging and
virus scanning in the container, in that order: see the design's *Build order*.
