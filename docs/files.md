# SF Files

[Development status and next steps](sf-files-handoff.md) · Development branch: `sf-files`.

**Implemented in source, not lab-tested.** SF Files combines the phase 1 explorer with parts of phase 2: a multi-host workspace, text editing,
guarded saves, and APIs for scanned uploads and quarantine. The repository includes automated tests with local and simulated
hosts. They do not establish that the complete Compose stack, sign-in, scanner and managed hosts work together in a lab.
See the [design and build order](superpowers/specs/2026-12-12-sf-files-design.md) for the broader plan.

## Browsing and viewing

SF Files runs as a separate stack with its own address and Authelia sign-in. It shows files across configured hosts within
your access rules.

- **Browsing is the index first.** A folder appears at once from StorageForge's file index, read through the main controller.
- **Then the folder in view is checked on its host.** That one folder (never below it) is listed live over SSH and compared with the
  index: entries are marked *new since the scan*, *gone since the scan* (struck through) or *changed*, and the status line says when
  the index last saw it. A host that does not answer leaves the index's view with *could not check*; a folder with more than 10 000
  entries is checked up to there and marked as such.
- **Search is StorageForge's** network-wide search, filtered by your access rules. SF Files never crawls.
- **Open a file in a tab** to read it from its host: text in the editor engine's read-only view (highlighting for shell, YAML, JSON,
  TOML, INI, nginx, systemd, Dockerfile, compose, Python, JavaScript, Markdown, SQL and HCL; Ctrl+F finds, Ctrl+G goes to a line),
  images, audio and video in the browser's own viewers (sandboxed), anything else as hex; and download. A PDF is a download only for now.

## Working across hosts

Expand a host or folder with the arrow beside its name. The tree shows folders, not files. An expansion reads at most
one level from the index, without checking the host or walking subfolders. Select the name to browse that folder and
check it live. **Check again** refreshes the current folder. Open files from the list, grid or search results.

Each open file has one tab, identified by its host and full path. Reopening it selects the existing tab, including
any edits and undo history. With two or more tabs, select **Side by side** or **Stacked** to move the selected tab
into a second pane. Select a tab or work in a pane to direct new opens there. On narrow screens both layouts stack.
**Single** brings the tabs back together without closing them. The split shows independent files, not a synchronized diff.

A dot and an “unsaved changes” label mark changed tabs. Folder navigation, searches and switching tabs keep the edits.
**Close** asks before discarding changes. The page also asks the browser to warn before you leave with unsaved work.
Tabs and edits live in this page only: browsers do not always show a warning, and reloading or closing loses unsaved work.

## Editing and saving (phase 2)

For text that can be decoded and re-encoded byte for byte, editors and admins can select **Edit**. The editor supports
multiple carets (Alt+click, Ctrl+Alt+Up/Down, Ctrl+D and Ctrl+Shift+L), grouped undo and redo, and find and replace with
regular expressions and case matching. **Save…** (Ctrl+S) shows a diff before writing. The editor retains encoding, byte order
mark and line endings; new lines in mixed-ending files use LF.

`POST /api/write` accepts one file up to 8 MiB. Both the role and a matching `write` rule are required. If StorageForge
manages the file or the controller cannot confirm its status, you must acknowledge that a later deploy may undo your change.

- The host helper checks the SHA-256 loaded with the file. On conflict, copy your edits elsewhere, close and reopen that tab, then reconcile the changes. The refusal does
  not return the new digest. A forced overwrite requires fresh second-factor verification, which SF Files does not yet support.
- For a replacement, the helper stages the new file in the same directory tree, preserves supported metadata, backs up the
  old file under `<root>/.storageforge-trash/<date>/<full-path>`, flushes the new file and atomically replaces the old one.
  The server checks the host receipt before reporting success and audits the old and new digests.
- Saves containing a NUL byte or invalid UTF-8 require a clean virus scan. Set `storageforge-files scan-saves all` to scan
  every save, or `storageforge-files scan-saves binary` to restore the default.

## Uploads and quarantine (phase 2 APIs)

Uploads and quarantine are API operations, not browser controls. Editors and admins with `write` access can send a raw
file body to `POST /api/upload?host=…&p=…&name=…` with `X-SF-Files-Upload: 1`. Use URL-safe base64 for the directory
and file name. Omit `sha256` to create a new file without overwriting an existing name; supply the loaded SHA-256 for a
replacement. Managed-file warnings also apply to uploads.

SF Files stages the upload and streams it over a Unix socket to ClamAV in a separate `scanner` container. Only a clean
verdict allows the guarded host write. Flagged or unscannable staged files (including encrypted archives, scanner failures,
signatures older than seven days or scan-limit alerts) go to quarantine. Requests exceeding staging limits may be rejected
before scanning. Editors can list their own quarantined files and verdicts with `GET /api/quarantine` and delete one with
`POST /api/quarantine/<id>/dismiss`; admins can do this for everyone. Release is blocked pending fresh second-factor support.

- `STORAGEFORGE_FILES_SCAN_MOST_MB` sets the upload and scanner stream limit (1–2000 MiB, default 2000). Staging and
  quarantine default to 10 GiB per person, 100 GiB total and a 90% disk-use ceiling. Cleanup targets abandoned parts after
  one day and quarantined files after 30 days.
- Compose sets a **9 GiB scanner memory limit**. Its **6 GiB `/tmp` tmpfs counts against that limit**: ClamAV may spool
  2000 MiB and scan up to 4000 MiB of expanded data, in addition to holding signatures in memory (about 1.2 GiB).
  Allow outbound HTTPS for `freshclam` on the scanner network. To change the default mirror (`database.clamav.net`),
  pass `STORAGEFORGE_FILES_CLAMAV_MIRROR` into the scanner service; the supplied Compose file does not forward it.

## Running it

From `storageforge-indexer/`, set the hostname browsers will use. Keep it exported for subsequent Compose commands or
put it in `.env` beside the Compose file. The SF Files Python package requires Python 3.10 or newer; the container supplies
its runtime. Managed-host dependencies are separate (see **Hosts** below).

```sh
export STORAGEFORGE_FILES_DOMAIN=files.example.net
docker compose -f docker-compose.files.yml up -d --build
docker compose -f docker-compose.files.yml exec files storageforge-files authelia user add alice --role admin
```

The proxy defaults to `127.0.0.1:8480`. For remote access, use a LAN or VPN address (`STORAGEFORGE_FILES_BIND`) and
adjust `STORAGEFORGE_FILES_PORT` if necessary. Resolve the configured name to that address and verify the self-signed
certificate generated at first start before trusting it. Open `https://files.example.net:8480` with your chosen name and port.

**Sign-in and roles.** SF Files has its own Authelia users and session cookie. Controller accounts and permissions do not
carry over. The generated policy requires two factors for mapped groups and denies other access. When enrolling a device,
Authelia writes confirmation codes to `/config/notification.txt` in the `authelia` container, not to email. Keep codes private.
Sign-in does not provide the fresh proof required for a forced overwrite or quarantine release.

- `files-viewers`: browse, search, view and download.
- `files-editors`: viewer capabilities plus editing, saving, uploading and managing their own quarantine.
- `files-admins`: editor capabilities plus everyone's quarantine, audit log, verification discrepancies and settings access.

**No proxy is trusted by default, not even loopback.** Compose trusts the `proxy` service by name and requires a separate
Files secret on every request carrying identity headers. At startup `storageforge-files init` creates `proxy_auth` once in
`sf-files-data` and writes a private include to `sf-files-proxy-auth`, mounted read-only by nginx, not by Authelia or the scanner.
Rebuild and recreate both Files and its proxy when upgrading. On both the normal and streaming upload routes nginx overwrites
`X-SF-Proxy-Auth` and the `Remote-*` identity headers; it clears them on both hops to Authelia. The app removes the proof before
Flask sees the request. Missing or incorrect proof or an untrusted peer with identity headers gets HTTP 403.

For a separate proxy, set `STORAGEFORGE_FILES_PROXY_HOST` to its name or `STORAGEFORGE_FILES_TRUSTED_PROXIES` to its
space-separated addresses or networks. Set `STORAGEFORGE_FILES_PROXY_SECRET_FILE` to a file owned by the Files account
(mode 0600 or 0400, at least 32 random bytes encoded as hex or base64). Have the proxy overwrite `X-SF-Proxy-Auth` with that
value, never a browser-supplied value, and overwrite all four `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email`
headers from Authelia. Protect the proxy configuration too. Restart both services after rotating the key. Without the secret,
Files refuses to start with a trusted loopback address or network covering one, rejects later DNS changes to loopback, and warns
if relying on a non-loopback address alone. The controller's proxy settings, roles and scoped index tokens do not grant a Files sign-in.

**Access rules: deny by default, even for admins.** The first matching rule decides each operation. Unless a Compose command is shown, run the remaining
`storageforge-files` commands inside the `files` container (or prefix them with `docker compose -f docker-compose.files.yml exec files`).

```sh
storageforge-files rule add --action allow --who group:files-viewers --hosts nas --paths /srv/media --ops read
storageforge-files rule add --action deny --who user:bob --hosts '*' --paths /srv/media/private --ops read --at 0
storageforge-files rule add --action allow --who user:alice --hosts nas --paths /srv/media --ops read,write
storageforge-files rule list
```

Paths match by whole components (`/srv/media` never covers `/srv/media-old`). The folders above an allowed path show only the way
down to it.

**The index.** On the main controller, an admin makes a read token for this SF Files, scoped to the hosts and paths it may read
(`POST /api/files-index/tokens` with `name`, `hosts`, `paths` and `days`; the token is shown once). Make the token file
available privately inside the container and set `CONTROLLER_CERT_SHA256` there to the verified controller certificate digest. Then:

```sh
storageforge-files index set --url https://controller.lan:8443 --token-file token.txt --pin "$CONTROLLER_CERT_SHA256"
storageforge-files index test
```

The controller answers only within the token's scope (`/api/files-index/v1/hosts|listing|search|duplicates`), and SF Files filters
again by each person's rules. **Correcting the index**: give the token `"write_back": true` and,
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
```

Generate the script from `storageforge-indexer/` on the Compose host so the redirect writes locally. Review it before
running it as root on `nas`.

```sh
docker compose -f docker-compose.files.yml exec -T files storageforge-files host-script --root /srv --root /mnt/media > files-access.sh
```

For reads, the Linux host needs Bash, GNU coreutils and findutils. For saves and uploads, also install `flock` (util-linux)
and `python3` with the standard library, including support for `dir_fd` operations and file-descriptor extended attributes.
The helper uses Linux directory file descriptors for atomic replacement. Without these dependencies saves fail closed.
Replacements require readable extended attributes: the helper keeps user attributes, POSIX access ACLs and SELinux labels,
and refuses file capabilities, setuid/setgid files and other unrecognized metadata rather than copying privileges.

The script makes the `sf-files` account, its one `authorized_keys` line (this CA, for this account, only the helper), the helper at
`/usr/local/libexec/storageforge-files-helper`, one sudoers line (checked with `visudo -cf`) and `/etc/storageforge-files/roots`.
`--remove` writes the script that takes it all away. The helper serves only paths under its roots, never through a symlink, never
`/proc`, `/sys`, `/dev`, `/run`, shadow and sudoers files, SSH keys or StorageForge's own folders, and permits writes only through its guarded `write` operation.

**The audit log.** Every read of a file's bytes (view or download) is one entry: who, host, path, size, offset and length, never
content. `storageforge-files audit verify` checks the chain.

## Accessibility

Use the skip link to reach the files. The folder list is a table; check outcomes use words and signs rather than
colour alone. A live region announces results. Text and hex viewers are focusable read-only text boxes.

- Outside text fields, press `/` to focus search or Backspace to go up a folder. Alt+Up also goes up a folder.
- On a tab, use Left/Right to cycle, Home/End for the first/last tab in that pane, or Delete to close it.
- F6 focuses the other pane’s selected tab, or the selected tab when there is one pane. Escape returns focus from a
  document to its tab after dismissing a local operation such as multiple carets. Tab inserts indentation while editing.

These controls have not been tested with a screen reader. See [ACCESSIBILITY.md](../ACCESSIBILITY.md).

## Limits and planned work

Folder creation, general rename and delete, folding, minimap, command palette, configurable shortcuts, quick open,
conflict comparison and merge, additional editors (including image editing), an FTP client and a download
manager are design items, not implemented features here. Upload staging is not a download manager. Office documents have
hex view and download only. A terminal is intentionally out of scope.
