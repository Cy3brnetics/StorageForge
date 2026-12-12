# SF Files: browse, view, edit and move files on every host StorageForge manages

Date: 2026-12-12. A new add-on, asked for by the owner on 2026-12-12, developed on a branch of its own from `proxy` (open question 6)
until the owner says where it lives. It ships as it is developed, with no version of its own, like SF Edge (edge answer 16). File
names are from `proxy` at `4f69c4a`.

**Status (2026-12-12).** This design, with its open questions. Phase 1 (read-only browsing and viewing) is built, not lab-tested:
see *Build order*. Every default below marked **proposal** waits for the owner.

## Intent

The owner's request of 2026-12-12: "Build the file browser / FTP client / file editor." A web page where a person signs in once and
then reaches the files on every host StorageForge manages: browse them, view and download them, edit text and other files, upload,
and move files between those hosts and servers outside through FTP, FTPS and SFTP.

StorageForge already shows files, but only **from the index** (rule 2: views answer from the index, and never open an SSH
connection): `fsbrowse.js` and `/api/fs/browse` list what the last scan saw. SF Files is the other half: it reads and writes the
hosts themselves, live. That is why it is a container of its own, apart from the controller, with its own sign-in and its own
audit, and why it reaches each host through one narrow door made for it.

### The owner's answers (2026-12-12)

1. **What it is** (2026-12-12): "Build the file browser / FTP client / file editor."
2. **Where it runs and who it serves** (later the same day): "separate container and address in the proxy, separate from SF; will
   use Authelia for login like everything else; but instead of managing files it accesses files across the entire SF-managed
   network." So: a container of its own (`storageforge-files`), not part of the controller; its own address, published through
   SF Edge; sign-in through Authelia exactly as the edge controller does it (edge answer 18); white-label as the edge controller is
   (edge answer 19); and what it serves is the files on the hosts, not StorageForge's own management of them (plans, designs and
   shares stay the controller's).
3. **Editors and a download manager** (later the same day): "but it also has built in editors for all file types - and a file
   download manager". Sections *Viewers and editors* and *The download manager*.
4. **Its own editors** (later the same day): "make new editors the ones i have tried in the past kinda suck unless its vscode or
   the OG cloud9 you cant do any worse". SF Files writes its own editors, in plain JavaScript served by the container, to the bar
   of VS Code and the original Cloud9; it does not vendor CodeMirror, Monaco, Ace or the like. Section *The editor engine*.

## Goals

- **One page for every managed host's files.** A host picker over the inventory, a folder browser, a viewer for each kind of file,
  download, and in later phases edit, upload, delete, rename, and transfers to and from outside servers.
- **Its own container, its own address** (answer 2). `storageforge-files`, the Dockerfile's `files` target, with its compose file
  `docker-compose.files.yml`. It runs beside the main controller, on a site, or anywhere that reaches the hosts, and it keeps
  working when the main controller is down (as edge answer 9 asks of the edge controller): it holds what it needs to reach the
  hosts (open question 1).
- **Authelia for sign-in, nothing local** (answer 2, as edge answer 18). No passwords, no security keys of its own. The identity
  headers are believed only from its trusted proxy; the same headers from anywhere else get the request refused. Roles come from
  Authelia groups through a mapping, `files-admins`, `files-editors` and `files-viewers` by default; no mapped group, no access.
- **Deny by default** at every layer: a role, then the access rules (user or group, host, path, operation), then the host's own
  roots. A request no rule allows is refused, and a new install allows nothing until an admin adds a rule.
- **White-label** (as edge answer 19). The page, its error pages and the sign-in portal show the operator's name and logo, or none.
- **Post-quantum where it exists** (the directive of 2026-12-03). Every SSH connection takes the policy `pqpolicy` decides (strict:
  ML-KEM or sntrup761 hybrids only). TLS 1.3 with hybrid groups first on every hop, as the edge controller's stack.
- **Everything audited, by person.** Every read of a file's content, every download and, later, every change is one entry in a
  hash-chained audit log keyed by the Authelia username, and the host's sshd logs the same name (the certificate's key id).
- **What it puts on a host outlives it (rule 16).** The host side is an account, a key line, a small helper and a sudoers line.
  With SF Files gone they do nothing, and a `files-access` step with state `absent` removes them.

## Non-goals

- Managing storage. Pools, shares, mounts, designs and plans stay the controller's. SF Files never writes a plan or a design.
- Answering from the index. That is `fsbrowse.js`; SF Files is live by design, and does not feed the index (the next scan does).
- A file sync client, a WebDAV or SMB server, or a public share-link service. Files reach the browser of a signed-in person only.
- Office suites. See *Viewers and editors* and open question 7.
- Anything on a host beyond the `files-access` step's account, key line, helper and sudoers line.

## Anti-goals (would make it a failure even if it works)

- **A path that escapes.** `..`, a symlink, a bind mount or a race that takes a read or a write outside the roots a host allows.
- **A value that runs as code.** A path, a name or a file's content that reaches a shell, on the host or in the container, as
  anything but data.
- **A key that outlives its use.** SF Files' login on a host is a certificate that lasts minutes, for one account, with a forced
  command; never a standing key that opens a shell.
- **A file's content in a log, an audit row or an error page.** The audit names the host, path, size and digest; never content.
- **A host file served as a page of this origin.** HTML, SVG or script from a host is never rendered as part of the page: inline
  views are sandboxed and typed by their bytes, everything else is an attachment.
- **A way around Authelia.** No local account, no token that stands in for a person, no route that takes identity headers from a
  peer that is not the proxy.

## Architecture

```text
 browser ──https──► proxy (nginx) ──auth_request──► authelia
                       │ Remote-User, Remote-Groups (overwritten)
                       ▼
                    files (storageforge-files): page, API, rules, audit, its own SQLite, its own SSH CA key
                       │ ssh, post-quantum kex, pinned host key, a certificate of minutes for sf-files
                       ▼
     host:  sf-files account ── authorized_keys: cert-authority, principals, forced command ──► sudo storageforge-files-helper
                                                                                                (roots, deny list, no symlinks)
```

**Published through SF Edge** (answer 2). The compose file publishes the proxy on an address the operator chooses (loopback by
default). To reach it from elsewhere it becomes a resource of SF Edge, with its own domain, behind the exit's WAF and an access rule,
like any other service (edge phase 4 is built; the resource's login `authelia` is edge phase 6). The proxy in front of SF Files does
its own forward-auth either way, so SF Files never depends on the exit to keep it closed.

### The container: `storageforge-files`

A new Python package in this repository, `storageforge_files`, with the CLI `storageforge-files` and its own SQLite database. It
imports the edge controller's pieces that are already general and does not copy them: the trusted-proxy check and identity headers
(`storageforge_edge.access`), the Authelia configuration and users file (`storageforge_edge.authelia`), white-label
(`storageforge_edge.brand`), TLS and its server (`storageforge_edge.tls`), private-file helpers (`storageforge_edge.keys`) and the
hash-chained audit (`storageforge_edge.audit`). From the main controller it imports the SSH transport (`remote.Transport`), the
post-quantum key exchange policy (`pqpolicy`) and the SSH certificate builder (`sshca`). It never opens the main controller's
database or vault (as the edge controller does not, edge answer 9).

**The stack** (`docker-compose.files.yml`) mirrors `docker-compose.edge.yml`: `files` (read-only root, `cap_drop: ALL`,
`no-new-privileges`, CPU, memory and PID limits, a tmpfs `/tmp`), `authelia` (pinned by digest, the same image as the edge's), and
`proxy` (nginx, the only published port, TLS 1.3 with hybrid groups first, the neutral error pages). Every hop inside is TLS 1.3 on
an internal certificate only they trust.

**Its own Authelia, by proposal** (open question 8). The simpler correct choice is the edge's pattern again: an Authelia beside it,
configured by `storageforge-files init` through the same `authelia.write()`, `default_policy: deny`, `two_factor` for the files
domain and the mapped groups. A shared Authelia for every StorageForge service (one sign-in across them) needs a cookie domain
over all of them and a configuration the edge controller and SF Files both write; it is better made once, for both, when edge
phase 6 publishes Authelia's portal through an exit.

### Who is asking: identity and roles

Exactly the edge controller's model (edge answer 18), with SF Files' own roles:

| Role | Default group | May |
| :--- | :--- | :--- |
| `viewer` | `files-viewers` | browse, view and download where a rule allows `read` |
| `editor` | `files-editors` | as viewer, and (later phases) edit, upload, rename and delete where a rule allows `write` or `delete` |
| `admin` | `files-admins` | as editor, and the audit log, the settings, the hosts and the rules |

The proxy overwrites `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email` with Authelia's answer. SF Files believes them
only from `STORAGEFORGE_FILES_TRUSTED_PROXIES` (loopback by default; the compose file names its proxy). Any of them from anywhere
else gets the request refused, whatever route it is for. A user in no mapped group gets nothing. Every route is registered with
what it needs, and a route registered with nothing is refused (as in the edge's `web.py`).

### Access rules (deny by default)

An ordered list; the first rule that matches decides; none matching is a refusal.

```json
{"action": "allow", "who": ["group:media", "user:alice"], "hosts": ["nas", "media-*"], "paths": ["/srv/media"], "ops": ["read"]}
```

- `who`: `user:NAME` or `group:NAME`, Authelia's names; `*` is everyone with a role.
- `hosts`: inventory names or shell-style patterns (`*` for every host).
- `paths`: absolute path prefixes, matched by whole components (`/srv/media` covers `/srv/media/a`, never `/srv/media-old`).
- `ops`: `read` (list, stat, view, download), and later `write` (edit, upload, make a folder, rename within a folder), `delete`
  and `transfer` (FTP and the download manager).
- `action`: `allow` or `deny`.

The role is checked first (a viewer is never given `write` by a rule), the rules second, and the host's roots third, on the host,
by the helper. Rules are edited by admins: in phase 1 from the CLI (`storageforge-files rule add|list|remove`), and shown on the
page; a page editor with the edge's plan, review and re-confirm comes with the write phase.

### Reaching the hosts (open question 1)

**Proposed default: SSH over the StorageForge network, with certificates from SF Files' own SSH CA key, to a dedicated account the
`files-access` step makes.** Each connection:

1. SF Files makes a fresh Ed25519 key in memory and a user certificate for it with `sshca.issue`, signed by its CA key: principal
   `sf-files`, valid 5 minutes (backdated 60 s), key id `sf-files:<authelia user>:<serial>`, no extensions (no pty, no forwarding),
   and a `force-command` of the helper.
2. It connects with `remote.Transport`: the key exchange `pqpolicy` allows (strict by default, an exception per host from the
   inventory), the host key pinned from the inventory (`StrictHostKeyChecking=yes`, a known_hosts file of that host's keys alone,
   `-F /dev/null`), `BatchMode`.
3. On the host, `~sf-files/.ssh/authorized_keys` holds one line: `cert-authority,principals="sf-files",restrict,command="sudo -n
   /usr/local/libexec/storageforge-files-helper"` and the CA's public key. The CA is trusted **for that account only**, so a
   certificate from it can never log in as anyone else (sshd's global `TrustedUserCAKeys` would trust it for every account whose name
   is a principal).
4. The request goes on the helper's standard input (one line: an operation word and base64 path), never on a command line, so no
   value is ever parsed by a shell.

| | SF Files' own CA key (proposed) | The main controller's SSH CA | Calling the main controller's API |
| :--- | :--- | :--- | :--- |
| Main controller down | keeps working | no new certificates: stops within minutes | stops |
| What a stolen SF Files can do | log in as `sf-files` on hosts that trust its key, and only run the helper | the same, if the CA scopes it; the controller's CA also opens consoles and scans | whatever the controller's API token allows |
| Keys on the host | one `cert-authority` line for one account | the controller's CA, already trusted host-wide by `ssh-ca-trust` | none new |
| Revocation | remove the line (`files-access` absent), or a new CA key and the step again | the controller's KRL | revoke the token |
| Who the host logs | the Authelia user, in the key id | the same | the controller's scan account |

The recommendation is SF Files' own CA key: it keeps the add-on independent of the controller at run time (edge answer 9's
reasoning), and its reach is narrower by construction (one account, one forced command) than the controller's CA, which is trusted
for consoles. The cost is a second CA, listed in the crypto inventory and in `docs/files.md`. Calling the main controller's API was
rejected: every file read would go through the controller, and its outage would stop SF Files.

### Which identity on the host (open question 2)

**Proposed default: the dedicated account `sf-files`, no password, no shell login, and one sudoers line that lets it run the helper
as root and nothing else.** The helper reads (later writes) as root but only under the host's **roots** (one absolute path a line in
`/etc/storageforge-files/roots`, written by the step; a host with none serves nothing), never through a symlink (each path is
resolved with `realpath -e` and must equal itself; an opened file is checked again through `/proc/self/fd`), never under `/proc`,
`/sys`, `/dev` or `/run`, and never a file on its deny list: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`,
SSH host keys, any `.ssh/` folder, and the StorageForge data, vault and key folders. Reads are capped by the controller and again
by the helper.

The other two ways, and why not by default:

- **root over SSH.** Simplest, and nothing narrows it: one stolen certificate is root on every host.
- **One host account per Authelia user** (the certificate's principal the user's own account; the helper not needed for reads).
  The host's own permissions then decide, which is the most honest model, but every person needs an account on every host, kept in
  step with Authelia, and most homelab files belong to service accounts anyway. A possible later mode, per host.

### Paths

A path is bytes, not text: a name on a Linux host can be any bytes but `/` and NUL, and need not be UTF-8. SF Files keeps a path as
bytes end to end: in the API as URL-safe base64 (`p`) with a display form beside it (`name`, invalid bytes shown as `\xNN`); on the
wire to the helper as base64 again. A path is refused, not repaired, when it is relative, holds NUL, a `.` or `..` component, or is
longer than 4096 bytes; `//` is folded. Prefix checks compare whole components. Symlinks are listed with their target and never
followed: the page offers the target as a path to open, which is checked again like any other.

### Viewers and editors (answer 3)

A **registry**, keyed by the type detected from the file's **first bytes** (magic numbers), with the name's extension used only to
narrow what the bytes allow (a `.png` that does not start with the PNG signature is not an image; a text file named `.json` is JSON
only if it parses). Each entry says how the file is shown, how big it may be, and later which editor writes it:

| Type | View (phase 1, built) | Edit (later, ours) |
| :--- | :--- | :--- |
| Text, code, config | the editor engine, read-only: virtualised lines, line numbers, highlighting for the languages it has a grammar for; up to 8 MiB at once, larger ones in pages | the editor engine |
| Markdown | as text, highlighted | the editor with a rendered preview, rendered by our own converter (no raw HTML passes) |
| JSON, YAML, TOML, INI | as text, highlighted | the editor, validated on the server before save (`json`, PyYAML already a dependency, `tomllib`, `configparser`), the error shown at its line |
| CSV, TSV | as text | a grid of our own, on the same undo model |
| PNG, JPEG, GIF, WebP, BMP, ICO | the image, typed by its signature | rotate, crop, resize on a `<canvas>` |
| SVG | as text (it can hold script: never rendered inline) | the editor |
| PDF | the browser's own viewer, in a sandboxed frame | none |
| Audio, video | the browser's own player, with HTTP range requests | none |
| Archives (zip, tar, gzip, xz, zstd, 7z) | hex | list contents; extract to a folder through a confirm like a plan's (the helper runs `tar` or `unzip` on the host) |
| Office (docx, xlsx, odt, …) | hex, and download | **open question 7** |
| Anything else | hex, 64 KiB pages | our hex editor |

**Every editor saves through one guarded write path** (later phases; open question 3): the file's SHA-256 taken when it was loaded
is sent back with the save, and the helper refuses the write when the file changed since; a copy of the old file is kept first;
the write is a temporary file in the same folder and one rename, keeping owner, group and mode; the audit records who, which
host and path, both digests and sizes; and a file StorageForge manages is warned about or refused (below).

**No CDN, nothing from outside, no editor library** (answer 4). Everything the page uses is ours and served from the container. Should
a small piece that is not an editor ever be worth taking from elsewhere, it is raised as a question first, and only then vendored,
pinned by version and hash, Apache-2.0 compatible, and listed in `THIRD_PARTY_NOTICES.md` and on the page's *Open-source licences*
page. Phase 1 uses none.

**Serving host bytes safely.** Inline views (images, PDF, audio, video) are served from one route that types the response by the
detected type only (never by the name), with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox;
default-src 'none'`, so a file cannot run script as this origin. Anything not on that short list is sent only as an attachment.
Range requests map to the helper's offset and length, so a video seeks without reading the whole file.

### The editor engine (answer 4)

Written from scratch in plain JavaScript (ES modules, no build step, no dependency), served by the container, to the bar the owner
set: VS Code and the original Cloud9. The read-only text viewer of phase 1 is its first slice (the buffer, the virtualised view and
the highlighter), so nothing built now is thrown away.

**The buffer.** A piece table: the original file (read-only, as loaded) and an append-only add buffer, with a balanced tree of pieces
that also keeps each piece's line-break count, so offset-to-line and line-to-offset are O(log n). Large files are loaded in pages of
the original, fetched as they come into view; an edit never copies the file. Snapshots are cheap (the tree is persistent), which
undo, the diff view and the save's "what you are about to write" all use. Line endings (LF, CRLF, CR, mixed), the encoding (UTF-8
with or without a BOM, UTF-16 with a BOM, Latin-1 as the fallback where bytes are not UTF-8) and the indentation (tabs or N spaces,
from the first lines that tell) are detected at load and kept on save unless the person changes them; a file that is not text in any
of them opens in the hex editor instead.

**The view.** Only the lines in view (and a margin) are in the DOM; scrolling reuses them. Long lines are cut into chunks; very
long lines (minified files) are shown up to a limit with a marker. A gutter with line numbers, fold markers and change marks; a
minimap drawn on a `<canvas>` from the highlighter's tokens; the current line, the matching bracket and every occurrence of the word
under the cursor marked.

**Input and accessibility, as VS Code does it.** Typing goes into a hidden `<textarea>` that holds the current line and the selection,
so screen readers read it and IME composition (`compositionstart`/`update`/`end`) works, with the composition shown in place. An
`aria-live` region says what changed for actions that have no text (fold, go to line, find results). Every action has a key
(below) and a command palette entry.

**Editing.** Multiple cursors (Alt+click, Ctrl+D for the next match, Ctrl+Shift+L for all) and column selection (Shift+Alt+drag,
Ctrl+Shift+Alt+arrows); undo and redo grouped by edit (typing, a paste, a multi-cursor change, a replace-all are each one step, with
the cursors restored); find and replace with case, whole word, regular expressions (JavaScript's, with a time limit per search on a
worker) and in-selection; go to line; bracket matching and auto-closing pairs; auto-indent from the language's rules;
comment and uncomment; move and copy lines; code folding by indentation and by the grammar's blocks.

**Highlighting.** An incremental tokenizer: each line is tokenised from the state the previous line ended in, and an edit re-tokenises
from that line until a line ends in the same state as before, so typing in a 100 000-line file costs a few lines. A grammar is a
small table of states and regular expressions per language (ours, in the TextMate spirit, not TextMate grammars). The first
languages are the ones a homelab is made of: shell, YAML, JSON, TOML, INI, nginx, systemd units, Dockerfile, compose (YAML with its
keys), Python, JavaScript, Markdown, SQL and HCL. A language is picked from the name, the first line (`#!`, `---`) and the content.

**The workspace (Cloud9's shape).** A file tree across every host the person may read, tabs, and panes split side by side or above
and below; a tab remembers its host, path and the hash it was loaded with. A **diff view** (two panes, or inline) shows the file on
disk against the buffer, and is what a save shows before it writes; it is also how a conflict (the file changed on the host) is
resolved. A **keybinding map** with VS Code's defaults, which a person can change and keep in the browser. A **command palette**
(Ctrl+Shift+P) and quick open (Ctrl+P) over the hosts' files the person has opened or browsed.

**The other editors are ours too** and live in the same workspace, tabs and panes, with the same undo model (a snapshot per step)
and the same guarded save: the image editor, the CSV grid, the hex editor, the Markdown preview, and structured config with
validation.

**An integrated terminal** is Cloud9's, and is **open question 10**: it is a shell on a host, which is a security boundary of its own
(the controller already has a console with a fresh password and audit; SF Files' account can run only its helper).

**Tests.** The buffer by properties with Hypothesis (already in the `test` extra): random edit sequences against a plain string,
line counts and offsets, undo to every snapshot, CRLF and surrogate pairs at piece boundaries; its JavaScript run in Node where Node
is installed (the tests skip otherwise). The tokenizer by a corpus of files per grammar, each with its expected tokens, and by
re-tokenising after random edits against tokenising from scratch. Input, IME composition, selection, multi-cursor and the screen
reader's textarea in Chromium through Playwright (the heavy block).

### Edits and destructive operations (open question 3, later phases)

- **Conflict check:** the SHA-256 at load is a precondition of the save, checked by the helper on the host in the same run as the
  write, so a change made in between is never overwritten silently.
- **A backup copy:** the old file goes to the host's one trash (concepts rule 9: `.storageforge-trash/<date>/<the whole path>`), so
  nothing SF Files replaces or deletes is gone. Proposal: kept as long as the host's trash keeps anything.
- **The audit:** who (Authelia user), host, path, operation, old and new digest and size, outcome. Never content.
- **Files StorageForge manages:** the controller knows what it put on a host (`agentfiles.py`, deployed scripts, `smb.conf`,
  `/etc/exports`, fstab, units and timers it wrote, the trees `/etc/storageforge*` and `/var/lib/storageforge*`); a hand edit to one is
  drift. Proposal: SF Files refuses to write those paths (a deny list the inventory carries from the controller), and warns on
  files under a share's or a job's path. An admin cannot override it from the page.
- **A fresh second factor before a destructive operation** (delete, overwrite without a matching hash, extract over files): the
  edge's re-confirm, a TOTP code or a security key handed to Authelia's second-factor API (`authelia.Elevation`). Proposal: yes for
  delete and for overwriting a file another person changed; no for an ordinary save.

### The FTP client (open question 4, later phase)

- **Protocols:** SFTP (OpenSSH's `sftp`, the PQ policy applied as to every ssh), FTPS with explicit TLS (`AUTH TLS`), and plain FTP
  only for an address an admin marks as allowed, since it sends the password in the clear.
- **Outside credentials:** kept in SF Files' own database, encrypted with a key in its data volume (as the edge keeps its secrets),
  per server and owned by the person who added them or shared with a group; never sent back to the browser once saved.
- **Where the bytes go:** proposal: a transfer between an outside server and a managed host runs **on the host** (its `curl`, which
  speaks FTP, FTPS and SFTP, or `sftp`), so the data does not hairpin through the container, with the credentials handed on standard
  input and never on a command line; the container streams only to and from a browser. The alternative, streaming through the
  container, is simpler to monitor but doubles the traffic and puts SF Files' bandwidth in every transfer.

### The download manager (answer 3, later phase)

A queue of downloads, owned per person, shown with progress and history:

- **From a URL** (HTTP, HTTPS) or **an outside server** (FTP, FTPS, SFTP through the FTP client's saved servers) to a chosen managed
  host and folder; and **from a managed host to the browser** (a plain download, resumable through range requests).
- **Pause and resume** (HTTP `Range`, FTP `REST`), **retries** with backoff (5 tries, 30 s doubling to 15 min, proposal), a
  **bandwidth limit** per download and overall, a **parallelism limit** (3 at once per person, 8 overall, proposal), and an optional
  **SHA-256** given by the person, checked before the file is moved into place.
- **Where it runs:** proposal: on the target host, with `curl` started by the helper (`--limit-rate`, `-C -` to resume, `--proto
  =https,http,ftp,ftps,sftp`, `--max-redirs 5`), writing to a temporary name in the target folder and renamed only when complete
  and checked. The data never passes through the container. The container keeps the queue, starts and polls each run, and
  records it in the audit.
- **SSRF:** a download may not reach an internal or metadata address unless an admin allows that destination: loopback,
  link-local (`169.254.0.0/16`, `fe80::/10`, which holds cloud metadata), RFC 1918, CGNAT, ULA, multicast, and the host's own
  addresses. Because the fetch runs on the host, the check runs there too: the container resolves the name and checks every address,
  then hands `curl` that exact address with `--resolve host:port:address`, so DNS cannot change the answer between the check and the
  connection; redirects are followed by the container, not `curl` (`--max-redirs 0`), so each new location is checked the same way.
- **Ownership and audit:** a person sees and controls their own downloads; an admin sees all. Each start, pause, resume, failure and
  completion is an audit entry with the URL's scheme and host (never its query string or credentials), the target, size and digest.

### The host step: `files-access`

A main-controller plan step (`steps_files.py`), so it goes through the controller's plans, checks, signed deploy and audit, and the
deploy wizard (open question 5) puts it in its plan. It looks before it acts and reports with no flags (rule 7):

- `present`: the system account `sf-files` (no password, shell `/bin/sh` for the forced command, home
  `/var/lib/storageforge-files`); its `authorized_keys` with the one `cert-authority` line; the helper at
  `/usr/local/libexec/storageforge-files-helper` (root, 0755); `/etc/sudoers.d/storageforge-files` (checked with `visudo -cf` before
  it is moved into place); `/etc/storageforge-files/roots`. A rerun with the same CA and roots changes nothing.
- `absent`: all of it removed, the account last.

The helper is whole by itself (rule 16 and release rule 2): bash and coreutils/findutils, nothing of StorageForge's. In phase 1 it
has three operations, `list`, `stat` and `read`; it has no operation that writes.

### Installing it (open question 5)

- **From the main controller (preferred, as edge answers 10 and 12):** a wizard picks where the container runs and which hosts get
  `files-access` with which roots, and makes one plan. It hands SF Files its inventory: for each host its name, SSH address and port
  (its `sfnet` address when it has one), the pinned host keys from the controller's `hostkeys`, and its key-exchange mode and
  exception from `pqpolicy`, as a JSON document signed with the controller's key, which `storageforge-files inventory import` checks.
  Proposal: refreshed by the same wizard when hosts change, never pulled at run time.
- **Standalone:** `docker compose -f docker-compose.files.yml up -d`, then `storageforge-files host add NAME --address A --host-key
  'ssh-ed25519 …' --root /srv` per host, and the host step's script, downloaded from the controller or written by
  `storageforge-files host-script`, run there by hand. Built in phase 1: `host add|list|remove` and `inventory import` of an
  unsigned document (the signature comes with the wizard).

### Data

Its own SQLite database (`/var/lib/storageforge-files/files.db`), migrations counted in `PRAGMA user_version`:

```
files_settings(key PK, value)                                   -- role mapping, brand, the domain
files_hosts(name PK, address, port, user, host_keys_json, kex_mode, kex_until, roots_json, added_at, added_by, updated_at, updated_by)
files_rules(position PK, rule_json, updated_at, updated_by)     -- ordered; no row matching means deny
files_audit(...)                                               -- hash-chained, append-only, as edge_audit
```

Every table is in `storageforge_files.backup.TABLES`, which a test checks against the schema. The CA key and the audit key are files
in the data volume, 0600. A backup command (age, as the edge's) comes with the write phase.

## Build order

Each phase is its own commits with unit tests, and each is *built, not lab-tested* until the lab tier runs.

1. **Read-only** (built, not lab-tested, 2026-12-12): the package, CLI, image target, compose file, the trusted-proxy identity and
   group-to-role mapping, the rules, the database and audit, the transport interface with its SSH implementation and a fake, the
   helper's `list`, `stat` and `read`, the `files-access` step, the page (host picker, folder browser, the viewer registry with text,
   image, PDF, audio/video and hex, download with ranges), `docs/files.md`. The text viewer is the editor engine's first slice: the
   piece table read-only, the virtualised view and the highlighter with its first grammars.
2. **Writes:** the guarded write path (hash check, trash copy, audit, managed-file refusal), make folder, rename, upload, delete
   with re-confirm; rules edited on the page.
3. **The editor engine** (answer 4): the piece table with editing, undo, multiple cursors, find and replace, folding, the grammars,
   minimap, palette, keybindings, split and diff views, the workspace with tree, tabs and panes; saving through phase 2's path. Tests
   as in *The editor engine*.
4. **The other editors:** structured config with validation, Markdown with preview, the CSV grid, image edits, archive listing and
   extract, the hex editor.
5. **The FTP client:** saved servers, browse, transfers to and from managed hosts.
6. **The download manager:** the queue, runs on hosts, SSRF checks, resume, limits, checksums.
7. **The wizard and the signed inventory** from the main controller; publishing through an exit as an SF Edge resource.
8. **Lab tier:** a host with roots and a deny list, a symlink race, a non-UTF-8 tree, a large file, the main controller stopped.

Writes come before the editors because every editor saves through them, and before the FTP client and the download manager because
both write to hosts through the same path; that path is the one that needs the owner's answers first (question 3).

## Open questions for the owner

1. **How it reaches hosts.** Proposal: SSH with short-lived certificates from SF Files' own CA key, trusted on each host for the
   `sf-files` account only (`cert-authority` in its `authorized_keys`), so it works with the main controller down. Alternatives:
   the main controller's SSH CA (stops when the controller is down), or the controller's API (every read through the controller).
2. **Which identity on a host.** Proposal: the `sf-files` account, which may run only the helper, as root, under the host's roots,
   never through symlinks, with a fixed deny list (shadow, sudoers, SSH keys, StorageForge's own folders). Alternatives: root over SSH;
   one host account per Authelia user. And the rules: proposal as in *Access rules* (first match, deny by default, by user or group,
   host, path prefix and operation). Which roots should a new host get by default: none (proposal), or `/srv`, `/mnt`, `/home`?
3. **Edits.** Proposals: hash at load, checked on the host at save; the old file to the host's trash; audit by Authelia user with both
   digests; writes to files StorageForge manages refused; a fresh second factor for delete and for overwriting someone else's change,
   not for an ordinary save. How long should copies in the trash be kept?
4. **FTP client.** Proposals: SFTP and FTPS, plain FTP only for addresses an admin allows; credentials in SF Files' own database,
   encrypted; transfers run on the managed host, not through the container.
5. **Install path.** Proposal: from the main controller's wizard (preferred), with a signed inventory document of hosts, pinned host
   keys and key-exchange exceptions; standalone with `host add` and the step's script run by hand.
6. **Which branch.** Proposal: `proxy`, since its address comes through SF Edge and it imports `storageforge_edge`. It would also
   work on `main` if the edge's shared modules (access, Authelia, brand, TLS, audit) moved there; that is a larger change.
7. ~~**Editor libraries.**~~ Answered on 2026-12-12: our own editors, no editor library (answer 4). Still open: **office
   documents.** Faithful editing of docx, xlsx and odt needs a document server, Collabora Online (MPL-2.0) or OnlyOffice Docs
   (AGPL-3.0), each a container of its own with a gigabyte or more of memory, and writing our own is beyond the editor engine.
   Proposal: view as hex and download only, and revisit if you want one of them as an optional companion container.
8. **One Authelia or one each.** Proposal: SF Files runs its own beside it, as the edge controller does, for now; a shared one for
   every StorageForge service (single sign-on across them) once edge phase 6 publishes the portal.
9. **The download manager.** Proposals: downloads run on the target host with `curl`; internal and metadata addresses refused
   unless an admin allows them, checked by the container and pinned with `--resolve`; 5 retries with backoff; 3 at once per person,
   8 overall. Should a download from a managed host to a browser count against the same limits?
10. **An integrated terminal** (Cloud9 has one). It would be a shell on a host from SF Files, a security boundary of its own beside the
   controller's console. Proposal: not in SF Files; the controller's console stays the one way to a shell.
