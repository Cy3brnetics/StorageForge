# SF Files: one library of every file on every host StorageForge manages

Date: 2026-12-12. A new add-on, asked for by the owner on 2026-12-12. It lives on **`main`** (answer 13); it was first built on a
branch from `proxy` (kept as `files-on-proxy`) and ported. It ships as it is developed, with no version of its own, like SF Edge
(edge answer 16). File names are from `main` at `8cfc017`.

**Revision (2026-12-12, second pass).** The first pass of this design (`6eee605f`) made SF Files a live file browser that lists
folders over SSH and never uses the index. The owner's answers 6 to 8 say otherwise: SF Files browses **StorageForge's index**,
which is what makes it fast and network-wide, then checks **the one folder in view** against its host, and touches a host for a
file only when someone opens, edits or downloads it. This revision changes the browsing model, adds the library (Spacedrive is the
model, answer 5), the image editor, the decisions on the terminal and on office documents (answers 5 and 9), and keeps what still
holds of the first pass: the container, Authelia, the rules, the narrow door to the hosts, paths as bytes, our own editors, the
guarded write path, the FTP client and the download manager.

**Status (2026-12-12).** This design, with its open questions. Phase 1 (the read-only, index-first explorer) is built, not
lab-tested, on this branch ([docs/files.md](../../files.md)): see *Build order*. Every default below marked **proposal** waits for the owner.

## Intent

A web page where a person signs in once (Authelia) and sees **one library of every file on every host StorageForge manages**,
browsed from StorageForge's index so it is fast and covers the whole network, checked live against the host for the folder in view,
with our own editors for every kind of file, an FTP client, and a download manager. It is closer to Spacedrive than to a web FTP
client, and it has no terminal.

### The owner's answers (2026-12-12)

In the order they came, verbatim, with what each decides.

1. "build the file browser / ftp client / file editor"
   The three things it is.
2. "separate container and address in the proxy separate from SF - will use Autheilia for log in like everything else but
   instead of manage files it accesses files across the entire sf managed network"
   A container of its own (`storageforge-files`), not part of the controller; its own address, published through SF Edge; sign-in
   through Authelia exactly as the edge controller does it (edge answer 18); white-label as the edge controller is (edge answer 19).
   It serves the files on the hosts; plans, designs and shares stay the controller's.
3. "but it also has built in editors for all file types - and a file download manager"
   Sections *Viewers and editors* and *The download manager*.
4. "make new editors the ones i have tried in the past kinda suck unless its vscode or the OG cloud9 you cant do any worse"
   Our own editors, to the bar of VS Code and the original Cloud9; no CodeMirror, Monaco, Ace or other editor library.
   Section *The editor engine*.
5. "photopea for photo to - dosnt have to be full photoshop but close - no terminal this is just gonna be closer to spacedrive"
   An image editor of Photopea's class, our own (section *The image editor*); **no terminal, ever** (decided, out of scope); and
   Spacedrive is the model for the whole (section *The library*).
6. "search is handled by SF obvously so its fast and network wide"
   Search is always StorageForge's own network-wide search, through the main controller. SF Files never crawls.
7. "and the "ftp" browser is really browseing the database until a user edits a file then it opens the one file"
   Browsing is the index. A host is reached for one file, when it is opened, edited or downloaded.
8. "use the database to make it fast then index the one folder the user is looking at over ssh or sftp to check the database is
   acureate"
   A folder renders from the index at once, then that one folder (not recursively) is listed live on its host and the view is
   corrected in place. Section *Browsing: index first, then the folder in view*.
9. "ignore office files - markdown is fine and other open doc standards"
   No editing of Office formats (docx, xlsx, pptx) and no Collabora or OnlyOffice beside it: an Office file is a file (download,
   hex view, its size and dates). Document editing is Markdown with a live preview, and the other open text document formats in the
   same engine: AsciiDoc, reStructuredText, Org, HTML (as source, preview sandboxed), plain text, and CSV/TSV in a grid. Whether
   OpenDocument (`.odt`, `.ods`) counts as an "open doc standard" here and gets more than download was open question 9 (answer 12 (b): download only).
10. "they get ran thru SF and new file uploads get scanned for viruses before copying to the final host"
   Downloads (from URLs and the FTP client) and new uploads are fetched or received on the StorageForge side, staged there,
   virus-scanned, and only clean files are copied to the target host; anything flagged or unscannable is quarantined and never
   copied. This replaces the first pass's "downloads run on the target host". Section *Staging and virus scanning*.
11. "sf files container"
   (Asked where staging and scanning happen.) In the SF Files container: it stages, runs its own ClamAV (`clamd` and `freshclam`)
   and keeps the quarantine, so uploads and downloads keep working with the main controller down.
12. "that all sounds good so far"
   (Given in reply to four proposals, which are decided by it.) (a) A folder verify **does** send its corrections back to
   StorageForge's index, recorded the way `agentfiles.py` records the agent's disagreements with a scan (this overrules the
   proposal that phase 1 corrects nothing; section *Writing a verified folder back to the index*). (b) OpenDocument (`.odt`, `.ods`)
   is download-only, like Office. (c) Editor saves of non-text files are scanned, text saves are not (configurable). (d) Copies and
   moves between hosts inside the managed network are not scanned; anything entering from outside always is.
13. "file browser goes to main"
   SF Files moves from the `proxy` branch to `main`. On `main` it runs on its own, with its own nginx and Authelia
   (`docker-compose.files.yml`); being published through SF Edge applies only where `proxy` is installed. What it took from the
   edge controller is now `storageforge_common` on `main` (section *Shared with SF Edge*).
14. "authelia will be ported to the main branch"
   Authelia's support (the edge's `authelia.py` and the trusted-proxy identity of its `access.py`) comes to `main` in a port of
   its own. Until it lands, SF Files keeps what it needs of it behind one temporary adapter, `storageforge_files/authn.py`, and no
   shared Authelia or identity module is written beside it (section *Authentication: one adapter*).

## Goals

- **One library, every host** (answers 2, 5). One sidebar of every managed host (and later FTP and SFTP locations), paths written
  `host:/path`, the same views over all of them. Section *The library*.
- **Fast and network-wide because it is the index** (answers 6 to 8). Folder views and search come from StorageForge's file index
  through the main controller; nothing is crawled by SF Files.
- **Accurate where someone is looking** (answer 8). The folder in view is listed live, alone, and the difference from the index is
  shown in place, with when the index last saw it.
- **A host touched for one file at a time** (answer 7): open, edit, download, and (later) save, upload, copy and move.
- **Its own container, its own address** (answer 2). `storageforge-files`, the Dockerfile's `files` target, with its compose file
  `docker-compose.files.yml` mirroring the edge's.
- **Authelia for sign-in, nothing local** (answer 2, as edge answer 18). Identity headers believed only from its trusted proxy;
  roles from groups (`files-admins`, `files-editors`, `files-viewers` by default); no mapped group, no access.
- **Deny by default** at every layer: the role, the access rules (user or group, host, path, operation), the controller token's
  scope, and the host's own roots.
- **Our own editors and image editor** (answers 3 to 5), with no editor library, to the bar the owner set.
- **White-label** (as edge answer 19), **post-quantum where it exists** (the directive of 2026-12-03), **everything audited by
  person**, and **what it puts on a host outlives it** (rule 16).

## Non-goals

- **A terminal** (answer 5). Not now, not later: the controller's console stays the one way to a shell.
- **Office documents** (answer 9). No Office editing, no document server.
- **Its own crawler or search index.** Search and folder contents come from StorageForge (answer 6). SF Files keeps only small
  caches (open question 6) and its verify results.
- **Managing storage.** Pools, shares, mounts, designs and plans stay the controller's. SF Files never writes a plan or a design.
- **Peer-to-peer.** Spacedrive syncs libraries between devices peer to peer; SF Files has one library (the controller's index) and
  reaches hosts over StorageForge's own SSH and the StorageForge network (`sfnet`), never a P2P protocol of its own.
- A sync client, a WebDAV or SMB server, or a public share-link service. Files reach the browser of a signed-in person only.

## Anti-goals (would make it a failure even if it works)

- **A path that escapes**: `..`, a symlink, a bind mount or a race that takes a read or a write outside the roots a host allows.
- **A value that runs as code**: a path, a name or a file's content that reaches a shell, on the host or in the container, as
  anything but data.
- **A view that shows what a rule hides**: an index answer, a search hit, a duplicate or a thumbnail of a path the person's rules do
  not allow.
- **A key that outlives its use**: SF Files' login on a host is a certificate that lasts minutes, for one account, with a forced
  command; never a standing key that opens a shell.
- **A file's content in a log, an audit row or an error page.** The audit names the host, path, size and digest; never content.
- **A host file served as a page of this origin**: HTML, SVG or script from a host never runs as part of the page.
- **A way around Authelia**: no local account, no token that stands in for a person, no route that takes identity headers from a
  peer that is not the proxy.
- **A crawl**: a verify that walks a tree, a prefetch that fans out, or anything else that turns browsing into a scan.

## Architecture

```text
 browser ──https──► proxy (nginx) ──auth_request──► authelia
                       │ Remote-User, Remote-Groups (overwritten)
                       ▼
                    files (storageforge-files): page, API, rules, audit, its own SQLite, its own SSH CA key
                       │                                              │
                       │ https, scoped read token                    │ ssh, post-quantum kex, pinned host key,
                       ▼                                              ▼ a certificate of minutes for sf-files
       main controller: /api/files-index/v1/*            host: sf-files ── forced command ──► storageforge-files-helper
       (hosts, folder listing, search, duplicates,                  (one folder, one stat, one file; roots, deny list,
        read only, limited to the token's scope)                     no symlinks followed)
```

Two ways out of the container, for two different things:

| | The main controller's index | The host itself |
| :--- | :--- | :--- |
| What for | browsing, search, duplicates, sizes, the library's views | verifying the folder in view; opening, downloading (later saving, copying) one file |
| How | HTTPS to the controller with a read token scoped to SF Files (section *The index client*) | SSH over sfnet with a short-lived certificate to the `sf-files` account, which can only run the helper (section *Reaching the hosts*) |
| When the other side is down | no browsing from the index and no search (open question 6: a cached copy); verifying and opening still work | the index view stays, marked "could not check"; the file cannot be opened |

**Published on its own, or through SF Edge where it is installed** (answers 2 and 13). The compose file publishes its proxy on an
address the operator chooses (loopback by default): a LAN or VPN address on `main`. Where the `proxy` branch is installed, it can
become a resource of SF Edge instead, with its own domain, behind the exit's WAF and an access rule. The proxy in front of SF Files
does its own forward-auth either way, so it never depends on an exit to keep it closed.

### The container: `storageforge-files`

A new Python package in this repository, `storageforge_files`, with the CLI `storageforge-files` and its own SQLite database. It
takes the hash-chained audit, private key files, white-label checks and TLS with its server from **`storageforge_common`** (section
*Shared with SF Edge*), and who is asking and the Authelia configuration from **one adapter of its own**, `authn.py` (section
*Authentication: one adapter*).
From the main controller it imports the SSH transport (`remote.Transport`), the post-quantum key exchange policy (`pqpolicy`) and
the SSH certificate builder (`sshca`). It never opens the main controller's database or vault; it reads the index only through
the controller's read API.

**The stack** (`docker-compose.files.yml`), hardened as the other StorageForge stacks: `files` (read-only root, `cap_drop: ALL`,
`no-new-privileges`, CPU, memory and PID limits, a tmpfs `/tmp`), `authelia` (pinned by digest), and `proxy` (the `filesproxy`
target, from the same nginx build as the main proxy, which now carries `auth_request`)
(nginx, the only published port, TLS 1.3 with hybrid groups first, neutral error pages). Every hop inside is TLS 1.3 on an internal
certificate only they trust.

**Its own Authelia, by proposal** (open question 12), configured by `storageforge-files init`; a shared one for every StorageForge
service once main's Authelia port (answer 14) and edge phase 6 make one possible.

### Authentication: one adapter (answer 14)

Everything SF Files takes from Authelia is in `storageforge_files/authn.py`, **temporary until main's Authelia port lands**; then
that file is the only one to change. Its interface, which `web.py`, `cli.py` and the tests use:

| Name | What it is |
| :--- | :--- |
| `ROLES`, `PERMISSIONS`, `DEFAULT_GROUPS` | SF Files' roles (admin, editor, viewer), what each may do, the groups they come from |
| `HEADERS`, `AccessError` | the identity headers the proxy sets; the refusal of a request carrying them wrongly |
| `trusted(spec=None, *, secret_file=None)` | named and fixed peers and the Files proxy proof; no trust by default |
| `identity(environ, headers, trusted, groups_to_roles)` | `{username, groups, role, permissions, name, email}`, None without identity headers, `AccessError` from an untrusted peer or for malformed values |
| `client_address(environ, headers, trusted)` | the browser's address (the proxy's `X-Forwarded-For`, only from a trusted peer) |
| `parse_mapping(text)`, `mapping(conn)` | the group to role mapping, given or kept (`role_groups`) |
| `folder(data_dir)`, `write_config(where, domain, port, groups_to_roles, display_name, tls_dir)` | Authelia's configuration for the compose file: file users with argon2id, `default_policy: deny`, `two_factor` for the domain and mapped groups, the `files_session` cookie, TLS on the internal pair |
| `list_users`, `add_user`, `set_password`, `remove_user`, `AutheliaError`, `MIN_PASSWORD` | the users file: the break-glass way in |

**What the adapter expects from main's Authelia port**, to be checked when it lands: identity from `Remote-User`, `Remote-Groups`,
`Remote-Name` and `Remote-Email` believed only from configured trusted peers and refusing the request otherwise, with a caller's
own roles and permissions; a trusted-proxy set from a service's own environment variable, names resolved again from time to time;
Authelia configuration for a service of its own (domain, port, mapped groups, session cookie name, TLS files); and the users file
(argon2id with Authelia's own parameters) with add, password, remove and list. Phase 1 does not need the second-factor API
(re-confirm); the write phase will.

### Shared with SF Edge: `storageforge_common` (answer 13)

The parts of the edge controller SF Files uses that are not Authelia were written into `storageforge_common` on `main`, with the
same behaviour and every edge name made a parameter: `audit`, `keyfiles`, `brand` and `tls`. **The edge is not touched** (it is not
on `main`). When `main` is next merged into `proxy`, the edge should switch to the shared package and delete its own copies, each old
name kept as an alias (rule 4). The mapping, mechanically:

| `storageforge_edge` (proxy) | becomes |
| :--- | :--- |
| `audit.append(conn, key, …, detail)` / `verify(conn, key)` / `tail(conn, limit)` | `storageforge_common.audit.append(…, table='edge_audit')` / `verify(…, table='edge_audit')` / `tail(…, table='edge_audit')`; `GENESIS`, `AuditError` the same |
| `keys.write_private(path, data)` | `storageforge_common.keyfiles.write_private(path, data)` |
| `keys.read_private(path, limit)` | `storageforge_common.keyfiles.read_private(path, limit)`, which raises `KeyFileError`; the edge's alias catches it and raises `EdgeSignError`, as its callers and tests expect |
| `brand.MAX_IMAGE`, `MAX_NAME`, `PNG_MAGIC`, `ICO_MAGIC`, `BrandError`, `transparent_png`, `ico_of_png`, `check_name`, `check_image`, `decode`, `fingerprint_of` | the same names in `storageforge_common.brand` |
| `brand.get(conn)` | `common.brand.get(lambda k: store.get_setting(conn, k))` |
| `brand.public(conn)` | `common.brand.public(get(conn))` |
| `brand.set_(conn, display_name, logo, favicon)` | `common.brand.set_(lambda k, v: store.set_setting(conn, k, v), display_name, logo, favicon)` |
| `brand.write_portal_assets(conn, folder)` | `common.brand.write_portal_assets(get(conn), folder)` |
| `tls.CERT`, `KEY`, `INTERNAL_CERT`, `INTERNAL_KEY`, `DAYS`, `HYBRIDS`, `SERVER_GROUPS`, `HANDSHAKE_TIMEOUT`, `REQUEST_TIMEOUT`, `MAX_CONNECTIONS`, `TlsError`, `load_cert`, `fingerprint_of`, `colons`, `use`, `info`, `server_context`, `TlsServer`, `make_server`, `check` | the same names in `storageforge_common.tls` |
| `tls.names_here(extra)` | `common.tls.names_here(extra, env='STORAGEFORGE_EDGE_TLS_NAMES')` |
| `tls.tls_dir(data_dir)` | `common.tls.tls_dir(data_dir, env='STORAGEFORGE_EDGE_TLS_DIR')` |
| `tls.make_self_signed(folder, names=None, …)` | `common.tls.make_self_signed(folder, names or names_here(…), …)` (names is required there) |
| stays the edge's | `tls.INTERNAL_NAMES`, `tls.statement`, `tls.check_statement`, `tls.keep_check`, `tls.NS_TLS`, and the whole hybrid key of `keys.py` |
| `access.*`, `authelia.*` | not in `storageforge_common`: they map to main's Authelia port when it lands (answer 14), as SF Files' `authn.py` will |

The optional parameters the `files-on-proxy` branch added to the edge's `access`, `audit` and `authelia` (roles and permissions,
the trusted-proxy variable, the audit table, the cookie and `made_by`) are not on `proxy` itself; they are what the shared package
and the adapter take as parameters, so a merge needs none of them in the edge.

### Who is asking: identity and roles

Exactly the edge controller's model (edge answer 18), with SF Files' own roles:

| Role | Default group | May |
| :--- | :--- | :--- |
| `viewer` | `files-viewers` | browse, search, view and download where a rule allows `read` |
| `editor` | `files-editors` | as viewer, and (later phases) edit, upload, rename, copy, move and delete where a rule allows `write`, `delete` or `transfer` |
| `admin` | `files-admins` | as editor, and the audit log, the settings, the hosts and the rules |

The proxy overwrites `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email` with Authelia's answer. SF Files believes them
only from `STORAGEFORGE_FILES_TRUSTED_PROXIES` or `STORAGEFORGE_FILES_PROXY_HOST` (neither by default), with the proof in
`X-SF-Proxy-Auth` when `STORAGEFORGE_FILES_PROXY_SECRET_FILE` is set (required for loopback; always set by Compose).
An untrusted peer or failed proof gets the request refused, whatever route it is for. Every route is registered with what it needs, and a route registered
with nothing is refused (as the edge's `web.py`).

### Access rules (deny by default)

An ordered list; the first rule that matches decides; none matching is a refusal.

```json
{"action": "allow", "who": ["group:media", "user:alice"], "hosts": ["nas", "media-*"], "paths": ["/srv/media"], "ops": ["read"]}
```

- `who`: `user:NAME` or `group:NAME`, Authelia's names; `*` is everyone with a role.
- `hosts`: inventory names or shell-style patterns (`*` for every host).
- `paths`: absolute path prefixes, matched by whole components (`/srv/media` covers `/srv/media/a`, never `/srv/media-old`).
- `ops`: `read` (browse, search, list, stat, view, download), and later `write`, `delete` and `transfer`.
- `action`: `allow` or `deny`.

The role is checked first (a viewer is never given `write` by a rule), the rules second, and the host's roots third, on the host.
**The rules apply to the index too**: a folder listing, a search hit, a duplicate group, a recent file or a thumbnail is shown only
for paths the person may `read`. A folder that is not itself readable but holds readable folders below is shown as a way down
(its name only), so a person allowed `/srv/media` can walk to it from `/`. Rules are edited by admins: in phase 1 from the CLI
(`storageforge-files rule add|list|remove`) and shown on the page; a page editor with the edge's review and re-confirm comes with
the write phase.

## The library (answer 5: Spacedrive is the model)

What the page is, in Spacedrive's terms, with StorageForge's index as the library:

- **One sidebar of every location.** Every managed host SF Files knows, from its inventory, with whether the controller's index has
  it and when it was last scanned; later the saved FTP and SFTP servers as locations of their own. A path is shown and pasted as
  `host:/path`.
- **Views.** A list (name, size, modified, type, the index's scan time), a grid of tiles, and a media view (images and video large,
  thumbnails first); the choice is kept per person in the browser. Breadcrumbs, back and forward, type-ahead.
- **Search** is StorageForge's (answer 6): the controller's `/api/search` engine, network-wide or within the current host or folder,
  with its filters (name glob, size, type, extension, age), filtered by the person's rules. Results open in the same views.
- **Recent and favourites.** Files the person opened and folders they starred, per person, in SF Files' database (later phase).
- **Tags** (later phase): a tag is a name and a colour on `host:/path`, per library, in SF Files' database; a file moved outside SF
  Files loses its tag until a matching name and size is found by the next scan (by proposal; the index has no file identity that
  survives a move, which is open question 10).
- **Saved views and smart folders** (later phase): a saved search (the controller's query with its filters) or a saved set of
  locations, shown in the sidebar and run again when opened.
- **Duplicates across hosts.** The controller already finds them: whole folders by name and structure (`folders.duplicate_folders`)
  and files by checksum (`/api/dupes`). A duplicates view over both, filtered by rules, with "open both" and (later) "keep one" as a
  transfer job.
- **Thumbnails** (later phase; where they are made is open question 7). Proposal: made in the container from the one file, on
  first view, cached in SF Files' data volume with a size limit, keyed by host, path, size and mtime, never made by a crawl.
- **Copy and move between hosts** (later phase): a transfer job, on the same queue as the download manager (section *Jobs*), run
  on the hosts with the bytes going host to host over SSH, never through the browser.

## Browsing: index first, then the folder in view (answers 7 and 8)

**1. The index answers at once.** Opening `host:/path` asks the controller for that folder from its index (the same data as the
controller's `fsmap.listing`): folders with their sizes, files with size, mtime and symlink target, the mount the folder lives on,
and when that mount was last scanned. The view renders immediately from it.

**2. Then that one folder is checked on its host.** SF Files asks the host's helper to list **that folder alone, not recursively**:
for each entry its name (bytes), type, size, mtime and symlink target, no more than the cap. It is diffed against the index's
listing by name, and the view is updated in place:

| State | Meaning | Shown as |
| :--- | :--- | :--- |
| `same` | in both, same type, size and mtime (mtime to the second) | as it was |
| `new` | on the host, not in the index | added, marked *new since the scan* |
| `gone` | in the index, not on the host | kept, struck through, marked *gone since the scan* |
| `changed` | in both, but the type, size or mtime differ | the host's values, marked *changed*, the index's in its tooltip |
| `unchecked` | the listing was truncated before this entry, or the index's list was cut (the controller returns at most 10 000 entries a folder) | as the index has it, marked *not checked* |

and the folder itself gets one of:

| Folder state | When |
| :--- | :--- |
| `checking` | the verify is queued or running |
| `verified` | the host answered in full; the counts of new, gone and changed beside the index's scan time |
| `truncated` | the host's listing hit the cap: entries past it are `unchecked`, and the view says how many it read |
| `unreachable` | the host did not answer (down, refused, a key exchange the policy does not allow, a host key that does not match): the index's view stays, badged *could not check*, with the reason |
| `denied` | the folder is outside the host's roots, or the helper refused it: the index's view stays, badged *not checked: outside what this host serves* |
| `index-unavailable` | the controller did not answer: the live listing alone is shown, marked *live only* |

**The rules of the loop.**

- **Only the folder in view.** No recursion, ever. **No live prefetch** of the folders inside it, because every live listing is an
  SSH connection to a host and a fan-out of them is a crawl by another name. What is prefetched is cheap: the **index's** listing of
  the folders inside (from the controller, when the pointer rests on one, 150 ms), so opening one renders at once; its live check
  starts only when it is opened.
- **Debounced and cancelled.** A verify starts 300 ms after the person stops on a folder; navigating away cancels a queued verify,
  and a running one's result is dropped when it comes back (the page asks with a generation number). On the server, a newer folder
  asked for by the same person cancels that person's older check still running (its SSH connection is killed), since the WSGI
  server cannot see a browser's connection close.
- **Reused for a while.** A folder verified in the last 30 s is shown with that result, not listed again, unless the person asks
  (*Check again*).
- **Limits.** Per host: at most 2 listings at once and 30 a minute. Per person: 60 a minute. Over a limit, the verify waits (shown
  as `checking`) or is skipped as `unreachable: busy` after 10 s; nothing queues without bound.
- **A cap per listing:** 10 000 entries (proposal), then `truncated`. A listing is also cut at 8 MiB of output and 15 s.
- **Paths are bytes.** Names that are not UTF-8 are compared as bytes and shown with `\xNN` for each invalid byte (section *Paths*).
- **Symlinks are reported, not followed**: their target is shown, and opening one is a new request checked like any other.

**What a verify does with the index (answer 12 (a), decided; built in phase 1).** The view is corrected for the person looking;
the difference is recorded in SF Files' own database (`files_disagreements`); and the folder's live listing is **sent back to the
main controller, which corrects that one folder of its index** (section *Writing a verified folder back to the index* below).

### Writing a verified folder back to the index (security checkpoint)

This is the one way anything outside a scan writes to StorageForge's file index from SF Files, so it is narrow by construction:

- **When:** after a fresh (not reused) verify of a folder whose live listing differs from the index (new, gone or changed).
  A folder as the index has it sends nothing. A failed or refused write-back never fails the verify; the page says what happened.
- **What is posted:** `POST /api/files-index/v1/refresh` with `{host, p (the folder, URL-safe base64), complete, at (when it was
  listed), user ("authelia:<name>", whose check it was), entries: [{n (one name, base64), type, size, mtime, target?}]}`: the whole
  live listing of that one folder as the host gave it, at most 10 000 entries. `complete` is false when the listing was truncated.
- **Who may post:** a bearer token issued with **`write_back`**, a separate scope a controller admin grants when making the token
  (password confirmed, audited); a read-only token gets 403. The folder must lie wholly inside the token's hosts and paths (above
  them, where only the way down is visible, is refused as not there). The listing must be fresh: `at` within the last ten minutes.
  Rate-limited to 30 a minute per token and host, beside the read routes' 600 a minute per token.
- **How the controller applies it** (`filesindex.refresh`): to the host's index rows **of that folder only**, never recursively.
  Each entry must be one name (no `/`, NUL, `.` or `..`), so nothing outside the requested path can be named; names are stored as a
  scan stores them (`backslashreplace`). A new file, symlink or folder is added (a folder as its own row: what is inside it waits for
  a scan); a changed file or symlink has its size, mtime and target updated, its checksum dropped when the size changed; a gone file
  or symlink is removed **only when the listing was complete**. A gone folder, or an entry that changed between folder and file, is
  **never** applied (it would leave or delete what is below it): it is recorded as waiting for a scan of that folder. Nothing is
  applied while a scan of the host runs (409), to a folder the index does not know (409: a scan adds it), or to an entry that is
  another mount's mount point. The owner uid and gid of existing rows are left as the scan found them.
- **How it is recorded:** like the agent's claims (`agentfiles.py`), each change and the check itself is a row in
  `agent_file_events`, with `process` `sf-files`, `user_name` the Authelia person, `at` when the folder was listed, actions
  `sf-new`, `sf-changed`, `sf-gone`, `sf-type` and `sf-verified` (the folder, with the counts), `indexed` what was done, and
  `checked` "checked on the host by SF Files". These actions are outside every burst and hand-edit check `agentfiles.py` runs, so a
  correction is never mistaken for ransomware or drift. No migration is needed. Each write-back that changed something is also one
  entry in the controller's audit log (the token's name, host, path, person and counts).
- **What the main UI shows:** the folder's own rows as any index answer (so browse, search and the Files map see the correction at
  once), and the host's file events list labels these rows **checked by SF Files** (`agentfiles.recent`), with who and when, beside
  the agent's *reported by agent* and the scan's *measured by scan*. A dedicated filter for them in the file events panel is left
  for the UI's next pass.
- **What it does not do:** it never queues a scan (an admin or the schedule does), never trusts SF Files' per-person rules (the
  token's scope is what the controller checks), and never accepts content, owners or modes.

**Search never verifies.** A search hit is shown as the index has it, with the scan time; opening its folder verifies that folder.

**Opening a file reaches the host for that file only**: a `stat` (to show what is there now, and refuse if it is no longer a regular
file or moved outside the roots), then one read, size-capped and streamed, typed by its bytes.

### When the main controller is down

Browsing from the index and search are **unavailable**: the page says so in place of the folder view and the search box. The
sidebar's hosts come from SF Files' own inventory, so a person can still open `host:/path` and **verify it live** (shown as
`index-unavailable`, live only), and **open, view and download a file**, on any host that is reachable. **Open question 6:** keep a
cached copy of the folders people opened (proposal: no cache in phase 1; if wanted, the last answer per folder, for at most 24 h,
shown as *from a cached copy of the index, at TIME*), or a full copy of the index (rejected: a second index to keep right).

### The index client: how SF Files reads the controller's index (security checkpoint)

The main controller's API is behind its own sign-in (Flask-Login sessions); there is no service token for reading the index. SF Files
needs one, and it is the most sensitive grant in this design: an index lists every file name on every host.

**Proposal, built in phase 1:**

- **A new read-only route family on the controller, `/api/files-index/v1/*`**, in its own module (`routes_filesindex.py`):
  `hosts`, `listing?host=&path=`, `search?...` (the controller's search with its query fields), and `duplicates?...`
  (`folders.duplicate_folders`). Nothing else: no file content, no scans, no plans, no keys, no audit.
- **A token per SF Files instance**, made by a controller admin (`settings.manage`, with a fresh password, audited), shown once,
  kept as its SHA-256. A token carries its **scope**: the hosts (names or patterns) and path prefixes it may read; everything outside
  is filtered out on the controller before it answers, so a stolen SF Files token reads at most what that SF Files serves. Tokens
  expire (proposal: 365 days) and can be revoked.
- **The person is filtered in SF Files.** SF Files' own rules decide what each person may read (it is the authority for its
  people, as Authelia is for who they are). Before it asks, it narrows the question to what the person may read (hosts and the
  `under` of a search); after the answer, it drops anything the person's rules do not allow. A search asks for more than the page
  shows (up to 4 times the limit, at most 500) so filtering does not leave a short page silently; when it still does, the page says
  *some results are hidden by your access rules*.
- **Transport:** HTTPS to the controller, its certificate pinned by SHA-256 (`STORAGEFORGE_FILES_INDEX_PIN`) or a CA file; the token
  in `Authorization: Bearer`, read from a 0600 file in the data volume, never logged. Requests have a 10 s timeout. Every request
  carries `X-SF-Files-User` with the Authelia username, so the controller's log says on whose behalf it read (it does not trust it).
- **Rate limits on the controller**: the route family shares the controller's expensive-route slots for search, and 600 requests a
  minute per token.

The alternative, the controller trusting SF Files' identity headers and applying its own per-user rules, needs every Authelia
person to exist on the controller with matching rights; rejected for now (open question 4 asks the owner).

## Reaching the hosts (open question 1)

**Proposed default: SSH over the StorageForge network, with certificates from SF Files' own SSH CA key, to a dedicated account the
`files-access` step makes.** Each connection:

1. SF Files makes a fresh Ed25519 key and a user certificate for it with `sshca.issue`, signed by its CA key: principal `sf-files`,
   valid 5 minutes (backdated 60 s), key id `sf-files:<authelia user>:<serial>`, no extensions (no pty, no forwarding), and a
   `force-command` of the helper.
2. It connects with `remote.Transport`: the key exchange `pqpolicy` allows for the mode its inventory records for the host (strict
   by default), the host key pinned from the inventory (`StrictHostKeyChecking=yes`, a known_hosts file of that host's keys alone,
   `-F /dev/null`), `BatchMode`, the host's sfnet address when it has one.
3. On the host, `~sf-files/.ssh/authorized_keys` holds one line: `cert-authority,principals="sf-files",restrict,command="sudo -n
   /usr/local/libexec/storageforge-files-helper"` and the CA's public key. The CA is trusted **for that account only**.
4. The request goes on the helper's standard input (one line: an operation word and base64 arguments), never on a command line, so
   no value is ever parsed by a shell.

| | SF Files' own CA key (proposed) | The main controller's SSH CA | Calling the main controller's API |
| :--- | :--- | :--- | :--- |
| Main controller down | keeps working | no new certificates: stops within minutes | stops |
| What a stolen SF Files can do | log in as `sf-files` on hosts that trust its key, and only run the helper | the same, if the CA scopes it; the controller's CA also opens consoles and scans | whatever the controller's API token allows |
| Keys on the host | one `cert-authority` line for one account | the controller's CA, already trusted host-wide by `ssh-ca-trust` | none new |
| Revocation | remove the line (`files-access` absent), or a new CA key and the step again | the controller's KRL | revoke the token |
| Who the host logs | the Authelia user, in the key id | the same | the controller's scan account |

**SSH or SFTP** (answer 8 says either). Proposal: the helper over SSH in phase 1, because a forced command cannot also be an SFTP
subsystem, and the helper is what enforces the roots, the deny list and no-symlinks on the host (an SFTP server would need a chroot
per root, and `sftp`'s batch `ls` output is neither byte-exact for odd names nor parseable safely). SFTP comes with the FTP client
(phase 5), for **outside** servers; a managed host reachable only by SFTP is open question 1's last part.

### Which identity on the host (open question 2)

**Proposed default: the dedicated account `sf-files`, no password, no interactive login (its shell is `/bin/sh` only because sshd
runs the forced command through it; the certificate's and the key line's forced command, `restrict` and no pty leave nothing else),
and one sudoers line that lets it run the helper as root with no arguments (`""`) and nothing else.** Its `.ssh/` and
`authorized_keys` belong to root (0755, 0644), so the account cannot change what lets it in. The helper reads (later writes) as root but only under the host's **roots** (one absolute path a line in
`/etc/storageforge-files/roots`; a host with none serves nothing), never through a symlink, never under `/proc`, `/sys`, `/dev` or
`/run`, and never a file on its deny list: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, SSH host keys, any
`.ssh/` folder, the StorageForge data, vault and key folders, and the usual secret stores (`/etc/ssl/private`, `/etc/pki/*/private`,
keytabs, `/etc/wireguard`, `/etc/letsencrypt`, `/etc/openvpn`, NetworkManager's connections, IPsec secrets, `~/.gnupg`, `~/.aws`,
`~/.kube`, `~/.docker`, `~/.netrc`, `~/.pgpass`, `~/.password-store`, gcloud, Azure and Vault tokens). A deny list is by name, and a
hard link is another name: so the setup refuses a host where `fs.protected_hardlinks` is not 1 (users can then only link their own
files), and the helper refuses to read a regular file with more than one link whose owner is not the owner of the root it lies under.
Reads are capped by the container and again by the helper (the defaults below).
Alternatives (root over SSH; one host account per Authelia user) as in the first pass, not by default.

### Paths

A path is bytes, not text: a name on a Linux host can be any bytes but `/` and NUL. SF Files keeps a path as bytes end to end: in
its API as URL-safe base64 (`p`) with a display form beside it (`name`, invalid bytes as `\xNN`); to the helper as base64 again. The
controller's index stores names as text (what `find -printf` gave, decoded with surrogate escapes); SF Files converts with
`os.fsencode` semantics so the two compare byte for byte. A path is refused, not repaired, when it is relative, holds NUL, a `.` or
`..` component, or is longer than 4096 bytes; `//` is folded. Prefix checks compare whole components.

## Viewers and editors (answers 3, 4, 9)

A **registry**, keyed by the type detected from the file's **first bytes**, with the name's extension used only to narrow what the
bytes allow. Each entry says how the file is shown, how big it may be, and later which editor writes it:

| Type | View (phase 1) | Edit (later, ours) |
| :--- | :--- | :--- |
| Text, code, config | the editor engine, read-only: virtualised lines, line numbers, highlighting; up to 8 MiB | the editor engine |
| Markdown, AsciiDoc, reStructuredText, Org | as text, highlighted | the editor with a live preview, rendered by our own converters (no raw HTML passes) |
| HTML | as text (never rendered as this origin) | the editor; preview in a sandboxed frame with no script |
| JSON, YAML, TOML, INI | as text, highlighted | the editor, validated on the server before save, the error shown at its line |
| CSV, TSV | as text | a grid of our own, on the same undo model |
| PNG, JPEG, GIF, WebP, BMP, ICO, AVIF | the image, typed by its signature | the image editor |
| SVG | as text (it can hold script: never rendered inline) | the editor |
| PDF | download only (a recorded decision: the browsers' PDF viewers run a file's own script) | a viewer of our own, with the other editors |
| Audio, video | the browser's own player | none |
| Archives | hex | list contents; extract through a confirm (later) |
| Office (docx, xlsx, pptx) | hex, and download (answer 9) | none (answer 9) |
| OpenDocument (odt, ods) | hex, and download (answer 12 (b)) | none (answer 12 (b)) |
| Anything else | hex | our hex editor |

**No CDN, nothing from outside, no editor library** (answer 4). Everything the page uses is ours and served from the container.

**Serving host bytes safely.** Inline views (images, audio, video) come from one route that types the response by the
detected type only, with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox; default-src 'none'`. Anything not
on that short list is sent only as an attachment.

### The editor engine (answer 4)

Written from scratch in plain JavaScript (ES modules, no build step, no dependency), to the bar the owner set: VS Code and the
original Cloud9. The read-only text viewer of phase 1 is its first slice (the buffer, the virtualised view and the highlighter).

- **The buffer: a piece table** (the original, read-only, and an append-only add buffer) over a balanced tree of pieces that keeps
  each piece's line-break count, so offset-to-line and line-to-offset are O(log n); the tree is persistent, so snapshots are cheap
  (undo, the diff view, the save's preview). Large files load in pages as they come into view; an edit never copies the file. A rope
  was considered; the piece table is VS Code's choice and keeps the original bytes untouched, which the save's diff needs.
- **Preserved as found:** line endings (LF, CRLF, CR, mixed), the encoding (UTF-8 with or without BOM, UTF-16 with BOM, Latin-1
  fallback), indentation (tabs or N spaces, detected), and a final newline or its absence.
- **The view:** only the lines in view (and a margin) are in the DOM; very long lines are cut with a marker; a gutter with line
  numbers, fold markers and change marks; a **minimap** on a `<canvas>` from the tokens; the current line, the matching bracket and
  the word under the cursor marked.
- **Input and accessibility, as VS Code does it:** a hidden `<textarea>` holds the current line and the selection, so screen readers
  read it and **IME composition** (`compositionstart`/`update`/`end`) works, shown in place; an `aria-live` region speaks actions
  that have no text. Every action has a key and a command palette entry.
- **Editing:** **multiple cursors** (Alt+click, Ctrl+D, Ctrl+Shift+L) and **column selection** (Shift+Alt+drag,
  Ctrl+Shift+Alt+arrows); **grouped undo/redo** (a typing run, a paste, a multi-cursor change, a replace-all are each one step, with
  the cursors restored); **find and replace** with case, whole word, **regular expressions** (on a worker with a time limit) and
  in-selection; **go to line**; **bracket matching** and auto-closing pairs; **auto-indent**; comment toggling; move and copy lines;
  **folding** by indentation and by grammar blocks.
- **Highlighting: our own incremental tokenizer.** Each line is tokenised from the state the previous line ended in; an edit
  re-tokenises from that line until a line ends in the same state as before. A grammar is a small table of states and regular
  expressions. The languages: shell, YAML, JSON, TOML, INI, nginx, systemd units, Dockerfile, compose (YAML with its keys), Python,
  JavaScript, Markdown, SQL and HCL; then AsciiDoc, reStructuredText, Org and HTML (answer 9).
- **The workspace (Cloud9's shape):** a file tree across every host the person may read, tabs, panes split side by side or above
  and below, a tab remembering its host, path and load hash; **split and diff view** (two panes or inline), which is also what a save
  shows before it writes and how a conflict is resolved; **VS Code's default keybindings**, changeable and kept in the browser; a
  **command palette** (Ctrl+Shift+P) and quick open (Ctrl+P) over the index (StorageForge's search, answer 6).
- **The other editors are ours too** and live in the same workspace, tabs and panes, with the same undo model and the same guarded
  save: the CSV/TSV grid, the hex editor (the fallback for anything not text), Markdown and the other document formats with
  preview, structured config with validation before save, and the image editor.

**Tests.** The buffer by properties (random edit sequences against a plain string; line counts and offsets; undo to every snapshot;
CRLF and surrogate pairs at piece boundaries), run in Node where it is installed; the tokenizer by a corpus per grammar and by
re-tokenising after random edits against tokenising from scratch; input, IME, selection, multi-cursor and the screen reader's
textarea in Chromium through Playwright (the heavy block).

### The image editor (answer 5)

**Photopea itself cannot be used.** It is proprietary and served from photopea.com: it cannot be bundled, licensed into an
Apache-2.0 project, or used offline, and sending a host's images to a third-party site breaks the anti-goals. SF Files gets **its own
editor of Photopea's class**, in plain JavaScript, in the same workspace:

- **Layers:** raster, text and adjustment layers; opacity, the usual blend modes (normal, multiply, screen, overlay, darken,
  lighten, colour dodge and burn, soft and hard light, difference, exclusion, hue, saturation, colour, luminosity), groups, layer
  masks, visibility and lock.
- **Selections:** rectangle, ellipse, lasso and polygonal lasso, **magic wand** (tolerance, contiguous), select by colour range;
  add, subtract, intersect; feather; invert; a selection as a mask.
- **Transforms:** move, scale, rotate, flip, skew, **perspective** and free distort; crop, canvas resize, image resize (bilinear
  and Lanczos).
- **Tools:** brush (size, hardness, opacity, flow), eraser, fill, gradient (linear, radial), **clone stamp** and **healing brush**,
  eyedropper, text.
- **Adjustment layers:** levels, curves, hue/saturation, brightness/contrast, colour balance, exposure; non-destructive.
- **Filters:** Gaussian blur, sharpen and unsharp mask, noise, median, emboss, pixelate.
- **History panel**, every step a snapshot of the changed tiles, on the editor engine's undo model.
- **Rendering:** WebGL2 for compositing and filters, tiled for big images, with a Canvas2D fallback; large images in tiles so
  memory stays bounded.
- **Files:** open PNG, JPEG, GIF, WebP, BMP, AVIF (as the browser decodes); export PNG, JPEG, WebP and **AVIF where the browser can
  encode it**; **EXIF** shown, kept or stripped on export (GPS stripped by default, proposal); its **own layered format** (a zip of
  PNG tiles and a JSON document, versioned), saved beside the image.
- **PSD import** is open question 8: reading PSD's layers, masks, blend modes and text (as raster) is about 3 to 5 weeks of work for
  a useful subset; adjustment layers and smart objects more. **RAW** formats are out of v1.

### The guarded write path (later phases; open question 3)

Every editor saves through one path:

- **Conflict check:** the file's SHA-256 at load is a precondition of the save, checked by the helper on the host in the same run as
  the write, so a change made in between is never overwritten silently; a mismatch opens the diff view. A refused save does not say
  what the file's hash is now (the security review of phase 2, L1): with it, resending would overwrite someone else's change with no
  second factor; a forced overwrite goes through the second factor only. The hash at load does come with the file
  (`X-File-SHA256` on `/api/bytes`): that is the hash of content the person just read and may read, so it tells them nothing new,
  and it is what lets a save prove it was made from that content.
- **A backup copy** to the host's one trash (concepts rule 9: `.storageforge-trash/<date>/<the whole path>`).
- **An atomic write:** a temporary file in the same folder and one rename, keeping owner, group and mode. Built so a person who can
  write in that folder cannot turn root's save against another file (the security review of phase 2): the helper stands in the
  folder (`cd -P`, checked) and uses names relative to it; the temporary file is made exclusively and everything after works on the
  fd that made it (owner, mode, flush); the renamed file must be that same inode; a root-owned folder others may write in is refused
  unless it is sticky. **One save at a time per folder:** an `flock` on the folder from the hash check to the rename, so two saves
  through SF Files can no longer both pass the check (done; a change made on the host by other means is what the hash check is for).
- **The audit:** who (Authelia user), host, path, operation, old and new digest and size, outcome. Never content.
- **Files StorageForge manages** (`agentfiles.managed_paths`, deployed scripts, `smb.conf`, `/etc/exports`, fstab, units it wrote,
  `/etc/storageforge*`, `/var/lib/storageforge*`): a warning that the edit is drift and the next deploy may put it back; proposal:
  refused for StorageForge's own trees, warned for the rest.
- **A fresh second factor** for delete and for overwriting a file someone else changed: the edge's re-confirm through Authelia's
  second-factor API. Proposal: yes for delete and for a forced overwrite; no for an ordinary save.

## The FTP client (later phase; open question 11)

- **Protocols:** SFTP (OpenSSH's `sftp`, the PQ policy applied), FTPS with explicit TLS, and plain FTP only for an address an admin
  marks as allowed.
- **Outside servers are locations** in the library's sidebar, browsed live (they have no index), one folder at a time, with the same
  caps and limits as a verify.
- **Outside credentials:** in SF Files' own database, encrypted with a key in its data volume, per server, owned by the person who
  added them or shared with a group; never sent back to the browser once saved.
- **Transfers** from an outside server to a managed host are jobs (section *Jobs*) that run through SF Files' staging and scanner
  (answer 10); from a managed host to an outside server, the helper streams the file to SF Files, which sends it on (no scan).

## The download manager (answer 3, later phase)

A queue of downloads, per person, with progress and history:

- **Sources and targets:** from a URL (HTTP, HTTPS) or an outside server (FTP, FTPS, SFTP through the FTP client's saved servers)
  to a chosen managed host and folder; and from a managed host to the browser (a plain download, resumable through ranges).
- **Pause and resume** (HTTP `Range`, FTP `REST`), **retries** with backoff (5 tries, 30 s doubling to 15 min, proposal),
  **bandwidth limits** per download and overall, **parallel limits** (3 at once per person, 8 overall, proposal), an optional
  **SHA-256** checked before the file is moved into place, **progress and history**, **per person** (an admin sees all), and
  **audited** (scheme and host of the URL, never its query string or credentials; target, size, digest).
- **Where a download runs: through StorageForge** (answers 10 and 11, decided). The SF Files container fetches it into its staging volume,
  scans it, and copies only a clean file to the target host through the helper (a temporary name in the target folder, renamed
  when complete and its SHA-256 checked on the host). Section *Staging and virus scanning*.
- **SSRF guard:** a download may not reach an internal or metadata address unless an admin allows that destination: loopback,
  link-local (`169.254.0.0/16`, `fe80::/10`), RFC 1918, CGNAT, ULA, multicast, the stack's own networks and every managed host's
  addresses. The fetcher resolves the name, checks every address, and connects to that exact address (so DNS cannot change between
  the check and the connection); redirects are followed one at a time, each new location checked the same way. Because the fetch
  runs in the SF Files container, its own egress can also be limited (the compose file's network, as `docker/egress-firewall.sh` does
  for the main stack).

### Staging and virus scanning (answer 10)

**What is scanned.** Everything **entering the managed network from outside**: a download from a URL, a file fetched from an
outside FTP, FTPS or SFTP server, and a file uploaded from a browser. **Saves from the editors** (an existing file, through the guarded
write path): decided (answer 12 (c)), scanned when the content is not text (images, archives, anything the hex editor saved), not
for text edits; an admin setting can scan every save. **Cross-host copy and move between managed hosts**: decided (answer 12 (d)),
not scanned (the bytes never left
the managed network, and the hosts' own deployed ClamAV covers them), with an admin setting to scan them too.

**Where staging happens: the SF Files container** (answer 11, decided). The `files` container receives or fetches into a
**staging volume**; ClamAV runs beside it in the stack, in a `scanner` container of its own under its own user (the security review
of phase 2, H1: what parses an upload must not hold the SSH CA key): `clamd` (on a Unix socket in a volume only the two share,
never on a network; it is sent each file's bytes and sees no file) and `freshclam` (updating the signatures into a volume of their
own, on a network of its own), the scanner's memory limit set for the signatures (2 GiB). SF Files streams each file to `clamd` (`INSTREAM`) and acts on
the verdict. ClamAV comes from Wolfi's packages, pinned with the image, and is listed in `THIRD_PARTY_NOTICES.md` (GPL-2.0, run as
a separate program). What carries over from `clamav.py`: the signature-age rule (`SIGNATURES_OLD`, 7 days), the signature-name
check (`SIG_RE`), and the quarantine's model (below); its scripts are for hosts and are not run here.

| Trade-off | |
| :--- | :--- |
| Controller down | uploads and downloads keep working (answer 2's separation; SF Files already opens files without it) |
| Traffic | outside → SF Files → host: one hop, through the container |
| Cost | the container is bigger (ClamAV and its signatures) and needs the memory; `freshclam` needs outbound HTTPS to ClamAV's mirror (or a mirror the admin names) |

The main controller still **knows about it**: each verdict on a flagged file is reported to the controller's ClamAV detections
(`clamav.open_detection` and the notification center, through a later write route of the read API's family) so admins see one list;
if the controller is down, the report is queued and sent later.

**The flow.** Fetch or receive into `staging/<job>/<file>.part` (never under a name the person chose) → size and quota checks →
SHA-256 (and the person's expected SHA-256, when given) → `clamd` scan → **clean**: copied to the target host through the helper,
checked there by SHA-256, then deleted from staging; **flagged or unscannable**: moved to `quarantine/<id>`, never copied.

**Fails closed.** A file is quarantined as *unscannable*, never copied, when: `clamd` is down or does not answer in time; the
signatures are older than 7 days (as `clamav.SIGNATURES_OLD`); the file is an encrypted archive or document (`AlertEncrypted`,
`Heuristics.Encrypted.*`); it is over ClamAV's scan limits (`MaxFileSize`, `MaxScanSize`, `MaxRecursion`, `MaxFiles`: `AlertExceedsMax`);
or the scan errs. The signatures' age and version are shown on the page and on each job.

**Quarantine.** Modelled on the 0.6.8 quarantine (shares, archives and quarantine: a root-only folder, nothing ever deleted by it,
restore on request): each quarantined file is shown to the person whose job it was and to admins, with the verdict (signature
name, or why it was unscannable), size, SHA-256, source (URL's scheme and host, or the uploader) and target. An admin may **release**
one (after a fresh second factor; copied to its target as a clean file would be, audited with who and why) or **delete** it; a
person may only see and dismiss their own. Kept 30 days, then deleted (proposal), audited.

**Staging space.** Limits by proposal: one file at most what the scanner scans, 2000 MiB (the security review of phase 2: a file
clamd could not scan is a file no scan can pass; it was 20 GiB); quarantined files count toward these limits too; 10 GiB staged per person at once; 100 GiB for the whole staging
volume (and never past 90% of its filesystem); a job over a limit waits or fails with the reason. Cleanup: a clean file is deleted
as soon as its copy is checked on the host; a failed or cancelled job's parts after 24 h; a sweep at start and every hour removes
what no job owns.

### Jobs: one queue for downloads and transfers

Cross-host copy and move (the library), FTP transfers and downloads are **jobs** on one queue, with the same states (queued,
running, paused, done, failed, cancelled), the same limits, the same progress view and the same audit. A copy between managed hosts
runs on the source host, streaming over SSH to the target's helper (or `rsync` over SSH where both have it), never through the
browser and not scanned by default (it never left the managed network); a move is a copy, a check of size and SHA-256, then the
source to the trash. A job whose source is outside (a URL, an outside server, a browser upload) always goes through staging and
the scanner first.

## The host step: `files-access`

A main-controller plan step (`steps_files.py`, phase 7 with the wizard), so it goes through the controller's plans, checks, signed
deploy and audit. It looks before it acts and reports with no flags (rule 7):

- `present`: the system account `sf-files` (no password, shell `/bin/sh` for the forced command); its `authorized_keys` with the one
  `cert-authority` line; the helper at `/usr/local/libexec/storageforge-files-helper` (root, 0755);
  `/etc/sudoers.d/storageforge-files` (checked with `visudo -cf`); `/etc/storageforge-files/roots`. A rerun changes nothing.
- `absent`: all of it removed, the account last.

The helper is whole by itself (rule 16): bash and coreutils/findutils, nothing of StorageForge's. In phase 1 it has three operations,
`list` (one folder, not recursive, capped), `stat` and `read` (offset and length, capped); it has no operation that writes. Until the
step exists, `storageforge-files host-script` prints the same setup as a script to read and run by hand.

## Installing it (open question 13; on `main`, answer 13)

- **From the main controller (preferred, phase 7):** a wizard picks where the container runs and which hosts get `files-access`
  with which roots, makes the read token, and hands SF Files its inventory (each host's name, SSH address and port, sfnet address,
  pinned host keys, key-exchange mode) as a document signed with the controller's key.
- **Standalone (phase 1, on `main`):** `STORAGEFORGE_FILES_DOMAIN=files.example.net docker compose -f docker-compose.files.yml up -d`,
  which brings its own nginx and Authelia and needs nothing of SF Edge, then `storageforge-files host add NAME --address A
  --host-key 'ssh-ed25519 …'` per host (or `inventory import` of an unsigned document), `storageforge-files index set --url URL
  --token-file F --pin SHA256`, and the helper's script on each host.

## Data

Its own SQLite database (`/var/lib/storageforge-files/files.db`), migrations counted in `PRAGMA user_version`:

```
files_settings(key PK, value)                                    -- role mapping, brand, the domain, the index client's settings
files_hosts(name PK, address, port, user, host_keys_json, kex_mode, via, added_at, added_by, updated_at, updated_by)
files_rules(position PK, rule_json, updated_at, updated_by)      -- ordered; no row matching means deny
files_disagreements(id PK, host, path_b64, at, actor, new, gone, changed, examples_json)   -- what a verify found (also written back)
files_audit(...)                                                 -- hash-chained, append-only (storageforge_common.audit)
```

Later phases add recent files, favourites, tags, saved views, the job queue, outside servers and the quarantine list. The CA key,
the audit key and the index token are files in the data volume, 0600. Staged and quarantined files live in a volume of their own
(`sf-files-staging`), never in the database.

## Build order

Each phase is its own commits with unit tests, and each is *built, not lab-tested* until the lab tier runs.

1. **The explorer, read-only, index-first** (this branch): the package, CLI, image target, compose file, identity and roles, the
   rules (applied to index answers too), the database and audit, the **index client** with the controller's read route family and
   its scoped token, the **host transport** (SSH with the helper) and fakes for both, the **verify loop and diff**, the page (all-hosts
   sidebar, index-first folder view with the live overlay, StorageForge's search, read-only viewers: text through the editor engine's
   first slice, image, audio/video, hex; download; a PDF is a download). `docs/files.md`.
2. **The write path and the code editor** (in progress; built, not lab-tested: guarded writes, uploads through staging and ClamAV,
   the first editing slice with inline save diff, and the multi-host folder tree, tabs and side-by-side or stacked panes;
   re-confirmation, folder operations, folding, minimap, palette, configurable keys, quick open and conflict diff remain): the guarded write (hash, trash, atomic rename, audit, managed-file warning, re-confirm),
   make folder, rename, delete; **upload, with staging, the container's ClamAV and quarantine** (answer 10: an upload is scanned
   before it reaches a host, so the scanner comes with the first write that brings bytes from outside); the editor engine's editing, undo, cursors, find/replace, folding, minimap, palette,
   keybindings, split and diff; the workspace with tree, tabs and panes.
3. **The other editors:** document formats with preview, structured config, CSV/TSV grid, hex editor.
4. **The image editor.**
5. **The FTP client:** outside servers as locations.
6. **Jobs:** the download manager and cross-host copy/move on one queue, through the staging and scanning built in phase 2
   (answers 10 and 11).
7. **The library's later views** (tags, saved views, recent and favourites, duplicates view, thumbnails), the controller's wizard,
   the signed inventory and the `files-access` step; publishing through an exit.
8. **Lab tier:** hosts with roots and a deny list, a symlink race, a non-UTF-8 tree, a 10 000-entry folder, the controller stopped,
   a host stopped.

The explorer is first because every later phase opens files from it. The write path comes with the code editor because the editor
is useless without saving, and every other editor, the FTP client and jobs write through it. The image editor is after the simpler
editors because it reuses their undo, tabs and save. Jobs come last of the features because they need the write path, the FTP
client's servers and the SSRF guard.

## Open questions for the owner

1. **How it reaches hosts.** Proposal: SSH with short-lived certificates from SF Files' own CA key, trusted on each host for the
   `sf-files` account only, the helper as a forced command; SFTP only for outside servers. Alternatives: the controller's SSH CA, or
   the controller's API. Should a managed host reachable only by SFTP (no helper) be browsable, with weaker guarantees?
2. **Which identity on a host.** Proposal: the `sf-files` account, running only the helper as root, under the host's roots, never
   through symlinks, with a fixed deny list. Which roots should a new host get by default: none (proposal), or `/srv`, `/mnt`, `/home`?
3. **Edits.** Proposals: hash at load, checked on the host at save; the old file to the host's trash; audit with both digests;
   StorageForge's own trees refused, other managed files warned; a fresh second factor for delete and forced overwrite only. How long
   should copies in the trash be kept?
4. **How SF Files authenticates to the controller's index (security checkpoint).** Proposal: a read-only route family with a token
   per SF Files instance, scoped to hosts and path prefixes on the controller, each person filtered by SF Files' rules. Alternative:
   the controller trusts SF Files' identity and applies its own per-user rights.
5. ~~**Does a verify correct StorageForge's index?**~~ Decided (answer 12 (a)): yes, that folder only, as designed above.
6. **An index cache when the controller is down.** Proposal: none in phase 1; if wanted, the last answer per opened folder, 24 h.
7. **Where thumbnails are made.** Proposal: in the container, from the one file, on first view, cached with a size limit.
   Alternative: on the host by the helper (needs image tools there).
8. **PSD import.** About 3 to 5 weeks for layers, masks, blend modes and text as raster. Wanted in v1?
9. ~~**OpenDocument.**~~ Decided (answer 12 (b)): download only.
10. **Tags across moves.** The index has no file identity that survives a move outside SF Files. Proposal: re-attach by name and
    size after the next scan; or tags only follow moves made in SF Files.
11. **FTP, downloads and scanning.** Decided (answers 10 and 11): downloads, outside transfers and uploads go through the SF Files
    container, are scanned there by its own ClamAV, and only clean files reach a host; editor saves of non-text files are scanned,
    text saves not, host-to-host copies not (answer 12 (c), (d)). Still to confirm: staging limits (20 GiB a file, 10 GiB a person, 100 GiB in all) and quarantine kept 30 days.
    And: SFTP and FTPS, plain FTP only where an admin allows; credentials encrypted in SF Files' database; SSRF guard as above;
    5 retries; 3 at once per person, 8 overall.
12. **One Authelia or one each.** Proposal: SF Files runs its own beside it, as the edge controller does, for now.
13. **Install path.** Proposal: the controller's wizard with a signed inventory (phase 7), standalone now. (The branch is decided:
    `main`, answer 13.)
14. **A fresh second factor on destructive operations** (delete, forced overwrite, extract over files). Proposal as in question 3.

Decided and no longer open: editor libraries (answer 4: our own), a terminal (answer 5: never), office documents (answer 9: none),
where staging happens (answer 11: the SF Files container), index write-back, OpenDocument, and what is scanned (answer 12), the
branch (answer 13: `main`), and Authelia on `main` (answer 14: its own port; SF Files behind one adapter until then).
Recorded decision of the review of 2026-12-12 (the default it proposed): **a PDF is a download only in phase 1.** A browser's PDF
viewer runs a PDF's own script and cannot be given a CSP sandbox without being stopped, so serving one inline from a host was a
page outside the sandbox every other inline view is in. Our own PDF viewer comes with the editors.

The trash (the security review of phase 2, M7): a day's old files are kept **30 days** (`/etc/storageforge-files/trash-days` on a
host sets its own), pruned at each save; and a save is refused, not made, unless the disk keeps **64 MiB** free beside what it writes
and copies (`/etc/storageforge-files/free-reserve`).

Size limits (defaults from the same review, configurable): a download is at most **16 GiB** (`STORAGEFORGE_FILES_DOWNLOAD_MOST`); the
helper reads at most **16 GiB** a request (a host's own `/etc/storageforge-files/max-read`, a number of bytes, sets it lower or
higher); the text view takes **8 MiB**; a listing **10 000** entries, 8 MiB and 15 s; a blocked open **10 s** (`OPEN_WAIT`), and a read
that sends nothing for **60 s** is given up.
