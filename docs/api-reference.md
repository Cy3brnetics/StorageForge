# API reference

The web UI is built on this API; anything it does can be scripted.

## Conventions

- **Session.** Every `/api/*` route except the bearer-token reports (`/api/jobs/report`, `/api/jobs/state`, `/api/scheduler/report`, `/api/security/report`) needs a session at the [sign-in service](security.md#accounts-and-sessions): the proxy asks it about each request and tells the app who it is. A script signs in at the sign-in service's own API with a cookie jar, a password and a TOTP code (below). Without a session an API call answers 401 `{"error", "signin": "/authelia/"}`. The invite link's routes (`/invite/…`, `/ca`) need none ([below](#the-invite-link-no-session)).
- **Bodies** are JSON objects sent with `Content-Type: application/json`; anything else is refused with 400. Bodies are capped at 4 KiB, except a design (2 MiB).
- **Re-confirmation.** Routes marked 🔑 need a fresh second factor taken within the last 5 minutes. Without it they answer `403 {"error", "reauth": true}`; call `POST /api/reauth` with a TOTP code (or a security key's answer) and retry.
- **Route codes.** A session that confirms with `"route_code": true` (`POST /api/reauth`), as the web UI does at its first confirmation, gets `route_key` and `now` in the answer and must send a code with every `POST`, `PUT` and `DELETE` under `/api/keys`, `/api/bindings`, `/api/enclave`, `/api/deploy`, `/api/console`, `/api/access` and `/api/security/webauthn`: the first 8 hex digits of `HMAC-SHA256(route_key as bytes, "METHOD /api/path|" + floor(server time / 30))`, in the path (`POST /api/~1a2b3c4d/keys`) or in an `X-SF-Code` header. Without it they answer `403 {"error", "routecode": true, "now"}`. A client that never asks is not asked for codes. See [security](security.md#layers).
- **Errors** are `{"error": "…"}` with a status:

  | Status | Meaning |
  | :--- | :--- |
  | 400 | invalid input (the message says which field) |
  | 401 | not signed in, or the session ended |
  | 403 | a fresh second factor needed (`reauth: true`), a role that does not allow it, identity headers from something other than the proxy, or a token for another job |
  | 404 | no such plan, task, job or host |
  | 409 | a precondition: hosts without deploy access, a plan with deployed jobs, an installed task, or a host key to confirm (`hostkey: {…}`) |
  | 429 | rate limited (`Retry-After` is set) |
  | 502 | the host could not be reached or refused (key install, access, deploy access) |

```bash
curl -c jar -b jar -H 'Content-Type: application/json' -d '{"username":"admin","password":"…","keepMeLoggedIn":false}' https://sf.lan:8443/authelia/api/firstfactor
curl -c jar -b jar -H 'Content-Type: application/json' -d '{"token":"123456"}' https://sf.lan:8443/authelia/api/secondfactor/totp
curl -b jar 'https://sf.lan:8443/api/search?q=*.cr2&limit=20'
```

## Pages

| Method | Path | |
| :--- | :--- | :--- |
| GET | `/authelia/` | the sign-in service's portal; a page asked for without a session is redirected here by the proxy |
| GET | `/` | main page |
| GET | `/sign-in/locales/<language>/<namespace>.json`, `/sign-in/manifest.json` | no session needed: the portal's text and web app manifest without the sign-in service's own name (the proxy serves them as `/authelia/locales/…` and `/authelia/manifest.json`) |
| GET | `/planner` | planner; likewise |
| GET | `/datacenter` | the Datacenter overview page (`hosts.view`); likewise |
| GET | `/search` | the plain search page; without a session, a redirect to sign in |
| GET | `/api/users` | the people who have used the web UI, with the role their groups give (`users.manage`); accounts are the sign-in service's |
| PUT, DELETE | `/api/users/<name>` | `{"disabled"}`: turn a person off here whatever the sign-in service says; DELETE forgets the row. The last enabled admin can't be removed or disabled |
| GET, POST | `/api/roles` | built-in and custom roles and the permission catalogue; POST `{"name", "description", "permissions"}` adds a custom role |
| PUT, DELETE | `/api/roles/<name>` | change or remove a custom role; built-in roles stay as they are, and a role a group gives can't be removed |
| PUT | `/api/roles/groups` | `{"groups": {"GROUP": "ROLE", …}}`: which sign-in group gives which role (`users.manage`, 🔑); one must give `admin`. Writes the sign-in service's access rule again |
| GET | `/healthz` | `{"status"}`; also version, database, vault, worker and user count from inside the container or when signed in |

## Session

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| POST | `/api/logout` | `{"idle": true}`? | end this session, server-side too; the page then signs out at `/authelia/logout`. With `idle`, the page's idle clock ran out: the server ends it as its own [idle sign-out](security.md#idle-sign-out) does (at the sign-in service too, and that sign-in is refused afterwards) |
| POST | `/api/session/alive` | | a person is here (the page sends it after input, at most every 30 s, and for **Stay signed in**): the idle sign-out counts again from now. Returns `idle_minutes`, `idle_ends`. The only API request that counts as use |
| GET | `/api/settings/session` | | `{"idle_minutes", "default", "range"}`: minutes without use before a browser is signed out (`settings.manage`) |
| PUT 🔑 | `/api/settings/session` | `{"idle_minutes"}` | 5–480, 30 by default (`settings.manage`, audited as `settings.session`, refusals too) |
| POST | `/api/reauth` | `{"method": "totp", "code"}` or `{"method": "webauthn", "credential"}`, `"route_code"?` | a fresh second factor, checked by the sign-in service, for 5 minutes; returns `until`, `username`, `role` (and `route_key`, `now` with `route_code`). 5 a minute per person |
| POST | `/api/reauth/webauthn` | | the sign-in service's security-key challenge for the `/api/reauth` that follows |
| POST 🔑 | `/api/routecode` | `{}` | this session's route key again and the server's time, `{"route_key", "now"}`, and from then on the session sends route codes (below) |
| GET | `/api/version` | | this version, its `channel` (`STORAGEFORGE_UPDATE_CHANNEL`), the newest release of that channel in `STORAGEFORGE_UPDATE_URL`'s repository, `update_available`, when it was checked, and why a check failed |
| POST | `/api/version/check` | `{}` | run a release check now (`settings.manage`, rate limited) and return the updated version status |
| GET | `/api/branding` | | no session needed: the display name and logo and favicon URLs (`name`, `logo`, `favicon`, `logo_type`, `favicon_type`; each null when not set) ([white label](web-ui.md#your-own-name-and-logo)) |
| GET | `/branding/logo`, `/branding/favicon` | | no session needed: the image, with a CSP that runs nothing; 404 when not set |
| PUT | `/api/settings/branding` | `{"name"?, "logo"?, "favicon"?}`: an image is `{"type": "image/svg+xml"\|"image/png", "data": base64}`, null removes it, a field left out is kept | `settings.manage`, audited; up to 1 MiB of body |
| GET | `/api/licences` | | the Apache licence and the third-party notices as text, without the product name (the About dialog) |
| GET | `/api/me` | | user, session length, when it ends; `idle_minutes` and `idle_ends` (epoch seconds: when this session is signed out unless a person uses it; polling `/api/me` does not move it); `tls`: the key exchange of this connection as the proxy saw it (`group`, `protocol`, `kind`: `post-quantum`, `classical` or `unknown`, `text`) |
| PUT 🔑 | `/api/me` | `{"session_minutes"}` | 30–480 |

## Index, graph and search

| Method | Path | |
| :--- | :--- | :--- |
| GET | `/api/hosts` | indexed hosts and hosts in the graph |
| GET | `/api/graph[?host=]` | nodes and edges |
| GET | `/api/canvas[?host=]` | Obsidian `.canvas` download |
| GET | `/api/search?q=&host=&size_gt=&size_lt=&type=f\|d\|l&exts=&under=&path_contains=&newer_than=&older_than=&sort=&desc=&limit=` | needs at least one of `q`, `size_gt`, `size_lt`, `exts`, `under`, `path_contains`, `newer_than` or `older_than`; `host` may repeat; `sort` is `path`, `name`, `size`, `mtime` or `host` with optional `desc=1`; `limit` ≤ 500; invalid size or age returns 400 |
| GET | `/api/browse?host=&path=` | subfolders with indexed sizes (move pickers) |
| GET | `/api/fs/browse?host=&path=` | folders and files with mounts, shares and planned mounts |
| GET | `/api/folders/duplicates?host=&min_files=&min_size=` | duplicate folders. Each group has `scope`, `hosts`, `reclaimable` (second copies on one host) and `elsewhere` (bytes held on other hosts: possible backups); the answer has `reclaimable_same_host` and `elsewhere_across_hosts` |
| GET | `/api/copies` | folder copies on other hosts: `suggested` (not kept in sync, largest first, each with the plan `prepared` for it if there is one), `kept` (deployed mirror jobs with `state`, `last` and `last_ok`), `dismissed` |
| GET | `/api/copies/sides?host=&path=&host=&path=` | for choosing the source: each folder's files, bytes and newest change, and `source`, the index of the side that changed last. Add `kind=file` to compare individual indexed files |
| POST | `/api/copies/sync` | `{"src": {"host", "path"}, "dst": {"host", "path"}, "delete": false, "schedule": "daily"}`: saves a Moves plan with one mirror step and answers `{"plan", "name", "existing", "check"}` (201, or 200 when that plan was already prepared). Nothing syncs until the plan is deployed. With `"kind": "file"` each path names one indexed regular file. The filenames may differ. A missing source leaves the destination intact. `keep_replaced` retains a dated copy when replacing the destination |
| POST | `/api/copies/dismiss` | `{"copies": [{"host", "path"}, …], "dismissed": true}`: these folders are not a backup of each other, do not suggest them; `false` suggests them again |
| GET | `/api/folders/cold?host=&years=&min_size=` | folders whose newest file is older than the cutoff |
| GET | `/api/git?host=` | repositories, copies and archive state |
| POST | `/api/git/status` | `{"host", "path"}`: live status of a repository a scan found |
| POST | `/api/git/history` | `{"host", "path", "max"?}`: commits and tags, at most 200 |
| POST | `/api/git/commit` | `{"host", "path", "sha"}`: one commit's details |
| POST | `/api/git/sync` | `{"host", "path", "action"}`: fetch, pull, push or sync as a signed run, as the repository's owner (password confirmed, needs deploy access) |
| GET, PUT | `/api/git/ignore` | path fragments hidden from the Git tab: PUT `{"host", "paths"}`, no host means every host, `!x` shows `x` |
| GET | `/api/docker?host=` | containers, stacks, volumes |
| GET | `/api/docker/usage?host=&path=` | containers using a folder (or all usage for a host) |
| GET | `/api/jobs` | the last 50 scan jobs. A running one has `progress` (`stage`, `seconds`, `entries`, `bytes`, `expected`, `filesystems`, `filesystems_done`, `reading`); a waiting one has `ahead` |
| GET | `/api/scans/signing` | signed scan payloads: whether they are required, each host's last scan (signed, partly signed or unsigned, by which keys, and why not), and the pinned scan signing keys, each with its ML-DSA-87 key's fingerprint (`mldsa_fingerprint`, with `signatures` `ed25519+mldsa87`) or why it has none (`mldsa_note`) |
| PUT | `/api/scans/signing` | `{"require": true}` refuses payloads a host did not sign; `keys.manage`, audited |
| DELETE | `/api/scans/signing/<address>` | forget the scan signing key pinned for an address, after a rebuild; `keys.manage`, audited |
| DELETE | `/api/hosts/<name>[?keep_design=1]` | retire a host (password confirmed); 409 while anything is deployed there. Its SSH key exchange exception goes with it, and `removed.kex_exception` says what it was |
| DELETE | `/api/keys/<name>`, `/api/bindings/<id>` | remove a key with no bindings, or a binding (password confirmed) |
| PUT | `/api/backups/target` | `{"host", "path"}`: copy each backup to that host; empty stops copying |
| GET | `/api/capacity?host=` | each filesystem's usage over 30 days, once, and when it fills up at that rate |
| GET | `/api/datacenter` | the Datacenter page's overview, from the index (`hosts.view`): `fleet` (`hosts`, `online`, `offline`, `stale`, `never`, `pools`, `pools_degraded`, `alerts`, `disks`, `smart_warn`, `smart_fail`), `storage` (`used`, `total`, `free`, `mounts` with `growth_per_day` and `days_left`, `pools`, `protection` counts by 3-2-1 state, `largest`, `growing`) and `hosts`, each with `state` (`online`, `offline`: its last scan failed, `stale`: no scan for 7 days, `never`), its disks and S.M.A.R.T., capacity, protection and `location` |
| GET | `/api/datacenter/locations` | `{"locations": {host: {"site", "room", "rack", "rack_u", "note", "updated_by", "updated_at"}}}` (`hosts.view`) |
| PUT | `/api/datacenter/locations/<host>` | `{"site", "room", "rack", "rack_u", "note"}`, each optional: where a scanned host stands and a note. Names are one line of at most 64 characters, `rack_u` 1–99, the note at most 2000 characters; all empty clears it. `map.edit`, audited as `datacenter.location` (the note's length, not its text). 404 for a host never scanned, 400 for a value refused |
| DELETE | `/api/datacenter/locations/<host>` | clear it (`map.edit`, audited as `datacenter.location.clear`); 404 when none was set |
| GET | `/api/file-changes?host=&scan=&limit=` | what a scan found changed, grouped by folder |
| GET | `/api/dupes?host=&min_size=&limit=` | identical files from checksum scans, with the same fields per group, and over all groups `total_groups`, `reclaimable` and `across_hosts` (`groups`, `bytes`). The limit is shared between the two classes |
| GET | `/api/hosts/<name>/paths` | the host's [paths](security.md#host-paths) in the order they are tried, each with its state (`verified`, `usable`, `last_ok_at`, `last_fail_at`, `last_fail`, `cooling`, `last_scan`), `require_sfnet`, and `candidates` from its last network reading. Connects to nothing |
| POST, DELETE | `/api/hosts/<name>/paths`, `/api/hosts/<name>/paths/<id>` | add `{"address", "port"}` (unused until tested) or remove a path; `access.manage`, fresh second factor, audited |
| PUT | `/api/hosts/<name>/paths/order` | `{"order": [id, …]}` first first; `[]` goes back to the default order |
| POST | `/api/hosts/<name>/paths/<id>/test` | logs in over that path with the scan key, running no command; 200 and the path is used from now on, or 409 with `failure` (`connect`, `hostkey`, `auth`, `kex`) |
| GET, PUT | `/api/hosts/<name>/schedule` | the host's own scan interval and quiet hours: `{"interval": "1d", "quiet_hours": "22-6"}`; empty uses the global interval, no quiet hours |
| POST | `/api/scan` | `{"host"}`: queue a vault-backed scan (202, `{"job_id"}`); duplicates collapse |
| POST | `/api/scan/all` | `{}`: queue a scan of every host bound by name for scanning (202, `{"jobs": {host: job_id}}`); duplicates collapse |

### Also in the index

| Method | Path | |
| :--- | :--- | :--- |
| GET | `/api/search/hosts` | host names, for filtering a search |
| GET | `/api/filemap?host=&min_size=&folders=&system=` | the Graph view's file map: folders holding copies and the lines between them |
| GET, PUT | `/api/files/ignore` | paths and fragments left out of the file map and of broken-link flags |
| POST | `/api/git/survey` | `{"host"}`: ask a host for its repositories over SSH |
| GET | `/api/log?host=&sources=&outcomes=&q=&since=&until=&limit=&offset=` | what has been done: audit log, deploys, scans and task runs in one list |
| GET | `/api/log/output?id=` | the full output of one deploy run or fetched log |
| GET | `/api/log/export?format=csv\|json\|text&output=1` | the same list as a file |
| GET | `/api/hostlogs?host=&unit=&level=&q=&since=&until=&limit=&offset=` | hosts' journal lines as scans collected them, newest first; `level=warning` means warning or worse. Each has `ident` (the writer's own name for itself) and journald's `uid`, `comm` and `exe` for the writer, and `arrived`; takes `hostlogs.view` |
| GET | `/api/hostlogs/status?host=` | how the last pickup from each host went, and what to do if it couldn't read the journal; `over_rate` and `over_total` are lines not stored for being over the host's `rate_per_day`; `via` is `agent` when the agent's logs plugin pushes the lines (`signed`, `pushed_at`, `delay_ms`, `pushed_lines`, and `gaps`: numbers missing from the journal's own count) or `scan` |
| GET | `/api/hostlogs/counts?host=&since=&until=` | stored lines by level and by UTC hour (ISO strings) for the Logs view; `since` after `until` is refused; at most 792 hours, newest kept (`truncated` says so); takes `hostlogs.view` |
| GET | `/api/hostlogs/units?host=` | the unit names stored with a line count each, most lines first, at most 200; takes `hostlogs.view` |
| GET | `/api/hostlogs/rules` | the log rules, built-in ones first; takes `hostlogs.view` |
| GET | `/api/hostlogs/monitor?host=` | each host against its usual, those with something to look at first: `rate` (the last hour, the median of the same hour of the weeks before, how many weeks, `learning` until two, and the loud units), `silent` and `silent_units`, the open log `alerts`, `new_kinds` (the worst five of the last day, and how many), and `ingest` (state, how the lines come, signed or not, last line, last arrival, delay, gaps, lines over the rate, and `netconsole` and `pstore`); takes `hostlogs.view` |
| GET | `/api/hostlogs/netconsole` | the hosts netconsole packets are taken from (address, port, on or off, last heard, packets taken and dropped) and the receiver (`listening`, `unknown`: packets from addresses not listed, `last_unknown`, `error`); takes `hostlogs.view` |
| PUT, DELETE | `/api/hostlogs/netconsole/<host>` | `{"address", "port"?, "enabled"?, "note"?}`: the address and port a host's netconsole sends from (6665 when not given), or no longer taking them. One address and port is one host's. Takes `hostlogs.rules` and the password typed in the last minutes; audited |
| POST | `/api/hostlogs/rules` | `{"name", "host"?, "unit"?, "program"?, "min_level"?, "text"?, "threshold"?, "window_secs"?, "level"?, "enabled"?, "note"?}`: a new rule. Patterns are text with `*` for anything and `\|` between alternatives, never a regular expression. Refused when it would match every line; takes `hostlogs.rules`; audited |
| PUT, DELETE | `/api/hostlogs/rules/<id>` | change or delete a rule. On a built-in rule only `enabled`, `threshold`, `window_secs`, `level` and `note` change, and it is turned off, not deleted |
| GET | `/api/hostlogs/export?format=csv\|json\|text` | the same lines as a file, up to 20,000; audited |

## Setup and invites

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/setup/invites` | | each invited person's latest invite: `people: [{username, role, email, status, created_by, created_at, expires_at, password_set, offer_device}]`, `status` one of `invited`, `joined`, `expired`, `revoked`; never a token or a link (`accounts.manage`) |
| POST 🔑 | `/api/setup/invites` | `{"text", "days"?, "offer_device"?}` | one new account and one-time link per line of `text` (`name, email, role`, the email may be empty, or a CSV with that header; at most 200; up to 128 KiB of body). Answers `results: [{username, ok, url, qr_svg}]` or `{username, ok: false, reason}`, and `errors: [{line, text, reason}]` for lines that were not read. `url` is the full link, `https://<sign-in name>[:port]/invite/<token>`, and once the server has its web authority `#ca=<its SHA-256 fingerprint, 64 hex>` after it: a fragment, which the browser never sends, so the invite page can check the first visit against it. This answer is the only place it is ever shown. `days`: 1 hour to 30, default 7. A role that can do more than your own is refused for that line (and renew and revoke refuse such a person with 403); each refusal is audited `denied`. Create, renew and revoke together: 10 a minute per account. `accounts.manage`, audited `invite.create` |
| POST 🔑 | `/api/setup/invites/<name>/renew` | `{"days"?, "offer_device"?}` | a new link for a person who has not set a password yet; the old link stops working. Answers `{username, url, qr_svg}` (`url` as create gives it, fragment and all; `qr_svg`: the link as a QR code, an SVG); 409 when there is no open invite (`accounts.manage`, audited `invite.renew`) |
| POST 🔑 | `/api/setup/invites/<name>/revoke` | `{}` | takes the link back and removes the account made for it, while its person has set no password; 409 otherwise (`accounts.manage`, audited `invite.revoke`) |
| GET | `/api/setup/state` | | the Setup page: `tls` (the certificate service's state: `mode` `authority` or `self-signed`, `ca_fingerprint`, `names`, `addresses`, `uncovered`, `leaf_not_after`, `error`, `last_request`), `people` (invites counted by status), `servers` (`total`, `scanned`), `done` (`authority`: the web certificate is the authority's and covers every name; `people`: someone was invited; `servers`: a server was scanned) and `finished` (all three), `dismissed` (whether this person put Setup away), `codes` (the confirmation-code receiver: `off` when not used, `running`, or `down`: codes do not arrive until the app restarts, though sign-in itself works), `ca_url` (where a device downloads the authority) and `ca_qr_svg` (that address as a QR code, an SVG; `null` while there is no authority) (`settings.manage` or `accounts.manage`) |
| POST | `/api/setup/dismiss` | `{"dismissed": bool}` | the signed-in person's own Setup page put away (`true`: it no longer opens by itself at their sign-in) or taken back (`false`); nobody else's. Answers `{dismissed}`; 400 for anything but a boolean. 20 a minute per account (`settings.manage` or `accounts.manage`, audited `setup.dismiss`) |
| GET 🔑 | `/api/setup/codes?user=NAME` | | `{username, code}`: the one-time code the sign-in service just mailed that person to confirm them while they add a second factor (`null` when none is waiting; a code lasts 5 minutes, and 10 at most after it was first shown), to help someone who cannot see their invite page. 400 without `user`, 404 for no such account, 403 for a person whose role can do more than yours. A fresh second factor even though it is a read; 20 a minute per account (`accounts.manage`, audited `codes.view` with whether a code was shown, never the code) |
| POST 🔑 | `/api/setup/tls` | `{"kind"}` | a request to the certificate service: `reissue` the web certificate, `switch` from a self-signed one to the web authority, or make a `new-authority` (devices then install it again). 202 `{request, kind}`; `state.last_request` names it once done; 503 before the service has started; 6 an hour per account (`settings.manage`, audited `tls.request`) |
| POST 🔑 | `/api/setup/servers/keys` | `{"text", "fingerprints"?, "user"?}` | servers in bulk, step one: the pasted hosts (`host`, `user@host:port`, `[v6]:port`, an IPv4 range up to a /24, which leaves out its network and broadcast addresses; IPv6 ranges are refused; at most 256, the same host and port once) and each one's SSH key, fetched 16 at a time without logging in. `fingerprints`: what the servers print with `ssh-keygen -lf` (a line that starts with a host is that host's, and so is one whose `user@name` comment names the host or its short name). Answers `hosts: [{host, port, user, keys: [{type, fingerprint, match, refused?}], match, error}]`, `match` `yes`, `no` (the lines for that host name another key), `unlisted` (fingerprints were pasted and none is this host's) or `unknown` (nothing was pasted); `no` and `unlisted` are never confirmable (such a key carries `refused`, the reason connect would give), and `errors: [{line, text, reason}]`. Trusts nothing. 30 an hour per account (`keys.manage`, audited `host.batch.fetch` for each host) |
| POST 🔑 | `/api/setup/servers/connect` | `{"rows": [{host, port, user, fingerprint}], "password" \| "passwords_csv", "options": {trust_ca, scan}, "key"?}` | servers in bulk, step two, in the background: 202 `{batch_id}`. Each row's `fingerprint` must be one the key fetch above showed this account for that host, and not one a pasted list contradicts: otherwise 400 with `refused: [{host, port, reason}]` and nothing starts. Then, 8 hosts at a time, each within its own deadline: the key fetched again (a changed key fails that host, nothing is sent), confirmed and pinned, the vault key `key` (default `setup-servers`, made on first use) installed with the password and bound for scans as Keys → Install does, a scan queued (`scan`); then, for `trust_ca` (which needs `scan`: 400 otherwise), once the scans end (30 minutes at most), the SSH CA made if there is none and a plan of `ssh-ca-trust` steps saved for the hosts the scans named (deployed from Deploy like any plan). `password`: one for all; `passwords_csv`: `host,password` lines, a password with a comma or quote in double quotes. Passwords are held in memory for the batch only, never stored, logged or audited. `agent` and `join` answer 400, not available yet. 6 an hour per account with retries, however many hosts (`keys.manage`, and `access.manage`, `scans.run` for `scan`, `plans.edit` for `trust_ca`; audited `host.batch.start`, and `host.batch.connect`, `ssh.copy-id`, `vault.bind`, `host.batch.trust` for each host) |
| GET | `/api/setup/servers/<batch_id>` | | the batch: `state` (`running`, `done`), `options`, `key`, `plan_ids`, and `rows: [{host, port, user, fingerprint, state, hostkey_confirmed, key_installed, binding_id, scan_job, scanned, ca_trusted, plan_id, error}]`, `scanned` the scan's state now (`queued`, `running`, `ok`, `partial`, `failed`), `ca_trusted` `planned` or false. Batches are kept in memory for a day; 404 after that or a restart (`keys.manage`) |
| POST 🔑 | `/api/setup/servers/<batch_id>/retry` | `{"hosts", "password" \| "passwords_csv"}` | those hosts of the batch again (`host`, every port of it in the batch; `host:port`, `[v6]:port` or `{host, port}`, that one), with the batch's options and the fingerprints confirmed for them (fetched again at connect); a password again, as none is kept. 202; 409 while the batch runs (as connect, audited `host.batch.retry`) |

### The invite link (no session)

The person has no account yet: these routes need none, and the proxy passes no identity header to them. Each is limited to 10 requests a minute per client address (at the proxy and in the app; 429 after that), except the code, which the page asks for every few seconds: 30 a minute of its own. A link that is unknown, used, expired or taken back gets the same answer. The token is written to no log, and a code nowhere at all.

The link is used up when its person first reaches the web interface past the sign-in service (which asks two factors on every name): the portal sends them on there once they have added their second factor and signed in with it. `status` then says `done`.

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/invite/<token>` | | the invite page; the same page with 404 for a link that does not work. Audited `invite.view` or `invite.fail` |
| GET | `/invite/<token>/status` | | `{step, ca_fingerprint, portal_url, device}`: `step` is `trust` (install the web authority first; never on the tailnet name), `password` or `factor` (sign in at `portal_url` and add a second factor); `device` is true when the invite offers a storage-network device and the person's role may enrol one (`sfnet.devices`). `{"step": "done"}` and nothing else once the invite went all the way through. 404 `{"error"}` for a link that does not work |
| POST | `/invite/<token>/password` | `{"password"}` | the person's password, once: 12 to 1024 characters (400 with the reason otherwise). Of two requests one wins; the other, and any link that does not work, gets 404. 503 when the users file could not be written (nothing changed; the link still works). Answers `{step: "factor", portal_url}`. Audited `invite.password` or `invite.fail` |
| GET | `/invite/<token>/code` | | `{code}`: the one-time code the sign-in service mailed this account to confirm it while the person adds a second factor, or `null` while none is waiting. Only once the password was set through this link and while the link is open; 404 otherwise. A reload shows the same code again. Audited `invite.code` the first time a code is shown (never the code) |
| GET | `/invite/assets/<file>` | | the page's script, styles and words |
| GET | `/ca`, `/ca.crt`, `/ca.cer`, `/ca.mobileconfig` | | the web authority's certificate, for a device to trust: PEM (`/ca` and `.crt`), DER, or an unsigned Apple profile; 404 while there is no authority |

### A person's own code (one factor)

A person who signed in at the portal with their password and is adding a second factor (a first one, or another later) is asked for a code the portal mailed; these two routes show it to them. The sign-in service lets one factor through to these two exact paths and no others, for the same groups and names as everything else (`authelia.ONE_FACTOR_PATHS`). Who it is comes only from the proxy's identity headers on that request: without them 401 (the page itself: the portal, through the proxy), whatever session the browser has. A request here signs nobody in to the web interface and uses up no invite link.

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/account/code` | | the page: the code when there is one, and to go back to the portal's tab and type it there; its script and styles come from `/invite/assets/`. 30 a minute per person, a budget of its own |
| GET | `/api/account/code` | | `{code}`: the one-time code mailed to the address the users file has for the signed-in name, or `null` while none is waiting; never anyone else's. Only for an account with no second factor yet: the app asks the sign-in service with the person's own session (`POST /authelia/api/user/info`) at each request, and an account with a TOTP device, a security key or Duo gets `{code: null, second_factor: true}` (it confirms it is them with that factor); 503 and no code when the sign-in service does not answer, or answers without all three kinds of factor as booleans; 401 without its session cookie. The session asked about must be the person the proxy names: more than one session cookie, or an answer whose display name is not the users file's for that name (or the proxy's `Remote-Name`), is refused with 403 and audited. 403 for a person in no group that gives a role, or turned off here. 30 a minute per person (and at the proxy per address). Audited `codes.self_view` the first time each code is shown or held back (never the code), and refusals |

## Keys, access and audit

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/keys` | | keys (public halves) and bindings |
| POST | `/api/keys` | `{"name", "type": "ed25519"}` | generate an ed25519 key in the vault |
| POST 🔑 | `/api/keys/install` | `{"key", "host", "port", "user", "password", "bind", "checksum"}` | `ssh-copy-id`, verify key login, optionally bind; 10/min |
| GET | `/api/keys/rotation` | | read-only key rotation plan (keys, bound hosts, unbound `elsewhere`, managed keys, manual steps); `keys.manage`; host names omitted without `hosts.view` |
| POST 🔑 | `/api/keys/rotation` | `{"only": ["name", ...], "run_id"?}` | rotate selected SSH keys on bound hosts, end active web sessions and revoke unused invites, account invites among them, removing the accounts made for them that nobody set a password for (`keys.manage`, `hosts.view`, fresh password, security-key step-up, and enclave step-up if enrolled); vault secret rotation stays CLI-only |
| GET | `/api/keys/ssh-ca` | | the SSH CA: its public key and `known_hosts` line, each host with `console`, `scan` and its host certificate, the last 200 certificates (serials as text), the revocation list's version; `keys.view` |
| POST 🔑 | `/api/keys/ssh-ca` | `{}` | make the CA in the vault (201), or return the one there (200); `keys.manage` |
| PUT 🔑 | `/api/keys/ssh-ca/hosts/<host>` | `{"console": bool, "scan": bool}` | whether console sessions and scans log in to this host with a certificate; `keys.manage` |
| POST 🔑 | `/api/keys/ssh-ca/hosts/<host>/certificate` | `{}` | issue a host certificate for the host key a scan pinned; 400 before the first scan; `keys.manage` |
| POST 🔑 | `/api/keys/ssh-ca/user-certificate` | `{"public_key", "host", "users": [...], "seconds"}` or `{"key_name", "user", "host"}` | a user certificate (201): for a pasted public key, with `<user>@<host>` for each account named on that one host, for 300 seconds to a week; or for a vault key, one account, 24 hours. Answers `certificate`, `principals` and `serial`; `keys.manage` |
| POST 🔑 | `/api/keys/ssh-ca/certificates/<serial>/revoke` | `{"reason"}` | revoke one certificate; returns the new `krl_version`; `keys.manage` |
| GET | `/api/keys/nebula` | | Nebula CAs: public certs, constraints (`networks`, `groups`, `unsafe_networks`), staged rotation (`next`), revocation blocklist and issued certs (`host` omitted without `hosts.view`); `keys.view` |
| POST 🔑 | `/api/keys/nebula` | `{"name", "days"?, "networks"?, "groups"?, "unsafe_networks"?}` | create a Nebula CA (201) with its Ed25519 key in the vault; `keys.manage` |
| POST 🔑 | `/api/keys/nebula/<ca>/rotate` | `{"action": "stage"\|"promote"\|"cancel", "days"?, "force"?}` | overlap rotation for a Nebula CA: stage incoming CA, promote after re-issuing host certs, or cancel; `keys.manage` |
| DELETE 🔑 | `/api/keys/nebula/<ca>` | `{"force"?}` (optional) | delete a Nebula CA and remove its vault key(s); refuses while change plans or active certs use it unless `force`; `keys.manage` |
| POST 🔑 | `/api/keys/nebula/<ca>/issue` | `{"name", "address", "public_key", "groups"?, "behind"?, "days"?, "host"?}` | sign a pasted Nebula X25519 public key (201); `keys.manage` |
| POST 🔑 | `/api/keys/nebula/<ca>/issue-to-host` | `{"host", "address", "name"?, "groups"?, "behind"?, "days"?}` | generate the host's Nebula key pair on a deploy-ready host and write `ca.crt`/`host.crt` via signed deploy runs (201); `keys.manage`, `deploy.apply` and `hosts.view` |
| POST 🔑 | `/api/keys/nebula/<ca>/revoke` | `{"name"}` | revoke running host certificates of `name` under `<ca>`; `keys.manage` |
| GET | `/api/keys/secrets` | | the secret store: each secret's name, kind, length, origin, policy, when it was made and rotated, and where it was delivered; the kinds; whether the key enclave is configured. Never a value; `keys.view` |
| POST 🔑 | `/api/keys/secrets` | `{"name", "kind", "length", "steps", "hosts", "platforms", "sensitive"}`, or with `"value"` | make a secret (201); the answer holds `value`, the one time it is given. With `value`, store that value instead (one line, or up to 32 lines and 4096 bytes), and the answer holds none; `keys.manage` |
| GET | `/api/keys/secrets/<name>/rotate` | | what a rotation would do: the hosts it would send the new value to and what blocks it; `keys.view` |
| POST 🔑 | `/api/keys/secrets/<name>/rotate` | `{}`, or `{"value", "lines"}` for a secret a person gave | rotate it everywhere it went or nowhere; 409 with `why` when it did not; the answer holds the new `value` once; `keys.manage` and `deploy.apply` |
| PUT 🔑 | `/api/keys/secrets/<name>/policy` | `{"steps", "hosts", "platforms", "sensitive"}` or `{"none": true}` | change what it may be released for, or take the policy off: it is released once under the old policy and sealed again; `keys.manage` |
| POST 🔑 | `/api/keys/secrets/<name>/send` | `{"host", "step"?}` | write it to `/run/storageforge/secrets/NAME` on that host in a signed run, released for that host and step (`send-secret` unless named); 409 when the host did not take it; `keys.manage` and `deploy.apply` |
| DELETE 🔑 | `/api/keys/secrets/<name>` | | remove it and the record of where it went; `keys.manage` |
| GET | `/api/keys/platforms` | | platform API connections ([Platform connections](api-connections.md)): kind, address, host, token ID, certificate, state, actions, the last read-back. Never a token; `keys.view` |
| GET | `/api/keys/platforms/guide/<kind>` | `?scope=&user=&token=` | the least a token needs on `pve`, `pbs`, `pdm`, `truenas`, `xo`, `dockhand`, `portainer`, `komodo` or `pangolin`, and the commands that make it; `keys.view` |
| GET | `/api/keys/platforms/guide/<kind>/<action>` | | what one action needs, on which object; `keys.view` |
| POST 🔑 | `/api/keys/platforms` | `{"kind", "name", "url", "token_id", "token", "host", "expires_at"}` | add a connection (201): the token goes into the vault and nowhere else; the answer holds the certificate the platform presents; `keys.manage` |
| GET | `/api/keys/platforms/<id>/certificate` | | the certificate the platform presents now; `keys.view` |
| POST 🔑 | `/api/keys/platforms/<id>/certificate` | `{"sha256"}` | accept a certificate (409 when the platform presents another); `keys.manage` |
| PUT 🔑 | `/api/keys/platforms/<id>/actions` | `{"actions": [...]}` | turn actions on or off; the answer says what each needs; `keys.manage` |
| POST | `/api/keys/platforms/<id>/read` | `{}` | read back what the token can do, then read the platform (502 with why when it failed); `keys.manage` |
| GET | `/api/keys/platforms/<id>` | | one connection, the objects it read, and how they compare with the SSH scan; `keys.view` |
| POST 🔑 | `/api/keys/platforms/<id>/token` | `{"token_id", "token", "expires_at"}` | replace the token: read back against the platform first, taken only when the platform takes it, it reads what the old one read and can do no more than needed (409 with why, and the old token stays); `keys.manage` |
| POST | `/api/keys/platforms/<id>/token/previous` | `{}` | the replaced token was deleted on the platform: the reminder goes; `keys.manage` |
| DELETE 🔑 | `/api/keys/platforms/<id>` | | remove it, its token and what it read; `keys.manage` |
| POST | `/api/keys/ssh-ca/plan` | `{"kind": "trust", "hosts": [...], "users", "host_cert", "rollback"}` or `{"kind": "krl", "hosts": [...]}` | save a change plan of `ssh-ca-trust` or `ssh-ca-krl` steps and run nothing; `plans.edit` |
| POST | `/api/hostkey/confirm` | `{"host", "port", "fingerprint"}` | confirm a host key before a password goes there *(in progress)* |
| GET | `/api/access?host=` | | how scans read each host, and unreadable folders |
| GET | `/api/access/script?host=\|user=&remove=1` | | the read-only access setup or removal script |
| POST 🔑 | `/api/access/grant` | `{"host", "password", "admin_user"?, "remove"?}` | run that script once with sudo; 10/min |
| GET | `/api/audit[?limit=]` | | newest entries (≤ 1000) |
| GET | `/api/audit/verify` | | `{"valid", "entries_checked", "first_bad_id", "head"}`. With the [key enclave](security.md#key-enclave), `head` says whether the log still ends where the enclave last signed it (`{"enclave", "ok", "why"}`), and `valid` is false when it does not |

### The agent

The [optional agent](agent.md), per host. Built, not lab-tested. Reading takes `keys.view`; everything else takes `keys.manage` and a fresh password, and is in the audit log.

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/agents` | | every host with `enabled`, `state` (`off`, `on`, `needs-podman`, `running`, `stopped`, `removed`, `failed`, `wiped`), the pinned key's `fingerprint`, `runtime`, `image`, the manifest `counter`, `detail`, `deploy_ready`, `mode` (`ssh` or `monitoring`), the `plugins` on record (its manifest's, or, while a manifest Set up again set aside stands unreplaced, the ones the controller last applied there, which the Plugins form ticks), `manifest_aside` (what Set up again set aside, `outcome`, `sha256`, `counter`, `plugins`, until an apply puts a manifest in place, else null), `mldsa_key` and `mldsa_pending` (fingerprints) and `setup_again` (its `storageforge-agentctl` predates ML-DSA-87: Set up again is the action); the configured `image`; and `plugins`: the signed plugins of the release, each with its `needs`, `privileged`, `root_in_effect` (the files plugin) and a `note` in words |
| PUT 🔑 | `/api/agents/<host>` | `{"enabled": bool}` | the per-host switch. Does nothing on the host. Off is refused (409) while an agent is enrolled there; a network device is refused. Returns a `hint` of what the last scan knows of a runtime |
| POST 🔑 | `/api/agents/<host>/install` | `{"install_podman": bool, "accept_new_key": bool}` | set the agent up and enroll it, in the background: 202 with a `group_id` to poll as a deploy. 409 when the agent is off for the host, an agent is enrolled already, the host has no deploy access, or the image, its signature or `storageforge-agentctl` is not configured, or that `storageforge-agentctl` predates ML-DSA-87 (an agent enrolled with it would check Ed25519 alone: nothing is enrolled, and the reason says to put this release's in `STORAGEFORGE_AGENT_DIR`). A host with no runtime ends in `needs-podman` until `install_podman` is true. `accept_new_key` replaces another controller's key pinned on the host. Where an agent was `wiped`, enrolling one again also needs `agent.privilege`: 403 with `code: privilege` otherwise |
| POST 🔑 | `/api/agents/<host>/setup-again` | `{}`, or on a monitoring-only host `{"line": "storageforge-agent-adopt …"}` | [set an enrolled agent up again](agent.md#setting-an-enrolled-agent-up-again) in place, keeping its identity: the setup again (this release's `storageforge-agentctl`, the controller's ML-DSA-87 key pinned there), then its plugins applied again, which pins the agent's ML-DSA-87 key. The setup decides about the manifest on the host by its digest and says so: `signed-again` (the controller's own copy, signed again with both keys), `set-aside` (another manifest, an earlier one than the controller's own copy, one whose copy here does not verify as the controller's own for this agent and machine, or the controller's own where an apply beside the setup, such as a Plugins save while it runs, changed the copy after the setup was made from it; moved aside with its plugins' files, the `warning` naming what can have left it there; the agent runs nothing until a manifest is applied, which the apply of its plugins does; the plugins on record are kept until one lands, and a later Set up again applies them and says what was set aside) or `none`. Through deploy access in the background: 202 with a `group_id` and the `detail` its line shows until it ends, which keeps what is to be done still (a manifest set aside, a stopped agent, a plugin left out). On a monitoring-only host, from the line of the setup an admin ran there by hand, which carries that outcome as `manifest=`, taken only from the machine id and host key on record (409 otherwise, and 409 for a line with no outcome the controller can stand behind); 400 with `code: line` without one; answers `controller_mldsa`, `mldsa`, `mldsa_key`, `manifest` (`outcome`, `sha256`, `counter`) and a `warning` when the agent's key is not pinned yet or a manifest was set aside. 409 when no agent is enrolled (Install; on a monitoring-only host, adopting the host from the line its setup prints), when the agent was wiped, or when the release has no `storageforge-agentctl` that reads ML-DSA-87. A plugin applied again that declares privileges takes `agent.privilege`: 403 with `code: privilege`. Audited as `agent.setup-again`, with the manifest signed again and the outcome the setup reported |
| POST 🔑 | `/api/agents/<host>/<start\|stop\|restart\|status\|check>` | `{}` | ask the host's `storageforge-agentctl`. `start` and `restart` of an agent enrolled with no manifest answer a `warning`: it runs nothing until its Plugins are saved. `status` returns `running`, `runtime`, `counter`, the `pinned` fingerprint and whether the host's `key_matches` it. `check` is the check from outside ([wipe and stop](agent.md#wipe-and-stop)): `checked`, `clean` and `findings`; any finding wipes the agent. Audited as `agent.check` |
| POST 🔑 | `/api/agents/<host>/plugins` | `{"plugins": ["name", …], "accept_new_key": bool}` | sign a new manifest naming these plugins of the release and have the host's container made for it, which starts a stopped agent (the step for one enrolled with no manifest, which Keys → Agents offers it); the plugins then reach the agent through its tunnel. 409 with `code: setup-again`, before anything reaches the host, where its `storageforge-agentctl` predates ML-DSA-87: set the agent up again first. The answer's `mldsa` says what became of the agent's ML-DSA-87 key (`pinned-now`, `pinned`, `changed`; `none`, `old-agentctl` or `refused` with a `warning`, never a plain success). A plugin that declares any privilege on the host, and `accept_new_key` (a receiver key other than the one the host pinned), also need `agent.privilege`, which admins hold: 403 with `code: privilege` otherwise; for the files plugin the reason says it is root on the host in effect, and a granted answer carries a `warning` saying so. Audited as `agent.plugins`, with `root_in_effect` |
| POST 🔑 | `/api/agents/monitoring` | `{"host", "address", "port", "arch"}` | a [monitoring-only host](agent.md#monitoring-only-hosts): registered with its agent switched on in mode `monitoring`. 409 for a name or address StorageForge has already. Audited as `agent.monitoring` |
| GET | `/api/agents/<host>/setup` | | for a monitoring-only host: the setup `script` to run there by hand as root, the program's `program_sha256` and `program_size`, and `how`. The script holds public keys, and for an enrolled agent the manifest the host runs, this controller's own copy, signed again with both keys, a new signature on every download, audited as `agent.manifest-resign` with its sha256 and counter. 409 for a host that is not monitoring-only, or a `storageforge-agentctl` in `STORAGEFORGE_AGENT_DIR` from before ML-DSA-87. `keys.manage` |
| GET | `/api/agents/program/<arch>` | | `storageforge-agentctl` for `x86_64` or `aarch64`, to copy to such a host. `keys.manage` |
| POST 🔑 | `/api/agents/<host>/adopt` | `{"line": "storageforge-agent-adopt …", "install_podman": bool}` | the line the setup printed: pins the host key in it as one a person compared, records the machine id, and enrolls the agent through `storageforge-agentctl`. 409 for a line that names no `mldsa87=` of this vault's key (one printed by a setup from before this release: nothing is pinned or enrolled), and for a host whose agent is enrolled already (Set up again takes its line). Takes `agent.privilege`. Audited as `agent.adopt` |
| GET | `/api/agents/<host>/records` | `?plugin=&limit=` | what the host's agent reported, newest first, each row with `source: agent` and `label: reported by agent`, and `peer`: the receiver's own count of batches, gaps, repeats, refusals, sessions and when it last heard from it, with what the agent last said of itself under `claims`, `actions`: what its reports caused or asked for (agent_actions), `disks` (the disks plugin's last reading per disk, beside the SSH collector's as `scan`), `files` and `files_state` (the files plugin's changes, with `hand_edit`, `indexed` and `checked`, and what it watches), and `inventory` (the scan plugin's last run). `hosts.view` |
| POST 🔑 | `/api/agents/<host>/mldsa/accept` | `{"expect": "SHA256:…"}` | take the ML-DSA-87 key the agent came back with (`mldsa_pending`) in place of the pinned one, but only the key whose fingerprint `expect` names, as the page showed it: 400 without it, 409 with `code: pending-changed` when another key is waiting now (the page asks again). Takes `agent.privilege`. Audited as `agent.mldsa-accept`, with the fingerprint expected |
| DELETE 🔑 | `/api/agents/<host>` | | forget the pinned key, then remove the container, the agent's key, both accounts, the sudoers line and the program from the host. `problems` lists what could not be done there |

### Key enclave

Off unless `STORAGEFORGE_ENCLAVE` is set ([security](security.md#key-enclave)). Reading takes `keys.view`, the rest `keys.manage`.

| Method | Path | Body | Returns |
| :--- | :--- | :--- | :--- |
| GET | `/api/enclave` | | `{"on", "state", "label", "detail", "vm_possible", "why_no_vm"}`, and with it on: `counts`, `tasks`, `limits`, `chain`, `stepup`, `channel`, `second_lock`. `state` is `off`, `unlocked`, `locked`, `lockdown` or `down` |
| POST 🔑 | `/api/enclave/unlock` | `{"secret", "password"?}` | hands the typed vault secret to a locked enclave; 6/min. `password`: the account's own, which lifting a lock-down takes once step-up is on |
| POST 🔑 | `/api/enclave/lock` | `{}` | the enclave forgets every key |
| POST | `/api/enclave/stepup` | `{"password"}` or `{"fido": {"id", "authenticatorData", "clientDataJSON", "signature"}}` | the enclave checks the proof itself and gives this session a token for 5 minutes; 5/min. `403` with `enroll: true` when the account has no record |
| POST | `/api/enclave/stepup/begin` | `{}` | a challenge the enclave made, as WebAuthn request options, for a security key enrolled with it |
| POST 🔑 | `/api/enclave/stepup/enroll` | `{"password", "secret"?}` | gives the enclave this account's password hash and security keys. After the first person: `403 {"stepup": true}` without a token, unless `secret` is the vault secret |
| POST 🔑 | `/api/enclave/chain/accept` | `{}` | takes a cut audit log as it is now; written to the log first |

A route that needs a step-up the enclave checks (making or importing a key, a sensitive secret) answers `403 {"error", "stepup": true}`: call `POST /api/enclave/stepup` and retry.

## Designs and planner

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/planner/hosts` | | scanned hosts and saved designs; whether the example shows |
| GET | `/api/planner/design?host=&source=saved\|scan\|inventory` | | the saved design, the latest scan with saved intent, or inventory without the saved design overlay; `shares_deployed` says this design's shares are the ones last deployed |
| PUT | `/api/planner/design` | a `storageforge/v1` `StorageBlueprint` | save and rebuild the host's graph |
| POST | `/api/planner/changes` | a `storageforge/v1` `StorageBlueprint` (saved or not) | `{host, name, tasks, manual, left, destructive}`: the change-plan tasks that bring the scanned host to the design, what needs doing by hand, and what the design leaves alone. Stages nothing; 409 when the host has not been scanned |
| PUT | `/api/planner/example` | `{"show"}` | show or hide the example host for everyone |
| GET | `/api/planner/activity?host=` | | staged changes, moves, shares, jobs, drift and unreadable folders on a host |

### Also for designs

| Method | Path | |
| :--- | :--- | :--- |
| PUT | `/api/planner/offsite` | `{"host", "offsite"}`: mark whether a host counts as offsite |

## Plans

Each plan type has the same shape: list, create, one, check, script.

| Method | Path | |
| :--- | :--- | :--- |
| GET, POST | `/api/changes` | list; create from `{"name", "tasks": [{"type", "host", "params"}]}` |
| GET, PUT, DELETE | `/api/changes/<id>` | |
| GET | `/api/changes/types` | task types and their fields |
| POST | `/api/changes/check` | check a plan, saved or not |
| GET | `/api/changes/<id>/script`, `/api/changes/<id>/ansible` | downloads |
| GET, POST | `/api/moves` | list; create from `{"name", "steps": [{"method", "src": {"host", "path"}, "dst": {…}, "options"}]}` |
| GET, PUT, DELETE | `/api/moves/<id>` | DELETE answers 409 while jobs are deployed |
| POST | `/api/moves/check` | |
| GET | `/api/moves/<id>/script` | download |
| GET | `/api/shares/check?host=` | the host's designed shares, checked |
| GET | `/api/shares/script?host=` | download |
| POST | `/api/shares/validate` | `{"host", "export", "index"?}`: check one share before saving |
| POST | `/api/shares` | `{"host", "export", "index"?}`: add, or replace share `index` |
| DELETE | `/api/shares?host=&index=` | remove a designed share |
| GET | `/api/shares/old?host=` | the shares in the host's own config: whether each can be removed (and why not), the lines that would go, whether a removal is queued |
| POST | `/api/shares/old` | `{"host", "shares": [{"protocol", "name", "path", "clients"?}]}`: queue their removal from the host's own config in its design, all or none |
| DELETE | `/api/shares/old?host=&protocol=&name=&path=` | keep that share after all: its queued removal leaves the design |
| GET, POST | `/api/tasks` | list (with block types, templates, schedules, where installed); create from `{"name", "host", "schedule", "blocks", "on_fail"}` |
| GET, PUT, DELETE | `/api/tasks/<id>` | DELETE answers 409 while installed |
| POST | `/api/tasks/check`, `/api/tasks/script` | for a task body, saved or not |

## Deployments

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/deploy` | | access per host, jobs, deployed, alerts, drift, settings, recent runs, `share_hosts` (scanned hosts with designed shares) |
| GET | `/api/notifications?host=&kind=&level=` | | the notification center: open alerts in `groups` by host and kind with a `count`, critical first, then warning, then information, the newest group first within a level; snoozed and muted ones apart in `quiet`; `counts` by level; the `mutes` in force. Takes `deploy.view` |
| GET | `/api/notifications/summary` | | `counts` by level and `total`, without the snoozed and muted |
| GET | `/api/notifications/history?q=&host=&kind=&event=&limit=&offset=` | | everything that happened to a notification, newest first: opened, escalated, resolved, and who acknowledged or snoozed it |
| POST, DELETE | `/api/notifications/ack/<key>` | `{"note"?}` | say you are on it, or take that back. It removes nothing; takes `notifications.manage`; audited |
| POST, DELETE | `/api/notifications/snooze/<key>` | `{"hours", "note"?}` | snooze for a minute to 30 days, or end it. Refused (400) for a critical notification, drift or a security finding; audited |
| POST | `/api/notifications/mutes` | `{"host"?, "kind"?, "note"?, "days"?}` | mute a kind on a host (shell patterns, `*` for any) until removed or for `days`. Refused for drift and security kinds, and never covers a critical notification; audited |
| DELETE | `/api/notifications/mutes/<id>` | | remove a mute; audited |
| POST | `/api/notifications/fix/<key>` | | save the notification's prepared fix as a change plan and say which (`plan`). 400 when it carries none. Nothing runs: the plan is deployed like any other. Takes `plans.edit`; audited |
| POST | `/api/notifications/undo/<plan>` | | save the way back of a fix that was prepared as that plan, as a plan of its own |
| POST | `/api/deploy/setup-script` | `{"remove"?}` | download; makes the deploy keys on first use |
| POST 🔑 | `/api/deploy/access` | `{"host", "password", "admin_user"?, "remove"?}` | set deploy access up (or remove it) with sudo once; 10/min |
| POST 🔑 | `/api/deploy/adopt` | `{"host"}` | after running the setup by hand: bind and test |
| POST 🔑 | `/api/deploy/start` | `{"kind": "jobs"\|"shares"\|"changes"\|"tasks"\|"schedules", "ref", "mode": "report"\|"apply", …}` | see [Deployments](deployments.md#running-a-deploy); returns `{"group", "hosts"}` |
| GET | `/api/deploy/groups/<id>` | | the runs of one deploy, with output (poll while running) |
| GET | `/api/deploy/runs[?host=&limit=]`, `/api/deploy/runs/<id>` | | history, or one run's output |
| GET | `/api/deploy/jobs/<id>` | | a deployed job and its runs |
| POST | `/api/deploy/jobs/<id>/<verb>` | | `dryrun`, `log`, `snapshots`; 🔑 for `run`, `verify`, `check` (a backup job's repository), `pause`, `resume`, `cutover` |
| POST | `/api/deploy/jobs/<id>/browse` | `{"snapshot", "path"}` | list a folder in an rsnapshot or backup job's snapshot |
| POST 🔑 | `/api/deploy/jobs/<id>/restore` | `{"snapshot", "path"}` | copy it back as `<path>.restored-<time>` |
| GET, PUT | `/api/deploy/settings` | `{"report_url", "alerts": {…}}` | |
| POST | `/api/deploy/settings/test` | | send a test alert; 10/min |
| POST | `/api/jobs/report` | a run result; `Authorization: Bearer <job token>` | no session; 120/min |
| GET, POST | `/api/remote/nodes` | POST `{"name", "endpoint"}` | nodes that dial in; POST returns its install script once |
| POST | `/api/remote/nodes/<id>/adopt` | | scan a connected node and test a signed run; call again while it says `scanning` |
| DELETE | `/api/remote/nodes/<id>` | | revoke a node: cuts its tunnel |
| POST | `/api/jobs/state` | a state event; `Authorization: Bearer <job token>` | no session; 120/min |

### Also for deploys

| Method | Path | |
| :--- | :--- | :--- |
| POST | `/api/deploy/check` | 🔑 `{"host"}`: what the host can run, by a signed probe, or from its last scan if not set up |
| GET | `/api/deploy/snapjobs` | rsnapshot and snapper jobs found on hosts, imported or not |
| GET | `/api/deploy/snapjobs/advice` | which snapshot tool suits a folder's filesystem |
| POST | `/api/deploy/snapjobs/probe` | 🔑 `{"host"}`: look again as root (signed, read-only) |
| POST | `/api/deploy/snapjobs/import` | 🔑 `{"host", "tool", "config"}`: track a job found on a host |
| POST | `/api/deploy/snapjobs/snapper` | 🔑 create a snapper config on a btrfs subvolume |
| GET | `/api/deploy/backupjobs` | restic, Borg and Kopia backups found on hosts, redacted on the host |
| POST | `/api/deploy/backupjobs/probe` | 🔑 `{"host"}`: look again as root (signed, read-only) |
| POST | `/api/deploy/backupjobs/import` | 🔑 `{"host", "key"}`: track a backup found on a host, leaving it as it is |
| POST | `/api/deploy/backupjobs/take-over` | 🔑 `{"job", "key_secret"` or `"key_file", "sources", "repository", "credentials"}`: a Moves plan whose backup steps take an imported backup over when deployed (needs `plans.edit` too) |
| POST | `/api/deploy/jobs/<id>/give-back` | 🔑 what a job took over, or what was taken over from an imported backup, runs again as its host set it up |
| POST | `/api/deploy/jobs/<id>/restore-test` | `{"scratch", "name", "sample", "schedule"}`: a change plan with a restore test of a backup job, on its host with the job's own key and settings; nothing runs until the plan is deployed (`plans.edit`) |

## Security

See [Ransomware defense](ransomware-defense.md). Reads need `security.view`. 🔑 runs on a host or changes state, and asks for a fresh password. Where it says *mode*, `preview` returns the script, `report` dry-runs it (the default) and `apply` does it; the answer has `ok`, `status` and `output`, and is 409 with `error` if the run failed. Nothing is recorded unless the host confirmed it.

| Method | Path | Body or query | Needs |
| :--- | :--- | :--- | :--- |
| GET | `/api/security/posture` | `?host=` | what is known about each host, and every reason it is not fine. `public` on a host is what tunnels there publish, a sentence each |
| GET | `/api/security/events` | `?host=&all=1` | alarms; `all` includes routine events |
| POST 🔑 | `/api/security/events/<id>/ack` | | `security.emergency` |
| POST 🔑 | `/api/security/measure` | `{"host"}` | `security.manage` |
| POST | `/api/security/report` | `{"lines": [...]}`, `Authorization: Bearer <sentinel token>`, no session | a sentinel's token; it speaks only for its own host |
| GET | `/api/security/worm/holds` | `?host=` | holds, quorum, what is waiting, the clock |
| POST 🔑 | `/api/security/worm/hold` | `{"host", "snapshot", "retention_days"\|"legal_hold", "hold_tag"?, "create"?, "mode"}` | `security.emergency` |
| POST 🔑 | `/api/security/worm/release` | `{"hold_id", "release_legal"?}` | `security.emergency` |
| POST 🔑 | `/api/security/worm/quorum/approve` | `{"timelock_id"}` | `security.emergency`, a different established admin |
| POST 🔑 | `/api/security/worm/abort` | `{"timelock_id"}` | `security.emergency` |
| POST 🔑 | `/api/security/worm/break-glass` | `{"timelock_id", "break_glass_key"}` | `security.emergency` |
| POST 🔑 | `/api/security/worm/break-glass/key` | | `security.emergency`; the first key at once, a replacement after a timelock |
| POST 🔑 | `/api/security/worm/cool-off` | `{"hours": 12\|24\|48\|72}` | `security.emergency`; it cannot be shortened |
| POST 🔑 | `/api/security/worm/clock/clear` | `{"host"}` or `{"controller": true}` | `security.emergency` |
| GET | `/api/security/canaries` | `?host=` | decoys and, for a host, its sentinel |
| POST 🔑 | `/api/security/sentinel` | `{"host", "folders", "names"?, "armed"?, "actions"?, "minutes"?}` | `security.sentinel`; takes effect at the next deploy (`/api/deploy/start`, kind `security`, with `remove` or `rearm`) Deploying it (`/api/deploy/start`, mode `apply`) takes this and `deploy.apply` |
| POST 🔑 | `/api/security/canaries/test` | `{"host"}` | `security.manage`; returns `latency_ms` |
| GET | `/api/security/mac/status` | `?host=` | access control as measured |
| POST 🔑 | `/api/security/mac/remediate` | `{"host", "boolean", "value", "mode"}` or `{"host", "path", "type", "mode"}` | `security.manage` |
| GET | `/api/security/firewall/quarantine` | `?host=` | |
| POST 🔑 | `/api/security/firewall/quarantine` | `{"host", "ip_address", "minutes"?, "reason"?, "mode"}` | `security.manage` |
| DELETE 🔑 | `/api/security/firewall/quarantine/<ip>` | `?host=&mode=` | `security.manage` |
| POST 🔑 | `/api/security/firewall/vip` | `{"vips": [...]}` | `security.emergency` |
| POST 🔑 | `/api/security/firewall/airgap` | `{"host", "enabled"?, "mode"}` | `security.emergency` |
| GET | `/api/security/behavior` | `?host=` | change rate, ransom names, entropy |
| POST 🔑 | `/api/security/behavior/entropy` | `{"host"}` | `security.manage` |
| POST 🔑 | `/api/security/behavior/diff-scan` | `{"host"}` | `security.manage` |
| GET | `/api/security/integrity` | `?host=` | AIDE and Lynis as last read |
| POST 🔑 | `/api/security/integrity/run` | `{"host", "tool": "aide-init"\|"aide-check"\|"lynis", "mode"}` | `security.manage` |
| GET | `/api/security/compliance/standards` | | |
| GET | `/api/security/compliance/status/<host>` | `?profile=` | readings against a standard; `score` is null until measured |
| POST 🔑 | `/api/security/compliance/init` | `{"host", "profile", "mode"}` | `security.manage` |
| GET | `/api/security/incident/blast-radius` | `?host=&at=` | no file counts without a scan since the incident |
| POST 🔑 | `/api/security/incident/brake` | `{"host", "path"?, "client_ip"?, "pid"?, "minutes"?, "actions"?, "mode"}` | `security.emergency`; returns the outcome of each step |
| POST 🔑 | `/api/security/incident/clean-room` | `{"host", "snapshot", "mount"?, "remove"?, "mode"}` | `security.emergency` |


### Policy, detection and response

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET, POST 🔑 | `/api/security/waivers` | `{"host", "finding", "reason", "days"}` | `security.manage`; a host may be `*` |
| GET, POST 🔑 | `/api/security/profiles` | `{"name", "base", "overrides": {"target_lynis", "min_worm_days", "add", "drop"}}` | use as `custom:<name>` |
| DELETE 🔑 | `/api/security/profiles/<id>` | | the `pk` of a profile in the `custom` list of `/api/security/compliance/standards`. `400` while a host is measured against it, `404` when there is none |
| POST | `/api/security/compliance/reconverge` | `{"host", "profile"}` | stages a plan: `plans.edit`. `by_hand` lists the rest, each with why |
| GET, POST 🔑 | `/api/security/compliance/reconverge/auto` | `?host=` / `{"host", "enabled"}` | whether a drift on the host stages its own re-converge plan, and the plan staged for the last drift (`plan_id`). Changing it: `security.manage` and `plans.edit` |
| GET | `/api/security/compliance/script` | `?host=&profile=` | `sf-init-compliance.sh`: `plans.scripts` |
| POST | `/api/security/integrity/stage` | `{"host"}` | Lynis findings as a plan |
| GET, POST 🔑 | `/api/security/worm/policies` | `{"host", "pattern", "days", "legal", "auto"}` | saving and removing: `security.emergency` |
| POST 🔑 | `/api/security/worm/policies/apply` | `{"host", "mode"}` | `security.manage`; mode `apply` also takes `security.emergency` |
| POST 🔑 | `/api/security/worm/freeze` | `{"host", "target", "mode"}` | `security.emergency` |
| POST 🔑 | `/api/security/worm/preview` | `{"host", "snapshot", "live"}` | what a rollback would change. Only reads |
| POST | `/api/security/worm/preview/stage` | same | |
| POST | `/api/security/evidence` | `{"host"?, "from"?, "to"?}` | signed record: `audit.view` and `audit.verify`, 10 a minute |
| GET | `/api/security/mac/identity-anomalies` | `?host=` | sessions, flags and `offhours_reads`: `[{"user", "reads", "last", "source"}]` over the last 7 days |
| POST 🔑 | `/api/security/mac/identity/deploy` | `{"host", "enabled", "max_shares", "off_from", "off_to", "mode"}` | |
| GET | `/api/security/firewall/shares` | `?host=` | declared clients, what the firewall allows, who is connected |
| POST | `/api/security/firewall/shares/stage` | `{"host", "name", "service", "clients", "iface"}` | stages a fence |
| GET, POST 🔑 | `/api/security/firewall/tiers` | `{"tiers"}` | |
| POST 🔑 | `/api/security/behavior/falco` | `{"host", "rules", "enabled", "mode"}` | |
| POST 🔑 | `/api/security/behavior/yara` | `{"host", "dry", "rules"}` | |
| GET, POST 🔑 | `/api/security/behavior/yara/rules` | `{"name", "body", "enabled"}` | |
| POST 🔑 | `/api/security/behavior/thresholds`, `/filters` | | |
| GET, POST 🔑 | `/api/security/playbooks` | `{"name", "trigger", "conditions", "actions", "mode"}` | mode: `dry_run`, `confirm`, `live` |
| POST 🔑 | `/api/security/playbooks/runs/<id>` | `{"confirm"}` | |
| POST 🔑 | `/api/security/packages/check`, `/bundle` | `{"host"}` | |
| POST 🔑 | `/api/security/incident/clean-room/sweep` | `{"host", "mount"}` | |
| GET | `/api/security/dash/tile/<kind>`, `/api/security/timeline`, `/api/security/badges` | | |
| GET | `/api/security/webauthn` | | this account's own keys, whether a touch is required and whether one is fresh. Any signed-in account |
| POST | `/api/security/webauthn/assert/begin`, `/finish` | | a touch, good for 5 minutes. Any signed-in account, on its own keys |
| POST 🔑 | `/api/security/webauthn/register/begin`, `/finish` | | enroll a key: an account that has one touches it first. Any signed-in account, for itself |
| DELETE 🔑 | `/api/security/webauthn/<id>` | | remove one of this account's keys, with a touch on a key it still has |

### Post-quantum SSH key exchange

See [Post-quantum key exchange](security.md#post-quantum-key-exchange). Changing the policy or an exception takes `settings.manage`, a fresh password (🔑) and, for an account with a hardware key, a touch on it: without one the answer is `403 {"error", "webauthn": true}`; call `POST /api/security/webauthn/assert/begin` and `/finish`, and retry. Each change is audited with its reason.

| Method | Path | Body | Needs |
| :--- | :--- | :--- | :--- |
| GET | `/api/crypto/inventory` | | the crypto inventory: `generated_at`, `summary` (`pq`, `hybrid`, `classical_exception`, `classical_no_pq`, `needs_action`) and `sections`, each `{key, title, rows}`; a row has `id`, `area`, `item`, `mechanism`, `status`, `detail`, `action` and, where it is about one, `host`, `device`, `address` (a host not scanned yet) or `peer`, and `hosts` where it is about several, and on a row of what is installed on a host that can be acknowledged, `ack` (the body of `POST /api/crypto/ssh/acknowledge`), and on a row that counts hosts and devices without being about one (SSH host keys, the SSH CA's certificates), `detail_unseen`, the detail without those counts. It reads what is recorded and opens no connection to a host; `security.view`. A row with `host`, `address` or `hosts` is left out without `hosts.view`, one with `device` without `devices.view`, and one with both without either (installed scripts on a host to a device, by its name or its address), and `summary` counts the rows that are shown; an account without both views reads `detail_unseen` as such a row's `detail`; the controller's own TLS endpoints (`tls-peer`) are no host or device and stay. The command line (`crypto inventory`) lists everything. See [Crypto inventory](security.md#crypto-inventory) |
| GET | `/api/crypto/ssh` | | `policy`, `pq_kex`, `classical_kex`, what this controller's ssh offers (`controller`: `kex`, `pq`, and `error` when it could not run `ssh -Q kex` at all), every `exceptions` row (with `expired`, and `shared_with`: the machines at its address that have no exception, so a host-run script that reaches it by that address alone stays post-quantum only, and one that names the host uses the exception; `orphan`, its host or device is gone; `no_effect`, an address exception stored before addresses had one form (a port in it, a trailing dot, an inet_aton form), which matches nothing; for such a one `regrant`, the one form to grant it to again (null when there is none, when it has an exception of its own, or when a known host or device is reached there, which takes one by name instead), `reached`, the machines at that form, and `advice`, `[why, what to do]` as the inventory and the command line say it; for an address exception in its one form where a known host or device is reached too, `beside`, those machines, and `beside_note`, what the exception is then worth: their own exception decides at their port and in scripts that run on hosts, and the address's on every other port; `shared_with` is then empty), and `subjects`: each host's and device's state as below, and `probe_all`, the last or running Check all (`running`, `count`, `total`, `truncated`, `done`, `errors`, `skipped`, `started_at`, `finished_at`, `by`; the counts only to an account with both `hosts.view` and `devices.view`, as they are of both, and only `running`, `by`, `started_at` and `finished_at` to any other). `security.view`; hosts (and address exceptions) are left out without `hosts.view`, devices and `unmatched` without `devices.view`, and an address exception whose `reached` names a machine of a kind the account may not see is left out with it, while `beside` names only the machines the account may see and `beside_note` speaks of the others unnamed |
| GET | `/api/crypto/ssh/host/<name>`, `/api/crypto/ssh/device/<name>` | | one host's or device's state: `status` (`pq`, `exception`, `refused`, `classical` or `unknown`), `kex`, `still_classical`, `exception`, `shared` (other machines at its address and port), `shared_with` (machines at its address that have no exception), each naming hosts only to an account with `hosts.view` and devices only with `devices.view`, and `offer`, the probe on the port it is reached at (`offered`, `pq`, `classical`, `banner`, `probed_at`, `error`); 400 for a name StorageForge does not know; `hosts.view` or `devices.view` |
| PUT 🔑 | `/api/crypto/ssh/policy` | `{"mode": "strict"\|"prefer"}` | `settings.manage` and step-up |
| POST 🔑 | `/api/crypto/ssh/exceptions` | `{"type": "host"\|"device"\|"address", "subject", "reason", "days"?}` | grant one (201): a known host or device, named exactly, or (`address`) one IP or DNS name of a host not scanned yet, written plainly (no port, no IPv4 form only `inet_aton` reads, such as `0x0a.0.0.5` or `10.5`), which becomes the host's at its first scan and is refused for an address a known machine is reached at, however that address is spelled; a reason of 3 to 500 characters; `days` a whole number from 1 to 3650 (a JSON integer or a string of digits: `true`, `1.5`, `NaN` and `1e309` are a 400), or none. Answers the exception with `shared_with` (filtered as above). `settings.manage` and step-up, and `hosts.view` for a host or an address or `devices.view` for a device (403 otherwise, naming the view it takes); a refusal for an address a machine is reached at names that machine only to an account that may see it |
| DELETE 🔑 | `/api/crypto/ssh/exceptions/<host\|device\|address>/<name>` | | remove one, answering what it was; 404 when there is none. An address exception is found by its one form or by the spelling it was stored with, whatever that is (a name with a control character in it is answered 400); one in an old spelling whose one form is where a machine of a kind the account may not see is reached is answered 404 and left in place, as it is not shown (one in its one form is the address's, and comes off with `hosts.view`); `settings.manage` and step-up, and `hosts.view` or `devices.view` as for granting |
| POST 🔑 | `/api/crypto/ssh/acknowledge` | `{"host", "destination"}` or `{"host", "legacy": true}` | you checked the host, and what is installed there no longer allows classical key exchange to `destination` (or nothing an earlier version installed there still runs ssh with OpenSSH's default key exchange): drops only what is stale on that host now, never a destination still allowed, and answers `acknowledged`, what went; 400 without exactly one of the two, 404 when nothing there is stale. Audited as `crypto.ssh_kex.acknowledge`; `settings.manage` and step-up, and `hosts.view` (403 otherwise); a destination that is a device's (by its name or its address, as the inventory row's `device`) is answered 404 without `devices.view`, as its row is not shown |
| POST | `/api/crypto/ssh/probe` | `{"type", "subject"}` or `{"all": true}` | read the key exchange offer of one known host or device (`type` is `host` or `device`; an address is refused with 400) now, within 5 s, without logging in, and store it; answers the state with `probe` (`banner`, `offered`, `pq`, `error`), with `shared` and `shared_with` naming hosts only to an account with `hosts.view` and devices only with `devices.view`, as the GET route of the machine does. `{"all": true}` starts a check of every host and device (the first 500) in the background, 8 at a time and within 10 minutes, and answers 202 with `probe_all` at once (its counts filtered as in `GET /api/crypto/ssh`); `GET /api/crypto/ssh` shows its progress and the results. While one runs, another is answered 409 with `Retry-After`. `scans.run`; a host also `hosts.view`, a device, or all, also `devices.view` (403 otherwise, naming the view it takes for one machine) |

## Map

See [Infrastructure map](infrastructure-map.md). Reads need `map.view`; exposure, reach and firewall detail also need `security.view`.

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/map` | `?layers=&host=&at=&redact=1` | nodes and edges; `at` goes back in time |
| GET | `/api/map/node/<id>`, `/api/map/edge` | `?src=&dst=&rel=` | evidence and history |
| GET | `/api/map/snapshots` | `?host=` | the timeline |
| GET | `/api/map/exposure` | `?scope=lan\|vpn\|any&host=` | |
| GET | `/api/map/reach` | `?from=&to=&port=&proto=` | |
| GET | `/api/map/coverage` | `?host=` | workloads no hold or decoy reaches |
| POST | `/api/map/whatif` | `{"tasks", "flows"}` | reads only |
| POST | `/api/map/stage` | `{"plan", "tasks"}` | `plans.edit` |
| POST 🔑 | `/api/map/placeholders/<id>/promote` | | `keys.manage` |
| GET | `/api/map/export` | `?format=&layers=&redact=1` | audited |
| GET, POST, DELETE | `/api/map/views`, `/api/map/annotations` | | `map.edit`. A view is seen by its owner, or by everyone with `"shared": true`, and changed only by its owner |
| GET, POST 🔑, DELETE 🔑 | `/api/map/manual` | `{"kind", "label", "url", "links"}` | `map.edit` |
| GET, POST, DELETE | `/api/map/designs` | `{"name", "doc"}` | `plans.edit` |
| GET | `/api/map/designs/migration-preview?host=` | | Requires `plans.edit`. Previews the merged v2 document and earlier map alternatives for one host, including their source names and owners. |
| GET | `/api/map/designs/<id>/compare`, `/export` | `?target=bash\|ansible\|terraform\|puppet` | |
| POST | `/api/map/designs/<id>/stage` | | what is missing, as a plan |
| GET | `/api/workloads`, `/api/network`, `/api/firewall`, `/api/exposure` | `?host=` | `/api/workloads` also returns `makers` (Xen Orchestra connections) and `truenas_makers` (scanned TrueNAS appliances with deploy-binding state and any stopped, unseeded VMs and unshared datasets read by a TrueNAS API connection) when `host` is omitted; `/api/exposure` gives each host's `items` (listeners and published ports, with `level` and the `rule` that decides; `tunnel` where a tunnel publishes it) and `tunnels` (what each tunnel on the host publishes: `public`, `local`, `label`, `level`, `running`) |
| GET | `/api/workloads/libvirt` | `?host=` | each libvirt host's networks and storage pools, from its last reading. A libvirt VM in `/api/workloads` carries its disks, snapshots and guest agent state |
| GET | `/api/workloads/placement` | `?host=&path=&use=vm\|database\|data` | placement advice for that path: `advice` of `{level, text}` ([Workloads](workloads.md#placement-advice)) |
| GET | `/api/workloads/capture` | `?host=&runtime=&name=&format=` | the definition a workload would be captured as (`compose`, `quadlet`, `libvirt`, `incus`), saved nowhere |
| GET | `/api/workloads/captures`, `/api/workloads/captures/<id>` | `?host=`; `?raw=1` | adopted workloads with their `state` (same, drifted, gone) and `drift`; one capture's definition |
| POST | `/api/workloads/captures` | `{host, runtime, name, format, note}` | adopts a workload by saving its capture. `plans.edit`, audited as `workload.adopt` |
| DELETE | `/api/workloads/captures/<id>` | | forgets a capture. `plans.edit`, audited as `workload.forget` |
| GET | `/api/changes/<id>/export/terraform`, `.../opentofu`, `.../puppet` | | the plan's workload steps as `main.tf` or a Puppet manifest. `plans.scripts`, audited as `changes.export.<target>` |
| GET | `/api/toolbox/catalog`, `/api/toolbox/catalog/<id>` | | `workloads.view`. The [Toolbox](toolbox.md) catalog: each entry's `trust` (`release-signed`, `packaged`, `operator-signed`, `unsigned`, `refused`) and why, `risks`, `gui_level`, `lab`; one entry with its YAML `text` |
| POST | `/api/toolbox/catalog/validate` | `{"yaml", "signature"?}` | `workloads.view`. Schema, risk labels, the SHA-256 of the text, whether the signature is an operator key's over it, and the `sign` command to run on your machine. Saves nothing |
| POST 🔑, DELETE 🔑 | `/api/toolbox/catalog/custom`, `/api/toolbox/catalog/custom/<id>` | `{"yaml", "signature"?}` | `hosts.command`. A custom entry, kept byte for byte |
| POST 🔑 | `/api/toolbox/catalog/sign` | `{"id", "signature"}` | `hosts.command`. Checks a signature made on the operator's machine and keeps it. Nothing is signed on the controller |
| POST 🔑 | `/api/toolbox/catalog/update` | `{"manifest", "signature", "entries"}` | `hosts.command`. An update of the official catalog: taken only when the release key signed the manifest and its serial is higher |
| GET, POST 🔑, DELETE 🔑 | `/api/toolbox/signers`, `/api/toolbox/signers/<name>` | `{"name", "public_key"}` | reading `workloads.view`, writing `hosts.command`. Operator public keys |
| GET | `/api/toolbox/installed`, `/api/toolbox/installed/<host>/<id>/status` | `?host=` | `workloads.view`. Installs, adapter status rows; for one tool its tiles, links and actions |
| POST | `/api/toolbox/preview` | `{"host", "tool" or "yaml", "method"?, "inputs"?, "exposure"?, "bind"?, "allow_from"?}` | `workloads.view`. The plan an install would be and its report; with `yaml`, a dry run of an entry not saved yet |
| POST | `/api/toolbox/stage` | as preview, with `"action": "install"\|"remove"`, `"with_data"?`, `"accept_unsigned"?` | `plans.edit`. Saves the plan (`plan_id`). A custom entry needs `hosts.command`; accepting an unsigned one a fresh password too |
| GET, POST | `/api/toolbox/<host>/<id>/actions`, `.../actions/<action>` | `{"values"}` | `plans.edit` to stage. An adapter action, saved as ordinary steps. WireGuard `add-peer` with `"psk": "generate"`, the default when `psk` is left out, also takes `keys.manage` and a fresh password: it makes the peer's preshared key in the vault and returns it once, as `psk` (`name`, `value`, `line`). `"psk": "none"` makes none, and the plan warns |
| POST | `/api/dsl/wg-psk` | `{"machine", "iface", "pubkey"}` | `keys.manage` and a fresh password. A preshared key for a WireGuard peer staged in the network workbench on a device or a Linux host: made in the vault for that machine's `wg-peer` use, and returned once as `name`, `ref` (`vault:<name>`, what the draft's `preshared-key=` takes) and `line` |
| GET, PUT | `/api/toolbox/overrides/<host>/<id>` | `{"yaml"}` | `plans.edit` (an `image` override needs `hosts.command`). Ports, bind, exposure, volumes, method or image of one tool on one host |
| GET | `/api/toolbox/updates`, `/api/toolbox/exposure` | | `workloads.view`; exposure `security.view`. Installs with a newer entry revision; what each tool listens on against what was staged |
| POST 🔑 | `/api/infra/measure` | `{"host"}` | `security.manage` |
| GET | `/api/sfnet` | | `hosts.view`. StorageForge's own WireGuard network: range, port, topology, and per member its address, state and which peers the readings confirm and hold their preshared key (`psk`); `psk.pairs` per pair whether both ends hold the current key, never the key. `controller` is the controller's own end: `error` is what its link last reported, and `old` is true for a link from an earlier release, with `remedy` saying how to install the new one |
| POST 🔑 | `/api/sfnet` | `{"range"?, "topology"?}` | `security.manage`. Make the network (`mesh` or `hub`); the range is picked when not given |
| POST 🔑 | `/api/sfnet/members` | `{"host", "endpoint"?, "hub"?, "reachable"?}` | `security.manage`. Add a scanned host |
| POST 🔑 | `/api/sfnet/members/remove` | `{"host"}` | `security.manage`. Revoke a member |
| POST 🔑 | `/api/sfnet/members/rotate` | `{"host", "cancel"?}` | `security.manage`. Ask for a member's key to be rotated; the plans that follow do it in two halves. `cancel` takes it back before the host has switched |
| POST 🔑 | `/api/sfnet/controller` | `{"endpoint"?, "hub"?}` or `{"on": host}` | `security.manage`. The controller as a member through its link (`docker-compose.sfnet.yml`), or: the controller runs on that member. `{"on": null}` takes the second back |
| POST 🔑 | `/api/sfnet/controller/apply` | | `security.manage`. Hand the link what the controller's interface should be, with its peers' preshared keys from the vault (refused while it is locked); `changed` says whether anything new was asked, and `warning` is there when the link's last report shows a link from an earlier release, which refuses what was written |
| POST 🔑 | `/api/sfnet/psk` | `{"host"?}` | `security.manage`. New preshared keys for that member's pairs, or every pair, made at the next plan; `pairs` lists them |
| POST | `/api/sfnet/plan` | | `plans.edit`. Save the change plan that brings every member to what it should be; `plan_id` is null when there is nothing to do. Makes the pairs' preshared keys in the vault, so it is refused while the vault is locked |
| GET | `/api/sfnet/directory` | | `hosts.view`. The signed directory record: `directory`, `directory_json`, `signature`, `signer_public`, `namespace`, `public`. `?script=1` (`plans.scripts`) downloads a roaming peer's pull script with `signer_public` pinned in it; `?mirror=<url>` adds a mirror, `?url=<url>` replaces the controller's `/sfnet/directory.json`, and `?require_pq=1` makes the script refuse any directory whose ML-DSA-87 signature it cannot check |
| POST 🔑 | `/api/sfnet/directory` | `{"ttl"?, "public"?}` | `security.manage`. Sign the directory for `ttl` seconds, held to 3600 to 2592000 (default 86400). `public: true` publishes it at `/sfnet/directory.json` |
| POST | `/api/sfnet/directory/plan` | | `plans.edit`. Save a change plan with an `sfnet-directory` step for each active member, which writes the signed directory to `/var/lib/storageforge-sfnet/directory.json`. 400 before the directory is signed; `plan_id` is null when there is no active member |
| GET | `/api/sfnet/devices` | | `security.view`. Operator devices: the operator `slice`, the administration `ports`, and per device its two `paths` (`a`, `b`) with hub, address, the handshake that hub last read, when the profile was given out and whether the pair's key is held at both ends, and `suspended`: why the device is not in use while its account is off or does not hold `sfnet.devices`. Never a key |
| POST 🔑 | `/api/sfnet/devices` | `{"name", "hub_b", "hub_a"?, "public_key"? , "make_key"?, "username"?}` | `sfnet.devices`, and a touch on a hardware key where the account has one. Enrol a device: its two addresses from the operator slice and its two access hubs; `hub_a` defaults to the member the controller runs on. `make_key: true` makes the key here (a recorded classical exception). `username` must be an account that holds `sfnet.devices` |
| POST 🔑 | `/api/sfnet/devices/<id>/revoke` | | `sfnet.devices`. Off its hubs at the next device plan; a key made here leaves the vault now |
| POST 🔑 | `/api/sfnet/devices/<id>/profile` | `{"side": "a" \| "b"}` | `sfnet.devices`, for the account the device was enrolled for only (403 for anyone else, audited). `config` (the wg-quick file, with the pair's preshared key), `qr_svg`, `filename`, `hub`. 400 until the device plan has made the pair's key |
| POST 🔑 | `/api/sfnet/devices/plan` | `{"rollback"}` | `sfnet.devices`. Save the device plan: `sfnet-rules` with this rollback timer (1 to 9999 minutes) on the access hubs (the operator device rules alone on a hub with no table loaded) and every member whose table is loaded, then the network's steps, which only this plan uses to put devices on their hubs. Makes the pairs' keys in the vault |
| GET | `/api/sfnet/gateways` | | `security.view`. Management gateways: per subnet its `gateways` (host, `active`, `lan`, `lan_seen`, `rules` loaded), `warnings` (`single`: one gateway, `inactive`, `uncarried`, `ctlroute`: the controller's link does not route it), `tcp` and `udp` ports, `controller_route` where the controller runs on its link (`ok`, `text`: whether the link routes the subnet, so the controller itself reaches it; null where the controller is a member host), and each BMC with `probed` and its `checklist` (`item`, `auto`, `ok`: true, false or null for not known, `by`, `at`, and for an item a person ticks `seen`: what the probe saw of it, `contradicted`: ticked, and the probe saw otherwise); `members` with their LAN addresses |
| POST 🔑 | `/api/sfnet/gateways` | `{"subnet", "gateway", "name"?, "tcp"?, "udp"?}` | `security.manage`. A management subnet with its first gateway, or its second (at most two). 400 for a subnet that is not a private IPv4 /16 to /30 network, overlaps the network's range, another subnet or a LAN of the controller's member or a hub, or a gateway with no address on it |
| POST 🔑 | `/api/sfnet/gateways/remove` | `{"subnet", "gateway"?}` | `security.manage`. A gateway off the subnet, or with none the whole subnet. 400 while a locked host's break-glass BMC console needs it; 404 for no such subnet |
| POST 🔑 | `/api/sfnet/gateways/failover` | `{"subnet", "to"?}` | `security.manage`. The other gateway carries the subnet from the next plan |
| POST 🔑 | `/api/sfnet/gateways/bmc` | `{"subnet", "address", "name"?, "ports"?}`, or `{"subnet", "address", "remove": true}`, or `{"subnet", "address", "item", "done"}`, or `{"subnet", "address", "probe": true}` | `security.manage`. Record a BMC, take it off, tick (untick) a checklist item a person vouches for (`acl`, `accounts`, `ipmi`, `dedicated`, `firmware`), or probe it: the controller asks it through the active gateway, on the ports the subnet forwards, for plain HTTP, a TLS handshake, Redfish's service root and IPMI over LAN's authentication capabilities and cipher suites, logging in nowhere, and keeps what it saw on its record (`probe`: `reached`, `http`, `tls`, `redfish`, `ipmi`, `findings`). 400 while no gateway carries the subnet |
| POST 🔑 | `/api/sfnet/gateways/plan` | `{"rollback"}` | `security.manage`. Save the gateway plan: `sfnet-rules` with this rollback timer on each gateway, access hub and former gateway, then the network's steps. `warnings` says what is still wrong |
| POST 🔑 | `/api/devices/<name>/service-from` | `{"breakglass"?: [addresses], "services"?: [names]}` | `devices.apply`, a fresh second factor, audited. ros-service-from on a RouterOS device on a management subnet: the report of `/ip service set` for winbox, api, api-ssl, www, www-ssl and ssh, each let in from the subnet's gateways' LAN /32s and the break-glass addresses (one address each, at most 8). `addresses`, `subnet`, `gateways`, and the report as `POST /api/devices/<name>/report` gives it; applied with `POST /api/devices/changes/<id>/apply` under the device's rollback timer |
| GET | `/api/lockdown` | | `security.view`. Each member's lockdown: `mode` planned, `on_host` (what its last reading shows), `pending`, `observe_since`, `observe_hours`, `observe_ready`, `ports`, `exempt`, `breakglass`, `acks`, `lifeline`, `lifeline_state` (`open`, `last`), `enforced_at`, `canary`, `require_sfnet`, `verify`, `confirm`, `findings` (`key`, `level`, `title`, `message`), `runbook`, and `would_cut` (`loaded`, `counters` per port, `sources` with `kind` and `exempt`); `settings`, `controller_machine`, `acks` (the texts to type), `enforce: true`, `batch_size`, `canary`. `ui`: the controller's own UI lock: `phase` (`off`, `window`, `locked`, `expired`), `offered` and `refusals`, `seq`, `deadline`, `breakglass`, who started and confirmed it and from where, `link` (what the link says of its table: `state`, `seen`, `dropped`), `operators`, `findings` |
| GET | `/api/lockdown/<host>/preflight` | `?mode=enforce` | `security.view`. Observe's preconditions, or with `mode=enforce` enforce's (24 hours of observe, two accounts, dependants resolved, the lifeline's systemd). `ok`, `checks` (`code`, `level` ok, warn or refuse, `text`), `refusals`, `warnings`, `ports`, `address`, `dependents` (each with a `fix` to review). Tries each locked port over the storage network, at most once a minute each; changes nothing |
| POST 🔑 | `/api/lockdown/<host>` | `{"ports"?, "exempt"?, "breakglass"?, "lifeline"?}` | `security.manage`, a fresh second factor, audited. `exempt`: `[{"cidr" \| "iface", "ports", "why"}]`, refused for `/0`, a range of `100.64.0.0/10` wider than one address, `lo` or a bad interface name. `breakglass`: `[{"kind": "hypervisor" \| "bmc" \| "physical", ...}]` |
| POST 🔑 | `/api/lockdown/<host>/ack` | `{"what": "single_path" \| "skip_observe", "typed"}` | `security.manage`, a fresh second factor, audited. `typed` must be exactly the text `acks` gives |
| POST 🔑 | `/api/lockdown/<host>/fix` | `{"fix"}` | `security.manage`, a fresh second factor, audited. One fix the preflight proposed: `exempt`, `moves` (a move step of this host over the storage network; `plans.edit` too) or `apiconn` (`keys.manage` too) (the connection pointed at the host's storage network address, its pinned certificate checked there) |
| POST 🔑 | `/api/lockdown/plan` | `{"hosts", "mode": "observe" \| "enforce" \| "off", "rollback", "include_controller"?, "over"?}` | `security.manage` and `plans.edit`, a fresh second factor, audited. Save a plan for Changes: per host, `sfnet-rules` with the admin rule for its locked ports, then `mgmt-lockdown`; 400 with `refusals` while a precondition or an order rule fails (for enforce also the canary order: the first host alone, then at most three once the canary has been enforced 24 hours without a finding; never the controller's machine). `off` (or `absent`): `mgmt-lockdown` absent per host in reverse canary order, `hosts: ["*"]` for every host with a lockdown; 400 for a locked host the storage network does not reach now, unless `over: "lan"` and its SSH answers at its LAN address now (the plan then goes over the LAN, audited with `over_lan`). An enforce plan is checked again when deployed and refused then if an order rule or a precondition fails |
| POST 🔑 | `/api/lockdown/settings` | `{"controller_machine"}` | `security.manage`, a fresh second factor, audited. The scanned host the controller runs on, when it is no member through its own link |
| POST 🔑 | `/api/lockdown/ui-start` | `{"minutes"?, "breakglass"?}` | `security.manage`, a fresh second factor, audited (`lockdown.ui`). The controller's own UI: starts the window (1-120 minutes, 10 by default) in which the link locks the UI's port to the operator devices over `sf0`, the `breakglass` single addresses and loopback; at its deadline the link takes the lock away unless `ui-confirm` came first. Refused with `refusals` while it is not offered (`ui.refusals` of `GET /api/lockdown`, each `{code, text}`; `no-front` and `userland-proxy` are the setup's own, which no step lifts) |
| POST 🔑 | `/api/lockdown/ui-confirm` | | `security.manage`, a fresh second factor, audited. Keeps the lock. Only from an operator device's address as the server saw it (its socket's peer, or the last `X-Forwarded-For` entry from the trusted proxy), which the link's table saw open a connection to the UI's port on `sf0`; it waits up to 7 seconds for the link's report |
| POST 🔑 | `/api/lockdown/ui-off` | | `security.manage`, a fresh second factor, audited. Takes the lock away at the link's next pass |
| GET | `/sfnet/directory.json` | | No session. `{directory_json, signature, namespace}` of the last signing when it was published, else 404. Limited to 30 a minute |
| GET | `/api/desktop/profiles` | | `plans.view`. The desktop profiles kept here, and the compositors they can be rendered for |
| PUT | `/api/desktop/profiles/<name>` | a profile: `{"mod", "binds", "rules", "displays", "hosts"}` | `plans.edit`. Save one; every value is checked |
| DELETE | `/api/desktop/profiles/<name>` | | `plans.edit` |
| GET | `/api/desktop/profiles/<name>/render` | `?compositor=niri\|hyprland\|sway&host=` | `plans.view`. The configuration text a host would get |

## Scheduler

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/scheduler/schedules[?host=&task_type=&paused=]` | | list configured schedules |
| POST | `/api/scheduler/schedules` | `{"name", "host", "cron_expr", "task_type", "task_ref", "config"?}` | create schedule; returns schedule and initial auth token |
| GET, PUT, DELETE | `/api/scheduler/schedules/<id>` | `PUT`: updated fields | inspect, edit, or remove schedule |
| POST | `/api/scheduler/schedules/<id>/pause` | `{"paused": true\|false}` | pause or resume schedule |
| POST | `/api/scheduler/schedules/<id>/token` | | rotate/generate new execution bearer token |
| POST | `/api/scheduler/schedules/<id>/run` | | run schedule immediately over SSH deploy access (password confirmed) |
| POST | `/api/scheduler/report` | run report, up to 512 KiB (`Authorization: Bearer <token>`) | a host reports a run; a repeated nonce is ignored |
| POST | `/api/scheduler/schedules/<id>/verify` | `{"run_id"?}` | re-verify schedule or specific run against the StorageForge index |
| GET | `/api/scheduler/schedules/<id>/script` | | download compiled shell script for the task (a command schedule also takes `plans.edit`) |
| GET | `/api/scheduler/schedules/<id>/install-script` | | download full installer script (config, script, cron entry; a command schedule also takes `plans.edit`) |
| GET | `/api/scheduler/schedules/<id>/cron` | | output `/etc/cron.d/` entry string |
| GET | `/api/scheduler/schedules/<id>/runs[?limit=]` | | execution history and server verification reports for schedule |
| GET | `/api/scheduler/runs[?host=&limit=]` | | global schedule runs history |
| POST | `/api/scheduler/report` | execution report; `Authorization: Bearer <token>` | client execution reporting; triggers server verification (120/min) |

## Host configurations

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/hostconfigs?host=` | | the newest version of each host, or every version of one |
| GET | `/api/hostconfigs/<id>[?against=<id>]` | | one version, and what changed since the previous version (or `against`, which must belong to the same host) |
| GET | `/api/hostconfigs/script?host=&id=` | | the reinstall script |
| GET | `/api/hostconfigs/bundle?host=&id=` | | a `.tar.gz` of scripts, records and config files; every host without `host=` |
| POST | `/api/clone/preview` | `{source, target, files, map, mode, skip, packages, accounts, shares, snapshots, services}` | the plans that would copy one host onto another, each change step with its `title`, the data at risk, and what isn't copied. `map` puts a source mount or disk on a target disk (`{"/srv": "/dev/vdb"}`); `skip` is package names, one text or a list. Saves nothing |
| POST | `/api/clone` | as above, and `accept: [risk ids]` | saves them. 409 with `open` until every critical and warning risk is in `accept`, and the audit log records the accepted ones |
| GET | `/api/clone/report?source=&target=` | | `config_diffs` (the target's configuration changes), `packages` (what each host has that the other lacks), `services_expected` and `services_excluded` |
| POST | `/api/clone/cutover` | `{source, target}` | saves the cutover plans and returns them in the order to run them (`order`: stop the source's services, the copy's files Moves plan again, start them on the target), with the last steps by hand in the cutover plan's notes (201) |
| GET | `/api/vm/images` | | the cloud images a `vm-create` step can start from |
| POST | `/api/vm/copy/preview`, `/api/vm/copy` | `{source, name, target, as?, pool?, network?, live?, start?, keep_macs?}` | the plan that copies a VM as it is to another libvirt host ([VMs on libvirt](vms.md#copying-a-vm-to-another-libvirt-host)): its two steps and their check, or saved as a change plan (201, `id`) |
| GET | `/api/vm/specs` | | VM specs, built in and your own, and the fields a spec may set |
| PUT, DELETE | `/api/vm/specs/<name>` | `{field: value, "note"}` | save or remove one of your specs. The built-in ones can't be changed |
| GET | `/api/cloudinit/templates` | `?removed=1` | cloud-init templates: *Login only* first, then yours with their newest version, what each does in one line (`summary`), the systems that take it (`fits`) and the saved plans that use them, and the fields, limits and targets of the editor. `plans.view` |
| GET | `/api/cloudinit/templates/<name>`, `.../compare` | `?version=N`; `?a=&b=` | one version's body (the newest by default) and the list of versions; two versions compared in sentences. `plans.view` |
| PUT | `/api/cloudinit/templates/<name>` | `{"template", "note"?}` | save the next version. 400 with `problems` lists everything refused. `cloudinit.edit`, and `hosts.command` too when the template has commands, files, the extra block or a user whose key has sudo, since those run as root on every VM made from it. Audited as `cloudinit.template.save` with the name, version and hash, never the body |
| DELETE | `/api/cloudinit/templates/<name>` | `?version=N` | remove the template (its versions stay, so every plan that pins one keeps working), or delete one version no saved plan names (not the newest). `cloudinit.edit`, audited as `cloudinit.template.remove` |
| POST | `/api/cloudinit/render` | `{"name", "version"?}` or `{"template"}`, `"target"`, `"values"?`, `"vm"?` | the files a step would deliver for that system, the `qm` options for Proxmox, the slots left for the host and the check items. Opens no vault and saves nothing. `plans.view` |
| POST | `/api/cloudinit/from-step` | `{"type", "host"?, "params"}` | a template body of what a filled `vm-create`, `pve-vm` or `os-install` step says beyond its login, and a name for it (`NAME-base`), for *Make a template from this VM*. The login and its key are never copied. Saves nothing. `plans.view` |
| GET | `/api/hostconfigs/packages?host=[&against=]` | | the packages a host was given on purpose, its Flatpak and Snap apps and package sources; with `against=`, what each host has that the other lacks |
| GET | `/api/hostconfigs/packages/script?host=` | | a script that installs them on the machine it runs on, with the same package manager; reports unless `--apply` |

## Console

See [Console](console.md). Each needs `console.open`, except where it says.

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/console/hosts/<host>` | | its routes (LAN, Tailscale), its serial console, the virt-viewer command, whether sessions are recorded, your open sessions |
| POST 🔑 | `/api/console/sessions` | `{host, kind: ssh\|serial, route: auto\|lan\|tailscale, cols, rows}` | opens a session; 409 with why when it can't |
| GET | `/api/console/sessions/<id>/output` | `?after=N&wait=S` | output after N, base64; waits up to S seconds (at most 25) for some. `closed` once it ended |
| POST | `/api/console/sessions/<id>/input` | `{data}` | base64, at most 64 KiB at once |
| POST | `/api/console/sessions/<id>/resize` | `{cols, rows}` | |
| DELETE | `/api/console/sessions/<id>` | | closes it. Another account's session is 404, admins' included |
| GET, PUT 🔑 | `/api/console/settings` | `{record, keep_days}` | changing it needs `settings.manage` |
| GET | `/api/console/recordings`, `/api/console/recordings/<name>` | | `console.recordings`: the list, and one as an asciicast download |

## Backups

| Method | Path | Body | |
| :--- | :--- | :--- | :--- |
| GET | `/api/backups` | | backups on disk, schedule and retention |
| POST | `/api/backups` | `{"kind": "essentials"\|"full"}` | make one now; 6 per hour |
