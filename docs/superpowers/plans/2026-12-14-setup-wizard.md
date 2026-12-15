# Setup Wizard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A fresh install becomes a working setup (everyone signed in, every server connected) from one Setup page, with no shell and no log reading: a name-constrained web authority, people in bulk by invite link with their confirmation codes shown in the browser, and servers in bulk.

**Architecture:** A new `webca` module makes the authority and leaves; a long-running `tls-signer` service (same image as `init-secrets`) is the only holder of the authority key and the web leaf key, and the proxy reloads nginx when the leaf changes. Invites are rows in the app's database plus locked accounts in Authelia's users file; a public `/invite/<token>` page sets the password and shows the confirmation code that a small SMTP receiver in the app catches from Authelia's notifier. Bulk servers reuse `hostkeys`, `keyinstall`, the SSH CA and the scan.

**Tech Stack:** Python 3.14, Flask app (`storageforge_index`), `cryptography` 50 (already locked), Authelia 4.39.28, nginx proxy, Docker Compose, unittest (`tests/run.py`), plain JS static views.

**Spec:** `docs/superpowers/specs/2026-12-14-setup-wizard-design.md` (read it with this plan).

## Global Constraints

- Work in `storageforge-indexer/`; paths below are relative to it unless they start with `docs/` or `install.sh`.
- Web authority and leaf: ECDSA P-256, classical, recorded as a `classical-exception` row in `storageforge_index/cryptoinventory.py` (owner's PQ directive; browsers take no PQ certificates). Nothing else new is classical.
- Name constraints: **exactly** the names and addresses the server goes by when the authority is made (sign-in names, short name, `<short>.local`, `<short>.lan`, FQDN, global addresses, `STORAGEFORGE_TLS_NAMES`). No `localhost`, no loopback, no tailnet name.
- Leaf lifetime ≤ 398 days; reissued automatically when ≤ 30 days remain or when a covered name is missing from it.
- The app never holds the authority key or the web leaf key.
- Invite token: 32 random bytes, URL-safe base64; only `sha256(token)` stored; single use; default expiry 7 days, allowed 1 hour to 30 days; a new link for a person revokes the old one. Invites are for new accounts only.
- Confirmation codes: never written to logs or the database; kept in memory, expire with Authelia's own expiry (5 minutes) or after being shown 10 minutes, whichever first.
- No outbound mail. No "Add a name" UI.
- Every new state-changing route: audited, rate-limited, listed in `tests/test_route_rules.py` (`FRESH_PASSWORD` for admin actions; public invite routes in a new `PUBLIC_INVITE` set), and in `docs/api-reference.md`.
- UI strings only via `static/locales/en.json` then `python tools/i18n.py bundle` and `check`; no product names in strings (white-label).
- Migration number: **108** (sqlite and postgres).
- Commits: `git -c user.name=Gabe -c user.email=contact@gabemurk.com commit`, message ending `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Tests: `PYTHONPATH=$PWD:$PWD/tests python -m unittest <module>`; light block `PYTHONPATH=$PWD python tests/run.py light -j 6` (accepted failures: test_keyinstall ×2, test_props_cloudinit ×1, test_wave_shares smb cleanup, test_agent_monitoring browser flake). zsh: use `${=mods}`.
- Docker objects made by tests carry a `setupwiz` prefix and are removed by exact name; never prune.

## Review Focus

1. **An install upgraded from a self-signed leaf.** Expect: nothing changes until the admin chooses Switch to an authority; the old leaf keeps working; no deploy fails. → test in Task 2 (`test_existing_self_signed_leaf_is_kept_until_switch`).
2. **A name the authority does not cover** (a new sign-in name in `.env`). Expect: the leaf is not reissued with it, the deploy log and the Setup page say devices need a new authority, and the old leaf keeps serving. → Task 2 (`test_uncovered_name_is_reported_not_signed`).
3. **A pasted list with mistakes** (blank lines, duplicates, an existing account, an unknown role, a bad email, 500 rows). Expect: per-row errors, nothing half-made, valid rows created; more than 200 rows refused. → Task 3 (`test_bulk_rows_are_checked_one_by_one`).
4. **An invite link opened twice, after expiry, or after revoke; a second tab racing the password set.** Expect: exactly one password set wins; the rest see "this link is used up/expired"; the account stays locked otherwise. → Task 4 (`test_two_password_posts_one_wins`).
5. **A server that times out or has a changed key in a batch of 30.** Expect: that row fails with its reason and a Retry; the other 29 finish; a key mismatch against pasted fingerprints is never confirmed. → Task 7 (`test_one_slow_host_does_not_block_the_batch`, `test_mismatched_fingerprint_is_never_confirmed`).

---

### Task 1: The web authority module

**Files:**
- Create: `storageforge_index/webca.py`
- Test: `tests/test_webca.py`

**Interfaces:**
- Produces:
  - `make_authority(names: list[str], addresses: list[str], label: str) -> tuple[bytes, bytes]` → (ca_cert_pem, ca_key_pem). Self-signed, CA:TRUE pathlen 0, keyCertSign+cRLSign, NameConstraints permitted = each DNS name exactly (no leading dot) + each address as /32 or /128; 10 years. Subject CN = `label` (operator's display name or the main sign-in name; never a product name).
  - `sign_leaf(ca_cert_pem: bytes, ca_key_pem: bytes, names: list[str], addresses: list[str], days: int = 397) -> tuple[bytes, bytes]` → (leaf_pem, leaf_key_pem); raises `NotCovered(missing: list[str])` if any name/address is outside the constraints.
  - `uncovered(ca_cert_pem: bytes, names, addresses) -> list[str]`
  - `needs_reissue(leaf_pem: bytes, names, addresses, now=None) -> bool` (≤ 30 days left, or a covered name missing).
  - `fingerprint(cert_pem: bytes) -> str` (SHA-256, colon hex upper).
  - `exports(ca_cert_pem: bytes, label: str) -> dict[str, tuple[str, bytes]]` keys `crt` (PEM, `application/x-x509-ca-cert`), `cer` (DER, `application/pkix-cert`), `mobileconfig` (unsigned Apple profile, `application/x-apple-aspen-config`).
  - `is_authority_signed(leaf_pem: bytes, ca_cert_pem: bytes) -> bool`.
  - `class NotCovered(Exception)` with `.missing`.

- [ ] **Step 1: Write the failing tests** in `tests/test_webca.py`:
  - `test_authority_constrains_exact_names`: `make_authority(['sf.home.lan','nas'], ['10.42.0.185'], 'Home')`; parse with `cryptography.x509`; assert NameConstraints permitted == {DNSName('sf.home.lan'), DNSName('nas'), IPAddress(10.42.0.185/32)}, critical, and no excluded subtrees; BasicConstraints ca=True path_length=0.
  - `test_leaf_signed_and_verifies`: leaf for the same names; `is_authority_signed` True; SAN equal to the names+address; `not_valid_after - not_valid_before <= 398 days`; EKU serverAuth; no `localhost` in SAN even if passed in names (`sign_leaf` drops `localhost`/loopback before checking).
  - `test_outside_name_raises_not_covered`: `sign_leaf(..., ['other.lan'], [])` raises `NotCovered` with `missing == ['other.lan']`; `uncovered` returns the same.
  - `test_sub_name_is_not_covered`: `uncovered(ca, ['x.sf.home.lan'], [])` == `['x.sf.home.lan']` (exact names, so a name inside is not covered: assert by trying `sign_leaf`, which must raise).
  - `test_needs_reissue`: leaf with 31 days left → False; with 30 → True; covered name missing → True.
  - `test_exports`: `cer` parses as DER; `mobileconfig` is a plist whose payload `PayloadContent` equals the DER and `PayloadType` is `com.apple.security.root`; no product name appears in any export.
- [ ] **Step 2: Run** `python -m unittest test_webca` → FAIL (module missing).
- [ ] **Step 3: Implement** `webca.py` with `cryptography` (`ec.SECP256R1`, `x509.NameConstraints`). Note: `cryptography` checks name constraints itself only on verify; do the coverage check in `uncovered` with exact string/address equality (case-insensitive DNS).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Add the crypto inventory row** in `cryptoinventory.py`: id `web-authority`, area TLS, mechanism `ECDSA P-256 (web authority and the web certificate)`, status `classical-exception`, detail "browsers accept no post-quantum certificates; name-constrained to this server's names; recorded 2026-12-14 by the owner's design", and map `storageforge_index/webca.py` in `ACCOUNTED`. Run `python -m unittest test_wave_pqinventory` → PASS.
- [ ] **Step 6: Commit** `feat(tls): a web authority constrained to the server's own names`.

### Task 2: The signer service, init and the proxy reload

**Files:**
- Create: `storageforge_index/tlssigner.py`, `tests/test_tlssigner.py`
- Modify: `storageforge_index/cli.py` (new `tls` command group), `docker/init-volumes.sh` (lines ~102-126), `docker-compose.yml` (new service `tls-signer`, volumes `sf-webca`, `sf-tlsreq`; app mounts `sf-tlsreq`), `Dockerfile` (proxy stage: entrypoint script), Create `docker/proxy-entrypoint.sh`, `docs/operations.md#certificates`, `docker-compose.files.yml` if it defines the same services.

**Interfaces:**
- Consumes: Task 1 (`make_authority`, `sign_leaf`, `needs_reissue`, `uncovered`, `NotCovered`, `is_authority_signed`, `fingerprint`).
- Produces:
  - Volumes: `sf-webca` (signer only; `ca.key` 0600, `ca.crt`), `sf-tls` (as today: `tls_cert`, `tls_key` for the proxy), `sf-tlsreq` (shared with the app; `public/ca.crt`, `public/state.json`, `requests/<name>.json`).
  - `state.json` schema: `{"mode": "authority"|"self-signed", "ca_fingerprint": str|null, "leaf_fingerprint": str, "names": [...], "addresses": [...], "uncovered": [...], "leaf_not_after": iso, "updated": iso, "error": str|null}`.
  - Request kinds (file `requests/<uuid>.json`, `{"kind": "reissue"|"switch"|"new-authority", "by": user}`); the signer deletes a request when done and writes the outcome into `state.json`.
  - `tlssigner.server_names(env: dict, host_info) -> tuple[list[str], list[str]]` (the same name rules as today's `init-volumes.sh`, minus localhost/loopback).
  - `tlssigner.run_once(webca_dir: Path, tls_dir: Path, req_dir: Path, env: dict, now=None) -> dict` (returns the new state); `tlssigner.loop(...)` every 60 s and on request.
  - CLI: `storageforge-index tls init` (used by init-secrets: makes the authority and leaf when there is no `tls_cert`; keeps an existing leaf, mode `self-signed`), `storageforge-index tls signer` (the loop), `storageforge-index tls state`.
  - App helper: `tlssigner.read_state(req_dir) -> dict`, `tlssigner.request(req_dir, kind, by) -> str` (request id).

- [ ] **Step 1: Failing tests** in `tests/test_tlssigner.py` (tmp dirs, no Docker):
  - `test_fresh_install_makes_authority_and_leaf`: empty dirs → mode `authority`, `tls_key` 0600, leaf signed by `ca.crt`, `public/ca.crt` equals `ca.crt`, `ca.key` not present in `req_dir` or `tls_dir`.
  - `test_existing_self_signed_leaf_is_kept_until_switch`: pre-existing self-signed `tls_cert` → mode `self-signed`, files unchanged byte for byte; after a `switch` request → mode `authority`, new leaf signed.
  - `test_uncovered_name_is_reported_not_signed`: authority for `a.lan`; env adds `STORAGEFORGE_AUTH_DOMAINS=b.lan` → leaf unchanged, `state.uncovered == ['b.lan']`; `new-authority` request → covers `b.lan`, new `ca_fingerprint`.
  - `test_reissue_before_expiry`: leaf with 20 days left → reissued; 200 days left and all names covered → unchanged.
  - `test_request_files_are_data`: a request with an unknown kind or > 4 KB is deleted and reported in `state.error`, nothing else changes.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `tlssigner.py` and the CLI group. Writes are atomic (tmp + rename); ownership: `tls_cert`/`tls_key` for uid 101 as today.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Wire it.** `init-volumes.sh`: replace the `openssl req -x509` branch with `storageforge-index tls init` (seed copy from `./secrets` stays first); log the authority fingerprint and "install the authority from Setup or https://<name>:<port>/ca". Compose: service `tls-signer` (image as init-secrets, `user: "0:0"` only if needed for chown, else 101; read_only, cap_drop ALL, `network_mode: none` is not possible because it needs host names: use `network_mode: host` like init-secrets, listening on nothing), volumes `sf-webca`, `sf-tls`, `sf-tlsreq`; app: `sf-tlsreq:/app/tlsreq`. `docker/proxy-entrypoint.sh`: start nginx, then every 30 s compare the mtime of `/run/secrets/tls_cert`, `nginx -s reload` on change; Dockerfile proxy `ENTRYPOINT` → this script, keeping `-e /dev/stderr -g "daemon off;"`.
- [ ] **Step 6: Gated Docker test** `tests/test_tlssigner_docker.py` (`STORAGEFORGE_TEST_TLS_DOCKER=1`): bring up proxy + signer with prefix `setupwiz`; `openssl s_client` sees a leaf signed by `public/ca.crt`; write a `reissue` request; within 90 s the served leaf fingerprint changes without restarting the proxy. Run it → PASS.
- [ ] **Step 7: Docs** `docs/operations.md#certificates` (authority, switch, new authority, what devices install). Commit `feat(tls): the signer service holds the web authority and reissues the certificate`.

### Task 3: Invites: data, accounts and bulk creation

**Files:**
- Create: `storageforge_index/invites.py`, `storageforge_index/migrations/sqlite/108_invites.sql`, `storageforge_index/migrations/postgres/108_invites.sql`, `tests/test_invites.py`
- Modify: `storageforge_index/cli.py` (`setup invite NAME --role R [--email E] [--days N]` printing the link)

**Interfaces:**
- Consumes: `authelia.add_user(where, username, password=None, groups, email, display_name, password_hash=authelia.locked_hash())`, `authelia.set_password`, `authelia.remove_user`, the role→group mapping used by `routes_accounts.py` (`groups_of_role`).
- Produces:
  - Table `invites(id INTEGER PK, username TEXT, token_sha256 TEXT UNIQUE, role TEXT, email TEXT, created_by TEXT, created_at, expires_at, used_at NULL, revoked_at NULL, offer_device INTEGER, password_set_at NULL)`.
  - `parse_rows(text: str) -> tuple[list[dict], list[dict]]` → (rows `{username, email, role}`, errors `{line, text, reason}`); accepts `name, email, role` per line or CSV with that header; max 200 rows.
  - `create(conn, where, rows: list[dict], actor: str, days: int = 7, offer_device: bool = False) -> list[dict]` → per row `{username, ok, token?, url_path?, reason?}`; makes the locked account in the users file and the invite row in one step per row (account removed again if the row fails).
  - `renew(conn, username, actor, days) -> dict` (revokes the old, new token), `revoke(conn, username, actor)`, `listing(conn) -> list[dict]` (status: invited/joined/expired/revoked, never the token).
  - `check(conn, token: str, now=None) -> dict | None` (the valid invite row or None), `set_password(conn, where, token, password, now=None) -> str` (username; raises `InviteError` if used/expired/revoked; single winner via `UPDATE ... SET password_set_at=? WHERE id=? AND password_set_at IS NULL`).
  - `finish(conn, token)` marks `used_at` (called when the second factor is registered, Task 5), `url_path(token) -> '/invite/<token>'`.
  - `class InviteError(Exception)`.
- [ ] **Step 1: Failing tests**: `test_bulk_rows_are_checked_one_by_one` (blank lines skipped, duplicate name → error, existing account → error, unknown role → error, bad email → error, 201 rows → all refused with one error), `test_token_is_stored_hashed` (no column holds the token), `test_locked_until_password_set` (users file hash is a locked hash; after `set_password`, `authelia.check_hash(password, hash)` True), `test_two_password_posts_one_wins`, `test_expired_and_revoked_links_fail`, `test_renew_revokes_old`, `test_days_bounds` (0.04 day=1 h ok; 31 days refused).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(accounts): invites, people made in bulk with one-time links`.

### Task 4: Invite routes, the public invite page and the proxy

**Files:**
- Create: `storageforge_index/routes_setup.py`, `storageforge_index/static/invite.html`, `storageforge_index/static/invite.js`, `tests/test_routes_setup.py`
- Modify: `server.py` (register `routes_setup`; serve `invite.html`/`invite.js` without login), `docker/nginx-signin.conf` (a `location ^~ /invite/` and `location = /ca` with no `auth_request`, `limit_req` zone `invite` 10r/m burst 5), `tests/test_route_rules.py`, `docs/api-reference.md`

**Interfaces:**
- Consumes: Task 3, Task 2 (`tlssigner.read_state`, `public/ca.crt`), Task 1 (`exports`).
- Produces routes:
  - Admin (login, `accounts.manage`, fresh second factor, audited `invite.create|renew|revoke`): `POST /api/setup/invites` `{text, days, offer_device}` → `{results:[...]}` with `url` = `https://<request host>/invite/<token>` only in this response; `GET /api/setup/invites`; `POST /api/setup/invites/<name>/renew`; `POST /api/setup/invites/<name>/revoke`.
  - Public (no login; audited `invite.view|password|fail`): `GET /invite/<token>` (page; 404 page for bad tokens with the same timing), `POST /invite/<token>/password` `{password}`, `GET /invite/<token>/status` → `{step: "trust"|"password"|"factor"|"device"|"done", ca_fingerprint, portal_url}`, `GET /ca` and `GET /ca.<crt|cer|mobileconfig>` (public authority downloads).
  - Setup state: `GET /api/setup/state` → `{tls: state.json, people: counts, servers: counts, dismissed: bool}`; `POST /api/setup/tls` `{kind}` → writes a signer request (`settings.manage`, fresh second factor, audited `tls.request`).
- [ ] **Step 1: Failing tests**: route-level tests with the Flask test client for each route (permission, fresh-factor, audit entry, bad token 404, rate limit hit after 10/min on the public routes, password rules as `authelia.check_password`), and `test_route_rules` updated: admin routes in `FRESH_PASSWORD`, public routes in new `PUBLIC_INVITE` set that the test asserts are the only unauthenticated POST routes besides the existing ones.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** routes and the page (steps: trust → password → factor → device → done; the page shows the authority fingerprint; "Trust" is skipped when the request came by the tailnet name). The nginx locations pass to the app hop without identity headers (`proxy_set_header Remote-User ""` etc.).
- [ ] **Step 4: Run** → PASS; `python tools/i18n.py bundle && python tools/i18n.py check` → OK.
- [ ] **Step 5: Commit** `feat(setup): invite pages and the routes that make and use invites`.

### Task 5: Catching Authelia's confirmation codes

**Files:**
- Create: `storageforge_index/codecatch.py`, `tests/test_codecatch.py`
- Modify: `authelia.py` (`config()` notifier → SMTP; `write()` makes `smtp.crt`/`smtp.key` signed by the internal `authelia.key`), `server.py` (start the receiver thread when `STORAGEFORGE_CODECATCH=1`, default on in compose), `docker-compose.yml` (app env), `routes_setup.py` (`GET /invite/<token>/code`, `GET /api/setup/codes`), `tests/test_authelia.py`

**Interfaces:**
- Consumes: Task 3 (`invites.check`, `invites.finish`), Task 4 routes.
- Produces:
  - Receiver: `codecatch.Server(host='0.0.0.0', port=2525, cert: Path, key: Path, store: CodeStore)` with `.start()`/`.stop()`; implements EHLO, STARTTLS (required before MAIL), MAIL, RCPT, DATA, RSET, NOOP, QUIT; 64 KB message cap; only connections from the compose network.
  - `codecatch.parse(message: bytes) -> tuple[str, str] | None` → (recipient email, code) from Authelia 4.39's one-time-code mail (plain-text part; code = the 8-character token Authelia shows; match with a regex anchored on Authelia's template line, tested against a captured real message saved in `tests/fixtures/authelia_otc_4.39.eml`).
  - `codecatch.CodeStore.put(email, code, now)`, `.take(email, now) -> str | None` (expiry rules from Global Constraints; `take` returns the newest, does not delete, so a reload shows it again).
  - Authelia config: `notifier: {smtp: {address: 'submission://storageforge:2525', sender: 'Sign-in <signin@localhost.invalid>', tls: {server_name: 'storageforge', minimum_version: 'TLS1.3'}, disable_html_emails: true}}`, `certificates_directory: /tls` (holds `authelia.crt`, the issuer of `smtp.crt`).
  - Invite emails: when an invite has no email, the account's email is `<username>@invite.invalid` so the code can be matched.
  - `GET /invite/<token>/code` → `{code}` only if the invite is valid and `password_set_at` is set; `GET /api/setup/codes?user=` admin, fresh factor, audited `codes.view`.
  - Second factor done: the invite page polls Authelia's state via the app (`/api/me` after sign-in on the same name) and calls `invites.finish`; an invite whose person signs in with two factors is marked used.
- [ ] **Step 1: Failing tests**: `test_parse_real_authelia_mail` (fixture), `test_starttls_required` (MAIL before STARTTLS → 530), `test_oversize_refused`, `test_store_expiry`, `test_code_shown_only_after_password_set`, `test_authelia_config_uses_smtp_with_tls` (in `test_authelia.py`), `test_codes_never_logged` (capture logs during a full receive: code absent).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Gated Docker test** `tests/test_setup_docker.py` (`STORAGEFORGE_TEST_SETUP_DOCKER=1`, prefix `setupwiz`): stack up; `storageforge-index setup invite ana --role admin`; POST the password through the invite route; sign in at Authelia's first-factor API; start TOTP registration (Authelia API `/api/secondfactor/totp/register/...` identity start); the invite code route returns a code within 10 s; finishing with it succeeds; sign in with password + TOTP (pyotp-equivalent computed in the test with `hmac`) reaches `/api/me`. Run → PASS.
- [ ] **Step 6: Commit** `feat(signin): confirmation codes reach the person's invite page, not a file`.

### Task 6: A signed-in person's own code

**Files:** Modify `authelia.py` (access rule), `docker/nginx-signin.conf`, `routes_setup.py`, `static/` (a small `mycode.html`), tests in `tests/test_routes_setup.py` and `tests/test_authelia.py`.

**Interfaces:** `GET /account/code` (page) and `GET /api/account/code` → `{code}` for the `Remote-User` of a **one-factor** session, the code of that user's own email only.

- [ ] **Step 1: Failing tests**: `test_one_factor_rule_covers_only_account_code` (the generated access rules: the `one_factor` rule has `resources: ['^/account/code$', '^/api/account/code$']` and nothing else; the default and two-factor rules unchanged), `test_code_only_for_self` (Remote-User `ben` never gets `ana`'s code), `test_identity_headers_only_from_proxy` (as the existing header rules).
- [ ] **Step 2-4:** Run → FAIL; implement; run → PASS.
- [ ] **Step 5: Commit** `feat(signin): a person adding a factor later reads their own code`.

### Task 7: Servers in bulk

**Files:** Create `storageforge_index/hostbatch.py`, `tests/test_hostbatch.py`; Modify `routes_setup.py`, `server.py` (rate limit for batch), `tests/test_route_rules.py`, `docs/api-reference.md`.

**Interfaces:**
- Consumes: `hostkeys.offered(host, port) -> list[dict]`, `hostkeys.confirm(conn, host, port, fingerprint, actor)`, `keyinstall.install_public_key(public_line, host, user, password, port, subject)`, `sshcerts.ensure_ca(vault)` and the `ssh-ca-trust` plan step, the scan job used by `POST /api/scan`, `netscan` results for "pick from scan".
- Produces:
  - `parse_targets(text: str, default_user='root') -> tuple[list[dict], list[dict]]` (`{host, user, port}`; CIDR up to /24 expands, larger refused; max 256 targets; dedupe).
  - `parse_fingerprints(text: str) -> dict[str, set[str]]` (from `ssh-keygen -lf` output lines, keyed by host when given, else a global set).
  - `fetch_keys(targets, workers=16, timeout=10) -> list[dict]` (`{host, port, keys:[{type, fingerprint}], match: "yes"|"no"|"unknown", error}`).
  - `connect(conn, vault, batch_id, rows, passwords: dict|str, options: {trust_ca, scan, agent, join}, actor, workers=8) -> None` runs as a job; per row result `{host, key_installed, ca_trusted, scanned, error}` in table `jobs` as today's jobs report; never stores passwords.
  - Routes (admin `keys.manage`, fresh factor, audited per host `host.batch.*`): `POST /api/setup/servers/keys` `{text, fingerprints}`, `POST /api/setup/servers/connect` `{rows:[{host,port,user,fingerprint}], password | passwords_csv, options}` → `{batch_id}`, `GET /api/setup/servers/<batch_id>`, `POST /api/setup/servers/<batch_id>/retry` `{hosts, password...}`.
  - Rate limit: the batch endpoint counts once per call (limit 6/hour per user), single installs keep `INSTALL_LIMIT`.
- [ ] **Step 1: Failing tests** (fakes for ssh-keyscan/ssh-copy-id as the existing keyinstall tests do): `test_targets_parse_and_limits`, `test_mismatched_fingerprint_is_never_confirmed`, `test_unconfirmed_rows_are_refused` (connect refuses a row without the fingerprint the fetch returned), `test_one_slow_host_does_not_block_the_batch` (one fake host sleeps past the timeout; 29 finish; that row has its error), `test_passwords_never_stored` (grep the db and job report), `test_per_host_audit_entries`.
- [ ] **Step 2-4:** Run → FAIL; implement; run → PASS.
- [ ] **Step 5: Commit** `feat(setup): servers connected in bulk`.

### Task 8: The Setup page

**Files:** Create `static/setupview.js`; Modify `static/admin.html`, `static/adminpage.js` (Setup tab; remove the stale "one-time invite links, password resets" text and the invite text in `adminview.js`), `static/app.js` (`firstRun`: for an admin with Setup not finished and not dismissed, send them to `/admin#/setup`), `server.py` (serve `setupview.js`), `static/locales/en.json`, tests `tests/test_setup_ui.py` (Playwright, as other `*_ui` tests; `PLAYWRIGHT_BROWSERS_PATH` as the suite sets it).

**Interfaces:** Consumes Task 4 (`/api/setup/state`, `/api/setup/tls`, invites routes), Task 5 (`/api/setup/codes`), Task 7 routes. Layout as the spec's three sketches. The authority step's **Create** button for the SSH authority calls the existing `POST /api/keys/ssh-ca` (no new route). The invite page's optional device step sends the signed-in person to the existing operator-device enrolment (`sfnetdevicesview.js`), shown only when the invite has `offer_device`. Setup dismissed state per account in the existing per-account settings store (as the first-run card is).

- [ ] **Step 1: Failing UI tests**: `test_authority_step_shows_fingerprint_and_downloads`, `test_people_step_creates_and_lists_invites` (paste 3 rows incl. one bad → 2 links + 1 error shown; Print all opens a printable list with QR SVGs from `qrsvg.svg`), `test_servers_step_table_and_results` (against fake hosts), `test_first_admin_lands_on_setup`, `test_no_product_name_in_strings` (scan the new locale keys).
- [ ] **Step 2-4:** Run → FAIL; implement; run → PASS; i18n bundle + check OK.
- [ ] **Step 5: Commit** `feat(setup): the Setup page`.

### Task 9: The installer, docs and changelog

**Files:** Modify `install.sh` (first admin by invite), `storageforge_index/qrsvg.py` (add `terminal(text: str) -> str`, half-block characters), `storageforge_index/cli.py` (`setup invite` prints the QR with `--qr`), `tests/test_install_tui.py` / installer tests that assert the last steps, `docs/install.md`, `docs/security.md` (sign-in section: invites, codes, the authority), `README.md` (first sign-in paragraph), `CHANGELOG.md` (Unreleased/Added), `docs/capabilities.md` and README counts if the feature tree changes (set from `test_readme_feature_count.counts()[0]`, all five READMEs).

**Interfaces:** Consumes Task 3 CLI (`setup invite`), Task 2 (`tls state` for the fingerprint).

- [ ] **Step 1: Failing tests**: installer test asserting that with `--admin-user NAME` and no `STORAGEFORGE_ADMIN_PASSWORD` the last steps print `https://<name>:<port>/invite/` and the authority fingerprint, and no `authelia codes` instruction in the normal path; with a password given, behaviour as today plus the authority download line. `test_qrsvg.test_terminal_qr_roundtrip` (decodes with the module's own matrix).
- [ ] **Step 2-4:** Run → FAIL; implement; run → PASS.
- [ ] **Step 5: Full checks**: targeted modules (`test_webca test_tlssigner test_invites test_routes_setup test_codecatch test_hostbatch test_setup_ui test_authelia test_route_rules test_wave_pqinventory test_readme_feature_count test_i18n` + installer tests), light block, and the two gated Docker tests. Expected: only the accepted failures.
- [ ] **Step 6: Commit** `feat(install): the first admin starts from an invite link` and `docs: the setup wizard`.
