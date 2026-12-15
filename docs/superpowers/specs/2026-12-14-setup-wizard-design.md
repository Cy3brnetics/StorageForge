# Setup wizard: one authority, people and servers in bulk

Date: 2026-12-14. Status: approved by the owner ("both, sounds right run with it").

## Why

A fresh install today is a chain of shell steps and log reading before anyone works:

- the web certificate is a self-signed leaf (`docker/init-secrets.sh`), so every browser warns and each person is told to compare a
  fingerprint from `docker compose logs init-secrets`; a name added later means deleting the certificate and making another;
- people can only be added from the server's shell (`authelia user add`); the admin page still talks about invite links that no
  longer exist (`static/adminpage.js`, `adminview.js`);
- every person's second factor needs someone with a shell to read a one-time code from a file
  (`authelia codes`, Authelia's filesystem notifier). The owner hit exactly this on a real install: signed in, then stuck at
  "Register device" with no way to get the code from the browser;
- servers are added one at a time (confirm host key, install a key with the password, scan); the network scan finds machines but adds
  none; the SSH authority and the storage-network authority are each made by hand on their own pages.

The goal: a fresh install becomes a working setup, everyone signed in and every server connected, without a shell or a log. And it
must scale: a batch of people and a batch of servers, not one at a time.

## Goals

1. **One certificate authority for the web UI**, made at install, that signs the web certificate for every name the server goes by. A
   device installs the authority once; warnings and fingerprint checks stop, also after names are added (the certificate is reissued
   from the authority, nothing new to install).
2. **A Setup page** in the web UI, opened at the first admin's first sign-in and reachable later from Admin, with three steps:
   Certificate authority, People, Servers. Each step can be done, skipped, and come back to.
3. **People in bulk by invite link.** Paste a list (name, email, role; one per line or CSV). Each person gets a one-time invite link to
   copy, show as a QR code, print, or email when mail is set up. The link lets them set their password, register a second factor
   (authenticator app or security key) **with the confirmation code shown on the page, never read from a file**, install the
   authority, and optionally set up their storage-network device.
4. **Servers in bulk.** Paste hostnames/addresses (optionally `user@host:port`), a range, or pick from the network scan. One table shows
   every host key fingerprint to confirm together; one password for all or one per server (CSV); keys installed, the SSH authority
   trusted, and every server scanned; then one result row per server with retry for the ones that failed.
5. **The first admin uses the same invite path.** The installer prints an invite link (and its QR code in the terminal) for the admin
   instead of leaving them at "Register device" with a file to read.

## Non-goals

- Replacing Authelia, or the access model (roles, groups, two factors for everything).
- Public ACME certificates (the tailnet name already has a trusted one; a public name is out of scope here).
- A full mail system. Mail is optional: when SMTP is configured, invites and codes can go by mail; without it everything works in the
  browser.
- Bulk agent rollout and storage-network joins beyond offering them as an optional last step that reuses the existing plans.

## Anti-goals (would make this a failure even if it works)

- A step that still needs a shell or reading a log for the normal path.
- Weakening the sign-in: an invite link that outlives its use, a code page anyone can read, a bypass of two factors for the app itself.
- Silently trusting host keys in bulk ("tick all" with no way to check). Bulk must still be honest about trust on first use.
- Product names in UI strings (white-label: name and logo are operator settings).
- An authority that can mint certificates for names that are not the operator's (it must not become a way to intercept other sites).

## Constraints

- **Post-quantum directive** (hybrid ML-KEM-1024 / ML-DSA-87 everywhere): browsers accept only classical certificates, so the web
  authority and the certificates it signs are classical (ECDSA P-256, as the leaf is today) and must be a **recorded exception in
  `cryptoinventory.py`**, shown like the other exceptions. Invite tokens are random secrets (not crypto signatures); SSH and the storage
  network stay on their hybrid paths.
- Authelia 4.39 owns passwords (users file), second factors and their registration; the app must not write Authelia's database.
- Sensitive routes keep the fresh-second-factor rule (`tests/test_route_rules.py`), audit entries, and rate limits.
- Branch flow: built on main, merged into mcp, proxy, mcp-proxy as usual.

## Approaches considered (second factor without the code file)

1. **Catch Authelia's codes in the app (chosen).** Point Authelia's notifier at a small SMTP receiver inside the app on the internal
   network. Each identity-verification mail is matched to its account by recipient and shown on that person's invite page (and to an
   admin, audited). Authelia's own registration flow stays as it is, so both TOTP and WebAuthn work, and so does adding a factor later.
   If the operator configures a real mail server, codes can also be forwarded there.
2. Write TOTP secrets into Authelia's database from the app (it has the storage key). Rejected: ties the app to Authelia's schema and
   encryption, and cannot register a security key (WebAuthn is bound to the browser and the portal's origin).
3. Keep the file and show it to admins in the UI. Rejected: still needs an admin per person, and does not scale to a batch.

Approaches for the authority, briefly: (a) one name-constrained authority for the web, made at install (chosen); (b) keep self-signed
leaves and offer the leaf for download (rejected: every reissue breaks trust again); (c) reuse the SSH or Nebula authority (rejected:
different formats and purposes, and those are hybrid).

## The design as the owner will meet it

### Install

- `init-secrets` makes the web authority (if none) and signs the web leaf from it. Existing installs keep their self-signed leaf until
  the admin chooses **Switch to an authority** in Setup (that reissues; browsers then need the authority installed once).
- The installer's last steps become: copy the vault secret off the machine; open **this invite link** (printed, plus a terminal QR code)
  for the first admin. The `authelia codes` instruction stays only as a fallback note.

### Setup page (Admin → Setup; opens automatically for the first admin until finished or dismissed)

```
Setup                                        ✓ Authority   ○ People   ○ Servers

1  Certificate authority
   This server's authority signs its web certificate for: sf.home.lan, 10.42.0.185, ...
   [Download for Windows] [macOS / iPhone profile] [Android] [Linux]   QR: scan on a phone
   Fingerprint (SHA-256): 4F:9A:...           [Reissue certificate]
   SSH authority: [Create]  (one click; hybrid)
```

```
2  People
   Paste a list:   name, email, role         (one per line, or CSV)
   ┌──────────────────────────────────────────────────────────┐
   │ ana, ana@example.com, admin                               │
   │ ben, ben@example.com, operator                            │
   └──────────────────────────────────────────────────────────┘
   Invites last [7 days ▾]   [ ] also offer a storage-network device
   [Create invites]
   → table: name · role · status (invited / joined / expired / revoked) · [Copy link] [QR] [Print all] [Revoke] [New link]
```

```
3  Servers
   Paste hosts (host, user@host:port, a range like 10.42.0.0/24) or [Pick from network scan]
   [Fetch host keys] → table: host · key type · fingerprint · ☐ confirm
       Optional: paste the fingerprints the servers print (ssh-keygen -lf) to match them automatically.
   Password: (•) the same for all  ( ) per server (CSV: host,password)
   [x] Trust the SSH authority   [x] Scan   [ ] Install the agent   [ ] Join the storage network
   [Connect]
   → one row per server: key installed · authority trusted · scanned · error + [Retry]
```

### The invite page (what a person sees)

Opened from the link, on the server's own name (the link carries the authority's fingerprint, so the person can check the first,
untrusted visit):

1. **Trust this server**: download the authority for this device (per platform), then reload. Skipped on the tailnet name.
2. **Choose your password** (strength rules as today).
3. **Sign in and add your second factor**: the page sends them to the portal; when the portal asks for a confirmation code, the code
   appears on the invite page (it watches for it), with a copy button.
4. Optional, if the admin ticked it: **set up this device on the storage network** (the existing operator-device enrolment).
5. Done: the link is used up.

## Rules that matter

- **Invite links**: 256-bit random token, only its SHA-256 stored; single use; expire (default 7 days, 1 hour to 30 days); revocable;
  a new link revokes the old. The account exists from creation but cannot sign in (locked hash) until the password is set through the
  invite. Every create, view-of-link, use, revoke and failure is audited. Wrong tokens are rate-limited. Creating invites needs the
  admin permission for accounts and a fresh second factor.
- **Codes**: a caught code is shown only (a) on the invite page of that account while its invite is valid and the password has been
  set through it, or (b) to an admin on Setup, after a fresh second factor, audited. Codes are kept in memory or a short-lived store,
  never logged, and expire with Authelia's own expiry. Without an invite, a signed-in person adding a factor later sees their own code
  on their account page (they have already passed the first factor at the portal; the page needs a one-factor rule for that one path —
  the builder must check this does not open anything else).
- **Authority**: name constraints: see "Name constraints" below. Leaf lifetime stays within browser limits (≤ 398 days) and is
  reissued automatically before expiry. Expiry alerts as today.
- **Bulk servers**: host keys fetched in parallel (bounded); nothing is trusted until confirmed in the table; a fingerprint list pasted
  from the servers ticks matches and flags mismatches in red. Passwords are used once and never stored. Key installs run with bounded
  concurrency; the per-user rate limit counts a batch under one fresh second factor so a batch of 30 works, while single installs keep
  today's limit. Each host is audited on its own.
- **White-label**: all new strings in locales, no product names.

## Calls made after the builder check (the owner can overrule)

- **Who holds the authority key and signs (my call).** The app never holds the web authority's key or the web leaf's key, as today
  ("the key stays with the proxy"). A small long-running signer service (built from the `init-secrets` image, read-only root, no
  network beyond the internal one) owns its own volume with the authority key (file, mode 0600, as the TLS key is today, not under the
  vault, so it works with the enclave too), signs the leaf into `sf-tls`, and reissues before expiry. The app asks it to reissue by a
  request on a shared request volume (no key material), and the proxy reloads nginx when the leaf changes (a watcher in the proxy's
  entrypoint). The authority certificate (public) is written where the app can serve it for download.
- **No "Add a name" in the UI in this work (my call).** Sign-in names stay set by the installer and `.env`, as today. What changes:
  the leaf is signed by the authority, and a deploy that finds names the leaf lacks has it reissued automatically, with nothing new to
  install on devices (inside the name constraints). The Setup page shows the names and a **Reissue certificate** button.
- **Invites are for new accounts only (my call).** Resetting an existing person (forgotten password, lost device) stays with the
  existing commands for now; a reset link is a later piece of work.
- **No outbound mail in this work (my call).** Everything happens in the browser. The code receiver does not forward. Mail settings,
  invites by mail and forwarding are later work.

## Name constraints

**Exact names (owner's decision).** The authority's name constraints permit exactly the names and addresses the server goes by when the
authority is made: the sign-in names and the other names on today's leaf (short name, `.local`/`.lan` forms, FQDN, the machine's global
addresses). A stolen authority key can vouch for nothing else. `localhost` and loopback addresses are left off the leaf and the
constraints. A later name that is not covered cannot be added to the leaf: the Setup page and the deploy say plainly that devices must
install a new authority, and offer **Make a new authority** (which reissues the leaf and shows the new download and fingerprint). The
tailnet name is not in the authority: its certificate comes from the tailnet, as today.

## Left to the builder

- How the app's SMTP receiver is run (thread in the server, separate small process), TLS between Authelia and it on the internal
  network, and how codes are matched to accounts.
- The exact Authelia access rule for the invite page and the person's own code view, and the proxy changes for it.
- Platform formats for the authority download (.crt/.cer, an unsigned .mobileconfig for Apple, instructions for Linux/Firefox).
- How "Switch to an authority" migrates existing installs, and how the leaf is reissued when names change.
- The data model (migration number: next free at the time of building) and route names.
- Wording, layout details, and the order of work, as long as each step ships tested.
