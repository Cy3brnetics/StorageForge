# Site DNS, management lockdown and relay paths: final design

Base: the controller-computed design (signed one-hop ciphertext relays, a resolver inside the site connector, a staged lockdown). It includes the fixes the three judges asked for and every graft that does not contradict it. File and function names were checked against the branches as they stand on 2026-12-12: `main`, `origin/main`, `origin/proxy` and `edge-doh`.

Before any of this is built, note two things about the repository:
- Local `main` is 65 commits behind `origin/main`, and 2 commits ahead of it. `accessrules.py`, `steps_sfnetrules.py` and `099_access_rules.sql`, which this design builds on, exist only on `origin/main` and `proxy`.
- The uncommitted `097_host_users.sql` in the working tree has the same number as `origin/main`'s `097_host_locations.sql`. `100_files_index_tokens.sql` is taken on `sf-files`.

So: rebase first, renumber host_users to 098, and give this design 101 to 103.

## Summary

- **Encrypted DNS beside the site connector.** The private DNS server can now also run inside the site connector container, with DoT and DoH. It serves that site's LAN with split-horizon answers: names of resources at this site answer with their LAN target, so traffic does not hairpin through an exit. It keeps answering from the last signed bundle when the edge controller is down. It is opt-in, so a site that does not enable it opens no port, as today.
- **Lockdown.** One host at a time, StorageForge can move SSH and admin panels (Proxmox 8006, PBS, Cockpit, the controller's own UI and similar) so they answer only over the private management network. The stages are: observe, then a canary, then batches, then the controller's machine last.
  - A lockdown is confirmed only once the controller has proven three things: it reaches the host over that network, every locked port answers there, and the LAN no longer answers.
  - The rollback timer now survives a reboot.
- **People's laptops and phones** become members of the management network. Each device gets two fixed profiles, one through each of two access hubs, so one hub can fail. They never use their edge enrolment to administer anything.
- **Relaying ("ring routing").** If node A cannot reach node B but a third node C can reach both, A's traffic to B goes through C.
  - C copies sealed WireGuard datagrams and nothing else. It holds no key, sees no plaintext and is trusted for no address.
  - The candidate relays are approved once, in a reviewed plan, and shipped signed with Ed25519 + ML-DSA-87.
  - Each node switches among them by itself in about 6 s, with either controller or both down.
- **The two networks stay separate.** Relays on the management network relay only management pairs, and exits relay only edge pairs.
- **Built from stock parts only:** nftables DNAT on exits, a socat systemd unit on management relays, a bash path agent, and Python already present in the edge images. No routing daemon is added, no MTU changes, and AllowedIPs never change for relaying.

## Which network carries what, and which branch each part lands on

| Part | Network | Branch | Why there |
|---|---|---|---|
| Resolver + DoT/DoH in the site connector | sfedge (the site's LAN side of it) | `edge-doh` → `proxy` | It extends the exit DNS built on `edge-doh`, and it never sees sfnet names or addresses |
| sfedge relays (exit↔site, exit↔exit, edge-controller link↔exit) | sfedge | `proxy` | Public traffic only. Relays are exits |
| Pure path computation `ringpath.py` and the bash path agent | none (code) | `main` | The edge already imports `storageforge_index` on `proxy`, so it uses the same file |
| sfnet relays, operator devices, lockdown, fwrules v2 | sfnet | `main` | Management only (owner rule 2026-11-16) |
| Management gateways for BMC/IPMI and RouterOS | sfnet | `main` | Management |

Rules that hold throughout:
- An sfedge exit never relays sfnet ciphertext, and an sfnet relay never carries an sfedge allocation. `ringpath.validate()` refuses both.
- A machine that is an sfnet member and also runs a site connector keeps them apart in two places: the connector lives in its own container netns, and the new sfnet forward chain drops `sf0 ↔ sfe-*` in both directions.
- `mcp` and `mcp-proxy` pick these changes up through their normal merge-forward. Each finished, tested piece is pushed to both remotes (`github` and `origin`) as it lands.

## 1. Private DNS and DoH/DoT beside the site connector

### Who it serves

A site has no client network (`sfc-*` exists only on exits) and opens no inbound tunnel port. Remote devices peer only with exits. So "beside the site connector" means **the site's own LAN**: the servers and clients at that site. Enrolled remote devices keep their exit's resolver unchanged.

The site resolver never serves sfnet names or addresses: that would leak the management topology to sfedge.

### What runs

Nothing new is installed. Inside the existing `edgesite` container (Python 3.14 and `/opt/venv` with `clientdns`, `exitdoh`, dnspython and cryptography are already there), `site.run` gains the wiring that `exit.py` has at about lines 1443-1490, without NSD:

- `clientdns.Resolver().sync(cfg)`, with cfg = `{names, ranges, address}` built from `site/dns.json` and `site/internal.json`. `Resolver` gains an optional `ranges` list, so that `allowed()` accepts several LAN CIDRs.
- `exitdoh.Service(resolver, certs, logs, front='direct')`:
  - **DoT:** Python already terminates TLS with `tls.SERVER_GROUPS` (SecP384r1MLKEM1024 first, then X25519MLKEM768, then classical). With `front='direct'`, `_dot_conn` skips `_proxy_line()` and takes the peer address from the socket.
  - **DoH:** the `ThreadingHTTPServer` socket is wrapped in the same `context()`, giving HTTP/1.1 RFC 8484 GET and POST on `/dns-query`. `X-Real-IP` is never trusted in direct mode.
  - `front='nginx'` (the default) keeps the exit path exactly as it is.
- The site's nginx-stream build (no http, no ssl_preread, no geo/map) is not touched.
- The resolver writes `logs/dns.json`. `site.ship_status` ships it through logship kind `dns`, which is new for sites.

### Listeners and the compose file

Listeners bind unprivileged ports inside the container, so the container needs no `ip_unprivileged_port_start` change and no new capability:

| Service | Port inside the container | Protocols |
|---|---|---|
| Plain DNS | 10053 | udp, tcp |
| DoT | 10853 | tcp |
| DoH | 10443 | tcp |

The opt-in is a compose **override file**, not `${VAR:?}`:
- A compose profile cannot add ports to the existing `site` service, and `:?` would stop every existing site from starting on upgrade.
- `docker/edge-site/compose.yml` is unchanged.
- The new `docker/edge-site/compose.dns.yml` adds to the `site` service:
  ```yaml
  ports:
    - "${STORAGEFORGE_EDGE_SITE_DNS_BIND}:53:10053/udp"
    - "${STORAGEFORGE_EDGE_SITE_DNS_BIND}:53:10053/tcp"
    - "${STORAGEFORGE_EDGE_SITE_DNS_BIND}:853:10853/tcp"
    - "${STORAGEFORGE_EDGE_SITE_DNS_BIND}:${STORAGEFORGE_EDGE_SITE_DOH_PORT:-8853}:10443/tcp"
  deploy: { resources: { limits: { cpus: "0.5", memory: 192m, pids: 96 } } }
  ```
- The site is started with `-f compose.yml -f compose.dns.yml` only when DNS is enabled. `composefiles.site_compose` gains `site_dns_compose(bind, doh_port)`, and main's `steps_edge.edge_site_compose` (the host-side copy) writes the same lines when the edge-site step carries `dns_bind`.
- DoH defaults to **8853**, so it does not fight a reverse proxy on 443. The operator may pick 443.
- `cap_add` stays `NET_ADMIN, SETUID, SETGID`, and the container stays `read_only`.

Port collisions:
- When the connector machine is a managed host (main's edge-site step), that step's `_check` compares `dns_bind:53/853/doh_port` against the host's listener reading and refuses with a clear message. The systemd-resolved stub on 127.0.0.53 does not count. The refusal suggests a secondary LAN IP.
- Otherwise `docker compose up` fails at bind, and the setup text says so.

Source addresses:
- Docker's iptables DNAT keeps the external source for LAN clients, so no `userland-proxy=false` requirement is made.
- As a guard, `check_set` and the resolver refuse `lan_ranges` that overlap the container's own Docker networks (read from its `eth0` at start). A proxied source therefore can never fall inside an allowed range, and the resolver can never become open.

### Names (split horizon, default deny)

The new `edgedns.site_files(conn, network, site)` sits beside `exit_files` and writes `site/internal.json`:

- `<resource>.edge.internal`, and internal-zone records, of resources whose targets live **on this site** answer with the target's LAN address from `targets.conf`.
- Resources on other sites fall through to forwarding: their public record, or NXDOMAIN when private.
- `<site>.dns.<zone>` answers with `listen` (the LAN bind address). `dns.<zone>` itself is forwarded as normal; it belongs to the exits.
- Everything else goes to `clientdns.forward_tls` towards `upstream` (DoT). Plain forwarding to `resolv.conf` happens only when `fallback_plain` is true, and the option is off in strict mode.
- `lanpush.py` (technitium, pihole, adguard, opnsense) gains an optional conditional forward of `edge.internal` and the internal zones to the connector's LAN address. A client that falls over to the LAN's existing resolver then still resolves them.

### Client identity

- Default: the source is inside the site's `lan_ranges`.
- Any source outside `lan_ranges` needs a per-client token: DoH path `/dns-query/<token>`, DoT SNI `<token>.<site>.dns.<zone>`. Tokens are made with `devicedns.make_token` and checked with `exitdoh.match` in constant time. This is the exit's rule that public askers need a token.
- Such outside sources are allowed only when the operator sets `any_with_token`, and nft lists them explicitly, never `0/0`.
- Tokens live in the new edge table `edge_site_dns_clients(id, site, label, token_sha256, created, revoked)`.

### Certificates

- v1 calls `exitdoh.ensure_cert(certs, f'{site}.dns.{zone}')` on the site. That makes a private P-384 CA **name-constrained to `<site>.dns.<zone>` only**. `ensure_cert` already constrains to the name it is given. The key is made on the node and never leaves the state volume.
- A stolen site CA therefore cannot mint certificates for exits or for other sites.
- The leaf carries an IP SAN for `listen`.
- `ca_pem` goes back in the site's status. The controller serves the setup texts (mobileconfig, Android, Windows, Linux, reused from `devicedns` with neutral wording).
- ACME DNS-01 is not offered on sites in v1. See the decisions below.

### Firewall (`edgesites.nft_ruleset(t, controller, resolvers, tunnel, peers, dns=None)`)

- **Input**, on the non-`sfe` interface only:
  - `ip saddr {lan_ranges} udp/tcp dport 10053`, `tcp dport {10853, 10443}`, with a per-source meter of `limit rate 50/second`;
  - token-gated extra sources only if they are listed;
  - then the existing drop.
- **Output:** `tcp dport 853` to the configured DoT upstreams. Plain 53 to `resolv.conf` stays.
- Nothing is added on `sfe-*`. The site still answers nothing to exits.

### Failover

- DHCP or a profile hands out the connector first and the LAN's existing resolver second.
- Two connectors on one site each run a resolver from the same signed bundle (see the decisions below).
- Exit and site resolvers never fail over to each other: devices cannot reach sites, and sites cannot reach the client ranges.

### Durability

- `publish.py:98` adds `site/dns.json` (0600: settings and token hashes) and `site/internal.json`. `site.check` and `edgesites.parse_targets` validate them strictly.
- `node.restore` keeps the last set, so the resolver keeps answering with the edge controller down.
- After the bundle's expiry it **keeps answering** and only flags `dns: stale` in status and logs. It never answers SERVFAIL for being stale.
- The CA and the leaf live in `edge-site-state`.

### Controller side (`proxy`)

- New `storageforge_edge/sitedns.py`:
  - setting `site_dns = {site: {listen, lan_ranges, dot, doh, doh_port, upstream, fallback_plain, any_with_token}}`;
  - `check_set` requires `edge_nodes.kind = 'site'`, RFC 1918 or ULA `lan_ranges`, and no overlap with sfedge, the client ranges or Docker bridge ranges;
  - `site_part(conn, site)` builds the bundle part.
- Plan kinds `dns-site-set` and `dns-site-client` (add and revoke a token) go through the edge plans with step-up and audit.
- Edge `store.py` `MIGRATIONS` gains one entry: it creates `edge_site_dns_clients` and adds `node` and `kind` columns to `edge_dns_counts` and `edge_dns_names`, backfilled from `exit`. `devicedns.listing()` and `take_logs` read `node`.
- `devicedns.inventory_rows` gains per-site rows.

## 2. Lockdown: SSH and admin only over SF net

### Scope

All of lockdown is on `main` and on sfnet only. The edge-admin page that the main controller reaches as an sfedge admin client is the edge controller's own page. The lockdown report classifies it as "edge, not host management".

### Phase 0 prerequisite: a rollback that survives reboot, with one unit per concern

This fixes a real bug today. `boot` (steps_infra.py, `FWRULES`, around line 302) re-applies the rule files and never looks at an unconfirmed journal. A transient `systemd-run` timer does not survive a reboot. So a reboot inside the window keeps an unconfirmed change.

storageforge-fwrules v2:
- The script gains `FWRULES_VERSION=2` and a `version` verb. The reading reports the version.
- `arm`, `note`, `confirm` and `revert` take an optional unit name:
  - `sf-fw-rollback` (journal `$DIR/journal`) is unchanged;
  - `sf-lock-rollback` (journal `$DIR/lock.journal`) is new.
  - A lockdown and an sfnet-rules change can therefore share a window without one undoing the other.
- `arm` writes `$DIR/pending.<unit>`, holding the deadline epoch. `confirm` removes it.
- `boot` first replays (reverts) every journal that has a `pending.<unit>`, and only then re-applies the rules, then `load_fences`, then `lockdown.nft`. **An unconfirmed change never survives a reboot.**
- New verbs: `lock-check` (`nft -c`), `lock-set`, `lock-back` (undo journalled), `lock-off` (console recovery), and `confirm-check` (prints the table state and counters).

### Preconditions: `lockdown.preflight(conn, host)`

Refusals are enforced four times: in the plan builder, in `changes.VALIDATE`, as a `_check` crit, and in the host script.

1. sfnet exists and the controller is an active member (`network['controller']` set). Otherwise `route()` is always None.
2. The host is an active member, its host key is pinned, and `sfnetwork.route()` and `via()` succeed now.
3. `accessrules.loaded(reading)` is true and `fw_need_nft` holds. `t_wg_interface` puts `sf0` in firewalld's trusted zone or `ufw allow in on sf0`, so moving admin onto `sf0` without the default deny would widen exposure.
4. Every pair that touches the host has a PSK proven by `storageforge-psk-set`: no "X25519 alone" row in `cryptoinventory`.
5. **Two proven paths.** The `sfnet-path-drill` step (§3) reached the host's SSH over `sf0`:
   - directly, and through a relay in a different failure domain; or
   - through two relays in different domains when there is no direct path.
   The drill must have run within 24 h. A single-path host needs a typed acknowledgement, which is audited.
6. Every admin port answers now over `sf0`: a TCP connect, plus a TLS handshake for HTTPS panels.
7. At least one operator device is active with a handshake to one of its hubs in the last 10 minutes. This proves a person can still get in.
8. The host runs fwrules v2 or later, and `sf-lock-rollback` is not armed.
9. A break-glass record exists, at least one of:
   - hypervisor console (`console.serial_via` resolves);
   - BMC console (address, and whether it is itself reachable);
   - physical;
   - exempt LAN sources as /32s.
   A hypervisor that is `serial_via` for its guests is warned that locking 22 and 8006 removes that path unless its console is reached over sfnet.
10. Dependants are resolved. `lockdown.dependents()` reads them and proposes fixes, each shown for review:
    - Proxmox cluster peers (corosync.conf and pvecm): exempt their cluster addresses for 22 and 8006. Corosync 5405-5412 is not an admin port and is not touched.
    - `moves.py` jobs (copy, mirror, rsnapshot, backup) between members: re-point them with the new `peer_via='sfnet'`. Jobs to non-members are exempted.
    - `apiconn` rows for this host: switch to the sfnet address with the certificate pinned by fingerprint (SNI and `server_hostname` unchanged).
    - Monitoring scrapes and other sources seen in observe mode.
11. Order:
    - The controller's machine is never in a batch with others, and it is excluded by default. Its own SSH is the break-glass path for `breakglass.py` (`ssh -L 8442:...breakglass.sock`).
    - A batch never holds two hosts that are each other's only relay, access hub or break-glass gateway.
    - Hypervisors go after their guests.
12. The controller's LAN source address (`security._controller_ips`) is known and is not in the exempt list. Otherwise the negative test below proves nothing.
13. The vault is open (PSK staging), and two admin-capable accounts exist.

### What is fenced

`lockdown.PANELS` maps scanned listener processes to ports:

| Process | Port |
|---|---|
| sshd | `ssh_port` |
| pveproxy | 8006 |
| spiceproxy | 3128 |
| proxmox-backup-proxy | 8007 |
| PDM / UI | 8443 |
| cockpit-ws | 9090 |
| miniserv.pl | 10000 |
| TrueNAS middlewared / nginx | 80, 443 |
| emhttpd (Unraid) | its port |
| portainer | 9443 |
| agent | 7843 |

- The operator can add ports. Unknown listeners are never added automatically.
- Data ports (SMB, NFS, iSCSI, Ceph, corosync) stay under `fw-fence`.
- Docker-published panels are covered in a forward chain that matches on `ct original proto-dst`.

### The step `mgmt-lockdown` (`steps_lockdown.py`, registered in the steps table)

Params:
- `mode`: `observe | enforce | absent`;
- `iface`: the network's interface, never a literal `sf0`;
- `ports`;
- `exempt`: `[{cidr, ports, why}]`;
- `rollback`: minutes 1-9999, required in VALIDATE, the `_check` crit and bash, as for `sfnet-rules`;
- `lifeline`: on or off.

The step loads `table inet storageforge_lockdown`.

**Input chain**, priority **-145**: after fwrules' own (-150), before `storageforge_sfnet` (-140).
```
iifname "lo" accept
ct state established,related accept          # the applying session and live sessions survive
iifname "<iface>" return                      # storageforge_sfnet's default deny decides on sf0
ip saddr { <exempt v4> } tcp dport { <ports> } accept
ip6 saddr { <exempt v6> } tcp dport { <ports> } accept
tcp dport { <ports> } limit rate 10/minute log prefix "sf-lockdown "
tcp dport { <ports> } counter drop comment "mgmt-lockdown"     # enforce only; observe has counter, no drop
```

**Forward chain**, priority -5, enforce only:
```
iifname != "<iface>" ct status dnat ct original proto-dst { <ports> } drop
```

Writing and loading:
- The table is written through `lock-check`, `lock-set` and `lock-back` under `arm sf-lock-rollback`, as `$DIR/lockdown.nft`.
- `boot` reloads it after the pending check.
- sshd is not touched: no `ListenAddress`, no `Match`. Lockdown is nft-only, so sshd always starts and the lifeline's reopening actually works.
- The step is refused for Ansible export, because a playbook has no rollback timer.

**Who reaches the ports on `sf0`** is decided by `storageforge_sfnet`. `accessrules.self_rules` gains "admin from operators": the locked ports from the controller's sfnet addresses and from the active operator-device /32s only. It is never the whole range, so one member cannot administer another unless a stored rule says so.

### The staged switch

Each stage is its own plan: review, then re-confirmation with a fresh Authelia factor through `ctx.step_up`, then audit.

**Stage A, observe.**
- `mode=observe` for at least 24 h.
- The reading parses the counters and the `sf-lockdown` log into "would have been cut" per source and port.
- The UI lists them. The operator exempts sources or re-points jobs.
- Skipping observe needs a typed, audited acknowledgement.

**Stage B, enforce, canary first.** `mode=enforce`, with `rollback` defaulting to 10 minutes. For any plan that contains `mgmt-lockdown`, `changes.py` (the confirm path around line 1192) does **not** run the generic `CONFIRM_SCRIPT`. It runs this sequence:
1. Deploy `storageforge-fwrules confirm-check sf-lock-rollback` through `remote.Transport(require_sfnet=True)`, which has no LAN fallback.
2. Open a **new** TCP connection over `sf0` to every locked port, with a TLS handshake for HTTPS panels.
3. **Negative test:** a new TCP connection to `ssh_port` on the host's LAN address, from the controller's LAN source, must time out or be refused within 5 s.
4. Only then, over `sf0`, run `storageforge-fwrules confirm sf-lock-rollback`.

If step 1 or 2 fails, nothing is confirmed and the timer reverts. The plan shows "reverted: the controller could not reach <host> over the private network". If step 3 connects, the plan is marked failed, `lock-back` runs over `sf0`, and the timer is the backstop.

After confirm:
- `lockdown.verify()` checks that `exposure.py` rates every locked listener `vpn` or `loopback` on the next scan. Otherwise it raises a finding.
- A batch plan (default size 3) is allowed only once the canary has been enforced for 24 h without findings.

**Stage C, controller flag.** This is set only after the confirm:
- `hosts.require_sfnet = 1`.
- `remote.Transport` refuses the LAN fallback and raises `NoManagementPath` ("this host takes administration over the private network only"), which also creates a finding.
- `via()` uses a 5 s retry instead of the 60 s `_UNREACHED` cache for such hosts.
- `console.routes()` offers only the private-network route, plus break-glass when the recorded method applies.
- `deploy.py` and keyinstall use the `sf0` address. `apiconn` uses the recorded sfnet URL.

**Stage D, the controller's machine and UI** (last, and an explicit option).
- The UI already listens inside the controller container's netns, and that netns holds the link's `sf0`.
- LINK_VERSION 3 gains a `uilock` section in the want file. The link (which has CAP_NET_ADMIN) loads `table inet storageforge_ui`:
  - accept `lo`;
  - accept `iifname <iface> tcp dport 8443` from the controller's allow set (operator /32s);
  - accept from the recorded break-glass sources;
  - drop everything else.
- It carries a deadline in the same want file. The link removes the table at the deadline unless the controller writes `uilock.confirmed`. That happens only after an authenticated step-up request (`POST /api/lockdown/ui-confirm`) whose source is an operator /32 arriving on `sf0`. This is one mechanism, the want file's seq and deadline, with no second timer service.
- `STORAGEFORGE_HTTPS_BIND` is left as it is.
- The controller machine's own SSH stays outside lockdown unless an exempt /32 and a second console method are recorded.

### Lifeline (host-local, on by default, per-host opt-out)

`storageforge-path` (§3) watches the controller pair. If both of these hold for 30 minutes, or if the interface is absent:
- no handshake on the controller pair, and
- no handshake through any of its relay candidates,

then it loads one addition, `ip saddr {controller LAN addresses, break-glass /32s} tcp dport ssh_port accept`, into the lockdown chain ahead of the drop.

- It never reopens the panels and never opens to anyone else.
- It writes `/var/lib/storageforge/lockdown-lifeline.json` and logs to the journal. The next reading raises a crit finding and an audit entry.
- While that file is present, the controller is allowed the LAN path for that host only, and it alerts.
- It closes itself 10 minutes after handshakes return.

### Recovery and turning it off

- **Console:** `storageforge-fwrules lock-off` at a local, BMC or hypervisor console removes the table and journals the action. The next reading reports "locally unlocked" as a finding. `require_sfnet` is cleared only through a plan. Each host's card shows this runbook and its recorded break-glass method.
- **Off plan:** with step-up, it runs over `sf0`:
  1. `mgmt-lockdown mode=absent` under `sf-lock-rollback`, whose undo re-locks;
  2. a confirm over `sf0`;
  3. clear `hosts.require_sfnet`.
  "Unlock all" is the same plan over every locked host, in reverse canary order. If `sf0` is down, the plan tells the operator to use the console command.
- **Dependency guard:** removing a relay role or allocation, or disabling relaying, is refused while a locked host would drop below two proven paths.

### People: operator devices

- There is a new sfnet member kind `operator`, in table `sfnet_operators`. Addresses come from an operator slice, the top /26 of the /20, which `sfnet.new()` reserves.
- Each device has **two /32s**: one homed to access hub A (the controller member by default) and one homed to hub B (a member the operator picks). These give the two fixed profiles, "path A" and "path B".
- On each locked host, hub A's peer carries `extra_allowed` = the /32s homed to A only, and hub B's the same for B. Hosts never move a slice between hubs, so there is no one-ended AllowedIPs switch.
- The phone switches profile by hand, or with on-demand rules.
- Hubs forward (`wg-forward`). The new sfnet forward chain allows only operator /32 → member admin ports, with an MSS clamp of 1300, and drops everything else.
- Keys are made on the device by default. "Make it for me" is a recorded classical exception.
- The PSK per (device /32, hub) pair is made by `_ensure_psk` and shown once in the config or QR, after step-up, over the UI's hybrid TLS.
- Each profile carries a name → sfnet address list for admin targets.
- Operator devices never get sfedge membership for this.

### Later phase: non-members (BMC/IPMI, switches, RouterOS)

- A "mgmt gateway" member gets `extra_allowed` = the management subnet (a recorded exception), and a forward allow from the operator /32s and the controller to that subnet's admin ports only, with masquerade.
- RouterOS gets a new netdevice step `ros-service-from` (`/ip service set <svc> address=<gateway LAN /32s>,<break-glass>`) under netdevice's device-side revert timer (60-3600 s). It covers winbox 8291, api 8728/8729, www and ssh.
- BMCs get a checklist, verified by `exposure`.
- Two gateways per subnet are recommended. With only one, the plan warns of a single point of failure.

## 3. Relay routing

### Topology

Relaying is one hop and ciphertext only, with no routing daemon. Every pair keeps its own WireGuard session, its PSK and its /32 AllowedIPs.

**Caller and callee.**
- For a pair (A, B), the controller designates a **caller**: the side behind NAT or otherwise less reachable, ties broken by sorted name.
- The **callee** must have an endpoint a relay can reach: public or port-forwarded, as `probe_nat` decides.
- To relay, the caller runs `wg set IFACE peer <callee key> endpoint <relay>:<P>`. The relay sends the datagrams on to the callee's endpoint from the signed directory. The callee's WireGuard sees an authenticated packet from the relay and roams its endpoint there, so replies take the same flow back.
- Only the caller ever steers, so the two ends cannot pick different relays.

**Ring.** If A cannot reach B but C reaches both, C is a candidate relay for (A, B). There are no chains.

**Relay eligibility.**
- sfnet: members with role `relay` (opt-in per host), an endpoint reachable from both legs, and active status.
- sfedge: exits. A site is eligible only if the operator gives it a reachable endpoint and sets `relay: true`.
- Each member carries a failure-domain tag `domain` (site or uplink). A pair's ranked relays must span distinct domains wherever possible.

**Both ends behind NAT.** Such a pair, or a callee whose NAT is not full-cone or forwarded, cannot be relayed by a static forwarder. The UI shows it as "no relay possible". On the storage network such a pair is carried by the learning forwarder of phase 9 (decision 6): both ends dial the relay, which learns them from verified handshakes. The edge network still shows "no relay possible".

### Relay data path (stock only)

**sfedge exits.** They already forward, and `compile_nginx.nft_ruleset` already owns their nft. Per allocation:
```
udp dport P dnat ip to <callee ip>:<callee port>
snat to <exit ip>
```
- The forward chain accepts only `ct status dnat` UDP to that callee ip:port, with a per-source meter. All other forwarding is still dropped.
- Port range: UDP 41000-41999.

**sfnet relay members.** A unit `storageforge-relay@<P>.service`:
```
ExecStart=socat -T 300 UDP4-LISTEN:<P>,fork,reuseaddr UDP4:<callee ip>:<port>
DynamicUser=yes
CapabilityBoundingSet=
ProtectSystem=strict
TasksMax=16
MemoryMax=32M
```
- There is no `ip_forward`, so the host cannot become a router.
- The port is opened by an fw-rule with a rollback timer, plus `meter` `limit rate` per source. When the caller's source is stable it is pinned. When it is NAT'd it is not, and `TasksMax` caps the forks a spoofed flood can make.
- Port range: UDP 44000-44999.

Neither range overlaps 39000-39999, 20000-29999 or `new_port`'s 52000-59999.

The controller's own `sf0` runs the same agent inside the sfcontroller link (LINK_VERSION 3).

### Detection: one agent, `storageforge-path`

The agent is a single bash program, whose text lives in `ringpath.AGENT`. It runs:
- on sfnet members as a systemd `Type=simple` unit installed by the `sfnet-path` step;
- in the link;
- on exits and sites as a child of `exit.py` and `site.py`.

It is one state machine with one test-vector suite. The edge images need `bash`, `wg`, `nft` and `ping`. Phase 2's image test asserts that they are present, and adds Wolfi `iputils` only if `ping` is missing.

Every 2 s on both networks, for each peer it is caller for, it:
- sends one in-tunnel ICMP echo to the peer's /32 (`ping -c1 -W1`). If the peer's rules drop echo, it uses a TCP SYN to the peer's `ssh_port`, which the controller is allowed to reach.
- reads `wg show IFACE dump` (latest handshake, rx bytes).

Rules:
- A path is **down** after 3 consecutive misses **and** no rx growth in that window: about 6 s. The probe is round trip, so loss in either direction is caught by the caller.
- `accessrules.self_rules` gains in-range echo-request at 10/second. The edge firewalls get the same rule on `sfe-*`.
- State goes to `/var/lib/storageforge/sfnet-path.json`, or the edge state dir: per peer `{mode, via, since, misses, rtt_ms, tested_at, switches[]}`.
- The reading (`inframeasure`) or `ship_status` carries the state to the controller. It forms the **reachability matrix**.

### Path choice

`ringpath.choose(network, matrix, prev, policy, now)` is pure and lives in `storageforge_index/ringpath.py`. The edge imports it.

- For every pair that matters it returns `{mode: direct|relay, caller, primary, backups: [...]}`:
  - sfnet: controller↔member, operator-hub↔member, and pairs used by moves;
  - sfedge: every `edges()` pair.
- Ranking:
  1. both legs healthy in the matrix;
  2. distinct failure domain from the other picks;
  3. lowest summed RTT;
  4. fewest pairs already assigned;
  5. a stable hash.
- Hysteresis uses `exithealth.DEFAULTS`: `down_after` 60 s, `up_after` 180 s. Another relay wins only by more than 30% for `up_after`.
- **Return to direct:**
  - The agent first pings the callee's underlay endpoint outside the tunnel when the callee answers ICMP, and trials only if that succeeds. Otherwise it trials on backoff: 1, 2, 5 and 15 minutes.
  - A trial points the endpoint back at the direct address for 3 probes, a stall of about 3 s at most.
  - The pair stays direct once the trial passes and holds for `up_after`.
- **Shipping:**
  - sfnet: a `paths` section inside `sfnet.directory_payload`, signed Ed25519 + ML-DSA-87 with `require_pq`, seq and expiry, and pulled by the existing mirror timer.
  - sfedge: `sfedge/paths.json` for all nodes, and `exit/relay-udp.json` for relays.
- Both ends of a relayed pair are marked in `paths`, so the callee also knows.
- **Approval:** a relay's ports and units are host changes. They are staged ahead of need by the reviewed plans `sfnet-relay` (main) and `ring-policy` (edge). Choosing among the staged candidates is data in the signed paths, pre-authorised by those plans, and every switch is journalled and audited. The precedent is `mirror_pull_script`, which already sets endpoints from the signed directory without a plan.

### Failover times

| Case | Time |
|---|---|
| Detect, either network | 3 × 2 s ≈ 6 s |
| Resume after a switch | next packet: no handshake needed while session keys are under 180 s old |
| Controller away | walk primary, then backups, ≈ 6 s each, skipping a candidate whose own leg is locally known dead (handshake age with an exit or relay member it peers with) |
| Re-rank by the controller | at the bundle or directory pull, 30-60 s |

### Loops

- Exactly one hop by construction.
- An allocation's target is always the callee's own WireGuard listen endpoint from the directory, never learned.
- `ringpath.validate()` refuses:
  - a target that is any relay port or allocation;
  - a cross-network allocation (an sfedge exit relaying sfnet, or the reverse);
  - an allocation that names a relay port range on the wrong network.
- Relays never steer their own forwarded traffic.
- Nodes honour only the signed paths file, never anything learned from peers.

### AllowedIPs and endpoint ownership

- AllowedIPs never change for relaying. As a result:
  - the `/32` rule (sfnet.py:23) holds;
  - `route()` and `_holds()` still confirm the pair;
  - `via()`'s SSH probe goes end to end through whatever path is current;
  - there is no `edgenet.parse_config` pressure.
- **Single writer per endpoint, on both ends:**
  - `sfnet.steps()` treats a seen endpoint as conforming, not drift, when its address belongs to a relay allocated to that pair. This applies on the caller side (relay:P) and on the callee side (relay address, any port).
  - `mirror_pull_script` skips the endpoint of any peer the signed paths mark as relayed, on **both** ends. The callee's pull therefore never resets the roamed endpoint to the dead direct address.
- The only AllowedIPs exceptions are the per-hub operator /32s (lockdown) and mgmt gateway subnets. Both are recorded.
- A separate, pre-existing fix: `edgenet.parse_config`'s 1-to-8 `allowed` cap is raised to `1 + MAX_PEERS`, so a relay exit carrying 9 or more site /32s is no longer refused.

### MTU

Unchanged at 1420. A ciphertext relay adds 0 bytes.

### Without the controller

- Agents keep the last verified paths file indefinitely. After its expiry they keep using it and report `stale`. Allocations are never torn down by expiry.
- Relays keep their nft rules (`node.restore`) or their enabled units.
- Local failover continues.
- What stops: re-ranking, new candidates, and the controller's view of the matrix.

### Detecting a bad relay

The controller raises a finding when a pair's handshake is stale while it is routed through R. It then proposes a plan that removes R from that pair's candidates. The agent has already moved on locally.

## Security and the crypto inventory rows

**A compromised relay** (an sfedge exit, or an sfnet relay member):
- It sees ciphertext and metadata (which endpoints talk, timing, volume).
- It cannot read, inject or forge: keys and PSKs are end to end, and counters reject replays.
- It cannot spoof a member, because AllowedIPs are unchanged.
- It can drop or delay traffic, and the caller moves on within one detection window.
- A flood against a socat relay is capped by `TasksMax`, `MemoryMax` and the nft meter.
- On sfedge this is strictly better than today's L4 `relay_conf`, where a transit exit sees plaintext.

**A compromised caller** can steer only its own endpoints. **Paths** are signed only by the controllers, and no peer-learned path is accepted.

**A compromised site connector** is sfedge only, with no sfnet membership and its own netns:
- It can lie to its own LAN's DNS askers.
- Its CA key mints only for `<site>.dns.<zone>`.

**A compromised access hub** sees operator traffic whose inner SSH (pinned host keys, hybrid KEX) and TLS stay end to end. It can source traffic as **only the operator /32s homed to it**, which reach admin ports. SSH keys and Authelia still stand in the way. This is a recorded exception row.

**Lockdown:**
- The lifeline opens SSH only, from the controller's LAN addresses and break-glass /32s, after 30 minutes without any controller path, and it alerts.
- An attacker who blocks UDP gains at most that.
- Local unlocks are reported, never silent.

**PQ posture:**
- Every WireGuard pair keeps its 32-byte PSK: sfnet's are vault-made and proven by `storageforge-psk-set`; sfedge's are sealed with hybrid X25519 + ML-KEM-1024 through `ensure_psk`.
- Relaying adds no pairs. Operator devices add device↔hub pairs, each with a PSK.
- Signed paths and directories are Ed25519 + ML-DSA-87 with `require_pq`.
- Site DoT/DoH offer SecP384r1MLKEM1024 first.
- No new symmetric secrets are added.

**Classical exception rows** (visible in `cryptoinventory`):
1. Site DoT/DoH: a classical fallback for clients without hybrid groups (Android Private DNS, older stacks), per site. This extends `devicedns.inventory_rows`.
2. The site's private DNS CA and leaf: ECDSA P-384.
3. Operator device keys made by the controller ("make it for me"): X25519 generated off the device. The PSK is still PQ.
4. Access hub "trusted for its homed operator /32s": a trust row, not a cipher row.
5. Later phase: RouterOS and BMC admin sessions behind a mgmt gateway, which use whatever the device offers, listed per device.

Relays get "no keys held" rows, with no exception.

## Code and data

### `main` (`storageforge-indexer/storageforge_index/`)

New modules:
- `ringpath.py`: `matrix()`, `caller_of()`, `eligible()`, `choose()`, `allocations()`, `validate()`, and the `AGENT` bash text. Policy defaults are shared with exithealth: `probe_every 2`, `misses 3`, `down_after 60`, `up_after 180`, `trial_backoff [60, 120, 300, 900]`.
- `lockdown.py`: `PANELS`, `preflight()`, `dependents()`, `plan(conn, hosts, mode, rollback, exempt)`, `off_plan()`, `verify()`, `state()`, and the lifeline findings.
- `steps_lockdown.py`: `t_mgmt_lockdown`, with VALIDATE, the `_check` crit and the Ansible refusal.
- `steps_sfnetpath.py`: `t_sfnet_path`, `t_sfnet_relay` (socat unit plus fw-rule with rollback), and `t_sfnet_path_drill` (forces a pair onto relay N for 30 s through `/run/storageforge/path.force`, runs an SSH probe, then restores; it expires on its own).
- `sfnetdevices.py`: operator devices (enrol, two profiles, QR, revoke).

Changes to existing files:
- `sfnet.py`:
  - `network['relay'] = {roles, ports: [44000, 44999], policy}`;
  - `network['allocations'] = [{pair, relay, port, caller, callee, gen}]`;
  - member `domain`;
  - `network['operators']` (the slice);
  - `directory_payload()` gains `paths`;
  - `steps()` gains relay tolerance on both ends;
  - `mirror_pull_script()` skips relayed peers on both ends.
- `sfnetwork.py`:
  - `tasks()` emits `sfnet-path` on every member and `sfnet-relay` on relay members;
  - `paths(conn)`;
  - the short retry for `require_sfnet`;
  - per-hub operator `extra_allowed`;
  - the relay-removal guard.
- `sfcontroller.py`: LINK_VERSION 3. It takes the interface from the want file (no hard-coded `sf0`), allows IPv6 allowed-ips, adds the path agent, optional hub forwarding, and `uilock` with a deadline.
- `accessrules.py` (from `origin/main`):
  - `self_rules`: rate-limited in-range echo; "admin from operators" when locked;
  - `sfnet_ruleset`: a forward chain with the `sf ↔ sfe-*` drops, hub operator→admin-port allows and the MSS clamp.
- `steps_infra.py`: `FWRULES` v2 (named units, pending markers and boot revert, the `lock-*` and `confirm-check` verbs, the `version` verb).
- `remote.py`: `Transport(require_sfnet)` and `NoManagementPath`.
- `changes.py`: the lockdown confirm sequence.
- `console.py`: route filter.
- `apiconn.py`: sfnet URL with the pinned fingerprint.
- `moves.py`: `peer_via='sfnet'`.
- `inframeasure.py`: path state, lockdown counters, the lifeline marker, the fwrules version.
- `exposure.py`: the `vpn` acceptance check.
- `cryptoinventory.py`: the rows above.
- `netdevice` (routeros): `ros-service-from`, in the later phase.

Routes and UI:
- `routes_lockdown.py` and `routes_ring.py`: GET status; every mutating POST behind `ctx.step_up`.
- `static/lockdownview.js`: stage, preflight checklist, two-path proof, would-cut list, break-glass runbook.
- `static/ringview.js`: matrix, per-pair path, switches.
- Wording is neutral, with no product names: "private network", "relay", "path A/B", "administration only over the private network".

CLI:
- `storageforge-index lockdown status|preflight HOST|plan HOSTS --mode observe|enforce|off --rollback N`
- `storageforge-index ring status|policy|drill HOST`
- `storageforge-index operator-device add|profile|revoke`

Migrations (sqlite and postgres, after rebasing onto `origin/main`; host_users renumbered to 098):
- `101_ring_paths.sql`: `sfnet_path_events(id, host, peer, from_via, to_via, cause, at)`.
- `102_lockdown.sql`:
  - `hosts.require_sfnet INTEGER DEFAULT 0`: already added by `104_host_paths.sql` (host paths), which honours it in `hostpaths.open_transport` and the console; 102 sets it and must not add the column again;
  - `lockdown(host PK, mode, ports_json, exempt_json, breakglass_json, since, plan_id, confirmed_at, lifeline_at)`.
- `103_sfnet_operators.sql`: `sfnet_operators(id, username, name, public_key, address_a, address_b, hub_a, hub_b, created, revoked)`.

Settings:
- `lockdown = {default_rollback: 10, batch_size: 3, lifeline: true, lifeline_minutes: 30}`
- `ui_lock`

Plan kinds and steps:
- `sfnet-relay`, `sfnet-path`, `sfnet-path-drill`, `mgmt-lockdown` (observe, enforce, absent), `lockdown-off`, `operator-device`, `ui-lock`, and later `mgmt-gateway` and `ros-service-from`.

### `proxy` (`storageforge-indexer/storageforge_edge/`), DNS parts first on `edge-doh`

- New `sitedns.py`.
- `edgedns.site_files()`.
- `clientdns.Resolver(ranges)`.
- `exitdoh.Service(front='direct')`, with DoH over TLS.
- `site.py`: Resolver and Service wiring, plus logship kind `dns`.
- `publish.py:98`: `site/dns.json` and `site/internal.json`.
- `edgesites.nft_ruleset(dns=...)`.
- `composefiles.site_dns_compose` and `docker/edge-site/compose.dns.yml`.
- The `store.py` `MIGRATIONS` entry.
- `devicedns.inventory_rows` for sites.
- Edge UI: "Encrypted DNS" gains a site picker, LAN ranges, tokens and the CA download.
- Relays:
  - `edgepath.py` (agent supervisor plus the controller wrapper around `ringpath`);
  - setting `ring = {policy, exits_eligible}`;
  - plan kind `ring-policy`;
  - `publish.py`: `sfedge/paths.json` and `exit/relay-udp.json`;
  - `compile_nginx.nft_ruleset`: relay nat and forward, plus echo on `sfe-*`;
  - `edgesites.nft_ruleset`: egress to the candidates' 41000-41999;
  - `paths` in exit and site status;
  - `edgenet.parse_config` cap fix;
  - edge UI "Relays".

Main's `steps_edge.edge_site_compose` gains the `dns_bind` lines and their listener check.

## Build phases

Each phase is independently testable and pushed when green.

**Phase 0 (main): safety floor.**
- fwrules v2 (named units, pending markers, boot revert, `version`), the sfnet forward chain with the `sf ↔ sfe-*` drops, and the echo self rule.
- Tests:
  - unit tests on the nft text;
  - container bash test: arm, set, restart without confirm → `boot` reverts; arm, set, confirm, restart → the change is kept;
  - an `sf-fw-rollback` change and an `sf-lock-rollback` change in one window revert independently;
  - the forward drop counts injected `sf0 → sfe-*` packets.

**Phase 1 (edge-doh → proxy): site DNS.** Everything in §1.
- Unit tests:
  - `check_set` refuses a non-site node, and ranges overlapping sfedge, the client ranges or Docker bridges;
  - `site_files` maps a local `<resource>.edge.internal` to its LAN target and another site's private resource to NXDOMAIN;
  - `allowed()` refuses an outside source without a token, and token match is constant time;
  - `nft_ruleset` adds the DNS input only on the non-`sfe` interface and egress 853 only to the upstreams;
  - `Service(front='direct')` answers DoH over TLS and offers the hybrid group first;
  - the CA's name constraint is exactly `<site>.dns.<zone>`;
  - `compose.yml` without the override publishes nothing.
- Docker (`tests/docker/edge_site_dns/`):
  - a LAN client container in range gets answers over 53, over `kdig +tls` (verifying `ca_pem` and SecP384r1MLKEM1024 with OpenSSL 3.5) and over `curl --doh-url` on 8853;
  - an outside client is dropped, and answered with a token when opted in;
  - after the edge controller is stopped, answers continue; at expiry status shows `stale` and the site still answers;
  - no listener exists except on the bind address;
  - logs ship as kind `dns`.

**Phase 2 (main + proxy): measurement only.**
- Agents run in observe mode: they probe, write state, and the reading or status carries it. `matrix()` and `choose()` run on both controllers, and the UI shows the matrix and the would-be relays. Nothing switches.
- Tests:
  - `ringpath` units: A-B down and C reaching both gives a relay via C; ties go by domain, then RTT, then load, then hash; a 30 s blip does not switch and 60 s does; return needs 180 s healthy; `validate()` refuses chains and cross-network allocations; `caller_of` picks the NAT side;
  - the agent's state-machine vectors are run against the bash text;
  - the edge image test asserts `bash`, `wg` and `ping`.

**Phase 3 (proxy): sfedge relays.**
- `relay-udp.json` DNAT and SNAT, signed `sfedge/paths.json`, `ring-policy`, agent switching and trial-return, and the `parse_config` cap fix.
- **Docker multi-node relay failover, edge** (exit1, exit2, exit3, site1 and the link, from the existing edge compose):
  1. Block site1↔exit1 underlay: site1 steers to `exit2:41xxx` within 10 s, the published resource through exit1 keeps answering, and `wg show` AllowedIPs are unchanged.
  2. Stop the edge controller, then block exit2 too: site1 moves to exit3.
  3. exit2's forward chain drops everything except the allocated flow.
  4. tcpdump on exit2 shows only WireGuard types 1-4 and no inner marker string.
  5. A spoofed datagram to the relay port from a fourth container does not change site1's or exit1's flow.
  6. 9 sites behind one relay exit pass `parse_config`.

**Phase 4 (main): sfnet relays.**
- The socat unit with caps, the fw-rule with rollback, the `sfnet-path` agent, `paths` in the directory, two-ended relay tolerance in `steps()` and `mirror_pull_script`, LINK v3 (without uilock), and the `sfnet-path-drill` step.
- Unit tests:
  - `verify_directory` with `require_pq` refuses a `paths` section signed with Ed25519 alone;
  - `steps()` emits no `wg-peer` for an allocated relay address on either end, but does for an unknown address;
  - `route()` and `_holds()` are unchanged when relayed;
  - `tasks()` emits `sfnet-relay` only on relay members, always with a rollback;
  - the unit text has `DynamicUser`, `TasksMax` and the socat argv, and no `ip_forward`.
- **Docker multi-node relay failover, sfnet** (`tests/docker/sfnet_ring/`): containers `ctl` (link), `a`, `b` (behind a MASQUERADE router container), `r1` and `r2` (different domains), on three bridges, with wireguard-tools, socat and sshd.
  1. Block a↔b: SSH from ctl to b through a relay works within 10 s, and AllowedIPs are unchanged.
  2. Stop r1: the agent moves to r2 within 10 s, and a continuous SSH session survives.
  3. Stop the controller process in ctl and fail r2: back to r1 from the cached paths.
  4. Run a directory pull on the callee while relayed: the endpoint is not reset.
  5. Unblock: back to direct after `up_after` (20 s in the test env).
  6. tcpdump on r2 shows ciphertext only.
  7. A spoofed-source flood stays under `TasksMax`.
  8. The drill reports two independent paths.

**Phase 5 (main): operator devices.**
- Two /32s per device, per-hub `extra_allowed`, hub forward rules with the MSS clamp, step-up profile download, inventory rows.
- Docker: a stock wg-quick "laptop" on profile A reaches host 22 and 8006. Kill hub A, switch to profile B, and it works through hub B. Another member's attempt on 8006 over `sf0` is dropped.

**Phase 6 (main): lockdown observe.**
- `preflight`, `dependents`, `mgmt-lockdown mode=observe`, counter and log parsing, the would-cut UI, `moves peer_via`, `apiconn` re-pointing.
- Unit tests: each preflight refusal fires alone (no controller member, `route()` None, `storageforge_sfnet` not loaded, no nft, PSK unproven, host key unpinned, single path without acknowledgement, no fresh operator handshake, a port that does not answer over `sf0`, fwrules v1, `sf-lock-rollback` busy, no break-glass, controller LAN address in exempt, controller machine in a batch, mutual-relay hosts in one batch). It proposes pvecm exemptions and flags moves jobs on LAN SSH.

**Phase 7 (main): lockdown enforce.**
- Enforce, the confirm sequence, `require_sfnet` in Transport, console, deploy and apiconn, `exposure` verify, the lifeline, the off plan, `lock-off`, canary ordering, the relay-removal guard, then uilock.
- Docker (`tests/docker/lockdown/`):
  1. Enforce with a good confirm: new LAN SSH is refused, `sf0` SSH and the dummy 8006 work, the existing LAN session survives, and exposure rates both `vpn`.
  2. With `sf0` broken before confirm: no confirm, and the timer reverts.
  3. A table that does not drop (faked): the negative test fails the plan.
  4. Container restart inside the window: `boot` reverts.
  5. `sf0` and the relays dead for the lifeline time (1 minute in the test): SSH opens from the controller and break-glass sources only, and the next reading has a crit.
  6. `lock-off` at the console.
  7. The off plan restores LAN access.
- Unit tests:
  - `Transport` for a `require_sfnet` host raises instead of building a LAN argv;
  - the confirm for a lockdown plan uses `require_sfnet` and does not confirm on any failure;
  - removing a relay that leaves a locked host on one path is refused.
- uilock: without the over-`sf0` confirm the link drops the table at the deadline.

**Phase 8 (main, later): mgmt gateways and `ros-service-from`.** Test: a CHR in the existing routeros harness accepts winbox, api and ssh only from the gateway, and the device revert fires without confirm.

**Phase 9 (built): learning forwarder for pairs with both ends behind NAT.** `learnfwd.py`, installed by `sfnet-relay` as `storageforge-learn` under the same unit name, table and rollback timer as socat. It learns an end only from an initiation whose mac1 verifies, commits on the far end's type 2 response with the matching receiver index from where the initiation went, and passes data by receiver index between committed addresses; both ends steer the pair (agent version 4, `learn` lines in the steer file and the link's configuration). Threat model in the module and in `docs/security.md`. Test: crafted messages for every rule, kernel WireGuard behind two nft masquerade NATs in network namespaces, and containers with two relays, a stranger, a NAT rebind and a flood (`tests/test_sfnet_learn_docker.py`).

## Decisions that need the owner

Each has the default the build will use if not answered.

1. **Site DNS audience.** Serve the site's LAN only, with remote devices keeping their exit resolver. *Default: yes.*
2. **Site DNS certificates.** Private CA per site, constrained to `<site>.dns.<zone>`. Android Private DNS will not trust it unless the CA is installed. ACME DNS-01 would need acme.sh in the site image, or issuance by an exit. *Default: private CA in v1.*
3. **Site DNS ports.** 53 and 853, with DoH on 8853, all on the operator's LAN bind address. *Default: 8853; 443 only if chosen.*
4. **Two connectors per site** (HA pair). *Default: supported but not required; DHCP lists both when present.*
5. **Which sfnet members may relay.** *Default: opt-in role per host, plus the controller link.*
6. **Pairs with both ends behind NAT.** One option is a small learning UDP forwarder (stdlib Python). It would learn a side only from a handshake initiation whose mac1 verifies, and commit only after a type 2 response from the far side carries the matching receiver index, so a forged initiation cannot redirect a leg. It is a new moving part. *Default: not built; shown as "no relay possible".* **Built in phase 9** (the owner's answer below).
7. **Lifeline.** *Default: on, 30 minutes, SSH only, controller and break-glass sources only.*
8. **Lockdown of the controller's own machine and UI.** *Default: the machine is excluded; uilock is offered as the last stage once an operator device is confirmed.*
9. **Operator access.** *Default: two hubs with two fixed profiles per device, not direct peering with every host. Owner and admin roles may enrol a device.*
10. **Proxmox clusters.** *Default: exempt cluster addresses for 22 and 8006 between nodes.*
11. **Trial-return stall** (up to about 3 s per trial, after an underlay pre-check). *Default: on, with backoff 1, 2, 5, 15 minutes.*
12. **Skip observe.** *Default: allowed only with a typed, audited acknowledgement.*

## What is not solved

- **Pairs with both ends behind NAT, or a callee behind a symmetric NAT without a port forward.** On the storage network they are relayed by the learning forwarder (phase 9), with limits: an attacker who knows both ends' public keys (they are in the directory) can poison its bootstrap, or a moment when both ends have been silent for 30 seconds, and so deny service through that relay. Since agent version 5 a learning pair tries its direct path again with backoff, its ends meet again on a relay without comparing clocks (the controller names one end the anchor), and the drill holds it on each relay in turn; a pair with both ends behind NAT has no direct way, so under lockdown it needs a single-path acknowledgement or two relays in two failure domains. On the edge network they still cannot be relayed.
- **Metadata at relays.** A relay still sees which endpoints talk, when and how much. It can drop traffic and is replaced only after detection.
- **Access hubs see operator plaintext** at the IP layer: inner SSH and TLS still protect the content, but plain-HTTP BMC panels behind a gateway are exposed on the gateway's LAN leg. These are flagged as findings.
- **Phones switch between path A and path B by hand** (or with on-demand rules). There is no automatic failover inside one profile.
- **BMCs have no ACL writer.** Only a checklist, verified by `exposure`.
- **Android Private DNS against a site resolver** needs the private CA installed, or ACME (decision 2).
- **The edge controller's own page and the edge-admin client** are not part of lockdown. They are classified "edge, not host management".
- **Migration numbers** in this design are placeholders: each phase takes the next free number on its branch when it is built.

## The owner's answers (2026-12-12)

- Decision 6, pairs behind NAT at both ends: **build the learning forwarder** (Phase 9 is in scope, not optional).
- Decision 8, the controller's machine and UI: **last stage, offered only after an operator device is confirmed over SF net** (the default).
- Decision 2, site DNS certificates: **a real certificate issued by an exit through DNS-01 and handed to the site**, with the private CA as the fallback when there is no internal domain.
- Decision 9, operator devices: **two access hubs, two profiles** (the default).
- Every other decision takes the default written above.
