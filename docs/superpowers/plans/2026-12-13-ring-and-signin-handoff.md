# Handoff, 2026-12-13: ring relay build, several sign-in names (paused)

Work was paused at the owner's request. This note records where everything stands so it can be picked up again.
The design is `docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md`.

## Done and pushed

| Piece | Where | Commit |
|---|---|---|
| Phase 0, fwrules v2 (rollback timers, boot revert, forward-chain drops) | main | 5e5af39b, 2d231e49 |
| Phase 1, site DNS on the edge | proxy | 06d716d7 |
| Phase 5, operator devices (operator slice, access hubs, admin-ports rule) | main | d225b6f8 |
| Host paths (several addresses per host, falls back on connect failures) | main | f7e757fc |
| Installer: Tailscale step, answers file, final checklist | main | 4b3f1e6a |

main has been merged into mcp, sf-files, proxy and mcp-proxy up to the installer and host paths.
Phase 5 (d225b6f8) is on main but **not yet merged into the other four branches**.

## Paused, on Forgejo (`origin`) only

- **`ring-p2`**: Phase 2, relay path measurement in observe mode, with review fixes (56c2cac5, 0f38a300). Tested on its own.
  It has not been merged with main since Phase 5 landed. The merge conflicts in 14 files: CHANGELOG, the READMEs, capabilities,
  infrastructure-map, server.py, **sfnetwork.py** (real logic from both phases), index.html, tests/blocks.py, test_roles,
  test_route_rules. That merge was aborted with nothing resolved and must be redone: keep both sides, and check `sfnetwork.py` by hand.
- **`ring-p2-proxy`**: Phase 2's edge side on top of proxy (34c0ba72, cef2b316). Merge it into proxy and mcp-proxy after
  `ring-p2` is on main. Tests: edge*, test_edge_paths, test_edge_path_image.
- **`signin-domains`**: started and untested (70a9e95d). Goal: sign in at the LAN name **and** the tailnet `ts.net` name.
  Plan:
  - `STORAGEFORGE_AUTH_DOMAINS` adds extra names. The tailnet name is added once the sidecar has joined.
  - Authelia gets one `session.cookies` entry per name, each with its own `authelia_url`.
  - nginx `server_name` lists exactly those names. The app's Host/Origin and CSRF checks accept those names only.
  - The installer gets `--auth-domains` and an `auth_domains` answers key, and prints both URLs.
  - The edge controller is covered only if its sign-in is on main.
  - Review lenses: cookie scope, open redirect through `authelia_url`/`rd`, CSRF, and the sign-in proxy's trust header on every name.

## Not started

- Phase 3 (proxy): sfedge relays.
- Phase 4 (main): sfnet relays, LINK v3 (it lets the link be an access hub), the drill.
- Phase 6 and Phase 7 (lockdown): observe first, then enforce. UI lockdown comes last, only after an operator device is confirmed.
  Set `require_sfnet`.
  - Owner's question of 2026-12-13: on a Proxmox host with one public IP, the exit shares that IP through `edge-dnat`, which forwards
    80, 443 and the WireGuard ports and never 22 or 8006. pveproxy and sshd are not moved; lockdown fences them with nftables.
    **Lockdown does not treat Tailscale specially.** The tailnet (`100.64.0.0/10`) has to be an exempt source for 22 and 8006, or
    lockdown should offer it as a default exemption.
  - Offered, not yet asked for: an `edge-dnat` companion that drops 22, 8006, 8470 and 8471 on that host's public interface,
    before lockdown is built.
- Phase 8: management gateways, ros-service-from.
- Phase 9: the NAT learning forwarder.
- workerd on main: user functions for hooks, alert routing and webhooks.
- Migration numbers in use: 097 and 098 (host users, another session), 100 (sf-files), 103 and 105 (operator devices),
  104 (host paths). Start the ring's from the next free one.

## Known open items

- Phase 1: no encrypted-DNS failover between the two connectors of an HA pair; no real ACME sign-csr run; no other exit takes over
  if the issuing exit fails; no lanpush conditional forward.
- Phase 5: the link can't be an access hub until LINK v3; wg-forward has no rollback timer; devices can't be moved to another hub.
- Phase 2: the sfnet matrix is a snapshot from the 6-hourly reading.
- The proxy has never run end to end. Lab tier 30 (`tests/lab/tiers_edge.py`) is "NOT RUN". The owner's own exit deployment this
  week is the first real run.
- test_wave_pqssh (4 ControllerSites) failed where the virtualenv was not activated (storageforge-askpass not on PATH): fixed 2026-12-24. Accepted light-block failures: test_keyinstall x2,
  test_props_cloudinit x1, the test_agent_monitoring browser flake, test_wave_shares smb cleanup (a stuck NFS mount on the dev machine).
