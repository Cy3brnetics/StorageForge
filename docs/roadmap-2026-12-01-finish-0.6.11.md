# StorageForge 0.6.11 Remediation Roadmap

- **Date:** 2026-12-01
- **Source Audit:** [audit-2026-12-01-half-finished.md](audit-2026-12-01-half-finished.md)
- **Baseline:** StorageForge `0.6.11` at commit `1a2cdee`
- **Goal:** Track and resolve every half-finished, broken end-to-end, stubbed, or asymmetric feature discovered in the `0.6.11` codebase audit.

---

## Status Legend

- `[ ]` Planned
- `[~]` In progress
- `[x]` Fixed and unit-tested
- `[!]` Requires owner key material, hardware/OS lab port, or explicit design ruling (concrete guards/hygiene fixed where possible)

---

## Phase 1 — Critical End-to-End Bugs & Data-Safety Fixes

| ID | Audit Ref | Title | Primary Files | Status |
| :--- | :--- | :--- | :--- | :--- |
| **HF-01** | §1.1 | Unwrap `response` in WebAuthn passwordless login finish | `webauthn.py` | `[x]` |
| **HF-02** | §1.2 | Fix Key Enclave FIDO2 lockdown recovery deadlock & API/UI | `enclave/src/main.rs`, `routes_enclave.py`, `static/enclaveview.js` | `[x]` |
| **HF-03** | §1.3 | Fix `schedule run <id>` CLI executing target host script locally (remote deploy by default, `--local` opt-in) | `cli.py` | `[x]` |
| **HF-04** | §1.4 | Fix Scheduler Storage Task edit dropdown, remove zombie `scan` type, gate `user`/`env` (`schedscript.py` kept pure bash+curl per `test_scheduler` invariant) | `static/scheduler.js`, `cli.py` | `[x]` |
| **HF-05** | §1.5 | Guard destructive typed-confirm check in `changes.py` (`dev` non-empty, `confirm_of` required; preserves `old-plan` golden compatibility) | `changes.py` | `[x]` |
| **HF-06** | §1.6 | Render `kind === 'lines'` as `<textarea>`, expand mono list, fix `stack` `p.dir` title | `static/stepfields.js`, `static/changes.js` | `[x]` |
| **HF-07** | §1.7 | Fix NBD client mTLS overwriting `tls_key` variable | `share_nbd.py` | `[x]` |
| **HF-08** | §1.8 | Fix rootless Podman Quadlets emitted inside `wl_units` | `wlread.py` | `[x]` |
| **HF-09** | §1.9 | Add Device Credentials UI in `manage.js` and map Vault `password`/`enable` to SNMPv3 `auth_pass`/`priv_pass` | `static/manage.js`, `snmp.py` | `[x]` |
| **HF-10** | §1.10 | Preserve `report_url` on partial alert saves, allow PagerDuty test alerts, add native SMS UI | `alerts.py`, `static/securitymore.js`, `static/deployview.js` | `[x]` |
| **HF-11** | §1.11 | Preserve Playbook action order; extract paths for Entropy/AIDE in `event_fields()` (preserving Falco `{}` security invariant) | `secplus.py` | `[x]` |
| **HF-12** | §1.12 | Support non-interactive vault credentials & cleanup for SMB mounts; scope NFS/SMB firewall clients per protocol | `shares.py` | `[x]` |

---

## Phase 2 — 0.6.10 & 0.6.11 Feature Completion (Cloud-Init, Backups, Platforms & Exports)

| ID | Audit Ref | Title | Primary Files | Status |
| :--- | :--- | :--- | :--- | :--- |
| **HF-13** | §3.1a | Backup Jobs parity: Kopia `with-retention` prune & non-owner error scoping, Borg `100%` check logging, Kopia `bwlimit` / Borg check warnings | `jobscript.py`, `moves.py` | `[x]` |
| **HF-14** | §3.1b | Resolve `resticprofile` `inherit` chains (with cycle guard), fix hardcoded Kopia error message, carry over takeover fields & UI `repository`/`credentials` | `backfind.py`, `backadopt.py`, `backtakeover.py`, `static/deployview.js` | `[x]` |
| **HF-15** | §3.1c | Wire `restore-test` button, root-probe `backupjobs` + `snapjobs`, track `r.group` in `jobAction()`, gate invalid import/cutover buttons | `static/deployview.js` | `[x]` |
| **HF-16** | §3.2a | Add cloud-init picker & `scratch` to `osinstallview.js`, add `'truenas-seed'`/`'os-install'`/`'incus'`/`'xo-vm'` to `CI_STEP_TARGET`/`CI_MAKE_FROM` | `static/osinstallview.js`, `static/cloudinitwiz.js` | `[x]` |
| **HF-17** | §3.2b | Extend `cloudinit_store.from_step()` for `incus`/`xo-vm`/`truenas-seed` | `cloudinit_store.py` | `[x]` |
| **HF-18** | §2.5 | Expose `actions` metadata in `apiguide.kinds()` and add Platform API Actions toggle & guide in `apiconnview.js` | `apiguide.py`, `static/apiconnview.js` | `[x]` |
| **HF-19** | §3.4 | Refuse rollback timers cleanly in Ansible exports (`steps_network`, `steps_sshca`, `steps_infra`), add `exit 1` to `steps_services` `conflict()` | `steps_network.py`, `steps_sshca.py`, `steps_infra.py`, `steps_services.py` | `[x]` |

---

## Phase 3 — UI/API/CLI Parity, Permissions & Security/Logs Polish

| ID | Audit Ref | Title | Primary Files | Status |
| :--- | :--- | :--- | :--- | :--- |
| **HF-20** | §4.6 | Fix permission mismatches (`GET /api/roles` for `roles.manage`, Schedule nav, Containers palette, `scans/signing`, `apparmor/stage`, `falco/simulate`, `Enroll a key`) | `permissions.py`, `static/chrome.js`, `static/app.js`, `static/adminview.js`, `static/securitymore.js` | `[x]` |
| **HF-21** | §4.1, §2.2 | Wire Agent lifecycle controls (`on/off`, `install`, `start/stop/restart/status/check`, `remove`) & full record rendering in `agentview.js`; wire `agentconsole.sweep()` in `server.py`; protect `/api/agents` in `routecode.SENSITIVE` | `static/agentview.js`, `server.py`, `routecode.py`, `static/kernel.js` | `[x]` |
| **HF-22** | §4.5 | Expose all 12 `SearchQuery` filter/sort params in `GET /api/search` and wire filters/sort in `/search` | `server.py`, `static/search.js`, `static/search.html` | `[x]` |
| **HF-23** | §4.2–4.4 | Wire SSH CA user certs/reason/`known_hosts`, Secrets Store given/rotate & label fix, Toolbox overrides/updates/exposure panels | `static/sshcaview.js`, `routes_secrets.py`, `static/secretsview.js`, `static/toolboxview.js` | `[x]` |
| **HF-24** | §2.6 | Fix clean-room container `--remove` leak, collect `runtime_cis`, apply `SCAN_FILTERS` to entropy/diff, tailor `compliance_script()` per standard, fix reactive download link, surface WORM cool-off / profile & dash delete / Falco disable / `offhours_reads` / `affected_workloads` | `secscripts.py`, `security.py`, `static/securityview.js`, `static/securitymore.js` | `[x]` |
| **HF-25** | §4.6 | Wire Netconsole `enabled`/`note`, custom log-rule full create/edit, Host Logs JSON/TEXT export, ClamAV closed detections + reason, Notifications labels/filters/snooze note, Git permission gates + unindexed guard, Admin full-backup + list, Task `timeout_min`, Rebuild packages/LUKS | `static/hostlogsview.js`, `static/logs.html`, `static/malwareview.js`, `static/notifyview.js`, `static/index.html`, `static/gitview.js`, `static/adminview.js`, `static/tasks.js`, `static/rebuildview.js` | `[x]` |
| **HF-26** | §4.6 | Include `'console'` in `rotation.py` `ACTIONS` and list agent/SSH CA/enclave step-up keys in `MANUAL` | `rotation.py` | `[x]` |

---

## Phase 4 — Workloads, Shares, Planner, Clone, Retire & Desktop Polish

| ID | Audit Ref | Title | Primary Files | Status |
| :--- | :--- | :--- | :--- | :--- |
| **HF-27** | §3.3 | Fix `dockerview.js` table/card fallthrough & `podman volume rm`; wire capture delete & rootless/defined guard in `infraview.js`; add stack remove & guard `defined` Quadlets in `workloads.js`; wire `GET /api/workloads/placement` in `workloadwiz.js`; prefer active engine across Docker/Podman in `runtimes/docker.py` | `static/dockerview.js`, `static/infraview.js`, `static/workloads.js`, `static/workloadwiz.js`, `runtimes/docker.py` | `[x]` |
| **HF-28** | §3.5, §3.3 | Expand `topology.js` beyond NFS/SMB for all 11 share protocols, update Deploy/Scheduler headings, honor `files.ignore` in `folders.py`, fix `filemap.py` `system` flag & `filemap.js` `ResizeObserver` leak | `static/topology.js`, `static/deployview.js`, `static/scheduler.js`, `folders.py`, `filemap.py`, `static/filemap.js` | `[x]` |
| **HF-29** | §3.6 | Preserve all blueprint fields in `planner.js`, set `vg` on LVM pools & proper `fs`/`level` on Btrfs pools, complete `taskLabel()` & destructive warnings, replace hardcoded `tank`/`md0` buttons | `static/planner.js` | `[x]` |
| **HF-30** | §3.7 | Fix `clone.py:425` hypervisor misclassification; support `update-initramfs`/`mkinitcpio` in `steps_clone.py` `fix_boot`; wire Clone `report`/`cutover`/`image` & `map`/`skip`/`services` in `changes.js` | `clone.py`, `steps_clone.py`, `static/changes.js` | `[x]` |
| **HF-31** | §3.8 | Fix `osinstallview.js` `mango`+`niri` mismatch & expose `scratch`; add `hyprland`/`sway` config validation in `steps_desktop.py` | `static/osinstallview.js`, `steps_desktop.py` | `[x]` |
| **HF-32** | §5.2 | Refuse `PUT /api/backups/target` on PostgreSQL & add `docker-compose.postgres.yml` overlay | `server.py`, `docker-compose.postgres.yml` | `[x]` |
| **HF-33** | §2.1 | Fix dead-code contradictions in `windows.rs` (`--stdio`) & `agentmonitor.py` (`cert-authority`) and remove unreachable Windows branches in `agentview.js` | `agent/src/windows.rs`, `agentmonitor.py`, `static/agentview.js` | `[x]` |
| **HF-34** | §3.7 | Add `snapjobs.probe.*` / `backupjobs.probe.*` / `backupjobs.look.*` to `retire.py` `HOST_SETTINGS` and add `keep_design` toggle in `topology.js` | `retire.py`, `static/topology.js` | `[x]` |

---

## Phase 5 — Owner-Key, Hardware-Port & Architecture-Decision Workstreams

These items cannot be unilaterally completed in code alone without owner private keys, lab hardware, or architectural sign-off. They are tracked here with their exact blockers and prerequisites:

| ID | Audit Ref | Workstream | Blocker / Decision Required | Status |
| :--- | :--- | :--- | :--- | :--- |
| **HF-35** | §5.1 | Release signing keys & signed artifacts (`agent/release_signers`, `catalog/release_signers`, `catalog.json.sig`, `enclave/image/SHA256SUMS*.sig`, Dockerfile signed plugins) | Requires the owner's offline Ed25519 release signing key and signing workflow. | `[!]` |
| **HF-36** | §2.1, §2.3, §2.4 | ARM64 enclave VMM runtime (`enclave_vm.py` QEMU `virt`/Firecracker `Image`/`ttyAMA0`) **[Done]**; native Windows Rust agent port, LXC/Incus/Pct agent extensions, and multi-arch `Dockerfile` enclave stage **[Deferred]** | ARM64 `enclave_vm.py` runtime support is complete & unit-tested; Windows/ARM64/LXC lab hardware and multi-arch packaging remain. | `[~]` |
| **HF-37** | §2.5 | Implement all remaining 11 platform API write actions (`pve` power/snapshot/rollback/backup, `pbs` restore-test/backup, `truenas` snapshot/replication via `WsClient`, `xo` snapshot/power, `dockhand`/`portainer`/`komodo` redeploy) as `changes.CONTROLLER` steps + `apiconn.Client.act(..., method=)` + Connections/Changes UI staging | `steps_platform.py`, `apiconn.py`, `changes.py`, `static/apiconnview.js`, `static/changes.js`, `tests/test_steps_platform.py` | `[x]` |
| **HF-38** | §2.7, §2.8, §4.2 | Nebula CA Web UI/API & expiry alerts (`alerts.py`, `routes_sshca.py`, `sshcaview.js`) + SFNet Signed Directory UI & roaming-peer pull script (`routes_infra.py`, `sfnetview.js`) **[Done]**; Unified Designs (`storageforge/v2`) DB migration (roadmap 3i) **[Deferred]** | Nebula CA + SFNet directory are now wired end-to-end; Unified Designs schema migration awaits owner decision. | `[~]` |
| **HF-39** | §2.9, §3.7, §3.1 | Full `autorestic` config discovery/parser (`backfind.py`), expanded `wlexport.py` (`pve-ct`, `xo-vm`, `libvirt-network`, `libvirt-pool`), and complete host-table retirement classification in `retire.py` (19 ephemeral host state/telemetry tables moved to `HOST_TABLES`; zero `'not decided'` tables left) **[Done]**; Vault second-lock TPM2 hardware sealing (`lock2.py`) **[Hardware]** | All code-completable items are done & unit-tested; TPM2 sealing requires TPM2 lab hardware. | `[~]` |
| **HF-40** | §5.2 | Native PostgreSQL `pg_dump -Fc` / `pg_restore` backup, listing, pruning, off-host encrypted copy, and restore with password-safe `PGPASSWORD` env handling (`backup.py`, `server.py`) | Complete & unit-tested (falls back gracefully with 400 if `pg_dump` is not installed). | `[x]` |

---

## Execution & Verification Summary

- **Regression Tests Added:** `storageforge-indexer/tests/test_hf_fixes.py`, `storageforge-indexer/tests/test_steps_platform.py`; refreshed stale `1a2cdee` `OLD_HASHES` in `storageforge-indexer/tests/test_backup_jobs.py`
- **JS Syntax Check:** `node --check` passed on all modified frontend JS files.
- **Rust Tests:** `cargo test -p storageforge-enclave -p storageforge-wire` and `cargo test -p storageforge-agent --lib` passed.
- **Python Light Suite:** Verified via `tests/run.py light -j 4` plus full platform API & backup-job test suites with zero new regressions.
