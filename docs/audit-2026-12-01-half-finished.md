# StorageForge 0.6.11 Half-Finished Features Audit

- **Date:** 2026-12-01
- **Version:** `0.6.11` (`pyproject.toml`)
- **Commit:** `1a2cdee` (`HEAD` on `main`, 14 commits past tag `v0.6.11`)
- **Method:** Direct source-code inspection across Python backend, Flask routes, CLI, static frontend JS/HTML, Rust crates (`agent`, `enclave`, `wire`), SQL migrations, and `Dockerfile`/compose files. Documentation and roadmaps were treated as untrusted/out-of-date; every code block below is quoted verbatim from the repository.

---

## Summary Table

| Category | Count | Highlights |
| --- | --- | --- |
| **1. Broken End-to-End / Half-Wired** | 12 | WebAuthn login payload mismatch, Enclave FIDO2 lockdown deadlock, `schedule run` executing locally, Storage Task schedule dropdown blanking, 4 destructive steps bypassing confirmation, multi-line fields rendered as single-line inputs, NBD mTLS key overwrite, rootless Quadlets discarded, SNMP missing `snmpwalk`/v3/credentials UI, Security alert routes wiping `report_url`, Playbook parsing broken on Falco/Entropy/AIDE, SMB non-interactive mounts |
| **2. Stubbed, Dead, or Unshipped Subsystems** | 9 | Native Windows agent dead code, ghost agent plugins (`tripwire`/`toolbox`) & stubbed performers, LXC/Incus/Proxmox agent runtimes, ARM64 enclave launcher/Dockerfile, 11 of 12 platform API write actions + missing UI/CLI toggle, Clean-room VM stub & dead `runtime_cis` / profile-agnostic compliance script, Unified Designs (`storageforge/v2`) & Map Design mode, SFNet signed directory, Vault TPM second-lock & 1-rule notification auto-fix |
| **3. Asymmetric Features (0.6.10–0.6.11 & Core)** | 8 | Backup Jobs parity (restic/Borg/Kopia), Backup discovery/takeover/UI gaps, Cloud-init templates (`os-install`, `truenas-seed`, secrets, Puppet/Terraform), Split-brain Workloads UI & unwired placement API, IaC & Ansible export gaps, Shares UI stuck on NFS/SMB, Planner ↔ `fromdesign` data loss, Host Clone / Retire / Desktop Profiles |
| **4. Backend-Without-UI (or CLI) Gaps** | 9 | Agent lifecycle UI/CLI, Nebula CA, SSH CA user certs, Secrets Store given/rotate/policy UI, Toolbox overrides/updates/signing UI, Search API & UI dropping 7 of 12 query params, Rebuild/Packages/LUKS UI, Key Rotation `console`/agent/CA omissions, Permission/UI mismatches |
| **5. Release Trust-Chain & PostgreSQL Gaps** | 2 | Empty release signers & unsigned agent plugins/catalog/enclave images, SQLite-only backups/reset/locks & missing Postgres compose overlay |

---

## 1. Broken End-to-End / Half-Wired Flows

### 1.1 WebAuthn Passwordless Login Payload Mismatch & Enrollment Gate

The browser sends assertion fields nested under `response`, while the server passes `body` directly to `webauthn.assert_finish()`, which expects top-level keys (`KeyError('clientDataJSON')` → HTTP 403). Additionally, WebAuthn key enrollment is gated to `security.emergency` (admin-only), blocking non-admin roles from enrolling security keys.

`storageforge-indexer/storageforge_index/static/login.js:52-57`
```javascript
      const cred = await navigator.credentials.get({ publicKey: pub });
      const fr = await fetch('/api/login/webauthn/finish', {
        method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: cred.id, rawId: b64u(cred.rawId), response: { clientDataJSON: b64u(cred.response.clientDataJSON), authenticatorData: b64u(cred.response.authenticatorData), signature: b64u(cred.response.signature) }, route_code: true }),
      });
      if (!fr.ok) { say((await fr.json().catch(() => ({}))).error || fr.statusText); return; }
```

`storageforge-indexer/storageforge_index/server.py:1150-1155`
```python
        host, origin = request.host.split(':')[0].strip('[]'), request.host_url.rstrip('/')
        try:
            count = webauthn.assert_finish(body, challenge, origin, host, key['public_key'], key['sign_count'], verified=True)
        except (KeyError, ValueError, TypeError) as exc:
            core.audit(conn(), f'web:{request.remote_addr}', 'web.login.webauthn', 'denied', None, {'username': user.username, 'why': str(exc)[:100]})
            return jsonify(error=f'that did not check out: {exc}'), 403
```

`storageforge-indexer/storageforge_index/webauthn.py:133-143`
```python
def assert_finish(body: dict, challenge: str, origin: str, rp_id: str, public_key: str, sign_count: int, verified: bool = False) -> int:
    """The new counter, or ValueError. A counter that did not go up means the key was copied, for tokens that keep one."""
    client = _client_data(body['clientDataJSON'], 'webauthn.get', challenge, origin)
    auth = unb64u(body['authenticatorData'])
    flags, count = _check_auth_data(auth, rp_id)
    if verified and not flags & 0x04:        # UV: the key checked its owner's PIN or fingerprint, not only a touch
        raise ValueError('the key did not check its PIN or fingerprint: set a PIN on the key to sign in with it alone')
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64u(public_key))
    try:
        key.verify(unb64u(body['signature']), auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
```

`storageforge-indexer/storageforge_index/permissions.py:127`
```python
    (('POST', 'DELETE'), r'/api/security/webauthn(/.*)?', 'security.emergency'),    # the touch only guards what this permission allows
```

### 1.2 Key Enclave FIDO2 Lockdown Recovery Deadlock

`enclave/src/main.rs` (`lines 934-941`) and `storageforge-indexer/storageforge_index/enclave.py` (`lines 357-367`) advertise lifting enclave lockdown with either a password or a FIDO2 key. However, the enclave refuses `op: "challenge"` while in lockdown, and `challenge()` requires `self.kek()` which is wiped when entering lockdown (`enclave/src/main.rs:1521`). On the controller side, `routes_enclave.py:155-162` and `static/enclaveview.js:81` only wire password unlock.

`storageforge-indexer/enclave/src/main.rs:1488-1492`
```rust
        let Ok(Op { op }) = Op::deserialize(v) else { return bad("a request is an object with an op") };
        if self.lockdown && op != "status" && op != "unlock" {
            return no("lockdown", "the enclave is locked down after repeated bad requests: unlock it again");
        }
        match op.as_str() {
```

`storageforge-indexer/enclave/src/main.rs:1053-1056`
```rust
    /// A challenge for a FIDO2 assertion: random, good once and for CHALLENGE_SECS.
    fn challenge(&mut self) -> Answer {
        self.kek()?;
        let now = Instant::now();
```

`storageforge-indexer/storageforge_index/routes_enclave.py:154-163`
```python
    @limiter.limit(UNLOCK_LIMIT, key_func=lambda: f'enclave-unlock:{current_user.get_id()}')
    def api_enclave_unlock():
        body = json_body()
        secret, proof = str(body.get('secret') or ''), None
        record = enclave_stepup.record_of(conn(), current_user.username) if enclave.address() else None
        if record is not None and body.get('password'):          # this person's own proof, which lifting a lock-down takes once step-up is on
            proof = {'user': current_user.username, 'record': record, 'password': str(body['password'])}
        try:
            state = enclave_start.typed(db, conn(), secret, proof)
        except StepUpNeeded as exc:
```

### 1.3 `storageforge-index schedule run <id>` Executes Target Host Script Locally

The CLI `schedule run` subcommand writes the target host's generated script to a local temp file and executes it on the controller machine with `subprocess.run`, ignoring `sched['host']`, `user`, and signed SSH deploy (unlike `POST /api/scheduler/schedules/<id>/run` in `storageforge-indexer/storageforge_index/routes_scheduler.py:114-137`).

`storageforge-indexer/storageforge_index/cli.py:1979-1998`
```python
        elif cmd == 'run':
            import subprocess
            import tempfile
            import time
            sched = scheduler.get_schedule(conn, args.id)
            script, sargs = scheduler.generate_task_script(conn, sched)
            started = int(time.time())
            with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as tf:
                tf.write(script)
                tmp_path = tf.name
            try:
                os.chmod(tmp_path, 0o750)
                env = {**os.environ, **(sched['config'].get('env') or {})}
                timeout = int(sched['config'].get('timeout_sec') or 3600) or None
                proc = subprocess.run(['/bin/bash', tmp_path, *sargs], capture_output=True, text=True,
                                      timeout=timeout, env=env)
                rc = proc.returncode
                out = (proc.stdout or '') + ('\n' + proc.stderr if proc.stderr else '')
            except subprocess.TimeoutExpired:
                rc, out = 124, 'Schedule execution timed out'
```

### 1.4 Scheduler UI/Backend Mismatches (Storage Task Dropdown, Zombie `scan` Type, `user`/`env`)

- **Storage Task dropdown blanks out on edit:** `scheduler.py:444` saves the numeric task ID into `schedules.task_ref`, while `static/scheduler.js:301-302` populates `<option>` values using `x.slug` (which `tasks.py:311` always returns).
- **Zombie `task_type = 'scan'`:** Still listed in `scheduler.py:41`, `static/scheduler.js:287,327,331`, and `cli.py:2790,2798`, yet unconditionally rejected on save in `scheduler.py:415-416`.
- **`user`/`env` shown for all task types:** `static/scheduler.js:357-359` renders `user` and `env` for every task type, but `scheduler.py:423-424,432-433` rejects them whenever `task_type != 'command'`.
- **Move schedules with `backup` steps:** `scheduler.py:401` validates against `s['dst']['host']`, and `scheduler.py:711` calls `moves.script()`, which skips every `backup` step (`moves.py:1502`).
- **Reporting & dead routes:** `POST /api/scheduler/schedules/<id>/run` (`routes_scheduler.py:114-139`) and `GET /api/scheduler/schedules/<id>/cron` (`routes_scheduler.py:188-197`) have zero callers in `static/scheduler.js`; `schedscript.py:101` requires `curl` without the `python3` fallback in `jobscript.py:421-428`.

`storageforge-indexer/storageforge_index/static/scheduler.js:298-305`
```javascript
    if (t === 'task' && SCH.tasks.length) {
      const s = el('select', {});
      s.append(new Option('— Select a Storage Task —', ''));
      for (const x of SCH.tasks) s.append(new Option(`${x.name} (${x.host || 'any host'})`, x.slug || String(x.id)));
      s.value = cur.task_ref || '';
      getRefValue = () => s.value.trim();
      refBox.append(el('label', { class: 'field col' }, text('span', 'Storage Task'), s));
    } else if (t === 'change' && SCH.changes.length) {
```

`storageforge-indexer/storageforge_index/scheduler.py:415-416`
```python
    if s['task_type'] == 'scan':
        raise ValueError('StorageForge scans hosts from the server: set the host\'s own scan interval instead')
```

`storageforge-indexer/storageforge_index/scheduler.py:441-445`
```python
def _ref_to_id(conn: Conn, s: dict) -> str:
    """What a schedule runs, by id: a name typed here would break, or point elsewhere, when plans are renamed."""
    if s['task_type'] == 'task':
        return str(_resolve_task(conn, s['task_ref'])['id'])
    if s['task_type'] == 'change':
```

### 1.5 Four Destructive Change-Plan Steps Silently Bypass Server-Side Confirmation

When a destructive step omits both a `confirm` field and `confirm_of` (and has none of `partition`/`device`/`disk`/`devices`), `dev` evaluates to `None` and `params.get('confirm') != dev` evaluates to `None != None` (`False`), bypassing confirmation. Affected `destructive: True` steps:

- `os-remove` (`storageforge-indexer/storageforge_index/steps_osinstall.py:589-591`)
- `vm-revert` (`storageforge-indexer/storageforge_index/steps_kvm.py:723-726`)
- `workload-remove` (`storageforge-indexer/storageforge_index/steps_infra.py:1434-1437`)
- `zfs-rollback` (`storageforge-indexer/storageforge_index/steps_infra.py:1451-1452`)

`storageforge-indexer/storageforge_index/changes.py:374-381`
```python
        if spec.get('destructive'):
            if params.get('devices'):
                params['devices'] = ' '.join(params['devices'].split())
                params['confirm'] = ' '.join(params.get('confirm', '').split())
            dev = params.get('partition') or params.get('device') or params.get('disk') or params.get('devices') or params.get(spec.get('confirm_of', ''))   # confirm_of: md-grow with no devices, secure-delete path
            if params.get('confirm') != dev:
                raise ValueError(f'task {i} ({spec["label"]}): type {dev} again in the confirm field')
        tasks.append({'id': str(t.get('id') or f't{i}'), 'type': kind, 'host': host, 'params': params,
```

### 1.6 Multi-Line Plan Step Fields Render as Single-Line Inputs & Broken `stack` Title

`stepFields()` has no `<textarea>` branch for `kind === 'lines'` (used by `stack` `compose` at `steps_workloads.py:864`, `apparmor-local` `rules` at `steps_infra.py:1386`, and `trivy-scan` `images` at `steps_toolbox_b.py:243`). Its monospace class list also omits ~28 newer field kinds. In `changes.js:91`, `stack` reads `p.folder || p.path` instead of `p.dir` (`steps_workloads.py:865`), and ~60+ step types have no `taskTitle()` entry (`changes.js:46-102`).

`storageforge-indexer/storageforge_index/static/stepfields.js:33-41`
```javascript
    } else if (f.kind === 'choice') {
      input = el('select', {}, ...f.options.map((o) => new Option(o || '(none)', o))); input.value = v || f.options[0];
    } else {
      const defPh = f.kind === 'confirm' ? (preset[spec.confirm_of || 'device'] || preset.device || preset.disk || preset.partition || preset.path || 'e.g. /dev/sdc') : '';
      input = el('input', { type: 'text', class: ['path', 'device', 'devices', 'dataset', 'zfs-snapshot', 'name', 'size', 'host', 'spec', 'options', 'confirm', 'vmname', 'url', 'sha', 'sizes', 'pubkey', 'names'].includes(f.kind) ? 'mono' : '',
                            placeholder: f.placeholder || defPh, autocomplete: 'off', spellcheck: 'false' });
      input.value = v;
    }
    controls[f.name] = input;
```

`storageforge-indexer/storageforge_index/static/changes.js:90-92`
```javascript
    'secret-file': () => `Write secret ${p.secret} to ${p.path}`,
    stack: () => `Deploy compose stack ${p.name} at ${p.folder || p.path || ''}`,
    lxc: () => `Configure LXC container ${p.name}`,
```

### 1.7 NBD Client mTLS Overwrites Its Own `tls_key` Path

`client_nbd()` declares `local ... key ... key` twice, reads `tls_key` into `key` on line 176, immediately overwrites `key` with the escaped unit name on line 177, and passes `-K "$key"` to `nbd-client` on line 190.

`storageforge-indexer/storageforge_index/share_nbd.py:174-178`
```python
client_nbd() {
  local i=$1 t=${C_TARGET[$1]} p=${C_PARAM[$1]} name fmt unit key dev helper body ca cert key opts args=() auto=${C_AUTO[$1]} changed=0 f
  name=$(par name "$p"); fmt=$(par format "$p"); ca=$(par tls_ca "$p"); cert=$(par tls_cert "$p"); key=$(par tls_key "$p")
  unit=$(share_unit "$t").service; key=${unit%.service}; key=${key//\\/_}; helper=$NBD_CDIR/$key.sh   # systemd-escape makes backslashes: not in a file name a unit runs
  section "mount ${C_SOURCE[$i]} at $t (NBD)"
```

`storageforge-indexer/storageforge_index/share_nbd.py:188-191`
```python
  if [[ -n $cert || -n $ca ]]; then args+=(-x); fi
  [[ -n $ca ]] && args+=(-C "$ca")
  [[ -n $cert ]] && args+=(-F "$cert" -K "$key")
  opts=${C_OPTS[$i]:-defaults}
```

### 1.8 Rootless Podman Quadlets Silently Discarded & Non-Container Quadlets Dropped

In `wlread.py`, `sec wl_units` is emitted at line 45 *before* lingering users' `~/.config/containers/systemd` files are echoed at lines 50–52, so `units_of()` (`wlread.py:138-147`) discards them. Meanwhile `with_quadlets()` (`wlread.py:194-211`) drops all `.pod`, `.volume`, `.network`, `.kube`, `.image`, and `.build` Quadlets collected by `BODY`.

`storageforge-indexer/storageforge_index/wlread.py:44-53`
```python
# the units that say something else runs workloads here: a container under a unit of its own, a panel, a config management agent. Names only
sec wl_units
has systemctl && try systemctl list-units --type=service --type=timer --all --no-legend --plain | awk '{print $1}' \
  | grep -aE '^(container-.+|pod-.+|docker-compose@.+|podman-compose@.+|komodo-periphery|periphery|portainer.*|dockhand.*|dockge.*|coolify.*|puppet|pxp-agent|chef-client|salt-minion|ansible-pull.*|cfengine3|pvedaemon|pve-cluster)\.(service|timer)$' | head -n 200
[ -d /etc/pve ] && echo "marker:pve"
[ -e /etc/puppetlabs/puppet/puppet.conf ] && echo "marker:puppet"
if [ -d /var/lib/systemd/linger ]; then
  for u in /var/lib/systemd/linger/*; do u=${u##*/}; h=$(getent passwd "$u" 2>/dev/null | cut -d: -f6); [ -n "$h" ] && qfiles "$u" "$h/.config/containers/systemd"; done
fi
"""
```

`storageforge-indexer/storageforge_index/wlread.py:194-200`
```python
def with_quadlets(workloads: list[dict], host: str, units: list[dict]) -> None:
    """Ties each Podman container to the Quadlet unit that runs it (Podman labels it PODMAN_SYSTEMD_UNIT), and lists a Quadlet container
    with no container running as a workload of its own, in state 'defined'."""
    for q in units:
        if q['kind'] != 'container':
            continue
        found = False
```

### 1.9 SNMP Network Devices Unusable in Docker, SNMPv3 Unreachable, Device Credentials Have No UI/CLI

- `Dockerfile` never installs `snmpwalk` (`net-snmp`), so `snmp.collect()` fails in the container image.
- `snmp.collect()` looks for `auth_pass`, `auth_proto`, `priv_pass`, `priv_proto` for SNMPv3, whereas `Vault.store_credential()` (`routes_network.py:114`) only stores `username`, `password`, and `enable`.
- `manage.js:145` renders a free-text `Stored credential` input when adding a network device, yet `/api/devices/credentials` (`routes_network.py:95-127`) has zero callers in `static/` and zero subcommands in `cli.py`.

`storageforge-indexer/storageforge_index/snmp.py:178-191`
```python
        return parse({k: runner(oid) for k, oid in COMMANDS.items()})
    exe = shutil.which('snmpwalk')
    if not exe:
        raise ValueError('snmpwalk is not installed on this server')
    s = secret or {}
    community = str(s.get('community') or s.get('password') or 'public')
    target = f'{host}:{int(port)}' if port and int(port) != 161 else host
    base = [exe, '-v2c', '-c', community, '-On', '-t', '3', '-r', '1', target]
    if s.get('username') and s.get('auth_pass'):
        base = [exe, '-v3', '-u', str(s['username']), '-l', 'authPriv' if s.get('priv_pass') else 'authNoPriv',
                '-a', str(s.get('auth_proto') or 'SHA'), '-A', str(s['auth_pass']),
                *(['-x', str(s.get('priv_proto') or 'AES'), '-X', str(s['priv_pass'])] if s.get('priv_pass') else []),
                '-On', '-t', '3', '-r', '1', target]
    sections = {}
```

`storageforge-indexer/storageforge_index/static/manage.js:144-147`
```javascript
  const user = el('input', { placeholder: 'from the key binding', 'aria-label': 'Read as' });
  const cred = el('input', { placeholder: 'none: use a key', 'aria-label': 'Stored credential' });
  const wan = el('input', { placeholder: 'worked out from its default route', 'aria-label': 'WAN interfaces' });
  const legacy = el('input', { type: 'checkbox', 'aria-label': 'Old SSH ciphers' });
```

### 1.10 Saving Security Alert Routes Wipes `report_url`; Native SMS Has Zero UI; PagerDuty Untestable

`secRoutesCard` posts `PUT /api/deploy/settings` with only `{ alerts: { pagerduty, routes } }`. `server.py:2808` passes that directly to `alerts.save_settings()`, which overwrites `report_url` with `""`. Native `sms` (`alerts.py:107-121,303-312`) has zero UI in `deployview.js:1149-1178` or `securitymore.js:212`, and PagerDuty skips `level == 'ok'` (`alerts.py:271`), making `/api/deploy/settings/test` (`server.py:2818`) a no-op for PagerDuty.

`storageforge-indexer/storageforge_index/static/securitymore.js:213-217`
```javascript
  return secCard('Where alerts go', text('p', 'By severity and host. Level is crit, warn or any, and channels are ntfy, gotify, webhook and pagerduty. With no route matching, an alert goes to every channel: one too many is better than one nobody gets. SMS goes through a webhook to your provider.', 'muted small'),
    secField('Routes, one a line', routes), secField('PagerDuty routing key', key),
    button('Save', async () => { try { await api('/api/deploy/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ alerts: { pagerduty: { routing_key: key.value.trim() }, routes: secLines(routes).map((l) => { const [level, host, channels] = l.split(/\s+/); return { level, host, channels: (channels || '').split(',') }; }) } }) }); out.replaceChildren(text('p', 'Saved.', 'st-ok')); } catch (err) { out.replaceChildren(text('p', err.body?.error || err.message, 'st-failed')); } }, 'btn sm'));
}

```

`storageforge-indexer/storageforge_index/alerts.py:85-89`
```python

def save_settings(conn: Conn, body: dict, actor: str) -> dict:
    url = str(body.get('report_url') or '').strip().rstrip('/')
    if url and not REPORT_URL_RE.fullmatch(url):
        raise ValueError('the report URL must be http(s)://host:port (optionally /path), as the hosts reach StorageForge')
```

`storageforge-indexer/storageforge_index/alerts.py:136-141`
```python
        cur['routes'] = routes
    cur['notify_resolved'] = bool(new.get('notify_resolved', cur.get('notify_resolved', True)))
    with conn.tx():
        set_setting(conn, 'report_url', url, actor)
        set_setting(conn, 'alerts', cur, actor)
    return settings(conn)
```

`storageforge-indexer/storageforge_index/alerts.py:270-275`
```python
        n, g, w, pd, sm = (x if name in chosen else {} for x, name in ((n, 'ntfy'), (g, 'gotify'), (w, 'webhook'), (pd, 'pagerduty'), (sm, 'sms')))
    if pd.get('routing_key') and level != 'ok':
        try:
            _post(PAGERDUTY_URL, json.dumps({'routing_key': pd['routing_key'], 'event_action': 'trigger', 'dedup_key': str((extra or {}).get('key') or title)[:255],
                                             'payload': {'summary': title[:1024], 'source': 'storageforge', 'severity': 'critical' if level == 'crit' else 'warning', 'custom_details': {'message': message[:2000]}}}).encode(),
                  {'Content-Type': 'application/json'})
```

### 1.11 Security Playbooks Break on Falco, Entropy & AIDE Events and Discard Action Ordering

`event_fields()` explicitly returns `{}` when `detail` starts with `{` and only parses `k=v;k=v` fields. Because `ingest_falco()` (`secplus.py:950`) stores JSON objects, `sample_entropy()` (`security.py:1390`) stores a JSON list, and `aide_changed` (`secplus.py:240-241`) stores semicolon-joined paths, playbook `path` conditions and `path`/`pid`/`client` actions never match on those triggers. In addition, `save_playbook()` overwrites user-defined action ordering from `static/securitymore.js:176-204` using the fixed `ACTIONS` tuple order.

`storageforge-indexer/storageforge_index/secplus.py:1375-1380`
```python
    trigger = str(body.get('trigger') or '')
    if trigger not in TRIGGERS:
        raise ValueError('trigger is one of ' + ', '.join(TRIGGERS))
    actions = [a for a in ACTIONS if a in (body.get('actions') or [])]
    if not actions:
        raise ValueError('a playbook has to do something')
```

`storageforge-indexer/storageforge_index/secplus.py:1400-1410`
```python
def event_fields(detail: str) -> dict:
    """The k=v;k=v fields of an event's detail. Playbooks act on them (ban a client, kill a pid), so a value the host observed
    (a file name, a process name) must not be able to add a field: a JSON detail (Falco) has none, the first of a key stands,
    and a client or pid that is not an address or a number is dropped."""
    out: dict = {}
    if (detail or '').lstrip().startswith('{'):
        return out
    for part in (detail or '').split(';'):
        k, _, v = part.partition('=')
        if k in ('path_b64', 'client', 'pid', 'event', 'comm', 'sig', 'severity', 'dest', 'signature_id') and k not in out:
            out[k] = v
```

### 1.12 SMB Client Mounts Fail on Non-Interactive Signed Web Deploys

Unlike authenticated share drivers that receive vault secrets over `--secrets-stdin` (`SFTP`, `S3`, `WEBDAV`, `RCLONE`, `ISCSI`), SMB `client_mount()` requires either a pre-existing `/etc/samba/credentials/...` file or an interactive TTY (`[[ -t 0 ]]`), so non-interactive signed web deploys cannot mount new SMB shares. `client_cleanup()` (`shares.py:1181-1204`) also never removes `/etc/samba/credentials/...` files. In addition, `server_nfs()` (`shares.py:1029`) and `server_smb()` (`shares.py:1081`) pass the global `${E_CLIENTS[@]}` array across all protocols to `open_fw`.

`storageforge-indexer/storageforge_index/shares.py:1146-1153`
```python
    local cred=/etc/samba/credentials/$SERVER-${C_NAME[$i]} who=${SUDO_USER:-root}
    if [[ -s $cred ]]; then ok "credentials $cred"
    elif ((APPLY)) && [[ -t 0 ]]; then
      local u p; read -r -p "  Samba user for ${C_SOURCE[$i]}: " u; read -r -s -p "  password: " p; echo
      mkdir -p /etc/samba/credentials; chmod 700 /etc/samba/credentials
      ( umask 077; printf 'username=%s\npassword=%s\n' "$u" "$p" >"$cred" ); unset p; doing "wrote $cred (0600)"
    else missing "credentials $cred (--apply asks for them; or write username=/password= lines, chmod 600)"; return 0; fi
    line="${C_SOURCE[$i]// /\\040} ${t// /\\040} cifs credentials=$cred,uid=$(id -u "$who"),gid=$(id -g "$who"),iocharset=utf8,_netdev,nofail$auto$extra 0 0"
```

---

## 2. Stubbed, Dead, or Unshipped Subsystems

### 2.1 Native Windows Agent (`agent/src/windows.rs` & `agentmonitor.py`)

- `storageforge-indexer/agent/src/windows.rs` (`lines 1-338`) has zero production callers, cannot compile on Windows (`agent.rs`/`agentctl.rs`/`runner.rs`/`caps.rs`/`console.rs` depend unconditionally on Unix/Linux APIs), advertises `console-open`/`console-close` (`windows.rs:72-74`), and emits `ForceCommand ... --stdio` which `agentctl.rs` explicitly rejects.
- `agentmonitor.py` hard-blocks Windows at `lines 40, 108-109, 144-145, 197-198`. Its unreachable helper writes `cert-authority,namespaces=...` to `controller_signers` (`agentmonitor.py:84`, rejected by `agent/src/sig.rs:70,317`) and falls back to the Linux ELF `agentctl` binary (`agentmonitor.py:123-135`). `static/agentview.js:70,79` retains dead `setup.platform === 'windows'` branches.

`storageforge-indexer/agent/src/windows.rs:118-123`
```rust
pub fn openssh_match_block(agentctl_exe: &str) -> Result<String, String> {
    validate_windows_local_path(agentctl_exe)?;
    Ok(format!(
        "Match User {AGENTCTL_USER}\n    ForceCommand \"{agentctl_exe}\" --stdio\n    AllowTcpForwarding no\n    AllowAgentForwarding no\n    PermitTTY no\n    X11Forwarding no\n"
    ))
}
```

`storageforge-indexer/agent/src/bin/agentctl.rs:685-688`
```rust
    unsafe { libc::umask(0o022) };
    if std::env::args().count() > 1 {
        return refuse("usage", "storageforge-agentctl takes no arguments: a signed request on stdin");
    }
```

`storageforge-indexer/storageforge_index/agentmonitor.py:40`
```python
NO_WINDOWS = 'a native Windows agent is not shipped yet: a Windows host cannot be set up for monitoring only'
```

### 2.2 Ghost Agent Plugins (`tripwire`, `toolbox`), Stubbed Performers & Unconsumed Plugins

- `agentplugins.py:84-88` registers takers for `('tripwire', 'shadow_copy')` and `('toolbox', 'status')`, neither of which exists in `agent/src/bin/` or `agent/Cargo.toml`. `take_tripwire()` passes `_no_address_drop`, which unconditionally raises `RuntimeError`.
- `agentaction.freeze_share()` (`storageforge-indexer/storageforge_index/agentaction.py:246-254`) defaults `perform` to `lambda _target: None` and has zero production callers.
- `plugin-network` (`shares`, `traffic`) has zero controller consumers; `plugin-health` is only read for `ssh` port status (`agentwatch.py:112-139`), ignoring CPU/load/memory/uptime/systemd units.
- `agentconsole.sweep()` and `agentconsole.recent()` (`agentconsole.py:79-90`) are never wired into `server.py` or `console.py`.
- `plugin-disks` NVMe SMART (`agent/src/bin/plugin-disks.rs:12-14,155-162`, `agent/plugins.sh:21`) invokes `NVME_IOCTL_ADMIN_CMD` without declaring `CAP_SYS_ADMIN`; `agent/src/outside.rs:33` allowlists `resume.json` which nothing writes; `agentctl.rs:310-315` hard-requires both `systemd` and `nftables` for tunnel egress firewalling.

`storageforge-indexer/storageforge_index/agentplugins.py:26-29`
```python
def _no_address_drop(target: str):
    """No part of the controller can drop a client address yet, so an agreed drop is recorded as failed rather than done:
    the audit row must not claim an action was carried out when nothing happened."""
    raise RuntimeError(f'no address-drop performer is configured, {target} was not dropped')
```

`storageforge-indexer/storageforge_index/agentplugins.py:84-88`
```python
def _takers() -> dict:
    return {('disks', 'smart'): agentdisks.take_smart, ('disks', 'errors'): agentdisks.take_errors,
            ('files', 'changes'): agentfiles.take_changes, ('files', 'reads'): agentfiles.take_reads, ('files', 'watching'): agentfiles.take_watching,
            ('scan', 'inventory'): agentscan.take_inventory, ('sentinel', 'events'): _sentinel_events,
            ('tripwire', 'shadow_copy'): take_tripwire, ('toolbox', 'status'): take_toolbox_status}
```

### 2.3 LXC, Incus & Proxmox (`pct`) Agent Runtimes

Explicitly documented as untested (`agent/src/runtime.rs:20-21`), these runtimes refuse controller tunnels, host supplementary groups (blocking `plugin-logs`, `plugin-disks`, `plugin-sentinel`), and secret-path masking on Incus/Pct (blocking `plugin-scan`). `agent/src/bin/agentctl.rs:616` also skips comparing the running container against the manifest under Incus/Pct, and `agentctl.rs:587` skips `compare_process` under rootless Podman.

`storageforge-indexer/agent/src/runtime.rs:254-277`
```rust
    if spec.tunnel.is_some() && !host_net(n) && matches!(kind, Kind::Lxc | Kind::Incus | Kind::Pct) {
        return no(format!("the tunnel to the controller is not built for {} yet: its container would need a network of its own, with the host's firewall rule on it", kind.name()));
    }
    match kind {
        Kind::Docker | Kind::Podman => None,
        Kind::PodmanRootless if n.rootful() => no("Podman without root cannot give a capability or a device".into()),
        Kind::PodmanRootless => None,
        Kind::Lxc | Kind::Incus | Kind::Pct => {
            if n.rootful() {
                return no("an unprivileged LXC container cannot be given a capability or a device of the host".into());
            }
            if !n.groups.is_empty() {
                return no(format!("reading as the host's group {} is not built for LXC yet", n.groups.join(", ")));
            }
            if kind == Kind::Lxc && (spec.subuid.is_none() || spec.subgid.is_none()) {
                return no("root has no range of 65536 ids in /etc/subuid and /etc/subgid, which an unprivileged container is mapped into".into());
            }
            if kind != Kind::Lxc && !n.namespaces.is_empty() {
                return no(format!("{} cannot share the host's {} with a container", kind.name(), n.namespaces.join(" and ")));
            }
            if kind != Kind::Lxc && (!spec.mask_dirs.is_empty() || !spec.mask_files.is_empty()) {
                let first = spec.mask_dirs.first().or(spec.mask_files.first()).cloned().unwrap_or_default();
                return no(format!("{} cannot hide {first} inside a mount, so a mount that would show it is not made", kind.name()));
            }
```

### 2.4 ARM64 Key Enclave Image Built, Launcher & Dockerfile Hardcoded to `x86_64`

`storageforge-indexer/enclave/image/inside.sh:17-20,67-73` builds an ARM64 `Image` + `initramfs.cpio.gz`, but `enclave_vm.py` (`lines 45, 48, 187-200`) and `Dockerfile` (`lines 179-183, 282`) hardcode `bzImage`, `vmlinux`, `qemu-system-x86_64`, and `firecracker-...-x86_64.tgz`. Also note `enclave/src/main.rs:1172-1176` supports generating `ed25519`/`ecdsa` (not `rsa`), while `vault.py:637-655` and `static/admin.html:43-46` only expose `ed25519`/`rsa`—generating RSA keys in Python RAM before importing them.

`storageforge-indexer/storageforge_index/enclave_vm.py:44-49`
```python
PORT = 7000
FILES = ('bzImage', 'initramfs.cpio.gz', 'vmlinux')          # QEMU boots the first, Firecracker the last; one digest covers what either would run
MEMORY_MIB = 256                  # the kernel, the program, and Argon2id's 64 MiB at unlock
BOOT_SECONDS = 20
QEMU = 'qemu-system-x86_64'
FIRECRACKER = 'firecracker'
```

### 2.5 Platform API Write Actions: 11 of 12 Unimplemented + Zero UI/CLI Toggle

Across the 9 platform integrations (`apiguide.py`, `api*.py`), 12 write actions are declared (`pve`: `snapshot`, `rollback`, `backup`, `power`; `pbs`: `restore-test`, `backup`; `truenas`: `snapshot`; `xo`: `snapshot`, `power`, `create-vm`; `dockhand`/`portainer`/`komodo`: `redeploy`). Only `xo`'s `create-vm` (`steps_xo.py:194`) ever calls `apiconn.Client.act()`. Even for `xo-vm`, `static/apiconnview.js` has no UI control and `cli.py` has no subcommand to call `PUT /api/keys/platforms/<id>/actions` (`routes_apiconn.py:97-109`), contradicting `steps_xo.py:68`.

`storageforge-indexer/storageforge_index/steps_xo.py:67-70`
```python
def readonly_text(name: str) -> str:
    return (f'This connection only reads. To make VMs here, allow "create VMs" on Connections > {name}, and give the StorageForge role '
            'vm:create narrowed to a pool (the guide shows the commands)')

```

### 2.6 Clean-Room VM Stub, Dead `runtime_cis` Check, Profile-Agnostic Compliance Script & btrfs Retention

- **Clean-room VM boot** (`secscripts.py:1128-1133`) only checks `virsh dominfo` and prints `"verified"`, never booting or attaching `$MNT`. Container clean-room `--remove` (`secscripts.py:1095-1099`) unmounts `$MNT` without removing the `sf-cleanroom-*` container. `static/securityview.js:209-214` exposes neither `boot_kind` nor `boot_target`.
- **`runtime_cis`** (`security.py:1571-1575`) inspects `m.get('runtime_cis')`, which `secscripts.py:150-228` and `security.py:315-395` never collect.
- **`compliance_script()`** (`secscripts.py:1231-1244`) emits the exact same hardcoded baseline script regardless of selected standard/preset/custom profile; `static/securitymore.js:313` binds the download link before `show()` updates the select value.
- **Retention policies** advertise btrfs paths (`secplus.py:394`, `static/securitymore.js:22`), but `secscripts.py:181` only runs `zfs list` and `secplus.py:419-420` splits on `@`.
- **Scan filters** (`SCAN_FILTERS`) are only applied to YARA (`secplus.py:1254-1276`), not ClamAV `diff_scan` (`security.py:1400`) or entropy sampling (`security.py:1372`).
- **Drift auto-reconverge**: `secplus.py:304` mentions `"Re-converge staged a plan if you asked for one"`, though no auto-reconverge trigger exists; `reconverge_tasks()` (`secplus.py:357-374`) only automates 4 of 15 checks.

`storageforge-indexer/storageforge_index/secscripts.py:1094-1099`
```python
section "Clean room at $MNT"
if ((REMOVE)); then
  if mountpoint -q -- "$MNT"; then umount -- "$MNT"; doing "unmounted"; fi
  rmdir -- "$MNT" 2>/dev/null || :
  ok "no clean room here"; finished; exit 0
fi
```

`storageforge-indexer/storageforge_index/secscripts.py:1127-1134`
```python
    echo "CLEANROOM_WORKLOAD container $BOOT_TARGET"
  elif [[ $BOOT_KIND == vm ]]; then
    command -v virsh >/dev/null || { conflict "virsh is not installed"; exit 1; }
    virsh dominfo -- "$BOOT_TARGET" >/dev/null 2>&1 || { conflict "VM $BOOT_TARGET not found"; exit 1; }
    ok "verified clean-room VM target $BOOT_TARGET against read-only snapshot mount $MNT"
    echo "CLEANROOM_WORKLOAD vm $BOOT_TARGET"
  fi
fi
```

`storageforge-indexer/storageforge_index/security.py:1570-1576`
```python
                    bad.append(f'{cname} mounts {dst} writable')
        rc = m.get('runtime_cis') or {}
        if rc.get('docker_tcp_unauth'):
            bad.append('unauthenticated Docker TCP socket')
        if rc.get('libvirt_tcp_unauth'):
            bad.append('unauthenticated libvirt TCP listener')
        return ('fail', '; '.join(bad[:5])) if bad else ('pass', 'no privileged containers or exposed runtime sockets')
```

`storageforge-indexer/storageforge_index/secplus.py:418-423`
```python
    for s in snaps:
        ds, _, name = s.partition('@')
        if name:
            newest[ds] = s
    out = []
    for p in list_policies(conn):
```

### 2.7 Unified Designs (`storageforge/v2` `HostDesign`) & Map Design Mode

- `mapdesign.migration_preview()` synthesizes `storageforge/v2` on the fly with `connections=[]`, `toolbox=[]`, and `log_rules=[]` hardcoded empty; `design_versions.py:26` only versions `storageforge/v1`. In the UI (`static/planner.js:1236-1281`), unified designs are hidden inside the Versions modal as raw JSON `<pre>` blocks + three `JSON.parse` `<textarea>`s.
- Map Design mode (`mapdesign.py:42-74`, `static/mapview.js:798-823`) only supports 5 step types (`net-bridge`, `net-vlan`, `fw-rule`, `container`, `vm`), edits via raw JSON textarea, omits `different` items in `missing_tasks()` (`mapdesign.py:164-175`), skips Podman/networks/firewall in Terraform (`mapdesign.py:194-226`), and drops bridge ports/IPs/up-state in Puppet (`mapdesign.py:237-260`).

`storageforge-indexer/storageforge_index/mapdesign.py:270-280`
```python
    versions = []
    for storage, design_id, name, owner, updated, notes, raw in rows:
        member = loads(raw, {})
        sections = {key: member.get(key, []) for key in ('networks', 'workloads', 'firewall')}
        sections.update(storage=loads(storage), connections=[], toolbox=[], log_rules=[])
        document = {'apiVersion': 'storageforge/v2', 'kind': 'HostDesign',
                    'metadata': {'host': host, 'planned': member.get('planned', False)}, 'sections': sections}
        source = None if design_id is None else {'design_id': design_id, 'name': name, 'owner': owner,
                                                 'updated_at': updated, 'notes': notes, 'revision': member_revision(member)}
        versions.append({'document': document, 'source': source})
    return {'current': versions[0], 'versions': versions[1:]}
```

### 2.8 SFNet Signed Directory Has Zero Consumers

`GET/POST /api/sfnet/directory` (`routes_infra.py:522-545`) and `sfnetwork.sign_directory()` / `cached_directory()` (`sfnetwork.py:485-505`) sign and cache a peer directory, but nothing in the UI, CLI, host scripts, or Rust agent ever fetches, pushes, or verifies it.

### 2.9 Vault Second-Lock TPM Sealing & 1-Rule Notifications Auto-Fix

- `storageforge-indexer/storageforge_index/lock2.py:19-20,129-133` leaves TPM sealing unbuilt (file-only, CLI-only via `cli.py:1390-1461`).
- `notifications.fix_for()` only produces a prepared fix for a single built-in rule (`unit-failed`). `static/notifyview.js:8` omits labels for `fix-prepared`/`undo-prepared`, `notifyview.js:110-115` omits `kind`/`event` history filters, and `notifyview.js:35` omits snooze `note`.

`storageforge-indexer/storageforge_index/notifications.py:169-186`
```python
def fix_for(conn: Conn, x: dict) -> dict | None:
    """The fix this notification carries: {label, undo, tasks}, or None. Worked out from the index and the alert, never from a client."""
    from . import steps_services
    if x['kind'] != 'log-rule' or not x.get('host'):
        return None
    parts = x['key'].split(':', 2)
    if len(parts) != 3 or not parts[1].isdigit():
        return None
    rule = conn.all('SELECT builtin FROM log_rules WHERE rule_id = :r', {'r': int(parts[1])})
    if not rule or rule[0][0] != 'unit-failed':
        return None
    sample = conn.scalar('SELECT sample FROM log_rule_hits WHERE rule_id = :r AND host = :h ORDER BY bucket DESC LIMIT 1', {'r': int(parts[1]), 'h': x['host']}) or ''
    m = _UNIT_IN_LINE.search(sample)
    if not m or re.fullmatch(steps_services.OWN_WAY_IN, m[1]):
        return None                 # no unit named, or one that is done by hand on the host: nothing is offered
    unit = m[1]
    return {'label': f'Restart {unit} on {x["host"]}', 'undo': f'Stop {unit} again, as it was found',
            'tasks': [{'type': 'unit-state', 'host': x['host'], 'params': {'unit': unit, 'state': 'restarted'}}]}
```

---

## 3. Asymmetric / Incomplete Features (0.6.10–0.6.11 & Core)

### 3.1 Backup Jobs (`0.6.11` — restic vs Borg vs Kopia)

- **Kopia asymmetries:**
  - `bwlimit` / `bwlimit_night` are accepted in `moves.py:297,332-336` and `static/moves.js:370-372`, exported as `BK_BW` in `jobscript.py:1177`, and ignored by Kopia (`backuptools.py:563-564,1147-1158`).
  - `prune='with-retention'` is accepted (`backuptools.py:326,387-388`, `moves.js:312`), but `jobscript.py:1195-1208` skips `bk forget` for Kopia, enforces a 7-day gate on `bk prune`, and swallows prune failures (`rc=0`).
  - Kopia always reports `bytes: 0` (`backuptools.py:733,754,1178-1182`), pins strictly to one exact Toolbox version (`backuptools.py:101-105,162-166`), and only supports local folders in standalone `restore-test` (`steps_restoretest.py:94,242-243`).
- **Borg asymmetries:**
  - Any `check_data > 0` (1–99%) is silently promoted to `--verify-data` (100% full read) in `backuptools.py:373-374,803`, while `jobscript.py:1249` still logs `"with ${CHECK_DATA}% of its data read"`.
  - `parse_snapshots` hardcodes `'size': None, 'paths': []` (`backuptools.py:670`).
- **Discovery, adoption, takeover & UI gaps:**
  - `autorestic` is recognized in cron/systemd (`backfind.py:193,239,291`), but has no config parser, snapshot browser, retention editor, or takeover support.
  - `resticprofile` `inherit` is parsed (`backfind.py:428`) but never resolved, breaking snapshot browsing, retention editing, and takeover—and triggering a hardcoded Kopia error message in `backadopt.py:127-129,355`.
  - `backtakeover.py:197` only carries over `excludes` for Borg and drops `compression`, `one_fs`, and `check` for all tools; `static/deployview.js:850-870` omits `repository` and `credentials` inputs.
  - `POST /api/deploy/jobs/<jid>/restore-test` (`server.py:2737-2746`, `steps_restoretest.py:302`) has **zero Web UI callers** (and `steps_restoretest.py:208-216` refuses `key_mode='run'` and imported jobs).
  - `"Look on HOST as root"` (`static/deployview.js:1084`) only calls `/api/deploy/snapjobs/probe`, never `/api/deploy/backupjobs/probe`.
  - `jobAction()` (`deployview.js:498-516`) ignores `r.group` for `key_mode='run'` backup runs; `jobRow()` (`deployview.js:605-607,693-697`) leaves invalid buttons clickable on non-openable or `taken_over` imports.
  - Cross-host move cutover works in `moves.py:1350-1367` but is refused in `jobscript.py:1021-1033`, while `deployview.js:533` still shows the button; `moves.js:71` allows downloading a script for backup-only move plans even though `moves.py:1502` skips every `backup` step.

`storageforge-indexer/storageforge_index/jobscript.py:1194-1209`
```python
  if ((APPEND_ONLY)); then msg+=" (append-only: retention runs on the repository host)"; return 0; fi
  if [[ $TOOL != kopia ]]; then       # Kopia applies its retention after each snapshot by itself
    bk_keep || return 0
    out=$(bk forget 2>&1) || rc=$?
    if ((rc)); then msg+="; retention failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')"; return "$rc"; fi
    n=$(bk_removed <<<"$out" | grep -c . || true)
    msg+=", ${n:-0} snapshot(s) deleted by retention"
    [[ $PRUNE == weekly ]] || return 0  # forget --prune, or prune and compact, gave the space back already
  fi
  [[ -n $(find "$BK_STATE/pruned" -mmin -10080 2>/dev/null) ]] && return 0
  out=$(bk prune 2>&1) || rc=$?
  if ((rc == 0)); then mkdir -p -- "$BK_STATE" && touch -- "$BK_STATE/pruned"; msg+=", space given back"
  elif [[ $TOOL == kopia ]]; then msg+=" (Kopia's full maintenance is left to the repository's owner)"; rc=0
  else msg+="; giving space back failed (exit $rc): $(tail -n 3 <<<"$out" | tr '\n' ' ')"; fi
  return "$rc"
}
```

`storageforge-indexer/storageforge_index/backuptools.py:372-376`
```python
        return ['--read-data'] if percent >= 100 else [f'--read-data-subset={percent}%'] if percent else []
    if tool == 'borg':
        return ['--verify-data'] if percent else []      # Borg reads all of it or none
    return [f'--verify-files-percent={percent}'] if percent else []

```

`storageforge-indexer/storageforge_index/backadopt.py:126-130`
```python
                                             'it can be run, paused and resumed, but its snapshots are not listed here. Take it over to have them'})
    elif not _opens(found):
        out.append({'level': 'note', 'text': 'Kopia keeps no password beside this connection file, so StorageForge cannot open the repository: '
                                             'its snapshots are not listed here'})
    hidden = _hidden(found)
```

### 3.2 Cloud-Init Templates (`0.6.10`)

- **`os-install` has zero cloud-init UI:** Supported in `steps_osinstall.py:70-71` and `osoffer.py:122,137`, but `static/osinstallview.js` never renders a template picker or sends `cloudinit`/`cloudinit_values`.
- **`truenas-seed` has no Workloads wizard & missing target mapping:** `static/workloads.js` and `routes_infra.py:403-405` only wire Xen Orchestra (`steps_xo.makers`), not TrueNAS. `static/cloudinitwiz.js:17` omits `'truenas-seed'` from `CI_STEP_TARGET`, causing `/api/cloudinit/render` to reject it if invoked.
- **Vault secrets refused on 4 of 6 template-capable targets:** Only `vm-create` and `os-install` deliver vault secrets; `incus`, `pve-snippet`, `pve-native`, `xo`, and `truenas` refuse them.
- **Other gaps:** `vendor-data` is a permanently disabled stub tab (`cloudinitwiz.js:132,138`); `cloudinit_store.from_step()` (`cloudinit_store.py:196-212`) rejects `incus`, `xo-vm`, and `truenas-seed`; `changes.js:118-123` uses a bare `<select>` + raw percent-encoded text box; `vm`, `vm-iso`, `vm-define`, `pve-ct`, and `lxc` are not wired to cloud-init; Puppet exports zero cloud-init templates (`wlexport.py:94,461,480`); `tf-incus`/`tf-pve` cannot be previewed (`cloudinit.py:818-819`).

`storageforge-indexer/storageforge_index/static/cloudinitwiz.js:16-17`
```javascript
const CI_MAKE_FROM = ['vm-create', 'pve-vm', 'os-install'];      // the steps POST /api/cloudinit/from-step makes a template from: an incus step says nothing beyond its template
const CI_STEP_TARGET = { 'vm-create': 'vm-create', 'pve-vm': 'pve-snippet', 'xo-vm': 'xo' };       // the target a VM step's preview renders for; each item that delivers a template adds its own
```

`storageforge-indexer/storageforge_index/cloudinit.py:807-816`
```python
SECRET_REFUSED = {
    'incus': ('Incus', "it keeps an instance's cloud-init in the instance's config, which anyone who may run incus config show reads"),
    'pve-snippet': ('Proxmox VE', 'a snippet is a plain file that every node and every mount of a shared storage reads, and who may read it '
                                  'through the API is not proven until the lab (CT-13) shows it'),
    'pve-native': ('Proxmox VE', 'its own cloud-init options take a password only on the command line (--cipassword), where every process '
                                 'on the node sees it, and cannot carry a file'),
    'xo': ('Xen Orchestra', 'it keeps the cloud config on a config-drive disk that anyone who may read or export the VM reads'),
    'truenas': ('TrueNAS', 'StorageForge writes its seed over an SSH session of its own, and a vault secret reaches a host only on the signed '
                           "runner's stdin, released for that host and step, which TrueNAS does not take"),
}
```

### 3.3 Split-Brain Workloads UI, Unwired Placement API & Runtime Asymmetries

- **`/workloads` (`static/workloads.js`) vs Infra → Workloads (`static/infraview.js`):**
  - `/workloads` has the create wizard, Docker daemon editor, cloud-init, and LXC/Proxmox actions, but no capture/adopt/drift (despite telling users *"or adopt it first"* at `workloads.js:342`), no VM snapshot list/revert/copy, no libvirt network/pool UI, no stack remove button (`workloads.js:319-324`), and renders `podman` buttons on `defined`-only Quadlets (`workloads.js:250-257`).
  - `infraview.js` has capture/adopt/drift, IaC export, and VM snapshots/copy, but never calls `DELETE /api/workloads/captures/<cid>` (`routes_workloads.py:80-87`), omits LXC/Proxmox actions (`infraview.js:263`), and lacks a rootless Podman guard (`infraview.js:263-273`).
- **`GET /api/workloads/placement` unwired in UI:** Built in `placement.py:202-212` and `routes_workloads.py:15-24` (*"What the API answers for a deploy form"*), with zero callers in `static/`.
- **Runtime discovery asymmetries:** `runtimes/docker.py:56-66` stops at `docker` and skips rootful Podman when both are installed, and drops parsed `networks` (`lines 237, 371-375`); `workloads.py:93-98` returns minimal LXC records (`detail: False`) and hardcodes Proxmox disks `'on': None`; `static/dockerview.js:57-120` renders both Table View and Stack Cards when `DK.tableView` is true and hardcodes `docker volume rm` (`line 114`) even on Podman.

### 3.4 IaC (`wlexport.py`) & Ansible Export Gaps

- `wlexport.py:26` only covers 8 of 138 step types (`container`, `stack`, `incus`, `lxc`, `vm-create`, `vm-iso`, `vm`, `pve-vm`), exports Podman as Docker (`wlexport.py:211,445`), emits comment-only stubs for LXC in Terraform (`wlexport.py:271-272`), skips `pve-vm` in Puppet (`wlexport.py:94,435`), omits cloud-image/seed setup for `vm-create` in Puppet (`wlexport.py:480-481`), and has no CLI interface (`cli.py:380-413`).
- In Ansible exports, rollback timers are silently stubbed out in `steps_network.py:509`, `steps_sshca.py:243`, and `steps_infra.py:1251-1270`; `conflict()` omits `exit 1` in `steps_services.py:165,230`; `steps_toolbox.py:473` stubs `t_trash()` to `/.storageforge-trash/$STAMP`.

`storageforge-indexer/storageforge_index/steps_network.py:507-511`
```python
        head = ('set -u; APPLY=1; STAMP=$(date +%Y%m%d-%H%M%S); ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; exit 1; }\n'
                'info() { echo "$*"; }; act() { echo "changed: $*"; }; try() { "$@" || { conflict "failed: $*"; return 1; }; }; later() { conflict "$*"; }; durable() { sync; }\n'
                'fw_arm() { :; }; fw_tool() { :; }\n')
        return changes.shell_task(t, head + helpers + BASH + f'\n{fn} {call}\n')
    return render
```

`storageforge-indexer/storageforge_index/steps_services.py:164-166`
```python
    extra = _args(conn, t) if conn is not None else ['', '', '']
    head = ('APPLY=1; ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*" >&2; }; info() { :; }; skip() { :; }\n'
            'act() { echo "changed: $*"; }\n')
```

### 3.5 Shares UI & Drivers Stuck on NFS/SMB

- `static/topology.js:16,980,1009,1057,1102` hardcodes `/^(NFS|SMB|CIFS)/i`, hiding `"Deploy shares…"` and Share Wizard takeover for 9 implemented drivers (`SFTP`, `S3`, `WEBDAV`, `RCLONE`, `VIRTIOFS`, `GLUSTER`, `ISCSI`, `NVME`, `NBD`). `static/deployview.js:1097` and `cli.py:2314-2319` still frame shares as NFS/SMB-only.
- `static/sharewiz.js:166-170` hides 18 SMB options implemented in `shares.py:58-131`, omits `options`/`idle_min`/`automount` (`sharewiz.js:73-74,243-276`), and renders `secret`/`path`/`hosts` fields as plain text boxes (`sharewiz.js:58-67`).
- Driver asymmetries: `cleanup_sftp()` (`share_sftp.py:132`) and `cleanup_s3()` (`share_s3.py:128`) are no-ops; `share_rclone.py` has no TLS support and omits `force_path_style=true` (`line 139`); `share_nvme.py:137` disables image growth (`grow=0`) and has no auth/TLS; `folders.py:244,348` (`duplicate_folders`, `cold_folders`) ignores user `files.ignore` lists.

`storageforge-indexer/storageforge_index/static/topology.js:1102-1103`
```javascript
const designedShares = (doc) => (doc.bp && doc.bp.exports || []).filter((e) => (e.designed || !e.fromScan) && /^(NFS|SMB|CIFS)/i.test(e.protocol || e.proto || ''));
const plannedShares = (doc) => (doc.sharesDeployed ? 0 : designedShares(doc).filter((e) => !e.fromScan).length);   // deployed, and the rescan has not said so yet: not planned any more
```

### 3.6 Storage Planner ↔ `fromdesign.py` Disconnects & Data Loss

- `static/planner.js:506-516,1062-1086` drops `metaLevel`, `fsProperties`, `properties`, `tune`, `flag`, `mkfs`, `pass`, `encrypted`, and `btrfsProfile` on load/save (even though `blueprint.py` and `fromdesign.py` expect them).
- Creating an LVM pool in `#addpool` (`static/planner.js:1478`) omits `vg`, so `fromdesign.py:281,306` always rejects it to "by hand"; Btrfs pools hardcode `fs: 'ext4'` and show mdadm RAID levels (`planner.js:762,766,1478`).
- `planner.js:1021,1031-1036` omits 9 of 18 `fromdesign` task types from `taskLabel()` and omits 5 of 8 destructive types (`partition-add`, `md-array`, `zfs-pool`, `lvm-vg`, `lvm-vg-extend`) from its confirmation warning.
- `planner.js:943` hardcodes example buttons `Load tank` and `Load md0`; `adoptScanObject()` (`planner.js:1166-1167`) omits pools.

### 3.7 Host Clone, Disk Image & Host Retire

- **Clone UI/backend gaps:** `GET /api/clone/report`, `POST /api/clone/cutover`, and `POST /api/clone/image` (`server.py:2084-2118`) have zero UI callers; `static/changes.js:469-523` omits `map`, `skip`, and `services`. `clone.cutover()` (`clone.py:501-519`) is a 1-task stub with manual checklist notes; `clone.py:425` misclassifies hypervisors running VMs as VMs themselves.
- **`disk-image` `fix_boot` mismatch:** `_check_disk_image` (`steps_clone.py:333`) promises updating virtio initramfs and `fstab`, but the script only invokes `dracut` via `virt-customize` (never edits `fstab`, skips Debian/Ubuntu/Arch/openSUSE, and only snapshots LVM LVs at a hardcoded `1G` in `steps_clone.py:294-300`).
- **Host Retire:** `retire.py:38-89` leaves ~31 host-scoped tables behind marked `'not decided'` (including `secret_deliveries`, `ssh_ca_hosts`, `netconsole_sources`, `toolbox_*`, `workload_captures`, and all 11 `agent_*` tables) and omits `snapjobs.probe.*`/`backupjobs.probe.*`/`backupjobs.look.*` from `HOST_SETTINGS` (`retire.py:36-37`). `static/topology.js:1044-1051` omits `?keep_design=1`.

`storageforge-indexer/storageforge_index/steps_clone.py:310-312`
```python
  if [[ $fix_boot == 1 ]] && command -v virt-customize >/dev/null; then
    virt-customize -a "$dest" --run-command "command -v dracut >/dev/null && dracut -f --add-drivers virtio_blk || true" >/dev/null 2>&1 || true
  fi
```

`storageforge-indexer/storageforge_index/retire.py:38-43`
```python
# Tables that name a host and that retire leaves alone, each with why. 'Not decided' marks what is left behind because nobody
# has ruled on it yet, not because it should stay: retiring can't be undone, so each of those moves to HOST_TABLES by a decision.
_HANDLED, _AGENT, _HISTORY, _STATE = (
    'handled in retire() itself: ', 'not decided: part of the agent, which is kept apart from the rest (roadmap 11.2); ',
    'not decided: history that is left behind; ', 'not decided: state that is left behind; ')
KEPT = {
```

### 3.8 Desktop Profiles, OS Install & MAC Steps

- **Compositor mismatch:** `desktop.py:27` supports `('niri', 'hyprland', 'sway')`, while `steps_desktop.py:28` (`DUX_COMPOSITORS`) supports `('niri', 'hyprland', 'mango')`. Selecting `mango` with a profile in `static/osinstallview.js:178` stages a mismatched `dux-install (mango)` + `desktop-profile (niri)` plan.
- **Desktop Profiles limits:** Hyprland is 0.55+ Lua-only (`desktop.py:18-21,219-263`); only `niri` validates/rolls back on error (`steps_desktop.py:89-94`); no profile versioning (`steps_desktop.py:106-116`); `dux-install` requires a failing report run to discover the release SHA-256 (`steps_desktop.py:44-50`).
- **OS Install limits:** UEFI-only (`steps_osinstall.py:27-28,86-89`), Alpine excluded (`steps_osinstall.py:48-49`), Secure Boot checks incomplete/untested (`steps_osinstall.py:33-35`), `scratch` not exposed in `static/osinstallview.js`.
- **MAC & Overlay steps:** `vm-mac` (`steps_mac.py:105-109`) has no removal mode and no UI button; `mac-setup`, `apparmor-mode`, `umask-set`, `chrony-nts` use no-op `_check_nothing` (`steps_infra.py:1067-1068,1376-1397`); 6 overlay/tunnel steps (`steps_overlay.py`, `steps_tunnels.py`) are marked `(not lab-tested)` and refuse to install binaries (Netmaker has no step at all).

---

## 4. Major Backend-Without-UI (or CLI) Gaps

### 4.1 Agent Lifecycle UI & CLI

`cli.py` has no `agent` subcommand. `static/agentview.js` never calls `PUT /api/agents/<host>`, `POST /api/agents/<host>/install`, `POST /api/agents/<host>/<start|stop|restart|status|check>`, or `DELETE /api/agents/<host>` (`routes_agent.py:35-89,193-200`). It also hides all hosts where `state === 'off'`, preventing enrollment of SSH hosts from the UI, and `agentRecords()` (`agentview.js:107-123`) discards `peer`, `disks`, `files`, `files_state`, and `inventory`. `routecode.SENSITIVE` (`routecode.py:38`, `static/kernel.js:579`) also omits `/api/agents`.

`storageforge-indexer/storageforge_index/static/agentview.js:129-133`
```javascript
  try { d = await getJSON('/api/agents'); } catch (err) { box.replaceChildren(sfNode('p', { class: 'muted' }, err.message)); box.hidden = false; return; }
  const enrolled = (d.agents || []).filter((a) => a.state && a.state !== 'off');
  const kids = [sfNode('h3', {}, 'Agents'),
    sfNode('p', { class: 'muted small' }, 'The agent is an extra, switched on one host at a time: readings as they happen. Built, not lab-tested. See docs/agent.md.')];
  if (can('keys.manage')) kids.push(agentMonitoringForm());
```

### 4.2 Nebula CA (CLI-Only) & SSH CA UI Omissions

- **Nebula CA** (`nebulaca.py`, `overlaykeys.py:74-177`, `cli.py:2663-2680`): Zero HTTP routes, zero Web UI (despite the `nebula` plan step appearing in Changes), no CA rotation/delete, unused `groups`/`unsafe_networks` CA constraints (`nebulaca.py:268,278`), and no expiry monitoring in `alerts.py:647-653`.
- **SSH CA UI** (`static/sshcaview.js`): Omits user certificates (`POST /api/keys/ssh-ca/user-certificate`, `routes_sshca.py:51-65`), revocation reasons (`sshcaview.js:41,48`), `users`/`rollback` on trust staging (`sshcaview.js:35`), and `@cert-authority` `known_hosts` output (`sshcerts.py:358`).

### 4.3 Secrets Store UI & `secret-file` Rotation Disconnect

- `routes_secrets.py:31-88` and `static/secretsview.js` have no way to store user-supplied (`given`) secrets, rotate `given` secrets (`routes_secrets.py:67-70`, `secretsview.js:33`), edit release policies, or push secrets (`send-secret`)—all of which exist in `secretstore.py` and `cli.py:1281-1387,1541-1595`.
- `static/secretsview.js:38` labels `h.sends === false` as `': holds only a hash, nothing is sent'` even when `h.how === 'run'` (backup jobs).
- `secretstore.rotate()` (`secretstore.py:473-502,601-610`) never updates persistent disk files written by `steps_secretfile.py`.

### 4.4 Toolbox UI & CLI Gaps

`cli.py` has no `toolbox` subcommand. `static/toolboxview.js` never calls `GET/PUT /api/toolbox/overrides/<host>/<tool>`, `GET /api/toolbox/updates`, `GET /api/toolbox/exposure`, `GET /api/toolbox/dash/tiles`, `POST /api/toolbox/catalog/sign`, or `POST /api/toolbox/catalog/update` (`routes_toolbox.py:85-113,236-274,410-415`).

### 4.5 Search API & Web UIs Drop 7 of 12 `SearchQuery` Parameters

`SearchQuery` (`search.py:26-39`, fully exposed in `cli.py:2193-2209`) supports 12 parameters (`pattern`, `hosts`, `size_gt`, `size_lt`, `ftype`, `exts`, `under`, `path_contains`, `newer_than`, `older_than`, `sort`, `desc`, `limit`). `GET /api/search` drops 7 of them and hardcodes `sort='path'`; both `/search` (`static/search.js`) and the main search tab (`static/app.js:842-891`) only expose `q` and a single host dropdown.

`storageforge-indexer/storageforge_index/server.py:1322-1333`
```python
    @web.get('/api/search')
    @login_required
    def api_search():
        q = request.args
        sq = SearchQuery(pattern=q.get('q') or None, hosts=[q['host']] if q.get('host') else [],
                         size_gt=parse_size(q['size_gt']) if q.get('size_gt') else None,
                         ftype=q.get('type') if q.get('type') in ('f', 'd', 'l') else None,
                         under=q.get('under') or None, limit=arg_num('limit', 100, 1, 500), sort='path')
        if not (sq.pattern or sq.size_gt or sq.under):
            raise ValueError('give q, size_gt or under')
        return Response(json.dumps({'results': run_search(db, conn(), sq)}, default=str), mimetype='application/json')

```

### 4.6 Additional Unwired Endpoints, UI Omissions & Permission Mismatches

- **Rebuild / Host Configs:** `GET /api/hostconfigs/packages` and `/script` (`server.py:2905-2928`) have zero UI callers; `static/rebuildview.js` never renders `crypt` (LUKS) entries (`server.py:2951`) or arbitrary two-version diffs.
- **Key Rotation:** `rotation.py` is CLI-only (`cli.py:697-738`), omits `console` bindings (`rotation.py:32` only lists `('scan', 'checksum', 'deploy')`), and omits agent/SSH CA/enclave step-up keys from `MANUAL` (`rotation.py:173-186`).
- **Security / Logs / Ops UI omissions:** No UI for `POST /api/security/worm/cool-off` (`routes_security.py:119-124`), `DELETE /api/security/profiles/<id>` (`routes_secplus.py:150-155`), `DELETE /api/security/dash/<id>` (`routes_secplus.py:498-502`), Falco disable/remove (`secplus.py:815-822`), `offhours_reads` (`secplus.py:715-748` vs `securitymore.js:119`), blast-radius `affected_workloads` (`security.py:1670-1692`), `POST /api/infra/settings` (`routes_infra.py:597-609`), full controller DB backups (`static/adminview.js:362`), ClamAV closed detections (`malwareview.js:123`), Netconsole `enabled`/`note` (`hostlogsview.js:620-632`), custom log-rule fields on create/edit (`hostlogsview.js:564-593`), host-logs JSON/TEXT export (`logs.html:73`), task `timeout_min` (`tasks.js:24,113-155`), or on-demand self-update check (`selfupdate.py:131-143`).
- **Console / File Map / Git minor gaps:** No in-browser VNC/SPICE or `.cast` replay (`console.py:111-125`, `consoleview.js:43-50,165-169`); serial console is libvirt-only (`console.py:95-108`); `filemap.py:204` hardcodes backup targets to `'/'` and `filemap.py:220-229` ignores `system=False`; `static/gitview.js:733-741` fabricates unindexed paths that always 404 and omits permission checks on action buttons.
- **Permission mismatches:**
  - `GET /api/roles` checks `users.manage` instead of `roles.manage` (`permissions.py:93`), returning 403 to accounts with `roles.manage` only (`adminview.js:241-244`).
  - Schedule nav item checks `plans.view` (`static/chrome.js:121`), while the `deploy` tab checks `deploy.view` (`static/app.js:1045`).
  - Command Palette `"Go to Containers"` checks `services.view` (`static/app.js:1141`), while the `infra` tab checks `workloads.view` (`static/app.js:1045`).
  - `PUT /api/scans/signing` checks `keys.manage` (`permissions.py:193`), while `static/adminview.js:515` checks `settings.manage`.
  - `POST /api/security/mac/apparmor/stage` (`routes_secplus.py:288-294`) falls through to `security.manage` (`permissions.py:258`) in addition to `plans.edit`, while `static/securitymore.js:345-346` only checks `plans.edit`.
  - `app_page()` (`server.py:969-972`) gates all sub-pages solely on `hosts.view`.

`storageforge-indexer/storageforge_index/permissions.py:92-95`
```python
    (_ANY, r'/api/(users|invites)(/.*)?', 'users.manage'),
    (READ, r'/api/roles', 'users.manage'),            # who can hand out roles needs to see them
    (_ANY, r'/api/roles(/.*)?', 'roles.manage'),
    (_ANY, r'/api/deploy/settings(/.*)?', 'settings.manage'),
```

---

## 5. Release Trust-Chain, Packaging & PostgreSQL Gaps

### 5.1 Unconfigured Release Signing Keys & Unsigned Artifacts

- **Agent:** `storageforge-indexer/agent/release_signers` ships with no keys, and `storageforge-indexer/Dockerfile:287-289` copies plugin binaries without `.plugin.sig` files. Because `sfagent.release_plugins()` (`sfagent.py:377`) skips unsigned plugins, default builds offer **0 official agent plugins**.
- **Toolbox catalog:** `storageforge-indexer/storageforge_index/catalog/` has no `release_signers` and no `catalog.json.sig`, so `POST /api/toolbox/catalog/update` cannot verify any official catalog update; `LAB_PASSED` is empty.
- **Enclave images:** `storageforge-indexer/enclave/image/` ships `SHA256SUMS` and `SHA256SUMS.arm64` without `.sig` signatures.

`storageforge-indexer/agent/release_signers:7-9`
```
# There is no key here yet: the owner holds the release key and adds its public half. A program built from this file as it is
# trusts no release key, so it runs no official plugin and no image but one signed by a key the operator put on the host
# (/etc/storageforge-agent/operator_signers), and says so (`storageforge-agent anchors`).
```

`storageforge-indexer/storageforge_index/toolbox.py:12-13`
```python
             the one the manifest lists, is refused. An update of the official catalog can be taken later from a file, only signed by
             the release key and only with a higher serial: there is no release key in catalog/release_signers yet, so none can be.
```

`storageforge-indexer/storageforge_index/toolbox.py:83`
```python
LAB_PASSED: set[str] = set()     # tools with a passing run of the toolbox tier (tests/lab): none yet, so every entry is not lab-tested
```

### 5.2 PostgreSQL Operational Gaps

Although migrations (`migrations/sqlite` and `migrations/postgres`, 68 files each) are in lockstep and `Dockerfile:4` supports `EXTRAS=postgres`:

- Controller backups, nightly backups, offsite encrypted backup copy, `reset`, `archive`, and `hold_server_lock` are SQLite-only (`backup.py:76-79`, `reset.py:44-45,230-231,259-261`, `server.py:560,2963-2964,2987-2988`).
- `PUT /api/backups/target` (`server.py:2968-2980`) still allows saving an offsite backup target on PostgreSQL even though `server.py:560` skips running it.
- No `docker-compose.postgres.yml` overlay exists alongside the other compose overlays (`docker-compose.{agent,enclave,netconsole,remote,sfnet}.yml`).

`storageforge-indexer/storageforge_index/backup.py:76-79`
```python
def _sqlite_path(db: Database) -> str:
    if db.dialect != 'sqlite':
        raise SystemExit('backups of a PostgreSQL database are pg_dump\'s job: pg_dump -Fc storageforge > storageforge.dump')
    return db.path
```
