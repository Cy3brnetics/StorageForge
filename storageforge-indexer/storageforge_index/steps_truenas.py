"""A NoCloud seed for a VM made in TrueNAS (CT-09, the owner's answer of 2026-11-26): built on the appliance over SSH and attached to
the VM with midclt, before the VM first starts.

TrueNAS takes no signed deploys: an upgrade replaces its system and /usr is read-only, so the setup of storageforge-run refuses it
(remote.REFUSE_APPLIANCE, preflight.APPLIANCES). This step changes nothing of that system. It writes one file into a dataset of the
appliance's pools and adds one device to the VM through TrueNAS's own middleware, both of which an upgrade keeps. So it is a step
StorageForge carries out itself (changes.CONTROLLER), as a network device's change is: in the controller, over SSH with the vault key
bound to the appliance for deploy, never with the read-only API key of a TrueNAS connection.

    plan step truenas-seed, host: the TrueNAS host as it was scanned
        check (plan save, the check route)   the last scan says it is TrueNAS, the shares a TrueNAS connection read, the template's
                                             rendering, and what the appliance needs: reads the index only
        report (a dry run)                   the script below, run with APPLY=0 as root: it reads the dataset, the shares and the VM, and
                                             says which seed it would write and how it would attach it. Writes nothing
        apply                                the same script with APPLY=1: the seed under umask 077 (root's alone, 0600), then
                                             midclt call vm.device.create, and an audit row truenas.seed

The seed is an ISO 9660 image labelled cidata when the appliance has xorriso, genisoimage or mkisofs, attached as a CD-ROM, or else a
VFAT image labelled CIDATA (mkfs.vfat, filled with mcopy or a loop mount), attached as a raw disk: NoCloud reads either. The controller
has no ISO code and takes no new dependency. The files reach the script as base64 words, as on every other system (cloudinit.BASH), so
no template byte is ever Bash text, and the hash of nothing each account gets is made on the appliance.

Every place the root write is gated:
    the binding   a vault key bound to the appliance for deploy, to root or to an account that may run sudo without a password. With
                  none, nothing is sent. The host key must be the one pinned when the appliance was scanned
    the plan      saved (plans.edit), checked, and applied as any plan is (deploy.apply and a fresh password)
    the script    report first, and on apply it refuses a dataset an SMB or NFS share reaches, a VM that is not stopped, a seed already
                  there that is not this VM's, and an appliance with neither an ISO writer nor mkfs.vfat
    the audit     deploy.changes for the run, and truenas.seed for an apply, with the host, the VM, the seed's path, the account and
                  key it ran as and the sha256 of the user-data: never its text

A template that names a vault secret is refused (cloudinit.SECRET_REFUSED): a secret reaches a host only on the signed runner's stdin,
released by the vault for that host and step, and this step runs over an SSH session of its own. The VM made with the seed depends on
nothing of StorageForge, and nothing on it calls back.
"""
from __future__ import annotations

import contextlib
import hashlib
import re
import shlex
import subprocess

from . import changes, cloudinit, cloudinit_store, paths
from .changes import F

KIND = 'truenas-seed'
TARGET = 'truenas'
MAX_OUTPUT = 256 * 1024
TIMEOUT = 600
MASTER_GRACE_WAIT = 15   # seconds to collect what a stopped command sent, once its connection is stopped too

changes.CHECKS['truenasvm'] = re.compile(r'[A-Za-z0-9]{1,63}')     # a TrueNAS VM's name: letters and digits, so it is a host name too

FIELDS = [
    F('name', 'truenasvm', 'The VM in TrueNAS (made there, not started yet), and its host name', required=True, placeholder='web01'),
    F('dataset', 'dataset', 'Dataset for the seed file (one no share reaches)', required=True, placeholder='tank/vm-seeds'),
    F('user', 'user', 'Login account', placeholder='admin'),
    F('ssh_key', 'pubkey', 'Its SSH public key', placeholder='ssh-ed25519 AAAA… you@laptop'),
    F('sudo', 'choice', 'sudo for that account', options=['', 'nopasswd', 'none'], default=''),
    F('cloudinit', 'cloudinit', 'Cloud-init template (empty: the login account only)', placeholder='web-base'),
    F('cloudinit_values', 'tvalues', "The template's parameters", placeholder='address=10.0.4.21%2F24'),
]

NEEDS = ('needs on the appliance: midclt, zfs and jq, which TrueNAS has, and xorriso, genisoimage or mkisofs for an ISO seed attached '
         'as a CD-ROM, or else mkfs.vfat (with mcopy, or a loop mount) for a VFAT image labelled CIDATA attached as a raw disk. The '
         'report says which it uses')


class SessionError(RuntimeError):
    pass


def title(p: dict) -> str:
    return f'cloud-init seed for TrueNAS VM {p["name"]} on {p["dataset"]}'


def _host(conn, name: str):
    return changes.find_host(changes.hosts(conn), name)


def _platform(conn, host: str) -> str:
    from . import preflight
    return (preflight.facts_from_scan(conn, host).get('platform') or '').strip()


def _shares(conn, host: str, dataset: str) -> tuple[list[str], str | None, bool]:
    """What the TrueNAS connections of this host read: the shares that reach the dataset ('smb share media, /mnt/tank/media'), its mount
    point, and whether any connection read the host at all."""
    from . import apiconn, apiread
    rows = [r for r in apiconn.listing(conn) if r['kind'] == 'truenas' and (r.get('host') or '').lower() == host.lower() and r.get('read_at')]
    if not rows:
        return [], None, False
    point, reached = None, []
    for r in rows:
        objs = apiread.objects(conn, r['conn_id'])
        for o in objs:
            if o['kind'] == 'dataset' and o['ref'] == dataset and str(o.get('mountpoint') or '').startswith('/'):
                point = o['mountpoint']
    point = point or f'/mnt/{dataset}'
    for r in rows:
        for o in apiread.objects(conn, r['conn_id'], 'share'):
            s = str(o.get('path') or '').rstrip('/') or '/'
            if s.startswith('/') and (paths.is_under(point, s) or paths.is_under(s, point)):
                reached.append(f'{o.get("protocol") or "a"} share {(o.get("name") + ", ") if o.get("name") else ""}{s}')
    return reached, point, True


def check_truenas(conn, c, h, p, say):
    """Reads the index only. h is {'name': the task's host} for a step that runs in the controller."""
    from .agentmonitor import refusal
    name = (h or {}).get('name') or ''
    host = _host(conn, name)
    if not host:
        say('crit', f'{name} has not been scanned: scan the TrueNAS appliance first')
        return
    name = host['name']
    platform = _platform(conn, name)
    if not platform.startswith('truenas'):
        say('crit', f'a seed is written on a TrueNAS appliance, and the last scan of {name} does not say it is one'
                    + (f' (it says {platform})' if platform else '') + ': scan it again, or choose the TrueNAS host')
        return
    why = refusal(conn, name, 'deploys, change plans, Moves, sends, clone, holds and quarantine')
    if why:
        say('crit', why)
        return
    say('note', f'runs in the controller, over SSH as root: it logs in to {name} with the vault key bound to it for deploy '
                '(root, or an account that may run sudo without a password), not with the read-only key of a TrueNAS connection. It '
                f'writes one seed file into {p["dataset"]} and runs midclt call vm.device.create, both kept by TrueNAS across upgrades')
    say('note', NEEDS)
    reached, point, read = _shares(conn, name, p['dataset'])
    if reached:
        say('crit', f'dataset {p["dataset"]} ({point}) is reached by {", ".join(reached)}: anyone who may read the share would read the seed, '
                    'so it is refused. Choose a dataset no share reaches')
    elif read:
        say('ok', f'no SMB or NFS share reaches {p["dataset"]}, by the last read of its TrueNAS connection; the step reads the shares again before it writes')
    else:
        say('note', f'no TrueNAS connection has read the shares of {name}: the step reads them on the appliance before it writes, and refuses a dataset a share reaches')
    say('note', f'VM {p["name"]} must be made in TrueNAS and not started yet: cloud-init reads the seed at its first boot. The step finds it by '
                'its name, refuses one that is running, and writes nothing over a seed already there')
    login = p['user'] or 'admin'
    if not p['ssh_key']:
        say('warn', f'no SSH key for {login}: nobody can log in to the new VM')
    tmpl = cloudinit_store.say_step(conn, p, TARGET, say, login=login, host=name, step=KIND)
    if tmpl is None and not str(p.get('cloudinit') or '').strip():
        say('note', f'first boot: the login account {login} only (no cloud-init template)')
    if (p['sudo'] or 'nopasswd') == 'nopasswd':
        say('note', f'{login} gets sudo without a password' + (': its SSH key is root on the VM' if p['ssh_key'] else ''))


# What runs on the appliance, as root: a head of its own (no storageforge-run there to give one), the cloud-init kit, and t_truenas_seed.
HEAD = r"""set -uo pipefail
export LC_ALL=C
STAMP=$(date +%Y%m%d-%H%M%S)
say() { printf '  %-9s %s\n' "$1" "$2"; }
ok() { say ok "$*"; }; info() { say info "$*"; }; conflict() { say conflict "$*"; }; missing() { say missing "$*"; }
act() { if ((APPLY)); then say '->' "$*"; return 0; fi; say missing "would: $*"; return 1; }
try() { "$@" || { conflict "failed: $*"; return 1; }; }
"""

BASH = r"""
t_truenas_seed() { local vm=$1 dataset=$2 userdata=${3:-} netconf=${4:-} ci=${5:-}
  local c mp q id state s at seed iso img kind tool dev cd mnt um attrs shares
  for c in midclt zfs jq base64 sha256sum mktemp; do
    command -v "$c" >/dev/null || { conflict "$c is not on this appliance: the seed needs midclt, zfs and jq, which TrueNAS has"; return 1; }
  done
  [[ -n $userdata ]] || { conflict "the cloud-init StorageForge renders for $vm is not in this run"; return 1; }
  mp=$(zfs get -H -o value mountpoint "$dataset" 2>/dev/null) || mp=
  [[ $mp =~ ^/[A-Za-z0-9_.:/-]+$ && -d $mp ]] || { conflict "dataset $dataset is not on this appliance, or not mounted: name one of its datasets"; return 1; }
  # a dataset a share reaches: anyone who may read the share would read the seed
  shares=$( { midclt call sharing.smb.query && midclt call sharing.nfs.query; } 2>/dev/null | jq -r '.[]? | (.path // empty)' 2>/dev/null) \
    || { conflict "could not read this appliance's SMB and NFS shares with midclt: not written"; return 1; }
  while IFS= read -r s; do
    [[ -n $s ]] || continue; s=${s%/}
    if [[ $mp == "$s" || $mp == "$s"/* || $s == "$mp"/* ]]; then
      conflict "dataset $dataset ($mp) is reached by the share of ${s:-/}: anyone who may read the share would read the seed. Choose a dataset no share reaches"; return 1
    fi
  done <<<"$shares"
  q=$(midclt call vm.query "$(printf '[["name", "=", "%s"]]' "$vm")" 2>/dev/null) || { conflict "could not read the VMs of this appliance with midclt"; return 1; }
  id=$(jq -r '.[0].id // empty' <<<"$q" 2>/dev/null)
  [[ $id =~ ^[0-9]+$ ]] || { conflict "there is no VM named $vm on this appliance: make it in TrueNAS first, and do not start it"; return 1; }
  state=$(jq -r '.[0].status.state // empty' <<<"$q" 2>/dev/null)
  iso="$mp/sf-$vm-seed.iso"; img="$mp/sf-$vm-seed.img"
  at=$(jq -r --arg a "$iso" --arg b "$img" '.[0].devices[]? | (.attributes.path // .path // "") | select(. == $a or . == $b)' <<<"$q" 2>/dev/null | head -n 1)
  if [[ -n $at && -f $at ]]; then ok "VM $vm ($id) has its seed $at: this step attached it, so nothing is done again"; return 0; fi
  for s in "$iso" "$img"; do
    [[ -e $s ]] && { conflict "$s is already there and VM $vm does not use it: this step never writes over a file. Move it, or choose another dataset"; return 1; }
  done
  [[ $state == STOPPED ]] || { conflict "VM $vm is ${state:-in a state TrueNAS did not say}: cloud-init reads its seed at the first boot, so attach it before the VM first starts"; return 1; }
  for tool in xorriso genisoimage mkisofs; do command -v $tool >/dev/null && break; tool=; done
  if [[ -n $tool ]]; then kind=CD-ROM; seed=$iso
  elif command -v mkfs.vfat >/dev/null; then kind='raw disk'; seed=$img; tool=mkfs.vfat
  else conflict "no xorriso, genisoimage, mkisofs or mkfs.vfat on this appliance, to write the cloud-init seed"; return 1; fi
  info "VM $vm ($id) is stopped: its seed $seed, written with $tool, attached as a $kind; root's alone (0600)"
  info "seed: user-data from ${ci:-the login account only}, meta-data${netconf:+ and network-config}"
  ((APPLY)) || sf_ci_schema "user-data=$userdata" "network-config=$netconf"
  act "write the seed $seed and attach it to VM $vm as a $kind" || return 0
  cd=$(mktemp -d) || { conflict "could not make a temporary folder"; return 1; }
  sf_ci_put "$cd/user-data" "$userdata" && sf_ci_fill "$cd/user-data" || { rm -rf "$cd"; conflict "$sf_ci_why"; return 1; }
  printf 'instance-id: sf-%s-%s\nlocal-hostname: %s\n' "$vm" "$STAMP" "$vm" >"$cd/meta-data"
  local files=("$cd/user-data" "$cd/meta-data")
  if [[ -n $netconf ]]; then
    sf_ci_put "$cd/network-config" "$netconf" || { rm -rf "$cd"; conflict "$sf_ci_why"; return 1; }
    files+=("$cd/network-config")
  fi
  um=$(umask); umask 077
  case $tool in
    xorriso) try xorriso -as mkisofs -quiet -volid cidata -joliet -rock -o "$seed" "${files[@]}" 2>/dev/null ;;
    genisoimage|mkisofs) try $tool -quiet -volid cidata -joliet -rock -o "$seed" "${files[@]}" ;;
    mkfs.vfat)
      if ! mkfs.vfat -n CIDATA -C "$seed" 2048 >/dev/null 2>&1; then conflict "failed: mkfs.vfat -n CIDATA -C $seed 2048"; false
      elif command -v mcopy >/dev/null; then try mcopy -o -i "$seed" "${files[@]}" ::
      else mnt=$(mktemp -d) && try mount -o loop "$seed" "$mnt" && { try cp -- "${files[@]}" "$mnt"/; c=$?; umount "$mnt"; rmdir "$mnt"; ((c == 0)); }
      fi ;;
  esac
  c=$?
  umask "$um"
  rm -rf "$cd"
  ((c == 0)) || { rm -f -- "$seed"; return 1; }
  if [[ $kind == CD-ROM ]]; then attrs=$(printf '{"dtype": "CDROM", "path": "%s"}' "$seed")
  else attrs=$(printf '{"dtype": "RAW", "path": "%s", "type": "AHCI", "exists": true}' "$seed"); fi
  dev=$(midclt call vm.device.create "$(printf '{"vm": %s, "attributes": %s}' "$id" "$attrs")" 2>&1) \
    || { rm -f -- "$seed"; conflict "TrueNAS did not attach the seed to VM $vm (${dev:0:300}): the seed was removed again"; return 1; }
  dev=$(jq -r '.id // empty' <<<"$dev" 2>/dev/null)
  s=$(sha256sum "$seed"); ok "attached $seed to VM $vm as a $kind${dev:+ (device $dev)}, sha256 ${s%% *}: cloud-init reads it at the VM's first boot"
}
"""


def script(conn, t: dict, mode: str) -> tuple[str, object, dict | None]:
    """The script run on the appliance, the Rendered files and the pin: ValueError (TemplateError) refuses."""
    p = t['params']
    r, pinned = cloudinit_store.render_step(conn, p, TARGET)
    words = [p['name'], p['dataset'], cloudinit.word(r.files['user-data']), cloudinit.word(r.files['network-config'])]
    words.append(cloudinit_store.label(pinned, r) if pinned else '')
    text = (HEAD + f'APPLY={1 if mode == "apply" else 0}\n' + cloudinit.BASH + BASH
            + '\nt_truenas_seed ' + ' '.join(shlex.quote(w) for w in words) + '\n')
    return text, r, pinned


@contextlib.contextmanager
def session(db, conn, host: str, log=None):
    """Yields (send, binding): send(script) runs the script as root on the appliance, over SSH with the vault key bound to it for
    deploy, and gives (exit code, output). The host key must be the one pinned when it was scanned. SessionError: no way there.
    log: the run's output, for a move to another path."""
    from . import hostpaths
    from .remote import Transport, child_env
    from .runner import connect_address, ephemeral_agent, known_hosts_path
    from .vault import AuditLog, NoBinding, Vault
    addr = connect_address(conn, host)
    with Vault(db, conn).unlock() as v:
        try:
            b = v.resolve(addr, 'deploy')
        except NoBinding as e:
            raise SessionError(f'no vault key is bound to {host} for deploy ({e}): bind one to root, or to an account that may run sudo '
                               'without a password, under Keys') from None
        with ephemeral_agent(v.decrypt_key(b.key_id, 'deploy')) as sock:
            t = hostpaths.open_transport(conn, Transport, host=addr, port=b.port or 22, what='deploy', audit=AuditLog(db, conn, v.audit_key), log=log,
                                         user=b.user, agent_sock=sock, known_hosts=str(known_hosts_path()), isolated=True, strict=True,
                                         subject_type='host', subject=host)
            command = 'bash -s' if b.user == 'root' else 'sudo -n bash -s'

            def send(text: str) -> tuple[int, str]:
                proc = subprocess.Popen(t.argv(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=child_env())
                try:
                    got, _ = proc.communicate(text.encode(), timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    from .remote import Deadline
                    d = Deadline(t, proc, None)
                    d.stop()                            # the master holds the output open: it is stopped too if killing ssh is not enough
                    try:
                        got, _ = proc.communicate(timeout=MASTER_GRACE_WAIT)
                    except subprocess.TimeoutExpired:
                        got = b''
                        proc.kill()
                        for f in (proc.stdin, proc.stdout):
                            try:
                                f.close()
                            except OSError:
                                pass
                        proc.wait()
                    finally:
                        d.done()
                    return 1, got.decode('utf-8', 'replace')[-MAX_OUTPUT:] + f'  conflict  no answer from {host} in {TIMEOUT} s\n'
                said = got.decode('utf-8', 'replace')
                if proc.returncode == 255:          # ssh itself failed: a key exchange refusal says what to do, and its offer is recorded
                    from . import pqpolicy
                    if why := pqpolicy.note_refusal(said, addr, b.port or 22, subject_type='host', subject=host):
                        return 255, said[-MAX_OUTPUT:] + f'  conflict  {why}\n'
                return proc.returncode, said[-MAX_OUTPUT:]
            try:
                yield send, b
            finally:
                t.close()


def _say(out: list, level: str, text: str) -> None:
    out.append(f'  {level:<9} {text}\n')


def run(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    """changes.CONTROLLER's hook: the check again, then the script on the appliance, report or apply. 0, or 1 with a conflict line."""
    from .vault import AuditLog, Vault
    p = t['params']
    out.append(f'\n{title(p)}\n')
    crit = []
    check_truenas(conn, None, {'name': t['host']}, p, lambda lv, text: crit.append(text) if lv == 'crit' else None)
    if crit:
        _say(out, 'conflict', crit[0])
        return 1
    host = _host(conn, t['host'])['name']
    try:
        text, r, pinned = script(conn, t, mode)
    except cloudinit.TemplateError as e:
        _say(out, 'conflict', '; '.join(e.problems))
        return 1
    except (LookupError, ValueError) as e:
        _say(out, 'conflict', str(e))
        return 1
    seed = f'{pinned["name"]} v{pinned["version"]}' if pinned else 'the login account only'
    try:
        with session(db, conn, host, log=lambda m: out.append(m.strip() + '\n')) as (send, b):
            rc, got = send(text)
    except SessionError as e:
        _say(out, 'conflict', str(e))
        return 1
    out.append(got if got.endswith('\n') or not got else got + '\n')
    rc = 0 if rc == 0 else 1
    if mode == 'apply':
        detail = {'host': host, 'vm': p['name'], 'dataset': p['dataset'], 'account': b.user, 'key': b.key_name, 'cloudinit': seed,
                  'user_data_sha256': hashlib.sha256(r.files['user-data']).hexdigest(), 'plan': plan.get('id'), 'step': t.get('id'),
                  'attached': bool(re.search(r'^  ok +attached ', got, re.M)), 'exit': rc}
        with Vault(db, conn).unlock() as v:
            AuditLog(db, conn, v.audit_key).append(actor, 'truenas.seed', 'ok' if rc == 0 else 'failed', host, b.fingerprint, detail)
    return rc


def _has_deploy_binding(conn, host: str) -> bool:
    """Whether a non-disabled vault key is bound for deploy to this host, read from SQL metadata without unlocking the vault."""
    import fnmatch
    import ipaddress
    row = conn.one('SELECT hostname, ssh_host, ip_address FROM hosts WHERE lower(hostname) = lower(:h)', {'h': host})
    names = {str(v).lower() for v in (row.values() if row else (host,)) if v}
    ips = set()
    for v in names:
        try:
            ips.add(ipaddress.ip_address(v))
        except ValueError:
            pass
    bindings = conn.all("""SELECT b.host_pattern, b.pattern_kind, b.allowed_actions
                           FROM key_bindings b JOIN ssh_keys k ON k.key_id = b.key_id
                           WHERE k.disabled_at IS NULL""")
    for pat, kind, actions in bindings:
        if 'deploy' not in str(actions or '').split(','):
            continue
        if kind == 'host' and str(pat or '').lower() in names:
            return True
        if kind == 'glob' and any(fnmatch.fnmatch(n, str(pat or '').lower()) for n in names):
            return True
        if kind == 'cidr':
            try:
                net = ipaddress.ip_network(str(pat or ''), strict=False)
                if any(ip in net for ip in ips):
                    return True
            except ValueError:
                pass
    return False


def makers(conn) -> list[dict]:
    """Scanned TrueNAS appliances for the Workloads wizard, with stopped unseeded VMs and unshared datasets read from stored TrueNAS API
    connections (apiread.objects). Opens no connection and never unlocks the vault."""
    from . import apiconn, apiread
    conns = [r for r in apiconn.listing(conn) if r['kind'] == 'truenas' and r.get('read_at')]
    out = []
    for name in sorted(changes.hosts(conn), key=str.lower):
        if not _platform(conn, name).startswith('truenas'):
            continue
        bound = _has_deploy_binding(conn, name)
        vms, datasets, seen_vm, seen_ds = [], [], set(), set()
        for r in conns:
            if (r.get('host') or '').lower() != name.lower():
                continue
            objs = apiread.objects(conn, r['conn_id'])
            for o in objs:
                if o['kind'] == 'vm' and (o.get('state') or '').upper() == 'STOPPED' and not o.get('seeded'):
                    ref = str(o['ref'])
                    if changes.CHECKS['truenasvm'].fullmatch(ref) and ref.lower() not in seen_vm:
                        seen_vm.add(ref.lower())
                        vms.append({'name': ref, 'id': o.get('id'), 'state': 'stopped'})
                elif o['kind'] == 'dataset' and o.get('type') != 'VOLUME':
                    ref = str(o['ref'])
                    if ref not in seen_ds and not _shares(conn, name, ref)[0]:
                        seen_ds.add(ref)
                        datasets.append(ref)
        why = '' if bound else f'Bind a vault key to {name} for deploy (root, or an account with passwordless sudo) under Keys to run this step'
        out.append({'host': name, 'deploy_bound': bound, 'why': why, 'vms': sorted(vms, key=lambda v: v['name'].lower()), 'datasets': sorted(datasets)})
    return out


def ansible_of(t):
    raise ValueError('a TrueNAS seed is written by the controller itself, over SSH: not in a playbook')


changes.register(KIND, {'group': 'Workloads', 'label': 'Seed a TrueNAS VM with cloud-init', 'fields': FIELDS,
                        'help': 'For a VM made in TrueNAS that has not started yet: the controller writes a NoCloud seed (the login account, '
                                'and a cloud-init template) into a dataset of the appliance and attaches it to the VM with midclt, as root '
                                'over SSH with the vault key bound to the appliance for deploy. A dataset a share reaches is refused, and so '
                                'is a template that names a vault secret.'},
                 (), title, check_truenas, ansible_of)
changes.CONTROLLER[KIND] = run
